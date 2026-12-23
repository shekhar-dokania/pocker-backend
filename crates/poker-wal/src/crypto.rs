//! Confidentiality-at-rest envelope encryption and scrubbing hooks for WAL payloads and snapshots.
//!
//! Uses pure-Rust ChaCha20 stream encryption combined with HMAC-SHA256 (Encrypt-then-MAC)
//! and an abstract [`KmsKeyProvider`] hook so production can plug in AWS KMS / Vault
//! without adding external dependencies to `poker-wal`.

use std::collections::HashMap;
use std::fs::File;
use std::io::Read;

use poker_core::{EngineCommand, TableId};
use zeroize::Zeroize;

use crate::types::{WalEntry, WalError, WalPayload};

const ENVELOPE_MAGIC: [u8; 4] = *b"PWE1";
const ENVELOPE_HEADER_LEN: usize = 4 + 4 + 12; // magic(4) + key_id(4) + nonce(12)
const MAC_TAG_LEN: usize = 32;

/// Returns `true` if `bytes` begins with the authenticated WAL envelope magic (`PWE1`).
#[inline]
pub fn is_sealed_envelope(bytes: &[u8]) -> bool {
    bytes.starts_with(&ENVELOPE_MAGIC)
}

/// Returns `true` only when the operator explicitly opts into one-time legacy plaintext
/// WAL/snapshot recovery via `POKER_WAL_ALLOW_PLAINTEXT_FALLBACK=true` (or `1`).
/// Defaults to `false` (fail-closed) when a [`WalCipher`] is configured.
#[must_use]
pub fn plaintext_fallback_allowed() -> bool {
    std::env::var("POKER_WAL_ALLOW_PLAINTEXT_FALLBACK")
        .ok()
        .is_some_and(|v| {
            let trimmed = v.trim();
            trimmed.eq_ignore_ascii_case("true") || trimmed == "1"
        })
}

/// Generates a fresh 96-bit cryptographically secure random nonce from OS `/dev/urandom`.
pub fn fill_csprng_nonce() -> Result<[u8; 12], WalError> {
    let mut nonce = [0u8; 12];
    let mut f = File::open("/dev/urandom")
        .map_err(|e| WalError::Encryption(format!("open /dev/urandom for nonce: {e}")))?;
    f.read_exact(&mut nonce)
        .map_err(|e| WalError::Encryption(format!("read /dev/urandom for nonce: {e}")))?;
    Ok(nonce)
}

/// Builds the canonical 16-byte AAD binding a sealed WAL entry to `(table_id, wal_seq)`.
#[inline]
#[must_use]
pub fn wal_entry_aad(table_id: TableId, wal_seq: u64) -> [u8; 16] {
    let mut aad = [0u8; 16];
    aad[..8].copy_from_slice(&table_id.0.to_le_bytes());
    aad[8..].copy_from_slice(&wal_seq.to_le_bytes());
    aad
}

/// Encrypts and authenticates an encoded WAL entry frame using a fresh 96-bit OS CSPRNG nonce
/// and AAD `(table_id, wal_seq)`.
pub fn seal_wal_frame(
    table_id: TableId,
    wal_seq: u64,
    frame: &[u8],
    cipher: &dyn WalCipher,
) -> Result<Vec<u8>, WalError> {
    let aad = wal_entry_aad(table_id, wal_seq);
    let nonce = fill_csprng_nonce()?;
    cipher.seal(&aad, nonce, frame)
}

/// Opens a stored WAL entry frame when `cipher` is enabled.
///
/// Sealed `PWE1` frames are authenticated against AAD `(table_id, wal_seq)` and decrypted.
/// Non-sealed (plaintext) frames fail closed unless `allow_plaintext_fallback` is `true`.
pub fn open_wal_frame(
    table_id: TableId,
    wal_seq: u64,
    bytes: &[u8],
    cipher: &dyn WalCipher,
    allow_plaintext_fallback: bool,
) -> Result<Vec<u8>, WalError> {
    if is_sealed_envelope(bytes) {
        let aad = wal_entry_aad(table_id, wal_seq);
        cipher.open(&aad, bytes)
    } else if allow_plaintext_fallback {
        Ok(bytes.to_vec())
    } else {
        Err(WalError::Encryption(format!(
            "plaintext WAL entry rejected because WAL cipher is enabled (table_id={}, wal_seq={}; set POKER_WAL_ALLOW_PLAINTEXT_FALLBACK=true only for one-time migration)",
            table_id.0, wal_seq
        )))
    }
}

/// Identifier of the symmetric data encryption key used to seal an envelope.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct KeyId(pub u32);

/// Key-management hook supplying 256-bit data encryption keys for at-rest WAL sealing.
pub trait KmsKeyProvider: Send + Sync {
    /// Returns the currently active `(KeyId, 32-byte key)`.
    fn active_key(&self) -> Result<(KeyId, [u8; 32]), WalError>;

    /// Resolves a historical or active `KeyId` to its 256-bit key.
    fn get_key(&self, key_id: KeyId) -> Result<[u8; 32], WalError>;
}

/// In-memory KMS key ring for tests and single-node development.
/// Zeroizes all stored 256-bit key material on drop.
#[derive(Clone, Debug)]
pub struct InMemoryKmsKeyProvider {
    active: KeyId,
    keys: HashMap<KeyId, [u8; 32]>,
}

impl Drop for InMemoryKmsKeyProvider {
    fn drop(&mut self) {
        for key in self.keys.values_mut() {
            key.zeroize();
        }
    }
}

impl InMemoryKmsKeyProvider {
    /// Creates a new key provider pre-seeded with `active` and its 256-bit key.
    pub fn new(active: KeyId, key: [u8; 32]) -> Self {
        let mut keys = HashMap::new();
        keys.insert(active, key);
        Self { active, keys }
    }

    /// Registers a rotated key and marks it as the active sealing key.
    pub fn rotate_key(&mut self, new_id: KeyId, key: [u8; 32]) {
        self.keys.insert(new_id, key);
        self.active = new_id;
    }
}

impl KmsKeyProvider for InMemoryKmsKeyProvider {
    fn active_key(&self) -> Result<(KeyId, [u8; 32]), WalError> {
        let key = self.get_key(self.active)?;
        Ok((self.active, key))
    }

    fn get_key(&self, key_id: KeyId) -> Result<[u8; 32], WalError> {
        self.keys
            .get(&key_id)
            .copied()
            .ok_or_else(|| WalError::Encryption(format!("unknown KMS key id {}", key_id.0)))
    }
}

/// Hook for sealing and opening snapshot / WAL byte payloads at rest.
pub trait WalCipher: Send + Sync {
    /// Encrypts and authenticates `plaintext`, returning a serialized envelope.
    fn seal(&self, aad: &[u8], nonce: [u8; 12], plaintext: &[u8]) -> Result<Vec<u8>, WalError>;

    /// Verifies authenticity and decrypts an envelope produced by [`WalCipher::seal`].
    fn open(&self, aad: &[u8], envelope: &[u8]) -> Result<Vec<u8>, WalError>;
}

/// Authenticated envelope cipher using ChaCha20 + HMAC-SHA256 (Encrypt-then-MAC).
#[derive(Debug)]
pub struct ChaCha20HmacCipher<K: KmsKeyProvider> {
    kms: K,
}

impl<K: KmsKeyProvider> ChaCha20HmacCipher<K> {
    /// Creates a new [`ChaCha20HmacCipher`] backed by `kms`.
    pub const fn new(kms: K) -> Self {
        Self { kms }
    }

    /// Returns a reference to the underlying key provider.
    pub const fn kms(&self) -> &K {
        &self.kms
    }

    /// Returns a mutable reference to the underlying key provider (e.g., for key rotation).
    pub fn kms_mut(&mut self) -> &mut K {
        &mut self.kms
    }
}

impl<K: KmsKeyProvider> WalCipher for ChaCha20HmacCipher<K> {
    fn seal(&self, aad: &[u8], nonce: [u8; 12], plaintext: &[u8]) -> Result<Vec<u8>, WalError> {
        let (key_id, mut master_key) = self.kms.active_key()?;
        let (mut enc_key, mut mac_key) = derive_subkeys(&master_key);
        master_key.zeroize();

        let mut ciphertext = plaintext.to_vec();
        chacha20_xor(&enc_key, &nonce, 1, &mut ciphertext);
        enc_key.zeroize();

        let mut out = Vec::with_capacity(ENVELOPE_HEADER_LEN + ciphertext.len() + MAC_TAG_LEN);
        out.extend_from_slice(&ENVELOPE_MAGIC);
        out.extend_from_slice(&key_id.0.to_le_bytes());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ciphertext);

        let tag = compute_envelope_mac(&mac_key, aad, &out);
        mac_key.zeroize();
        out.extend_from_slice(&tag);
        Ok(out)
    }

    fn open(&self, aad: &[u8], envelope: &[u8]) -> Result<Vec<u8>, WalError> {
        if envelope.len() < ENVELOPE_HEADER_LEN + MAC_TAG_LEN {
            return Err(WalError::Encryption("encrypted envelope too short".into()));
        }
        if envelope[..4] != ENVELOPE_MAGIC {
            return Err(WalError::Encryption("invalid encrypted envelope magic".into()));
        }
        let key_id = KeyId(u32::from_le_bytes([
            envelope[4],
            envelope[5],
            envelope[6],
            envelope[7],
        ]));
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&envelope[8..20]);

        let mac_offset = envelope.len() - MAC_TAG_LEN;
        let header_and_ct = &envelope[..mac_offset];
        let provided_tag = &envelope[mac_offset..];

        let mut master_key = self.kms.get_key(key_id)?;
        let (mut enc_key, mut mac_key) = derive_subkeys(&master_key);
        master_key.zeroize();
        let expected_tag = compute_envelope_mac(&mac_key, aad, header_and_ct);
        mac_key.zeroize();
        if !ct_eq(&expected_tag, provided_tag) {
            enc_key.zeroize();
            return Err(WalError::Encryption("HMAC authentication tag mismatch".into()));
        }

        let mut plaintext = header_and_ct[ENVELOPE_HEADER_LEN..].to_vec();
        chacha20_xor(&enc_key, &nonce, 1, &mut plaintext);
        enc_key.zeroize();
        Ok(plaintext)
    }
}

/// Derives deterministic encryption and MAC subkeys from a 256-bit KMS master key.
fn derive_subkeys(master: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let enc = hmac_sha256(master, b"poker-wal-enc-v1");
    let mac = hmac_sha256(master, b"poker-wal-mac-v1");
    (enc, mac)
}

fn compute_envelope_mac(mac_key: &[u8; 32], aad: &[u8], header_and_ct: &[u8]) -> [u8; 32] {
    let mut msg = Vec::with_capacity(8 + aad.len() + header_and_ct.len());
    msg.extend_from_slice(&(aad.len() as u64).to_le_bytes());
    msg.extend_from_slice(aad);
    msg.extend_from_slice(header_and_ct);
    hmac_sha256(mac_key, &msg)
}

/// Constant-time 32-byte slice comparison.
fn ct_eq(a: &[u8; 32], b: &[u8]) -> bool {
    if b.len() != 32 {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Returns `true` if `entry` contains sensitive deck-seed or hole-card-bearing material
/// that should be scrubbed once past the active-recovery snapshot window.
pub fn is_sensitive_entry(entry: &WalEntry) -> bool {
    matches!(
        entry.payload,
        WalPayload::CommandWithSeed(EngineCommand::StartHand { .. })
            | WalPayload::SeedCeremonyInputs { .. }
    )
}

/// Scrubs sensitive payloads (such as `StartHand { rng_seed }` and `SeedCeremonyInputs`)
/// from an entry once it is safely superseded by a durable snapshot, overwriting seed bytes
/// and replacing the payload with [`WalPayload::Scrubbed`].
pub fn scrub_entry(entry: &mut WalEntry) -> bool {
    match &mut entry.payload {
        WalPayload::CommandWithSeed(EngineCommand::StartHand { rng_seed, .. }) => {
            rng_seed.fill(0);
            entry.payload = WalPayload::Scrubbed;
            true
        }
        WalPayload::SeedCeremonyInputs { proof, .. } => {
            proof.server_seed.clear();
            for c in &mut proof.contributions {
                if let Some(secret) = c.client_secret.as_mut() {
                    secret.clear();
                }
            }
            entry.payload = WalPayload::Scrubbed;
            true
        }
        _ => false,
    }
}

// ============================================================================
// Pure-Rust ChaCha20 (RFC 8439) + SHA-256 + HMAC-SHA256
// ============================================================================

#[inline]
fn quarter_round(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(16);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(12);

    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(8);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(7);
}

fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    const CONSTANTS: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];
    let mut state = [0u32; 16];
    state[..4].copy_from_slice(&CONSTANTS);
    for i in 0..8 {
        let base = i * 4;
        state[4 + i] = u32::from_le_bytes([key[base], key[base + 1], key[base + 2], key[base + 3]]);
    }
    state[12] = counter;
    for i in 0..3 {
        let base = i * 4;
        state[13 + i] =
            u32::from_le_bytes([nonce[base], nonce[base + 1], nonce[base + 2], nonce[base + 3]]);
    }

    let mut working = state;
    for _ in 0..10 {
        quarter_round(&mut working, 0, 4, 8, 12);
        quarter_round(&mut working, 1, 5, 9, 13);
        quarter_round(&mut working, 2, 6, 10, 14);
        quarter_round(&mut working, 3, 7, 11, 15);
        quarter_round(&mut working, 0, 5, 10, 15);
        quarter_round(&mut working, 1, 6, 11, 12);
        quarter_round(&mut working, 2, 7, 8, 13);
        quarter_round(&mut working, 3, 4, 9, 14);
    }

    let mut out = [0u8; 64];
    for i in 0..16 {
        let word = working[i].wrapping_add(state[i]).to_le_bytes();
        out[i * 4..i * 4 + 4].copy_from_slice(&word);
    }
    out
}

fn chacha20_xor(key: &[u8; 32], nonce: &[u8; 12], initial_counter: u32, data: &mut [u8]) {
    let mut counter = initial_counter;
    for chunk in data.chunks_mut(64) {
        let keystream = chacha20_block(key, counter, nonce);
        for (dst, &ks) in chunk.iter_mut().zip(keystream.iter()) {
            *dst ^= ks;
        }
        counter = counter.wrapping_add(1);
    }
}

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = data.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for block in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (slot, chunk) in w[..16].iter_mut().zip(block.as_chunks::<4>().0) {
            *slot = u32::from_be_bytes(*chunk);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha256(key);
        k_block[..32].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut inner = Vec::with_capacity(64 + data.len());
    for &b in &k_block {
        inner.push(b ^ 0x36);
    }
    inner.extend_from_slice(data);
    let inner_hash = sha256(&inner);

    let mut outer = [0u8; 64 + 32];
    for (i, &b) in k_block.iter().enumerate() {
        outer[i] = b ^ 0x5c;
    }
    outer[64..].copy_from_slice(&inner_hash);
    sha256(&outer)
}
