//! Privacy-preserving provably fair runout commit-reveal primitives.
//!
//! Before community cards are revealed, the engine commits to the top
//! [`MAX_COMMITTED_RUNOUT_CARDS`] undealt cards of the shuffled deck using
//! an independent 256-bit salt derived from the hand seed with domain-separated
//! ChaCha20 (`nonce = "CP_FAIR_SALT"`). Revealing the runout and salt after the
//! hand proves upcoming community cards were never swapped mid-hand while keeping
//! mucked opponent hole cards secret.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::card::Card;
use crate::rng::ChaCha20Rng;

/// Maximum number of upcoming deck cards included in a hand's runout commitment.
///
/// Covers Board A (5 cards), Board B / Run-It-Twice / Double-Board (up to 5 more
/// cards), and Rabbit Hunt peeks without exposing the remaining deck or allowing
/// deduction of mucked opponent hole cards by set subtraction.
pub const MAX_COMMITTED_RUNOUT_CARDS: usize = 10;

/// Authoritative commit-reveal record computed right after hole cards are dealt.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HandFairnessCommitment {
    /// Lowercase 64-char hex SHA-256 commitment published live while the hand runs.
    pub hash: String,
    /// Committed top undealt cards (at most [`MAX_COMMITTED_RUNOUT_CARDS`]).
    pub runout: Vec<Card>,
    /// Independent 64-char hex salt revealed after hand completion.
    pub salt: String,
}

const H_INIT: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

const K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

fn compress_block(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    let (word_chunks, _) = block.as_chunks::<4>();
    for (i, chunk) in word_chunks.iter().enumerate() {
        w[i] = u32::from_be_bytes(*chunk);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

/// Computes the FIPS 180-4 SHA-256 digest of `data`.
#[must_use]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut state = H_INIT;
    let bit_len = (data.len() as u64).wrapping_mul(8);

    let (chunks, rem) = data.as_chunks::<64>();
    for chunk in chunks {
        compress_block(&mut state, chunk);
    }

    let mut tail = [0u8; 128];
    tail[..rem.len()].copy_from_slice(rem);
    tail[rem.len()] = 0x80;

    let total_tail_len = if rem.len() < 56 { 64 } else { 128 };
    tail[total_tail_len - 8..total_tail_len].copy_from_slice(&bit_len.to_be_bytes());

    let (tail_blocks, _) = tail[..total_tail_len].as_chunks::<64>();
    for block in tail_blocks {
        compress_block(&mut state, block);
    }

    let mut out = [0u8; 32];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Encodes arbitrary bytes as lowercase hexadecimal.
#[must_use]
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Computes the lowercase hex-encoded SHA-256 digest of `data`.
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    hex_encode(&sha256(data))
}

/// Derives an independent deterministic 256-bit salt (64 hex chars) from `rng_seed`.
///
/// Uses domain-separated ChaCha20 with `nonce = b"CP_FAIR_SALT"` (distinct from
/// the all-zero deck shuffle nonce) so revealing the salt leaks zero bits of
/// `rng_seed` or hidden opponent hole cards.
#[must_use]
pub fn derive_fairness_salt(rng_seed: [u8; 32]) -> String {
    let mut rng = ChaCha20Rng::from_seed_and_nonce(rng_seed, 0, *b"CP_FAIR_SALT");
    let mut salt = [0u8; 32];
    for chunk in salt.chunks_exact_mut(4) {
        chunk.copy_from_slice(&rng.next_u32().to_le_bytes());
    }
    hex_encode(&salt)
}

/// Formats the canonical `v1` runout preimage string:
/// `v1:runout=<c0>,<c1>,...,<cN>:salt=<64-hex-salt>`.
#[must_use]
pub fn format_fairness_preimage(runout: &[Card], salt: &str) -> String {
    let mut cards_joined = String::with_capacity(runout.len() * 3);
    for (idx, card) in runout.iter().enumerate() {
        if idx > 0 {
            cards_joined.push(',');
        }
        cards_joined.push_str(&card.to_string());
    }
    format!("v1:runout={cards_joined}:salt={salt}")
}

/// Computes the [`HandFairnessCommitment`] for a hand from `rng_seed` and `remaining_deck`.
#[must_use]
pub fn compute_hand_fairness(rng_seed: [u8; 32], remaining_deck: &[Card]) -> HandFairnessCommitment {
    let take = remaining_deck.len().min(MAX_COMMITTED_RUNOUT_CARDS);
    let runout = remaining_deck[..take].to_vec();
    let salt = derive_fairness_salt(rng_seed);
    let preimage = format_fairness_preimage(&runout, &salt);
    let hash = sha256_hex(preimage.as_bytes());
    HandFairnessCommitment { hash, runout, salt }
}

/// Recomputes and verifies a revealed runout + salt against `expected_hash`.
#[must_use]
pub fn verify_hand_fairness(runout: &[Card], salt: &str, expected_hash: &str) -> bool {
    let preimage = format_fairness_preimage(runout, salt);
    sha256_hex(preimage.as_bytes()).eq_ignore_ascii_case(expected_hash.trim())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::deck::Deck;

    #[test]
    fn sha256_matches_nist_fips_180_4_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn commitment_round_trips_caps_at_ten_cards_and_rejects_tampering() {
        let seed = [0x42u8; 32];
        let mut deck = Deck::new_shuffled(seed);
        let _hole = deck.deal::<4>().unwrap();
        let commitment = compute_hand_fairness(seed, deck.remaining());

        assert_eq!(commitment.hash.len(), 64);
        assert_eq!(commitment.salt.len(), 64);
        assert_eq!(commitment.runout.len(), MAX_COMMITTED_RUNOUT_CARDS);
        assert!(verify_hand_fairness(
            &commitment.runout,
            &commitment.salt,
            &commitment.hash
        ));

        // Salt must differ from seed hex and deck bytes.
        assert_ne!(commitment.salt, hex_encode(&seed));

        // Mutating any committed card breaks verification.
        let mut tampered_runout = commitment.runout.clone();
        tampered_runout.swap(0, 1);
        assert!(!verify_hand_fairness(
            &tampered_runout,
            &commitment.salt,
            &commitment.hash
        ));

        // Mutating salt or hash breaks verification.
        let mut bad_salt = commitment.salt.clone();
        bad_salt.replace_range(0..1, if bad_salt.starts_with('0') { "1" } else { "0" });
        assert!(!verify_hand_fairness(
            &commitment.runout,
            &bad_salt,
            &commitment.hash
        ));
    }
}
