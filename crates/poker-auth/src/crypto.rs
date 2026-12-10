//! Pure-Rust cryptographic primitives: SHA-256, HMAC-SHA256, Base64url, constant-time equality,
//! and safe OS-seeded randomness with zero external dependencies and zero `unsafe`.

use std::collections::hash_map::RandomState;
use std::fs::File;
use std::hash::{BuildHasher, Hasher};
use std::io::Read;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// SHA-256 initial hash values (first 32 bits of fractional parts of square roots of first 8 primes).
const H_INIT: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// SHA-256 round constants (first 32 bits of fractional parts of cube roots of first 64 primes).
const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// Computes the FIPS 180-4 SHA-256 digest of `data`.
#[must_use]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut state = H_INIT;
    let bit_len = (data.len() as u64).wrapping_mul(8);

    // Process full 64-byte chunks directly, then pad the final block(s).
    let (chunks, rem) = data.as_chunks::<64>();
    for chunk in chunks {
        compress_block(&mut state, chunk);
    }

    let mut tail = [0u8; 128];
    tail[..rem.len()].copy_from_slice(rem);
    tail[rem.len()] = 0x80;

    let total_tail_len = if rem.len() < 56 { 64 } else { 128 };
    tail[total_tail_len - 8..total_tail_len].copy_from_slice(&bit_len.to_be_bytes());

    compress_block(&mut state, &tail[..64]);
    if total_tail_len == 128 {
        compress_block(&mut state, &tail[64..128]);
    }

    let mut out = [0u8; 32];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn compress_block(state: &mut [u32; 8], block: &[u8]) {
    let mut w = [0u32; 64];
    for (i, word) in w.iter_mut().take(16).enumerate() {
        let base = i * 4;
        *word = u32::from_be_bytes([
            block[base],
            block[base + 1],
            block[base + 2],
            block[base + 3],
        ]);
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

/// Computes RFC 2104 HMAC-SHA256 over `data` with `key`.
#[must_use]
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK_LEN: usize = 64;
    let mut k_pad = [0u8; BLOCK_LEN];
    if key.len() > BLOCK_LEN {
        let digest = sha256(key);
        k_pad[..32].copy_from_slice(&digest);
    } else {
        k_pad[..key.len()].copy_from_slice(key);
    }

    let mut inner_input = Vec::with_capacity(BLOCK_LEN + data.len());
    for byte in k_pad {
        inner_input.push(byte ^ 0x36);
    }
    inner_input.extend_from_slice(data);
    let inner_hash = sha256(&inner_input);

    let mut outer_input = [0u8; BLOCK_LEN + 32];
    for (i, byte) in k_pad.iter().enumerate() {
        outer_input[i] = byte ^ 0x5c;
    }
    outer_input[BLOCK_LEN..].copy_from_slice(&inner_hash);
    sha256(&outer_input)
}

/// Constant-time comparison of two byte slices to avoid timing side-channels.
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

const B64URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Encodes bytes as unpadded Base64url (RFC 4648 §5).
#[must_use]
pub fn base64url_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    let (chunks, rem) = input.as_chunks::<3>();
    for chunk in chunks {
        let n = ((chunk[0] as u32) << 16) | ((chunk[1] as u32) << 8) | (chunk[2] as u32);
        out.push(B64URL_ALPHABET[((n >> 18) & 0x3f) as usize] as char);
        out.push(B64URL_ALPHABET[((n >> 12) & 0x3f) as usize] as char);
        out.push(B64URL_ALPHABET[((n >> 6) & 0x3f) as usize] as char);
        out.push(B64URL_ALPHABET[(n & 0x3f) as usize] as char);
    }
    match rem.len() {
        1 => {
            let n = (rem[0] as u32) << 16;
            out.push(B64URL_ALPHABET[((n >> 18) & 0x3f) as usize] as char);
            out.push(B64URL_ALPHABET[((n >> 12) & 0x3f) as usize] as char);
        }
        2 => {
            let n = ((rem[0] as u32) << 16) | ((rem[1] as u32) << 8);
            out.push(B64URL_ALPHABET[((n >> 18) & 0x3f) as usize] as char);
            out.push(B64URL_ALPHABET[((n >> 12) & 0x3f) as usize] as char);
            out.push(B64URL_ALPHABET[((n >> 6) & 0x3f) as usize] as char);
        }
        _ => {}
    }
    out
}

/// Decodes unpadded Base64url (RFC 4648 §5), rejecting padding or invalid trailing bits.
pub fn base64url_decode(input: &str) -> Result<Vec<u8>, &'static str> {
    let bytes = input.as_bytes();
    if bytes.len() % 4 == 1 {
        return Err("invalid base64url length");
    }

    let mut out = Vec::with_capacity((bytes.len() * 3) / 4);
    let (chunks, rem) = bytes.as_chunks::<4>();
    for chunk in chunks {
        let v0 = decode_b64_char(chunk[0])?;
        let v1 = decode_b64_char(chunk[1])?;
        let v2 = decode_b64_char(chunk[2])?;
        let v3 = decode_b64_char(chunk[3])?;
        let n = ((v0 as u32) << 18) | ((v1 as u32) << 12) | ((v2 as u32) << 6) | (v3 as u32);
        out.push(((n >> 16) & 0xff) as u8);
        out.push(((n >> 8) & 0xff) as u8);
        out.push((n & 0xff) as u8);
    }

    match rem.len() {
        0 => {}
        2 => {
            let v0 = decode_b64_char(rem[0])?;
            let v1 = decode_b64_char(rem[1])?;
            if (v1 & 0x0f) != 0 {
                return Err("non-canonical trailing base64url bits");
            }
            let n = ((v0 as u32) << 18) | ((v1 as u32) << 12);
            out.push(((n >> 16) & 0xff) as u8);
        }
        3 => {
            let v0 = decode_b64_char(rem[0])?;
            let v1 = decode_b64_char(rem[1])?;
            let v2 = decode_b64_char(rem[2])?;
            if (v2 & 0x03) != 0 {
                return Err("non-canonical trailing base64url bits");
            }
            let n = ((v0 as u32) << 18) | ((v1 as u32) << 12) | ((v2 as u32) << 6);
            out.push(((n >> 16) & 0xff) as u8);
            out.push(((n >> 8) & 0xff) as u8);
        }
        _ => return Err("invalid base64url remainder"),
    }

    Ok(out)
}

fn decode_b64_char(b: u8) -> Result<u8, &'static str> {
    match b {
        b'A'..=b'Z' => Ok(b - b'A'),
        b'a'..=b'z' => Ok(b - b'a' + 26),
        b'0'..=b'9' => Ok(b - b'0' + 52),
        b'-' => Ok(62),
        b'_' => Ok(63),
        _ => Err("invalid base64url character"),
    }
}

/// Encodes raw bytes as lowercase hexadecimal.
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

static FALLBACK_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Fills `buf` with cryptographically strong random bytes from `/dev/urandom`,
/// mixing with a SHA-256 entropy fallback if the device file is unavailable.
pub fn fill_random_bytes(buf: &mut [u8]) {
    if let Ok(mut file) = File::open("/dev/urandom") {
        if file.read_exact(buf).is_ok() {
            return;
        }
    }

    let mut offset = 0usize;
    while offset < buf.len() {
        let mut seed = Vec::with_capacity(32);
        let rs = RandomState::new();
        let mut hasher = rs.build_hasher();
        hasher.write_u64(FALLBACK_COUNTER.fetch_add(1, Ordering::Relaxed));
        seed.extend_from_slice(&hasher.finish().to_le_bytes());
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0u128, |d| d.as_nanos());
        seed.extend_from_slice(&nanos.to_le_bytes());
        let digest = sha256(&seed);
        let take = (buf.len() - offset).min(32);
        buf[offset..offset + take].copy_from_slice(&digest[..take]);
        offset += take;
    }
}

/// Generates a URL-safe opaque random token of `num_bytes` bytes of entropy.
#[must_use]
pub fn generate_opaque_token(num_bytes: usize) -> String {
    let mut raw = vec![0u8; num_bytes];
    fill_random_bytes(&mut raw);
    base64url_encode(&raw)
}

/// Generates a 6-digit numeric OTP code using OS randomness.
#[must_use]
pub fn generate_numeric_otp(digits: usize) -> String {
    let mut bytes = vec![0u8; digits * 2];
    fill_random_bytes(&mut bytes);
    let mut code = String::with_capacity(digits);
    let mut idx = 0usize;
    while code.len() < digits {
        if idx >= bytes.len() {
            fill_random_bytes(&mut bytes);
            idx = 0;
        }
        let b = bytes[idx];
        idx += 1;
        // Rejection sampling to avoid modulo bias (250 is a multiple of 10).
        if b < 250 {
            let digit = (b % 10) + b'0';
            code.push(digit as char);
        }
    }
    code
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_nist_vectors() {
        assert_eq!(
            hex_encode(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex_encode(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex_encode(&sha256(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn hmac_sha256_rfc4231_vectors() {
        // Test Case 1
        let key1 = [0x0bu8; 20];
        let data1 = b"Hi There";
        assert_eq!(
            hex_encode(&hmac_sha256(&key1, data1)),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );

        // Test Case 2 (Jefe)
        assert_eq!(
            hex_encode(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );

        // Test Case 6 (long key > 64 bytes)
        let key6 = [0xaau8; 131];
        let data6 = b"Test Using Larger Than Block-Size Key - Hash Key First";
        assert_eq!(
            hex_encode(&hmac_sha256(&key6, data6)),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn base64url_round_trip_and_strictness() {
        for len in 0..=12 {
            let input: Vec<u8> = (0..len).map(|i| (i * 37 + 11) as u8).collect();
            let enc = base64url_encode(&input);
            let dec = base64url_decode(&enc).expect("decode valid");
            assert_eq!(dec, input);
        }
        assert!(base64url_decode("abc=").is_err());
        assert!(base64url_decode("a").is_err());
        assert!(base64url_decode("AB").is_err()); // non-zero trailing bits
    }

    #[test]
    fn constant_time_equality_works() {
        assert!(constant_time_eq(b"secret", b"secret"));
        assert!(!constant_time_eq(b"secret", b"secreT"));
        assert!(!constant_time_eq(b"secret", b"short"));
    }
}
