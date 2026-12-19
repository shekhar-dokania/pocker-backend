//! Privacy-preserving provably fair runout and seed commit-reveal primitives.
//!
//! Before community cards are revealed, the engine commits to the top
//! [`MAX_COMMITTED_RUNOUT_CARDS`] undealt cards of the shuffled deck using
//! an independent 256-bit salt derived from the hand seed with domain-separated
//! ChaCha20 (`nonce = "CP_FAIR_SALT"`). Revealing the runout and salt after the
//! hand proves upcoming community cards were never swapped mid-hand while keeping
//! mucked opponent hole cards secret.
//!
//! Cryptographic SHA-256 hashing is injected by the caller (e.g. `poker-server`
//! via `ring::digest::SHA256`) so `poker-eval` remains `no_std` and dependency-free.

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

/// Domain separation prefix mixed into multi-party hand seed derivation.
pub const SEED_DOMAIN_TAG: &[u8] = b"CP_SEED_V1";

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

/// Decodes a 64-character hex string (case-insensitive, surrounding whitespace trimmed)
/// into 32 raw bytes.
#[must_use]
pub fn hex_decode_32(hex: &str) -> Option<[u8; 32]> {
    let trimmed = hex.trim();
    if trimmed.len() != 64 {
        return None;
    }
    let bytes = trimmed.as_bytes();
    let mut out = [0u8; 32];
    for (idx, chunk) in bytes.as_chunks::<2>().0.iter().enumerate() {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        out[idx] = (hi << 4) | lo;
    }
    Some(out)
}

#[inline]
const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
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
    for chunk in salt.as_chunks_mut::<4>().0 {
        chunk.copy_from_slice(&rng.next_u32().to_le_bytes());
    }
    hex_encode(&salt)
}

/// Extracts the committed top runout slice (capped at [`MAX_COMMITTED_RUNOUT_CARDS`]).
#[must_use]
pub fn extract_fairness_runout(remaining_deck: &[Card]) -> Vec<Card> {
    let take = remaining_deck.len().min(MAX_COMMITTED_RUNOUT_CARDS);
    remaining_deck[..take].to_vec()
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

/// Computes the [`HandFairnessCommitment`] using the caller-provided SHA-256 function.
#[must_use]
pub fn compute_hand_fairness_with<F>(
    rng_seed: [u8; 32],
    remaining_deck: &[Card],
    sha256_fn: F,
) -> HandFairnessCommitment
where
    F: FnOnce(&[u8]) -> [u8; 32],
{
    let runout = extract_fairness_runout(remaining_deck);
    let salt = derive_fairness_salt(rng_seed);
    let preimage = format_fairness_preimage(&runout, &salt);
    let hash = hex_encode(&sha256_fn(preimage.as_bytes()));
    HandFairnessCommitment { hash, runout, salt }
}

/// Recomputes and verifies a revealed runout + salt against `expected_hash`
/// using the caller-provided SHA-256 function.
#[must_use]
pub fn verify_hand_fairness_with<F>(
    runout: &[Card],
    salt: &str,
    expected_hash: &str,
    sha256_fn: F,
) -> bool
where
    F: FnOnce(&[u8]) -> [u8; 32],
{
    let preimage = format_fairness_preimage(runout, salt);
    hex_encode(&sha256_fn(preimage.as_bytes())).eq_ignore_ascii_case(expected_hash.trim())
}

/// Builds the canonical preimage for multi-party seed mixing:
/// `"CP_SEED_V1" || server_seed || client_secret_1 || ... || client_secret_n`.
///
/// Callers must pass `sorted_client_secrets` already ordered ascending by seat index.
#[must_use]
pub fn build_final_seed_preimage(
    server_seed: [u8; 32],
    sorted_client_secrets: &[[u8; 32]],
) -> Vec<u8> {
    let mut out =
        Vec::with_capacity(SEED_DOMAIN_TAG.len() + 32 + sorted_client_secrets.len() * 32);
    out.extend_from_slice(SEED_DOMAIN_TAG);
    out.extend_from_slice(&server_seed);
    for secret in sorted_client_secrets {
        out.extend_from_slice(secret);
    }
    out
}

/// Derives the final deterministic 32-byte hand seed from `server_seed` and
/// seat-sorted `sorted_client_secrets` using the caller-provided SHA-256 function.
#[must_use]
pub fn compute_final_seed_with<F>(
    server_seed: [u8; 32],
    sorted_client_secrets: &[[u8; 32]],
    sha256_fn: F,
) -> [u8; 32]
where
    F: FnOnce(&[u8]) -> [u8; 32],
{
    let preimage = build_final_seed_preimage(server_seed, sorted_client_secrets);
    sha256_fn(&preimage)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::deck::Deck;

    // Simple domain-free deterministic 256-bit mixer strictly for unit-testing closure plumbing
    // without embedding SHA-256 inside `poker-eval`.
    fn test_digest(data: &[u8]) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, &b) in data.iter().enumerate() {
            let slot = i % 32;
            out[slot] = out[slot].wrapping_add(b).rotate_left(((i % 7) + 1) as u32);
        }
        out
    }

    #[test]
    fn hex_decode_32_round_trips_and_rejects_bad_inputs() {
        let raw: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(9).wrapping_add(3));
        let encoded = hex_encode(&raw);
        assert_eq!(hex_decode_32(&encoded), Some(raw));
        assert_eq!(
            hex_decode_32(&format!("  {} \n", encoded.to_ascii_uppercase())),
            Some(raw)
        );
        assert_eq!(hex_decode_32(&encoded[..62]), None);
        assert_eq!(hex_decode_32(&format!("zz{}", &encoded[2..])), None);
    }

    #[test]
    fn final_seed_preimage_layout_matches_spec() {
        let server_seed = [0xAAu8; 32];
        let s1 = [0x11u8; 32];
        let s2 = [0x22u8; 32];
        let preimage = build_final_seed_preimage(server_seed, &[s1, s2]);
        assert_eq!(preimage.len(), 10 + 32 + 32 + 32);
        assert_eq!(&preimage[..10], b"CP_SEED_V1");
        assert_eq!(&preimage[10..42], &server_seed);
        assert_eq!(&preimage[42..74], &s1);
        assert_eq!(&preimage[74..106], &s2);
        assert_eq!(
            compute_final_seed_with(server_seed, &[s1, s2], test_digest),
            test_digest(&preimage)
        );
    }

    #[test]
    fn commitment_round_trips_caps_at_ten_cards_and_rejects_tampering() {
        let seed = [0x42u8; 32];
        let mut deck = Deck::new_shuffled(seed);
        let _hole = deck.deal::<4>().unwrap();
        let commitment = compute_hand_fairness_with(seed, deck.remaining(), test_digest);

        assert_eq!(commitment.hash.len(), 64);
        assert_eq!(commitment.salt.len(), 64);
        assert_eq!(commitment.runout.len(), MAX_COMMITTED_RUNOUT_CARDS);
        assert!(verify_hand_fairness_with(
            &commitment.runout,
            &commitment.salt,
            &commitment.hash,
            test_digest
        ));

        // Salt must differ from seed hex.
        assert_ne!(commitment.salt, hex_encode(&seed));

        // Mutating any committed card breaks verification.
        let mut tampered_runout = commitment.runout.clone();
        tampered_runout.swap(0, 1);
        assert!(!verify_hand_fairness_with(
            &tampered_runout,
            &commitment.salt,
            &commitment.hash,
            test_digest
        ));

        // Mutating salt breaks verification.
        let mut bad_salt = commitment.salt.clone();
        bad_salt.replace_range(0..1, if bad_salt.starts_with('0') { "1" } else { "0" });
        assert!(!verify_hand_fairness_with(
            &commitment.runout,
            &bad_salt,
            &commitment.hash,
            test_digest
        ));
    }
}
