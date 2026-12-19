//! Deterministic RFC 8439 ChaCha20 PRNG for reproducible deck shuffling.

/// Deterministic ChaCha20 pseudo-random number generator seeded with 256 bits.
///
/// Zero external dependencies and `no_std` compatible so deck shuffling is
/// identically reproducible across all platforms and replays.
#[derive(Clone, Debug)]
pub struct ChaCha20Rng {
    key: [u32; 8],
    counter: u32,
    nonce: [u32; 3],
    buffer: [u32; 16],
    buf_idx: usize,
}

impl ChaCha20Rng {
    /// Initialize from a 256-bit seed with counter = 0 and an all-zero 96-bit nonce.
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self::from_seed_and_nonce(seed, 0, [0u8; 12])
    }

    /// Initialize from a 256-bit key, initial 32-bit block counter, and 96-bit RFC 8439 nonce.
    pub fn from_seed_and_nonce(seed: [u8; 32], counter: u32, nonce: [u8; 12]) -> Self {
        let mut key = [0u32; 8];
        let (key_chunks, _) = seed.as_chunks::<4>();
        for (i, chunk) in key_chunks.iter().enumerate() {
            key[i] = u32::from_le_bytes(*chunk);
        }
        let mut nonce_words = [0u32; 3];
        let (nonce_chunks, _) = nonce.as_chunks::<4>();
        for (i, chunk) in nonce_chunks.iter().enumerate() {
            nonce_words[i] = u32::from_le_bytes(*chunk);
        }
        Self {
            key,
            counter,
            nonce: nonce_words,
            buffer: [0u32; 16],
            buf_idx: 16,
        }
    }

    /// Produce the next uniformly distributed `u32`.
    #[inline]
    pub fn next_u32(&mut self) -> u32 {
        if self.buf_idx >= 16 {
            self.refill();
        }
        let val = self.buffer[self.buf_idx];
        self.buf_idx += 1;
        val
    }

    /// Uniformly sample an integer in `0..bound` without modulo bias.
    #[inline]
    pub fn gen_range_u32(&mut self, bound: u32) -> u32 {
        debug_assert!(bound > 0);
        // Rejection sampling (exact unbiased Lemire/threshold method).
        let threshold = bound.wrapping_neg() % bound;
        loop {
            let x = self.next_u32();
            let m = (x as u64) * (bound as u64);
            let low = m as u32;
            if low >= threshold {
                return (m >> 32) as u32;
            }
        }
    }

    fn refill(&mut self) {
        // RFC 8439 constants "expand 32-byte k"
        let mut state = [
            0x6170_7865,
            0x3320_646e,
            0x7962_2d32,
            0x6b20_6574,
            self.key[0],
            self.key[1],
            self.key[2],
            self.key[3],
            self.key[4],
            self.key[5],
            self.key[6],
            self.key[7],
            self.counter,
            self.nonce[0],
            self.nonce[1],
            self.nonce[2],
        ];
        let initial = state;

        for _ in 0..10 {
            // Column rounds
            quarter_round(&mut state, 0, 4, 8, 12);
            quarter_round(&mut state, 1, 5, 9, 13);
            quarter_round(&mut state, 2, 6, 10, 14);
            quarter_round(&mut state, 3, 7, 11, 15);
            // Diagonal rounds
            quarter_round(&mut state, 0, 5, 10, 15);
            quarter_round(&mut state, 1, 6, 11, 12);
            quarter_round(&mut state, 2, 7, 8, 13);
            quarter_round(&mut state, 3, 4, 9, 14);
        }

        for i in 0..16 {
            self.buffer[i] = state[i].wrapping_add(initial[i]);
        }
        self.counter = self.counter.wrapping_add(1);
        self.buf_idx = 0;
    }
}

#[inline(always)]
fn quarter_round(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(16);

    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(12);

    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(8);

    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(7);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc8439_section_2_1_1_quarter_round_vector() {
        let mut full = [0u32; 16];
        full[..4].copy_from_slice(&[0x1111_1111u32, 0x0102_0304, 0x9b8d_6f43, 0x0123_4567]);
        quarter_round(&mut full, 0, 1, 2, 3);
        assert_eq!(
            &full[..4],
            &[0xea2a_92f4, 0xcb1c_f8ce, 0x4581_472e, 0x5881_c4bb]
        );
    }

    #[test]
    fn rfc8439_section_2_3_2_block_function_vector() {
        let mut key = [0u8; 32];
        for (i, b) in key.iter_mut().enumerate() {
            *b = i as u8;
        }
        let nonce: [u8; 12] = [
            0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00,
        ];
        let mut rng = ChaCha20Rng::from_seed_and_nonce(key, 1, nonce);
        let mut out_words = [0u32; 16];
        for w in &mut out_words {
            *w = rng.next_u32();
        }
        assert_eq!(
            out_words,
            [
                0xe4e7_f110,
                0x1559_3bd1,
                0x1fdd_0f50,
                0xc471_20a3,
                0xc7f4_d1c7,
                0x0368_c033,
                0x9aaa_2204,
                0x4e6c_d4c3,
                0x4664_82d2,
                0x09aa_9f07,
                0x05d7_c214,
                0xa202_8bd9,
                0xd19c_12b5,
                0xb94e_16de,
                0xe883_d0cb,
                0x4e3c_50a2,
            ]
        );
    }

    #[test]
    fn rfc8439_counter_increments_across_blocks_and_from_seed_matches_zero_nonce() {
        let mut key = [0u8; 32];
        for (i, b) in key.iter_mut().enumerate() {
            *b = i as u8;
        }
        let nonce: [u8; 12] = [
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00,
        ];
        // Verify consecutive block stream matches single-block counter=1 and counter=2 outputs.
        let mut stream = ChaCha20Rng::from_seed_and_nonce(key, 1, nonce);
        let mut block1 = ChaCha20Rng::from_seed_and_nonce(key, 1, nonce);
        let mut block2 = ChaCha20Rng::from_seed_and_nonce(key, 2, nonce);
        for _ in 0..16 {
            assert_eq!(stream.next_u32(), block1.next_u32());
        }
        for _ in 0..16 {
            assert_eq!(stream.next_u32(), block2.next_u32());
        }

        // Verify RFC 8439 Section 2.4.2 keystream bytes (counter=1 & counter=2).
        let mut s242 = ChaCha20Rng::from_seed_and_nonce(key, 1, nonce);
        let mut bytes = [0u8; 128];
        for chunk in bytes.as_chunks_mut::<4>().0 {
            chunk.copy_from_slice(&s242.next_u32().to_le_bytes());
        }
        assert_eq!(
            &bytes[..16],
            &[
                0x22, 0x4f, 0x51, 0xf3, 0x40, 0x1b, 0xd9, 0xe1, 0x2f, 0xde, 0x27, 0x6f, 0xb8,
                0x63, 0x1d, 0xed,
            ]
        );
        assert_eq!(
            &bytes[64..80],
            &[
                0x69, 0xa6, 0x74, 0x9f, 0x3f, 0x63, 0x0f, 0x41, 0x22, 0xca, 0xfe, 0x28, 0xec,
                0x4d, 0xc4, 0x7e,
            ]
        );

        // Verify RFC 8439 ChaCha20 with zero key, counter=0, zero nonce via from_seed([0; 32]).
        let mut zero_rng = ChaCha20Rng::from_seed([0u8; 32]);
        let mut zero_block = [0u8; 64];
        for chunk in zero_block.as_chunks_mut::<4>().0 {
            chunk.copy_from_slice(&zero_rng.next_u32().to_le_bytes());
        }
        assert_eq!(
            zero_block,
            [
                0x76, 0xb8, 0xe0, 0xad, 0xa0, 0xf1, 0x3d, 0x90, 0x40, 0x5d, 0x6a, 0xe5, 0x53,
                0x86, 0xbd, 0x28, 0xbd, 0xd2, 0x19, 0xb8, 0xa0, 0x8d, 0xed, 0x1a, 0xa8, 0x36,
                0xef, 0xcc, 0x8b, 0x77, 0x0d, 0xc7, 0xda, 0x41, 0x59, 0x7c, 0x51, 0x57, 0x48,
                0x8d, 0x77, 0x24, 0xe0, 0x3f, 0xb8, 0xd8, 0x4a, 0x37, 0x6a, 0x43, 0xb8, 0xf4,
                0x15, 0x18, 0xa1, 0x1c, 0xc3, 0x87, 0xb6, 0x69, 0xb2, 0xee, 0x65, 0x86,
            ]
        );

        let mut zero_a = ChaCha20Rng::from_seed([0u8; 32]);
        let mut zero_b = ChaCha20Rng::from_seed_and_nonce([0u8; 32], 0, [0u8; 12]);
        for _ in 0..32 {
            assert_eq!(zero_a.next_u32(), zero_b.next_u32());
        }
    }
}
