//! Deterministic RFC 8439 ChaCha20 PRNG for reproducible deck shuffling.

/// Deterministic ChaCha20 pseudo-random number generator seeded with 256 bits.
///
/// Zero external dependencies and `no_std` compatible so deck shuffling is
/// identically reproducible across all platforms and replays.
#[derive(Clone, Debug)]
pub struct ChaCha20Rng {
    key: [u32; 8],
    counter: u32,
    buffer: [u32; 16],
    buf_idx: usize,
}

impl ChaCha20Rng {
    /// Initialize from a 256-bit seed.
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let mut key = [0u32; 8];
        let (chunks, _) = seed.as_chunks::<4>();
        for (i, chunk) in chunks.iter().enumerate() {
            key[i] = u32::from_le_bytes(*chunk);
        }
        Self {
            key,
            counter: 0,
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
            0,
            0,
            0,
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
