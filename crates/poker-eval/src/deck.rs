//! Fixed-size 52-card deck shuffled deterministically via ChaCha20.

use crate::card::Card;
use crate::rng::ChaCha20Rng;

/// Stack-allocated 52-card deck with cursor tracking dealt cards.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Deck {
    cards: [Card; 52],
    cursor: u8,
}

impl Deck {
    /// Construct an ordered, unshuffled 52-card deck (`2c..As`).
    pub fn unshuffled() -> Self {
        let mut cards = [Card(0); 52];
        let mut i = 0u8;
        while i < 52 {
            cards[i as usize] = Card(i);
            i += 1;
        }
        Self { cards, cursor: 0 }
    }

    /// Construct and Fisher-Yates shuffle a 52-card deck from an injected 256-bit seed.
    pub fn new_shuffled(seed: [u8; 32]) -> Self {
        let mut deck = Self::unshuffled();
        let mut rng = ChaCha20Rng::from_seed(seed);
        for i in (1..52).rev() {
            let j = rng.gen_range_u32((i + 1) as u32) as usize;
            deck.cards.swap(i, j);
        }
        deck
    }

    /// Deal one card from the top of the deck, returning `None` if exhausted.
    #[inline]
    pub fn deal_one(&mut self) -> Option<Card> {
        if self.cursor < 52 {
            let card = self.cards[self.cursor as usize];
            self.cursor += 1;
            Some(card)
        } else {
            None
        }
    }

    /// Deal `N` cards atomically; returns `None` without advancing cursor if fewer than `N` remain.
    #[inline]
    pub fn deal<const N: usize>(&mut self) -> Option<[Card; N]> {
        if (self.cursor as usize) + N > 52 {
            return None;
        }
        let mut out = [Card(0); N];
        let start = self.cursor as usize;
        out.copy_from_slice(&self.cards[start..start + N]);
        self.cursor += N as u8;
        Some(out)
    }

    /// Number of undealt cards left in the deck.
    #[inline]
    pub const fn remaining_len(&self) -> usize {
        (52 - self.cursor) as usize
    }

    /// Slice of undealt cards (for deterministic Rabbit Hunt peeks or inspection).
    #[inline]
    pub fn remaining(&self) -> &[Card] {
        &self.cards[self.cursor as usize..]
    }
}
