//! Zero-allocation 5-card, 7-card NLH, 60-combo PLO4, and 100-combo PLO5 hand evaluators + pot-limit bet math.

use core::fmt;

use crate::card::{Card, EvalError, Rank, Suit};

/// Standard poker hand categories, ordered weakest (`0`) to strongest (`8`).
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
#[repr(u8)]
pub enum HandCategory {
    /// No pair or better (`High Card`).
    HighCard = 0,
    /// Two cards of matching rank.
    OnePair = 1,
    /// Two distinct pairs.
    TwoPair = 2,
    /// Three cards of matching rank.
    ThreeOfAKind = 3,
    /// Five sequential ranks (including `A-2-3-4-5` wheel).
    Straight = 4,
    /// Five cards of the same suit.
    Flush = 5,
    /// Three of a kind plus a pair.
    FullHouse = 6,
    /// Four cards of matching rank.
    FourOfAKind = 7,
    /// Five sequential cards of the same suit (including Royal Flush).
    StraightFlush = 8,
}

impl HandCategory {
    #[inline]
    const fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::HighCard,
            1 => Self::OnePair,
            2 => Self::TwoPair,
            3 => Self::ThreeOfAKind,
            4 => Self::Straight,
            5 => Self::Flush,
            6 => Self::FullHouse,
            7 => Self::FourOfAKind,
            _ => Self::StraightFlush,
        }
    }
}

/// Monotonic 32-bit hand strength score (`a > b` means `a` strictly beats `b`).
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct HandRank(pub u32);

impl HandRank {
    /// Extract the `HandCategory` from this score.
    #[inline]
    pub const fn category(self) -> HandCategory {
        HandCategory::from_u8((self.0 >> 20) as u8)
    }

    /// Return a `Copy` human-readable description suitable for Visual Replayer overlays.
    pub fn description(self) -> HandDescription {
        let cat = self.category();
        let payload = self.0 & ((1 << 20) - 1);
        match cat {
            HandCategory::StraightFlush => HandDescription::StraightFlush {
                high: Rank::from_u8((payload as u8).saturating_sub(1)).unwrap_or(Rank::Five),
            },
            HandCategory::FourOfAKind => HandDescription::FourOfAKind {
                quads: Rank::from_u8(((payload >> 4) & 0xF) as u8).unwrap_or(Rank::Two),
            },
            HandCategory::FullHouse => HandDescription::FullHouse {
                trips: Rank::from_u8(((payload >> 4) & 0xF) as u8).unwrap_or(Rank::Two),
                pair: Rank::from_u8((payload & 0xF) as u8).unwrap_or(Rank::Two),
            },
            HandCategory::Flush => HandDescription::Flush {
                high: Rank::from_u8(highest_bit(payload as u16)).unwrap_or(Rank::Two),
            },
            HandCategory::Straight => HandDescription::Straight {
                high: Rank::from_u8((payload as u8).saturating_sub(1)).unwrap_or(Rank::Five),
            },
            HandCategory::ThreeOfAKind => HandDescription::ThreeOfAKind {
                trips: Rank::from_u8(((payload >> 13) & 0xF) as u8).unwrap_or(Rank::Two),
            },
            HandCategory::TwoPair => {
                let pair_mask = ((payload >> 4) & 0x1FFF) as u16;
                let high = highest_bit(pair_mask);
                let low = pair_mask.trailing_zeros() as u8;
                HandDescription::TwoPair {
                    high: Rank::from_u8(high).unwrap_or(Rank::Two),
                    low: Rank::from_u8(low).unwrap_or(Rank::Two),
                }
            }
            HandCategory::OnePair => HandDescription::OnePair {
                pair: Rank::from_u8(((payload >> 13) & 0xF) as u8).unwrap_or(Rank::Two),
            },
            HandCategory::HighCard => HandDescription::HighCard {
                high: Rank::from_u8(highest_bit(payload as u16)).unwrap_or(Rank::Two),
            },
        }
    }
}

/// Zero-allocation human-readable hand description for UI/Replayer rendering.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum HandDescription {
    /// e.g. `"Royal Flush"` or `"Straight Flush, Nine high"`.
    StraightFlush {
        /// Highest card of the straight flush.
        high: Rank,
    },
    /// e.g. `"Four of a Kind, Aces"`.
    FourOfAKind {
        /// Rank of the four of a kind.
        quads: Rank,
    },
    /// e.g. `"Full House, Aces full of Tens"`.
    FullHouse {
        /// Rank of the three of a kind.
        trips: Rank,
        /// Rank of the pair.
        pair: Rank,
    },
    /// e.g. `"Flush, Ace high"`.
    Flush {
        /// Highest card of the flush.
        high: Rank,
    },
    /// e.g. `"Straight, Queen high"`.
    Straight {
        /// Highest card of the straight.
        high: Rank,
    },
    /// e.g. `"Three of a Kind, Kings"`.
    ThreeOfAKind {
        /// Rank of the trips.
        trips: Rank,
    },
    /// e.g. `"Two Pair, Aces and Kings"`.
    TwoPair {
        /// Higher pair rank.
        high: Rank,
        /// Lower pair rank.
        low: Rank,
    },
    /// e.g. `"One Pair, Queens"`.
    OnePair {
        /// Pair rank.
        pair: Rank,
    },
    /// e.g. `"High Card, Ace"`.
    HighCard {
        /// Highest card rank.
        high: Rank,
    },
}

impl fmt::Display for HandDescription {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::StraightFlush { high: Rank::Ace } => write!(f, "Royal Flush"),
            Self::StraightFlush { high } => write!(f, "Straight Flush, {} high", high.singular_name()),
            Self::FourOfAKind { quads } => write!(f, "Four of a Kind, {}", quads.plural_name()),
            Self::FullHouse { trips, pair } => {
                write!(f, "Full House, {} full of {}", trips.plural_name(), pair.plural_name())
            }
            Self::Flush { high } => write!(f, "Flush, {} high", high.singular_name()),
            Self::Straight { high } => write!(f, "Straight, {} high", high.singular_name()),
            Self::ThreeOfAKind { trips } => write!(f, "Three of a Kind, {}", trips.plural_name()),
            Self::TwoPair { high, low } => {
                write!(f, "Two Pair, {} and {}", high.plural_name(), low.plural_name())
            }
            Self::OnePair { pair } => write!(f, "One Pair, {}", pair.plural_name()),
            Self::HighCard { high } => write!(f, "High Card, {}", high.singular_name()),
        }
    }
}

/// Complete hand evaluation result containing comparable rank, category, and exact best 5 cards.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct EvaluatedHand {
    /// Monotonic comparable hand rank.
    pub rank: HandRank,
    /// Exact 5 cards forming the winning/best hand (for Visual Replayer highlighting).
    pub best_five: [Card; 5],
    /// Semantic poker hand category.
    pub category: HandCategory,
}

impl EvaluatedHand {
    /// Human-readable description for Visual Replayer banners.
    #[inline]
    pub fn description(&self) -> HandDescription {
        self.rank.description()
    }
}

/// 8 KB L1-resident lookup table mapping any 13-bit rank mask to highest straight (`0` = none, `4` = 5-high, `13` = A-high).
const STRAIGHT_HIGH_TABLE: [u8; 8192] = {
    let mut table = [0u8; 8192];
    let mut mask = 0usize;
    while mask < 8192 {
        let m = mask as u16;
        let mut found = 0u8;
        let mut hi = 12i32;
        while hi >= 4 {
            let pat = 0b11111u16 << (hi - 4);
            if (m & pat) == pat {
                found = (hi + 1) as u8;
                break;
            }
            hi -= 1;
        }
        if found == 0 {
            const WHEEL: u16 = (1 << 12) | 0b1111;
            if (m & WHEEL) == WHEEL {
                found = 4;
            }
        }
        table[mask] = found;
        mask += 1;
    }
    table
};

#[inline(always)]
const fn highest_bit(mask: u16) -> u8 {
    if mask == 0 {
        0
    } else {
        (15 - mask.leading_zeros()) as u8
    }
}

#[inline(always)]
fn top_n_bits(mut mask: u16, n: u32) -> u16 {
    while mask.count_ones() > n {
        mask &= mask - 1;
    }
    mask
}

/// Evaluate an exact 5-card poker hand (zero allocations, ~10–15ns).
///
/// Precondition: `cards` contains 5 distinct valid cards (`0..52`).
#[inline]
pub fn eval_5(cards: [Card; 5]) -> HandRank {
    let c0 = cards[0].0;
    let c1 = cards[1].0;
    let c2 = cards[2].0;
    let c3 = cards[3].0;
    let c4 = cards[4].0;

    let s0 = c0 / 13;
    let s1 = c1 / 13;
    let s2 = c2 / 13;
    let s3 = c3 / 13;
    let s4 = c4 / 13;
    let is_flush = ((s0 ^ s1) | (s1 ^ s2) | (s2 ^ s3) | (s3 ^ s4)) == 0;

    let mut b0 = 0u16;
    let mut b1 = 0u16;
    let mut b2 = 0u16;

    for r in [c0 % 13, c1 % 13, c2 % 13, c3 % 13, c4 % 13] {
        let bit = 1u16 << r;
        let carry1 = b0 & bit;
        b0 ^= bit;
        let carry2 = b1 & carry1;
        b1 ^= carry1;
        b2 ^= carry2;
    }

    let all_mask = b2 | b1 | b0;
    let quad_mask = b2;
    let trip_mask = b1 & b0;
    let pair_mask = b1 & !b0;
    let single_mask = !b1 & b0;

    if quad_mask != 0 {
        let q = quad_mask.trailing_zeros();
        let k = single_mask.trailing_zeros();
        return HandRank((7 << 20) | (q << 4) | k);
    }

    if trip_mask != 0 && pair_mask != 0 {
        let t = trip_mask.trailing_zeros();
        let p = pair_mask.trailing_zeros();
        return HandRank((6 << 20) | (t << 4) | p);
    }

    if is_flush {
        let st = STRAIGHT_HIGH_TABLE[all_mask as usize];
        if st > 0 {
            return HandRank((8 << 20) | (st as u32));
        }
        return HandRank((5 << 20) | (all_mask as u32));
    }

    let st = STRAIGHT_HIGH_TABLE[all_mask as usize];
    if st > 0 {
        return HandRank((4 << 20) | (st as u32));
    }

    if trip_mask != 0 {
        let t = trip_mask.trailing_zeros();
        return HandRank((3 << 20) | (t << 13) | (single_mask as u32));
    }

    let pair_count = pair_mask.count_ones();
    if pair_count == 2 {
        let k = single_mask.trailing_zeros();
        return HandRank((2 << 20) | ((pair_mask as u32) << 4) | k);
    }

    if pair_count == 1 {
        let p = pair_mask.trailing_zeros();
        return HandRank((1 << 20) | (p << 13) | (single_mask as u32));
    }

    HandRank(all_mask as u32)
}

/// Evaluate a No-Limit Hold'em hand (`2` hole cards + `3..=5` community cards) in `< 50ns`.
pub fn eval_nlh_7(hole: [Card; 2], board: &[Card]) -> Result<EvaluatedHand, EvalError> {
    if !(3..=5).contains(&board.len()) {
        return Err(EvalError::InvalidBoardLength(board.len()));
    }

    let mut all = [Card(0); 7];
    let n = 2 + board.len();
    all[0] = hole[0];
    all[1] = hole[1];
    for (i, &c) in board.iter().enumerate() {
        all[2 + i] = c;
    }

    let mut seen = 0u64;
    let mut suit_masks = [0u16; 4];
    let mut suit_counts = [0u8; 4];
    let mut b0 = 0u16;
    let mut b1 = 0u16;
    let mut b2 = 0u16;

    for &c in &all[..n] {
        if c.0 >= 52 {
            return Err(EvalError::InvalidCardByte(c.0));
        }
        let cbit = 1u64 << c.0;
        if (seen & cbit) != 0 {
            return Err(EvalError::DuplicateCard(c));
        }
        seen |= cbit;

        let r = c.rank_idx();
        let s = c.suit_idx() as usize;
        let rbit = 1u16 << r;

        suit_masks[s] |= rbit;
        suit_counts[s] += 1;

        let carry1 = b0 & rbit;
        b0 ^= rbit;
        let carry2 = b1 & carry1;
        b1 ^= carry1;
        b2 ^= carry2;
    }

    // Check flush suit (at most one suit can have >= 5 cards among <= 7 cards).
    let mut flush_suit: Option<usize> = None;
    for (s, &cnt) in suit_counts.iter().enumerate() {
        if cnt >= 5 {
            flush_suit = Some(s);
            break;
        }
    }

    if let Some(fs) = flush_suit {
        let sf = STRAIGHT_HIGH_TABLE[suit_masks[fs] as usize];
        if sf > 0 {
            let rank = HandRank((8 << 20) | (sf as u32));
            let best_five = pick_straight_cards(&all[..n], sf, Some(Suit::ALL[fs]));
            return Ok(EvaluatedHand {
                rank,
                best_five,
                category: HandCategory::StraightFlush,
            });
        }
    }

    let all_mask = b2 | b1 | b0;
    let quad_mask = b2;
    let trip_mask = b1 & b0;
    let pair_mask = b1 & !b0;
    let single_mask = !b1 & b0;

    if quad_mask != 0 {
        let q = quad_mask.trailing_zeros() as u8;
        let kicker = highest_bit(all_mask ^ quad_mask);
        let rank = HandRank((7 << 20) | ((q as u32) << 4) | (kicker as u32));
        let best_five = pick_quads(&all[..n], q, kicker);
        return Ok(EvaluatedHand {
            rank,
            best_five,
            category: HandCategory::FourOfAKind,
        });
    }

    if trip_mask.count_ones() >= 2 || (trip_mask != 0 && pair_mask != 0) {
        let t = highest_bit(trip_mask);
        let rem_trips = trip_mask ^ (1u16 << t);
        let p = highest_bit(pair_mask | rem_trips);
        let rank = HandRank((6 << 20) | ((t as u32) << 4) | (p as u32));
        let best_five = pick_full_house(&all[..n], t, p);
        return Ok(EvaluatedHand {
            rank,
            best_five,
            category: HandCategory::FullHouse,
        });
    }

    if let Some(fs) = flush_suit {
        let top5 = top_n_bits(suit_masks[fs], 5);
        let rank = HandRank((5 << 20) | (top5 as u32));
        let best_five = pick_by_rank_mask(&all[..n], top5, Some(Suit::ALL[fs]));
        return Ok(EvaluatedHand {
            rank,
            best_five,
            category: HandCategory::Flush,
        });
    }

    let st = STRAIGHT_HIGH_TABLE[all_mask as usize];
    if st > 0 {
        let rank = HandRank((4 << 20) | (st as u32));
        let best_five = pick_straight_cards(&all[..n], st, None);
        return Ok(EvaluatedHand {
            rank,
            best_five,
            category: HandCategory::Straight,
        });
    }

    if trip_mask != 0 {
        let t = trip_mask.trailing_zeros() as u8;
        let kickers = top_n_bits(single_mask, 2);
        let rank = HandRank((3 << 20) | ((t as u32) << 13) | (kickers as u32));
        let best_five = pick_trips(&all[..n], t, kickers);
        return Ok(EvaluatedHand {
            rank,
            best_five,
            category: HandCategory::ThreeOfAKind,
        });
    }

    if pair_mask.count_ones() >= 2 {
        let top2 = top_n_bits(pair_mask, 2);
        let kicker = highest_bit(all_mask ^ top2);
        let rank = HandRank((2 << 20) | ((top2 as u32) << 4) | (kicker as u32));
        let best_five = pick_two_pair(&all[..n], top2, kicker);
        return Ok(EvaluatedHand {
            rank,
            best_five,
            category: HandCategory::TwoPair,
        });
    }

    if pair_mask != 0 {
        let p = pair_mask.trailing_zeros() as u8;
        let kickers = top_n_bits(single_mask, 3);
        let rank = HandRank((1 << 20) | ((p as u32) << 13) | (kickers as u32));
        let best_five = pick_one_pair(&all[..n], p, kickers);
        return Ok(EvaluatedHand {
            rank,
            best_five,
            category: HandCategory::OnePair,
        });
    }

    let top5 = top_n_bits(all_mask, 5);
    let rank = HandRank(top5 as u32);
    let best_five = pick_by_rank_mask(&all[..n], top5, None);
    Ok(EvaluatedHand {
        rank,
        best_five,
        category: HandCategory::HighCard,
    })
}

/// Evaluate a Pot-Limit Omaha 4-Card hand enforcing **exact 2 hole + 3 board** across all 60 combos.
pub fn eval_plo4(hole: [Card; 4], board: [Card; 5]) -> Result<EvaluatedHand, EvalError> {
    let mut seen = 0u64;
    for &c in hole.iter().chain(board.iter()) {
        if c.0 >= 52 {
            return Err(EvalError::InvalidCardByte(c.0));
        }
        let bit = 1u64 << c.0;
        if (seen & bit) != 0 {
            return Err(EvalError::DuplicateCard(c));
        }
        seen |= bit;
    }

    const HOLE_PAIRS: [(usize, usize); 6] = [(0, 1), (0, 2), (0, 3), (1, 2), (1, 3), (2, 3)];
    const BOARD_TRIPLES: [(usize, usize, usize); 10] = [
        (0, 1, 2),
        (0, 1, 3),
        (0, 1, 4),
        (0, 2, 3),
        (0, 2, 4),
        (0, 3, 4),
        (1, 2, 3),
        (1, 2, 4),
        (1, 3, 4),
        (2, 3, 4),
    ];

    let mut best_rank = HandRank(0);
    let mut best_five = [Card(0); 5];
    let mut initialized = false;

    for &(h0, h1) in &HOLE_PAIRS {
        for &(b0, b1, b2) in &BOARD_TRIPLES {
            let hand = [hole[h0], hole[h1], board[b0], board[b1], board[b2]];
            let rank = eval_5(hand);
            if !initialized || rank > best_rank {
                best_rank = rank;
                best_five = hand;
                initialized = true;
            }
        }
    }

    Ok(EvaluatedHand {
        rank: best_rank,
        best_five,
        category: best_rank.category(),
    })
}

/// Evaluate a Pot-Limit Omaha 5-Card hand enforcing **exact 2 hole + 3 board** across all 100 combos.
pub fn eval_plo5(hole: [Card; 5], board: [Card; 5]) -> Result<EvaluatedHand, EvalError> {
    let mut seen = 0u64;
    for &c in hole.iter().chain(board.iter()) {
        if c.0 >= 52 {
            return Err(EvalError::InvalidCardByte(c.0));
        }
        let bit = 1u64 << c.0;
        if (seen & bit) != 0 {
            return Err(EvalError::DuplicateCard(c));
        }
        seen |= bit;
    }

    const HOLE_PAIRS: [(usize, usize); 10] = [
        (0, 1),
        (0, 2),
        (0, 3),
        (0, 4),
        (1, 2),
        (1, 3),
        (1, 4),
        (2, 3),
        (2, 4),
        (3, 4),
    ];
    const BOARD_TRIPLES: [(usize, usize, usize); 10] = [
        (0, 1, 2),
        (0, 1, 3),
        (0, 1, 4),
        (0, 2, 3),
        (0, 2, 4),
        (0, 3, 4),
        (1, 2, 3),
        (1, 2, 4),
        (1, 3, 4),
        (2, 3, 4),
    ];

    let mut best_rank = HandRank(0);
    let mut best_five = [Card(0); 5];
    let mut initialized = false;

    for &(h0, h1) in &HOLE_PAIRS {
        for &(b0, b1, b2) in &BOARD_TRIPLES {
            let hand = [hole[h0], hole[h1], board[b0], board[b1], board[b2]];
            let rank = eval_5(hand);
            if !initialized || rank > best_rank {
                best_rank = rank;
                best_five = hand;
                initialized = true;
            }
        }
    }

    Ok(EvaluatedHand {
        rank: best_rank,
        best_five,
        category: best_rank.category(),
    })
}

/// Exact PLO pot-limit ceiling expressed as the maximum `street_bet` a player may bet or raise to.
///
/// Formula:
/// - `call_amount = current_bet.saturating_sub(player_street_bet)`
/// - `pot_after_call = total_pot_including_street_bets + call_amount`
/// - `max_street_bet = current_bet + pot_after_call`
#[inline]
pub const fn plo_max_street_bet(
    current_bet: u64,
    player_street_bet: u64,
    total_pot_including_street_bets: u64,
) -> u64 {
    let call_amount = current_bet.saturating_sub(player_street_bet);
    let pot_after_call = total_pot_including_street_bets.saturating_add(call_amount);
    current_bet.saturating_add(pot_after_call)
}

// --- Helpers to reconstruct exact best_five cards without allocation ---

fn pick_straight_cards(cards: &[Card], straight_high: u8, req_suit: Option<Suit>) -> [Card; 5] {
    let ranks: [u8; 5] = if straight_high == 4 {
        [3, 2, 1, 0, 12] // 5, 4, 3, 2, A
    } else {
        let hi = straight_high - 1;
        [hi, hi - 1, hi - 2, hi - 3, hi - 4]
    };

    let mut out = [Card(0); 5];
    for (idx, &target_r) in ranks.iter().enumerate() {
        for &c in cards {
            if c.rank_idx() == target_r && req_suit.is_none_or(|s| c.suit() == s) {
                out[idx] = c;
                break;
            }
        }
    }
    out
}

fn pick_by_rank_mask(cards: &[Card], mask: u16, req_suit: Option<Suit>) -> [Card; 5] {
    let mut out = [Card(0); 5];
    let mut idx = 0usize;
    for r in (0..13u8).rev() {
        if (mask & (1u16 << r)) != 0 {
            for &c in cards {
                if c.rank_idx() == r && req_suit.is_none_or(|s| c.suit() == s) {
                    out[idx] = c;
                    idx += 1;
                    break;
                }
            }
        }
    }
    out
}

fn pick_quads(cards: &[Card], quad_rank: u8, kicker_rank: u8) -> [Card; 5] {
    let mut out = [Card(0); 5];
    let mut idx = 0usize;
    for &c in cards {
        if c.rank_idx() == quad_rank {
            out[idx] = c;
            idx += 1;
        }
    }
    for &c in cards {
        if c.rank_idx() == kicker_rank {
            out[4] = c;
            break;
        }
    }
    out
}

fn pick_full_house(cards: &[Card], trip_rank: u8, pair_rank: u8) -> [Card; 5] {
    let mut out = [Card(0); 5];
    let mut idx = 0usize;
    for &c in cards {
        if c.rank_idx() == trip_rank && idx < 3 {
            out[idx] = c;
            idx += 1;
        }
    }
    for &c in cards {
        if c.rank_idx() == pair_rank && idx < 5 {
            out[idx] = c;
            idx += 1;
        }
    }
    out
}

fn pick_trips(cards: &[Card], trip_rank: u8, kicker_mask: u16) -> [Card; 5] {
    let mut out = [Card(0); 5];
    let mut idx = 0usize;
    for &c in cards {
        if c.rank_idx() == trip_rank {
            out[idx] = c;
            idx += 1;
        }
    }
    for r in (0..13u8).rev() {
        if (kicker_mask & (1u16 << r)) != 0 {
            for &c in cards {
                if c.rank_idx() == r {
                    out[idx] = c;
                    idx += 1;
                    break;
                }
            }
        }
    }
    out
}

fn pick_two_pair(cards: &[Card], pair_mask: u16, kicker_rank: u8) -> [Card; 5] {
    let mut out = [Card(0); 5];
    let mut idx = 0usize;
    for r in (0..13u8).rev() {
        if (pair_mask & (1u16 << r)) != 0 {
            for &c in cards {
                if c.rank_idx() == r {
                    out[idx] = c;
                    idx += 1;
                }
            }
        }
    }
    for &c in cards {
        if c.rank_idx() == kicker_rank {
            out[4] = c;
            break;
        }
    }
    out
}

fn pick_one_pair(cards: &[Card], pair_rank: u8, kicker_mask: u16) -> [Card; 5] {
    let mut out = [Card(0); 5];
    let mut idx = 0usize;
    for &c in cards {
        if c.rank_idx() == pair_rank {
            out[idx] = c;
            idx += 1;
        }
    }
    for r in (0..13u8).rev() {
        if (kicker_mask & (1u16 << r)) != 0 {
            for &c in cards {
                if c.rank_idx() == r {
                    out[idx] = c;
                    idx += 1;
                    break;
                }
            }
        }
    }
    out
}
