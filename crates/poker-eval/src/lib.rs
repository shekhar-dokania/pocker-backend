//! Zero-allocation `no_std` poker hand evaluator (NLH & PLO4), deterministic ChaCha20 deck, and PLO pot-limit bet math.

#![cfg_attr(not(test), no_std)]

pub mod card;
pub mod deck;
pub mod equity;
pub mod eval;
pub mod rng;

pub use card::{Card, EvalError, Rank, Suit};
pub use deck::Deck;
pub use equity::{compute_all_in_equity_bps, EquityVariant, MAX_EQUITY_PLAYERS};
pub use eval::{
    eval_5, eval_nlh_7, eval_plo4, plo_max_street_bet, EvaluatedHand, HandCategory,
    HandDescription, HandRank,
};
pub use rng::ChaCha20Rng;
