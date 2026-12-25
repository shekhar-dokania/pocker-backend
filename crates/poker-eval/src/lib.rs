//! Zero-allocation `no_std` poker hand evaluator (NLH, PLO4, & PLO5), deterministic ChaCha20 deck, and PLO pot-limit bet math.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod card;
pub mod deck;
pub mod equity;
pub mod eval;
pub mod fairness;
pub mod rng;

pub use card::{Card, EvalError, Rank, Suit};
pub use deck::Deck;
pub use equity::{compute_all_in_equity_bps, EquityVariant, MAX_EQUITY_PLAYERS};
pub use eval::{
    eval_5, eval_nlh_7, eval_plo4, eval_plo5, plo_max_street_bet, EvaluatedHand, HandCategory,
    HandDescription, HandRank,
};
pub use fairness::{
    build_final_seed_preimage, compute_final_seed_with, compute_hand_fairness_with,
    derive_fairness_salt, extract_fairness_runout, format_fairness_preimage, hex_decode_32,
    hex_encode, verify_hand_fairness_with, HandFairnessCommitment, MAX_COMMITTED_RUNOUT_CARDS,
    SEED_DOMAIN_TAG,
};
pub use rng::ChaCha20Rng;
