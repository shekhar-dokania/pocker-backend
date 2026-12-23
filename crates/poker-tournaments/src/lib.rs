//! Pure domain models, blind schedules, payout/bounty calculators, and TDA multi-table
//! balancing/table-breaking logic for Club Tournaments (Multi-Table MTT and Sit & Go).
//!
//! Zero async runtime, zero wall clock, zero OS RNG, and zero external I/O.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod balancing;
pub mod blinds;
pub mod payouts;
pub mod types;

pub use balancing::{
    initial_seat_draw, initial_seat_draw_with_seed, is_final_table, plan_balance_moves,
    plan_table_break,
};
pub use blinds::generate_blind_schedule;
pub use payouts::{compute_payouts, resolve_knockout_bounty};
pub use types::{
    BalanceMove, BlindLevel, BlindSpeed, BountyMode, BountyResolution, PayoutScheme,
    TournamentConfig, TournamentEntryMode, TournamentEntryState, TournamentEntryStatus,
    TournamentError, TournamentStartMode, TournamentStatus, TournamentTableState,
};
