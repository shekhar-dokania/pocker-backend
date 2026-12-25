//! Pure deterministic poker table finite state machine (`poker-core`).
//!
//! Depends solely on `poker-eval` with zero async runtime, zero wall clock,
//! zero OS RNG, and zero external I/O.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod engine;
pub mod pots;
pub mod state;
pub mod types;

pub use engine::apply;
pub use poker_eval::{Card, EvalError, HandCategory, HandDescription, HandRank, Rank, Suit};
pub use state::{
    project_view, HandState, LastHandContext, QueuedBombPot, RitOfferState, SeatState, TableState,
    TurnTimerState, WaitlistEntry,
};
pub use types::{
    BetAction, BombPotRule, ClubId, CompletedHandRecord, EngineCommand, EngineError, EngineEvent,
    GrantId, HandId, HandParticipantRecord, HandSeedProof, HandTimelineEntry, PendingBlinds,
    PlayerView, Pot, PotAwardDetail, PreAction, ProjectedHoleCards, SeatView, SeedContribution,
    ShowMask, ShowdownEvalDetail, StackGrantSource, StraddleKind, Street, TableConfig, TableId,
    TablePhase,
    TimelineEventKind, UserId, Variant, CASH_SITOUT_AUTO_STANDUP_MS,
    CONSECUTIVE_TIMEOUTS_FOR_SITOUT, DEFAULT_RIT_OFFER_MS, DEFAULT_WAITLIST_CLAIM_MS,
    OFFLINE_AUTO_SITOUT_MS, OFFLINE_HANDS_FOR_SITOUT,
};
