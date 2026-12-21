//! Async Hand History, Confidentiality Projection, Visual Replayer Data & Web Share Links (`poker-history`).
//!
//! Depends solely on `poker-core` with zero external crates.io dependencies.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod projection;
pub mod store;
pub mod types;

pub use projection::{
    anonymize_replay, project_hand, project_hand_with_number, render_text_summary,
    summarize_hand_outcome,
};
pub use store::{HistoryQueryPort, HistorySink, InMemoryHistoryStore};
pub use types::{
    BoxFuture, EvictionReport, HandSummary, HistoryError, HistoryFilter, RedactedHandReplay,
    RedactedParticipant, RetentionPolicy, ShareOptions, ShareSlug, DEFAULT_MAX_UNPINNED_HANDS,
    DEFAULT_RETENTION_MS, MAX_BOOKMARKS_PER_USER,
};
