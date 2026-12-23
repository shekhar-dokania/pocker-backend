//! Async Hand History, Confidentiality Projection, Visual Replayer Data, Player Stats & Web Share Links (`poker-history`).
//!
//! Depends solely on `poker-core` and `serde`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod projection;
pub mod stats;
pub mod store;
pub mod types;

pub use projection::{
    anonymize_replay, project_hand, project_hand_with_number, render_text_summary,
    summarize_hand_outcome,
};
pub use stats::{
    classify_player_archetype, compute_derived_metrics, detect_hero_leaks, extract_hand_stats,
    generate_exploit_tips, DerivedPlayerMetrics, ExploitTip, H2hPairDelta, H2hStatCounters,
    HandStatsExtraction, HeroLeak, PlayerArchetype, PlayerBucketDelta, PlayerStatCounters,
    SampleConfidence, ShowdownSampleRecord,
};
pub use store::{HistoryQueryPort, HistorySink, InMemoryHistoryStore};
pub use types::{
    BoxFuture, EvictionReport, HandSummary, HistoryError, HistoryFilter, RedactedHandReplay,
    RedactedParticipant, RetentionPolicy, ShareOptions, ShareSlug, DEFAULT_MAX_UNPINNED_HANDS,
    DEFAULT_RETENTION_MS, MAX_BOOKMARKS_PER_USER,
};
