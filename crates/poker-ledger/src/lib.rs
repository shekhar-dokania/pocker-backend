//! Persistent Club & Session Virtual Chip Ledger (`poker-ledger`).
//!
//! Tracks virtual Table & Club Chips strictly as integer counters (`Chips = u64`,
//! `SignedChips = i64`) with zero fiat terminology across schemas, APIs, and exports.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod compliance;
pub mod error;
pub mod export;
pub mod ledger;
pub mod types;

pub use compliance::{
    assert_zero_fiat_copy, scan_forbidden_fiat_terms, FORBIDDEN_CURRENCY_SYMBOLS,
    FORBIDDEN_FIAT_WORDS, PERMITTED_LEDGER_TERMS,
};
pub use error::LedgerError;
pub use export::{
    export_club_period_csv, export_club_period_png, export_session_summary_csv,
    export_session_summary_png, extract_png_text_chunks, format_chips_pretty,
    format_signed_chips_plain, format_signed_chips_pretty, SummaryCardExport,
};
pub use ledger::{InMemoryClubLedger, LedgerExportPort, LedgerPort};
pub use types::{
    AdjustmentId, BoxFuture, ChipRequest, ChipRequestStatus, Chips, ClosePeriodRequest,
    ClosePeriodResult, ClubId, ClubPeriodLedger, HistoricalPeriodArchive, LedgerActor,
    LedgerPeriod, LedgerRole, LimitScope, ManualAdjustmentRequest, ManualLedgerAdjustment,
    MemberChipLimit, MemberLedgerView, MemberPeriodSummary, PeriodId, PeriodStatus,
    PlayerSessionClose, SessionChipRecord, SessionId, SignedChips, StackAdjustment,
    StackAdjustmentRecord, TableId, Timestamp, TransferId, UserId, MIN_PERIOD_RETENTION_MS,
};
