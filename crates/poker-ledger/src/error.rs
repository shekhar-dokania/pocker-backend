//! Error types for `poker-ledger`.

use std::fmt;

use crate::types::{PeriodId, SessionId, TableId, TransferId};

/// Errors produced by [`crate::LedgerPort`], ledger queries, period operations, and exporters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LedgerError {
    /// Caller lacks the required club role or visibility permission for the operation.
    Unauthorized,
    /// Transfer, session, or period identifier was not found.
    NotFound,
    /// Chip amount or signed delta was zero or otherwise invalid for the operation.
    InvalidAmount,
    /// Required audit reason note was empty or whitespace-only.
    EmptyReason,
    /// Transfer ID was replayed with conflicting payload parameters.
    IdempotencyConflict {
        /// Conflicting transfer identifier.
        transfer_id: TransferId,
    },
    /// Session was already closed with conflicting accounting values.
    SessionAlreadyClosed {
        /// Table identifier of the closed session.
        table_id: TableId,
        /// Session identifier that was already closed.
        session_id: SessionId,
    },
    /// Chip request was already decided with a different outcome.
    RequestAlreadyDecided {
        /// Request transfer identifier.
        transfer_id: TransferId,
    },
    /// Attempted to mutate an immutable archived ledger period.
    PeriodArchived {
        /// Archived period identifier.
        period_id: PeriodId,
    },
    /// Period close was blocked because one or more club tables are still active.
    ActiveTablesOpen {
        /// Count of currently active club tables.
        count: usize,
    },
    /// Requested archive retention duration is shorter than the mandatory 90-day minimum.
    InvalidRetentionPeriod,
    /// Checked integer arithmetic overflowed or underflowed.
    ArithmeticOverflow,
    /// Export text or template violated the Zero-Fiat Copy Policy.
    ForbiddenFiatTerminology {
        /// Forbidden token detected in the output.
        token: &'static str,
    },
    /// Unexpected storage or decoding failure.
    Storage(String),
}

impl fmt::Display for LedgerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unauthorized => write!(f, "actor is not authorized for this ledger operation"),
            Self::NotFound => write!(f, "requested ledger entity was not found"),
            Self::InvalidAmount => write!(f, "invalid virtual chip amount"),
            Self::EmptyReason => write!(f, "ledger adjustment requires a non-empty reason note"),
            Self::IdempotencyConflict { transfer_id } => {
                write!(f, "idempotency conflict for transfer_id={transfer_id}")
            }
            Self::SessionAlreadyClosed {
                table_id,
                session_id,
            } => write!(
                f,
                "session already closed for table_id={table_id}, session_id={session_id}"
            ),
            Self::RequestAlreadyDecided { transfer_id } => {
                write!(f, "chip request {transfer_id} has already been decided")
            }
            Self::PeriodArchived { period_id } => {
                write!(f, "ledger period {period_id} is archived and immutable")
            }
            Self::ActiveTablesOpen { count } => {
                write!(
                    f,
                    "cannot close ledger period while {count} club table(s) remain active"
                )
            }
            Self::InvalidRetentionPeriod => {
                write!(f, "period archive retention must be at least 90 days")
            }
            Self::ArithmeticOverflow => write!(f, "virtual chip arithmetic overflow"),
            Self::ForbiddenFiatTerminology { token } => {
                write!(f, "forbidden fiat terminology detected: '{token}'")
            }
            Self::Storage(msg) => write!(f, "ledger storage error: {msg}"),
        }
    }
}

impl std::error::Error for LedgerError {}
