//! Core types, identifiers, and async future primitives for `poker-ledger`.

use std::fmt;
use std::future::Future;
use std::pin::Pin;

/// Unsigned integer virtual chip amount (zero fiat value).
pub type Chips = u64;

/// Signed integer virtual chip delta (`Chips Out - Chips In` or manual adjustment).
pub type SignedChips = i64;

/// Unix timestamp in milliseconds.
pub type Timestamp = u64;

/// Minimum retention window for archived ledger periods: 90 days in milliseconds.
pub const MIN_PERIOD_RETENTION_MS: u64 = 90 * 24 * 60 * 60 * 1000;

/// Heap-allocated, `Send` boxed future used by [`crate::LedgerPort`] without external dependencies.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

macro_rules! define_id {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(
            /// Raw underlying `u64` identifier value.
            pub u64,
        );

        impl $name {
            /// Creates a new identifier from a raw `u64`.
            #[must_use]
            pub const fn new(id: u64) -> Self {
                Self(id)
            }

            /// Returns the underlying `u64` identifier value.
            #[must_use]
            pub const fn as_u64(self) -> u64 {
                self.0
            }
        }

        impl From<u64> for $name {
            fn from(value: u64) -> Self {
                Self(value)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}", self.0)
            }
        }
    };
}

define_id!(
    /// Unique identifier for an authenticated club user.
    UserId
);
define_id!(
    /// Unique identifier for a private club.
    ClubId
);
define_id!(
    /// Unique identifier for a poker table instance.
    TableId
);
define_id!(
    /// Idempotency key identifying a chip transfer, adjustment, or session close.
    TransferId
);
define_id!(
    /// Unique identifier for a player's table session.
    SessionId
);
define_id!(
    /// Unique identifier for a club ledger period.
    PeriodId
);
define_id!(
    /// Unique identifier for a manual ledger adjustment record.
    AdjustmentId
);

/// Club RBAC role used to enforce ledger visibility and administrative actions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LedgerRole {
    /// Club owner with full ledger visibility, manual adjustment, period reset, and export rights.
    Owner,
    /// Club manager with floor approval rights and optional full ledger / export access.
    Manager {
        /// Whether the owner granted this manager full club ledger and export visibility.
        can_view_full_ledger: bool,
    },
    /// Standard club member restricted to viewing only their own sessions and period delta.
    Member,
}

/// Authenticated actor context for ledger queries, exports, and administrative operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LedgerActor {
    /// Actor's user identifier.
    pub user_id: UserId,
    /// Actor's role within the club.
    pub role: LedgerRole,
}

impl LedgerActor {
    /// Constructs an owner actor.
    #[must_use]
    pub const fn owner(user_id: UserId) -> Self {
        Self {
            user_id,
            role: LedgerRole::Owner,
        }
    }

    /// Constructs a manager actor with the specified ledger visibility toggle.
    #[must_use]
    pub const fn manager(user_id: UserId, can_view_full_ledger: bool) -> Self {
        Self {
            user_id,
            role: LedgerRole::Manager {
                can_view_full_ledger,
            },
        }
    }

    /// Constructs a standard member actor.
    #[must_use]
    pub const fn member(user_id: UserId) -> Self {
        Self {
            user_id,
            role: LedgerRole::Member,
        }
    }

    /// Returns `true` if the actor is permitted to view the full club ledger and export CSV/PNG.
    #[must_use]
    pub const fn can_view_full_ledger(&self) -> bool {
        matches!(
            self.role,
            LedgerRole::Owner
                | LedgerRole::Manager {
                    can_view_full_ledger: true
                }
        )
    }

    /// Returns `true` if the actor can perform floor approvals and mid-session stack adjustments.
    #[must_use]
    pub const fn can_manage_floor(&self) -> bool {
        matches!(self.role, LedgerRole::Owner | LedgerRole::Manager { .. })
    }
}

/// Scope over which a member's pre-approved chip limit is evaluated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LimitScope {
    /// Auto-approve limit applies cumulatively per table.
    PerTable,
    /// Auto-approve limit applies cumulatively per player session.
    PerSession,
}

/// Per-club, per-member pre-approved virtual chip limit configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemberChipLimit {
    /// Club in which the limit applies.
    pub club_id: ClubId,
    /// Member whose chip requests are governed by this limit.
    pub user_id: UserId,
    /// Maximum cumulative virtual chips auto-approved without floor admin confirmation.
    /// `None` routes all chip requests to `PendingApproval`.
    pub auto_approve_limit: Option<Chips>,
    /// Whether the threshold is evaluated per table or per session.
    pub scope: LimitScope,
}

/// Request from a seated player for virtual table chips.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChipRequest {
    /// Idempotency key for this chip request.
    pub transfer_id: TransferId,
    /// Club hosting the table.
    pub club_id: ClubId,
    /// Table requesting virtual chips.
    pub table_id: TableId,
    /// Seat session identifier.
    pub session_id: SessionId,
    /// Requesting player's user identifier.
    pub user_id: UserId,
    /// Requested virtual chip count (must be `> 0`).
    pub amount: Chips,
    /// Timestamp when the request was created.
    pub requested_at: Timestamp,
}

/// Outcome state of a virtual chip request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChipRequestStatus {
    /// Request fell within the member's `auto_approve_limit` and committed immediately.
    AutoApproved {
        /// Idempotency key of the request.
        transfer_id: TransferId,
        /// Approved virtual chip amount.
        approved_chips: Chips,
    },
    /// Request exceeded the member's `auto_approve_limit` and awaits Owner/Manager decision.
    PendingApproval {
        /// Idempotency key of the request.
        transfer_id: TransferId,
        /// Requested virtual chip amount awaiting decision.
        requested_chips: Chips,
    },
    /// Queued request was approved by a floor admin.
    Approved {
        /// Idempotency key of the request.
        transfer_id: TransferId,
        /// Approved virtual chip amount.
        approved_chips: Chips,
        /// Owner or Manager who approved the request.
        decided_by: UserId,
        /// Timestamp of approval.
        decided_at: Timestamp,
    },
    /// Queued request was rejected by a floor admin.
    Rejected {
        /// Idempotency key of the request.
        transfer_id: TransferId,
        /// Requested virtual chip amount that was rejected.
        requested_chips: Chips,
        /// Owner or Manager who rejected the request.
        decided_by: UserId,
        /// Timestamp of rejection.
        decided_at: Timestamp,
    },
}

/// Mid-session virtual stack adjustment issued by an Owner or Manager between hands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StackAdjustment {
    /// Idempotency key for this adjustment.
    pub transfer_id: TransferId,
    /// Club hosting the table.
    pub club_id: ClubId,
    /// Table where the player is seated.
    pub table_id: TableId,
    /// Target player's active session identifier.
    pub session_id: SessionId,
    /// Player whose stack is adjusted.
    pub target_user_id: UserId,
    /// Acting Owner or Manager authorizing the adjustment.
    pub actor_user_id: UserId,
    /// Signed virtual chip delta applied to the player's stack (non-zero).
    pub delta_chips: SignedChips,
    /// Mandatory explanation posted to the public table feed and audit log.
    pub reason: String,
    /// Timestamp when the adjustment was recorded.
    pub adjusted_at: Timestamp,
}

/// Immutable audit entry for a mid-session stack adjustment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StackAdjustmentRecord {
    /// Idempotency key of the adjustment.
    pub transfer_id: TransferId,
    /// Club hosting the table.
    pub club_id: ClubId,
    /// Active ledger period in which the adjustment occurred.
    pub period_id: PeriodId,
    /// Table identifier.
    pub table_id: TableId,
    /// Session identifier.
    pub session_id: SessionId,
    /// Player whose stack was adjusted.
    pub target_user_id: UserId,
    /// Floor admin who performed the adjustment.
    pub actor_user_id: UserId,
    /// Signed virtual chip delta applied.
    pub delta_chips: SignedChips,
    /// Mandatory adjustment reason note.
    pub reason: String,
    /// Immutable public notice line formatted for the table feed.
    pub public_notice: String,
    /// Timestamp when recorded.
    pub adjusted_at: Timestamp,
}

/// Summary payload submitted when a player stands up or a club table closes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlayerSessionClose {
    /// Idempotency key for closing this player session.
    pub transfer_id: TransferId,
    /// Unique identifier for the player's session.
    pub session_id: SessionId,
    /// Club hosting the table.
    pub club_id: ClubId,
    /// Table identifier.
    pub table_id: TableId,
    /// Seated player's user identifier.
    pub user_id: UserId,
    /// Optional explicit `Chips In` total; when `None`, calculated from approved requests and adjustments.
    pub chips_in: Option<Chips>,
    /// Final virtual stack when leaving the table.
    pub chips_out: Chips,
    /// Number of hands played during this session.
    pub hands_played: u32,
    /// Timestamp when the session closed.
    pub closed_at: Timestamp,
}

/// Closed per-player, per-table virtual chip accounting record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionChipRecord {
    /// Session identifier.
    pub session_id: SessionId,
    /// Club identifier.
    pub club_id: ClubId,
    /// Table identifier.
    pub table_id: TableId,
    /// Ledger period to which this session belongs.
    pub period_id: PeriodId,
    /// Player's user identifier.
    pub user_id: UserId,
    /// Total virtual chips brought into the session.
    pub chips_in: Chips,
    /// Final virtual chips upon leaving the session.
    pub chips_out: Chips,
    /// Signed session net delta (`chips_out - chips_in`).
    pub net_delta: SignedChips,
    /// Total hands played in the session.
    pub hands_played: u32,
    /// Timestamp when the session closed.
    pub closed_at: Timestamp,
}

/// Lifecycle state of a club ledger period.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeriodStatus {
    /// Currently open period accumulating new session records and adjustments.
    Active,
    /// Locked read-only historical period retained for at least 90 days.
    Archived,
}

/// Club accounting cycle metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerPeriod {
    /// Unique period identifier.
    pub period_id: PeriodId,
    /// Club that owns this period.
    pub club_id: ClubId,
    /// Whether the period is active or archived.
    pub status: PeriodStatus,
    /// Timestamp when the period opened.
    pub opened_at: Timestamp,
    /// Timestamp when the period was closed, if archived.
    pub closed_at: Option<Timestamp>,
    /// Minimum timestamp until which an archived period must be retained (`>= closed_at + 90 days`).
    pub retain_until: Option<Timestamp>,
}

/// Request to record a manual virtual chip adjustment on a club's active ledger period.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManualAdjustmentRequest {
    /// Idempotency key for this manual adjustment.
    pub transfer_id: TransferId,
    /// Club identifier.
    pub club_id: ClubId,
    /// Member whose period ledger is adjusted.
    pub target_user_id: UserId,
    /// Acting Club Owner authorizing the adjustment.
    pub actor_user_id: UserId,
    /// Signed virtual chip delta (must be non-zero).
    pub delta_chips: SignedChips,
    /// Mandatory audit reason note visible to the affected member.
    pub reason: String,
    /// Timestamp when recorded.
    pub created_at: Timestamp,
}

/// Immutable manual club ledger adjustment record with audit metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManualLedgerAdjustment {
    /// Unique adjustment identifier.
    pub adjustment_id: AdjustmentId,
    /// Idempotency key of the adjustment.
    pub transfer_id: TransferId,
    /// Club identifier.
    pub club_id: ClubId,
    /// Ledger period in which the adjustment was applied.
    pub period_id: PeriodId,
    /// Member affected by the adjustment.
    pub target_user_id: UserId,
    /// Acting Owner who created the adjustment.
    pub actor_user_id: UserId,
    /// Signed virtual chip delta.
    pub delta_chips: SignedChips,
    /// Mandatory reason note visible in the affected member's ledger history.
    pub reason: String,
    /// Timestamp when recorded.
    pub created_at: Timestamp,
}

/// Cumulative virtual chip accounting summary for a single member within one ledger period.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberPeriodSummary {
    /// Club identifier.
    pub club_id: ClubId,
    /// Period identifier.
    pub period_id: PeriodId,
    /// Member user identifier.
    pub user_id: UserId,
    /// Cumulative `Chips In` across all closed sessions in the period.
    pub total_chips_in: Chips,
    /// Cumulative `Chips Out` across all closed sessions in the period.
    pub total_chips_out: Chips,
    /// Sum of `net_delta` across all closed sessions in the period.
    pub session_net_delta: SignedChips,
    /// Sum of manual ledger adjustments for this member in the period.
    pub manual_adjustment_delta: SignedChips,
    /// Combined period net delta (`session_net_delta + manual_adjustment_delta`).
    pub net_delta: SignedChips,
    /// Total hands played across all sessions in the period.
    pub hands_played: u64,
    /// Count of closed sessions in the period.
    pub sessions_attended: u32,
}

/// Full club period ledger returned to Owners and permitted Managers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClubPeriodLedger {
    /// Period metadata.
    pub period: LedgerPeriod,
    /// Per-member cumulative summaries ordered by `user_id`.
    pub member_summaries: Vec<MemberPeriodSummary>,
    /// Closed session records within this period.
    pub sessions: Vec<SessionChipRecord>,
    /// Manual adjustments applied within this period.
    pub manual_adjustments: Vec<ManualLedgerAdjustment>,
    /// Mid-session stack adjustments applied within this period.
    pub stack_adjustments: Vec<StackAdjustmentRecord>,
}

/// Visibility-restricted personal ledger view for a single member within one period.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberLedgerView {
    /// Period metadata.
    pub period: LedgerPeriod,
    /// Member's cumulative period summary.
    pub summary: MemberPeriodSummary,
    /// Only the member's own closed session records in this period.
    pub sessions: Vec<SessionChipRecord>,
    /// Only manual adjustments targeting this member in this period.
    pub manual_adjustments: Vec<ManualLedgerAdjustment>,
}

/// Request to close the active club period into an immutable historical archive and start a new cycle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClosePeriodRequest {
    /// Club whose active period is being closed.
    pub club_id: ClubId,
    /// Acting Club Owner identifier.
    pub actor_user_id: UserId,
    /// Timestamp when the period closes.
    pub closed_at: Timestamp,
    /// Optional explicit retention deadline (must be `>= closed_at + 90 days`).
    pub retain_until: Option<Timestamp>,
    /// When `true`, rejects period close if any club tables remain open/active.
    pub require_zero_active_tables: bool,
}

/// Immutable read-only historical archive of a closed club ledger period.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoricalPeriodArchive {
    /// Archived period metadata (`status == PeriodStatus::Archived`).
    pub period: LedgerPeriod,
    /// Immutable snapshot of all member summaries at period close.
    pub member_summaries: Vec<MemberPeriodSummary>,
    /// Immutable snapshot of all closed sessions in the period.
    pub sessions: Vec<SessionChipRecord>,
    /// Immutable snapshot of all manual ledger adjustments in the period.
    pub manual_adjustments: Vec<ManualLedgerAdjustment>,
    /// Immutable snapshot of all mid-session stack adjustments in the period.
    pub stack_adjustments: Vec<StackAdjustmentRecord>,
}

/// Result returned when closing and resetting a club ledger period.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClosePeriodResult {
    /// Newly sealed immutable historical period archive.
    pub archived_period: HistoricalPeriodArchive,
    /// Newly opened active period with counters reset to `0`.
    pub new_active_period: LedgerPeriod,
}
