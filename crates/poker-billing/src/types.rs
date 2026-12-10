//! Core domain types, constants, and errors for `poker-billing`.
//!
//! All monetary accounting in this crate uses integer [`CentiCredits`] (`u64`)
//! where `1 Credit = 100 CentiCredits`, and pricing is strictly stake-independent
//! (determined only by [`TableTier`] and 15-minute runtime ticks).

use std::fmt;

/// Integer sub-unit for Hosting Credits (`1 Credit = 100 CentiCredits`).
pub type CentiCredits = u64;

/// Number of [`CentiCredits`] in one whole Hosting Credit.
pub const CENTI_CREDITS_PER_CREDIT: CentiCredits = 100;

/// One-time free starter grant per verified new account (`4.00 Credits`).
pub const STARTER_GRANT_CENTI_CREDITS: CentiCredits = 400;

/// Hourly burn rate for a [`TableTier::Standard`] table (`1.00 Credit / hour`).
pub const STANDARD_HOURLY_CENTI_CREDITS: CentiCredits = 100;

/// 15-minute tick cost for a [`TableTier::Standard`] table (`0.25 Credits / tick`).
pub const STANDARD_TICK_CENTI_CREDITS: CentiCredits = 25;

/// Hourly burn rate for a [`TableTier::Pro`] table (`2.00 Credits / hour`).
pub const PRO_HOURLY_CENTI_CREDITS: CentiCredits = 200;

/// 15-minute tick cost for a [`TableTier::Pro`] table (`0.50 Credits / tick`).
pub const PRO_TICK_CENTI_CREDITS: CentiCredits = 50;

/// Duration of a single billing tick in seconds (`15 minutes`).
pub const BILLING_TICK_DURATION_SECS: u64 = 15 * 60;

/// Duration of a single billing tick in milliseconds (`15 minutes`).
pub const BILLING_TICK_DURATION_MS: u64 = 900_000;

/// Minimum runway hours required in the funding wallet during table preflight.
pub const PREFLIGHT_MIN_HOURS: u64 = 1;

/// Aggregate runway threshold (in seconds) triggering the 15-minute low-balance warning.
pub const LOW_BALANCE_WARNING_15M_SECS: u64 = 15 * 60;

/// Aggregate runway threshold (in seconds) triggering the 5-minute low-balance warning.
pub const LOW_BALANCE_WARNING_5M_SECS: u64 = 5 * 60;

/// Grace window (in milliseconds) preserved when a table pauses due to zero balance (`10 minutes`).
pub const ZERO_BALANCE_GRACE_WINDOW_MS: u64 = 600_000;

/// Consecutive idle duration (in seconds) with `< 2` active players before auto-pause (`15 minutes`).
pub const IDLE_AUTO_PAUSE_SECS: u64 = 15 * 60;

/// Number of seconds per UTC day used for Manager daily spend cap windows.
pub const SECONDS_PER_DAY: u64 = 86_400;

/// Minimum seated funded players required before billing ticks begin.
pub const MIN_PLAYERS_FOR_BILLING: usize = 2;

/// Converts whole Hosting Credits into [`CentiCredits`], returning `None` on overflow.
pub const fn credits_to_centi_credits(credits: u64) -> Option<CentiCredits> {
    credits.checked_mul(CENTI_CREDITS_PER_CREDIT)
}

/// Computes the UTC day index (`timestamp_secs / 86_400`) for daily spend cap accounting.
pub const fn day_index_from_secs(timestamp_secs: u64) -> u64 {
    timestamp_secs / SECONDS_PER_DAY
}

/// Returns `true` when table billing should begin: at least 2 funded players seated and the first hand dealt.
pub const fn should_start_billing(seated_funded_players: usize, first_hand_dealt: bool) -> bool {
    seated_funded_players >= MIN_PLAYERS_FOR_BILLING && first_hand_dealt
}

macro_rules! define_id {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $name(pub String);

        impl $name {
            /// Creates a new identifier from a string-like value.
            pub fn new(value: impl Into<String>) -> Self {
                Self(value.into())
            }

            /// Returns the underlying string slice.
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl From<&str> for $name {
            fn from(value: &str) -> Self {
                Self(value.to_owned())
            }
        }

        impl From<String> for $name {
            fn from(value: String) -> Self {
                Self(value)
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }
    };
}

define_id!(
    /// Unique identifier for a user account (Club Owner, Manager, or Standalone Host).
    UserId
);

define_id!(
    /// Unique identifier for a poker table instance.
    TableId
);

define_id!(
    /// Unique identifier for a private Club.
    ClubId
);

define_id!(
    /// Optional deployment region identifier (for example `ap-south-1`).
    RegionId
);

/// Stake-independent table hosting tier.
///
/// Pricing depends strictly on the feature tier (`Standard` vs `Pro`) and active
/// 15-minute runtime ticks—never on blind sizes, stakes, or pot amounts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TableTier {
    /// Standard tier: 2–6 seats, NLH, 100 CentiCredits/hr (`25` per 15-min tick).
    Standard,
    /// Pro tier: 2–9 seats, NLH + PLO4, modifiers, 200 CentiCredits/hr (`50` per 15-min tick).
    Pro,
}

impl TableTier {
    /// Returns the hourly Hosting Credit cost in [`CentiCredits`].
    pub const fn hourly_cost(self) -> CentiCredits {
        match self {
            Self::Standard => STANDARD_HOURLY_CENTI_CREDITS,
            Self::Pro => PRO_HOURLY_CENTI_CREDITS,
        }
    }

    /// Returns the 15-minute billing tick cost in [`CentiCredits`].
    pub const fn tick_cost(self) -> CentiCredits {
        match self {
            Self::Standard => STANDARD_TICK_CENTI_CREDITS,
            Self::Pro => PRO_TICK_CENTI_CREDITS,
        }
    }

    /// Returns the minimum wallet balance required during table launch preflight (`>= 1 hour`).
    pub const fn preflight_required_credits(self) -> CentiCredits {
        self.hourly_cost() * PREFLIGHT_MIN_HOURS
    }
}

/// Payment or grant origin for Hosting Credit receipts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ReceiptProvider {
    /// Apple App Store in-app purchase receipt.
    AppleIap,
    /// Google Play Billing purchase receipt.
    GooglePlay,
    /// Synced web checkout receipt.
    WebCheckout,
    /// One-time new host starter grant (`400` CentiCredits).
    StarterGrant,
}

/// Consumable Hosting Credit pack SKU definition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreditPack {
    /// Canonical store product SKU.
    pub sku: String,
    /// Credits granted in [`CentiCredits`].
    pub centi_credits: CentiCredits,
}

impl CreditPack {
    /// Returns the standard MVP consumable credit packs (10, 45, and 125 Credits).
    pub fn mvp_catalog() -> Vec<Self> {
        vec![
            Self {
                sku: "pack_starter_10".to_owned(),
                centi_credits: 1_000,
            },
            Self {
                sku: "pack_regular_45".to_owned(),
                centi_credits: 4_500,
            },
            Self {
                sku: "pack_club_125".to_owned(),
                centi_credits: 12_500,
            },
        ]
    }
}

/// Unverified store/web purchase payload submitted for verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawReceipt {
    /// Store or grant provider.
    pub provider: ReceiptProvider,
    /// Provider-unique external transaction identifier.
    pub external_tx_id: String,
    /// Target Owner account receiving the Hosting Credits.
    pub owner_id: UserId,
    /// Product SKU associated with the purchase.
    pub product_sku: String,
    /// Opaque store token or signature payload.
    pub payload_token: String,
    /// Unix timestamp in seconds when the receipt was issued.
    pub issued_at_secs: u64,
}

/// Store-verified credit grant receipt ready for idempotent wallet application.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedReceipt {
    /// Store or grant provider.
    pub provider: ReceiptProvider,
    /// Provider-unique external transaction identifier (`(provider, external_tx_id)` is unique).
    pub external_tx_id: String,
    /// Target Owner account receiving the Hosting Credits.
    pub owner_id: UserId,
    /// Verified Hosting Credits to grant in [`CentiCredits`].
    pub centi_credits: CentiCredits,
    /// Optional verified product SKU.
    pub product_sku: Option<String>,
    /// Unix timestamp in seconds when verification completed.
    pub verified_at_secs: u64,
}

/// Result of verifying and applying a raw purchase receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptGrantOutcome {
    /// Owner's Hosting Credit balance after processing the receipt.
    pub new_balance: CentiCredits,
    /// Amount newly credited during this call (`0` if the receipt was a duplicate replay).
    pub credited_amount: CentiCredits,
    /// `true` when `(provider, external_tx_id)` had already been granted previously.
    pub already_processed: bool,
}

/// Spend cap configuration for a Club Manager drawing from an Owner's wallet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagerSpendCapConfig {
    /// Club Owner whose wallet is being protected.
    pub owner_id: UserId,
    /// Optional Club scope (`None` applies across any table under `owner_id`).
    pub club_id: Option<ClubId>,
    /// Manager user identifier subject to the caps.
    pub manager_id: UserId,
    /// Maximum [`CentiCredits`] the Manager may spend per UTC day across tables.
    pub daily_cap: Option<CentiCredits>,
    /// Maximum [`CentiCredits`] the Manager may spend on a single table.
    pub per_table_cap: Option<CentiCredits>,
}

/// Identifies which Manager spend cap threshold was reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ManagerCapKind {
    /// Daily aggregate spend limit across tables launched by the Manager.
    Daily,
    /// Per-table lifetime spend limit for a table launched by the Manager.
    PerTable,
}

/// Pre-flight billing validation request executed before opening a table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchBillingCheck {
    /// Funding Club Owner or Standalone Host.
    pub owner_id: UserId,
    /// Actor launching the table (either `owner_id` or a delegated Club Manager).
    pub launched_by: UserId,
    /// Optional Club identifier (`None` for Standalone tables).
    pub club_id: Option<ClubId>,
    /// Identifier of the table being launched.
    pub table_id: TableId,
    /// Stake-independent hosting tier.
    pub tier: TableTier,
    /// Optional deployment region metadata.
    pub region: Option<RegionId>,
    /// Current Unix timestamp in seconds.
    pub timestamp_secs: u64,
}

/// Pre-flight approval metadata returned when a table launch passes billing checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BillingApproval {
    /// Approved table identifier.
    pub table_id: TableId,
    /// Funding Owner identifier.
    pub owner_id: UserId,
    /// Approved hosting tier.
    pub tier: TableTier,
    /// Per-tick cost in [`CentiCredits`].
    pub tick_cost: CentiCredits,
    /// Current Owner wallet balance at approval time.
    pub owner_balance: CentiCredits,
    /// Remaining Manager daily cap headroom, if a Manager daily cap applies.
    pub manager_daily_remaining: Option<CentiCredits>,
    /// Remaining Manager per-table cap headroom, if a Manager per-table cap applies.
    pub manager_table_remaining: Option<CentiCredits>,
}

/// Request to atomically deduct one 15-minute hosting tick for an active table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChargeTickRequest {
    /// Funding Owner identifier.
    pub owner_id: UserId,
    /// Actor who launched the table (`owner_id` or delegated Manager).
    pub launched_by: UserId,
    /// Optional Club identifier.
    pub club_id: Option<ClubId>,
    /// Active table identifier.
    pub table_id: TableId,
    /// Stake-independent hosting tier.
    pub tier: TableTier,
    /// Monotonic per-table 15-minute tick index (`0, 1, 2, ...`).
    pub tick_index: u64,
    /// Optional deployment region metadata.
    pub region: Option<RegionId>,
    /// Current Unix timestamp in seconds.
    pub timestamp_secs: u64,
}

/// Reason a table transitioned into a billing-paused state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PauseReason {
    /// Shared Owner wallet reached zero / insufficient credits for the next tick.
    HostingCreditsDepleted,
    /// Delegated Manager reached their daily or per-table spend cap.
    ManagerSpendCapReached {
        /// Which cap limit was hit.
        kind: ManagerCapKind,
    },
    /// Fewer than 2 active players remained seated for 15 consecutive minutes.
    IdleInsufficientPlayers,
    /// Explicitly paused by the Host or Floor Admin.
    HostPaused,
}

/// Marker emitted when a table should pause billing while preserving game state as applicable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TablePauseMarker {
    /// Affected table identifier.
    pub table_id: TableId,
    /// Cause of the pause.
    pub reason: PauseReason,
    /// Grace window in milliseconds (`600_000` for zero-balance top-up preservation).
    pub grace_window_ms: Option<u64>,
    /// Unix timestamp in seconds when the pause marker was recorded.
    pub paused_at_secs: u64,
}

/// Current billing lifecycle status for a table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TableBillingStatus {
    /// Preflight passed; waiting for `>= 2` funded players and first hand dealt.
    PendingFirstHand,
    /// Actively burning 15-minute hosting ticks.
    Active,
    /// Paused with an explanatory marker.
    Paused(TablePauseMarker),
    /// Table closed and removed from active aggregate burn rate.
    Closed,
}

/// Read-only billing metadata and status snapshot for a registered table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableBillingInfo {
    /// Table identifier.
    pub table_id: TableId,
    /// Funding Owner identifier.
    pub owner_id: UserId,
    /// Actor who launched the table (`owner_id` or Manager).
    pub launched_by: UserId,
    /// Optional Club identifier.
    pub club_id: Option<ClubId>,
    /// Stake-independent hosting tier.
    pub tier: TableTier,
    /// Optional deployment region identifier.
    pub region: Option<RegionId>,
    /// Current billing lifecycle status.
    pub status: TableBillingStatus,
}

/// Aggregate runway warning threshold across all active tables of an Owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RunwayWarning {
    /// More than 15 minutes of aggregate runway remain (or no active tables).
    None,
    /// Aggregate runway is at or below 15 minutes (`<= 900s` and `> 300s`).
    FifteenMinutes,
    /// Aggregate runway is at or below 5 minutes (`<= 300s` and `> 0s`).
    FiveMinutes,
    /// Balance is `0` while at least one table is active.
    Exhausted,
}

/// Aggregate runway estimate across all currently active tables funded by `owner_id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunwayEstimate {
    /// Funding Owner identifier.
    pub owner_id: UserId,
    /// Current wallet balance in [`CentiCredits`].
    pub balance: CentiCredits,
    /// Count of tables currently in [`TableBillingStatus::Active`].
    pub active_table_count: usize,
    /// Combined hourly burn rate across all active tables.
    pub total_hourly_burn: CentiCredits,
    /// Combined 15-minute tick burn rate across all active tables.
    pub total_tick_burn: CentiCredits,
    /// Estimated remaining seconds across all active tables (`None` when `active_table_count == 0`).
    pub remaining_seconds: Option<u64>,
    /// Estimated remaining whole minutes across all active tables (`None` when `active_table_count == 0`).
    pub remaining_minutes: Option<u64>,
    /// Current warning level derived from `remaining_seconds`.
    pub warning: RunwayWarning,
    /// Distinct recipients to notify (`owner_id` + Managers of active tables).
    pub recipients: Vec<UserId>,
}

/// Outcome of an atomic [`BillingPort::charge_tick`](crate::BillingPort::charge_tick) operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TickOutcome {
    /// Tick was deducted (or replayed idempotently from prior deduction).
    Charged {
        /// Table that was charged.
        table_id: TableId,
        /// Tick index that was charged.
        tick_index: u64,
        /// Amount deducted in [`CentiCredits`].
        amount_charged: CentiCredits,
        /// Wallet balance remaining after deduction.
        remaining_balance: CentiCredits,
        /// `true` if `(table_id, tick_index)` was already deducted earlier and replayed idempotently.
        idempotent_replay: bool,
        /// Updated aggregate runway across all active tables for this Owner.
        runway: RunwayEstimate,
        /// Warning level newly crossed by this tick, if any.
        newly_emitted_warning: Option<RunwayWarning>,
    },
    /// Shared Owner wallet lacked sufficient credits for the tick; table must complete its current hand and pause.
    BalanceExhausted {
        /// Table whose tick could not be funded.
        table_id: TableId,
        /// Unpaid tick index.
        tick_index: u64,
        /// Credits required for the tick.
        required: CentiCredits,
        /// Remaining wallet balance (`< required`).
        remaining_balance: CentiCredits,
        /// Graceful pause marker (`HostingCreditsDepleted`, `600_000` ms grace window).
        pause_marker: TablePauseMarker,
    },
    /// Delegated Manager reached their daily or per-table spend cap; table must finish current hand and pause.
    ManagerCapExceeded {
        /// Table whose tick exceeded the Manager cap.
        table_id: TableId,
        /// Unpaid tick index.
        tick_index: u64,
        /// Which spend cap was exceeded.
        kind: ManagerCapKind,
        /// Configured cap limit in [`CentiCredits`].
        cap: CentiCredits,
        /// Amount already spent within the cap scope.
        spent: CentiCredits,
        /// Credits required for this tick.
        required: CentiCredits,
        /// Pause marker (`ManagerSpendCapReached`).
        pause_marker: TablePauseMarker,
    },
}

/// Notification emitted by the billing service for host/manager UI toasts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BillingNotification {
    /// Low-balance runway warning (`15m`, `5m`, or `Exhausted`) addressed to Owner + active Managers.
    LowBalanceWarning {
        /// Funding Owner identifier.
        owner_id: UserId,
        /// Target recipients (`owner_id` + active table Managers).
        recipients: Vec<UserId>,
        /// Threshold reached.
        level: RunwayWarning,
        /// Estimated remaining seconds across active tables.
        remaining_seconds: u64,
        /// Unix timestamp in seconds when emitted.
        timestamp_secs: u64,
    },
    /// Table transitioned to a paused state (for example due to idle auto-pause or depleted credits).
    TablePaused {
        /// Funding Owner identifier.
        owner_id: UserId,
        /// Target recipients (`owner_id` + table Manager if any).
        recipients: Vec<UserId>,
        /// Pause details.
        pause_marker: TablePauseMarker,
    },
}

/// Read-only snapshot of an Owner's Shared Wallet state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnerWalletSnapshot {
    /// Owner identifier.
    pub owner_id: UserId,
    /// Current Hosting Credit balance in [`CentiCredits`].
    pub balance: CentiCredits,
    /// Whether the one-time `400` CentiCredit starter grant has been claimed.
    pub starter_grant_claimed: bool,
    /// Identifiers of tables currently in [`TableBillingStatus::Active`].
    pub active_tables: Vec<TableId>,
}

/// Errors returned by [`BillingPort`](crate::BillingPort) and [`ReceiptVerifier`](crate::ReceiptVerifier) operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BillingError {
    /// Owner wallet has fewer credits than required.
    InsufficientCredits {
        /// Required amount in [`CentiCredits`].
        required: CentiCredits,
        /// Available balance in [`CentiCredits`].
        available: CentiCredits,
    },
    /// Manager daily spend cap does not allow the operation.
    ManagerDailyCapExceeded {
        /// Manager user identifier.
        manager_id: UserId,
        /// Configured daily cap in [`CentiCredits`].
        cap: CentiCredits,
        /// Already spent today in [`CentiCredits`].
        spent: CentiCredits,
        /// Additional amount required.
        required: CentiCredits,
    },
    /// Manager per-table spend cap does not allow the operation.
    ManagerPerTableCapExceeded {
        /// Manager user identifier.
        manager_id: UserId,
        /// Table identifier.
        table_id: TableId,
        /// Configured per-table cap in [`CentiCredits`].
        cap: CentiCredits,
        /// Already spent on this table in [`CentiCredits`].
        spent: CentiCredits,
        /// Additional amount required.
        required: CentiCredits,
    },
    /// Account has already claimed its one-time 400 CentiCredit starter grant.
    StarterGrantAlreadyClaimed {
        /// Owner identifier.
        owner_id: UserId,
    },
    /// Store receipt failed cryptographic, token, or SKU verification.
    InvalidReceipt {
        /// Provider that rejected or failed verification.
        provider: ReceiptProvider,
        /// Failure explanation.
        reason: String,
    },
    /// Duplicate `(provider, external_tx_id)` conflicted with previously stored receipt metadata.
    ReceiptConflict {
        /// Provider of the conflicting receipt.
        provider: ReceiptProvider,
        /// External transaction identifier.
        external_tx_id: String,
        /// Conflict explanation.
        reason: String,
    },
    /// Invalid request parameter or state transition.
    InvalidInput {
        /// Validation failure explanation.
        reason: String,
    },
    /// Referenced table has not been registered with the billing service.
    TableNotFound {
        /// Missing table identifier.
        table_id: TableId,
    },
    /// Zero-balance 10-minute grace window expired before top-up/resume.
    GraceWindowExpired {
        /// Table identifier.
        table_id: TableId,
        /// Elapsed milliseconds since pause.
        elapsed_ms: u64,
        /// Allowed grace window in milliseconds.
        grace_window_ms: u64,
    },
    /// Unexpected internal synchronization or backend error.
    InternalError {
        /// Diagnostic description.
        reason: String,
    },
}

impl fmt::Display for BillingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InsufficientCredits { required, available } => write!(
                f,
                "insufficient hosting credits: required {required} centi-credits, available {available}"
            ),
            Self::ManagerDailyCapExceeded {
                manager_id,
                cap,
                spent,
                required,
            } => write!(
                f,
                "manager {manager_id} daily cap exceeded: cap={cap}, spent={spent}, required={required}"
            ),
            Self::ManagerPerTableCapExceeded {
                manager_id,
                table_id,
                cap,
                spent,
                required,
            } => write!(
                f,
                "manager {manager_id} per-table cap exceeded on {table_id}: cap={cap}, spent={spent}, required={required}"
            ),
            Self::StarterGrantAlreadyClaimed { owner_id } => {
                write!(f, "starter grant already claimed for owner {owner_id}")
            }
            Self::InvalidReceipt { provider, reason } => {
                write!(f, "invalid {provider:?} receipt: {reason}")
            }
            Self::ReceiptConflict {
                provider,
                external_tx_id,
                reason,
            } => write!(
                f,
                "receipt conflict for ({provider:?}, {external_tx_id}): {reason}"
            ),
            Self::InvalidInput { reason } => write!(f, "invalid billing input: {reason}"),
            Self::TableNotFound { table_id } => write!(f, "table not found: {table_id}"),
            Self::GraceWindowExpired {
                table_id,
                elapsed_ms,
                grace_window_ms,
            } => write!(
                f,
                "grace window expired for table {table_id}: elapsed {elapsed_ms}ms > {grace_window_ms}ms"
            ),
            Self::InternalError { reason } => write!(f, "internal billing error: {reason}"),
        }
    }
}

impl std::error::Error for BillingError {}
