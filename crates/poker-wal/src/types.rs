//! Core types, WAL entries, recovery bundles, and error definitions for `poker-wal`.

use std::collections::BTreeSet;
use std::fmt;
use std::future::Future;
use std::pin::Pin;

use poker_core::{ClubId, EngineCommand, EngineError, GrantId, TableConfig, TableId, TableState};

/// Heap-allocated, `Send`-safe boxed future used by [`crate::WalStore`] without external crates.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Default snapshot cadence in completed hands (`10` hands per spec §1).
pub const DEFAULT_SNAPSHOT_EVERY_N_HANDS: u64 = 10;

/// Default snapshot cadence in wall-clock milliseconds (`5` minutes per spec §1).
pub const DEFAULT_SNAPSHOT_INTERVAL_MS: u64 = 300_000;

/// Idempotent ledger grant/transfer identifier recorded in the WAL.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct TransferId(pub u64);

impl TransferId {
    /// Creates a new [`TransferId`] from a raw `u64`.
    #[inline]
    pub const fn new(id: u64) -> Self {
        Self(id)
    }

    /// Returns the raw `u64` identifier.
    #[inline]
    pub const fn as_u64(self) -> u64 {
        self.0
    }
}

impl From<u64> for TransferId {
    #[inline]
    fn from(value: u64) -> Self {
        Self(value)
    }
}

impl From<GrantId> for TransferId {
    #[inline]
    fn from(value: GrantId) -> Self {
        Self(value.0)
    }
}

impl fmt::Display for TransferId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "tx:{}", self.0)
    }
}

/// Payload stored in each regional append-only WAL record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WalPayload {
    /// Initial table creation metadata (used when replaying without a prior snapshot).
    TableCreated {
        /// Optional owning Club identifier.
        club_id: Option<ClubId>,
        /// Initial validated table configuration.
        config: TableConfig,
    },
    /// Deterministic table state transition command (including `StartHand { rng_seed }`).
    CommandWithSeed(EngineCommand),
    /// Idempotent 15-minute hosting-credit billing tick checkpoint (`tick_index`).
    BillingTick(u64),
    /// Idempotent virtual chip ledger grant checkpoint.
    LedgerGrant(TransferId),
    /// Sensitive payload redacted/scrubbed after snapshot compaction window expiry.
    Scrubbed,
    /// Pre-deal multi-party commit-reveal inputs persisted alongside `StartHand`.
    SeedCeremonyInputs {
        /// Hand identifier this proof belongs to.
        hand_id: poker_core::HandId,
        /// Complete seed ceremony proof (server seed + commit + final seed + seat contributions).
        proof: poker_core::HandSeedProof,
    },
}

/// Single ordered Write-Ahead Log record keyed by `(table_id, wal_seq)`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WalEntry {
    /// Table identifier.
    pub table_id: TableId,
    /// Monotonic 1-based WAL sequence number per table.
    pub wal_seq: u64,
    /// Authoritative timestamp in milliseconds when the entry was emitted.
    pub timestamp_ms: u64,
    /// Transition or checkpoint payload.
    pub payload: WalPayload,
}

/// Periodic compressed (and optionally encrypted) table snapshot stored at `wal_seq`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WalSnapshotRecord {
    /// Table identifier.
    pub table_id: TableId,
    /// WAL sequence number covered by this snapshot.
    pub wal_seq: u64,
    /// Timestamp in milliseconds when the snapshot was captured.
    pub timestamp_ms: u64,
    /// Serialized, compressed (and optionally encrypted) snapshot bytes.
    pub data: Vec<u8>,
}

/// Latest snapshot plus all subsequent WAL entries required to reconstruct a table.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryBundle {
    /// Table identifier.
    pub table_id: TableId,
    /// Latest durable snapshot if one has been persisted.
    pub snapshot: Option<WalSnapshotRecord>,
    /// WAL entries strictly after `snapshot.wal_seq` (or from `wal_seq = 1` if `snapshot` is `None`).
    pub entries: Vec<WalEntry>,
    /// Highest WAL or snapshot timestamp observed prior to failover.
    pub last_wal_timestamp_ms: u64,
}

/// Snapshot persistence cadence policy (`10` hands or `5` minutes by default).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct SnapshotPolicy {
    /// Take a snapshot every `N` completed hands (`0` disables hand-count trigger).
    pub every_n_hands: u64,
    /// Take a snapshot when elapsed milliseconds since the last snapshot reaches `interval_ms` (`0` disables).
    pub interval_ms: u64,
}

impl Default for SnapshotPolicy {
    fn default() -> Self {
        Self {
            every_n_hands: DEFAULT_SNAPSHOT_EVERY_N_HANDS,
            interval_ms: DEFAULT_SNAPSHOT_INTERVAL_MS,
        }
    }
}

/// Result of deterministic crash recovery via [`crate::rehydrate`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveredTable {
    /// Reconstructed [`TableState`] with active turn/grace/RIT/waitlist deadlines extended by `downtime_ms`.
    pub state: TableState,
    /// Highest WAL sequence number applied.
    pub wal_seq: u64,
    /// Timestamp of the last durable WAL entry or snapshot before failover.
    pub last_wal_timestamp_ms: u64,
    /// Failover downtime in milliseconds (`now_ms.saturating_sub(last_wal_timestamp_ms)`).
    pub downtime_ms: u64,
    /// Idempotent set of already-billed 15-minute `tick_index` checkpoints.
    pub applied_billing_ticks: BTreeSet<u64>,
    /// Idempotent set of already-recorded [`TransferId`] ledger grant checkpoints.
    pub applied_ledger_grants: BTreeSet<TransferId>,
    /// Rehydrated commit-reveal seed proofs keyed by `HandId`.
    pub seed_proofs: std::collections::BTreeMap<poker_core::HandId, poker_core::HandSeedProof>,
}

/// Errors produced by [`crate::WalStore`], snapshot codecs, encryption, and recovery.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WalError {
    /// WAL sequence number was not contiguous (`expected` vs `actual`).
    NonContiguousSeq {
        /// Next expected sequence number.
        expected: u64,
        /// Sequence number provided by caller.
        actual: u64,
    },
    /// Table has no WAL history or initial creation entry.
    TableNotFound(TableId),
    /// Snapshot or WAL frame bytes were truncated, malformed, or failed CRC32 verification.
    CorruptedPayload(String),
    /// Snapshot encryption or authentication failed.
    Encryption(String),
    /// Deterministic poker engine rejected a replayed command.
    Engine(EngineError),
    /// Attempted to snapshot or recover without a required base state / seed context.
    MissingBaseState,
    /// Synthetic fault injected by [`crate::FaultInjectingWalStore`].
    FaultInjected(&'static str),
}

impl fmt::Display for WalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NonContiguousSeq { expected, actual } => {
                write!(f, "non-contiguous wal_seq: expected {expected}, got {actual}")
            }
            Self::TableNotFound(id) => write!(f, "no WAL entries found for table {}", id.0),
            Self::CorruptedPayload(msg) => write!(f, "corrupted WAL payload: {msg}"),
            Self::Encryption(msg) => write!(f, "WAL encryption error: {msg}"),
            Self::Engine(err) => write!(f, "engine error during WAL replay: {err}"),
            Self::MissingBaseState => {
                write!(f, "missing base TableState or TableCreated entry in WAL")
            }
            Self::FaultInjected(msg) => write!(f, "injected WAL fault: {msg}"),
        }
    }
}

impl std::error::Error for WalError {}

impl From<EngineError> for WalError {
    fn from(value: EngineError) -> Self {
        Self::Engine(value)
    }
}
