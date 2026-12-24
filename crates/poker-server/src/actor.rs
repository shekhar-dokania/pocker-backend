//! Single-writer `TableActor`, delta ring buffer (`N = 128`), `SessionMeter`, and proto projection.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc as tokio_mpsc, oneshot};

use poker_auth::{ConnId, ModerationContext, ModerationFilter};
use poker_billing::{
    should_start_billing, BillingPort, ChargeTickRequest, RegionId, TableTier, TickOutcome,
};
use poker_clubs::{ClubPort, FloorPermission};
use poker_core::{
    project_view, BetAction, ClubId, EngineCommand, EngineEvent, GrantId, HandId, HandSeedProof,
    PlayerView, PreAction, ProjectedHoleCards, SeedContribution, ShowMask as CoreShowMask,
    StackGrantSource, Street as CoreStreet, TableConfig, TableId, TablePhase, TableState,
    TimelineEventKind, UserId, Variant,
};
use poker_eval::{compute_all_in_equity_bps, hex_encode, Card, EquityVariant};
use poker_history::HistorySink;
use poker_ledger::{LedgerPort, PlayerSessionClose, SessionId, TransferId};
use poker_proto::{
    plan_hydration, ActionAck, ActionApplied, ActionKind, ActionRejectReason, BoardPotAward,
    ChatContent, ChatEvent, ClientEnvelope, ClientPayload, DealEvent, DoubleBoardAwardEvent,
    FloorControlKind, GameVariant, HydrationPlan, JoinOrResume, LowCreditsWarning,
    ModerationNotice, Pong, PotView, PreActionKind, RabbitHuntEvent, RevealedHand, RitChoiceKind,
    RitDecisionKind, RitOfferEvent, RitSeatChoice, SeatSeedCommit, SeatSignal, SeatStatus,
    SeatView, SeedCeremonyEvent, SeedCeremonyPhase, SeedCommitCmd, SeedRevealCmd, ServerEnvelope,
    ServerPayload, SessionNotice, SessionNoticeKind, ShowMask as ProtoShowMask, SignalMapUpdate,
    SignalQuality, Street as ProtoStreet, TableDelta, TableDeltaKind, TablePausedNotice,
    TableSnapshot, TakenOverByNewDevice, DELTA_RING_BUFFER_CAPACITY,
};
use poker_wal::{
    BoxFuture as WalBoxFuture, SnapshotPolicy, WalCipher, WalEntry, WalError, WalSnapshotRecord,
    WalStore, WalTableSession,
};

use crate::executor::{block_on, now_ms, now_secs, spawn_task};
use crate::routing::RegionDirectory;
use crate::ws::BoundedWsOutbound;

/// Object-safe wrapper around `Arc<dyn WalStore>` for [`WalTableSession`].
#[derive(Clone)]
pub struct SharedWalStore(pub Arc<dyn WalStore>);

impl WalStore for SharedWalStore {
    fn append(&self, entry: WalEntry) -> WalBoxFuture<'_, Result<u64, WalError>> {
        self.0.append(entry)
    }

    fn save_snapshot(
        &self,
        table_id: TableId,
        wal_seq: u64,
        snapshot: &[u8],
    ) -> WalBoxFuture<'_, Result<(), WalError>> {
        self.0.save_snapshot(table_id, wal_seq, snapshot)
    }

    fn load_recovery_stream(
        &self,
        table_id: TableId,
    ) -> WalBoxFuture<'_, Result<poker_wal::RecoveryBundle, WalError>> {
        self.0.load_recovery_stream(table_id)
    }

    fn scrub_expired_entries(
        &self,
        table_id: TableId,
        up_to_seq: u64,
    ) -> WalBoxFuture<'_, Result<usize, WalError>> {
        self.0.scrub_expired_entries(table_id, up_to_seq)
    }
}

/// Maximum number of delegated co-hosts permitted per table.
pub const MAX_TABLE_CO_HOSTS: usize = 8;

/// Static and lifecycle metadata for a hosted table.
#[derive(Clone, Debug)]
pub struct TableMetadata {
    /// Numeric table ID.
    pub table_id: TableId,
    /// Human-readable table name.
    pub table_name: String,
    /// Optional club ID (`None` for standalone rooms).
    pub club_id: Option<ClubId>,
    /// Owner/Host user ID whose Shared Wallet funds hosting credits.
    pub owner_id: UserId,
    /// Launching user ID (Owner or delegated Manager).
    pub launched_by: UserId,
    /// Stake-independent billing tier (`Standard` or `Pro`).
    pub tier: TableTier,
    /// Home region identifier (e.g. `"ap-south-1"`).
    pub region: String,
    /// Optional 6-character standalone room code.
    pub room_code: Option<String>,
    /// Creation timestamp in milliseconds.
    pub created_at_ms: u64,
    /// When `true`, this is an ephemeral Quick Seat table with server-side opponents,
    /// zero billing, zero Postgres persistence, and bounded in-memory hand history.
    pub is_quick_seat: bool,
    /// Owning Club Tournament ID when this table is a tournament child table.
    pub tournament_id: Option<u64>,
    /// Owning Club Tournament name when this table is a tournament child table.
    pub tournament_name: Option<String>,
    /// Sorted list of delegated per-table co-host user IDs.
    pub co_host_user_ids: Vec<u64>,
}

/// One player session row in a table-level ledger (either live seated or closed).
#[derive(Clone, Debug)]
pub struct TableLedgerSessionEntry {
    /// Player user ID.
    pub user_id: UserId,
    /// Player display name.
    pub display_name: String,
    /// Total chips bought in during this sit-down session.
    pub chips_in: u64,
    /// Current stack (if seated) or final cash-out (if stood up / terminated).
    pub chips_out: u64,
    /// Net delta (`chips_out - chips_in`).
    pub net_delta: i64,
    /// Number of hands played during this sit-down session.
    pub hands_played: u32,
    /// Whether the player is currently seated at the table.
    pub is_seated: bool,
    /// Close timestamp in ms (`None` while seated).
    pub closed_at_ms: Option<u64>,
}

/// Live snapshot of a running table's ledger (closed sessions + currently seated players).
#[derive(Clone, Debug)]
pub struct TableLedgerSnapshot {
    /// Whether termination has been requested and is waiting for the current hand to finish.
    pub terminating: bool,
    /// All closed sessions and currently seated live entries.
    pub entries: Vec<TableLedgerSessionEntry>,
    /// Cumulative virtual play chips collected into the Club Pool for this table.
    pub club_pool_collected: u64,
}

/// Outcome of an admin/manager/host table termination request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TerminateTableOutcome {
    /// No hand was in progress; the table flushed all seated stacks and closed immediately.
    TerminatedNow,
    /// A hand was in progress; termination is scheduled as soon as the hand settles.
    ScheduledAfterHand,
}

/// Async callback invoked whenever a player stands up and closes a table session.
pub type TableSessionClosedHook = Arc<
    dyn Fn(
            TableId,
            Option<ClubId>,
            TableLedgerSessionEntry,
        ) -> Pin<Box<dyn Future<Output = ()> + Send>>
        + Send
        + Sync,
>;

/// Async callback invoked when a table finishes terminating (immediately or after the final hand).
/// Arguments: `(table_id, newly_flushed_seated_sessions, all_table_sessions, terminated_at_ms, club_pool_collected)`.
pub type TableFinalizedHook = Arc<
    dyn Fn(
            TableId,
            Vec<TableLedgerSessionEntry>,
            Vec<TableLedgerSessionEntry>,
            u64,
            u64,
        ) -> Pin<Box<dyn Future<Output = ()> + Send>>
        + Send
        + Sync,
>;

/// Shared live user avatar registry (`UserId -> preset avatar_id`).
pub type AvatarRegistry = Arc<std::sync::RwLock<HashMap<UserId, String>>>;

/// Kind of pending chip request awaiting floor/host approval.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum ChipRequestKind {
    /// Initial table buy-in / seat request.
    BuyIn,
    /// Mid-session stack top-up / reload request.
    Reload,
}

impl ChipRequestKind {
    /// Canonical wire string (`"buy_in"` or `"reload"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BuyIn => "buy_in",
            Self::Reload => "reload",
        }
    }
}

mod serde_user_id {
    use poker_core::UserId;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(uid: &UserId, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u64(uid.0)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<UserId, D::Error> {
        u64::deserialize(d).map(UserId)
    }
}

/// Pending buy-in or reload request queued on a [`TableActor`] when `require_buyin_approval` is enabled.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PendingChipRequest {
    /// Monotonic per-table request identifier.
    pub request_id: u64,
    /// Buy-in or reload.
    pub kind: ChipRequestKind,
    /// Requesting player user ID.
    #[serde(with = "serde_user_id")]
    pub user_id: UserId,
    /// Display name snapshot.
    pub display_name: String,
    /// Target seat index (`0..max_seats`).
    pub seat: u8,
    /// Requested chip amount.
    pub amount: u64,
    /// Request submission timestamp in milliseconds.
    pub created_at_ms: u64,
}

/// Resolution result returned after floor/host decides a [`PendingChipRequest`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DecidedChipRequest {
    /// Decided request identifier.
    pub request_id: u64,
    /// Whether the request was approved (`true`) or declined (`false`).
    pub approved: bool,
    /// Buy-in or reload.
    pub kind: ChipRequestKind,
    /// Requesting player user ID.
    pub user_id: UserId,
    /// Requested chip amount.
    pub amount: u64,
}

/// Asynchronous notification event emitted by a running [`TableActor`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TableNotificationEvent {
    /// Target user IDs who should receive this notification.
    pub recipient_user_ids: Vec<u64>,
    /// Event kind (e.g. `TABLE_PLAYER_KICKED`, `LOW_HOSTING_CREDITS`).
    pub kind: String,
    /// Optional owning club ID.
    pub club_id: Option<u64>,
    /// Optional table ID.
    pub table_id: Option<u64>,
    /// Short notification title.
    pub title: String,
    /// Descriptive notification body.
    pub body: String,
    /// Optional user ID to exclude after any club-wide recipient expansion.
    pub exclude_user_id: Option<u64>,
}

/// Optional callback invoked by [`TableActor`] to fan out out-of-band notifications.
pub type TableNotificationHook = Arc<dyn Fn(TableNotificationEvent) + Send + Sync>;

/// Optional callback invoked when `pending_terminate` or `pending_chip_requests` changes.
pub type TableRuntimeStateHook = Arc<
    dyn Fn(TableId, bool, Vec<PendingChipRequest>, u64) -> Pin<Box<dyn Future<Output = ()> + Send>>
        + Send
        + Sync,
>;

/// Structured lifecycle events emitted by a tournament child [`TableActor`] to `TournamentManager`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TournamentTableEvent {
    /// A player busted at the end of a hand (emitted in TDA descending `starting_stack` order).
    PlayerEliminated {
        /// Child table ID.
        table_id: TableId,
        /// Owning tournament ID.
        tournament_id: u64,
        /// Eliminated player user ID.
        player_id: UserId,
        /// Seat vacated.
        seat: u8,
        /// Sorted, deduplicated eliminator user IDs.
        eliminated_by: Vec<UserId>,
        /// Starting stack of the eliminated player at hand start.
        starting_stack: u64,
        /// Completed hand ID.
        hand_id: u64,
    },
    /// A hand finished on a tournament child table (emitted after any `PlayerEliminated` events from the same hand).
    HandCompleted {
        /// Child table ID.
        table_id: TableId,
        /// Owning tournament ID.
        tournament_id: u64,
        /// Completed hand ID.
        hand_id: u64,
        /// Current `(seat, user_id, stack)` snapshot after elimination/flush.
        seated: Vec<(u8, UserId, u64)>,
        /// Whether `pause_after_hand` is currently set on this table.
        pause_after_hand: bool,
    },
    /// Table is idle between hands with `pause_after_hand` active (safe for synchronized break / Hand-for-Hand).
    PausedBetweenHands {
        /// Child table ID.
        table_id: TableId,
        /// Owning tournament ID.
        tournament_id: u64,
    },
}

/// Callback invoked by tournament child [`TableActor`]s when eliminations, hand completions, or breaks settle.
pub type TournamentTableEventHook = Arc<dyn Fn(TournamentTableEvent) + Send + Sync>;

/// Snapshot of a tournament child table's live state used by `TournamentManager`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TournamentChildTableState {
    /// Child table ID.
    pub table_id: TableId,
    /// Current hand counter (`0` before first hand).
    pub hand_number: u64,
    /// Whether a hand or staged all-in runout is active.
    pub hand_in_progress: bool,
    /// Whether the table is paused.
    pub paused: bool,
    /// Whether `pause_after_hand` is set.
    pub pause_after_hand: bool,
    /// Optional current big blind seat index.
    pub current_bb_seat: Option<u8>,
    /// Current table small blind.
    pub small_blind: u64,
    /// Current table big blind.
    pub big_blind: u64,
    /// Current table ante.
    pub ante: u64,
    /// Current table Big Blind Ante flag.
    pub big_blind_ante: bool,
    /// Currently seated `(seat, user_id, display_name, stack)` rows.
    pub seats: Vec<(u8, UserId, String, u64)>,
}

/// Runtime actor state restored from `active_tables` alongside WAL replay.
#[derive(Clone, Debug, Default)]
pub struct RecoveredRuntimeState {
    /// Whether host/admin requested termination after the current hand finishes.
    pub pending_terminate: bool,
    /// Pending buy-in / reload requests awaiting floor/host approval.
    pub pending_chip_requests: Vec<PendingChipRequest>,
    /// Next monotonic `request_id` for pending chip requests.
    pub next_chip_request_id: u64,
    /// Delegated per-table co-host user IDs restored from `active_tables`.
    pub co_host_user_ids: Vec<u64>,
}

/// Minimum outage downtime (ms) that triggers automatic mid-hand pause + recovery push notification.
const RECOVERY_AUTO_PAUSE_DOWNTIME_MS: u64 = 15_000;

/// Port bundle injected into every [`TableActor`].
#[derive(Clone)]
pub struct ActorPorts {
    /// Club RBAC port.
    pub clubs: Arc<dyn ClubPort>,
    /// Virtual chip ledger port.
    pub ledger: Arc<dyn LedgerPort>,
    /// Hosting credit billing port.
    pub billing: Arc<dyn BillingPort>,
    /// Async hand history sink.
    pub history_sink: Arc<dyn HistorySink>,
    /// Region lease directory.
    pub directory: Arc<RegionDirectory>,
    /// UGC chat profanity filter.
    pub moderation: ModerationFilter,
    /// Optional hook to persist closed per-table player sessions.
    pub on_session_closed: Option<TableSessionClosedHook>,
    /// Optional hook to persist lightweight actor runtime state (`pending_terminate`, `pending_chip_requests`).
    pub on_runtime_state_changed: Option<TableRuntimeStateHook>,
    /// Optional hook to emit out-of-band table/billing notifications.
    pub on_notify: Option<TableNotificationHook>,
    /// Live user avatar lookup (`UserId -> avatar_id`).
    pub avatars: AvatarRegistry,
    /// Optional cleanup callback invoked when an abandoned Quick Seat table expires.
    pub on_quick_seat_expired: Option<Arc<dyn Fn(TableId) + Send + Sync>>,
    /// Optional async LLM client for organic Quick Seat opponent chat.
    pub quick_seat_llm: Option<Arc<crate::quick_seat_llm::QuickSeatLlmClient>>,
    /// Optional tournament coordinator callback for tournament child tables.
    pub on_tournament_event: Option<TournamentTableEventHook>,
    /// Optional at-rest envelope cipher for WAL snapshots.
    pub wal_cipher: Option<Arc<dyn WalCipher>>,
}

#[derive(Clone)]
struct BufferedDelta {
    server_seq: u64,
    server_time_ms: u64,
    delta: TableDelta,
    /// Per-viewer private hole card bytes for `DealEvent` (NEVER exposed to other viewers).
    viewer_hole_cards: HashMap<UserId, Vec<u8>>,
}

struct ConnectedClient {
    user_id: UserId,
    outbound: BoundedWsOutbound,
    signal: SignalQuality,
    rtt_ms: u32,
    last_acked_seq: u64,
}

#[derive(Default)]
struct SessionMeter {
    first_hand_dealt: bool,
    billing_activated: bool,
    next_tick_index: u64,
    active_elapsed_ms: u64,
    idle_elapsed_ms: u64,
    last_meter_ms: u64,
    pending_pause_after_hand: Option<(String, bool)>,
    suppress_next_pause_notice: bool,
    paused_zero_balance: bool,
}

/// Messages processed sequentially by the single-writer [`TableActor`] Tokio task.
pub enum ActorInput {
    /// A WebSocket connection authenticated and sent `JoinOrResume`.
    ClientJoin {
        /// Connection identifier.
        conn_id: ConnId,
        /// Authenticated user ID.
        user_id: UserId,
        /// Join/resume request.
        join: JoinOrResume,
        /// Bounded outbound sender for this connection.
        outbound: BoundedWsOutbound,
        /// Async reply indicating whether join succeeded.
        reply: oneshot::Sender<Result<(), String>>,
    },
    /// Decoded `ClientEnvelope` arriving on an active connection.
    ClientEnvelope {
        /// Connection identifier.
        conn_id: ConnId,
        /// Authenticated user ID.
        user_id: UserId,
        /// Client envelope payload.
        env: ClientEnvelope,
    },
    /// Socket disconnected (EOF/error). If `was_taken_over` is false, marks seat disconnected.
    ClientDisconnected {
        /// Connection identifier.
        conn_id: ConnId,
        /// Authenticated user ID.
        user_id: UserId,
    },
    /// Programmatic `EngineCommand` applied directly to the table.
    EngineCmd {
        /// Command to apply.
        cmd: EngineCommand,
        /// Timestamp in milliseconds for WAL entry.
        timestamp_ms: u64,
        /// Synchronous reply channel.
        reply: mpsc::Sender<Result<Vec<EngineEvent>, String>>,
    },
    /// Async programmatic `EngineCommand` applied directly to the table without blocking threads.
    EngineCmdAsync {
        /// Command to apply.
        cmd: EngineCommand,
        /// Timestamp in milliseconds for WAL entry.
        timestamp_ms: u64,
        /// Oneshot reply channel.
        reply: oneshot::Sender<Result<Vec<EngineEvent>, String>>,
    },
    /// Trigger a deterministic 15-minute billing tick for this table.
    TriggerBillingTick {
        /// Monotonic tick index (`0, 1, 2, ...`).
        tick_index: u64,
        /// Unix timestamp in seconds.
        now_secs: u64,
        /// Synchronous reply channel.
        reply: mpsc::Sender<Result<TickOutcome, String>>,
    },
    /// Retrieve a strictly redacted `PlayerView` for `viewer`.
    ProjectView {
        /// Viewer ID (`None` for spectator).
        viewer: Option<UserId>,
        /// Reply channel.
        reply: mpsc::Sender<PlayerView>,
    },
    /// Async retrieval of a strictly redacted `PlayerView` without blocking threads.
    ProjectViewAsync {
        /// Viewer ID (`None` for spectator).
        viewer: Option<UserId>,
        /// Oneshot reply channel.
        reply: oneshot::Sender<PlayerView>,
    },
    /// Retrieve current `server_seq` and `wal_seq` diagnostics.
    Diagnostics {
        /// Reply channel `(server_seq, wal_seq)`.
        reply: mpsc::Sender<(u64, u64)>,
    },
    /// Retrieve live table ledger (closed sessions + currently seated players).
    SnapshotLedger {
        /// Reply channel.
        reply: oneshot::Sender<TableLedgerSnapshot>,
    },
    /// Request graceful table termination (immediate if between hands, else after current hand).
    RequestTerminate {
        /// Hook executed once the actor flushes final stacks and closes sockets.
        on_finalized: TableFinalizedHook,
        /// Reply channel indicating immediate vs scheduled termination.
        reply: oneshot::Sender<TerminateTableOutcome>,
    },
    /// Broadcast fresh redacted snapshots to all connected clients (e.g. after avatar update).
    RefreshSnapshots,
    /// Update a player's cached display name and broadcast fresh snapshots to connected clients.
    UpdatePlayerDisplayName {
        /// Player user ID.
        user_id: UserId,
        /// Updated display name.
        display_name: String,
    },
    /// Override per-step all-in runout pacing in milliseconds (`Some(0)` disables staging).
    SetAllInRunoutStepMs {
        /// Optional step delay in milliseconds (`None` restores adaptive defaults).
        step_ms: Option<u64>,
    },
    /// Submit a pending buy-in or reload request awaiting floor approval.
    SubmitChipRequest {
        /// Buy-in or reload.
        kind: ChipRequestKind,
        /// Requesting player user ID.
        user_id: UserId,
        /// Display name snapshot.
        display_name: String,
        /// Target seat index.
        seat: u8,
        /// Requested chip amount.
        amount: u64,
        /// Submission timestamp in milliseconds.
        now_ms: u64,
        /// Reply channel.
        reply: oneshot::Sender<Result<PendingChipRequest, String>>,
    },
    /// List all pending buy-in/reload requests on this table.
    ListChipRequests {
        /// Reply channel.
        reply: oneshot::Sender<Vec<PendingChipRequest>>,
    },
    /// Approve or decline a pending buy-in/reload request.
    DecideChipRequest {
        /// Pending request ID.
        request_id: u64,
        /// Floor/host actor user ID.
        actor_id: UserId,
        /// Whether to approve (`true`) or decline (`false`).
        approve: bool,
        /// Decision timestamp in milliseconds.
        now_ms: u64,
        /// Reply channel.
        reply: oneshot::Sender<Result<DecidedChipRequest, String>>,
    },
    /// Simulate an abrupt worker crash (`SIGKILL`) without clean shutdown.
    CrashImmediately,
    /// Graceful shutdown (optional completion ack after flushing WAL/sockets).
    Shutdown,
    /// Flush WAL snapshot and close sockets gracefully before exiting.
    FlushAndShutdown {
        /// Optional completion signal.
        reply: oneshot::Sender<()>,
    },
    /// Run the pre-deal multi-party commit-reveal seed ceremony and start the next hand.
    StartHandWithCeremony {
        /// Force bomb pot if configured.
        force_bomb_pot: bool,
        /// Server timestamp in milliseconds.
        timestamp_ms: u64,
        /// Async reply channel resolving once `StartHand` is applied.
        reply: oneshot::Sender<Result<Vec<EngineEvent>, String>>,
    },
    /// Override the commit/reveal seed ceremony timeout window (in ms, >= 10ms) for testing.
    SetSeedCeremonyTimeoutMs {
        /// Timeout in milliseconds per phase.
        timeout_ms: u64,
    },
    /// Register dynamically sampled initial Quick Seat opponents and the creator's billing session.
    RegisterQuickSeatInitialRoster {
        /// Initial sampled opponents seated at table launch.
        opponents: Vec<crate::quick_seat_bots::InitialQuickSeatOpponent>,
        /// Creator human billing `(user_id, billing_table_id)`.
        human_billing: (UserId, poker_billing::TableId),
    },
    /// Join a real player into a shared Quick Seat table (empty seat, bot replacement, or queued).
    JoinQuickSeatHuman {
        /// Joining human player ID.
        user_id: UserId,
        /// Joining human display name.
        display_name: String,
        /// Starting buy-in chip stack.
        buyin: u64,
        /// Dedicated per-player billing table ID (`qs:{table_id}:{user_id}:{ts}`).
        billing_table_id: poker_billing::TableId,
        /// Reply channel with join outcome.
        reply: oneshot::Sender<Result<QuickSeatJoinOutcome, String>>,
    },
    /// Remove a real player from a shared Quick Seat table without closing it for others.
    LeaveQuickSeatHuman {
        /// Departing human player ID.
        user_id: UserId,
        /// Reply channel with remaining human count.
        reply: oneshot::Sender<QuickSeatLeaveOutcome>,
    },
    /// Delivers the result of an off-loop async Quick Seat LLM chat request.
    DeliverQuickSeatLlmChat {
        /// Target opponent seat index.
        seat: u8,
        /// Target opponent synthetic user ID.
        user_id: UserId,
        /// Target opponent display name.
        display_name: String,
        /// Validated LLM reply text (`None` if `[NO_REPLY]`, error, or timeout).
        text: Option<String>,
        /// Timestamp (ms) when the reply was initiated.
        scheduled_at_ms: u64,
        /// Optional exact-intent fallback text if `text` is `None`.
        fallback_text: Option<String>,
    },
    /// Inspect current occupancy and match eligibility of a shared Quick Seat table.
    InspectQuickSeatMatchState {
        /// Reply channel.
        reply: oneshot::Sender<QuickSeatMatchInfo>,
    },
    /// Attach tournament metadata and event hook (used on launch and crash recovery).
    AttachTournament {
        /// Owning tournament ID.
        tournament_id: u64,
        /// Owning tournament display name.
        tournament_name: String,
        /// Event callback into `TournamentManager`.
        hook: TournamentTableEventHook,
    },
    /// Remove a player between hands for tournament table balancing/break without recording cash ledger drift.
    MoveOutTournamentPlayer {
        /// Player to remove from this table.
        user_id: UserId,
        /// Command timestamp in milliseconds.
        now_ms: u64,
        /// Reply returning `(stack_chips, display_name)`.
        reply: oneshot::Sender<Result<(u64, String), String>>,
    },
    /// Inspect live tournament child table state.
    InspectTournamentTableState {
        /// Reply channel.
        reply: oneshot::Sender<TournamentChildTableState>,
    },
    /// Push a UTF-8 JSON text frame (tournament event) to connected clients on this table.
    BroadcastText {
        /// Encoded JSON payload.
        text: String,
        /// Optional recipient filter (`None` broadcasts to all connected sockets on this table).
        target_user_id: Option<UserId>,
        /// Whether this frame should use critical queue headroom.
        critical: bool,
    },
    /// Promote or revoke a delegated per-table co-host on this table.
    SetCoHost {
        /// Target user ID.
        target_user_id: UserId,
        /// `true` to promote, `false` to revoke.
        promote: bool,
        /// Optional display name hint when the target is not currently seated.
        display_name_hint: Option<String>,
        /// Timestamp in milliseconds.
        now_ms: u64,
        /// Reply returning the updated sorted list of co-host user IDs.
        reply: oneshot::Sender<Result<Vec<u64>, String>>,
    },
}

/// Bounded mailbox capacity for each [`TableActor`] (`SEC-26`).
pub const ACTOR_CHANNEL_CAPACITY: usize = 1024;

/// Handle to a running single-writer [`TableActor`].
#[derive(Clone)]
pub struct TableActorHandle {
    /// Table ID.
    pub table_id: TableId,
    /// Metadata snapshot.
    pub metadata: TableMetadata,
    /// Bounded channel to send messages to the actor task.
    pub tx: tokio_mpsc::Sender<ActorInput>,
    /// Flag indicating whether the actor crashed or stopped.
    pub alive: Arc<AtomicBool>,
}

impl TableActorHandle {
    /// Apply an [`EngineCommand`] on the actor and await the resulting events.
    pub fn apply_command(
        &self,
        cmd: EngineCommand,
        timestamp_ms: u64,
    ) -> Result<Vec<EngineEvent>, String> {
        let (reply, rx) = mpsc::channel();
        self.tx
            .try_send(ActorInput::EngineCmd {
                cmd,
                timestamp_ms,
                reply,
            })
            .map_err(|_| "table actor offline".to_owned())?;
        rx.recv()
            .map_err(|_| "table actor dropped reply".to_owned())?
    }

    /// Async version of [`TableActorHandle::apply_command`] for Tokio request handlers.
    pub async fn apply_command_async(
        &self,
        cmd: EngineCommand,
        timestamp_ms: u64,
    ) -> Result<Vec<EngineEvent>, String> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .try_send(ActorInput::EngineCmdAsync {
                cmd,
                timestamp_ms,
                reply,
            })
            .map_err(|_| "table actor offline".to_owned())?;
        rx.await
            .map_err(|_| "table actor dropped reply".to_owned())?
    }

    /// Run the pre-deal multi-party commit-reveal seed ceremony and apply `StartHand`.
    pub async fn start_hand_with_ceremony_async(
        &self,
        force_bomb_pot: bool,
        timestamp_ms: u64,
    ) -> Result<Vec<EngineEvent>, String> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .try_send(ActorInput::StartHandWithCeremony {
                force_bomb_pot,
                timestamp_ms,
                reply,
            })
            .map_err(|_| "table actor offline".to_owned())?;
        rx.await
            .map_err(|_| "table actor dropped reply".to_owned())?
    }

    /// Override per-phase commit/reveal ceremony timeout in milliseconds (testing hook).
    pub fn set_seed_ceremony_timeout_ms(&self, timeout_ms: u64) -> Result<(), String> {
        self.tx
            .try_send(ActorInput::SetSeedCeremonyTimeoutMs { timeout_ms })
            .map_err(|_| "table actor offline".to_owned())
    }

    /// Fetch a strictly redacted [`PlayerView`] from the actor.
    pub fn project_view(&self, viewer: Option<UserId>) -> Result<PlayerView, String> {
        let (reply, rx) = mpsc::channel();
        self.tx
            .try_send(ActorInput::ProjectView { viewer, reply })
            .map_err(|_| "table actor offline".to_owned())?;
        rx.recv()
            .map_err(|_| "table actor dropped reply".to_owned())
    }

    /// Async version of [`TableActorHandle::project_view`] for Tokio request handlers.
    pub async fn project_view_async(&self, viewer: Option<UserId>) -> Result<PlayerView, String> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .try_send(ActorInput::ProjectViewAsync { viewer, reply })
            .map_err(|_| "table actor offline".to_owned())?;
        rx.await.map_err(|_| "table actor dropped reply".to_owned())
    }

    /// Trigger a 15-minute billing tick on this table.
    pub fn trigger_billing_tick(
        &self,
        tick_index: u64,
        now_secs: u64,
    ) -> Result<TickOutcome, String> {
        let (reply, rx) = mpsc::channel();
        self.tx
            .try_send(ActorInput::TriggerBillingTick {
                tick_index,
                now_secs,
                reply,
            })
            .map_err(|_| "table actor offline".to_owned())?;
        rx.recv()
            .map_err(|_| "table actor dropped reply".to_owned())?
    }

    /// Fetch `(server_seq, wal_seq)` diagnostics.
    pub fn diagnostics(&self) -> Result<(u64, u64), String> {
        let (reply, rx) = mpsc::channel();
        self.tx
            .try_send(ActorInput::Diagnostics { reply })
            .map_err(|_| "table actor offline".to_owned())?;
        rx.recv()
            .map_err(|_| "table actor dropped reply".to_owned())
    }

    /// Fetch live table ledger snapshot asynchronously.
    pub async fn snapshot_ledger_async(&self) -> Result<TableLedgerSnapshot, String> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .try_send(ActorInput::SnapshotLedger { reply })
            .map_err(|_| "table actor offline".to_owned())?;
        rx.await
            .map_err(|_| "table actor dropped ledger reply".to_owned())
    }

    /// Request graceful table termination (immediate if between hands, else after current hand).
    pub async fn request_terminate_async(
        &self,
        on_finalized: TableFinalizedHook,
    ) -> Result<TerminateTableOutcome, String> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .try_send(ActorInput::RequestTerminate {
                on_finalized,
                reply,
            })
            .map_err(|_| "table actor offline".to_owned())?;
        rx.await
            .map_err(|_| "table actor dropped terminate reply".to_owned())
    }

    /// Override per-step all-in runout pacing for this actor (`Some(0)` disables staging).
    pub fn set_all_in_runout_step_ms(&self, step_ms: Option<u64>) {
        let _ = self
            .tx
            .try_send(ActorInput::SetAllInRunoutStepMs { step_ms });
    }

    /// Submit a pending buy-in or reload request awaiting floor approval.
    pub async fn submit_chip_request_async(
        &self,
        kind: ChipRequestKind,
        user_id: UserId,
        display_name: String,
        seat: u8,
        amount: u64,
        now_ms: u64,
    ) -> Result<PendingChipRequest, String> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .try_send(ActorInput::SubmitChipRequest {
                kind,
                user_id,
                display_name,
                seat,
                amount,
                now_ms,
                reply,
            })
            .map_err(|_| "table actor offline".to_owned())?;
        rx.await
            .map_err(|_| "table actor dropped chip request reply".to_owned())?
    }

    /// List pending buy-in and reload requests on this table.
    pub async fn list_chip_requests_async(&self) -> Result<Vec<PendingChipRequest>, String> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .try_send(ActorInput::ListChipRequests { reply })
            .map_err(|_| "table actor offline".to_owned())?;
        rx.await
            .map_err(|_| "table actor dropped list chip requests reply".to_owned())
    }

    /// Approve or decline a pending buy-in or reload request.
    pub async fn decide_chip_request_async(
        &self,
        request_id: u64,
        actor_id: UserId,
        approve: bool,
        now_ms: u64,
    ) -> Result<DecidedChipRequest, String> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .try_send(ActorInput::DecideChipRequest {
                request_id,
                actor_id,
                approve,
                now_ms,
                reply,
            })
            .map_err(|_| "table actor offline".to_owned())?;
        rx.await
            .map_err(|_| "table actor dropped decide chip request reply".to_owned())?
    }

    /// Crash the actor loop immediately (simulating worker `SIGKILL`).
    pub fn crash(&self) {
        self.alive.store(false, Ordering::SeqCst);
        let _ = self.tx.try_send(ActorInput::CrashImmediately);
    }

    /// Gracefully shut down the actor.
    pub fn shutdown(&self) {
        self.alive.store(false, Ordering::SeqCst);
        let _ = self.tx.try_send(ActorInput::Shutdown);
    }

    /// Gracefully flush WAL state and shut down the actor asynchronously.
    pub async fn shutdown_and_flush(&self) {
        self.alive.store(false, Ordering::SeqCst);
        let (reply, rx) = oneshot::channel();
        if self.tx.send(ActorInput::FlushAndShutdown { reply }).await.is_ok() {
            let _ = rx.await;
        }
    }

    /// Register dynamically sampled initial Quick Seat opponents and creator billing session.
    pub fn register_quick_seat_initial_roster(
        &self,
        opponents: Vec<crate::quick_seat_bots::InitialQuickSeatOpponent>,
        human_billing: (UserId, poker_billing::TableId),
    ) {
        let _ = self.tx.try_send(ActorInput::RegisterQuickSeatInitialRoster {
            opponents,
            human_billing,
        });
    }

    /// Join a real player into a shared Quick Seat table (empty seat, bot replacement, or queue).
    pub async fn join_quick_seat_human_async(
        &self,
        user_id: UserId,
        display_name: String,
        buyin: u64,
        billing_table_id: poker_billing::TableId,
    ) -> Result<QuickSeatJoinOutcome, String> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .try_send(ActorInput::JoinQuickSeatHuman {
                user_id,
                display_name,
                buyin,
                billing_table_id,
                reply,
            })
            .map_err(|_| "table actor offline".to_owned())?;
        rx.await
            .map_err(|_| "table actor dropped quick seat join reply".to_owned())?
    }

    /// Remove a real player from a shared Quick Seat table without closing it for others.
    pub async fn leave_quick_seat_human_async(
        &self,
        user_id: UserId,
    ) -> Result<QuickSeatLeaveOutcome, String> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .try_send(ActorInput::LeaveQuickSeatHuman { user_id, reply })
            .map_err(|_| "table actor offline".to_owned())?;
        rx.await
            .map_err(|_| "table actor dropped quick seat leave reply".to_owned())
    }

    /// Inspect live occupancy and matchmaking eligibility for a shared Quick Seat table.
    pub async fn inspect_quick_seat_match_state_async(&self) -> Result<QuickSeatMatchInfo, String> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .try_send(ActorInput::InspectQuickSeatMatchState { reply })
            .map_err(|_| "table actor offline".to_owned())?;
        rx.await
            .map_err(|_| "table actor dropped quick seat match state reply".to_owned())
    }

    /// Attach tournament metadata and event callback (used on launch and crash recovery).
    pub fn attach_tournament(
        &self,
        tournament_id: u64,
        tournament_name: String,
        hook: TournamentTableEventHook,
    ) {
        let _ = self.tx.try_send(ActorInput::AttachTournament {
            tournament_id,
            tournament_name,
            hook,
        });
    }

    /// Send `EngineCommand::UpdateBlinds` to this table actor.
    pub async fn update_blinds_async(
        &self,
        small_blind: u64,
        big_blind: u64,
        ante: u64,
        big_blind_ante: bool,
        now_ms: u64,
    ) -> Result<Vec<EngineEvent>, String> {
        self.apply_command_async(
            EngineCommand::UpdateBlinds {
                small_blind,
                big_blind,
                ante,
                big_blind_ante,
                now_ms,
            },
            now_ms,
        )
        .await
    }

    /// Send `EngineCommand::SetPauseAfterHand` to this table actor.
    pub async fn set_pause_after_hand_async(
        &self,
        paused: bool,
        now_ms: u64,
    ) -> Result<Vec<EngineEvent>, String> {
        self.apply_command_async(EngineCommand::SetPauseAfterHand { paused, now_ms }, now_ms)
            .await
    }

    /// Seat a tournament player directly with their exact tournament chip stack.
    pub async fn seat_tournament_player_async(
        &self,
        player_id: UserId,
        display_name: String,
        seat: u8,
        stack: u64,
        now_ms: u64,
    ) -> Result<Vec<EngineEvent>, String> {
        self.apply_command_async(
            EngineCommand::SeatPlayer {
                player_id,
                display_name,
                seat,
                buyin: stack,
                now_ms,
            },
            now_ms,
        )
        .await
    }

    /// Grant tournament chips (e.g. rebuy or add-on) to a seated player without ledger drift.
    pub async fn apply_tournament_stack_grant_async(
        &self,
        player_id: UserId,
        amount: u64,
        grant_id: GrantId,
        now_ms: u64,
    ) -> Result<Vec<EngineEvent>, String> {
        self.apply_command_async(
            EngineCommand::ApplyStackGrant {
                player_id,
                amount,
                grant_id,
                source: StackGrantSource::TournamentInternal,
                now_ms,
            },
            now_ms,
        )
        .await
    }

    /// Remove a player between hands for a tournament balancing/break move, returning `(stack, display_name)`.
    pub async fn remove_tournament_player_for_move_async(
        &self,
        user_id: UserId,
        now_ms: u64,
    ) -> Result<(u64, String), String> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .try_send(ActorInput::MoveOutTournamentPlayer {
                user_id,
                now_ms,
                reply,
            })
            .map_err(|_| "table actor offline".to_owned())?;
        rx.await
            .map_err(|_| "table actor dropped tournament move reply".to_owned())?
    }

    /// Fetch a snapshot of live tournament child table state.
    pub async fn inspect_tournament_table_state_async(
        &self,
    ) -> Result<TournamentChildTableState, String> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .try_send(ActorInput::InspectTournamentTableState { reply })
            .map_err(|_| "table actor offline".to_owned())?;
        rx.await
            .map_err(|_| "table actor dropped tournament table state reply".to_owned())
    }

    /// Push a UTF-8 JSON text frame (tournament event) to connected clients on this table.
    pub fn broadcast_tournament_text(
        &self,
        text: String,
        target_user_id: Option<UserId>,
        critical: bool,
    ) {
        let _ = self.tx.try_send(ActorInput::BroadcastText {
            text,
            target_user_id,
            critical,
        });
    }

    /// Promote or revoke a delegated per-table co-host on this table actor.
    pub async fn set_co_host_async(
        &self,
        target_user_id: UserId,
        promote: bool,
        display_name_hint: Option<String>,
        now_ms: u64,
    ) -> Result<Vec<u64>, String> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .try_send(ActorInput::SetCoHost {
                target_user_id,
                promote,
                display_name_hint,
                now_ms,
                reply,
            })
            .map_err(|_| "table actor offline".to_owned())?;
        rx.await
            .map_err(|_| "table actor dropped co-host reply".to_owned())?
    }
}

/// Spawn a new [`TableActor`] backed by a fresh `WalTableSession`.
pub fn spawn_new_table_actor(
    wal_store: SharedWalStore,
    metadata: TableMetadata,
    config: TableConfig,
    node_id: String,
    ports: ActorPorts,
) -> Result<TableActorHandle, String> {
    let wal_session = block_on(WalTableSession::create(
        wal_store,
        metadata.table_id,
        metadata.club_id,
        config,
        metadata.created_at_ms,
        SnapshotPolicy::default(),
    ))
    .map_err(|e| format!("wal create failed: {e}"))?;

    Ok(spawn_actor_loop(
        wal_session,
        metadata,
        node_id,
        ports,
        0,
        None,
        None,
    ))
}

/// Recover a [`TableActor`] from `WalStore` on a standby node after failover.
pub fn spawn_recovered_table_actor(
    wal_store: SharedWalStore,
    metadata: TableMetadata,
    node_id: String,
    ports: ActorPorts,
    recovery_now_ms: u64,
    initial_server_seq: u64,
) -> Result<(TableActorHandle, u64), String> {
    spawn_recovered_table_actor_with_runtime(
        wal_store,
        metadata,
        node_id,
        ports,
        recovery_now_ms,
        initial_server_seq,
        None,
    )
}

/// Recover a [`TableActor`] from `WalStore` along with persisted runtime metadata.
pub fn spawn_recovered_table_actor_with_runtime(
    wal_store: SharedWalStore,
    metadata: TableMetadata,
    node_id: String,
    ports: ActorPorts,
    recovery_now_ms: u64,
    initial_server_seq: u64,
    runtime_state: Option<RecoveredRuntimeState>,
) -> Result<(TableActorHandle, u64), String> {
    let (wal_session, downtime_ms) = block_on(WalTableSession::recover(
        wal_store,
        metadata.table_id,
        recovery_now_ms,
        SnapshotPolicy::default(),
        ports.wal_cipher.as_deref(),
    ))
    .map_err(|e| format!("wal recover failed: {e}"))?;

    let handle = spawn_actor_loop(
        wal_session,
        metadata,
        node_id,
        ports,
        initial_server_seq,
        Some((recovery_now_ms, downtime_ms)),
        runtime_state,
    );
    Ok((handle, downtime_ms))
}

fn spawn_actor_loop(
    wal_session: WalTableSession<SharedWalStore>,
    metadata: TableMetadata,
    node_id: String,
    ports: ActorPorts,
    initial_server_seq: u64,
    recovery_info: Option<(u64, u64)>,
    runtime_state: Option<RecoveredRuntimeState>,
) -> TableActorHandle {
    let (tx, mut rx) = tokio_mpsc::channel(ACTOR_CHANNEL_CAPACITY);
    let weak_tx = tx.downgrade();
    let alive = Arc::new(AtomicBool::new(true));
    let alive_clone = Arc::clone(&alive);
    let table_id = metadata.table_id;
    let meta_clone = metadata.clone();

    spawn_task(async move {
        let mut actor =
            TableActor::new(wal_session, meta_clone, node_id, ports, initial_server_seq);
        actor.self_tx = Some(weak_tx);
        let mark_seats_disconnected = runtime_state.is_some();
        if let Some(rt) = runtime_state {
            actor.pending_terminate = rt.pending_terminate;
            actor.pending_chip_requests = rt.pending_chip_requests;
            actor.next_chip_request_id = rt.next_chip_request_id.max(1);
            let mut set = BTreeSet::new();
            for uid in rt.co_host_user_ids {
                if uid > 0 && set.len() < MAX_TABLE_CO_HOSTS {
                    set.insert(UserId(uid));
                }
            }
            actor.metadata.co_host_user_ids = set.iter().map(|u| u.0).collect();
            actor.co_host_user_ids = set;
        }
        if let Some((rec_ms, downtime_ms)) = recovery_info {
            actor
                .recover_on_boot(rec_ms, mark_seats_disconnected, downtime_ms)
                .await;
        }
        let mut last_lease_renew_ms = now_ms();
        let mut last_wake_was_timer = false;

        loop {
            let loop_now_ms = now_ms();
            let wake_at_ms = actor.next_timer_wake_ms(loop_now_ms, last_lease_renew_ms);
            let mut wait_ms = wake_at_ms.saturating_sub(loop_now_ms).min(3_000);
            if last_wake_was_timer && wait_ms < 15 {
                wait_ms = 15;
            }
            let timer = tokio::time::sleep(Duration::from_millis(wait_ms));
            tokio::pin!(timer);

            tokio::select! {
                biased;
                maybe_msg = rx.recv() => {
                    last_wake_was_timer = false;
                    match maybe_msg {
                        Some(ActorInput::CrashImmediately) => {
                            alive_clone.store(false, Ordering::SeqCst);
                            for c in actor.clients.values() {
                                c.outbound.close();
                            }
                            break;
                        }
                        Some(ActorInput::Shutdown) => {
                            alive_clone.store(false, Ordering::SeqCst);
                            let cur_ms = now_ms();
                            let close_notice = ServerEnvelope::new(
                                actor.server_seq,
                                cur_ms,
                                ServerPayload::Notice(SessionNotice {
                                    notice: Some(SessionNoticeKind::TablePaused(
                                        TablePausedNotice {
                                            reason: "Table has been terminated by floor."
                                                .to_owned(),
                                            zero_balance: false,
                                        },
                                    )),
                                }),
                            );
                            for c in actor.clients.values() {
                                c.outbound.push_envelope(&close_notice);
                                c.outbound.close();
                            }
                            break;
                        }
                        Some(ActorInput::FlushAndShutdown { reply }) => {
                            alive_clone.store(false, Ordering::SeqCst);
                            let cur_ms = now_ms();
                            actor.flush_pending_runout_now(cur_ms).await;
                            let _ = actor
                                .wal
                                .save_snapshot(cur_ms, actor.ports.wal_cipher.as_deref())
                                .await;
                            let _ = actor.wal.scrub_superseded_entries().await;
                            let notice = ServerEnvelope::new(
                                actor.server_seq,
                                cur_ms,
                                ServerPayload::Notice(SessionNotice {
                                    notice: Some(SessionNoticeKind::Moderation(ModerationNotice {
                                        message: "Server is restarting — we'll notify you as soon as your table is back."
                                            .to_owned(),
                                    })),
                                }),
                            );
                            for c in actor.clients.values() {
                                c.outbound.push_envelope(&notice);
                                c.outbound.close();
                            }
                            let _ = reply.send(());
                            break;
                        }
                        Some(ActorInput::RequestTerminate {
                            on_finalized,
                            reply,
                        }) => {
                            let cur_ms = now_ms();
                            actor.on_terminated_hook = Some(on_finalized);
                            if actor.metadata.is_quick_seat
                                || (actor.wal.state().hand.is_none()
                                    && actor.pending_runout.is_none())
                            {
                                actor.finalize_and_close_clients(cur_ms).await;
                                alive_clone.store(false, Ordering::SeqCst);
                                let _ = reply.send(TerminateTableOutcome::TerminatedNow);
                                break;
                            } else {
                                actor.schedule_terminate_after_hand(cur_ms);
                                let _ = reply.send(TerminateTableOutcome::ScheduledAfterHand);
                            }
                        }
                        Some(msg) => {
                            actor.handle_message(msg).await;
                        }
                        None => {
                            alive_clone.store(false, Ordering::SeqCst);
                            break;
                        }
                    }
                }
                _ = &mut timer => {
                    last_wake_was_timer = true;
                    let cur_ms = now_ms();
                    actor.on_timer_tick(cur_ms).await;
                    if actor.should_expire_quick_seat(cur_ms) {
                        if let Some(cb) = actor.ports.on_quick_seat_expired.clone() {
                            cb(actor.metadata.table_id);
                        }
                        alive_clone.store(false, Ordering::SeqCst);
                        break;
                    }
                    if actor.should_finalize_termination(cur_ms) {
                        actor.finalize_and_close_clients(cur_ms).await;
                        alive_clone.store(false, Ordering::SeqCst);
                        break;
                    }
                    if cur_ms.saturating_sub(last_lease_renew_ms) >= 3_000 {
                        last_lease_renew_ms = cur_ms;
                        let _ = actor.ports.directory.renew_lease(
                            actor.metadata.table_id,
                            &actor.node_id,
                            actor.wal.wal_seq(),
                            cur_ms,
                        );
                    }
                }
            }
        }
        actor.cleanup_quick_seat_resources().await;
    });

    TableActorHandle {
        table_id,
        metadata,
        tx,
        alive,
    }
}

struct TableActor {
    wal: WalTableSession<SharedWalStore>,
    metadata: TableMetadata,
    node_id: String,
    ports: ActorPorts,
    server_seq: u64,
    delta_ring: VecDeque<BufferedDelta>,
    clients: HashMap<ConnId, ConnectedClient>,
    user_conns: HashMap<UserId, ConnId>,
    meter: SessionMeter,
    last_wal_session_id: u64,
    session_started_ms: HashMap<UserId, u64>,
    player_display_names: HashMap<UserId, String>,
    closed_table_sessions: Vec<TableLedgerSessionEntry>,
    /// Post-hand auto-deal deadline (`cur_ms` threshold) after Show/Muck window.
    auto_deal_deadline_ms: Option<u64>,
    /// Post-hand cleanup deadline when `< 2` eligible funded players remain after a hand.
    post_hand_cleanup_deadline_ms: Option<u64>,
    /// Automatic inactivity pause tracking.
    inactivity_pause_ms: u64,
    last_human_activity_ms: u64,
    hand_had_human_action: bool,
    consecutive_afk_hands: u32,
    /// Graceful end-of-hand termination state.
    pending_terminate: bool,
    terminate_deadline_ms: Option<u64>,
    on_terminated_hook: Option<TableFinalizedHook>,
    /// Staged all-in runout ("sweat mode") awaiting street-by-street reveal ticks.
    pending_runout: Option<PendingAllInRunout>,
    /// Optional fixed step delay override (`Some(0)` disables all-in runout staging).
    all_in_runout_step_override_ms: Option<u64>,
    /// Pending buy-in and reload requests when `require_buyin_approval` is enabled.
    pending_chip_requests: Vec<PendingChipRequest>,
    /// Monotonic counter for `PendingChipRequest::request_id`.
    next_chip_request_id: u64,
    /// In-flight pre-deal commit-reveal ceremony (before `StartHand`).
    pending_seed_ceremony: Option<PendingSeedCeremony>,
    /// Per-phase Commit/Reveal timeout window in milliseconds.
    seed_ceremony_timeout_ms: u64,
    /// Authoritative seed ceremony proofs held server-side until each hand completes.
    active_seed_proofs: HashMap<HandId, HandSeedProof>,
    /// Whether the table was auto-paused on boot recovery so it auto-resumes when players return.
    recovery_auto_paused: bool,
    /// Brief debounce window (ms) before marking a dropped WS seat `connected = false`.
    brief_disconnect_grace_ms: u64,
    /// Pending disconnect deadlines (`UserId -> deadline_ms`) for brief app-switch grace.
    pending_disconnects: HashMap<UserId, u64>,
    /// Optional server-side opponent controller (populated only on Quick Seat tables).
    quick_seat: Option<crate::quick_seat_bots::QuickSeatBotController>,
    /// Idle disconnect timeout (ms) before an abandoned Quick Seat table expires from RAM.
    quick_seat_idle_timeout_ms: u64,
    /// Real players queued to take a bot's seat at the end of the current hand.
    pending_quick_seat_humans: Vec<PendingQuickSeatHuman>,
    /// Per-real-player credit billing meters on shared Quick Seat tables (bots strictly exempt).
    quick_seat_player_meters: HashMap<UserId, QuickSeatPlayerMeter>,
    /// Last timestamp when per-player Quick Seat billing was advanced.
    last_quick_seat_billing_ms: u64,
    /// Weak handle to this actor's inbox so async background tasks can deliver results safely.
    self_tx: Option<tokio_mpsc::WeakSender<ActorInput>>,
    /// Users whose next `PlayerStoodUp` must not emit cash-game ledger closes (tournament moves/removals).
    suppress_ledger_close: HashSet<UserId>,
    /// Delegated per-table co-hosts authorized for floor controls (excluding table termination/co-host mgmt).
    co_host_user_ids: BTreeSet<UserId>,
}

/// Outcome of joining a real player into a shared Quick Seat table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuickSeatJoinOutcome {
    /// Player is seated right away at the returned seat index.
    SeatedImmediately(u8),
    /// All bots are mid-hand; one bot was marked `leaving_after_hand` and this human is queued.
    QueuedForNextHand,
    /// Table is completely full of real players (including pending humans).
    FullOfHumans,
}

/// Outcome of a real player leaving a shared Quick Seat table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuickSeatLeaveOutcome {
    /// Count of remaining real human players seated, queued, or connected.
    pub remaining_humans: usize,
}

/// Live matchmaking snapshot for a shared Quick Seat table.
#[derive(Clone, Debug)]
pub struct QuickSeatMatchInfo {
    /// Game variant (`Nlh`, `Plo4`, `Roe`).
    pub variant: poker_core::Variant,
    /// Seat capacity (`9` for Quick Seat).
    pub max_seats: u8,
    /// All currently seated or queued real human user IDs.
    pub real_human_ids: Vec<UserId>,
    /// Empty open seat count.
    pub empty_seats: usize,
    /// Bots that can be replaced immediately (between hands or not in current hand).
    pub immediately_replaceable_bots: usize,
    /// Bots currently in a hand that can be marked `leaving_after_hand` for swap.
    pub mid_hand_replaceable_bots: usize,
    /// Whether the table is terminating.
    pub pending_terminate: bool,
}

#[derive(Clone, Debug)]
struct PendingQuickSeatHuman {
    user_id: UserId,
    display_name: String,
    buyin: u64,
}

#[derive(Clone, Debug)]
struct QuickSeatPlayerMeter {
    billing_table_id: poker_billing::TableId,
    active_elapsed_ms: u64,
    next_tick_index: u64,
    activated: bool,
    retry_after_ms: u64,
}

#[derive(Clone, Debug)]
struct StagedRunoutSeat {
    seat: u8,
    user_id: UserId,
    display_name: String,
    pre_payout_stack: u64,
    status: SeatStatus,
    hole_cards: Vec<Card>,
    hole_card_count: u32,
    timebank_ms: u64,
    timebank_chips: u8,
    is_straddling: bool,
    is_contender: bool,
}

#[derive(Clone, Debug)]
enum RunoutStage {
    DealStreet {
        street: CoreStreet,
        board_a_cards: Vec<Card>,
        board_b_cards: Vec<Card>,
        init_rit_board_b: bool,
        is_rit_second_board: bool,
        delay_after_ms: u64,
    },
    Finalize,
}

#[derive(Clone, Debug)]
struct PendingAllInRunout {
    hand_id: u64,
    variant: Variant,
    dealer_seat: u8,
    is_bomb_pot: bool,
    is_run_it_twice: bool,
    is_double_board: bool,
    rit_prefix: Vec<Card>,
    current_board_a: Vec<Card>,
    current_board_b: Vec<Card>,
    current_street: CoreStreet,
    pots: Vec<PotView>,
    seats: Vec<StagedRunoutSeat>,
    equities_bps: HashMap<u8, u32>,
    stages: VecDeque<RunoutStage>,
    post_events: Vec<EngineEvent>,
    next_step_at_ms: u64,
    fairness_hash: String,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum SeedCeremonyStage {
    Commit,
    Reveal,
}

struct SeedContributorSlot {
    player_id: UserId,
    seat: u8,
    commit: Option<[u8; 32]>,
    secret: Option<[u8; 32]>,
    revealed: bool,
    verified: bool,
}

struct PendingSeedCeremony {
    hand_id: HandId,
    force_bomb_pot: bool,
    server_seed: [u8; 32],
    server_commit: [u8; 32],
    stage: SeedCeremonyStage,
    deadline_ms: u64,
    slots: Vec<SeedContributorSlot>,
    reply: Option<oneshot::Sender<Result<Vec<EngineEvent>, String>>>,
}

const DEFAULT_SEED_CEREMONY_TIMEOUT_MS: u64 = 2_000;

fn configured_seed_ceremony_timeout_ms() -> u64 {
    std::env::var("POKER_SEED_CEREMONY_TIMEOUT_MS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(|ms| ms.max(10))
        .unwrap_or(DEFAULT_SEED_CEREMONY_TIMEOUT_MS)
}

const AUTO_DEAL_DELAY_MS: u64 = 5_000;
const AUTO_DEAL_AFTER_RIT_DELAY_MS: u64 = 8_500;
const AUTO_DEAL_AFTER_SIT_BACK_MS: u64 = 1_000;
const AUTO_DEAL_AFTER_MUCK_MS: u64 = 1_500;
const AUTO_DEAL_AFTER_SHOW_MS: u64 = 3_500;
const AUTO_DEAL_AFTER_RABBIT_HUNT_MS: u64 = 4_500;
const TERMINATE_POST_HAND_DELAY_MS: u64 = 2_500;
/// Pause reason emitted when all players at the table are inactive.
pub const INACTIVITY_PAUSE_REASON: &str = "Paused due to player inactivity";
const DEFAULT_INACTIVITY_PAUSE_SECS: u64 = 300;
const MAX_CONSECUTIVE_AFK_HANDS: u32 = 3;

fn configured_all_in_step_override_ms() -> Option<u64> {
    std::env::var("POKER_ALLIN_RUNOUT_STEP_MS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
}

const DEFAULT_QUICK_SEAT_IDLE_TIMEOUT_MS: u64 = 120_000;

fn configured_quick_seat_idle_timeout_ms() -> u64 {
    std::env::var("QUICK_SEAT_IDLE_TIMEOUT_MS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(|ms| ms.max(10_000))
        .unwrap_or(DEFAULT_QUICK_SEAT_IDLE_TIMEOUT_MS)
}

fn configured_brief_disconnect_grace_ms() -> u64 {
    std::env::var("POKER_BRIEF_DISCONNECT_GRACE_MS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(0)
}

fn default_stage_delay_ms(
    is_rit_second_board: bool,
    next_street: Option<CoreStreet>,
    override_ms: Option<u64>,
) -> u64 {
    if let Some(ms) = override_ms {
        return ms;
    }
    match (is_rit_second_board, next_street) {
        (false, None) => 1_200, // River settled -> brief dramatic pause before pot sweep
        (true, None) => 2_200,  // Run 2 river settled -> extra pause before pot sweep
        (false, Some(CoreStreet::Flop)) => 1_600,
        (false, Some(CoreStreet::Turn)) => 1_900,
        (false, Some(CoreStreet::River)) => 2_400,
        (false, Some(CoreStreet::Preflop)) => 1_500,
        (true, Some(CoreStreet::Flop)) => 2_200,
        (true, Some(CoreStreet::Turn)) => 2_500,
        (true, Some(CoreStreet::River)) => 3_200,
        (true, Some(CoreStreet::Preflop)) => 2_000,
    }
}

fn configured_inactivity_pause_ms() -> u64 {
    std::env::var("POKER_INACTIVITY_PAUSE_SECS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(|s| s.max(10))
        .unwrap_or(DEFAULT_INACTIVITY_PAUSE_SECS)
        .saturating_mul(1_000)
}

fn read_os_seed_from_path(path: &std::path::Path) -> std::io::Result<[u8; 32]> {
    use std::io::Read;
    let mut seed = [0u8; 32];
    let mut f = std::fs::File::open(path)?;
    f.read_exact(&mut seed)?;
    Ok(seed)
}

fn generate_auto_deal_seed() -> std::io::Result<[u8; 32]> {
    read_os_seed_from_path(std::path::Path::new("/dev/urandom"))
}

impl TableActor {
    fn new(
        mut wal: WalTableSession<SharedWalStore>,
        metadata: TableMetadata,
        node_id: String,
        ports: ActorPorts,
        initial_server_seq: u64,
    ) -> Self {
        if let Some(preimage) = wal.state().active_fairness_preimage() {
            let hash = crate::fairness::sha256_hex(preimage.as_bytes());
            wal.set_active_fairness_hash(hash);
        }
        let active_seed_proofs: HashMap<HandId, HandSeedProof> = wal
            .seed_proofs()
            .iter()
            .map(|(k, v)| (*k, v.clone()))
            .collect();
        let mut meter = SessionMeter {
            paused_zero_balance: wal.state().paused
                && wal.state().pause_reason.as_deref() == Some("Hosting credits depleted"),
            ..SessionMeter::default()
        };
        if wal.state().hand_counter > 0 {
            meter.first_hand_dealt = true;
            meter.billing_activated = true;
        }
        if let Some(max_tick) = wal.applied_billing_ticks().iter().max() {
            meter.next_tick_index = max_tick + 1;
        }
        let init_ms = now_ms();
        meter.last_meter_ms = init_ms;
        let mut player_display_names = HashMap::new();
        for seat in wal.state().seats.iter().flatten() {
            if !seat.display_name.is_empty() {
                player_display_names.insert(seat.player_id, seat.display_name.clone());
            }
        }
        let quick_seat = if metadata.is_quick_seat {
            let seed = generate_auto_deal_seed().unwrap_or([0x5Au8; 32]);
            let starting_stack = wal.state().config.big_blind.saturating_mul(100);
            Some(crate::quick_seat_bots::QuickSeatBotController::new(
                seed,
                &[],
                starting_stack,
            ))
        } else {
            None
        };
        let co_host_user_ids: BTreeSet<UserId> = metadata
            .co_host_user_ids
            .iter()
            .copied()
            .filter(|&uid| uid > 0)
            .take(MAX_TABLE_CO_HOSTS)
            .map(UserId)
            .collect();
        Self {
            wal,
            metadata,
            node_id,
            ports,
            server_seq: initial_server_seq,
            delta_ring: VecDeque::with_capacity(DELTA_RING_BUFFER_CAPACITY),
            clients: HashMap::new(),
            user_conns: HashMap::new(),
            meter,
            last_wal_session_id: (init_ms.max(1).saturating_mul(1_000)) & 0x0000_FFFF_FFFF_FFFF,
            session_started_ms: HashMap::new(),
            player_display_names,
            closed_table_sessions: Vec::new(),
            auto_deal_deadline_ms: None,
            post_hand_cleanup_deadline_ms: None,
            inactivity_pause_ms: configured_inactivity_pause_ms(),
            last_human_activity_ms: init_ms,
            hand_had_human_action: false,
            consecutive_afk_hands: 0,
            pending_terminate: false,
            terminate_deadline_ms: None,
            on_terminated_hook: None,
            pending_runout: None,
            all_in_runout_step_override_ms: configured_all_in_step_override_ms(),
            pending_chip_requests: Vec::new(),
            next_chip_request_id: 1,
            pending_seed_ceremony: None,
            seed_ceremony_timeout_ms: configured_seed_ceremony_timeout_ms(),
            active_seed_proofs,
            recovery_auto_paused: false,
            brief_disconnect_grace_ms: configured_brief_disconnect_grace_ms(),
            pending_disconnects: HashMap::new(),
            quick_seat,
            quick_seat_idle_timeout_ms: configured_quick_seat_idle_timeout_ms(),
            pending_quick_seat_humans: Vec::new(),
            quick_seat_player_meters: HashMap::new(),
            last_quick_seat_billing_ms: init_ms,
            self_tx: None,
            suppress_ledger_close: HashSet::new(),
            co_host_user_ids,
        }
    }

    /// Reconcile in-memory actor state immediately after WAL recovery on boot/failover.
    async fn recover_on_boot(
        &mut self,
        recovery_now_ms: u64,
        mark_seats_disconnected: bool,
        downtime_ms: u64,
    ) {
        // If the server crashed mid-`pending_runout`, the hand was already committed to WAL
        // (`last_hand`), but `finalize_pending_runout` never enqueued it to `history_sink`.
        if self.wal.state().hand.is_none() {
            if let Some(last) = self.wal.state().last_hand.as_ref() {
                self.ports
                    .history_sink
                    .enqueue_hand_record(last.record.clone());
            }
        }

        // On full server boot, no WebSocket clients are attached yet; transition previously
        // connected seats into `connected = false` so active turns enter `disconnect_grace_ms`
        // instead of timing out before mobile clients reconnect.
        if mark_seats_disconnected {
            let connected_uids: Vec<UserId> = self
                .wal
                .state()
                .seats
                .iter()
                .flatten()
                .filter(|s| {
                    s.connected && !crate::quick_seat_bots::is_quick_seat_bot_id(s.player_id)
                })
                .map(|s| s.player_id)
                .collect();
            for uid in connected_uids {
                let _ = self
                    .wal
                    .apply_command_with_cipher(
                        EngineCommand::SetConnectionState {
                            player_id: uid,
                            connected: false,
                            now_ms: recovery_now_ms,
                        },
                        recovery_now_ms,
                        self.ports.wal_cipher.as_deref(),
                    )
                    .await;
            }
        }

        if self.wal.state().hand.is_some()
            && !self.wal.state().paused
            && downtime_ms >= RECOVERY_AUTO_PAUSE_DOWNTIME_MS
            && self
                .wal
                .apply_command_with_cipher(
                    EngineCommand::PauseTable {
                        reason: "Server recovered from outage — waiting for players to return"
                            .to_owned(),
                        now_ms: recovery_now_ms,
                    },
                    recovery_now_ms,
                    self.ports.wal_cipher.as_deref(),
                )
                .await
                .is_ok()
        {
            self.recovery_auto_paused = true;
            if let Some(hook) = &self.ports.on_notify {
                let mut recipients: Vec<u64> = self
                    .wal
                    .state()
                    .seats
                    .iter()
                    .flatten()
                    .filter(|s| !crate::quick_seat_bots::is_quick_seat_bot_id(s.player_id))
                    .map(|s| s.player_id.0)
                    .collect();
                recipients.push(self.metadata.owner_id.0);
                recipients.push(self.metadata.launched_by.0);
                recipients.sort_unstable();
                recipients.dedup();
                hook(TableNotificationEvent {
                    recipient_user_ids: recipients,
                    kind: "TABLE_RECOVERED".to_owned(),
                    club_id: self.metadata.club_id.map(|c| c.0),
                    table_id: Some(self.metadata.table_id.0),
                    title: format!("{} is back online", self.metadata.table_name),
                    body: "Table paused after server recovery. Tap to return to your seat."
                        .to_owned(),
                    exclude_user_id: None,
                });
            }
        }

        if self.metadata.is_quick_seat {
            // Heal any synthetic Quick Seat opponents that a previous server restart persisted as offline.
            let offline_bot_uids: Vec<UserId> = self
                .wal
                .state()
                .seats
                .iter()
                .flatten()
                .filter(|s| {
                    !s.connected && crate::quick_seat_bots::is_quick_seat_bot_id(s.player_id)
                })
                .map(|s| s.player_id)
                .collect();
            for uid in offline_bot_uids {
                let _ = self
                    .wal
                    .apply_command_with_cipher(
                        EngineCommand::SetConnectionState {
                            player_id: uid,
                            connected: true,
                            now_ms: recovery_now_ms,
                        },
                        recovery_now_ms,
                        self.ports.wal_cipher.as_deref(),
                    )
                    .await;
            }
            // Mark any already-paused Quick Seat table as recovery-paused so it resumes as soon
            // as a real human player reconnects (including tables paused by a prior restart).
            if self.wal.state().paused {
                self.recovery_auto_paused = true;
            }

            let avatars_to_register = self
                .quick_seat
                .as_mut()
                .map(|qs| qs.hydrate_recovered_seats(self.wal.state(), recovery_now_ms))
                .unwrap_or_default();
            if !avatars_to_register.is_empty() {
                if let Ok(mut map) = self.ports.avatars.write() {
                    for (uid, av) in avatars_to_register {
                        map.insert(uid, av.to_owned());
                    }
                }
            }
            let seated_humans: Vec<UserId> = self
                .wal
                .state()
                .seats
                .iter()
                .flatten()
                .filter(|s| !crate::quick_seat_bots::is_quick_seat_bot_id(s.player_id))
                .map(|s| s.player_id)
                .collect();
            for uid in seated_humans {
                if self.quick_seat_player_meters.contains_key(&uid) {
                    continue;
                }
                let b_tid = poker_billing::TableId::from(format!(
                    "qs:{}:{}:rec:{}",
                    self.metadata.table_id.0, uid.0, recovery_now_ms
                ));
                let uid_str = poker_billing::UserId::from(uid.0.to_string());
                let activated = match self
                    .ports
                    .billing
                    .preflight_table_launch(poker_billing::LaunchBillingCheck {
                        owner_id: uid_str.clone(),
                        launched_by: uid_str,
                        club_id: None,
                        table_id: b_tid.clone(),
                        tier: TableTier::Standard,
                        region: Some(RegionId::from(self.metadata.region.clone())),
                        timestamp_secs: now_secs(),
                    })
                    .await
                {
                    Ok(_) => true,
                    Err(err) => {
                        tracing::warn!(
                            table_id = self.metadata.table_id.0,
                            user_id = uid.0,
                            ?err,
                            "quick seat recovery billing preflight failed"
                        );
                        false
                    }
                };
                self.quick_seat_player_meters.insert(
                    uid,
                    QuickSeatPlayerMeter {
                        billing_table_id: b_tid,
                        active_elapsed_ms: 0,
                        next_tick_index: 0,
                        activated,
                        retry_after_ms: 0,
                    },
                );
            }
        }

        if self.pending_terminate {
            if self.wal.state().hand.is_none() && self.pending_runout.is_none() {
                self.terminate_deadline_ms = Some(recovery_now_ms);
            }
        } else if self.wal.state().hand.is_none() && !self.wal.state().paused {
            self.maybe_arm_auto_deal(recovery_now_ms);
            if self.auto_deal_deadline_ms.is_none()
                && self.wal.state().phase == TablePhase::BetweenHands
            {
                self.demote_auto_deal_to_cleanup(recovery_now_ms);
            }
        }
    }

    fn persist_runtime_state(&self) {
        if let Some(hook) = &self.ports.on_runtime_state_changed {
            let fut = hook(
                self.metadata.table_id,
                self.pending_terminate,
                self.pending_chip_requests.clone(),
                self.next_chip_request_id,
            );
            spawn_task(fut);
        }
    }

    fn record_human_activity(&mut self, t_ms: u64) {
        self.last_human_activity_ms = self.last_human_activity_ms.max(t_ms);
        self.consecutive_afk_hands = 0;
    }

    fn eligible_non_leaving_count(&self) -> usize {
        let is_tourney = self.wal.state().config.tournament_mode;
        self.wal
            .state()
            .seats
            .iter()
            .flatten()
            .filter(|s| {
                s.stack > 0
                    && !s.leaving_after_hand
                    && (is_tourney || (s.connected && !s.sitting_out))
            })
            .count()
    }

    fn maybe_arm_auto_deal(&mut self, t_ms: u64) {
        if self.pending_runout.is_none()
            && self.pending_seed_ceremony.is_none()
            && self.auto_deal_deadline_ms.is_none()
            && (self.wal.state().hand_counter > 0 || self.metadata.tournament_id.is_some())
            && self.wal.state().hand.is_none()
            && !self.wal.state().paused
            && !self.wal.state().pause_after_hand
            && !self.pending_terminate
            && self.eligible_non_leaving_count() >= 2
        {
            self.post_hand_cleanup_deadline_ms = None;
            let delay = if self.wal.state().hand_counter == 0 {
                AUTO_DEAL_AFTER_SIT_BACK_MS
            } else {
                AUTO_DEAL_DELAY_MS
            };
            self.auto_deal_deadline_ms = Some(t_ms.saturating_add(delay));
        }
    }

    fn demote_auto_deal_to_cleanup(&mut self, t_ms: u64) {
        let prev_dl = self.auto_deal_deadline_ms.take();
        if self.wal.state().phase == TablePhase::BetweenHands
            && !self.wal.state().paused
            && !self.pending_terminate
        {
            self.post_hand_cleanup_deadline_ms =
                Some(prev_dl.unwrap_or_else(|| t_ms.saturating_add(AUTO_DEAL_DELAY_MS)));
        }
    }

    fn arm_auto_deal_after_seat_or_topup(&mut self, t_ms: u64) {
        if self.wal.state().hand.is_none()
            && self.pending_runout.is_none()
            && !self.wal.state().paused
            && !self.wal.state().pause_after_hand
            && !self.pending_terminate
            && (self.wal.state().hand_counter > 0 || self.metadata.tournament_id.is_some())
            && self.eligible_non_leaving_count() >= 2
        {
            let prev_cleanup = self.post_hand_cleanup_deadline_ms.take();
            if self.wal.state().last_hand.is_none() {
                self.auto_deal_deadline_ms = Some(t_ms.saturating_add(AUTO_DEAL_AFTER_SIT_BACK_MS));
            } else if self.auto_deal_deadline_ms.is_none() {
                self.auto_deal_deadline_ms =
                    Some(prev_cleanup.unwrap_or_else(|| t_ms.saturating_add(AUTO_DEAL_DELAY_MS)));
            }
        }
    }

    fn sync_active_fairness_hash(&mut self) {
        if let Some(preimage) = self.wal.state().active_fairness_preimage() {
            let hash = crate::fairness::sha256_hex(preimage.as_bytes());
            self.wal.set_active_fairness_hash(hash);
        }
    }

    fn cancel_pending_seed_ceremony(&mut self, reason: &str) {
        if let Some(ceremony) = self.pending_seed_ceremony.take() {
            if let Some(reply) = ceremony.reply {
                let _ = reply.send(Err(reason.to_owned()));
            }
        }
    }

    async fn begin_seed_ceremony(
        &mut self,
        force_bomb_pot: bool,
        t_ms: u64,
        reply: Option<oneshot::Sender<Result<Vec<EngineEvent>, String>>>,
    ) {
        if self.pending_seed_ceremony.is_some() {
            if let Some(tx) = reply {
                let _ = tx.send(Err("Seed ceremony already in progress".to_owned()));
            }
            return;
        }
        if self.wal.state().hand.is_some() || self.pending_runout.is_some() {
            if let Some(tx) = reply {
                let _ = tx.send(Err("HandAlreadyActive".to_owned()));
            }
            return;
        }
        if self.wal.state().paused || self.wal.state().pause_after_hand || self.pending_terminate {
            if let Some(tx) = reply {
                let _ = tx.send(Err("TablePaused".to_owned()));
            }
            return;
        }
        if self.eligible_non_leaving_count() < 2 {
            if let Some(tx) = reply {
                let _ = tx.send(Err("NotEnoughPlayers".to_owned()));
            }
            return;
        }

        let server_seed = match generate_auto_deal_seed() {
            Ok(s) => s,
            Err(err) => {
                tracing::error!(
                    table_id = self.metadata.table_id.0,
                    error = %err,
                    "CSPRNG /dev/urandom unavailable; aborting hand deal"
                );
                if reply.is_none() {
                    self.auto_deal_deadline_ms = Some(t_ms.saturating_add(AUTO_DEAL_DELAY_MS));
                }
                if let Some(tx) = reply {
                    let _ = tx.send(Err(format!("CSPRNG entropy unavailable: {err}")));
                }
                return;
            }
        };

        let server_commit = crate::fairness::sha256(&server_seed);
        let hand_id = HandId(self.wal.state().hand_counter + 1);
        let slots: Vec<SeedContributorSlot> = self
            .wal
            .state()
            .seats
            .iter()
            .enumerate()
            .filter_map(|(idx, slot)| {
                let s = slot.as_ref()?;
                if s.stack > 0
                    && s.connected
                    && !s.sitting_out
                    && !s.leaving_after_hand
                    && self.user_conns.contains_key(&s.player_id)
                {
                    Some(SeedContributorSlot {
                        player_id: s.player_id,
                        seat: idx as u8,
                        commit: None,
                        secret: None,
                        revealed: false,
                        verified: false,
                    })
                } else {
                    None
                }
            })
            .collect();

        if slots.is_empty() {
            self.finalize_seed_ceremony_with_inputs(
                hand_id,
                force_bomb_pot,
                server_seed,
                server_commit,
                Vec::new(),
                Vec::new(),
                reply,
                t_ms,
            )
            .await;
            return;
        }

        self.auto_deal_deadline_ms = None;
        self.post_hand_cleanup_deadline_ms = None;
        let commit_env = ServerEnvelope::new(
            self.server_seq,
            t_ms,
            ServerPayload::SeedCeremony(SeedCeremonyEvent {
                hand_id: hand_id.0,
                phase: SeedCeremonyPhase::SeedCeremonyCommit,
                server_commit: server_commit.to_vec(),
                client_commits: Vec::new(),
            }),
        );
        for slot in &slots {
            if let Some(conn_id) = self.user_conns.get(&slot.player_id) {
                if let Some(client) = self.clients.get(conn_id) {
                    client.outbound.push_envelope(&commit_env);
                }
            }
        }

        self.pending_seed_ceremony = Some(PendingSeedCeremony {
            hand_id,
            force_bomb_pot,
            server_seed,
            server_commit,
            stage: SeedCeremonyStage::Commit,
            deadline_ms: t_ms.saturating_add(self.seed_ceremony_timeout_ms),
            slots,
            reply,
        });
    }

    async fn handle_seed_commit(&mut self, user_id: UserId, cmd: SeedCommitCmd, t_ms: u64) {
        let Some(ceremony) = self.pending_seed_ceremony.as_mut() else {
            return;
        };
        if ceremony.stage != SeedCeremonyStage::Commit || ceremony.hand_id.0 != cmd.hand_id {
            return;
        }
        if cmd.client_commit.len() != 32 {
            tracing::warn!(
                table_id = self.metadata.table_id.0,
                hand_id = cmd.hand_id,
                player_id = user_id.0,
                len = cmd.client_commit.len(),
                "ignoring malformed SeedCommit length"
            );
            return;
        }
        let mut commit_32 = [0u8; 32];
        commit_32.copy_from_slice(&cmd.client_commit);
        if let Some(slot) = ceremony
            .slots
            .iter_mut()
            .find(|s| s.player_id == user_id && s.commit.is_none())
        {
            slot.commit = Some(commit_32);
        }
        self.maybe_advance_seed_ceremony(t_ms).await;
    }

    async fn handle_seed_reveal(&mut self, user_id: UserId, cmd: SeedRevealCmd, t_ms: u64) {
        let Some(ceremony) = self.pending_seed_ceremony.as_mut() else {
            return;
        };
        if ceremony.stage != SeedCeremonyStage::Reveal || ceremony.hand_id.0 != cmd.hand_id {
            return;
        }
        if let Some(slot) = ceremony
            .slots
            .iter_mut()
            .find(|s| s.player_id == user_id && s.commit.is_some() && !s.revealed)
        {
            slot.revealed = true;
            if cmd.client_secret.len() == 32 {
                let mut secret_32 = [0u8; 32];
                secret_32.copy_from_slice(&cmd.client_secret);
                let expected = slot.commit.unwrap_or([0u8; 32]);
                let valid = crate::fairness::sha256(&secret_32) == expected;
                slot.secret = Some(secret_32);
                slot.verified = valid;
                if !valid {
                    tracing::warn!(
                        table_id = self.metadata.table_id.0,
                        hand_id = cmd.hand_id,
                        player_id = user_id.0,
                        seat = slot.seat,
                        "seed reveal SHA-256 mismatch; excluding client secret from final seed"
                    );
                }
            } else {
                slot.verified = false;
                tracing::warn!(
                    table_id = self.metadata.table_id.0,
                    hand_id = cmd.hand_id,
                    player_id = user_id.0,
                    seat = slot.seat,
                    len = cmd.client_secret.len(),
                    "invalid client_secret length during seed reveal; excluding from final seed"
                );
            }
        }
        self.maybe_advance_seed_ceremony(t_ms).await;
    }

    async fn maybe_advance_seed_ceremony(&mut self, t_ms: u64) {
        let Some(ceremony_stage) = self.pending_seed_ceremony.as_ref().map(|c| c.stage) else {
            return;
        };
        match ceremony_stage {
            SeedCeremonyStage::Commit => {
                let state = self.wal.state();
                let all_committed = self.pending_seed_ceremony.as_ref().is_some_and(|c| {
                    c.slots.iter().all(|slot| {
                        if slot.commit.is_some() {
                            return true;
                        }
                        let still_connected = self.user_conns.contains_key(&slot.player_id);
                        let still_eligible = state
                            .seats
                            .get(slot.seat as usize)
                            .and_then(|s| s.as_ref())
                            .is_some_and(|s| {
                                s.player_id == slot.player_id
                                    && s.stack > 0
                                    && s.connected
                                    && !s.sitting_out
                                    && !s.leaving_after_hand
                            });
                        !still_connected || !still_eligible
                    })
                });
                let expired = self
                    .pending_seed_ceremony
                    .as_ref()
                    .is_some_and(|c| t_ms >= c.deadline_ms);
                if !all_committed && !expired {
                    return;
                }
                let has_any_commits = self
                    .pending_seed_ceremony
                    .as_ref()
                    .is_some_and(|c| c.slots.iter().any(|s| s.commit.is_some()));
                if !has_any_commits {
                    if let Some(ceremony) = self.pending_seed_ceremony.take() {
                        self.finalize_seed_ceremony(ceremony, t_ms).await;
                    }
                    return;
                }
                if let Some(c) = self.pending_seed_ceremony.as_mut() {
                    c.stage = SeedCeremonyStage::Reveal;
                    c.deadline_ms = t_ms.saturating_add(self.seed_ceremony_timeout_ms);
                    let client_commits: Vec<SeatSeedCommit> = c
                        .slots
                        .iter()
                        .filter_map(|s| {
                            s.commit.map(|hash| SeatSeedCommit {
                                seat: u32::from(s.seat),
                                client_commit: hash.to_vec(),
                            })
                        })
                        .collect();
                    let reveal_env = ServerEnvelope::new(
                        self.server_seq,
                        t_ms,
                        ServerPayload::SeedCeremony(SeedCeremonyEvent {
                            hand_id: c.hand_id.0,
                            phase: SeedCeremonyPhase::SeedCeremonyReveal,
                            server_commit: c.server_commit.to_vec(),
                            client_commits,
                        }),
                    );
                    for client in self.clients.values() {
                        client.outbound.push_envelope(&reveal_env);
                    }
                }
            }
            SeedCeremonyStage::Reveal => {
                let all_revealed = self.pending_seed_ceremony.as_ref().is_some_and(|c| {
                    c.slots.iter().all(|slot| {
                        slot.commit.is_none()
                            || slot.revealed
                            || !self.user_conns.contains_key(&slot.player_id)
                    })
                });
                let expired = self
                    .pending_seed_ceremony
                    .as_ref()
                    .is_some_and(|c| t_ms >= c.deadline_ms);
                if all_revealed || expired {
                    if let Some(ceremony) = self.pending_seed_ceremony.take() {
                        self.finalize_seed_ceremony(ceremony, t_ms).await;
                    }
                }
            }
        }
    }

    async fn finalize_seed_ceremony(&mut self, ceremony: PendingSeedCeremony, t_ms: u64) {
        let mut committed: Vec<SeedContributorSlot> = ceremony
            .slots
            .into_iter()
            .filter(|s| s.commit.is_some())
            .collect();
        committed.sort_by_key(|s| s.seat);

        let mut contributions = Vec::with_capacity(committed.len());
        let mut verified_secrets = Vec::new();
        for slot in committed {
            let commit_bytes = slot.commit.unwrap_or([0u8; 32]);
            if slot.verified {
                if let Some(sec) = slot.secret {
                    verified_secrets.push(sec);
                }
            }
            contributions.push(SeedContribution {
                player_id: slot.player_id,
                seat: slot.seat,
                client_commit: hex_encode(&commit_bytes),
                client_secret: slot.secret.as_ref().map(|s| hex_encode(s)),
                verified: slot.verified,
            });
        }

        self.finalize_seed_ceremony_with_inputs(
            ceremony.hand_id,
            ceremony.force_bomb_pot,
            ceremony.server_seed,
            ceremony.server_commit,
            contributions,
            verified_secrets,
            ceremony.reply,
            t_ms,
        )
        .await;
    }

    #[allow(clippy::too_many_arguments)]
    async fn finalize_seed_ceremony_with_inputs(
        &mut self,
        hand_id: HandId,
        force_bomb_pot: bool,
        server_seed: [u8; 32],
        server_commit: [u8; 32],
        contributions: Vec<SeedContribution>,
        verified_secrets: Vec<[u8; 32]>,
        reply: Option<oneshot::Sender<Result<Vec<EngineEvent>, String>>>,
        t_ms: u64,
    ) {
        if self.wal.state().hand.is_some()
            || self.pending_runout.is_some()
            || self.wal.state().paused
            || self.pending_terminate
            || self.eligible_non_leaving_count() < 2
        {
            if let Some(tx) = reply {
                let _ = tx.send(Err("Cannot start hand: table state changed".to_owned()));
            }
            return;
        }

        let final_seed = crate::fairness::compute_final_seed(server_seed, &verified_secrets);
        let proof = HandSeedProof {
            server_seed: hex_encode(&server_seed),
            server_commit: hex_encode(&server_commit),
            final_seed: hex_encode(&final_seed),
            contributions,
        };

        if let Err(err) = self
            .wal
            .record_seed_ceremony(hand_id, proof.clone(), t_ms)
            .await
        {
            if let Some(tx) = reply {
                let _ = tx.send(Err(format!("WAL seed ceremony record failed: {err}")));
            }
            return;
        }
        self.active_seed_proofs.insert(hand_id, proof);

        let res = self
            .apply_and_broadcast(
                EngineCommand::StartHand {
                    rng_seed: final_seed,
                    force_bomb_pot,
                    now_ms: t_ms,
                },
                t_ms,
            )
            .await;
        if res.is_err() {
            self.active_seed_proofs.remove(&hand_id);
        }
        if let Some(tx) = reply {
            let _ = tx.send(res);
        }
    }

    fn send_moderation_notice_to_conn(
        &self,
        conn_id: ConnId,
        message: impl Into<String>,
        t_ms: u64,
    ) {
        if let Some(c) = self.clients.get(&conn_id) {
            let notice = ServerEnvelope::new(
                self.server_seq,
                t_ms,
                ServerPayload::Notice(SessionNotice {
                    notice: Some(SessionNoticeKind::Moderation(ModerationNotice {
                        message: message.into(),
                    })),
                }),
            );
            c.outbound.push_envelope(&notice);
        }
    }

    fn send_moderation_notice_to_user(
        &self,
        user_id: UserId,
        message: impl Into<String>,
        t_ms: u64,
    ) {
        if let Some(cid) = self.user_conns.get(&user_id) {
            self.send_moderation_notice_to_conn(*cid, message, t_ms);
        }
    }

    fn notify_timeout_if_applicable(&self, seat: u8, sat_out_by_timeout: bool, t_ms: u64) {
        if let Some(s) = self
            .wal
            .state()
            .seats
            .get(seat as usize)
            .and_then(|slot| slot.as_ref())
        {
            if s.leaving_after_hand {
                return;
            }
            if sat_out_by_timeout && s.sitting_out {
                let msg = if !s.connected {
                    "You timed out while disconnected and are now sitting out. Tap I'm Back to play the next hand.".to_owned()
                } else {
                    format!(
                        "You timed out {} times in a row and are now sitting out. Tap I'm Back to play the next hand.",
                        poker_core::CONSECUTIVE_TIMEOUTS_FOR_SITOUT
                    )
                };
                self.send_moderation_notice_to_user(s.player_id, &msg, t_ms);
            } else if !s.sitting_out && s.consecutive_timeouts > 0 {
                let limit = poker_core::CONSECUTIVE_TIMEOUTS_FOR_SITOUT;
                let msg = match s.consecutive_timeouts {
                    1 => format!(
                        "You timed out (1/{limit}). {limit} consecutive timeouts will sit you out."
                    ),
                    n if n + 1 == limit => {
                        format!("You timed out ({n}/{limit}). One more timeout will sit you out.")
                    }
                    n => format!("You timed out ({n}/{limit})."),
                };
                self.send_moderation_notice_to_user(s.player_id, &msg, t_ms);
            }
        }
    }

    fn build_ledger_snapshot(&self) -> TableLedgerSnapshot {
        let mut entries = self.closed_table_sessions.clone();
        for seat in self.wal.state().seats.iter().flatten() {
            let chips_in = seat.session_chips_in;
            let chips_out = seat.ledger_chips_out();
            let hands_played = seat.session_hands_played;
            let display_name = self
                .player_display_names
                .get(&seat.player_id)
                .filter(|s| !s.is_empty())
                .cloned()
                .unwrap_or_else(|| {
                    if !seat.display_name.is_empty() {
                        seat.display_name.clone()
                    } else {
                        format!("Player #{}", seat.player_id.0)
                    }
                });
            entries.push(TableLedgerSessionEntry {
                user_id: seat.player_id,
                display_name,
                chips_in,
                chips_out,
                net_delta: chips_out as i64 - chips_in as i64,
                hands_played,
                is_seated: true,
                closed_at_ms: None,
            });
        }
        TableLedgerSnapshot {
            terminating: self.pending_terminate,
            entries,
            club_pool_collected: self.wal.state().club_pool_collected,
        }
    }

    fn schedule_terminate_after_hand(&mut self, t_ms: u64) {
        self.pending_terminate = true;
        self.auto_deal_deadline_ms = None;
        self.post_hand_cleanup_deadline_ms = None;
        self.persist_runtime_state();
        let notice = ServerEnvelope::new(
            self.server_seq,
            t_ms,
            ServerPayload::Notice(SessionNotice {
                notice: Some(SessionNoticeKind::Moderation(ModerationNotice {
                    message: "Table closing after this hand finishes.".to_owned(),
                })),
            }),
        );
        for c in self.clients.values() {
            c.outbound.push_envelope(&notice);
        }
    }

    fn should_finalize_termination(&self, cur_ms: u64) -> bool {
        self.pending_terminate
            && self.wal.state().hand.is_none()
            && self.pending_runout.is_none()
            && self.terminate_deadline_ms.is_some_and(|dl| cur_ms >= dl)
    }

    async fn finalize_and_close_clients(&mut self, t_ms: u64) {
        let mut flushed = Vec::new();
        let seated: Vec<(UserId, String, u64, u64, u32)> = self
            .wal
            .state()
            .seats
            .iter()
            .flatten()
            .map(|s| {
                (
                    s.player_id,
                    s.display_name.clone(),
                    s.session_chips_in,
                    s.ledger_chips_out(),
                    s.session_hands_played,
                )
            })
            .collect();

        for (player_id, seat_name, chips_in, chips_out, hands_played) in seated {
            self.session_started_ms.remove(&player_id);
            let display_name = self
                .player_display_names
                .get(&player_id)
                .filter(|s| !s.is_empty())
                .cloned()
                .unwrap_or_else(|| {
                    if !seat_name.is_empty() {
                        seat_name
                    } else {
                        format!("Player #{}", player_id.0)
                    }
                });
            let entry = TableLedgerSessionEntry {
                user_id: player_id,
                display_name,
                chips_in,
                chips_out,
                net_delta: chips_out as i64 - chips_in as i64,
                hands_played,
                is_seated: false,
                closed_at_ms: Some(t_ms),
            };
            if let Some(cid) = self.metadata.club_id {
                if self.metadata.tournament_id.is_none() {
                    let session_id = SessionId(self.last_wal_session_id);
                    self.last_wal_session_id += 1;
                    let tx_id = TransferId(
                        (self.metadata.table_id.0 << 32) ^ (session_id.0 << 16) ^ player_id.0,
                    );
                    let _ = self
                        .ports
                        .ledger
                        .close_player_session(PlayerSessionClose {
                            transfer_id: tx_id,
                            session_id,
                            club_id: poker_ledger::ClubId(cid.0),
                            table_id: poker_ledger::TableId(self.metadata.table_id.0),
                            user_id: poker_ledger::UserId(player_id.0),
                            chips_in: Some(chips_in),
                            chips_out,
                            hands_played,
                            closed_at: t_ms,
                        })
                        .await;
                }
            }
            if self.metadata.tournament_id.is_none() {
                self.closed_table_sessions.push(entry.clone());
                flushed.push(entry);
            }
        }

        let all_sessions = self.closed_table_sessions.clone();
        let club_pool_collected = self.wal.state().club_pool_collected;
        if let Some(hook) = self.on_terminated_hook.take() {
            hook(
                self.metadata.table_id,
                flushed,
                all_sessions,
                t_ms,
                club_pool_collected,
            )
            .await;
        }

        let close_notice = ServerEnvelope::new(
            self.server_seq,
            t_ms,
            ServerPayload::Notice(SessionNotice {
                notice: Some(SessionNoticeKind::TablePaused(TablePausedNotice {
                    reason: "Table has been terminated by floor.".to_owned(),
                    zero_balance: false,
                })),
            }),
        );
        for c in self.clients.values() {
            c.outbound.push_envelope(&close_notice);
            c.outbound.close();
        }
    }

    async fn apply_engine_cmd_checked(
        &mut self,
        cmd: EngineCommand,
        timestamp_ms: u64,
    ) -> Result<Vec<EngineEvent>, String> {
        if self.pending_terminate && matches!(cmd, EngineCommand::StartHand { .. }) {
            return Err("table is closing after the current hand finishes".to_owned());
        }
        if self.pending_runout.is_some() && matches!(cmd, EngineCommand::StartHand { .. }) {
            return Err("all-in runout in progress".to_owned());
        }
        self.apply_and_broadcast(cmd, timestamp_ms).await
    }

    async fn handle_message(&mut self, msg: ActorInput) {
        match msg {
            ActorInput::ClientJoin {
                conn_id,
                user_id,
                join,
                outbound,
                reply,
            } => {
                let res = self
                    .handle_client_join(conn_id, user_id, join, outbound)
                    .await;
                if res.is_ok() {
                    if let Some(qs) = self.quick_seat.as_mut() {
                        qs.empty_since_ms = None;
                    }
                    if self.metadata.is_quick_seat
                        && self.wal.state().hand.is_none()
                        && self.auto_deal_deadline_ms.is_none()
                        && self.quick_seat_human_ready(now_ms())
                    {
                        self.auto_deal_deadline_ms = Some(now_ms().saturating_add(650));
                    }
                }
                let _ = reply.send(res);
            }
            ActorInput::ClientEnvelope {
                conn_id,
                user_id,
                env,
            } => {
                self.handle_client_envelope(conn_id, user_id, env).await;
            }
            ActorInput::ClientDisconnected { conn_id, user_id } => {
                self.handle_client_disconnected(conn_id, user_id).await;
            }
            ActorInput::EngineCmd {
                cmd,
                timestamp_ms,
                reply,
            } => {
                let res = self.apply_engine_cmd_checked(cmd, timestamp_ms).await;
                let _ = reply.send(res);
            }
            ActorInput::EngineCmdAsync {
                cmd,
                timestamp_ms,
                reply,
            } => {
                let res = self.apply_engine_cmd_checked(cmd, timestamp_ms).await;
                let _ = reply.send(res);
            }
            ActorInput::TriggerBillingTick {
                tick_index,
                now_secs: ts_secs,
                reply,
            } => {
                let res = self.execute_billing_tick(tick_index, ts_secs).await;
                let _ = reply.send(res);
            }
            ActorInput::ProjectView { viewer, reply } => {
                let _ = reply.send(project_view(self.wal.state(), viewer));
            }
            ActorInput::ProjectViewAsync { viewer, reply } => {
                let _ = reply.send(project_view(self.wal.state(), viewer));
            }
            ActorInput::Diagnostics { reply } => {
                let _ = reply.send((self.server_seq, self.wal.wal_seq()));
            }
            ActorInput::SnapshotLedger { reply } => {
                let _ = reply.send(self.build_ledger_snapshot());
            }
            ActorInput::RefreshSnapshots => {
                self.broadcast_snapshots_to_all(now_ms());
            }
            ActorInput::UpdatePlayerDisplayName {
                user_id,
                display_name,
            } => {
                let changed = self.player_display_names.get(&user_id) != Some(&display_name);
                self.player_display_names.insert(user_id, display_name);
                if changed
                    && self
                        .wal
                        .state()
                        .seats
                        .iter()
                        .flatten()
                        .any(|s| s.player_id == user_id)
                {
                    self.broadcast_snapshots_to_all(now_ms());
                }
            }
            ActorInput::SetAllInRunoutStepMs { step_ms } => {
                self.all_in_runout_step_override_ms = step_ms;
            }
            ActorInput::StartHandWithCeremony {
                force_bomb_pot,
                timestamp_ms,
                reply,
            } => {
                self.begin_seed_ceremony(force_bomb_pot, timestamp_ms, Some(reply))
                    .await;
            }
            ActorInput::SetSeedCeremonyTimeoutMs { timeout_ms } => {
                self.seed_ceremony_timeout_ms = timeout_ms.max(10);
            }
            ActorInput::SubmitChipRequest {
                kind,
                user_id,
                display_name,
                seat,
                amount,
                now_ms,
                reply,
            } => {
                let res =
                    self.submit_chip_request(kind, user_id, display_name, seat, amount, now_ms);
                let _ = reply.send(res);
            }
            ActorInput::ListChipRequests { reply } => {
                let _ = reply.send(self.pending_chip_requests.clone());
            }
            ActorInput::DecideChipRequest {
                request_id,
                actor_id,
                approve,
                now_ms,
                reply,
            } => {
                let res = self
                    .decide_chip_request(request_id, actor_id, approve, now_ms)
                    .await;
                let _ = reply.send(res);
            }
            ActorInput::RegisterQuickSeatInitialRoster {
                opponents,
                human_billing: (human_uid, billing_table_id),
            } => {
                let t_ms = now_ms();
                if let Some(qs) = self.quick_seat.as_mut() {
                    qs.register_initial_roster(&opponents, t_ms);
                }
                self.quick_seat_player_meters.insert(
                    human_uid,
                    QuickSeatPlayerMeter {
                        billing_table_id,
                        active_elapsed_ms: 0,
                        next_tick_index: 0,
                        activated: false,
                        retry_after_ms: 0,
                    },
                );
                self.last_quick_seat_billing_ms = t_ms;
            }
            ActorInput::JoinQuickSeatHuman {
                user_id,
                display_name,
                buyin,
                billing_table_id,
                reply,
            } => {
                let res = self
                    .handle_join_quick_seat_human(user_id, display_name, buyin, billing_table_id)
                    .await;
                let _ = reply.send(res);
            }
            ActorInput::LeaveQuickSeatHuman { user_id, reply } => {
                let res = self.handle_leave_quick_seat_human(user_id).await;
                let _ = reply.send(res);
            }
            ActorInput::DeliverQuickSeatLlmChat {
                seat,
                user_id,
                display_name,
                text,
                scheduled_at_ms,
                fallback_text,
            } => {
                self.handle_delivered_quick_seat_llm_chat(
                    seat,
                    user_id,
                    display_name,
                    text,
                    scheduled_at_ms,
                    fallback_text,
                );
            }
            ActorInput::InspectQuickSeatMatchState { reply } => {
                let _ = reply.send(self.build_quick_seat_match_info());
            }
            ActorInput::AttachTournament {
                tournament_id,
                tournament_name,
                hook,
            } => {
                self.metadata.tournament_id = Some(tournament_id);
                self.metadata.tournament_name = Some(tournament_name);
                self.ports.on_tournament_event = Some(hook);
            }
            ActorInput::MoveOutTournamentPlayer {
                user_id,
                now_ms,
                reply,
            } => {
                let res = self.move_out_tournament_player(user_id, now_ms).await;
                let _ = reply.send(res);
            }
            ActorInput::InspectTournamentTableState { reply } => {
                let _ = reply.send(self.build_tournament_table_state());
            }
            ActorInput::BroadcastText {
                text,
                target_user_id,
                critical,
            } => {
                for client in self.clients.values() {
                    if target_user_id.is_none_or(|uid| uid == client.user_id) {
                        client.outbound.push_text(&text, critical);
                    }
                }
            }
            ActorInput::SetCoHost {
                target_user_id,
                promote,
                display_name_hint,
                now_ms,
                reply,
            } => {
                let res = self.handle_set_co_host(target_user_id, promote, display_name_hint, now_ms);
                let _ = reply.send(res);
            }
            ActorInput::RequestTerminate { .. }
            | ActorInput::CrashImmediately
            | ActorInput::Shutdown
            | ActorInput::FlushAndShutdown { .. } => {}
        }
    }

    fn build_tournament_table_state(&self) -> TournamentChildTableState {
        let state = self.wal.state();
        let seats = state
            .seats
            .iter()
            .enumerate()
            .filter_map(|(idx, slot)| {
                let s = slot.as_ref()?;
                let name = self
                    .player_display_names
                    .get(&s.player_id)
                    .filter(|n| !n.is_empty())
                    .cloned()
                    .unwrap_or_else(|| s.display_name.clone());
                Some((idx as u8, s.player_id, name, s.stack.saturating_add(s.pending_topup)))
            })
            .collect();
        TournamentChildTableState {
            table_id: self.metadata.table_id,
            hand_number: state.hand_counter,
            hand_in_progress: state.hand.is_some() || self.pending_runout.is_some(),
            paused: state.paused,
            pause_after_hand: state.pause_after_hand,
            current_bb_seat: state.hand.as_ref().and_then(|h| h.bb_seat),
            small_blind: state.config.small_blind,
            big_blind: state.config.big_blind,
            ante: state.config.ante,
            big_blind_ante: state.config.big_blind_ante,
            seats,
        }
    }

    async fn move_out_tournament_player(
        &mut self,
        user_id: UserId,
        t_ms: u64,
    ) -> Result<(u64, String), String> {
        if !self.wal.state().config.tournament_mode {
            return Err("not a tournament table".to_owned());
        }
        if self.wal.state().hand.is_some() || self.pending_runout.is_some() {
            return Err("hand_in_progress".to_owned());
        }
        let Some(display_name) = self
            .wal
            .state()
            .seats
            .iter()
            .flatten()
            .find(|s| s.player_id == user_id)
            .map(|s| {
                self.player_display_names
                    .get(&user_id)
                    .filter(|n| !n.is_empty())
                    .cloned()
                    .unwrap_or_else(|| s.display_name.clone())
            })
        else {
            return Err("player_not_seated".to_owned());
        };
        self.suppress_ledger_close.insert(user_id);
        let res = self
            .apply_and_broadcast(
                EngineCommand::ManagerKick {
                    player_id: user_id,
                    expected_seat: None,
                    now_ms: t_ms,
                },
                t_ms,
            )
            .await;
        self.suppress_ledger_close.remove(&user_id);
        let events = res?;
        let stack = events
            .iter()
            .find_map(|ev| match ev {
                EngineEvent::PlayerStoodUp {
                    player_id, cashout, ..
                } if *player_id == user_id => Some(*cashout),
                _ => None,
            })
            .unwrap_or(0);
        Ok((stack, display_name))
    }

    fn submit_chip_request(
        &mut self,
        kind: ChipRequestKind,
        user_id: UserId,
        display_name: String,
        seat: u8,
        amount: u64,
        now_ms: u64,
    ) -> Result<PendingChipRequest, String> {
        let state = self.wal.state();
        let resolved_seat = match kind {
            ChipRequestKind::BuyIn => {
                if (seat as usize) >= state.seats.len() {
                    return Err(format!("InvalidSeat({seat})"));
                }
                if state.seats.iter().flatten().any(|s| s.player_id == user_id) {
                    return Err(format!("PlayerAlreadySeated({})", user_id.0));
                }
                if state.seats[seat as usize].is_some() {
                    return Err(format!("SeatOccupied({seat})"));
                }
                if amount < state.config.min_buyin || amount > state.config.max_buyin {
                    return Err(format!(
                        "InvalidBuyin: amount {amount} outside [{}..={}]",
                        state.config.min_buyin, state.config.max_buyin
                    ));
                }
                if !state.waitlist.is_empty() {
                    return Err("WaitlistPriority".to_owned());
                }
                seat
            }
            ChipRequestKind::Reload => {
                let (seat_idx, seat_state) = state
                    .seats
                    .iter()
                    .enumerate()
                    .find_map(|(idx, slot)| {
                        slot.as_ref()
                            .filter(|s| s.player_id == user_id)
                            .map(|s| (idx as u8, s))
                    })
                    .ok_or_else(|| format!("PlayerNotSeated({})", user_id.0))?;
                if amount == 0 {
                    return Err("InvalidAmount: reload amount must be > 0".to_owned());
                }
                let total = seat_state
                    .stack
                    .saturating_add(seat_state.pending_topup)
                    .saturating_add(amount);
                if total > state.config.max_buyin {
                    return Err(format!(
                        "InvalidBuyin: reload exceeds max buy-in ({})",
                        state.config.max_buyin
                    ));
                }
                seat_idx
            }
        };

        if self
            .pending_chip_requests
            .iter()
            .any(|r| r.user_id == user_id && r.kind == kind)
        {
            return Err("You already have a pending request at this table".to_owned());
        }

        let request_id = self.next_chip_request_id;
        self.next_chip_request_id += 1;
        let req = PendingChipRequest {
            request_id,
            kind,
            user_id,
            display_name,
            seat: resolved_seat,
            amount,
            created_at_ms: now_ms,
        };
        self.pending_chip_requests.push(req.clone());
        self.persist_runtime_state();
        self.broadcast_snapshots_to_all(now_ms);

        if let Some(hook) = &self.ports.on_notify {
            let mut recipients = vec![self.metadata.owner_id.0, self.metadata.launched_by.0];
            recipients.sort_unstable();
            recipients.dedup();
            recipients.retain(|&uid| uid != user_id.0);
            let kind_label = match kind {
                ChipRequestKind::BuyIn => "Buy-In",
                ChipRequestKind::Reload => "Reload",
            };
            hook(TableNotificationEvent {
                recipient_user_ids: recipients,
                kind: "TABLE_BUYIN_REQUEST".to_owned(),
                club_id: self.metadata.club_id.map(|c| c.0),
                table_id: Some(self.metadata.table_id.0),
                title: format!("{kind_label} Request"),
                body: format!(
                    "{} requested {} chips at {} (Seat {})",
                    req.display_name,
                    req.amount,
                    self.metadata.table_name,
                    u32::from(req.seat) + 1
                ),
                exclude_user_id: Some(user_id.0),
            });
        }

        Ok(req)
    }

    async fn decide_chip_request(
        &mut self,
        request_id: u64,
        _actor_id: UserId,
        approve: bool,
        now_ms: u64,
    ) -> Result<DecidedChipRequest, String> {
        let pos = self
            .pending_chip_requests
            .iter()
            .position(|r| r.request_id == request_id)
            .ok_or_else(|| "chip request not found".to_owned())?;
        let req = self.pending_chip_requests.remove(pos);
        self.persist_runtime_state();

        if approve {
            let apply_res = match req.kind {
                ChipRequestKind::BuyIn => {
                    self.apply_and_broadcast(
                        EngineCommand::SeatPlayer {
                            player_id: req.user_id,
                            display_name: req.display_name.clone(),
                            seat: req.seat,
                            buyin: req.amount,
                            now_ms,
                        },
                        now_ms,
                    )
                    .await
                }
                ChipRequestKind::Reload => {
                    let max_buyin = self.wal.state().config.max_buyin;
                    let current_total = self
                        .wal
                        .state()
                        .seats
                        .iter()
                        .flatten()
                        .find(|s| s.player_id == req.user_id)
                        .map(|s| s.stack.saturating_add(s.pending_topup))
                        .ok_or_else(|| "player is no longer seated".to_owned());
                    match current_total {
                        Ok(cur) if cur.saturating_add(req.amount) > max_buyin => {
                            Err(format!("reload exceeds table max buy-in ({max_buyin})"))
                        }
                        Ok(_) => {
                            self.apply_and_broadcast(
                                EngineCommand::ApplyStackGrant {
                                    player_id: req.user_id,
                                    amount: req.amount,
                                    grant_id: GrantId(
                                        0xA000_0000_0000_0000
                                            | (req.request_id & 0x0FFF_FFFF_FFFF_FFFF),
                                    ),
                                    source: StackGrantSource::External,
                                    now_ms,
                                },
                                now_ms,
                            )
                            .await
                        }
                        Err(e) => Err(e),
                    }
                }
            };
            if let Err(err) = apply_res {
                self.broadcast_snapshots_to_all(now_ms);
                return Err(err);
            }
        } else {
            self.broadcast_snapshots_to_all(now_ms);
        }

        let (kind_label, msg) = match (req.kind, approve) {
            (ChipRequestKind::BuyIn, true) => (
                "Buy-In",
                format!(
                    "Your buy-in for {} chips at Seat {} ({}) was approved.",
                    req.amount,
                    u32::from(req.seat) + 1,
                    self.metadata.table_name
                ),
            ),
            (ChipRequestKind::BuyIn, false) => (
                "Buy-In",
                format!(
                    "Your buy-in request for {} chips at {} was declined.",
                    req.amount, self.metadata.table_name
                ),
            ),
            (ChipRequestKind::Reload, true) => (
                "Reload",
                format!(
                    "Your reload for {} chips at {} was approved.",
                    req.amount, self.metadata.table_name
                ),
            ),
            (ChipRequestKind::Reload, false) => (
                "Reload",
                format!(
                    "Your reload request for {} chips at {} was declined.",
                    req.amount, self.metadata.table_name
                ),
            ),
        };

        self.send_moderation_notice_to_user(req.user_id, msg.clone(), now_ms);
        if let Some(hook) = &self.ports.on_notify {
            let decision_word = if approve { "Approved" } else { "Declined" };
            hook(TableNotificationEvent {
                recipient_user_ids: vec![req.user_id.0],
                kind: "TABLE_BUYIN_DECISION".to_owned(),
                club_id: self.metadata.club_id.map(|c| c.0),
                table_id: Some(self.metadata.table_id.0),
                title: format!("{kind_label} {decision_word}"),
                body: msg,
                exclude_user_id: None,
            });
        }

        Ok(DecidedChipRequest {
            request_id: req.request_id,
            approved: approve,
            kind: req.kind,
            user_id: req.user_id,
            amount: req.amount,
        })
    }

    async fn handle_client_join(
        &mut self,
        conn_id: ConnId,
        user_id: UserId,
        join: JoinOrResume,
        outbound: BoundedWsOutbound,
    ) -> Result<(), String> {
        let t_ms = now_ms();

        // Take over any prior active socket for the same user cleanly without triggering DisconnectGraceTimer!
        if let Some(old_conn_id) = self.user_conns.remove(&user_id) {
            if old_conn_id != conn_id {
                if let Some(old_client) = self.clients.remove(&old_conn_id) {
                    let notice = ServerEnvelope::new(
                        self.server_seq,
                        t_ms,
                        ServerPayload::Notice(SessionNotice {
                            notice: Some(SessionNoticeKind::TakenOverByNewDevice(
                                TakenOverByNewDevice {
                                    message: if join.take_over {
                                        "Seat taken over by new device".into()
                                    } else {
                                        "Replaced by newer connection".into()
                                    },
                                },
                            )),
                        }),
                    );
                    old_client.outbound.push_envelope(&notice);
                    old_client.outbound.close();
                }
            } else {
                self.clients.remove(&old_conn_id);
            }
        }

        self.pending_disconnects.remove(&user_id);
        // Ensure seated user is marked connected if they previously disconnected.
        let is_seated_disconnected = self
            .wal
            .state()
            .seats
            .iter()
            .flatten()
            .any(|s| s.player_id == user_id && !s.connected);
        let mut state_changed = false;
        if is_seated_disconnected {
            let _ = self
                .apply_and_broadcast(
                    EngineCommand::SetConnectionState {
                        player_id: user_id,
                        connected: true,
                        now_ms: t_ms,
                    },
                    t_ms,
                )
                .await;
            if self.wal.state().hand.is_none() {
                self.maybe_arm_auto_deal(t_ms);
            }
            state_changed = true;
        }
        if self.recovery_auto_paused && self.wal.state().paused {
            let ready_to_resume = if self.wal.state().hand.is_some() {
                self.wal
                    .state()
                    .seats
                    .iter()
                    .flatten()
                    .filter(|s| s.in_hand && !s.folded)
                    .all(|s| {
                        s.connected || crate::quick_seat_bots::is_quick_seat_bot_id(s.player_id)
                    })
            } else {
                self.wal.state().seats.iter().flatten().any(|s| {
                    s.connected && !crate::quick_seat_bots::is_quick_seat_bot_id(s.player_id)
                })
            };
            if ready_to_resume {
                let _ = self
                    .apply_and_broadcast(EngineCommand::ResumeTable { now_ms: t_ms }, t_ms)
                    .await;
                if self.wal.state().hand.is_none() {
                    self.maybe_arm_auto_deal(t_ms);
                }
                state_changed = true;
            }
        }
        if state_changed {
            self.broadcast_snapshots_to_all(t_ms);
        }

        // Hydrate client via delta replay (N=128) or full redacted TableSnapshot.
        let oldest_seq = self.delta_ring.front().map(|d| d.server_seq);
        match plan_hydration(join.last_seen_server_seq, oldest_seq, self.server_seq) {
            HydrationPlan::UpToDate => {
                let snap_env = self.build_snapshot_envelope(Some(user_id), t_ms);
                outbound.push_envelope(&snap_env);
            }
            HydrationPlan::ReplayDeltas { from_seq, to_seq } => {
                for entry in &self.delta_ring {
                    if entry.server_seq >= from_seq && entry.server_seq <= to_seq {
                        let env = materialize_delta_for_viewer(entry, Some(user_id));
                        outbound.push_envelope(&env);
                    }
                }
                // Always follow delta replay with a fresh redacted TableSnapshot so the
                // reconnecting client immediately has accurate hole cards, legal actions,
                // seat connection statuses, and live remaining turn timer.
                let snap_env = self.build_snapshot_envelope(Some(user_id), t_ms);
                outbound.push_envelope(&snap_env);
            }
            HydrationPlan::SendSnapshot { .. } => {
                let snap_env = self.build_snapshot_envelope(Some(user_id), t_ms);
                outbound.push_envelope(&snap_env);
            }
        }

        if self.wal.state().paused {
            let reason = self
                .wal
                .state()
                .pause_reason
                .clone()
                .unwrap_or_else(|| "Paused by floor".to_owned());
            let pause_notice = ServerEnvelope::new(
                self.server_seq,
                t_ms,
                ServerPayload::Notice(SessionNotice {
                    notice: Some(SessionNoticeKind::TablePaused(TablePausedNotice {
                        reason,
                        zero_balance: self.meter.paused_zero_balance,
                    })),
                }),
            );
            outbound.push_envelope(&pause_notice);
        }

        self.user_conns.insert(user_id, conn_id);
        self.clients.insert(
            conn_id,
            ConnectedClient {
                user_id,
                outbound,
                signal: SignalQuality::Good,
                rtt_ms: 0,
                last_acked_seq: join.last_seen_server_seq,
            },
        );

        Ok(())
    }

    async fn handle_client_disconnected(&mut self, conn_id: ConnId, user_id: UserId) {
        // Only treat as disconnect if this conn_id is still the active connection for user_id
        // (multi-device takeover removes old_conn_id from user_conns before closing it).
        if self.user_conns.get(&user_id) == Some(&conn_id) {
            self.user_conns.remove(&user_id);
            self.clients.remove(&conn_id);
            let t_ms = now_ms();
            let seat_idx = self
                .wal
                .state()
                .seats
                .iter()
                .position(|s| s.as_ref().is_some_and(|seat| seat.player_id == user_id));
            let is_acting_seat = seat_idx.is_some_and(|idx| {
                self.wal
                    .state()
                    .hand
                    .as_ref()
                    .is_some_and(|h| h.acting_seat == Some(idx as u8))
            });
            if seat_idx.is_some() && !crate::quick_seat_bots::is_quick_seat_bot_id(user_id) {
                if self.brief_disconnect_grace_ms > 0 && !is_acting_seat {
                    self.pending_disconnects
                        .insert(user_id, t_ms.saturating_add(self.brief_disconnect_grace_ms));
                    return;
                }
                let _ = self
                    .apply_and_broadcast(
                        EngineCommand::SetConnectionState {
                            player_id: user_id,
                            connected: false,
                            now_ms: t_ms,
                        },
                        t_ms,
                    )
                    .await;
                if self.wal.state().hand.is_none() && self.eligible_non_leaving_count() < 2 {
                    self.demote_auto_deal_to_cleanup(t_ms);
                }
                self.broadcast_snapshots_to_all(t_ms);
            }
            self.maybe_advance_seed_ceremony(t_ms).await;
        } else {
            self.clients.remove(&conn_id);
        }
    }

    async fn handle_client_envelope(
        &mut self,
        conn_id: ConnId,
        user_id: UserId,
        env: ClientEnvelope,
    ) {
        let t_ms = now_ms();
        let client_msg_id = env.client_msg_id;
        let Some(payload) = env.payload else {
            return;
        };

        match payload {
            ClientPayload::Join(_) => {
                // Already handled during socket join.
            }
            ClientPayload::Action(pa) => {
                if pa.action_kind == ActionKind::PostStraddle {
                    let cfg = &self.wal.state().config;
                    if !cfg.allow_utg_straddle && !cfg.allow_mississippi_straddle {
                        self.send_action_ack(
                            conn_id,
                            client_msg_id,
                            pa.hand_id,
                            pa.turn_token,
                            false,
                            false,
                            ActionRejectReason::IllegalAction,
                            t_ms,
                        );
                        return;
                    }
                    let enabled = pa.amount > 0;
                    match self
                        .apply_and_broadcast(
                            EngineCommand::SetStraddle {
                                player_id: user_id,
                                enabled,
                                now_ms: t_ms,
                            },
                            t_ms,
                        )
                        .await
                    {
                        Ok(_) => {
                            self.send_action_ack(
                                conn_id,
                                client_msg_id,
                                pa.hand_id,
                                pa.turn_token,
                                true,
                                false,
                                ActionRejectReason::None,
                                t_ms,
                            );
                            if let Some(client) = self.clients.get(&conn_id) {
                                let snap = self.build_snapshot_envelope(Some(user_id), t_ms);
                                client.outbound.push_envelope(&snap);
                            }
                        }
                        Err(_) => {
                            self.send_action_ack(
                                conn_id,
                                client_msg_id,
                                pa.hand_id,
                                pa.turn_token,
                                false,
                                false,
                                ActionRejectReason::IllegalAction,
                                t_ms,
                            );
                        }
                    }
                    return;
                }

                let current_hand = self.wal.state().hand.as_ref().map_or(0, |h| h.hand_id.0);

                if pa.hand_id != current_hand {
                    self.send_action_ack(
                        conn_id,
                        client_msg_id,
                        pa.hand_id,
                        pa.turn_token,
                        false,
                        false,
                        ActionRejectReason::StaleTurn,
                        t_ms,
                    );
                    return;
                }

                let action = match self.translate_proto_action(user_id, pa) {
                    Some(a) => a,
                    None => {
                        self.send_action_ack(
                            conn_id,
                            client_msg_id,
                            pa.hand_id,
                            pa.turn_token,
                            false,
                            false,
                            ActionRejectReason::IllegalAction,
                            t_ms,
                        );
                        return;
                    }
                };

                let cmd = EngineCommand::PlayerAction {
                    player_id: user_id,
                    turn_token: pa.turn_token,
                    action,
                    now_ms: t_ms,
                };
                match self.apply_and_broadcast(cmd, t_ms).await {
                    Ok(events) => {
                        let is_dup = events
                            .iter()
                            .any(|e| matches!(e, EngineEvent::ActionDeduplicated { .. }));
                        self.send_action_ack(
                            conn_id,
                            client_msg_id,
                            pa.hand_id,
                            pa.turn_token,
                            true,
                            is_dup,
                            ActionRejectReason::None,
                            t_ms,
                        );
                    }
                    Err(_) => {
                        let reason = self.classify_last_error_reason(user_id, pa.turn_token);
                        self.send_action_ack(
                            conn_id,
                            client_msg_id,
                            pa.hand_id,
                            pa.turn_token,
                            false,
                            false,
                            reason,
                            t_ms,
                        );
                    }
                }
            }
            ClientPayload::Rit(r) => {
                self.record_human_activity(t_ms);
                let _ = self
                    .apply_and_broadcast(
                        EngineCommand::RespondRunItTwice {
                            player_id: user_id,
                            accept: r.accept,
                            now_ms: t_ms,
                        },
                        t_ms,
                    )
                    .await;
            }
            ClientPayload::ShowCards(sc) => {
                if self.pending_runout.is_some() {
                    return;
                }
                let mask = match sc.mask {
                    ProtoShowMask::Muck => CoreShowMask::None,
                    ProtoShowMask::First => CoreShowMask::First,
                    ProtoShowMask::Second => CoreShowMask::Second,
                    ProtoShowMask::Both => CoreShowMask::Both,
                    ProtoShowMask::Custom => CoreShowMask::Custom(sc.custom_mask as u8),
                };
                let _ = self
                    .apply_and_broadcast(
                        EngineCommand::ShowCards {
                            player_id: user_id,
                            mask,
                            now_ms: t_ms,
                        },
                        t_ms,
                    )
                    .await;
                if matches!(sc.mask, ProtoShowMask::Muck) {
                    let rabbit_hunted = self
                        .wal
                        .state()
                        .last_hand
                        .as_ref()
                        .is_some_and(|l| l.rabbit_hunt_cards.is_some());
                    if !rabbit_hunted {
                        let faster = t_ms.saturating_add(AUTO_DEAL_AFTER_MUCK_MS);
                        if let Some(dl) = self.auto_deal_deadline_ms {
                            if faster < dl {
                                self.auto_deal_deadline_ms = Some(faster);
                                self.broadcast_snapshots_to_all(t_ms);
                            }
                        } else if let Some(dl) = self.post_hand_cleanup_deadline_ms {
                            if faster < dl {
                                self.post_hand_cleanup_deadline_ms = Some(faster);
                            }
                        }
                    }
                }
            }
            ClientPayload::RabbitHunt(_) => {
                if self.pending_runout.is_some() {
                    return;
                }
                if let Err(err) = self
                    .apply_and_broadcast(
                        EngineCommand::RequestRabbitHunt {
                            player_id: user_id,
                            now_ms: t_ms,
                        },
                        t_ms,
                    )
                    .await
                {
                    tracing::warn!(table_id = self.metadata.table_id.0, user_id = user_id.0, %err, "rabbit hunt request rejected");
                }
            }
            ClientPayload::Ack(ack) => {
                if let Some(c) = self.clients.get_mut(&conn_id) {
                    c.last_acked_seq = c.last_acked_seq.max(ack.last_received_server_seq);
                }
            }
            ClientPayload::Ping(p) => {
                let pong = ServerEnvelope::new(
                    self.server_seq,
                    t_ms,
                    ServerPayload::Pong(Pong {
                        client_ts_ms: p.client_ts_ms,
                        server_ts_ms: t_ms,
                    }),
                );
                if let Some(c) = self.clients.get_mut(&conn_id) {
                    c.outbound.push_envelope(&pong);
                    let rtt = if t_ms >= p.client_ts_ms && t_ms - p.client_ts_ms <= 60_000 {
                        (t_ms - p.client_ts_ms) as u32
                    } else {
                        c.rtt_ms
                    };
                    c.rtt_ms = rtt;
                    let new_q = SignalQuality::from_rtt_and_loss(rtt, false);
                    let changed = new_q != c.signal;
                    c.signal = new_q;
                    if changed {
                        self.broadcast_signal_map(t_ms);
                    }
                }
            }
            ClientPayload::FloorCmd(fc) => {
                if let Some(kind) = fc.command {
                    self.handle_floor_command(conn_id, user_id, kind, t_ms)
                        .await;
                }
            }
            ClientPayload::Chat(chat) => {
                self.handle_chat_command(conn_id, user_id, chat.content, chat.target_seat, t_ms);
            }
            ClientPayload::ActivateTimebank(cmd) => {
                let current_hand = self.wal.state().hand.as_ref().map_or(0, |h| h.hand_id.0);
                if current_hand == 0 || (cmd.hand_id != 0 && cmd.hand_id != current_hand) {
                    self.send_action_ack(
                        conn_id,
                        client_msg_id,
                        cmd.hand_id,
                        cmd.turn_token,
                        false,
                        false,
                        ActionRejectReason::StaleTurn,
                        t_ms,
                    );
                    return;
                }
                match self
                    .apply_and_broadcast(
                        EngineCommand::ActivateTimebank {
                            player_id: user_id,
                            hand_id: cmd.hand_id,
                            turn_token: cmd.turn_token,
                            now_ms: t_ms,
                        },
                        t_ms,
                    )
                    .await
                {
                    Ok(_) => {
                        self.record_human_activity(t_ms);
                        self.send_action_ack(
                            conn_id,
                            client_msg_id,
                            cmd.hand_id,
                            cmd.turn_token,
                            true,
                            false,
                            ActionRejectReason::None,
                            t_ms,
                        );
                    }
                    Err(_) => {
                        let reason = self.classify_timebank_reject_reason(
                            user_id,
                            cmd.hand_id,
                            cmd.turn_token,
                        );
                        self.send_action_ack(
                            conn_id,
                            client_msg_id,
                            cmd.hand_id,
                            cmd.turn_token,
                            false,
                            false,
                            reason,
                            t_ms,
                        );
                    }
                }
            }
            ClientPayload::SetPreAction(cmd) => {
                let pre_action = match cmd.kind {
                    PreActionKind::PreActionNone => PreAction::None,
                    PreActionKind::PreActionCheckOrFold => PreAction::CheckOrFold,
                    PreActionKind::PreActionCheck => PreAction::Check,
                    PreActionKind::PreActionCall => PreAction::Call {
                        expected_bet: cmd.expected_bet,
                    },
                    PreActionKind::PreActionCallAny => PreAction::CallAny,
                    PreActionKind::PreActionFold => PreAction::Fold,
                };
                let current_hand = self.wal.state().hand.as_ref().map_or(0, |h| h.hand_id.0);
                if (pre_action != PreAction::None
                    && (current_hand == 0 || cmd.hand_id != current_hand))
                    || (pre_action == PreAction::None
                        && cmd.hand_id != 0
                        && current_hand != 0
                        && cmd.hand_id != current_hand)
                {
                    let snap = self.build_snapshot_envelope(Some(user_id), t_ms);
                    if let Some(client) = self.clients.get(&conn_id) {
                        client.outbound.push_envelope(&snap);
                    }
                    return;
                }
                if self
                    .apply_and_broadcast(
                        EngineCommand::SetPreAction {
                            player_id: user_id,
                            pre_action,
                            now_ms: t_ms,
                        },
                        t_ms,
                    )
                    .await
                    .is_ok()
                    && pre_action != PreAction::None
                {
                    self.record_human_activity(t_ms);
                    self.hand_had_human_action = true;
                }
                let snap = self.build_snapshot_envelope(Some(user_id), t_ms);
                if let Some(client) = self.clients.get(&conn_id) {
                    client.outbound.push_envelope(&snap);
                }
            }
            ClientPayload::SeedCommit(cmd) => {
                self.handle_seed_commit(user_id, cmd, t_ms).await;
            }
            ClientPayload::SeedReveal(cmd) => {
                self.handle_seed_reveal(user_id, cmd, t_ms).await;
            }
        }
    }

    fn translate_proto_action(
        &self,
        user_id: UserId,
        pa: poker_proto::PlayerAction,
    ) -> Option<BetAction> {
        match pa.action_kind {
            ActionKind::Fold => Some(BetAction::Fold),
            ActionKind::Check => Some(BetAction::Check),
            ActionKind::Call => Some(BetAction::Call),
            ActionKind::Bet => Some(BetAction::Bet(pa.amount)),
            ActionKind::RaiseTo => Some(BetAction::RaiseTo(pa.amount)),
            ActionKind::AllIn => {
                let seat = self
                    .wal
                    .state()
                    .seats
                    .iter()
                    .flatten()
                    .find(|s| s.player_id == user_id)?;
                let current_bet = self.wal.state().hand.as_ref().map_or(0, |h| h.current_bet);
                if current_bet == 0 {
                    Some(BetAction::Bet(seat.stack))
                } else if seat.street_bet.saturating_add(seat.stack) <= current_bet {
                    Some(BetAction::Call)
                } else {
                    Some(BetAction::RaiseTo(seat.street_bet + seat.stack))
                }
            }
            ActionKind::PostStraddle => None,
        }
    }

    fn classify_last_error_reason(&self, user_id: UserId, turn_token: u64) -> ActionRejectReason {
        let st = self.wal.state();
        if st.paused {
            return ActionRejectReason::TablePaused;
        }
        let Some(h) = &st.hand else {
            return ActionRejectReason::StaleTurn;
        };
        let is_actor = h
            .acting_seat
            .and_then(|s| st.seats[s as usize].as_ref())
            .is_some_and(|s| s.player_id == user_id);
        if !is_actor || h.turn_token != turn_token {
            ActionRejectReason::StaleTurn
        } else {
            ActionRejectReason::InvalidAmount
        }
    }

    fn classify_timebank_reject_reason(
        &self,
        user_id: UserId,
        hand_id: u64,
        turn_token: u64,
    ) -> ActionRejectReason {
        let st = self.wal.state();
        if st.paused {
            return ActionRejectReason::TablePaused;
        }
        let Some(h) = &st.hand else {
            return ActionRejectReason::StaleTurn;
        };
        if hand_id != 0 && h.hand_id.0 != hand_id {
            return ActionRejectReason::StaleTurn;
        }
        let Some(acting_idx) = h.acting_seat else {
            return ActionRejectReason::StaleTurn;
        };
        let is_actor = st
            .seats
            .get(acting_idx as usize)
            .and_then(|s| s.as_ref())
            .is_some_and(|s| s.player_id == user_id);
        if !is_actor {
            return ActionRejectReason::NotYourTurn;
        }
        if h.turn_token != turn_token {
            return ActionRejectReason::StaleTurn;
        }
        ActionRejectReason::IllegalAction
    }

    #[allow(clippy::too_many_arguments)]
    fn send_action_ack(
        &self,
        conn_id: ConnId,
        client_msg_id: u64,
        hand_id: u64,
        turn_token: u64,
        accepted: bool,
        duplicate: bool,
        reason: ActionRejectReason,
        t_ms: u64,
    ) {
        if let Some(c) = self.clients.get(&conn_id) {
            let env = ServerEnvelope::new(
                self.server_seq,
                t_ms,
                ServerPayload::ActionAck(ActionAck {
                    client_msg_id,
                    hand_id,
                    turn_token,
                    accepted,
                    duplicate,
                    reason,
                }),
            );
            c.outbound.push_envelope(&env);
        }
    }

    fn broadcast_signal_map(&self, t_ms: u64) {
        let mut entries = Vec::new();
        for (idx, slot) in self.wal.state().seats.iter().enumerate() {
            if let Some(s) = slot {
                if let Some(cid) = self.user_conns.get(&s.player_id) {
                    if let Some(c) = self.clients.get(cid) {
                        entries.push(SeatSignal {
                            seat: idx as u32,
                            quality: c.signal,
                            rtt_ms: c.rtt_ms,
                        });
                    }
                }
            }
        }
        let env = ServerEnvelope::new(
            self.server_seq,
            t_ms,
            ServerPayload::SignalUpdate(SignalMapUpdate { entries }),
        );
        for c in self.clients.values() {
            c.outbound.push_envelope(&env);
        }
    }

    fn handle_set_co_host(
        &mut self,
        target_user_id: UserId,
        promote: bool,
        display_name_hint: Option<String>,
        t_ms: u64,
    ) -> Result<Vec<u64>, String> {
        if self.metadata.is_quick_seat {
            return Err("Co-hosts are unavailable on Quick Seat tables.".to_owned());
        }
        if self.metadata.tournament_id.is_some() || self.wal.state().config.tournament_mode {
            return Err("Co-hosts are disabled on tournament tables.".to_owned());
        }
        if target_user_id.0 == 0 || crate::quick_seat_bots::is_quick_seat_bot_id(target_user_id) {
            return Err("Invalid player for Co-Host.".to_owned());
        }
        if promote
            && (target_user_id == self.metadata.launched_by
                || (self.metadata.club_id.is_none() && target_user_id == self.metadata.owner_id))
        {
            return Err("This player is already the primary table host.".to_owned());
        }
        let is_present = self
            .wal
            .state()
            .seats
            .iter()
            .flatten()
            .any(|s| s.player_id == target_user_id)
            || self.clients.values().any(|c| c.user_id == target_user_id);
        if promote && self.metadata.club_id.is_none() && !is_present {
            return Err("Player must be at the table to be made Co-Host.".to_owned());
        }
        let changed = if promote {
            if !self.co_host_user_ids.contains(&target_user_id)
                && self.co_host_user_ids.len() >= MAX_TABLE_CO_HOSTS
            {
                return Err(format!(
                    "Maximum of {MAX_TABLE_CO_HOSTS} Co-Hosts per table reached."
                ));
            }
            self.co_host_user_ids.insert(target_user_id)
        } else {
            self.co_host_user_ids.remove(&target_user_id)
        };
        let updated: Vec<u64> = self.co_host_user_ids.iter().map(|u| u.0).collect();
        self.metadata.co_host_user_ids = updated.clone();
        if changed {
            let name = self
                .wal
                .state()
                .seats
                .iter()
                .flatten()
                .find(|s| s.player_id == target_user_id)
                .map(|s| s.display_name.clone())
                .filter(|n| !n.trim().is_empty())
                .or_else(|| {
                    self.player_display_names
                        .get(&target_user_id)
                        .filter(|n| !n.trim().is_empty())
                        .cloned()
                })
                .or_else(|| {
                    display_name_hint
                        .map(|h| h.trim().to_owned())
                        .filter(|h| !h.is_empty())
                })
                .unwrap_or_else(|| format!("Player #{}", target_user_id.0));
            let message = if promote {
                format!("{name} is now a Co-Host for this table.")
            } else {
                format!("{name} is no longer a Co-Host for this table.")
            };
            let notice = ServerEnvelope::new(
                self.server_seq,
                t_ms,
                ServerPayload::Notice(SessionNotice {
                    notice: Some(SessionNoticeKind::Moderation(ModerationNotice {
                        message,
                    })),
                }),
            );
            for c in self.clients.values() {
                c.outbound.push_envelope(&notice);
            }
        }
        Ok(updated)
    }

    async fn handle_floor_command(
        &mut self,
        conn_id: ConnId,
        actor: UserId,
        kind: FloorControlKind,
        t_ms: u64,
    ) {
        if self.metadata.is_quick_seat {
            self.send_moderation_notice_to_conn(
                conn_id,
                "Floor controls are unavailable on Quick Seat tables.",
                t_ms,
            );
            return;
        }
        let perm = match &kind {
            FloorControlKind::Kick(_) => FloorPermission::ManageTableFloor,
            _ => FloorPermission::ManageTableFloor,
        };

        let authorized = if let Some(cid) = self.metadata.club_id {
            if self
                .ports
                .clubs
                .authorize_floor_action(
                    poker_auth::ClubId(cid.0),
                    poker_auth::UserId(actor.0),
                    perm,
                )
                .await
                .is_ok()
            {
                true
            } else if actor == self.metadata.launched_by || self.co_host_user_ids.contains(&actor)
            {
                self.ports
                    .clubs
                    .verify_table_join_eligible(
                        poker_auth::ClubId(cid.0),
                        poker_auth::UserId(actor.0),
                    )
                    .await
                    .is_ok()
            } else {
                false
            }
        } else {
            actor == self.metadata.owner_id
                || actor == self.metadata.launched_by
                || self.co_host_user_ids.contains(&actor)
        };

        let is_inactivity_resume = matches!(
            &kind,
            FloorControlKind::Pause(p)
                if !p.paused
                    && self.wal.state().paused
                    && self.wal.state().pause_reason.as_deref() == Some(INACTIVITY_PAUSE_REASON)
        );
        let is_seated_actor = self
            .wal
            .state()
            .seats
            .iter()
            .flatten()
            .any(|s| s.player_id == actor);

        if !authorized && !(is_inactivity_resume && is_seated_actor) {
            self.send_moderation_notice_to_conn(
                conn_id,
                "Only club owners, managers, or the table host/co-host can use floor controls.",
                t_ms,
            );
            return;
        }

        match kind {
            FloorControlKind::Pause(p) => {
                if p.paused {
                    if self.wal.state().hand.is_some() || self.pending_runout.is_some() {
                        self.meter.pending_pause_after_hand = Some((p.reason, false));
                        let notice = ServerEnvelope::new(
                            self.server_seq,
                            t_ms,
                            ServerPayload::Notice(SessionNotice {
                                notice: Some(SessionNoticeKind::Moderation(ModerationNotice {
                                    message: "Table will pause after this hand.".to_owned(),
                                })),
                            }),
                        );
                        for c in self.clients.values() {
                            c.outbound.push_envelope(&notice);
                        }
                    } else {
                        self.flush_pending_runout_now(t_ms).await;
                        let _ = self
                            .apply_and_broadcast(
                                EngineCommand::PauseTable {
                                    reason: p.reason,
                                    now_ms: t_ms,
                                },
                                t_ms,
                            )
                            .await;
                    }
                } else {
                    let had_pending_pause = self.meter.pending_pause_after_hand.take().is_some();
                    if had_pending_pause && !self.wal.state().paused {
                        let notice = ServerEnvelope::new(
                            self.server_seq,
                            t_ms,
                            ServerPayload::Notice(SessionNotice {
                                notice: Some(SessionNoticeKind::Moderation(ModerationNotice {
                                    message: "Pending table pause cancelled.".to_owned(),
                                })),
                            }),
                        );
                        for c in self.clients.values() {
                            c.outbound.push_envelope(&notice);
                        }
                        return;
                    }
                    if self.meter.paused_zero_balance {
                        let b_tid =
                            poker_billing::TableId::from(self.metadata.table_id.0.to_string());
                        if let Err(err) = self
                            .ports
                            .billing
                            .resume_table_after_topup(b_tid, now_secs())
                            .await
                        {
                            let msg = match err {
                                poker_billing::BillingError::InsufficientCredits {
                                    required,
                                    available,
                                } => format!(
                                    "Cannot resume table: insufficient hosting credits (need {required}, have {available} centi-credits). Please top up first."
                                ),
                                poker_billing::BillingError::GraceWindowExpired { .. } => {
                                    "Cannot resume table: 10-minute zero-balance grace window expired."
                                        .to_owned()
                                }
                                other => format!("Cannot resume table: {other}"),
                            };
                            let notice = ServerEnvelope::new(
                                self.server_seq,
                                t_ms,
                                ServerPayload::Notice(SessionNotice {
                                    notice: Some(SessionNoticeKind::Moderation(ModerationNotice {
                                        message: msg,
                                    })),
                                }),
                            );
                            if let Some(c) = self.clients.get(&conn_id) {
                                c.outbound.push_envelope(&notice);
                            }
                            return;
                        }
                    }
                    let was_paused = self.wal.state().paused;
                    if self
                        .apply_and_broadcast(EngineCommand::ResumeTable { now_ms: t_ms }, t_ms)
                        .await
                        .is_ok()
                        && was_paused
                    {
                        if let Some(hook) = &self.ports.on_notify {
                            let mut recipients: Vec<u64> = self
                                .wal
                                .state()
                                .seats
                                .iter()
                                .flatten()
                                .map(|s| s.player_id.0)
                                .filter(|&uid| uid != actor.0)
                                .collect();
                            recipients.sort_unstable();
                            recipients.dedup();
                            hook(TableNotificationEvent {
                                recipient_user_ids: recipients,
                                kind: "TABLE_RESUMED".to_owned(),
                                club_id: self.metadata.club_id.map(|c| c.0),
                                table_id: Some(self.metadata.table_id.0),
                                title: "Table Resumed".to_owned(),
                                body: format!("{} is back live!", self.metadata.table_name),
                                exclude_user_id: Some(actor.0),
                            });
                        }
                    }
                }
            }
            FloorControlKind::BombPot(bp) => {
                if self.metadata.tournament_id.is_some() || self.wal.state().config.tournament_mode
                {
                    self.send_moderation_notice_to_conn(
                        conn_id,
                        "Bomb pots are disabled on tournament tables.",
                        t_ms,
                    );
                    return;
                }
                let cfg = &self.wal.state().config;
                let max_ante = cfg
                    .max_buyin
                    .max(cfg.big_blind.saturating_mul(100))
                    .min(10_000_000_000);
                if bp.ante > max_ante {
                    self.send_moderation_notice_to_conn(
                        conn_id,
                        format!("Bomb pot ante exceeds maximum allowed ({max_ante})."),
                        t_ms,
                    );
                    return;
                }
                let ante_opt = if bp.ante == 0 { None } else { Some(bp.ante) };
                let _ = self
                    .apply_and_broadcast(
                        EngineCommand::QueueBombPot {
                            ante: ante_opt,
                            double_board: Some(bp.double_board),
                            now_ms: t_ms,
                        },
                        t_ms,
                    )
                    .await;
            }
            FloorControlKind::AdjustStack(adj) => {
                if self.metadata.tournament_id.is_some() || self.wal.state().config.tournament_mode
                {
                    self.send_moderation_notice_to_conn(
                        conn_id,
                        "Stack adjustments are disabled on tournament tables.",
                        t_ms,
                    );
                    return;
                }
                let Ok(seat_idx) = u8::try_from(adj.seat) else {
                    self.send_moderation_notice_to_conn(
                        conn_id,
                        "Cannot adjust stack: invalid seat.",
                        t_ms,
                    );
                    return;
                };
                if usize::from(seat_idx) >= usize::from(self.wal.state().config.max_seats) {
                    self.send_moderation_notice_to_conn(
                        conn_id,
                        "Cannot adjust stack: seat out of range.",
                        t_ms,
                    );
                    return;
                }
                let _ = self
                    .apply_and_broadcast(
                        EngineCommand::AdjustStack {
                            seat: seat_idx,
                            delta: adj.delta,
                            reason: adj.reason,
                            now_ms: t_ms,
                        },
                        t_ms,
                    )
                    .await;
            }
            FloorControlKind::ForceSitOut(fs) => {
                let _ = self
                    .apply_and_broadcast(
                        EngineCommand::SetSitOut {
                            player_id: UserId(fs.user_id),
                            sitting_out: true,
                            now_ms: t_ms,
                        },
                        t_ms,
                    )
                    .await;
            }
            FloorControlKind::Kick(k) => {
                if k.ban_from_club {
                    self.send_moderation_notice_to_conn(
                        conn_id,
                        "Table kick only removes a player from their seat and allows rejoin.",
                        t_ms,
                    );
                    return;
                }
                let target_uid = UserId(k.user_id);
                let Ok(expected_seat) = u8::try_from(k.seat) else {
                    self.send_moderation_notice_to_conn(
                        conn_id,
                        "Cannot kick player: invalid seat.",
                        t_ms,
                    );
                    return;
                };
                let actual_seat =
                    self.wal
                        .state()
                        .seats
                        .iter()
                        .enumerate()
                        .find_map(|(idx, slot)| {
                            slot.as_ref()
                                .filter(|s| s.player_id == target_uid)
                                .map(|_| idx as u8)
                        });
                match actual_seat {
                    None => {
                        self.send_moderation_notice_to_conn(
                            conn_id,
                            "Cannot kick player: player is not seated at this table.",
                            t_ms,
                        );
                        return;
                    }
                    Some(seat_idx) if seat_idx != expected_seat => {
                        self.send_moderation_notice_to_conn(
                            conn_id,
                            "Cannot kick player: seat does not match seated player.",
                            t_ms,
                        );
                        return;
                    }
                    Some(_) => {}
                }
                match self
                    .apply_and_broadcast(
                        EngineCommand::ManagerKick {
                            player_id: target_uid,
                            expected_seat: Some(expected_seat),
                            now_ms: t_ms,
                        },
                        t_ms,
                    )
                    .await
                {
                    Ok(_) => {
                        let trimmed_reason = k.reason.trim();
                        let reason_suffix = if trimmed_reason.is_empty() {
                            String::new()
                        } else {
                            format!(" ({trimmed_reason})")
                        };
                        self.send_moderation_notice_to_user(
                            target_uid,
                            format!(
                                "You were removed from Seat {} by the table manager{reason_suffix}. You may rejoin an open seat.",
                                u32::from(expected_seat) + 1
                            ),
                            t_ms,
                        );
                        if let Some(hook) = &self.ports.on_notify {
                            hook(TableNotificationEvent {
                                recipient_user_ids: vec![target_uid.0],
                                kind: "TABLE_PLAYER_KICKED".to_owned(),
                                club_id: self.metadata.club_id.map(|c| c.0),
                                table_id: Some(self.metadata.table_id.0),
                                title: format!("Removed from {}", self.metadata.table_name),
                                body: format!(
                                    "You were removed from Seat {}{reason_suffix}. You may rejoin an open seat.",
                                    u32::from(expected_seat) + 1
                                ),
                                exclude_user_id: None,
                            });
                        }
                    }
                    Err(err) => {
                        self.send_moderation_notice_to_conn(
                            conn_id,
                            format!("Cannot kick player: {err}"),
                            t_ms,
                        );
                    }
                }
            }
            FloorControlKind::ApproveBuyIn(ab) => {
                // SEC-02: Block buy-in approvals on tournament tables.
                if self.metadata.tournament_id.is_some() || self.wal.state().config.tournament_mode
                {
                    self.send_moderation_notice_to_conn(
                        conn_id,
                        "Buy-in approvals are disabled on tournament tables.",
                        t_ms,
                    );
                    return;
                }
                let Ok(req_id) = ab.request_id.trim().parse::<u64>() else {
                    self.send_moderation_notice_to_conn(
                        conn_id,
                        "Invalid buy-in request ID.",
                        t_ms,
                    );
                    return;
                };
                if self
                    .pending_chip_requests
                    .iter()
                    .any(|r| r.request_id == req_id)
                {
                    if let Err(err) = self
                        .decide_chip_request(req_id, actor, ab.approved, t_ms)
                        .await
                    {
                        self.send_moderation_notice_to_conn(
                            conn_id,
                            format!("Cannot decide buy-in request: {err}"),
                            t_ms,
                        );
                    }
                } else {
                    // SEC-02: Require authentic PendingApproval record in ledger; derive player_id
                    // and amount strictly from the stored record (never from client WS fields).
                    let pending_rec = match self
                        .ports
                        .ledger
                        .lookup_pending_chip_request(TransferId(req_id))
                        .await
                    {
                        Ok(Some(r)) => r,
                        Ok(None) => {
                            self.send_moderation_notice_to_conn(
                                conn_id,
                                "Buy-in request not found or already decided.",
                                t_ms,
                            );
                            return;
                        }
                        Err(err) => {
                            self.send_moderation_notice_to_conn(
                                conn_id,
                                format!("Cannot verify buy-in request: {err}"),
                                t_ms,
                            );
                            return;
                        }
                    };
                    if pending_rec.table_id.0 != self.metadata.table_id.0
                        || self
                            .metadata
                            .club_id
                            .is_some_and(|cid| cid.0 != pending_rec.club_id.0)
                    {
                        self.send_moderation_notice_to_conn(
                            conn_id,
                            "Buy-in request does not belong to this table.",
                            t_ms,
                        );
                        return;
                    }
                    let decision = match self
                        .ports
                        .ledger
                        .decide_chip_request(
                            TransferId(req_id),
                            poker_ledger::UserId(actor.0),
                            ab.approved,
                        )
                        .await
                    {
                        Ok(status) => status,
                        Err(err) => {
                            self.send_moderation_notice_to_conn(
                                conn_id,
                                format!("Cannot decide buy-in request: {err}"),
                                t_ms,
                            );
                            return;
                        }
                    };
                    if let poker_ledger::ChipRequestStatus::Approved {
                        approved_chips, ..
                    } = decision
                    {
                        if let Err(err) = self
                            .apply_and_broadcast(
                                EngineCommand::ApplyStackGrant {
                                    player_id: UserId(pending_rec.user_id.0),
                                    amount: approved_chips,
                                    grant_id: GrantId(
                                        0xA000_0000_0000_0000 | (req_id & 0x0FFF_FFFF_FFFF_FFFF),
                                    ),
                                    source: StackGrantSource::External,
                                    now_ms: t_ms,
                                },
                                t_ms,
                            )
                            .await
                        {
                            self.send_moderation_notice_to_conn(
                                conn_id,
                                format!("Failed to apply approved buy-in: {err}"),
                                t_ms,
                            );
                        }
                    }
                }
            }
        }
    }

    fn handle_chat_command(
        &mut self,
        conn_id: ConnId,
        user_id: UserId,
        content: Option<ChatContent>,
        target_seat: Option<u32>,
        t_ms: u64,
    ) {
        let Some(content) = content else { return };
        let sanitized = match content {
            ChatContent::Text(txt) => {
                match self
                    .ports
                    .moderation
                    .sanitize_or_reject(&txt, ModerationContext::TableChat)
                {
                    Ok(clean) => ChatContent::Text(clean),
                    Err(_) => {
                        if let Some(c) = self.clients.get(&conn_id) {
                            let notice = ServerEnvelope::new(
                                self.server_seq,
                                t_ms,
                                ServerPayload::Notice(SessionNotice {
                                    notice: Some(SessionNoticeKind::Moderation(ModerationNotice {
                                        message: "Message blocked by table moderation filter"
                                            .into(),
                                    })),
                                }),
                            );
                            c.outbound.push_envelope(&notice);
                        }
                        return;
                    }
                }
            }
            ChatContent::PresetReactionId(id) => ChatContent::PresetReactionId(id),
        };

        let _ = target_seat;
        let (seat, sender_name) = self
            .wal
            .state()
            .seats
            .iter()
            .enumerate()
            .find_map(|(idx, slot)| {
                slot.as_ref()
                    .filter(|s| s.player_id == user_id)
                    .map(|s| (idx as u32, s.display_name.clone()))
            })
            .unwrap_or_else(|| {
                let name = self
                    .player_display_names
                    .get(&user_id)
                    .cloned()
                    .filter(|n| !n.trim().is_empty())
                    .unwrap_or_else(|| "Spectator".to_owned());
                (0, name)
            });

        self.record_human_activity(t_ms);
        if self.metadata.is_quick_seat && !crate::quick_seat_bots::is_quick_seat_bot_id(user_id) {
            let llm_enabled = self.ports.quick_seat_llm.is_some();
            let dispatch = if let Some(qs) = self.quick_seat.as_mut() {
                match &sanitized {
                    ChatContent::Text(txt) => {
                        qs.record_chat_message(&sender_name, txt, false);
                        qs.schedule_reply_to_hero_chat(
                            self.wal.state(),
                            &sender_name,
                            txt,
                            t_ms,
                            llm_enabled,
                        )
                    }
                    ChatContent::PresetReactionId(rid) => {
                        qs.record_chat_message(&sender_name, &format!("[reaction #{rid}]"), false);
                        qs.schedule_reply_to_hero_reaction(self.wal.state(), *rid, t_ms);
                        crate::quick_seat_bots::QuickSeatChatDispatch::None
                    }
                }
            } else {
                crate::quick_seat_bots::QuickSeatChatDispatch::None
            };
            if let crate::quick_seat_bots::QuickSeatChatDispatch::RequestLlm(req) = dispatch {
                self.spawn_quick_seat_llm_task(*req);
            }
        }
        let delta = TableDelta {
            hand_id: self.wal.state().hand.as_ref().map_or(0, |h| h.hand_id.0),
            kind: Some(TableDeltaKind::Chat(ChatEvent {
                sender_seat: seat,
                sender_user_id: user_id.0,
                sender_name,
                content: Some(sanitized),
            })),
        };
        self.push_and_broadcast_delta(delta, HashMap::new(), t_ms);
    }

    fn spawn_quick_seat_llm_task(&self, req: crate::quick_seat_llm::QuickSeatLlmRequest) {
        let (Some(client), Some(weak_tx)) =
            (self.ports.quick_seat_llm.clone(), self.self_tx.clone())
        else {
            return;
        };
        spawn_task(async move {
            let text = client.generate_reply(&req).await;
            if let Some(tx) = weak_tx.upgrade() {
                let _ = tx.try_send(ActorInput::DeliverQuickSeatLlmChat {
                    seat: req.seat,
                    user_id: req.user_id,
                    display_name: req.speaker_name,
                    text,
                    scheduled_at_ms: req.scheduled_at_ms,
                    fallback_text: req.fallback_text,
                });
            }
        });
    }

    fn handle_delivered_quick_seat_llm_chat(
        &mut self,
        seat: u8,
        user_id: UserId,
        display_name: String,
        text: Option<String>,
        scheduled_at_ms: u64,
        fallback_text: Option<String>,
    ) {
        if let Some(qs) = self.quick_seat.as_mut() {
            qs.finish_llm_call();
        }
        let Some(raw) = text.or(fallback_text) else {
            return;
        };
        let Ok(clean) = self
            .ports
            .moderation
            .sanitize_or_reject(&raw, ModerationContext::TableChat)
        else {
            return;
        };
        let cur_ms = now_ms();
        if let Some(qs) = self.quick_seat.as_mut() {
            let _ = qs.schedule_delivered_llm_chat(
                self.wal.state(),
                seat,
                user_id,
                display_name,
                clean,
                scheduled_at_ms,
                cur_ms,
            );
        }
    }

    async fn apply_and_broadcast(
        &mut self,
        cmd: EngineCommand,
        timestamp_ms: u64,
    ) -> Result<Vec<EngineEvent>, String> {
        let (pre_board_a_len, pre_board_b_len, pre_street, pre_straddle_seat, non_hand_seats) = {
            let st = self.wal.state();
            let ba_len = st.hand.as_ref().map_or(0, |h| h.board_a.len());
            let bb_len = st
                .hand
                .as_ref()
                .and_then(|h| h.board_b.as_ref())
                .map_or(0, |b| b.len());
            let street = st.hand.as_ref().map_or(CoreStreet::Preflop, |h| h.street);
            let straddle_seat = st.hand.as_ref().and_then(|h| h.straddle.map(|(s, _)| s));
            let non_hand: Vec<StagedRunoutSeat> = st
                .seats
                .iter()
                .enumerate()
                .filter_map(|(idx, slot)| {
                    let s = slot.as_ref()?;
                    if s.in_hand {
                        return None;
                    }
                    Some(StagedRunoutSeat {
                        seat: idx as u8,
                        user_id: s.player_id,
                        display_name: s.display_name.clone(),
                        pre_payout_stack: s.stack,
                        status: if !s.connected {
                            SeatStatus::Disconnected
                        } else if s.sitting_out {
                            SeatStatus::SittingOut
                        } else {
                            SeatStatus::Active
                        },
                        hole_cards: Vec::new(),
                        hole_card_count: 0,
                        timebank_ms: s.timebank_ms,
                        timebank_chips: s.timebank_chips,
                        is_straddling: straddle_seat == Some(idx as u8),
                        is_contender: false,
                    })
                })
                .collect();
            (ba_len, bb_len, street, straddle_seat, non_hand)
        };

        let is_explicit_sit_out = matches!(cmd, EngineCommand::SetSitOut { .. });
        let is_tick_cmd = matches!(cmd, EngineCommand::Tick { .. });
        let set_pause_after_hand_val = match &cmd {
            EngineCommand::SetPauseAfterHand { paused, .. } => Some(*paused),
            _ => None,
        };
        let before_snap_seq = self.wal.last_snapshot_seq();
        let wal_t0 = std::time::Instant::now();
        let mut events = self
            .wal
            .apply_command_with_cipher(cmd, timestamp_ms, self.ports.wal_cipher.as_deref())
            .await
            .map_err(|e| format!("{e}"))?;
        crate::telemetry::observe_wal_flush_ms(wal_t0.elapsed().as_secs_f64() * 1000.0);
        if self.wal.last_snapshot_seq() > before_snap_seq {
            let _ = self.wal.scrub_superseded_entries().await;
        }
        self.sync_active_fairness_hash();
        for ev in &mut events {
            if let EngineEvent::HandCompleted(rec) = ev {
                if rec.fairness_hash.is_none() {
                    if let Some(preimage) = rec.fairness_preimage() {
                        rec.fairness_hash = Some(crate::fairness::sha256_hex(preimage.as_bytes()));
                    }
                }
                if rec.seed_proof.is_none() {
                    rec.seed_proof = self.active_seed_proofs.get(&rec.hand_id).cloned();
                }
                self.wal
                    .enrich_last_hand_fairness(rec.fairness_hash.clone(), rec.seed_proof.clone());
            }
        }
        if is_explicit_sit_out {
            self.record_human_activity(timestamp_ms);
        }
        let timed_out_sitout_seats: Vec<u8> = events
            .iter()
            .filter_map(|ev| match ev {
                EngineEvent::SitOutChanged {
                    seat,
                    sitting_out: true,
                    ..
                } => Some(*seat),
                _ => None,
            })
            .collect();

        if let Some(runout) = self.try_build_pending_runout(
            &events,
            pre_board_a_len,
            pre_board_b_len,
            pre_street,
            pre_straddle_seat,
            non_hand_seats,
            timestamp_ms,
        ) {
            if self.metadata.is_quick_seat {
                if let Some(qs) = self.quick_seat.as_mut() {
                    qs.on_all_in_runout_started(self.wal.state(), timestamp_ms);
                }
            }
            let pre_events: Vec<EngineEvent> = events
                .iter()
                .take_while(|ev| !matches!(ev, EngineEvent::BoardDealt { .. }))
                .cloned()
                .collect();
            let staged_pot_total: u64 = runout.pots.iter().map(|p| p.amount).sum();
            let stack_by_seat: HashMap<u8, u64> = runout
                .seats
                .iter()
                .map(|s| (s.seat, s.pre_payout_stack))
                .collect();
            for ev in &pre_events {
                if let EngineEvent::ActionApplied {
                    seat,
                    action,
                    chips_committed,
                    is_all_in,
                    is_auto,
                    ..
                } = ev
                {
                    let action_kind = if *is_all_in {
                        ActionKind::AllIn
                    } else {
                        match action {
                            BetAction::Fold => ActionKind::Fold,
                            BetAction::Check => ActionKind::Check,
                            BetAction::Call => ActionKind::Call,
                            BetAction::Bet(_) => ActionKind::Bet,
                            BetAction::RaiseTo(_) => ActionKind::RaiseTo,
                        }
                    };
                    let amount = match action {
                        BetAction::Bet(a) | BetAction::RaiseTo(a) => *a,
                        _ => *chips_committed,
                    };
                    let new_stack = stack_by_seat.get(seat).copied().unwrap_or(0);
                    if !*is_auto {
                        self.hand_had_human_action = true;
                        self.record_human_activity(timestamp_ms);
                    } else if is_tick_cmd {
                        self.notify_timeout_if_applicable(
                            *seat,
                            timed_out_sitout_seats.contains(seat),
                            timestamp_ms,
                        );
                    }
                    let delta = TableDelta {
                        hand_id: runout.hand_id,
                        kind: Some(TableDeltaKind::ActionApplied(ActionApplied {
                            seat: u32::from(*seat),
                            action_kind,
                            amount,
                            new_stack,
                            pot_total: staged_pot_total,
                            next_actor_seat: None,
                            turn_remaining_ms: 0,
                            is_auto_action: *is_auto,
                        })),
                    };
                    self.push_and_broadcast_delta(delta, HashMap::new(), timestamp_ms);
                } else {
                    self.process_engine_event(
                        ev,
                        &timed_out_sitout_seats,
                        is_tick_cmd,
                        timestamp_ms,
                    )
                    .await;
                }
            }
            self.pending_runout = Some(runout);
            self.auto_deal_deadline_ms = None;
            self.post_hand_cleanup_deadline_ms = None;
            self.broadcast_snapshots_to_all(timestamp_ms);
            return Ok(events);
        }

        for ev in &events {
            self.process_engine_event(ev, &timed_out_sitout_seats, is_tick_cmd, timestamp_ms)
                .await;
        }
        let needs_snapshot = events.iter().any(|ev| {
            matches!(
                ev,
                EngineEvent::HandStarted { .. }
                    | EngineEvent::ActionApplied { .. }
                    | EngineEvent::BoardDealt { .. }
                    | EngineEvent::RitOffered { .. }
                    | EngineEvent::PotsAwarded { .. }
                    | EngineEvent::HandCompleted(_)
                    | EngineEvent::TablePaused { .. }
                    | EngineEvent::TableResumed
                    | EngineEvent::DisconnectGraceStarted { .. }
                    | EngineEvent::DisconnectGraceCancelled { .. }
                    | EngineEvent::TimebankActivated { .. }
                    | EngineEvent::StandUpDeferred { .. }
                    | EngineEvent::PreActionCleared { .. }
                    | EngineEvent::FinishedHandCleared
                    | EngineEvent::PlayerEliminated { .. }
            )
        });
        if needs_snapshot {
            self.broadcast_snapshots_to_all(timestamp_ms);
        }

        // Check if billing should activate after first hand dealt with >= 2 funded players.
        let funded = self
            .wal
            .state()
            .seats
            .iter()
            .flatten()
            .filter(|s| s.stack > 0 && !s.sitting_out)
            .count();
        if !self.metadata.is_quick_seat
            && !self.meter.billing_activated
            && should_start_billing(funded, self.meter.first_hand_dealt)
        {
            let b_tid = poker_billing::TableId::from(self.metadata.table_id.0.to_string());
            let _ = self
                .ports
                .billing
                .activate_table_billing(b_tid, funded, true)
                .await;
            self.meter.billing_activated = true;
            self.meter.last_meter_ms = timestamp_ms;
        }

        if self.wal.state().hand.is_none() && self.pending_runout.is_none() {
            if let Some((reason, zero_balance)) = self.meter.pending_pause_after_hand.take() {
                self.pause_with_notice(reason, zero_balance, timestamp_ms)
                    .await;
            }
        }

        if let Some(paused) = set_pause_after_hand_val {
            if paused {
                self.auto_deal_deadline_ms = None;
                self.post_hand_cleanup_deadline_ms = None;
            } else if !self.wal.state().paused
                && !self.pending_terminate
                && self.wal.state().hand.is_none()
            {
                self.maybe_arm_auto_deal(timestamp_ms);
            }
        }

        self.emit_tournament_events(&events, set_pause_after_hand_val);

        Ok(events)
    }

    fn emit_tournament_events(
        &self,
        events: &[EngineEvent],
        set_pause_after_hand_val: Option<bool>,
    ) {
        if let (Some(tournament_id), Some(hook)) = (
            self.metadata.tournament_id,
            self.ports.on_tournament_event.clone(),
        ) {
            let mut completed_hand_id: Option<u64> = None;
            for ev in events {
                match ev {
                    EngineEvent::PlayerEliminated {
                        player_id,
                        seat,
                        eliminated_by,
                        starting_stack,
                        hand_id,
                    } => {
                        hook(TournamentTableEvent::PlayerEliminated {
                            table_id: self.metadata.table_id,
                            tournament_id,
                            player_id: *player_id,
                            seat: *seat,
                            eliminated_by: eliminated_by.clone(),
                            starting_stack: *starting_stack,
                            hand_id: *hand_id,
                        });
                    }
                    EngineEvent::HandCompleted(rec) => {
                        completed_hand_id = Some(rec.hand_id.0);
                    }
                    _ => {}
                }
            }
            if let Some(hand_id) = completed_hand_id {
                let seated = self
                    .wal
                    .state()
                    .seats
                    .iter()
                    .enumerate()
                    .filter_map(|(idx, slot)| {
                        let s = slot.as_ref()?;
                        Some((idx as u8, s.player_id, s.stack.saturating_add(s.pending_topup)))
                    })
                    .collect();
                hook(TournamentTableEvent::HandCompleted {
                    table_id: self.metadata.table_id,
                    tournament_id,
                    hand_id,
                    seated,
                    pause_after_hand: self.wal.state().pause_after_hand,
                });
            }
            if self.wal.state().pause_after_hand
                && self.wal.state().hand.is_none()
                && self.pending_runout.is_none()
                && (completed_hand_id.is_some() || set_pause_after_hand_val == Some(true))
            {
                hook(TournamentTableEvent::PausedBetweenHands {
                    table_id: self.metadata.table_id,
                    tournament_id,
                });
            }
        }
    }

    async fn pause_with_notice(&mut self, reason: String, zero_balance: bool, t_ms: u64) {
        self.flush_pending_runout_now(t_ms).await;
        self.auto_deal_deadline_ms = None;
        self.post_hand_cleanup_deadline_ms = None;
        if zero_balance {
            self.meter.paused_zero_balance = true;
            if let Some(hook) = &self.ports.on_notify {
                hook(TableNotificationEvent {
                    recipient_user_ids: vec![self.metadata.owner_id.0],
                    kind: "LOW_HOSTING_CREDITS".to_owned(),
                    club_id: self.metadata.club_id.map(|c| c.0),
                    table_id: Some(self.metadata.table_id.0),
                    title: format!("Table paused: {}", self.metadata.table_name),
                    body: "Hosting credits depleted. Top up your wallet to resume the table."
                        .to_owned(),
                    exclude_user_id: None,
                });
            }
        }
        self.meter.suppress_next_pause_notice = true;
        let _ = Box::pin(self.apply_and_broadcast(
            EngineCommand::PauseTable {
                reason: reason.clone(),
                now_ms: t_ms,
            },
            t_ms,
        ))
        .await;
        self.meter.suppress_next_pause_notice = false;
        let notice = ServerEnvelope::new(
            self.server_seq,
            t_ms,
            ServerPayload::Notice(SessionNotice {
                notice: Some(SessionNoticeKind::TablePaused(TablePausedNotice {
                    reason,
                    zero_balance,
                })),
            }),
        );
        for c in self.clients.values() {
            c.outbound.push_envelope(&notice);
        }
    }

    async fn process_engine_event(
        &mut self,
        ev: &EngineEvent,
        timed_out_sitout_seats: &[u8],
        is_tick_cmd: bool,
        t_ms: u64,
    ) {
        let state = self.wal.state();
        let hand_id = state
            .hand
            .as_ref()
            .map(|h| h.hand_id.0)
            .or_else(|| state.last_hand.as_ref().map(|l| l.record.hand_id.0))
            .unwrap_or(0);
        let pot_total = current_pot_total(state);
        let next_actor = state
            .hand
            .as_ref()
            .and_then(|h| h.acting_seat.map(u32::from));
        let turn_remaining_ms = state
            .hand
            .as_ref()
            .and_then(|h| {
                h.timers
                    .grace_deadline_ms
                    .or(h.timers.action_deadline_ms)
                    .map(|dl| dl.saturating_sub(t_ms) as u32)
            })
            .unwrap_or(0);
        let turn_token = state.hand.as_ref().map_or(0, |h| h.turn_token);

        match ev {
            EngineEvent::PlayerSeated {
                player_id, seat, ..
            } => {
                self.session_started_ms.entry(*player_id).or_insert(t_ms);
                if let Some(seat_state) = self
                    .wal
                    .state()
                    .seats
                    .get(*seat as usize)
                    .and_then(|s| s.as_ref())
                {
                    if !seat_state.display_name.is_empty() {
                        self.player_display_names
                            .insert(*player_id, seat_state.display_name.clone());
                    }
                }
                self.pending_chip_requests
                    .retain(|r| !(r.user_id == *player_id && r.kind == ChipRequestKind::BuyIn));
                self.record_human_activity(t_ms);
                self.arm_auto_deal_after_seat_or_topup(t_ms);
                self.broadcast_snapshots_to_all(t_ms);
            }
            EngineEvent::StackGrantApplied { .. } => {
                self.record_human_activity(t_ms);
                self.arm_auto_deal_after_seat_or_topup(t_ms);
                self.broadcast_snapshots_to_all(t_ms);
            }
            EngineEvent::PlayerStoodUp {
                player_id,
                cashout,
                session_chips_in,
                session_chips_out_offset,
                hands_played,
                ..
            } => {
                self.pending_chip_requests
                    .retain(|r| !(r.user_id == *player_id && r.kind == ChipRequestKind::Reload));
                let chips_in = *session_chips_in;
                let chips_out = cashout.saturating_add(*session_chips_out_offset);
                let hands_played = *hands_played;
                self.session_started_ms.remove(player_id);
                let display_name = self
                    .player_display_names
                    .get(player_id)
                    .cloned()
                    .unwrap_or_else(|| format!("Player #{}", player_id.0));
                let entry = TableLedgerSessionEntry {
                    user_id: *player_id,
                    display_name,
                    chips_in,
                    chips_out,
                    net_delta: chips_out as i64 - chips_in as i64,
                    hands_played,
                    is_seated: false,
                    closed_at_ms: Some(t_ms),
                };
                let skip_ledger = self.metadata.tournament_id.is_some()
                    || self.suppress_ledger_close.contains(player_id);
                if !skip_ledger {
                    self.closed_table_sessions.push(entry.clone());
                    if let Some(hook) = &self.ports.on_session_closed {
                        hook(self.metadata.table_id, self.metadata.club_id, entry).await;
                    }
                    if let Some(cid) = self.metadata.club_id {
                        let session_id = SessionId(self.last_wal_session_id);
                        self.last_wal_session_id += 1;
                        let tx_id = TransferId(
                            (self.metadata.table_id.0 << 32) ^ (session_id.0 << 16) ^ player_id.0,
                        );
                        let _ = self
                            .ports
                            .ledger
                            .close_player_session(PlayerSessionClose {
                                transfer_id: tx_id,
                                session_id,
                                club_id: poker_ledger::ClubId(cid.0),
                                table_id: poker_ledger::TableId(self.metadata.table_id.0),
                                user_id: poker_ledger::UserId(player_id.0),
                                chips_in: Some(chips_in),
                                chips_out,
                                hands_played,
                                closed_at: t_ms,
                            })
                            .await;
                        let _ = self
                            .wal
                            .record_ledger_grant(poker_wal::TransferId(tx_id.0), t_ms)
                            .await;
                    }
                }
                self.record_human_activity(t_ms);
                if self.metadata.is_quick_seat
                    && !crate::quick_seat_bots::is_quick_seat_bot_id(*player_id)
                {
                    if let Some(meter) = self.quick_seat_player_meters.remove(player_id) {
                        let _ = self
                            .ports
                            .billing
                            .close_table_billing(meter.billing_table_id)
                            .await;
                    }
                }
                if self.wal.state().hand.is_none() && self.eligible_non_leaving_count() < 2 {
                    self.demote_auto_deal_to_cleanup(t_ms);
                }
                self.broadcast_snapshots_to_all(t_ms);
            }
            EngineEvent::SitOutChanged { sitting_out, .. } => {
                if self.wal.state().hand.is_none() {
                    if *sitting_out && self.eligible_non_leaving_count() < 2 {
                        self.demote_auto_deal_to_cleanup(t_ms);
                    } else if !*sitting_out {
                        if self.wal.state().last_hand.is_none()
                            && self.pending_runout.is_none()
                            && !self.wal.state().paused
                            && !self.pending_terminate
                            && self.eligible_non_leaving_count() >= 2
                        {
                            self.post_hand_cleanup_deadline_ms = None;
                            self.auto_deal_deadline_ms =
                                Some(t_ms.saturating_add(AUTO_DEAL_AFTER_SIT_BACK_MS));
                        } else {
                            self.maybe_arm_auto_deal(t_ms);
                        }
                    }
                }
                self.broadcast_snapshots_to_all(t_ms);
            }
            EngineEvent::HandStarted {
                hand_id: hid,
                dealer_seat,
                is_bomb_pot,
                is_double_board,
                ..
            } => {
                self.auto_deal_deadline_ms = None;
                self.post_hand_cleanup_deadline_ms = None;
                self.hand_had_human_action = false;
                self.meter.first_hand_dealt = true;
                if self.metadata.is_quick_seat {
                    let human_uids: Vec<UserId> = state
                        .seats
                        .iter()
                        .flatten()
                        .filter(|s| !crate::quick_seat_bots::is_quick_seat_bot_id(s.player_id))
                        .map(|s| s.player_id)
                        .collect();
                    for h_uid in human_uids {
                        if let Some(meter) = self.quick_seat_player_meters.get_mut(&h_uid) {
                            if !meter.activated {
                                let _ = self
                                    .ports
                                    .billing
                                    .activate_table_billing(meter.billing_table_id.clone(), 2, true)
                                    .await;
                                meter.activated = true;
                            }
                        }
                    }
                }
                let mut viewer_cards = HashMap::new();
                for s in state.seats.iter().flatten() {
                    if s.in_hand && !s.hole_cards.is_empty() {
                        viewer_cards
                            .insert(s.player_id, s.hole_cards.iter().map(|c| c.0).collect());
                    }
                }
                let street = state
                    .hand
                    .as_ref()
                    .map_or(ProtoStreet::Preflop, |h| to_proto_street(h.street));
                let board_a_cards = state
                    .hand
                    .as_ref()
                    .map(|h| h.board_a.iter().map(|c| c.0).collect())
                    .unwrap_or_default();
                let board_b_cards = state
                    .hand
                    .as_ref()
                    .and_then(|h| h.board_b.as_ref())
                    .map(|b| b.iter().map(|c| c.0).collect())
                    .unwrap_or_default();

                let delta = TableDelta {
                    hand_id: hid.0,
                    kind: Some(TableDeltaKind::Deal(DealEvent {
                        street,
                        board_a_cards,
                        board_b_cards,
                        viewer_hole_cards: Vec::new(),
                        dealer_seat: u32::from(*dealer_seat),
                        next_actor_seat: next_actor,
                        turn_remaining_ms,
                        turn_token,
                        is_bomb_pot: *is_bomb_pot,
                        is_double_board: *is_double_board,
                        pot_total,
                        fairness_hash: self
                            .wal
                            .state()
                            .hand
                            .as_ref()
                            .and_then(|h| h.fairness_hash.clone())
                            .unwrap_or_default(),
                    })),
                };
                self.push_and_broadcast_delta(delta, viewer_cards, t_ms);
            }
            EngineEvent::ActionApplied {
                seat,
                action,
                chips_committed,
                is_all_in,
                is_auto,
                ..
            } => {
                let action_kind = if *is_all_in {
                    ActionKind::AllIn
                } else {
                    match action {
                        BetAction::Fold => ActionKind::Fold,
                        BetAction::Check => ActionKind::Check,
                        BetAction::Call => ActionKind::Call,
                        BetAction::Bet(_) => ActionKind::Bet,
                        BetAction::RaiseTo(_) => ActionKind::RaiseTo,
                    }
                };
                let amount = match action {
                    BetAction::Bet(a) | BetAction::RaiseTo(a) => *a,
                    _ => *chips_committed,
                };
                let new_stack = state.seats[*seat as usize].as_ref().map_or(0, |s| s.stack);
                if !*is_auto {
                    self.hand_had_human_action = true;
                    self.record_human_activity(t_ms);
                } else if is_tick_cmd {
                    self.notify_timeout_if_applicable(
                        *seat,
                        timed_out_sitout_seats.contains(seat),
                        t_ms,
                    );
                }
                let delta = TableDelta {
                    hand_id,
                    kind: Some(TableDeltaKind::ActionApplied(ActionApplied {
                        seat: u32::from(*seat),
                        action_kind,
                        amount,
                        new_stack,
                        pot_total,
                        next_actor_seat: next_actor,
                        turn_remaining_ms,
                        is_auto_action: *is_auto,
                    })),
                };
                self.push_and_broadcast_delta(delta, HashMap::new(), t_ms);
            }
            EngineEvent::BoardDealt {
                board_index,
                street,
                cards,
            } => {
                // Skip Flop broadcast on bomb pot HandStarted (already included in HandStarted DealEvent).
                let is_bp_flop = *street == CoreStreet::Flop
                    && state.hand.as_ref().is_some_and(|h| h.is_bomb_pot);
                if !is_bp_flop {
                    let (board_a_cards, board_b_cards) = if *board_index == 0 {
                        (cards.iter().map(|c| c.0).collect(), Vec::new())
                    } else {
                        (Vec::new(), cards.iter().map(|c| c.0).collect())
                    };
                    let delta = TableDelta {
                        hand_id,
                        kind: Some(TableDeltaKind::Deal(DealEvent {
                            street: to_proto_street(*street),
                            board_a_cards,
                            board_b_cards,
                            viewer_hole_cards: Vec::new(),
                            dealer_seat: u32::from(state.dealer_seat.unwrap_or(0)),
                            next_actor_seat: next_actor,
                            turn_remaining_ms,
                            turn_token,
                            is_bomb_pot: state.hand.as_ref().is_some_and(|h| h.is_bomb_pot),
                            is_double_board: state
                                .hand
                                .as_ref()
                                .is_some_and(|h| h.is_double_board || h.is_run_it_twice),
                            pot_total,
                            fairness_hash: state
                                .hand
                                .as_ref()
                                .and_then(|h| h.fairness_hash.clone())
                                .or_else(|| {
                                    state
                                        .last_hand
                                        .as_ref()
                                        .and_then(|lh| lh.record.fairness_hash.clone())
                                })
                                .unwrap_or_default(),
                        })),
                    };
                    self.push_and_broadcast_delta(delta, HashMap::new(), t_ms);
                }
            }
            EngineEvent::RitOffered {
                contenders,
                deadline_ms,
            } => {
                let choices = rit_choices_from_state(state);
                let delta = TableDelta {
                    hand_id,
                    kind: Some(TableDeltaKind::RitOffer(RitOfferEvent {
                        timeout_ms: deadline_ms.saturating_sub(t_ms) as u32,
                        eligible_seats: contenders.iter().map(|&s| u32::from(s)).collect(),
                        is_resolved: false,
                        accepted: false,
                        choices,
                    })),
                };
                self.push_and_broadcast_delta(delta, HashMap::new(), t_ms);
            }
            EngineEvent::RitResponded { .. } => {
                if let Some(rit) = state.hand.as_ref().and_then(|h| h.rit_offer.as_ref()) {
                    let choices = rit_choices_from_state(state);
                    let delta = TableDelta {
                        hand_id,
                        kind: Some(TableDeltaKind::RitOffer(RitOfferEvent {
                            timeout_ms: rit.deadline_ms.saturating_sub(t_ms) as u32,
                            eligible_seats: rit.contenders.iter().map(|&s| u32::from(s)).collect(),
                            is_resolved: false,
                            accepted: false,
                            choices,
                        })),
                    };
                    self.push_and_broadcast_delta(delta, HashMap::new(), t_ms);
                }
            }
            EngineEvent::RitResolved { accepted } => {
                let delta = TableDelta {
                    hand_id,
                    kind: Some(TableDeltaKind::RitOffer(RitOfferEvent {
                        timeout_ms: 0,
                        eligible_seats: Vec::new(),
                        is_resolved: true,
                        accepted: *accepted,
                        choices: Vec::new(),
                    })),
                };
                self.push_and_broadcast_delta(delta, HashMap::new(), t_ms);
            }
            EngineEvent::PotsAwarded { awards } => {
                let board_a_slice: &[poker_eval::Card] = state
                    .hand
                    .as_ref()
                    .map(|h| h.board_a.as_slice())
                    .or_else(|| {
                        state
                            .last_hand
                            .as_ref()
                            .map(|l| l.record.board_a.as_slice())
                    })
                    .unwrap_or(&[]);
                let board_b_slice: &[poker_eval::Card] = state
                    .hand
                    .as_ref()
                    .and_then(|h| h.board_b.as_deref())
                    .or_else(|| {
                        state
                            .last_hand
                            .as_ref()
                            .and_then(|l| l.record.board_b.as_deref())
                    })
                    .unwrap_or(&[]);

                let proto_awards: Vec<BoardPotAward> = awards
                    .iter()
                    .map(|a| {
                        let board = if a.board_index == 1 {
                            board_b_slice
                        } else {
                            board_a_slice
                        };
                        let eval = state
                            .seats
                            .get(a.seat as usize)
                            .and_then(|slot| slot.as_ref())
                            .filter(|s| s.revealed_mask != 0 && board.len() >= 3)
                            .and_then(|s| {
                                let visible: Vec<poker_eval::Card> = s
                                    .hole_cards
                                    .iter()
                                    .enumerate()
                                    .filter_map(|(ci, c)| {
                                        if (s.revealed_mask & (1u8 << ci)) != 0 {
                                            Some(*c)
                                        } else {
                                            None
                                        }
                                    })
                                    .collect();
                                match state.active_variant() {
                                    Variant::Nlh if visible.len() == 2 => {
                                        poker_eval::eval_nlh_7([visible[0], visible[1]], board).ok()
                                    }
                                    Variant::Plo4 if visible.len() == 4 && board.len() == 5 => {
                                        poker_eval::eval_plo4(
                                            [visible[0], visible[1], visible[2], visible[3]],
                                            [board[0], board[1], board[2], board[3], board[4]],
                                        )
                                        .ok()
                                    }
                                    _ => None,
                                }
                            });
                        let (hand_description, winning_cards) = match eval {
                            Some(ev) => (
                                ev.description().to_string(),
                                ev.best_five.iter().map(|c| c.0).collect(),
                            ),
                            None => (String::new(), Vec::new()),
                        };
                        BoardPotAward {
                            board_index: u32::from(a.board_index),
                            pot_index: a.pot_index as u32,
                            winner_seats: vec![u32::from(a.seat)],
                            amount_each: a.amount,
                            odd_chip_seat: None,
                            hand_description,
                            winning_cards,
                        }
                    })
                    .collect();
                let mut revealed_hands = Vec::new();
                for (idx, slot) in state.seats.iter().enumerate() {
                    if let Some(s) = slot {
                        if s.in_hand && s.revealed_mask != 0 {
                            let cards: Vec<u8> = s
                                .hole_cards
                                .iter()
                                .enumerate()
                                .filter_map(|(ci, c)| {
                                    if (s.revealed_mask & (1u8 << ci)) != 0 {
                                        Some(c.0)
                                    } else {
                                        None
                                    }
                                })
                                .collect();
                            if !cards.is_empty() {
                                revealed_hands.push(RevealedHand {
                                    seat: idx as u32,
                                    cards,
                                });
                            }
                        }
                    }
                }
                let next_afk_hands = if !self.hand_had_human_action {
                    self.consecutive_afk_hands.saturating_add(1)
                } else {
                    0
                };
                let post_hand_timeout_ms = if !self.pending_terminate
                    && !self.wal.state().paused
                    && self.meter.pending_pause_after_hand.is_none()
                    && next_afk_hands < MAX_CONSECUTIVE_AFK_HANDS
                    && self.eligible_non_leaving_count() >= 2
                {
                    AUTO_DEAL_DELAY_MS as u32
                } else {
                    0
                };
                let delta = TableDelta {
                    hand_id,
                    kind: Some(TableDeltaKind::DoubleBoardAward(DoubleBoardAwardEvent {
                        awards: proto_awards,
                        revealed_hands,
                        post_hand_timeout_ms,
                    })),
                };
                self.push_and_broadcast_delta(delta, HashMap::new(), t_ms);
            }
            EngineEvent::RabbitHuntRevealed { cards, not_dealt } => {
                self.record_human_activity(t_ms);
                if let Some(last) = self.wal.state().last_hand.as_ref() {
                    self.ports
                        .history_sink
                        .enqueue_hand_record(last.record.clone());
                }
                if let Some(dl) = self.auto_deal_deadline_ms {
                    self.auto_deal_deadline_ms =
                        Some(dl.max(t_ms.saturating_add(AUTO_DEAL_AFTER_RABBIT_HUNT_MS)));
                }
                if let Some(dl) = self.post_hand_cleanup_deadline_ms {
                    self.post_hand_cleanup_deadline_ms =
                        Some(dl.max(t_ms.saturating_add(AUTO_DEAL_AFTER_RABBIT_HUNT_MS)));
                }
                let delta = TableDelta {
                    hand_id,
                    kind: Some(TableDeltaKind::RabbitHunt(RabbitHuntEvent {
                        from_street: ProtoStreet::Waiting,
                        cards: cards.iter().map(|c| c.0).collect(),
                        not_dealt: *not_dealt,
                        requested_by_seat: 0,
                    })),
                };
                self.push_and_broadcast_delta(delta, HashMap::new(), t_ms);
                self.broadcast_snapshots_to_all(t_ms);
            }
            EngineEvent::HandCompleted(record) => {
                let variant_str = format!("{:?}", record.variant).to_ascii_lowercase();
                if self.metadata.is_quick_seat {
                    crate::telemetry::inc_quick_seat_hands_completed(&variant_str);
                    let llm_enabled = self.ports.quick_seat_llm.is_some();
                    let dispatch = if let Some(qs) = self.quick_seat.as_mut() {
                        qs.on_hand_completed(self.wal.state(), record, t_ms, llm_enabled)
                    } else {
                        crate::quick_seat_bots::QuickSeatChatDispatch::None
                    };
                    if let crate::quick_seat_bots::QuickSeatChatDispatch::RequestLlm(req) = dispatch
                    {
                        self.spawn_quick_seat_llm_task(*req);
                    }
                } else {
                    crate::telemetry::inc_hands_completed(&variant_str);
                }
                self.active_seed_proofs.remove(&record.hand_id);
                self.ports.history_sink.enqueue_hand_record(record.clone());
                if !self.hand_had_human_action {
                    self.consecutive_afk_hands = self.consecutive_afk_hands.saturating_add(1);
                } else {
                    self.consecutive_afk_hands = 0;
                }
                if self.pending_terminate {
                    self.auto_deal_deadline_ms = None;
                    self.post_hand_cleanup_deadline_ms = None;
                    self.terminate_deadline_ms =
                        Some(t_ms.saturating_add(TERMINATE_POST_HAND_DELAY_MS));
                } else if !self.wal.state().config.tournament_mode
                    && self.consecutive_afk_hands >= MAX_CONSECUTIVE_AFK_HANDS
                    && !self.wal.state().paused
                {
                    self.auto_deal_deadline_ms = None;
                    self.post_hand_cleanup_deadline_ms = None;
                    self.meter.pending_pause_after_hand =
                        Some((INACTIVITY_PAUSE_REASON.to_owned(), false));
                } else if !self.wal.state().paused && !self.wal.state().pause_after_hand {
                    let deal_delay_ms = if record.is_run_it_twice {
                        AUTO_DEAL_AFTER_RIT_DELAY_MS
                    } else {
                        AUTO_DEAL_DELAY_MS
                    };
                    let eligible_players = self.eligible_non_leaving_count();
                    if eligible_players >= 2 {
                        self.post_hand_cleanup_deadline_ms = None;
                        self.auto_deal_deadline_ms = Some(t_ms.saturating_add(deal_delay_ms));
                    } else {
                        self.auto_deal_deadline_ms = None;
                        self.post_hand_cleanup_deadline_ms =
                            Some(t_ms.saturating_add(deal_delay_ms));
                    }
                }
            }
            EngineEvent::CardsShown { .. } => {
                self.record_human_activity(t_ms);
                if let Some(last) = self.wal.state().last_hand.as_ref() {
                    self.ports
                        .history_sink
                        .enqueue_hand_record(last.record.clone());
                }
                if let Some(dl) = self.auto_deal_deadline_ms {
                    self.auto_deal_deadline_ms =
                        Some(dl.max(t_ms.saturating_add(AUTO_DEAL_AFTER_SHOW_MS)));
                }
                if let Some(dl) = self.post_hand_cleanup_deadline_ms {
                    self.post_hand_cleanup_deadline_ms =
                        Some(dl.max(t_ms.saturating_add(AUTO_DEAL_AFTER_SHOW_MS)));
                }
                self.broadcast_snapshots_to_all(t_ms);
            }
            EngineEvent::TablePaused { reason } => {
                self.cancel_pending_seed_ceremony("TablePaused");
                self.auto_deal_deadline_ms = None;
                self.post_hand_cleanup_deadline_ms = None;
                if !self.meter.suppress_next_pause_notice {
                    let notice = ServerEnvelope::new(
                        self.server_seq,
                        t_ms,
                        ServerPayload::Notice(SessionNotice {
                            notice: Some(SessionNoticeKind::TablePaused(TablePausedNotice {
                                reason: reason.clone(),
                                zero_balance: false,
                            })),
                        }),
                    );
                    for c in self.clients.values() {
                        c.outbound.push_envelope(&notice);
                    }
                }
            }
            EngineEvent::TableResumed => {
                self.recovery_auto_paused = false;
                self.meter.paused_zero_balance = false;
                self.meter.idle_elapsed_ms = 0;
                self.post_hand_cleanup_deadline_ms = None;
                self.record_human_activity(t_ms);
                if !self.pending_terminate && self.wal.state().hand.is_none() {
                    let eligible_players = self.eligible_non_leaving_count();
                    if eligible_players >= 2 {
                        self.auto_deal_deadline_ms = Some(t_ms.saturating_add(AUTO_DEAL_DELAY_MS));
                    }
                }
            }
            EngineEvent::FinishedHandCleared => {
                self.post_hand_cleanup_deadline_ms = None;
            }
            EngineEvent::PlayerEliminated { .. } => {}
            EngineEvent::RulesUpdated { .. } => {
                let notice = ServerEnvelope::new(
                    self.server_seq,
                    t_ms,
                    ServerPayload::Notice(SessionNotice {
                        notice: Some(SessionNoticeKind::Moderation(ModerationNotice {
                            message: "Table game settings updated.".to_owned(),
                        })),
                    }),
                );
                for c in self.clients.values() {
                    c.outbound.push_envelope(&notice);
                }
                self.broadcast_snapshots_to_all(t_ms);
            }
            _ => {}
        }
    }

    fn push_and_broadcast_delta(
        &mut self,
        delta: TableDelta,
        viewer_hole_cards: HashMap<UserId, Vec<u8>>,
        t_ms: u64,
    ) {
        self.server_seq += 1;
        let entry = BufferedDelta {
            server_seq: self.server_seq,
            server_time_ms: t_ms,
            delta,
            viewer_hole_cards,
        };
        if self.delta_ring.len() >= DELTA_RING_BUFFER_CAPACITY {
            self.delta_ring.pop_front();
        }
        self.delta_ring.push_back(entry.clone());

        for client in self.clients.values() {
            let env = materialize_delta_for_viewer(&entry, Some(client.user_id));
            client.outbound.push_envelope(&env);
        }
    }

    fn broadcast_snapshots_to_all(&mut self, t_ms: u64) {
        if self.clients.is_empty() {
            return;
        }
        for client in self.clients.values() {
            let env = self.build_snapshot_envelope(Some(client.user_id), t_ms);
            client.outbound.push_envelope(&env);
        }
    }

    fn build_snapshot_envelope(&self, viewer: Option<UserId>, t_ms: u64) -> ServerEnvelope {
        if let Some(runout) = &self.pending_runout {
            return self.build_staged_snapshot_envelope(runout, viewer, t_ms);
        }
        let state = self.wal.state();
        let pv = project_view(state, viewer);
        let clear_finished_hand = (pv.paused || self.pending_terminate) && state.hand.is_none();
        let street = if clear_finished_hand {
            ProtoStreet::Waiting
        } else {
            match pv.phase {
                TablePhase::AwaitingRitConsent => ProtoStreet::RitConsent,
                TablePhase::BetweenHands => ProtoStreet::Showdown,
                TablePhase::WaitingForHand => ProtoStreet::Waiting,
                TablePhase::Betting => pv.street.map_or(ProtoStreet::Preflop, to_proto_street),
            }
        };
        let turn_remaining_ms = if clear_finished_hand {
            0
        } else {
            pv.grace_deadline_ms
                .or(pv.action_deadline_ms)
                .map_or(0, |dl| dl.saturating_sub(t_ms) as u32)
        };
        let rit_remaining_ms = if clear_finished_hand {
            0
        } else {
            pv.rit_deadline_ms
                .map_or(0, |dl| dl.saturating_sub(t_ms) as u32)
        };
        let straddle_seat = if clear_finished_hand {
            None
        } else {
            state.hand.as_ref().and_then(|h| h.straddle.map(|(s, _)| s))
        };
        let viewer_straddle_opt_in = viewer.is_some_and(|uid| {
            state
                .seats
                .iter()
                .flatten()
                .any(|s| s.player_id == uid && s.straddle_enabled)
        });

        let seats = pv
            .seats
            .iter()
            .flatten()
            .map(|s| {
                let (hole_cards, hole_card_count) = if clear_finished_hand {
                    (Vec::new(), 0)
                } else {
                    match &s.hole_cards {
                        ProjectedHoleCards::NotDealt => (Vec::new(), 0),
                        ProjectedHoleCards::Cards(cards) => {
                            let visible: Vec<u8> = cards.iter().flatten().map(|c| c.0).collect();
                            let count = if s.folded && visible.is_empty() {
                                0
                            } else {
                                cards.len() as u32
                            };
                            (visible, count)
                        }
                    }
                };
                let status = if !s.connected {
                    SeatStatus::Disconnected
                } else if state.hand.is_none() {
                    if s.sitting_out && !s.leaving_after_hand {
                        SeatStatus::SittingOut
                    } else if !clear_finished_hand && s.folded {
                        SeatStatus::Folded
                    } else if !clear_finished_hand && s.all_in {
                        SeatStatus::AllIn
                    } else {
                        SeatStatus::Active
                    }
                } else if s.folded {
                    SeatStatus::Folded
                } else if s.all_in {
                    SeatStatus::AllIn
                } else if !s.in_hand && s.sitting_out && !s.leaving_after_hand {
                    SeatStatus::SittingOut
                } else {
                    SeatStatus::Active
                };
                let signal = self
                    .user_conns
                    .get(&s.player_id)
                    .and_then(|cid| self.clients.get(cid))
                    .map_or(SignalQuality::Good, |c| c.signal);

                let avatar_id = self
                    .ports
                    .avatars
                    .read()
                    .ok()
                    .and_then(|map| map.get(&s.player_id).cloned())
                    .unwrap_or_default();

                let seat_display_name = self
                    .player_display_names
                    .get(&s.player_id)
                    .filter(|name| !name.is_empty())
                    .cloned()
                    .unwrap_or_else(|| s.display_name.clone());

                SeatView {
                    seat: u32::from(s.seat),
                    user_id: s.player_id.0,
                    display_name: seat_display_name,
                    stack: s.stack,
                    street_bet: if clear_finished_hand { 0 } else { s.street_bet },
                    status,
                    hole_cards,
                    hole_card_count,
                    signal,
                    timebank_remaining_ms: s.timebank_ms as u32,
                    is_straddling: straddle_seat == Some(s.seat),
                    avatar_id,
                    equity_bps: None,
                    timebank_chips: u32::from(s.timebank_chips),
                }
            })
            .collect();

        let pots = if clear_finished_hand {
            Vec::new()
        } else {
            pv.pots
                .iter()
                .map(|p| PotView {
                    amount: p.amount,
                    eligible_seats: p.eligible_seats.iter().map(|&s| u32::from(s)).collect(),
                })
                .collect()
        };

        let (viewer_pre_action, viewer_pre_action_amount) = pv
            .seats
            .iter()
            .flatten()
            .find(|s| Some(s.player_id) == viewer)
            .and_then(|s| {
                if clear_finished_hand {
                    None
                } else {
                    s.pre_action
                }
            })
            .map_or((PreActionKind::PreActionNone, 0), |pa| match pa {
                PreAction::None => (PreActionKind::PreActionNone, 0),
                PreAction::CheckOrFold => (PreActionKind::PreActionCheckOrFold, 0),
                PreAction::Check => (PreActionKind::PreActionCheck, 0),
                PreAction::Call { expected_bet } => (PreActionKind::PreActionCall, expected_bet),
                PreAction::CallAny => (PreActionKind::PreActionCallAny, 0),
                PreAction::Fold => (PreActionKind::PreActionFold, 0),
            });

        let snap = TableSnapshot {
            table_id: self.metadata.table_id.0.to_string(),
            table_name: self.metadata.table_name.clone(),
            variant: match pv.active_variant {
                Variant::Nlh | Variant::Roe => GameVariant::Nlh,
                Variant::Plo4 => GameVariant::Plo4,
            },
            max_seats: u32::from(pv.config.max_seats),
            small_blind: pv.config.small_blind,
            big_blind: pv.config.big_blind,
            ante: pv.config.ante,
            hand_id: pv.current_hand_id.map_or(state.hand_counter, |h| h.0),
            street,
            dealer_seat: u32::from(pv.dealer_seat.unwrap_or(0)),
            acting_seat: if clear_finished_hand {
                None
            } else {
                pv.acting_seat.map(u32::from)
            },
            turn_token: pv.turn_token.unwrap_or(0),
            turn_remaining_ms,
            is_disconnect_grace: !clear_finished_hand && pv.grace_deadline_ms.is_some(),
            is_paused: pv.paused,
            is_double_board: !clear_finished_hand && pv.board_b.is_some(),
            board_a: if clear_finished_hand {
                Vec::new()
            } else {
                pv.board_a.iter().map(|c| c.0).collect()
            },
            board_b: if clear_finished_hand {
                Vec::new()
            } else {
                let raw_b = pv.board_b.unwrap_or_default();
                let is_rit = state.hand.as_ref().is_some_and(|h| h.is_run_it_twice)
                    || (state.hand.is_none()
                        && state
                            .last_hand
                            .as_ref()
                            .is_some_and(|l| l.record.is_run_it_twice));
                if is_rit {
                    let shared = pv
                        .board_a
                        .iter()
                        .zip(raw_b.iter())
                        .take_while(|(a, b)| a == b)
                        .count();
                    raw_b.iter().skip(shared).map(|c| c.0).collect()
                } else {
                    raw_b.iter().map(|c| c.0).collect()
                }
            },
            pots,
            seats,
            current_bet: if clear_finished_hand {
                0
            } else {
                pv.current_bet
            },
            min_raise_to: if clear_finished_hand {
                0
            } else {
                pv.current_bet + pv.min_raise_increment
            },
            waitlist_user_ids: pv.waitlist.iter().map(|u| u.0).collect(),
            rit_offered: !clear_finished_hand && pv.phase == TablePhase::AwaitingRitConsent,
            rit_remaining_ms,
            rabbit_hunt_available: !clear_finished_hand
                && self.wal.state().config.allow_rabbit_hunt
                && self.wal.state().last_hand.as_ref().is_some_and(|l| {
                    l.ended_early_no_showdown
                        && l.rabbit_hunt_cards.is_none()
                        && l.record.board_a.len() < 5
                }),
            allow_utg_straddle: pv.config.allow_utg_straddle,
            allow_mississippi_straddle: pv.config.allow_mississippi_straddle,
            viewer_straddle_opt_in,
            is_all_in_runout: false,
            post_hand_remaining_ms: if clear_finished_hand || state.hand.is_some() {
                0
            } else {
                self.auto_deal_deadline_ms
                    .map_or(0, |dl| dl.saturating_sub(t_ms).min(u32::MAX as u64) as u32)
            },
            is_timebank_active: !clear_finished_hand && pv.is_timebank_active,
            is_roe: pv.config.variant.is_roe(),
            require_buyin_approval: pv.config.require_buyin_approval,
            pending_buyin_request_count: self.pending_chip_requests.len() as u32,
            timebank_chip_ms: pv.config.timebank_initial_ms.min(u32::MAX as u64) as u32,
            viewer_pre_action,
            viewer_pre_action_amount,
            fairness_hash: if clear_finished_hand {
                String::new()
            } else {
                pv.fairness_hash.unwrap_or_default()
            },
            viewer_rathole_min_buyin: match (
                pv.viewer_rathole_min_buyin,
                pv.viewer_rathole_expires_at_ms,
            ) {
                (Some(min_b), Some(exp)) if exp > t_ms => min_b,
                _ => 0,
            },
            viewer_rathole_expires_at_ms: pv
                .viewer_rathole_expires_at_ms
                .filter(|&exp| exp > t_ms)
                .unwrap_or(0),
            table_created_at_ms: self.metadata.created_at_ms,
            rit_choices: if !clear_finished_hand && pv.phase == TablePhase::AwaitingRitConsent {
                rit_choices_from_state(state)
            } else {
                Vec::new()
            },
            rit_decision: if clear_finished_hand {
                RitDecisionKind::None
            } else {
                rit_decision_from_state(state)
            },
        };

        ServerEnvelope::new(self.server_seq, t_ms, ServerPayload::Snapshot(snap))
    }

    fn next_timer_wake_ms(&self, cur_ms: u64, last_lease_renew_ms: u64) -> u64 {
        let mut wake_at = last_lease_renew_ms.saturating_add(3_000);
        if let Some(runout) = &self.pending_runout {
            wake_at = wake_at.min(runout.next_step_at_ms);
        }
        if let Some(ceremony) = &self.pending_seed_ceremony {
            wake_at = wake_at.min(ceremony.deadline_ms);
        }
        for &dl in self.pending_disconnects.values() {
            wake_at = wake_at.min(dl);
        }
        if self.pending_runout.is_none() {
            if let Some(dl) = self.wal.state().next_tick_deadline_ms() {
                wake_at = wake_at.min(dl);
            }
        }
        if let Some(dl) = self.auto_deal_deadline_ms {
            wake_at = wake_at.min(dl);
        }
        if let Some(dl) = self.post_hand_cleanup_deadline_ms {
            wake_at = wake_at.min(dl);
        }
        let state = self.wal.state();
        if self.pending_runout.is_none()
            && self.pending_seed_ceremony.is_none()
            && state.hand.is_none()
            && !state.paused
            && !self.pending_terminate
        {
            let need_auto_deal = state.hand_counter > 0
                && self.auto_deal_deadline_ms.is_none()
                && self.eligible_non_leaving_count() >= 2;
            let need_cleanup = (state.phase == TablePhase::BetweenHands
                || state.last_hand.is_some())
                && self.post_hand_cleanup_deadline_ms.is_none();
            if need_auto_deal || need_cleanup {
                wake_at = wake_at.min(cur_ms.saturating_add(50));
            }
        }
        if self.pending_terminate {
            if let Some(dl) = self.terminate_deadline_ms {
                wake_at = wake_at.min(dl);
            }
        }
        if self.pending_runout.is_none()
            && !state.paused
            && !self.pending_terminate
            && (state.seats.iter().any(Option::is_some) || state.hand_counter > 0)
        {
            wake_at = wake_at.min(
                self.last_human_activity_ms
                    .saturating_add(self.inactivity_pause_ms),
            );
        }
        if let Some(qs) = &self.quick_seat {
            if let Some(dl) = qs.next_wake_ms(self.quick_seat_idle_timeout_ms) {
                wake_at = wake_at.min(dl);
            }
        }
        wake_at
    }

    fn should_expire_quick_seat(&self, cur_ms: u64) -> bool {
        if !self.metadata.is_quick_seat {
            return false;
        }
        self.quick_seat
            .as_ref()
            .and_then(|qs| qs.empty_since_ms)
            .is_some_and(|since| cur_ms >= since.saturating_add(self.quick_seat_idle_timeout_ms))
    }

    fn quick_seat_human_ready(&self, cur_ms: u64) -> bool {
        if !self.metadata.is_quick_seat {
            return true;
        }
        if self.clients.is_empty() {
            return false;
        }
        let has_active_human = self.wal.state().seats.iter().flatten().any(|s| {
            !crate::quick_seat_bots::is_quick_seat_bot_id(s.player_id)
                && !s.sitting_out
                && !s.leaving_after_hand
                && s.stack > 0
        });
        if has_active_human {
            return true;
        }
        // Keep 6-max opponents playing while the connected player sits out or reloads,
        // unless the foreground screen has been completely idle for 10 minutes.
        cur_ms.saturating_sub(self.last_human_activity_ms) < 600_000
    }

    async fn cleanup_quick_seat_resources(&mut self) {
        if !self.metadata.is_quick_seat {
            return;
        }
        if let Some(qs) = self.quick_seat.as_ref() {
            let ids = qs.allocated_bot_ids();
            if !ids.is_empty() {
                if let Ok(mut map) = self.ports.avatars.write() {
                    for uid in ids {
                        map.remove(uid);
                    }
                }
            }
        }
        let meters: Vec<QuickSeatPlayerMeter> = self
            .quick_seat_player_meters
            .drain()
            .map(|(_, m)| m)
            .collect();
        for meter in meters {
            let _ = self
                .ports
                .billing
                .close_table_billing(meter.billing_table_id)
                .await;
        }
        self.pending_quick_seat_humans.clear();
    }

    fn build_quick_seat_match_info(&self) -> QuickSeatMatchInfo {
        let state = self.wal.state();
        let hand_active = state.hand.is_some();
        let mut real_human_ids: Vec<UserId> = state
            .seats
            .iter()
            .flatten()
            .filter(|s| !crate::quick_seat_bots::is_quick_seat_bot_id(s.player_id))
            .map(|s| s.player_id)
            .collect();
        for p in &self.pending_quick_seat_humans {
            if !real_human_ids.contains(&p.user_id) {
                real_human_ids.push(p.user_id);
            }
        }
        let empty_seats = state.seats.iter().filter(|s| s.is_none()).count();
        let immediately_replaceable_bots = state
            .seats
            .iter()
            .flatten()
            .filter(|s| {
                crate::quick_seat_bots::is_quick_seat_bot_id(s.player_id)
                    && !s.leaving_after_hand
                    && (!hand_active || !s.in_hand)
            })
            .count();
        let mid_hand_replaceable_bots = if hand_active {
            state
                .seats
                .iter()
                .flatten()
                .filter(|s| {
                    crate::quick_seat_bots::is_quick_seat_bot_id(s.player_id)
                        && !s.leaving_after_hand
                        && s.in_hand
                })
                .count()
        } else {
            0
        };
        QuickSeatMatchInfo {
            variant: state.config.variant,
            max_seats: state.config.max_seats,
            real_human_ids,
            empty_seats,
            immediately_replaceable_bots,
            mid_hand_replaceable_bots,
            pending_terminate: self.pending_terminate,
        }
    }

    async fn handle_join_quick_seat_human(
        &mut self,
        user_id: UserId,
        display_name: String,
        buyin: u64,
        billing_table_id: poker_billing::TableId,
    ) -> Result<QuickSeatJoinOutcome, String> {
        let t_ms = now_ms();
        // 1. Already seated -> rejoin seamlessly.
        if let Some((seat_idx, _)) = self
            .wal
            .state()
            .seats
            .iter()
            .enumerate()
            .find(|(_, opt)| opt.as_ref().is_some_and(|s| s.player_id == user_id))
        {
            return Ok(QuickSeatJoinOutcome::SeatedImmediately(seat_idx as u8));
        }
        // 2. Already queued -> idempotent.
        if self
            .pending_quick_seat_humans
            .iter()
            .any(|p| p.user_id == user_id)
        {
            return Ok(QuickSeatJoinOutcome::QueuedForNextHand);
        }
        // 3. Empty seat available right now -> seat immediately (works mid-hand!).
        if let Some(empty_idx) = self.wal.state().seats.iter().position(Option::is_none) {
            let seat = empty_idx as u8;
            self.apply_and_broadcast(
                EngineCommand::SeatPlayer {
                    player_id: user_id,
                    display_name,
                    seat,
                    buyin,
                    now_ms: t_ms,
                },
                t_ms,
            )
            .await?;
            self.quick_seat_player_meters.insert(
                user_id,
                QuickSeatPlayerMeter {
                    billing_table_id,
                    active_elapsed_ms: 0,
                    next_tick_index: 0,
                    activated: false,
                    retry_after_ms: 0,
                },
            );
            return Ok(QuickSeatJoinOutcome::SeatedImmediately(seat));
        }
        // 4. Immediately replaceable bot (between hands or not in current hand).
        let imm_bot = self
            .quick_seat
            .as_ref()
            .and_then(|qs| qs.pick_replaceable_bot(self.wal.state(), true));
        if let Some((seat, bot_uid)) = imm_bot {
            let bot_name = self
                .wal
                .state()
                .seats
                .get(seat as usize)
                .and_then(|s| s.as_ref())
                .map(|s| s.display_name.clone())
                .unwrap_or_default();
            self.apply_and_broadcast(
                EngineCommand::StandUp {
                    player_id: bot_uid,
                    now_ms: t_ms,
                },
                t_ms,
            )
            .await?;
            if let Some(qs) = self.quick_seat.as_mut() {
                qs.record_bot_departed(bot_uid, &bot_name);
            }
            self.apply_and_broadcast(
                EngineCommand::SeatPlayer {
                    player_id: user_id,
                    display_name,
                    seat,
                    buyin,
                    now_ms: t_ms,
                },
                t_ms,
            )
            .await?;
            self.quick_seat_player_meters.insert(
                user_id,
                QuickSeatPlayerMeter {
                    billing_table_id,
                    active_elapsed_ms: 0,
                    next_tick_index: 0,
                    activated: false,
                    retry_after_ms: 0,
                },
            );
            return Ok(QuickSeatJoinOutcome::SeatedImmediately(seat));
        }
        // 5. All bots mid-hand: mark one bot `leaving_after_hand` and queue this human.
        let mid_bot = self
            .quick_seat
            .as_ref()
            .and_then(|qs| qs.pick_replaceable_bot(self.wal.state(), false));
        if let Some((seat, bot_uid)) = mid_bot {
            let bot_name = self
                .wal
                .state()
                .seats
                .get(seat as usize)
                .and_then(|s| s.as_ref())
                .map(|s| s.display_name.clone())
                .unwrap_or_default();
            let _ = self
                .apply_and_broadcast(
                    EngineCommand::StandUp {
                        player_id: bot_uid,
                        now_ms: t_ms,
                    },
                    t_ms,
                )
                .await;
            if let Some(qs) = self.quick_seat.as_mut() {
                qs.record_bot_departed(bot_uid, &bot_name);
            }
            self.pending_quick_seat_humans.push(PendingQuickSeatHuman {
                user_id,
                display_name,
                buyin,
            });
            self.quick_seat_player_meters.insert(
                user_id,
                QuickSeatPlayerMeter {
                    billing_table_id,
                    active_elapsed_ms: 0,
                    next_tick_index: 0,
                    activated: false,
                    retry_after_ms: 0,
                },
            );
            return Ok(QuickSeatJoinOutcome::QueuedForNextHand);
        }
        Ok(QuickSeatJoinOutcome::FullOfHumans)
    }

    async fn handle_leave_quick_seat_human(&mut self, user_id: UserId) -> QuickSeatLeaveOutcome {
        let t_ms = now_ms();
        let was_pending = self
            .pending_quick_seat_humans
            .iter()
            .any(|p| p.user_id == user_id);
        self.pending_quick_seat_humans
            .retain(|p| p.user_id != user_id);
        if was_pending {
            if let Some(meter) = self.quick_seat_player_meters.remove(&user_id) {
                let _ = self
                    .ports
                    .billing
                    .close_table_billing(meter.billing_table_id)
                    .await;
            }
        }
        let is_seated = self
            .wal
            .state()
            .seats
            .iter()
            .flatten()
            .any(|s| s.player_id == user_id);
        if is_seated {
            let _ = self
                .apply_and_broadcast(
                    EngineCommand::StandUp {
                        player_id: user_id,
                        now_ms: t_ms,
                    },
                    t_ms,
                )
                .await;
        }
        let mut remaining: HashSet<UserId> = self
            .wal
            .state()
            .seats
            .iter()
            .flatten()
            .filter(|s| {
                !crate::quick_seat_bots::is_quick_seat_bot_id(s.player_id)
                    && s.player_id != user_id
                    && !s.leaving_after_hand
            })
            .map(|s| s.player_id)
            .collect();
        for p in &self.pending_quick_seat_humans {
            if p.user_id != user_id {
                remaining.insert(p.user_id);
            }
        }
        QuickSeatLeaveOutcome {
            remaining_humans: remaining.len(),
        }
    }

    async fn seat_pending_quick_seat_humans(&mut self, cur_ms: u64) {
        if self.wal.state().hand.is_some() || self.pending_quick_seat_humans.is_empty() {
            return;
        }
        let pending = std::mem::take(&mut self.pending_quick_seat_humans);
        for human in pending {
            if let Some(empty_idx) = self.wal.state().seats.iter().position(Option::is_none) {
                let _ = self
                    .apply_and_broadcast(
                        EngineCommand::SeatPlayer {
                            player_id: human.user_id,
                            display_name: human.display_name,
                            seat: empty_idx as u8,
                            buyin: human.buyin,
                            now_ms: cur_ms,
                        },
                        cur_ms,
                    )
                    .await;
            } else {
                // Keep queued if another hand hadn't freed the seat yet.
                self.pending_quick_seat_humans.push(human);
            }
        }
    }

    async fn tick_quick_seat_billing(&mut self, cur_ms: u64) {
        if !self.metadata.is_quick_seat {
            return;
        }
        let elapsed_ms = cur_ms.saturating_sub(self.last_quick_seat_billing_ms);
        self.last_quick_seat_billing_ms = cur_ms;
        if self.wal.state().paused || self.pending_terminate || elapsed_ms == 0 {
            return;
        }
        let active_humans: Vec<UserId> = self
            .wal
            .state()
            .seats
            .iter()
            .flatten()
            .filter(|s| {
                !crate::quick_seat_bots::is_quick_seat_bot_id(s.player_id)
                    && s.stack > 0
                    && !s.sitting_out
                    && !s.leaving_after_hand
            })
            .map(|s| s.player_id)
            .collect();

        let mut due_charges: Vec<(UserId, poker_billing::TableId, u64)> = Vec::new();
        for uid in active_humans {
            if let Some(meter) = self.quick_seat_player_meters.get_mut(&uid) {
                if !meter.activated || cur_ms < meter.retry_after_ms {
                    continue;
                }
                meter.active_elapsed_ms = meter.active_elapsed_ms.saturating_add(elapsed_ms);
                let expected_tick =
                    meter.active_elapsed_ms / poker_billing::BILLING_TICK_DURATION_MS;
                if meter.next_tick_index <= expected_tick {
                    due_charges.push((uid, meter.billing_table_id.clone(), meter.next_tick_index));
                }
            }
        }

        for (uid, billing_tid, tick_index) in due_charges {
            let req = ChargeTickRequest {
                owner_id: poker_billing::UserId::from(uid.0.to_string()),
                launched_by: poker_billing::UserId::from(uid.0.to_string()),
                club_id: None,
                table_id: billing_tid,
                tier: TableTier::Standard,
                tick_index,
                region: Some(RegionId::from(self.metadata.region.clone())),
                timestamp_secs: now_secs(),
            };
            match self.ports.billing.charge_tick(req).await {
                Ok(TickOutcome::Charged {
                    remaining_balance,
                    runway,
                    newly_emitted_warning,
                    ..
                }) => {
                    if let Some(meter) = self.quick_seat_player_meters.get_mut(&uid) {
                        meter.next_tick_index = meter.next_tick_index.max(tick_index + 1);
                    }
                    if newly_emitted_warning.is_some() {
                        if let Some(&cid) = self.user_conns.get(&uid) {
                            if let Some(client) = self.clients.get(&cid) {
                                let notice = ServerEnvelope::new(
                                    self.server_seq,
                                    cur_ms,
                                    ServerPayload::Notice(SessionNotice {
                                        notice: Some(SessionNoticeKind::LowCreditsWarning(
                                            LowCreditsWarning {
                                                remaining_minutes: runway
                                                    .remaining_minutes
                                                    .unwrap_or(0)
                                                    as u32,
                                                balance_centi_credits: remaining_balance,
                                            },
                                        )),
                                    }),
                                );
                                client.outbound.push_envelope(&notice);
                            }
                        }
                        if let Some(hook) = &self.ports.on_notify {
                            let mins = runway.remaining_minutes.unwrap_or(0);
                            hook(TableNotificationEvent {
                                recipient_user_ids: vec![uid.0],
                                kind: "LOW_HOSTING_CREDITS".to_owned(),
                                club_id: None,
                                table_id: Some(self.metadata.table_id.0),
                                title: format!("Low credits: {}", self.metadata.table_name),
                                body: format!(
                                    "About {mins} minute(s) of credits remaining ({remaining_balance} centi-credits left)."
                                ),
                                exclude_user_id: None,
                            });
                        }
                    }
                }
                Ok(TickOutcome::BalanceExhausted { .. })
                | Ok(TickOutcome::ManagerCapExceeded { .. }) => {
                    self.send_moderation_notice_to_user(
                        uid,
                        "Credits depleted — leaving table after this hand. Top up credits to continue playing.",
                        cur_ms,
                    );
                    let _ = self
                        .apply_and_broadcast(
                            EngineCommand::StandUp {
                                player_id: uid,
                                now_ms: cur_ms,
                            },
                            cur_ms,
                        )
                        .await;
                }
                Err(e) => {
                    crate::telemetry::inc_billing_tick_failure();
                    if let Some(meter) = self.quick_seat_player_meters.get_mut(&uid) {
                        meter.retry_after_ms = cur_ms.saturating_add(60_000);
                    }
                    tracing::warn!(table_id = self.metadata.table_id.0, user_id = uid.0, error = ?e, "quick seat billing tick failed");
                }
            }
        }
    }

    async fn tick_quick_seat(&mut self, cur_ms: u64) {
        if !self.metadata.is_quick_seat {
            return;
        }
        if self.clients.is_empty() {
            if let Some(qs) = self.quick_seat.as_mut() {
                qs.empty_since_ms.get_or_insert(cur_ms);
            }
        } else if let Some(qs) = self.quick_seat.as_mut() {
            qs.empty_since_ms = None;
        }

        if self.pending_runout.is_some() || self.wal.state().paused || self.pending_terminate {
            if let Some(qs) = self.quick_seat.as_mut() {
                qs.clear_action_timer();
                qs.next_rit_at_ms = None;
            }
            return;
        }

        // Seat any real humans who were queued while bots finished the previous hand.
        if self.wal.state().hand.is_none() && !self.pending_quick_seat_humans.is_empty() {
            self.seat_pending_quick_seat_humans(cur_ms).await;
        }

        // Per-real-player credit billing (bots strictly exempted).
        self.tick_quick_seat_billing(cur_ms).await;

        // Fire any scheduled natural chat line or overhead reaction/sticker from an opponent.
        let due_chat = self
            .quick_seat
            .as_mut()
            .and_then(|qs| qs.take_due_chat(cur_ms));
        if let Some(chat) = due_chat {
            let (content, log_text, is_text) = match chat.content {
                crate::quick_seat_bots::PendingQuickSeatChatContent::Text(txt) => {
                    (ChatContent::Text(txt.clone()), txt, true)
                }
                crate::quick_seat_bots::PendingQuickSeatChatContent::PresetReaction(rid) => (
                    ChatContent::PresetReactionId(rid),
                    format!("[reaction #{rid}]"),
                    false,
                ),
            };
            if let Some(qs) = self.quick_seat.as_mut() {
                qs.record_chat_message(&chat.display_name, &log_text, is_text);
            }
            let delta = TableDelta {
                hand_id: self.wal.state().hand.as_ref().map_or(0, |h| h.hand_id.0),
                kind: Some(TableDeltaKind::Chat(ChatEvent {
                    sender_seat: u32::from(chat.seat),
                    sender_user_id: chat.user_id.0,
                    sender_name: chat.display_name,
                    content: Some(content),
                })),
            };
            self.push_and_broadcast_delta(delta, HashMap::new(), cur_ms);
        }

        // Fire any scheduled post-hand bluff or value flash.
        let due_bluff_show = self
            .quick_seat
            .as_mut()
            .and_then(|qs| qs.take_due_bluff_show(cur_ms));
        if let Some((uid, mask)) = due_bluff_show {
            let _ = self
                .apply_and_broadcast(
                    EngineCommand::ShowCards {
                        player_id: uid,
                        mask,
                        now_ms: cur_ms,
                    },
                    cur_ms,
                )
                .await;
        }

        // Drive organic roster lifecycle (newcomers mid-hand/between hands, departures,
        // brief sit-outs, delayed rebuys, UTG straddles).
        let due_roster = self
            .quick_seat
            .as_mut()
            .and_then(|qs| qs.take_due_roster_action(self.wal.state(), cur_ms));
        if let Some(action) = due_roster {
            match action {
                crate::quick_seat_bots::QuickSeatRosterAction::SeatNewcomer {
                    user_id,
                    display_name,
                    avatar_id,
                    seat,
                    buyin,
                    greeting_chat,
                } => {
                    if let Ok(mut map) = self.ports.avatars.write() {
                        map.insert(user_id, avatar_id.to_owned());
                    }
                    let _ = self
                        .apply_and_broadcast(
                            EngineCommand::SeatPlayer {
                                player_id: user_id,
                                display_name,
                                seat,
                                buyin,
                                now_ms: cur_ms,
                            },
                            cur_ms,
                        )
                        .await;
                    if let (Some(chat), Some(qs)) = (greeting_chat, self.quick_seat.as_mut()) {
                        if qs.pending_chat.is_none() {
                            qs.pending_chat = Some(chat);
                        }
                    }
                }
                crate::quick_seat_bots::QuickSeatRosterAction::SayFarewell { chat } => {
                    if let crate::quick_seat_bots::PendingQuickSeatChatContent::Text(txt) =
                        chat.content
                    {
                        if let Some(qs) = self.quick_seat.as_mut() {
                            qs.record_chat_message(&chat.display_name, &txt, true);
                        }
                        let delta = TableDelta {
                            hand_id: self.wal.state().hand.as_ref().map_or(0, |h| h.hand_id.0),
                            kind: Some(TableDeltaKind::Chat(ChatEvent {
                                sender_seat: u32::from(chat.seat),
                                sender_user_id: chat.user_id.0,
                                sender_name: chat.display_name,
                                content: Some(ChatContent::Text(txt)),
                            })),
                        };
                        self.push_and_broadcast_delta(delta, HashMap::new(), cur_ms);
                    }
                }
                crate::quick_seat_bots::QuickSeatRosterAction::StandUpOpponent {
                    user_id,
                    farewell_chat,
                } => {
                    if let Some(chat) = farewell_chat {
                        if let crate::quick_seat_bots::PendingQuickSeatChatContent::Text(txt) =
                            chat.content
                        {
                            let delta = TableDelta {
                                hand_id: self.wal.state().hand.as_ref().map_or(0, |h| h.hand_id.0),
                                kind: Some(TableDeltaKind::Chat(ChatEvent {
                                    sender_seat: u32::from(chat.seat),
                                    sender_user_id: chat.user_id.0,
                                    sender_name: chat.display_name,
                                    content: Some(ChatContent::Text(txt)),
                                })),
                            };
                            self.push_and_broadcast_delta(delta, HashMap::new(), cur_ms);
                        }
                    }
                    let _ = self
                        .apply_and_broadcast(
                            EngineCommand::StandUp {
                                player_id: user_id,
                                now_ms: cur_ms,
                            },
                            cur_ms,
                        )
                        .await;
                }
                crate::quick_seat_bots::QuickSeatRosterAction::SetSitOut {
                    user_id,
                    sitting_out,
                } => {
                    let _ = self
                        .apply_and_broadcast(
                            EngineCommand::SetSitOut {
                                player_id: user_id,
                                sitting_out,
                                now_ms: cur_ms,
                            },
                            cur_ms,
                        )
                        .await;
                }
                crate::quick_seat_bots::QuickSeatRosterAction::SetStraddle { user_id, enabled } => {
                    let _ = self
                        .apply_and_broadcast(
                            EngineCommand::SetStraddle {
                                player_id: user_id,
                                enabled,
                                now_ms: cur_ms,
                            },
                            cur_ms,
                        )
                        .await;
                }
                crate::quick_seat_bots::QuickSeatRosterAction::RebuyOpponent {
                    user_id,
                    amount,
                } => {
                    static NEXT_BOT_GRANT_SEQ: std::sync::atomic::AtomicU64 =
                        std::sync::atomic::AtomicU64::new(1);
                    let seq =
                        NEXT_BOT_GRANT_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let grant_id = GrantId(
                        0xD000_0000_0000_0000
                            | ((cur_ms & 0xFFFF_FFFF) << 28)
                            | (seq & 0x0FFF_FFFF),
                    );
                    let _ = self
                        .apply_and_broadcast(
                            EngineCommand::ApplyStackGrant {
                                player_id: user_id,
                                amount,
                                grant_id,
                                source: StackGrantSource::External,
                                now_ms: cur_ms,
                            },
                            cur_ms,
                        )
                        .await;
                }
            }
        }

        if self.wal.state().hand.is_none() {
            if let Some(qs) = self.quick_seat.as_mut() {
                qs.clear_action_timer();
                qs.next_rit_at_ms = None;
            }
            return;
        }

        // Inside an active hand: handle RIT consent offers first.
        let pending_rit_bots: Vec<UserId> = self
            .wal
            .state()
            .hand
            .as_ref()
            .and_then(|h| h.rit_offer.as_ref())
            .map(|rit| {
                rit.contenders
                    .iter()
                    .filter_map(|&s_idx| {
                        let s = self.wal.state().seats.get(s_idx as usize)?.as_ref()?;
                        if crate::quick_seat_bots::is_quick_seat_bot_id(s.player_id)
                            && !rit
                                .responses
                                .iter()
                                .any(|&(idx, resp)| idx == s_idx && resp.is_some())
                        {
                            Some(s.player_id)
                        } else {
                            None
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();

        if !pending_rit_bots.is_empty() {
            let fire_rit = if let Some(qs) = self.quick_seat.as_mut() {
                match qs.next_rit_at_ms {
                    Some(dl) if cur_ms >= dl => {
                        qs.next_rit_at_ms = None;
                        true
                    }
                    Some(_) => false,
                    None => {
                        qs.next_rit_at_ms = Some(cur_ms.saturating_add(qs.next_rit_delay_ms()));
                        false
                    }
                }
            } else {
                false
            };
            if fire_rit {
                for uid in pending_rit_bots {
                    let accept = self
                        .quick_seat
                        .as_mut()
                        .is_some_and(|qs| qs.decide_rit(uid));
                    let _ = self
                        .apply_and_broadcast(
                            EngineCommand::RespondRunItTwice {
                                player_id: uid,
                                accept,
                                now_ms: cur_ms,
                            },
                            cur_ms,
                        )
                        .await;
                }
            }
            return;
        } else if let Some(qs) = self.quick_seat.as_mut() {
            qs.next_rit_at_ms = None;
        }

        // Handle normal betting turn when acting seat is a Quick Seat opponent.
        let acting_info: Option<(u8, UserId, u64, u64)> =
            self.wal.state().hand.as_ref().and_then(|h| {
                let s_idx = h.acting_seat?;
                let seat = self.wal.state().seats.get(s_idx as usize)?.as_ref()?;
                if crate::quick_seat_bots::is_quick_seat_bot_id(seat.player_id) {
                    Some((s_idx, seat.player_id, h.turn_token, h.hand_id.0))
                } else {
                    None
                }
            });

        let Some((seat_idx, bot_uid, turn_token, hand_id)) = acting_info else {
            if let Some(qs) = self.quick_seat.as_mut() {
                qs.clear_action_timer();
            }
            return;
        };

        // Fire occasional big-spot timebank activation before the delayed decision.
        let due_tb = self
            .quick_seat
            .as_mut()
            .and_then(|qs| qs.take_due_timebank(cur_ms));
        if let Some((tb_seat, tb_uid, tb_token)) = due_tb {
            if tb_seat == seat_idx && tb_uid == bot_uid && tb_token == turn_token {
                let _ = self
                    .apply_and_broadcast(
                        EngineCommand::ActivateTimebank {
                            player_id: tb_uid,
                            hand_id,
                            turn_token: tb_token,
                            now_ms: cur_ms,
                        },
                        cur_ms,
                    )
                    .await;
            }
        }

        let should_act = if let Some(qs) = self.quick_seat.as_mut() {
            if qs.pending_action_seat != Some(seat_idx) || qs.next_action_at_ms.is_none() {
                qs.schedule_turn_think(self.wal.state(), seat_idx, bot_uid, turn_token, cur_ms);
                false
            } else if qs.next_action_at_ms.is_some_and(|dl| cur_ms >= dl) {
                qs.clear_action_timer();
                true
            } else {
                false
            }
        } else {
            false
        };

        if should_act {
            let action = self
                .quick_seat
                .as_mut()
                .and_then(|qs| qs.decide_bet_action(self.wal.state(), seat_idx));
            if let Some(action) = action {
                let _ = self
                    .apply_and_broadcast(
                        EngineCommand::PlayerAction {
                            player_id: bot_uid,
                            turn_token,
                            action,
                            now_ms: cur_ms,
                        },
                        cur_ms,
                    )
                    .await;
            }
        }
    }

    async fn on_timer_tick(&mut self, cur_ms: u64) {
        // Flush any brief-backgrounding disconnect grace deadlines that have expired.
        if !self.pending_disconnects.is_empty() {
            let expired: Vec<UserId> = self
                .pending_disconnects
                .iter()
                .filter_map(|(&uid, &dl)| (cur_ms >= dl).then_some(uid))
                .collect();
            for uid in expired {
                self.pending_disconnects.remove(&uid);
                if self.user_conns.contains_key(&uid) {
                    continue;
                }
                let is_seated_connected = !crate::quick_seat_bots::is_quick_seat_bot_id(uid)
                    && self
                        .wal
                        .state()
                        .seats
                        .iter()
                        .flatten()
                        .any(|s| s.player_id == uid && s.connected);
                if is_seated_connected {
                    let _ = self
                        .apply_and_broadcast(
                            EngineCommand::SetConnectionState {
                                player_id: uid,
                                connected: false,
                                now_ms: cur_ms,
                            },
                            cur_ms,
                        )
                        .await;
                    if self.wal.state().hand.is_none() && self.eligible_non_leaving_count() < 2 {
                        self.demote_auto_deal_to_cleanup(cur_ms);
                    }
                    self.broadcast_snapshots_to_all(cur_ms);
                }
                self.maybe_advance_seed_ceremony(cur_ms).await;
            }
        }

        // Advance any staged all-in runout ("sweat mode") before touching auto-deal or idle checks.
        if self.pending_runout.is_some() {
            self.advance_pending_runout_if_due(cur_ms).await;
        }
        self.maybe_advance_seed_ceremony(cur_ms).await;
        self.tick_quick_seat(cur_ms).await;

        // Drive core FSM timers only when a scheduled Tick deadline is reached.
        if self.pending_runout.is_none()
            && self
                .wal
                .state()
                .next_tick_deadline_ms()
                .is_some_and(|dl| cur_ms >= dl)
        {
            let _ = self
                .apply_and_broadcast(EngineCommand::Tick { now_ms: cur_ms }, cur_ms)
                .await;
        }

        // Auto-deal next hand once the post-hand Show/Muck window expires.
        // Also acts as a safety net: once a table has started (`hand_counter > 0`),
        // if it ever becomes idle between hands with 2+ eligible players (e.g. after a
        // player sits back in, rebuys, or after a WAL recovery) and is neither paused
        // nor terminating, automatically schedule the next hand.
        if self.pending_runout.is_none()
            && self.pending_seed_ceremony.is_none()
            && self.wal.state().hand.is_none()
            && !self.wal.state().paused
            && !self.wal.state().pause_after_hand
            && !self.pending_terminate
        {
            if self.metadata.is_quick_seat && !self.quick_seat_human_ready(cur_ms) {
                self.auto_deal_deadline_ms = None;
            } else {
                let eligible_players = self.eligible_non_leaving_count();
                if eligible_players >= 2 {
                    self.post_hand_cleanup_deadline_ms = None;
                    if self.wal.state().hand_counter > 0 && self.auto_deal_deadline_ms.is_none() {
                        self.auto_deal_deadline_ms =
                            Some(cur_ms.saturating_add(AUTO_DEAL_DELAY_MS));
                    }
                } else if (self.wal.state().phase == TablePhase::BetweenHands
                    || self.wal.state().last_hand.is_some())
                    && self.post_hand_cleanup_deadline_ms.is_none()
                {
                    self.post_hand_cleanup_deadline_ms =
                        Some(cur_ms.saturating_add(AUTO_DEAL_DELAY_MS));
                }
            }
        }
        if self.pending_runout.is_none() && self.pending_seed_ceremony.is_none() {
            if let Some(deadline) = self.auto_deal_deadline_ms {
                if cur_ms >= deadline {
                    self.auto_deal_deadline_ms = None;
                    let eligible_players = self.eligible_non_leaving_count();
                    if !self.wal.state().paused
                        && self.wal.state().hand.is_none()
                        && eligible_players >= 2
                        && self.quick_seat_human_ready(cur_ms)
                    {
                        self.begin_seed_ceremony(false, cur_ms, None).await;
                    }
                }
            }
            if let Some(deadline) = self.post_hand_cleanup_deadline_ms {
                if cur_ms >= deadline {
                    self.post_hand_cleanup_deadline_ms = None;
                    if !self.wal.state().paused
                        && !self.pending_terminate
                        && self.wal.state().hand.is_none()
                    {
                        if self.eligible_non_leaving_count() >= 2 {
                            self.begin_seed_ceremony(false, cur_ms, None).await;
                        } else if self.wal.state().phase == TablePhase::BetweenHands
                            || self.wal.state().last_hand.is_some()
                        {
                            let _ = self
                                .apply_and_broadcast(
                                    EngineCommand::ClearFinishedHand { now_ms: cur_ms },
                                    cur_ms,
                                )
                                .await;
                        }
                    }
                }
            }
        }

        // Auto-pause if all players at the table have been inactive for the configured duration.
        if !self.metadata.is_quick_seat
            && !self.wal.state().config.tournament_mode
            && self.pending_runout.is_none()
            && !self.wal.state().paused
            && !self.pending_terminate
        {
            let has_seated_or_history = self.wal.state().seats.iter().any(Option::is_some)
                || self.wal.state().hand_counter > 0;
            if has_seated_or_history
                && cur_ms.saturating_sub(self.last_human_activity_ms) >= self.inactivity_pause_ms
            {
                self.auto_deal_deadline_ms = None;
                self.post_hand_cleanup_deadline_ms = None;
                let _ = self
                    .apply_and_broadcast(
                        EngineCommand::PauseTable {
                            reason: INACTIVITY_PAUSE_REASON.to_owned(),
                            now_ms: cur_ms,
                        },
                        cur_ms,
                    )
                    .await;
            }
        }

        // Advance SessionMeter only when active and unpaused (excluding downtime).
        let elapsed_ms = cur_ms.saturating_sub(self.meter.last_meter_ms);
        self.meter.last_meter_ms = cur_ms;

        if !self.metadata.is_quick_seat
            && self.meter.billing_activated
            && !self.wal.state().paused
            && self.meter.pending_pause_after_hand.is_none()
        {
            let active_players = self
                .wal
                .state()
                .seats
                .iter()
                .flatten()
                .filter(|s| s.stack > 0 && !s.sitting_out)
                .count();

            if active_players >= 2 {
                self.meter.idle_elapsed_ms = 0;
                self.meter.active_elapsed_ms += elapsed_ms;
                let expected_tick =
                    self.meter.active_elapsed_ms / poker_billing::BILLING_TICK_DURATION_MS;
                while self.meter.next_tick_index <= expected_tick {
                    let tick_idx = self.meter.next_tick_index;
                    match self.execute_billing_tick(tick_idx, now_secs()).await {
                        Ok(TickOutcome::Charged { .. }) => {}
                        Ok(TickOutcome::BalanceExhausted { .. })
                        | Ok(TickOutcome::ManagerCapExceeded { .. })
                        | Err(_) => break,
                    }
                }
            } else if self.pending_runout.is_none() {
                self.meter.idle_elapsed_ms += elapsed_ms;
                if self.meter.idle_elapsed_ms >= poker_billing::IDLE_AUTO_PAUSE_SECS * 1_000 {
                    let b_tid = poker_billing::TableId::from(self.metadata.table_id.0.to_string());
                    if let Ok(Some(marker)) = self
                        .ports
                        .billing
                        .evaluate_idle_timeout(
                            b_tid,
                            active_players,
                            self.meter.idle_elapsed_ms / 1_000,
                            now_secs(),
                        )
                        .await
                    {
                        let _ = self
                            .apply_and_broadcast(
                                EngineCommand::PauseTable {
                                    reason: format!("{:?}", marker.reason),
                                    now_ms: cur_ms,
                                },
                                cur_ms,
                            )
                            .await;
                    }
                }
            }
        }
    }

    async fn execute_billing_tick(
        &mut self,
        tick_index: u64,
        ts_secs: u64,
    ) -> Result<TickOutcome, String> {
        let t_ms = now_ms();
        let req = ChargeTickRequest {
            owner_id: poker_billing::UserId::from(self.metadata.owner_id.0.to_string()),
            launched_by: poker_billing::UserId::from(self.metadata.launched_by.0.to_string()),
            club_id: self
                .metadata
                .club_id
                .map(|c| poker_billing::ClubId::from(c.0.to_string())),
            table_id: poker_billing::TableId::from(self.metadata.table_id.0.to_string()),
            tier: self.metadata.tier,
            tick_index,
            region: Some(RegionId::from(self.metadata.region.clone())),
            timestamp_secs: ts_secs,
        };

        let outcome = self.ports.billing.charge_tick(req).await.map_err(|e| {
            crate::telemetry::inc_billing_tick_failure();
            format!("billing charge_tick error: {e:?}")
        })?;

        match &outcome {
            TickOutcome::Charged {
                remaining_balance,
                runway,
                newly_emitted_warning,
                ..
            } => {
                let _ = self.wal.record_billing_tick(tick_index, t_ms).await;
                self.meter.next_tick_index = self.meter.next_tick_index.max(tick_index + 1);
                self.meter.pending_pause_after_hand = None;
                if newly_emitted_warning.is_some() {
                    let notice = ServerEnvelope::new(
                        self.server_seq,
                        t_ms,
                        ServerPayload::Notice(SessionNotice {
                            notice: Some(SessionNoticeKind::LowCreditsWarning(LowCreditsWarning {
                                remaining_minutes: runway.remaining_minutes.unwrap_or(0) as u32,
                                balance_centi_credits: *remaining_balance,
                            })),
                        }),
                    );
                    for c in self.clients.values() {
                        c.outbound.push_envelope(&notice);
                    }
                    if let Some(hook) = &self.ports.on_notify {
                        let mins = runway.remaining_minutes.unwrap_or(0);
                        hook(TableNotificationEvent {
                            recipient_user_ids: vec![self.metadata.owner_id.0],
                            kind: "LOW_HOSTING_CREDITS".to_owned(),
                            club_id: self.metadata.club_id.map(|c| c.0),
                            table_id: Some(self.metadata.table_id.0),
                            title: format!("Low hosting credits: {}", self.metadata.table_name),
                            body: format!(
                                "About {mins} minute(s) of hosting credits remaining ({} centi-credits left).",
                                remaining_balance
                            ),
                            exclude_user_id: None,
                        });
                    }
                }
            }
            TickOutcome::BalanceExhausted { .. } => {
                let reason = "Hosting credits depleted".to_owned();
                if self.wal.state().hand.is_some() || self.pending_runout.is_some() {
                    self.meter.pending_pause_after_hand = Some((reason, true));
                } else {
                    self.pause_with_notice(reason, true, t_ms).await;
                }
            }
            TickOutcome::ManagerCapExceeded { kind, cap, .. } => {
                let reason = format!("Manager spend cap exceeded ({kind:?}: {cap})");
                if self.wal.state().hand.is_some() || self.pending_runout.is_some() {
                    self.meter.pending_pause_after_hand = Some((reason, false));
                } else {
                    self.pause_with_notice(reason, false, t_ms).await;
                }
            }
        }

        Ok(outcome)
    }

    #[allow(clippy::too_many_arguments)]
    fn try_build_pending_runout(
        &self,
        events: &[EngineEvent],
        pre_board_a_len: usize,
        pre_board_b_len: usize,
        pre_street: CoreStreet,
        pre_straddle_seat: Option<u8>,
        non_hand_seats: Vec<StagedRunoutSeat>,
        timestamp_ms: u64,
    ) -> Option<PendingAllInRunout> {
        if self.all_in_runout_step_override_ms == Some(0) || self.pending_runout.is_some() {
            return None;
        }
        if events
            .iter()
            .any(|ev| matches!(ev, EngineEvent::HandStarted { .. }))
        {
            return None;
        }
        let first_board_idx = events
            .iter()
            .position(|ev| matches!(ev, EngineEvent::BoardDealt { .. }))?;
        let last_board_idx = events
            .iter()
            .rposition(|ev| matches!(ev, EngineEvent::BoardDealt { .. }))?;

        let awards = events.iter().find_map(|ev| match ev {
            EngineEvent::PotsAwarded { awards } => Some(awards.as_slice()),
            _ => None,
        })?;
        let record = events.iter().find_map(|ev| match ev {
            EngineEvent::HandCompleted(rec) => Some(rec),
            _ => None,
        })?;

        let board_events: Vec<(u8, CoreStreet, Vec<Card>)> = events
            [first_board_idx..=last_board_idx]
            .iter()
            .filter_map(|ev| match ev {
                EngineEvent::BoardDealt {
                    board_index,
                    street,
                    cards,
                } => Some((*board_index, *street, cards.clone())),
                _ => None,
            })
            .collect();
        if board_events.is_empty() {
            return None;
        }

        let post_events: Vec<EngineEvent> = events[(last_board_idx + 1)..].to_vec();

        // Recover per-seat pot winnings so displayed stacks are pre-payout during the sweat.
        let mut won_by_seat: HashMap<u8, u64> = HashMap::new();
        let mut pot_totals_by_idx: HashMap<usize, u64> = HashMap::new();
        for a in awards {
            *won_by_seat.entry(a.seat).or_insert(0) += a.amount;
            *pot_totals_by_idx.entry(a.pot_index).or_insert(0) += a.amount;
        }

        // Recover pot eligible seats from timeline SidePotFormed entries (or fallback to awards).
        let mut eligible_by_idx: HashMap<usize, Vec<u32>> = HashMap::new();
        for entry in &record.timeline {
            if let TimelineEventKind::SidePotFormed {
                pot_index,
                eligible_seats,
                ..
            } = &entry.kind
            {
                eligible_by_idx.insert(
                    *pot_index,
                    eligible_seats.iter().map(|&s| u32::from(s)).collect(),
                );
            }
        }
        let mut pot_indices: Vec<usize> = pot_totals_by_idx.keys().copied().collect();
        pot_indices.sort_unstable();
        let pots: Vec<PotView> = pot_indices
            .into_iter()
            .map(|idx| {
                let amount = pot_totals_by_idx.get(&idx).copied().unwrap_or(0);
                let eligible_seats = eligible_by_idx.remove(&idx).unwrap_or_else(|| {
                    let mut list: Vec<u32> = awards
                        .iter()
                        .filter(|a| a.pot_index == idx)
                        .map(|a| u32::from(a.seat))
                        .collect();
                    list.sort_unstable();
                    list.dedup();
                    list
                });
                PotView {
                    amount,
                    eligible_seats,
                }
            })
            .collect();

        let state = self.wal.state();
        let mut seats: Vec<StagedRunoutSeat> = Vec::new();
        for p in &record.participants {
            let won = won_by_seat.get(&p.seat).copied().unwrap_or(0);
            let pre_payout_stack = p.ending_stack.saturating_sub(won);
            let is_contender = p.revealed_mask != 0;
            let live_seat = state
                .seats
                .get(p.seat as usize)
                .and_then(|slot| slot.as_ref())
                .filter(|s| s.player_id == p.player_id);
            let connected = live_seat.map_or_else(
                || self.user_conns.contains_key(&p.player_id),
                |s| s.connected,
            );
            let timebank_ms = live_seat.map_or(state.config.timebank_initial_ms, |s| s.timebank_ms);
            let timebank_chips = live_seat.map_or(0, |s| s.timebank_chips);
            let status = if !connected {
                SeatStatus::Disconnected
            } else if !is_contender {
                SeatStatus::Folded
            } else if pre_payout_stack == 0 {
                SeatStatus::AllIn
            } else {
                SeatStatus::Active
            };
            seats.push(StagedRunoutSeat {
                seat: p.seat,
                user_id: p.player_id,
                display_name: p.display_name.clone(),
                pre_payout_stack,
                status,
                hole_cards: p.dealt_hole_cards.clone(),
                hole_card_count: p.dealt_hole_cards.len() as u32,
                timebank_ms,
                timebank_chips,
                is_straddling: pre_straddle_seat == Some(p.seat),
                is_contender,
            });
        }
        seats.extend(non_hand_seats);
        seats.sort_by_key(|s| s.seat);

        let ba_prefix_len = pre_board_a_len.min(record.board_a.len());
        let current_board_a = record.board_a[..ba_prefix_len].to_vec();
        let rit_prefix = if record.is_run_it_twice {
            current_board_a.clone()
        } else {
            Vec::new()
        };
        let current_board_b = if record.is_double_board && !record.is_run_it_twice {
            record
                .board_b
                .as_ref()
                .map(|b| b[..pre_board_b_len.min(b.len())].to_vec())
                .unwrap_or_default()
        } else {
            Vec::new()
        };

        // Group BoardDealt events into visual reveal stages and attach adaptive delays.
        struct RawStage {
            street: CoreStreet,
            board_a_cards: Vec<Card>,
            board_b_cards: Vec<Card>,
            init_rit_board_b: bool,
            is_rit_second_board: bool,
        }
        let mut raw_stages: Vec<RawStage> = Vec::new();
        let mut idx = 0usize;
        let mut saw_rit_b = false;
        while idx < board_events.len() {
            let (b_idx, st, ref cards) = board_events[idx];
            if record.is_double_board && !record.is_run_it_twice && idx + 1 < board_events.len() {
                let (b_idx2, st2, ref cards2) = board_events[idx + 1];
                if b_idx == 0 && b_idx2 == 1 && st == st2 {
                    raw_stages.push(RawStage {
                        street: st,
                        board_a_cards: cards.clone(),
                        board_b_cards: cards2.clone(),
                        init_rit_board_b: false,
                        is_rit_second_board: false,
                    });
                    idx += 2;
                    continue;
                }
            }
            if b_idx == 0 {
                raw_stages.push(RawStage {
                    street: st,
                    board_a_cards: cards.clone(),
                    board_b_cards: Vec::new(),
                    init_rit_board_b: false,
                    is_rit_second_board: false,
                });
            } else {
                let first_b = record.is_run_it_twice && !saw_rit_b;
                saw_rit_b = true;
                raw_stages.push(RawStage {
                    street: st,
                    board_a_cards: Vec::new(),
                    board_b_cards: cards.clone(),
                    init_rit_board_b: first_b,
                    is_rit_second_board: record.is_run_it_twice,
                });
            }
            idx += 1;
        }
        if raw_stages.is_empty() {
            return None;
        }

        let initial_delay_ms = default_stage_delay_ms(
            raw_stages[0].is_rit_second_board,
            Some(raw_stages[0].street),
            self.all_in_runout_step_override_ms,
        );
        let mut stages = VecDeque::with_capacity(raw_stages.len() + 1);
        for i in 0..raw_stages.len() {
            let next_info = raw_stages
                .get(i + 1)
                .map(|nxt| (nxt.is_rit_second_board, Some(nxt.street)))
                .unwrap_or((raw_stages[i].is_rit_second_board, None));
            let base_delay_ms = default_stage_delay_ms(
                next_info.0,
                next_info.1,
                self.all_in_runout_step_override_ms,
            );
            let delay_after_ms = if self.all_in_runout_step_override_ms.is_none()
                && !raw_stages[i].is_rit_second_board
                && next_info.0
            {
                // Extra pause after Run 1's river so players can process Run 1 before Run 2 starts.
                base_delay_ms.max(2_600)
            } else {
                base_delay_ms
            };
            stages.push_back(RunoutStage::DealStreet {
                street: raw_stages[i].street,
                board_a_cards: std::mem::take(&mut raw_stages[i].board_a_cards),
                board_b_cards: std::mem::take(&mut raw_stages[i].board_b_cards),
                init_rit_board_b: raw_stages[i].init_rit_board_b,
                is_rit_second_board: raw_stages[i].is_rit_second_board,
                delay_after_ms,
            });
        }
        stages.push_back(RunoutStage::Finalize);

        let equities_bps = compute_staged_equities(
            record.variant,
            record.hand_id.0,
            record.is_run_it_twice,
            record.is_double_board,
            &rit_prefix,
            &current_board_a,
            &current_board_b,
            &seats,
        );

        Some(PendingAllInRunout {
            hand_id: record.hand_id.0,
            variant: record.variant,
            dealer_seat: record.dealer_seat,
            is_bomb_pot: record.is_bomb_pot,
            is_run_it_twice: record.is_run_it_twice,
            is_double_board: record.is_double_board,
            rit_prefix,
            current_board_a,
            current_board_b,
            current_street: pre_street,
            pots,
            seats,
            equities_bps,
            stages,
            post_events,
            next_step_at_ms: timestamp_ms.saturating_add(initial_delay_ms),
            fairness_hash: record.fairness_hash.clone().unwrap_or_default(),
        })
    }

    fn build_staged_snapshot_envelope(
        &self,
        runout: &PendingAllInRunout,
        viewer: Option<UserId>,
        t_ms: u64,
    ) -> ServerEnvelope {
        let state = self.wal.state();
        let viewer_straddle_opt_in = viewer.is_some_and(|uid| {
            state
                .seats
                .iter()
                .flatten()
                .any(|s| s.player_id == uid && s.straddle_enabled)
        });

        let seats: Vec<SeatView> = runout
            .seats
            .iter()
            .map(|s| {
                let live_seat = state
                    .seats
                    .get(s.seat as usize)
                    .and_then(|slot| slot.as_ref())
                    .filter(|rs| rs.player_id == s.user_id);
                let connected = live_seat.map_or_else(
                    || self.user_conns.contains_key(&s.user_id),
                    |rs| rs.connected,
                );
                let status = if !connected {
                    SeatStatus::Disconnected
                } else {
                    s.status
                };
                let reveal_cards = s.is_contender || viewer == Some(s.user_id);
                let hole_cards = if reveal_cards {
                    s.hole_cards.iter().map(|c| c.0).collect()
                } else {
                    Vec::new()
                };
                let signal = self
                    .user_conns
                    .get(&s.user_id)
                    .and_then(|cid| self.clients.get(cid))
                    .map_or(SignalQuality::Good, |c| c.signal);
                let avatar_id = self
                    .ports
                    .avatars
                    .read()
                    .ok()
                    .and_then(|map| map.get(&s.user_id).cloned())
                    .unwrap_or_default();
                let equity_bps = runout.equities_bps.get(&s.seat).copied();

                let hole_card_count = if !s.is_contender && hole_cards.is_empty() {
                    0
                } else {
                    s.hole_card_count
                };

                let seat_display_name = self
                    .player_display_names
                    .get(&s.user_id)
                    .filter(|name| !name.is_empty())
                    .cloned()
                    .unwrap_or_else(|| s.display_name.clone());

                SeatView {
                    seat: u32::from(s.seat),
                    user_id: s.user_id.0,
                    display_name: seat_display_name,
                    stack: s.pre_payout_stack,
                    street_bet: 0,
                    status,
                    hole_cards,
                    hole_card_count,
                    signal,
                    timebank_remaining_ms: s.timebank_ms as u32,
                    is_straddling: s.is_straddling,
                    avatar_id,
                    equity_bps,
                    timebank_chips: u32::from(s.timebank_chips),
                }
            })
            .collect();

        let snap = TableSnapshot {
            table_id: self.metadata.table_id.0.to_string(),
            table_name: self.metadata.table_name.clone(),
            variant: match runout.variant {
                Variant::Nlh | Variant::Roe => GameVariant::Nlh,
                Variant::Plo4 => GameVariant::Plo4,
            },
            max_seats: u32::from(state.config.max_seats),
            small_blind: state.config.small_blind,
            big_blind: state.config.big_blind,
            ante: state.config.ante,
            hand_id: runout.hand_id,
            street: to_proto_street(runout.current_street),
            dealer_seat: u32::from(runout.dealer_seat),
            acting_seat: None,
            turn_token: 0,
            turn_remaining_ms: 0,
            is_disconnect_grace: false,
            is_paused: state.paused,
            is_double_board: runout.is_double_board
                || (runout.is_run_it_twice && !runout.current_board_b.is_empty()),
            board_a: runout.current_board_a.iter().map(|c| c.0).collect(),
            board_b: if runout.is_run_it_twice {
                runout
                    .current_board_b
                    .iter()
                    .skip(runout.rit_prefix.len())
                    .map(|c| c.0)
                    .collect()
            } else {
                runout.current_board_b.iter().map(|c| c.0).collect()
            },
            pots: runout.pots.clone(),
            seats,
            current_bet: 0,
            min_raise_to: state.config.big_blind,
            waitlist_user_ids: state.waitlist.iter().map(|w| w.player_id.0).collect(),
            rit_offered: false,
            rit_remaining_ms: 0,
            rabbit_hunt_available: false,
            allow_utg_straddle: state.config.allow_utg_straddle,
            allow_mississippi_straddle: state.config.allow_mississippi_straddle,
            viewer_straddle_opt_in,
            is_all_in_runout: true,
            post_hand_remaining_ms: 0,
            is_timebank_active: false,
            is_roe: state.config.variant.is_roe(),
            require_buyin_approval: state.config.require_buyin_approval,
            pending_buyin_request_count: self.pending_chip_requests.len() as u32,
            timebank_chip_ms: state.config.timebank_initial_ms.min(u32::MAX as u64) as u32,
            viewer_pre_action: PreActionKind::PreActionNone,
            viewer_pre_action_amount: 0,
            fairness_hash: runout.fairness_hash.clone(),
            viewer_rathole_min_buyin: viewer
                .and_then(|uid| state.rathole_records.get(&uid))
                .filter(|rec| rec.expires_at_ms > t_ms)
                .map_or(0, |rec| rec.required_min_buyin),
            viewer_rathole_expires_at_ms: viewer
                .and_then(|uid| state.rathole_records.get(&uid))
                .filter(|rec| rec.expires_at_ms > t_ms)
                .map_or(0, |rec| rec.expires_at_ms),
            table_created_at_ms: self.metadata.created_at_ms,
            rit_choices: Vec::new(),
            rit_decision: if runout.is_run_it_twice {
                RitDecisionKind::Twice
            } else {
                rit_decision_from_state(state)
            },
        };

        ServerEnvelope::new(self.server_seq, t_ms, ServerPayload::Snapshot(snap))
    }

    async fn advance_pending_runout_if_due(&mut self, cur_ms: u64) {
        if self.wal.state().paused {
            return;
        }
        let due = self
            .pending_runout
            .as_ref()
            .is_some_and(|r| cur_ms >= r.next_step_at_ms);
        if !due {
            return;
        }
        let Some(mut runout) = self.pending_runout.take() else {
            return;
        };
        let Some(stage) = runout.stages.pop_front() else {
            self.finalize_pending_runout(runout, cur_ms).await;
            return;
        };

        match stage {
            RunoutStage::DealStreet {
                street,
                board_a_cards,
                board_b_cards,
                init_rit_board_b,
                is_rit_second_board,
                delay_after_ms,
            } => {
                if init_rit_board_b {
                    runout.current_board_b = runout.rit_prefix.clone();
                }
                runout.current_board_a.extend_from_slice(&board_a_cards);
                runout.current_board_b.extend_from_slice(&board_b_cards);
                runout.current_street = street;
                runout.equities_bps = compute_staged_equities(
                    runout.variant,
                    runout.hand_id,
                    runout.is_run_it_twice,
                    runout.is_double_board,
                    &runout.rit_prefix,
                    &runout.current_board_a,
                    &runout.current_board_b,
                    &runout.seats,
                );
                let delta_b_cards: Vec<u8> = board_b_cards.iter().map(|c| c.0).collect();
                let pot_total: u64 = runout.pots.iter().map(|p| p.amount).sum();
                let delta = TableDelta {
                    hand_id: runout.hand_id,
                    kind: Some(TableDeltaKind::Deal(DealEvent {
                        street: to_proto_street(street),
                        board_a_cards: board_a_cards.iter().map(|c| c.0).collect(),
                        board_b_cards: delta_b_cards,
                        viewer_hole_cards: Vec::new(),
                        dealer_seat: u32::from(runout.dealer_seat),
                        next_actor_seat: None,
                        turn_remaining_ms: 0,
                        turn_token: 0,
                        is_bomb_pot: runout.is_bomb_pot,
                        is_double_board: runout.is_double_board || is_rit_second_board,
                        pot_total,
                        fairness_hash: runout.fairness_hash.clone(),
                    })),
                };
                self.push_and_broadcast_delta(delta, HashMap::new(), cur_ms);
                runout.next_step_at_ms = cur_ms.saturating_add(delay_after_ms);
                self.pending_runout = Some(runout);
                self.broadcast_snapshots_to_all(cur_ms);
            }
            RunoutStage::Finalize => {
                self.finalize_pending_runout(runout, cur_ms).await;
            }
        }
    }

    async fn finalize_pending_runout(&mut self, runout: PendingAllInRunout, cur_ms: u64) {
        self.pending_runout = None;
        for ev in &runout.post_events {
            self.process_engine_event(ev, &[], false, cur_ms).await;
        }
        self.broadcast_snapshots_to_all(cur_ms);
        self.emit_tournament_events(&runout.post_events, None);

        let funded = self
            .wal
            .state()
            .seats
            .iter()
            .flatten()
            .filter(|s| s.stack > 0 && !s.sitting_out)
            .count();
        if !self.metadata.is_quick_seat
            && !self.meter.billing_activated
            && should_start_billing(funded, self.meter.first_hand_dealt)
        {
            let b_tid = poker_billing::TableId::from(self.metadata.table_id.0.to_string());
            let _ = self
                .ports
                .billing
                .activate_table_billing(b_tid, funded, true)
                .await;
            self.meter.billing_activated = true;
            self.meter.last_meter_ms = cur_ms;
        }

        if self.wal.state().hand.is_none() {
            if let Some((reason, zero_balance)) = self.meter.pending_pause_after_hand.take() {
                Box::pin(self.pause_with_notice(reason, zero_balance, cur_ms)).await;
            }
        }
    }

    async fn flush_pending_runout_now(&mut self, cur_ms: u64) {
        let Some(mut runout) = self.pending_runout.take() else {
            return;
        };
        while let Some(stage) = runout.stages.pop_front() {
            if let RunoutStage::DealStreet {
                street,
                board_a_cards,
                board_b_cards,
                init_rit_board_b,
                is_rit_second_board,
                ..
            } = stage
            {
                if init_rit_board_b {
                    runout.current_board_b = runout.rit_prefix.clone();
                }
                runout.current_board_a.extend_from_slice(&board_a_cards);
                runout.current_board_b.extend_from_slice(&board_b_cards);
                runout.current_street = street;
                let delta_b_cards: Vec<u8> = board_b_cards.iter().map(|c| c.0).collect();
                let pot_total: u64 = runout.pots.iter().map(|p| p.amount).sum();
                let delta = TableDelta {
                    hand_id: runout.hand_id,
                    kind: Some(TableDeltaKind::Deal(DealEvent {
                        street: to_proto_street(street),
                        board_a_cards: board_a_cards.iter().map(|c| c.0).collect(),
                        board_b_cards: delta_b_cards,
                        viewer_hole_cards: Vec::new(),
                        dealer_seat: u32::from(runout.dealer_seat),
                        next_actor_seat: None,
                        turn_remaining_ms: 0,
                        turn_token: 0,
                        is_bomb_pot: runout.is_bomb_pot,
                        is_double_board: runout.is_double_board || is_rit_second_board,
                        pot_total,
                        fairness_hash: runout.fairness_hash.clone(),
                    })),
                };
                self.push_and_broadcast_delta(delta, HashMap::new(), cur_ms);
            }
        }
        self.finalize_pending_runout(runout, cur_ms).await;
    }
}

fn rit_choices_from_state(state: &TableState) -> Vec<RitSeatChoice> {
    let Some(rit) = state.hand.as_ref().and_then(|h| h.rit_offer.as_ref()) else {
        return Vec::new();
    };
    rit.responses
        .iter()
        .map(|&(seat, resp)| RitSeatChoice {
            seat: u32::from(seat),
            choice: match resp {
                None => RitChoiceKind::Pending,
                Some(true) => RitChoiceKind::Twice,
                Some(false) => RitChoiceKind::Once,
            },
        })
        .collect()
}

fn rit_decision_from_state(state: &TableState) -> RitDecisionKind {
    if let Some(hand) = state.hand.as_ref() {
        if hand.rit_offer.is_some() {
            return RitDecisionKind::None;
        }
        return if hand.is_run_it_twice {
            RitDecisionKind::Twice
        } else {
            RitDecisionKind::None
        };
    }
    let Some(last) = state.last_hand.as_ref() else {
        return RitDecisionKind::None;
    };
    if last.record.is_run_it_twice {
        return RitDecisionKind::Twice;
    }
    if last.record.timeline.iter().any(|t| {
        matches!(
            t.kind,
            TimelineEventKind::RitConsent {
                accepted: false,
                ..
            }
        )
    }) {
        return RitDecisionKind::Once;
    }
    RitDecisionKind::None
}

#[allow(clippy::too_many_arguments)]
fn compute_staged_equities(
    variant: Variant,
    hand_id: u64,
    is_run_it_twice: bool,
    is_double_board: bool,
    rit_prefix: &[Card],
    current_board_a: &[Card],
    current_board_b: &[Card],
    seats: &[StagedRunoutSeat],
) -> HashMap<u8, u32> {
    let contenders: Vec<&StagedRunoutSeat> = seats
        .iter()
        .filter(|s| s.is_contender && !s.hole_cards.is_empty())
        .collect();
    if contenders.len() < 2 {
        return HashMap::new();
    }

    let eq_variant = match variant {
        Variant::Nlh | Variant::Roe => EquityVariant::Nlh,
        Variant::Plo4 => EquityVariant::Plo4,
    };
    let hand_slices: Vec<&[Card]> = contenders.iter().map(|s| s.hole_cards.as_slice()).collect();
    let n = contenders.len();
    let mut map = HashMap::with_capacity(n);

    if is_run_it_twice && !current_board_b.is_empty() {
        let dead = &current_board_a[rit_prefix.len().min(current_board_a.len())..];
        let mut out = vec![0u32; n];
        if compute_all_in_equity_bps(
            eq_variant,
            &hand_slices,
            current_board_b,
            dead,
            hand_id ^ (current_board_b.len() as u64),
            &mut out,
        )
        .is_ok()
        {
            for (c, &bps) in contenders.iter().zip(out.iter()) {
                map.insert(c.seat, bps);
            }
        }
    } else if is_double_board && !is_run_it_twice && !current_board_b.is_empty() {
        let mut out_a = vec![0u32; n];
        let mut out_b = vec![0u32; n];
        let ok_a = compute_all_in_equity_bps(
            eq_variant,
            &hand_slices,
            current_board_a,
            current_board_b,
            hand_id ^ ((current_board_a.len() as u64) << 8),
            &mut out_a,
        )
        .is_ok();
        let ok_b = compute_all_in_equity_bps(
            eq_variant,
            &hand_slices,
            current_board_b,
            current_board_a,
            hand_id ^ ((current_board_b.len() as u64) << 16),
            &mut out_b,
        )
        .is_ok();
        if ok_a && ok_b {
            for (idx, c) in contenders.iter().enumerate() {
                map.insert(c.seat, (out_a[idx] + out_b[idx]) / 2);
            }
        }
    } else {
        let mut out = vec![0u32; n];
        if compute_all_in_equity_bps(
            eq_variant,
            &hand_slices,
            current_board_a,
            &[],
            hand_id ^ (current_board_a.len() as u64),
            &mut out,
        )
        .is_ok()
        {
            for (c, &bps) in contenders.iter().zip(out.iter()) {
                map.insert(c.seat, bps);
            }
        }
    }

    map
}

fn materialize_delta_for_viewer(entry: &BufferedDelta, viewer: Option<UserId>) -> ServerEnvelope {
    let mut delta = entry.delta.clone();
    if let Some(TableDeltaKind::Deal(ref mut deal)) = delta.kind {
        if let Some(v) = viewer {
            if let Some(cards) = entry.viewer_hole_cards.get(&v) {
                deal.viewer_hole_cards = cards.clone();
            }
        }
    }
    ServerEnvelope::new(
        entry.server_seq,
        entry.server_time_ms,
        ServerPayload::Delta(delta),
    )
}

fn current_pot_total(state: &TableState) -> u64 {
    let pots: u64 = state
        .hand
        .as_ref()
        .map_or(0, |h| h.pots.iter().map(|p| p.amount).sum());
    let street: u64 = state.seats.iter().flatten().map(|s| s.street_bet).sum();
    pots + street
}

const fn to_proto_street(s: CoreStreet) -> ProtoStreet {
    match s {
        CoreStreet::Preflop => ProtoStreet::Preflop,
        CoreStreet::Flop => ProtoStreet::Flop,
        CoreStreet::Turn => ProtoStreet::Turn,
        CoreStreet::River => ProtoStreet::River,
    }
}

/// Helper to create a [`WalSnapshotRecord`] alias re-export check.
#[allow(dead_code)]
fn _assert_wal_types(_: WalSnapshotRecord) {}

#[cfg(test)]
mod tests {
    use super::{generate_auto_deal_seed, read_os_seed_from_path};

    #[test]
    fn auto_deal_seed_reads_os_csprng_and_fails_closed_on_missing_or_short_source() {
        let seed = generate_auto_deal_seed().expect("/dev/urandom should supply 32 bytes");
        assert_ne!(seed, [0u8; 32]);

        let err = read_os_seed_from_path(std::path::Path::new(
            "/nonexistent_csprng_device_path_for_test",
        ))
        .expect_err("missing entropy source must fail closed instead of falling back");
        assert_eq!(err.kind(), std::io::ErrorKind::NotFound);

        let err_short = read_os_seed_from_path(std::path::Path::new("/dev/null"))
            .expect_err("truncated entropy source must fail closed");
        assert_eq!(err_short.kind(), std::io::ErrorKind::UnexpectedEof);
    }

    #[tokio::test]
    async fn quick_seat_recovery_keeps_bots_online_heals_stuck_wal_and_auto_resumes() {
        use super::*;
        use crate::quick_seat_bots::QUICK_SEAT_PERSONAS;
        use crate::server::ServerServices;
        use poker_core::{TableConfig, TableId, Variant};
        use poker_proto::{ClientEnvelope, ClientPayload, JoinOrResume};
        use poker_wal::{SnapshotPolicy, WalTableSession};

        let (services, _, _, _, _, wal_store, _) = ServerServices::in_memory();
        let tid = TableId(909);
        let hero_uid = UserId(77);
        let bot_a = QUICK_SEAT_PERSONAS[0].user_id();
        let bot_b = QUICK_SEAT_PERSONAS[1].user_id();
        let cfg = TableConfig {
            variant: Variant::Nlh,
            max_seats: 9,
            small_blind: 10,
            big_blind: 20,
            ante: 0,
            big_blind_ante: false,
            min_buyin: 400,
            max_buyin: 4_000,
            action_clock_ms: Some(20_000),
            timebank_initial_ms: 15_000,
            timebank_max_chips: 3,
            timebank_replenish_hands: 10,
            disconnect_grace_ms: 10_000,
            allow_utg_straddle: true,
            allow_mississippi_straddle: false,
            allow_run_it_twice: true,
            bomb_pot_rule: None,
            allow_rabbit_hunt: true,
            require_buyin_approval: false,
            club_pool_bps: 0,
            club_pool_cap_chips: 0,
            club_pool_no_flop_no_drop: true,
            tournament_mode: false,
        };
        let mut session = WalTableSession::create(
            SharedWalStore(wal_store.clone()),
            tid,
            None,
            cfg,
            1_000,
            SnapshotPolicy::default(),
        )
        .await
        .expect("create wal session");
        for (uid, name, seat) in [
            (hero_uid, "Shekhar", 0),
            (bot_a, "Vikram", 2),
            (bot_b, "Aria", 5),
        ] {
            let _ = session
                .apply_command(
                    EngineCommand::SeatPlayer {
                        player_id: uid,
                        display_name: name.to_owned(),
                        seat,
                        buyin: 2_000,
                        now_ms: 1_000,
                    },
                    1_000,
                )
                .await
                .unwrap();
        }
        let _ = session
            .apply_command(
                EngineCommand::StartHand {
                    rng_seed: [5u8; 32],
                    force_bomb_pot: false,
                    now_ms: 1_100,
                },
                1_100,
            )
            .await
            .unwrap();
        // Simulate a prior buggy restart that saved bot_a offline and paused the table.
        let _ = session
            .apply_command(
                EngineCommand::SetConnectionState {
                    player_id: bot_a,
                    connected: false,
                    now_ms: 2_000,
                },
                2_000,
            )
            .await
            .unwrap();
        let _ = session
            .apply_command(
                EngineCommand::PauseTable {
                    reason: "Server recovered from outage".to_owned(),
                    now_ms: 2_000,
                },
                2_000,
            )
            .await
            .unwrap();
        session.save_snapshot(2_000, None).await.unwrap();

        let (recovered_wal, _) = WalTableSession::recover(
            SharedWalStore(wal_store),
            tid,
            25_000,
            SnapshotPolicy::default(),
            None,
        )
        .await
        .expect("recover wal");
        let meta = TableMetadata {
            table_id: tid,
            club_id: None,
            table_name: "NLH 10/20".to_owned(),
            owner_id: hero_uid,
            launched_by: hero_uid,
            tier: poker_billing::TableTier::Standard,
            region: "sin".to_owned(),
            room_code: None,
            created_at_ms: 1_000,
            is_quick_seat: true,
            tournament_id: None,
            tournament_name: None,
            co_host_user_ids: Vec::new(),
        };
        let ports = ActorPorts {
            clubs: services.clubs,
            ledger: services.ledger,
            billing: services.billing,
            history_sink: services.history_sink,
            directory: services.directory,
            moderation: services.moderation,
            on_session_closed: None,
            on_runtime_state_changed: None,
            on_notify: None,
            avatars: services.avatars,
            on_quick_seat_expired: None,
            quick_seat_llm: None,
            on_tournament_event: None,
            wal_cipher: None,
        };
        let mut actor = TableActor::new(recovered_wal, meta, "node-1".to_owned(), ports, 1);
        actor.recover_on_boot(25_000, true, 23_000).await;

        for seat in actor.wal.state().seats.iter().flatten() {
            if crate::quick_seat_bots::is_quick_seat_bot_id(seat.player_id) {
                assert!(
                    seat.connected,
                    "Quick Seat bot {} must always be online after recovery",
                    seat.display_name
                );
            } else {
                assert!(
                    !seat.connected,
                    "real human should be marked offline until WS reconnects"
                );
            }
        }
        assert!(actor.wal.state().paused);
        assert!(actor.recovery_auto_paused);

        let outbound = BoundedWsOutbound::new();
        let res = actor
            .handle_client_join(
                ConnId(1),
                hero_uid,
                JoinOrResume {
                    table_id: tid.0.to_string(),
                    auth_jwt: String::new(),
                    last_seen_server_seq: 0,
                    take_over: false,
                    client_protocol_version: 1,
                },
                outbound,
            )
            .await;
        assert!(res.is_ok());
        assert!(
            !actor.wal.state().paused,
            "Quick Seat table must auto-resume immediately when human reconnects"
        );
        let _ = ClientEnvelope {
            client_msg_id: 0,
            payload: Option::<ClientPayload>::None,
        };
    }
}
