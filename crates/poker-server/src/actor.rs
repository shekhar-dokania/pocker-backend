//! Single-writer `TableActor`, delta ring buffer (`N = 128`), `SessionMeter`, and proto projection.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::Duration;

use tokio::sync::{mpsc as tokio_mpsc, oneshot};

use poker_auth::{ConnId, ModerationContext, ModerationFilter};
use poker_billing::{
    should_start_billing, BillingPort, ChargeTickRequest, RegionId, TableTier, TickOutcome,
};
use poker_clubs::{ClubPort, FloorPermission};
use poker_core::{
    project_view, BetAction, ClubId, EngineCommand, EngineEvent, GrantId, PlayerView,
    ProjectedHoleCards, ShowMask as CoreShowMask, Street as CoreStreet, TableConfig, TableId,
    TablePhase, TableState, UserId, Variant,
};
use poker_history::HistorySink;
use poker_ledger::{LedgerPort, PlayerSessionClose, SessionId, TransferId};
use poker_proto::{
    plan_hydration, ActionAck, ActionApplied, ActionKind, ActionRejectReason, BoardPotAward,
    ChatContent, ChatEvent, ClientEnvelope, ClientPayload, DealEvent, DoubleBoardAwardEvent,
    FloorControlKind, GameVariant, HydrationPlan, JoinOrResume, LowCreditsWarning,
    ModerationNotice, Pong, PotView, RabbitHuntEvent, RevealedHand, RitOfferEvent, SeatSignal,
    SeatStatus, SeatView, ServerEnvelope, ServerPayload, SessionNotice, SessionNoticeKind,
    ShowMask as ProtoShowMask, SignalMapUpdate, SignalQuality, Street as ProtoStreet, TableDelta,
    TableDeltaKind, TablePausedNotice, TableSnapshot, TakenOverByNewDevice,
    DELTA_RING_BUFFER_CAPACITY,
};
use poker_wal::{
    BoxFuture as WalBoxFuture, SnapshotPolicy, WalEntry, WalError, WalSnapshotRecord, WalStore,
    WalTableSession,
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
}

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
    /// Retrieve current `server_seq` and `wal_seq` diagnostics.
    Diagnostics {
        /// Reply channel `(server_seq, wal_seq)`.
        reply: mpsc::Sender<(u64, u64)>,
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
}

/// Handle to a running single-writer [`TableActor`].
#[derive(Clone)]
pub struct TableActorHandle {
    /// Table ID.
    pub table_id: TableId,
    /// Metadata snapshot.
    pub metadata: TableMetadata,
    /// Channel to send messages to the actor task.
    pub tx: tokio_mpsc::UnboundedSender<ActorInput>,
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
            .send(ActorInput::EngineCmd {
                cmd,
                timestamp_ms,
                reply,
            })
            .map_err(|_| "table actor offline".to_owned())?;
        rx.recv()
            .map_err(|_| "table actor dropped reply".to_owned())?
    }

    /// Fetch a strictly redacted [`PlayerView`] from the actor.
    pub fn project_view(&self, viewer: Option<UserId>) -> Result<PlayerView, String> {
        let (reply, rx) = mpsc::channel();
        self.tx
            .send(ActorInput::ProjectView { viewer, reply })
            .map_err(|_| "table actor offline".to_owned())?;
        rx.recv()
            .map_err(|_| "table actor dropped reply".to_owned())
    }

    /// Async version of [`TableActorHandle::project_view`] for Tokio request handlers.
    pub async fn project_view_async(&self, viewer: Option<UserId>) -> Result<PlayerView, String> {
        let handle = self.clone();
        tokio::task::spawn_blocking(move || handle.project_view(viewer))
            .await
            .map_err(|e| format!("project_view join error: {e}"))?
    }

    /// Trigger a 15-minute billing tick on this table.
    pub fn trigger_billing_tick(
        &self,
        tick_index: u64,
        now_secs: u64,
    ) -> Result<TickOutcome, String> {
        let (reply, rx) = mpsc::channel();
        self.tx
            .send(ActorInput::TriggerBillingTick {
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
            .send(ActorInput::Diagnostics { reply })
            .map_err(|_| "table actor offline".to_owned())?;
        rx.recv()
            .map_err(|_| "table actor dropped reply".to_owned())
    }

    /// Crash the actor loop immediately (simulating worker `SIGKILL`).
    pub fn crash(&self) {
        self.alive.store(false, Ordering::SeqCst);
        let _ = self.tx.send(ActorInput::CrashImmediately);
    }

    /// Gracefully shut down the actor.
    pub fn shutdown(&self) {
        self.alive.store(false, Ordering::SeqCst);
        let _ = self.tx.send(ActorInput::Shutdown);
    }

    /// Gracefully flush WAL state and shut down the actor asynchronously.
    pub async fn shutdown_and_flush(&self) {
        self.alive.store(false, Ordering::SeqCst);
        let (reply, rx) = oneshot::channel();
        if self.tx.send(ActorInput::FlushAndShutdown { reply }).is_ok() {
            let _ = rx.await;
        }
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

    Ok(spawn_actor_loop(wal_session, metadata, node_id, ports, 0))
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
    let (wal_session, downtime_ms) = block_on(WalTableSession::recover(
        wal_store,
        metadata.table_id,
        recovery_now_ms,
        SnapshotPolicy::default(),
        None,
    ))
    .map_err(|e| format!("wal recover failed: {e}"))?;

    let handle = spawn_actor_loop(wal_session, metadata, node_id, ports, initial_server_seq);
    Ok((handle, downtime_ms))
}

fn spawn_actor_loop(
    wal_session: WalTableSession<SharedWalStore>,
    metadata: TableMetadata,
    node_id: String,
    ports: ActorPorts,
    initial_server_seq: u64,
) -> TableActorHandle {
    let (tx, mut rx) = tokio_mpsc::unbounded_channel();
    let alive = Arc::new(AtomicBool::new(true));
    let alive_clone = Arc::clone(&alive);
    let table_id = metadata.table_id;
    let meta_clone = metadata.clone();

    spawn_task(async move {
        let mut actor =
            TableActor::new(wal_session, meta_clone, node_id, ports, initial_server_seq);
        let mut last_lease_renew_ms = now_ms();
        let start = tokio::time::Instant::now() + Duration::from_millis(50);
        let mut interval = tokio::time::interval_at(start, Duration::from_millis(50));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                biased;
                maybe_msg = rx.recv() => {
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
                            for c in actor.clients.values() {
                                c.outbound.close();
                            }
                            break;
                        }
                        Some(ActorInput::FlushAndShutdown { reply }) => {
                            alive_clone.store(false, Ordering::SeqCst);
                            let _ = actor.wal.save_snapshot(now_ms(), None).await;
                            for c in actor.clients.values() {
                                c.outbound.close();
                            }
                            let _ = reply.send(());
                            break;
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
                _ = interval.tick() => {
                    let cur_ms = now_ms();
                    actor.on_timer_tick(cur_ms).await;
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
    /// Tracks players' cumulative buy-ins in this table session for `SessionChipRecord`.
    session_chips_in: HashMap<UserId, u64>,
    session_started_ms: HashMap<UserId, u64>,
}

impl TableActor {
    fn new(
        wal: WalTableSession<SharedWalStore>,
        metadata: TableMetadata,
        node_id: String,
        ports: ActorPorts,
        initial_server_seq: u64,
    ) -> Self {
        let mut meter = SessionMeter::default();
        if wal.state().hand_counter > 0 {
            meter.first_hand_dealt = true;
            meter.billing_activated = true;
        }
        if let Some(max_tick) = wal.applied_billing_ticks().iter().max() {
            meter.next_tick_index = max_tick + 1;
        }
        meter.last_meter_ms = now_ms();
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
            last_wal_session_id: 1,
            session_chips_in: HashMap::new(),
            session_started_ms: HashMap::new(),
        }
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
                let res = self.apply_and_broadcast(cmd, timestamp_ms).await;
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
            ActorInput::Diagnostics { reply } => {
                let _ = reply.send((self.server_seq, self.wal.wal_seq()));
            }
            ActorInput::CrashImmediately
            | ActorInput::Shutdown
            | ActorInput::FlushAndShutdown { .. } => {}
        }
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
        }

        // Ensure seated user is marked connected if they previously disconnected.
        let is_seated_disconnected = self
            .wal
            .state()
            .seats
            .iter()
            .flatten()
            .any(|s| s.player_id == user_id && !s.connected);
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
        }

        // Hydrate client via delta replay (N=128) or full redacted TableSnapshot.
        let oldest_seq = self.delta_ring.front().map(|d| d.server_seq);
        match plan_hydration(join.last_seen_server_seq, oldest_seq, self.server_seq) {
            HydrationPlan::UpToDate => {}
            HydrationPlan::ReplayDeltas { from_seq, to_seq } => {
                for entry in &self.delta_ring {
                    if entry.server_seq >= from_seq && entry.server_seq <= to_seq {
                        let env = materialize_delta_for_viewer(entry, Some(user_id));
                        outbound.push_envelope(&env);
                    }
                }
            }
            HydrationPlan::SendSnapshot { .. } => {
                let snap_env = self.build_snapshot_envelope(Some(user_id), t_ms);
                outbound.push_envelope(&snap_env);
            }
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
                        EngineCommand::SetConnectionState {
                            player_id: user_id,
                            connected: false,
                            now_ms: t_ms,
                        },
                        t_ms,
                    )
                    .await;
            }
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
            }
            ClientPayload::RabbitHunt(_) => {
                let _ = self
                    .apply_and_broadcast(
                        EngineCommand::RequestRabbitHunt {
                            player_id: user_id,
                            now_ms: t_ms,
                        },
                        t_ms,
                    )
                    .await;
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

    async fn handle_floor_command(
        &mut self,
        _conn_id: ConnId,
        actor: UserId,
        kind: FloorControlKind,
        t_ms: u64,
    ) {
        let perm = match &kind {
            FloorControlKind::Kick(k) if k.ban_from_club => FloorPermission::ManageMembers,
            _ => FloorPermission::ManageTableFloor,
        };

        let authorized = if let Some(cid) = self.metadata.club_id {
            self.ports
                .clubs
                .authorize_floor_action(
                    poker_auth::ClubId(cid.0),
                    poker_auth::UserId(actor.0),
                    perm,
                )
                .await
                .is_ok()
        } else {
            actor == self.metadata.owner_id || actor == self.metadata.launched_by
        };

        if !authorized {
            return;
        }

        match kind {
            FloorControlKind::Pause(p) => {
                let cmd = if p.paused {
                    EngineCommand::PauseTable {
                        reason: p.reason,
                        now_ms: t_ms,
                    }
                } else {
                    EngineCommand::ResumeTable { now_ms: t_ms }
                };
                let _ = self.apply_and_broadcast(cmd, t_ms).await;
            }
            FloorControlKind::BombPot(bp) => {
                let _ = self
                    .apply_and_broadcast(
                        EngineCommand::QueueBombPot {
                            ante: Some(bp.ante),
                            double_board: Some(bp.double_board),
                            now_ms: t_ms,
                        },
                        t_ms,
                    )
                    .await;
            }
            FloorControlKind::AdjustStack(adj) => {
                let _ = self
                    .apply_and_broadcast(
                        EngineCommand::AdjustStack {
                            seat: adj.seat as u8,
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
                let _ = self
                    .apply_and_broadcast(
                        EngineCommand::StandUp {
                            player_id: UserId(k.user_id),
                            now_ms: t_ms,
                        },
                        t_ms,
                    )
                    .await;
            }
            FloorControlKind::ApproveBuyIn(ab) => {
                if let Ok(req_id) = ab.request_id.parse::<u64>() {
                    let _ = self
                        .ports
                        .ledger
                        .decide_chip_request(
                            TransferId(req_id),
                            poker_ledger::UserId(actor.0),
                            ab.approved,
                        )
                        .await;
                    if ab.approved {
                        let _ = self
                            .apply_and_broadcast(
                                EngineCommand::ApplyStackGrant {
                                    player_id: UserId(ab.user_id),
                                    amount: ab.amount,
                                    grant_id: GrantId(req_id),
                                    now_ms: t_ms,
                                },
                                t_ms,
                            )
                            .await;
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
            .unwrap_or((0, format!("u{}", user_id.0)));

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

    async fn apply_and_broadcast(
        &mut self,
        cmd: EngineCommand,
        timestamp_ms: u64,
    ) -> Result<Vec<EngineEvent>, String> {
        let events = self
            .wal
            .apply_command(cmd, timestamp_ms)
            .await
            .map_err(|e| format!("{e}"))?;

        for ev in &events {
            self.process_engine_event(ev, timestamp_ms).await;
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
        if !self.meter.billing_activated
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

        if self.wal.state().hand.is_none() {
            if let Some((reason, zero_balance)) = self.meter.pending_pause_after_hand.take() {
                self.pause_with_notice(reason, zero_balance, timestamp_ms)
                    .await;
            }
        }

        Ok(events)
    }

    async fn pause_with_notice(&mut self, reason: String, zero_balance: bool, t_ms: u64) {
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

    async fn process_engine_event(&mut self, ev: &EngineEvent, t_ms: u64) {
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
                player_id, buyin, ..
            } => {
                *self.session_chips_in.entry(*player_id).or_insert(0) += *buyin;
                self.session_started_ms.entry(*player_id).or_insert(t_ms);
            }
            EngineEvent::StackGrantApplied {
                player_id, amount, ..
            } => {
                *self.session_chips_in.entry(*player_id).or_insert(0) += *amount;
            }
            EngineEvent::PlayerStoodUp {
                player_id, cashout, ..
            } => {
                if let Some(cid) = self.metadata.club_id {
                    let chips_in = self.session_chips_in.remove(player_id).unwrap_or(0);
                    self.session_started_ms.remove(player_id);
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
                            chips_out: *cashout,
                            hands_played: self.wal.state().hand_counter as u32,
                            closed_at: t_ms,
                        })
                        .await;
                    let _ = self
                        .wal
                        .record_ledger_grant(poker_wal::TransferId(tx_id.0), t_ms)
                        .await;
                }
            }
            EngineEvent::HandStarted {
                hand_id: hid,
                dealer_seat,
                is_bomb_pot,
                is_double_board,
                ..
            } => {
                self.meter.first_hand_dealt = true;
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
                        })),
                    };
                    self.push_and_broadcast_delta(delta, HashMap::new(), t_ms);
                }
            }
            EngineEvent::RitOffered {
                contenders,
                deadline_ms,
            } => {
                let delta = TableDelta {
                    hand_id,
                    kind: Some(TableDeltaKind::RitOffer(RitOfferEvent {
                        timeout_ms: deadline_ms.saturating_sub(t_ms) as u32,
                        eligible_seats: contenders.iter().map(|&s| u32::from(s)).collect(),
                        is_resolved: false,
                        accepted: false,
                    })),
                };
                self.push_and_broadcast_delta(delta, HashMap::new(), t_ms);
            }
            EngineEvent::RitResolved { accepted } => {
                let delta = TableDelta {
                    hand_id,
                    kind: Some(TableDeltaKind::RitOffer(RitOfferEvent {
                        timeout_ms: 0,
                        eligible_seats: Vec::new(),
                        is_resolved: true,
                        accepted: *accepted,
                    })),
                };
                self.push_and_broadcast_delta(delta, HashMap::new(), t_ms);
            }
            EngineEvent::PotsAwarded { awards } => {
                let proto_awards: Vec<BoardPotAward> = awards
                    .iter()
                    .map(|a| BoardPotAward {
                        board_index: u32::from(a.board_index),
                        pot_index: a.pot_index as u32,
                        winner_seats: vec![u32::from(a.seat)],
                        amount_each: a.amount,
                        odd_chip_seat: None,
                        hand_description: String::new(),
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
                let delta = TableDelta {
                    hand_id,
                    kind: Some(TableDeltaKind::DoubleBoardAward(DoubleBoardAwardEvent {
                        awards: proto_awards,
                        revealed_hands,
                    })),
                };
                self.push_and_broadcast_delta(delta, HashMap::new(), t_ms);
            }
            EngineEvent::RabbitHuntRevealed { cards, not_dealt } => {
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
            }
            EngineEvent::HandCompleted(record) => {
                self.ports.history_sink.enqueue_hand_record(record.clone());
            }
            EngineEvent::TablePaused { reason } if !self.meter.suppress_next_pause_notice => {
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

    fn build_snapshot_envelope(&self, viewer: Option<UserId>, t_ms: u64) -> ServerEnvelope {
        let state = self.wal.state();
        let pv = project_view(state, viewer);
        let street = match pv.phase {
            TablePhase::AwaitingRitConsent => ProtoStreet::RitConsent,
            TablePhase::BetweenHands | TablePhase::WaitingForHand => {
                if pv.board_a.len() == 5 {
                    ProtoStreet::Showdown
                } else {
                    ProtoStreet::Waiting
                }
            }
            TablePhase::Betting => pv.street.map_or(ProtoStreet::Preflop, to_proto_street),
        };
        let turn_remaining_ms = pv
            .grace_deadline_ms
            .or(pv.action_deadline_ms)
            .map_or(0, |dl| dl.saturating_sub(t_ms) as u32);
        let rit_remaining_ms = pv
            .rit_deadline_ms
            .map_or(0, |dl| dl.saturating_sub(t_ms) as u32);
        let straddle_seat = state.hand.as_ref().and_then(|h| h.straddle.map(|(s, _)| s));

        let seats = pv
            .seats
            .iter()
            .flatten()
            .map(|s| {
                let (hole_cards, hole_card_count) = match &s.hole_cards {
                    ProjectedHoleCards::NotDealt => (Vec::new(), 0),
                    ProjectedHoleCards::Cards(cards) => (
                        cards.iter().flatten().map(|c| c.0).collect(),
                        cards.len() as u32,
                    ),
                };
                let status = if !s.connected {
                    SeatStatus::Disconnected
                } else if s.folded {
                    SeatStatus::Folded
                } else if s.all_in {
                    SeatStatus::AllIn
                } else if s.sitting_out {
                    SeatStatus::SittingOut
                } else {
                    SeatStatus::Active
                };
                let signal = self
                    .user_conns
                    .get(&s.player_id)
                    .and_then(|cid| self.clients.get(cid))
                    .map_or(SignalQuality::Good, |c| c.signal);

                SeatView {
                    seat: u32::from(s.seat),
                    user_id: s.player_id.0,
                    display_name: s.display_name.clone(),
                    stack: s.stack,
                    street_bet: s.street_bet,
                    status,
                    hole_cards,
                    hole_card_count,
                    signal,
                    timebank_remaining_ms: s.timebank_ms as u32,
                    is_straddling: straddle_seat == Some(s.seat),
                }
            })
            .collect();

        let pots = pv
            .pots
            .iter()
            .map(|p| PotView {
                amount: p.amount,
                eligible_seats: p.eligible_seats.iter().map(|&s| u32::from(s)).collect(),
            })
            .collect();

        let snap = TableSnapshot {
            table_id: self.metadata.table_id.0.to_string(),
            table_name: self.metadata.table_name.clone(),
            variant: match pv.config.variant {
                Variant::Nlh => GameVariant::Nlh,
                Variant::Plo4 => GameVariant::Plo4,
            },
            max_seats: u32::from(pv.config.max_seats),
            small_blind: pv.config.small_blind,
            big_blind: pv.config.big_blind,
            ante: pv.config.ante,
            hand_id: pv.current_hand_id.map_or(0, |h| h.0),
            street,
            dealer_seat: u32::from(pv.dealer_seat.unwrap_or(0)),
            acting_seat: pv.acting_seat.map(u32::from),
            turn_token: pv.turn_token.unwrap_or(0),
            turn_remaining_ms,
            is_disconnect_grace: pv.grace_deadline_ms.is_some(),
            is_paused: pv.paused,
            is_double_board: pv.board_b.is_some(),
            board_a: pv.board_a.iter().map(|c| c.0).collect(),
            board_b: pv.board_b.unwrap_or_default().iter().map(|c| c.0).collect(),
            pots,
            seats,
            current_bet: pv.current_bet,
            min_raise_to: pv.current_bet + pv.min_raise_increment,
            waitlist_user_ids: pv.waitlist.iter().map(|u| u.0).collect(),
            rit_offered: pv.phase == TablePhase::AwaitingRitConsent,
            rit_remaining_ms,
            rabbit_hunt_available: self
                .wal
                .state()
                .last_hand
                .as_ref()
                .is_some_and(|l| l.ended_early_no_showdown && l.rabbit_hunt_cards.is_none()),
        };

        ServerEnvelope::new(self.server_seq, t_ms, ServerPayload::Snapshot(snap))
    }

    async fn on_timer_tick(&mut self, cur_ms: u64) {
        // Drive core FSM timers when a hand or waitlist offer is active.
        let needs_fsm_tick = !self.wal.state().paused
            && (self.wal.state().hand.is_some()
                || self
                    .wal
                    .state()
                    .waitlist
                    .iter()
                    .any(|w| w.claim_deadline_ms.is_some()));
        if needs_fsm_tick {
            let _ = self
                .apply_and_broadcast(EngineCommand::Tick { now_ms: cur_ms }, cur_ms)
                .await;
        }

        // Advance SessionMeter only when active and unpaused (excluding downtime).
        let elapsed_ms = cur_ms.saturating_sub(self.meter.last_meter_ms);
        self.meter.last_meter_ms = cur_ms;

        if self.meter.billing_activated && !self.wal.state().paused {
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
                    self.meter.next_tick_index += 1;
                    let _ = self.execute_billing_tick(tick_idx, now_secs()).await;
                }
            } else {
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

        let outcome = self
            .ports
            .billing
            .charge_tick(req)
            .await
            .map_err(|e| format!("billing charge_tick error: {e:?}"))?;

        match &outcome {
            TickOutcome::Charged {
                remaining_balance,
                runway,
                newly_emitted_warning,
                ..
            } => {
                let _ = self.wal.record_billing_tick(tick_index, t_ms).await;
                self.meter.next_tick_index = self.meter.next_tick_index.max(tick_index + 1);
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
                }
            }
            TickOutcome::BalanceExhausted { .. } => {
                let reason = "Hosting credits depleted".to_owned();
                if self.wal.state().hand.is_some() {
                    self.meter.pending_pause_after_hand = Some((reason, true));
                } else {
                    self.pause_with_notice(reason, true, t_ms).await;
                }
            }
            TickOutcome::ManagerCapExceeded { kind, cap, .. } => {
                let reason = format!("Manager spend cap exceeded ({kind:?}: {cap})");
                if self.wal.state().hand.is_some() {
                    self.meter.pending_pause_after_hand = Some((reason, false));
                } else {
                    self.pause_with_notice(reason, false, t_ms).await;
                }
            }
        }

        Ok(outcome)
    }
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
