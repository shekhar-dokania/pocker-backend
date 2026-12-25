//! `PokerServer`, `ServerServices`, `ServerHandle`, HTTP endpoints, and WebSocket connection loop.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, watch};

use poker_auth::{
    AuthPort, AuthServiceConfig, ConnId, InMemoryAuthService, MockOidcVerifier, MockSmsProvider,
    ModerationFilter,
};
use poker_billing::{
    BillingPort, InMemoryBillingService, LaunchBillingCheck, RegionId, TableTier, TickOutcome,
};
use poker_clubs::{ClubLimitsConfig, ClubPort, InMemoryClubService};
use poker_core::{ClubId, EngineCommand, EngineEvent, PlayerView, TableConfig, TableId, UserId};
use poker_history::{HistoryQueryPort, HistorySink, InMemoryHistoryStore};
use poker_infra::RedisLeaseCoordinator;
use poker_ledger::{
    export_session_summary_csv, export_session_summary_png, InMemoryClubLedger, LedgerActor,
    LedgerExportPort, LedgerPort, LedgerRole, PeriodId, SessionChipRecord,
};
use poker_proto::{ClientEnvelope, ClientPayload, ProtoMessage};
use poker_wal::{InMemoryWalStore, WalCipher, WalStore};

use crate::actor::{
    spawn_new_table_actor, spawn_recovered_table_actor, spawn_recovered_table_actor_with_runtime,
    ActorInput, ActorPorts, AvatarRegistry, ChipRequestKind, DecidedChipRequest,
    PendingChipRequest, RecoveredRuntimeState, SharedWalStore, TableActorHandle,
    TableFinalizedHook, TableLedgerSessionEntry, TableLedgerSnapshot, TableMetadata,
    TableNotificationHook, TableRuntimeStateHook, TableSessionClosedHook, TerminateTableOutcome,
};
use crate::executor::{block_on, now_ms, now_secs, spawn_task};
use crate::routing::{RegionDirectory, REGION_HYDERABAD, REGION_MUMBAI};
use crate::ws::{
    is_ws_upgrade, read_http_request_async, read_ws_message_async, send_ws_handshake_async,
    spawn_ws_writer_async, write_http_response_async, BoundedWsOutbound, HttpRequest, WsOpcode,
};

/// Server-level error returned by [`PokerServer`] and [`ServerHandle`] operations.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ServerError {
    /// Failed to bind or accept on TCP socket.
    Io(String),
    /// Authorization or authentication check failed.
    Unauthorized(String),
    /// Club RBAC or guardrail validation failed.
    Club(String),
    /// Billing preflight or cap check failed.
    Billing(String),
    /// WAL persistence or recovery failed.
    Wal(String),
    /// Target table or room code was not found.
    NotFound(String),
    /// Core table engine rejected the command.
    Engine(String),
    /// Routing or lease transition failed.
    Routing(String),
}

impl std::fmt::Display for ServerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

use std::fmt;
impl std::error::Error for ServerError {}

/// Dependency bundle wired into [`PokerServer::start`].
#[derive(Clone)]
pub struct ServerServices {
    /// Auth port (JWT verification, 18+ gate, device takeover).
    pub auth: Arc<dyn AuthPort>,
    /// Club RBAC & guardrail port.
    pub clubs: Arc<dyn ClubPort>,
    /// Virtual chip ledger port.
    pub ledger: Arc<dyn LedgerPort>,
    /// Hosting credit billing port.
    pub billing: Arc<dyn BillingPort>,
    /// Write-ahead log store.
    pub wal: SharedWalStore,
    /// Optional at-rest envelope cipher for WAL snapshots (`ChaCha20HmacCipher` when configured).
    pub wal_cipher: Option<Arc<dyn WalCipher>>,
    /// Async off-path hand history sink.
    pub history_sink: Arc<dyn HistorySink>,
    /// Hand history query & web share link port.
    pub history_query: Arc<dyn HistoryQueryPort>,
    /// Optional trait-abstracted ledger exporter for HTTP CSV/PNG exports.
    pub ledger_exporter: Option<Arc<dyn LedgerExportPort>>,
    /// UGC moderation filter for table chat.
    pub moderation: ModerationFilter,
    /// Default region ID (defaults to `"ap-south-1"` Mumbai).
    pub default_region: String,
    /// Primary worker node ID (defaults to `"mumbai-node-1"`).
    pub primary_node_id: String,
    /// Region directory & lease coordinator.
    pub directory: Arc<RegionDirectory>,
    /// Live user avatar registry (`UserId -> preset avatar_id`).
    pub avatars: AvatarRegistry,
    /// Optional out-of-band notification callback for table events (kicks, low credits).
    pub on_notify: Option<TableNotificationHook>,
    /// Optional async LLM client for organic Quick Seat opponent chat.
    pub quick_seat_llm: Option<Arc<crate::quick_seat_llm::QuickSeatLlmClient>>,
}

/// Concrete in-memory [`InMemoryClubService`] alias used by [`ServerServices::in_memory`].
pub type DefaultClubService =
    InMemoryClubService<InMemoryAuthService<MockSmsProvider, MockOidcVerifier>>;

impl ServerServices {
    /// Construct a complete in-memory service bundle for tests, simulation, and local runs.
    #[allow(clippy::type_complexity)]
    pub fn in_memory() -> (
        Self,
        Arc<InMemoryAuthService<MockSmsProvider, MockOidcVerifier>>,
        Arc<DefaultClubService>,
        Arc<InMemoryClubLedger>,
        Arc<InMemoryBillingService>,
        Arc<InMemoryWalStore>,
        Arc<InMemoryHistoryStore>,
    ) {
        let sms = Arc::new(MockSmsProvider::default());
        let oidc = Arc::new(MockOidcVerifier::default());
        let auth = Arc::new(InMemoryAuthService::new(
            sms,
            oidc,
            AuthServiceConfig::default(),
        ));
        let clubs = Arc::new(InMemoryClubService::new(
            Arc::clone(&auth),
            ClubLimitsConfig::default(),
        ));
        let ledger = Arc::new(InMemoryClubLedger::default());
        let billing = Arc::new(InMemoryBillingService::new());
        let wal = Arc::new(InMemoryWalStore::new());
        let history = Arc::new(InMemoryHistoryStore::default());

        let services = Self::from_concrete(
            Arc::clone(&auth) as Arc<dyn AuthPort>,
            Arc::clone(&clubs) as Arc<dyn ClubPort>,
            Arc::clone(&ledger),
            Arc::clone(&billing) as Arc<dyn BillingPort>,
            Arc::clone(&wal) as Arc<dyn WalStore>,
            Arc::clone(&history),
        );
        (services, auth, clubs, ledger, billing, wal, history)
    }

    /// Construct [`ServerServices`] from pure trait ports (production wiring).
    #[allow(clippy::too_many_arguments)]
    pub fn from_ports(
        auth: Arc<dyn AuthPort>,
        clubs: Arc<dyn ClubPort>,
        ledger: Arc<dyn LedgerPort>,
        ledger_exporter: Option<Arc<dyn LedgerExportPort>>,
        billing: Arc<dyn BillingPort>,
        wal: Arc<dyn WalStore>,
        history_sink: Arc<dyn HistorySink>,
        history_query: Arc<dyn HistoryQueryPort>,
        directory: Arc<RegionDirectory>,
        default_region: impl Into<String>,
        primary_node_id: impl Into<String>,
    ) -> Self {
        Self {
            auth,
            clubs,
            ledger,
            billing,
            wal: SharedWalStore(wal),
            wal_cipher: None,
            history_sink,
            history_query,
            ledger_exporter,
            moderation: ModerationFilter::default(),
            default_region: default_region.into(),
            primary_node_id: primary_node_id.into(),
            directory,
            avatars: Arc::new(std::sync::RwLock::new(HashMap::new())),
            on_notify: None,
            quick_seat_llm: crate::quick_seat_llm::QuickSeatLlmClient::from_env().map(Arc::new),
        }
    }

    /// Construct [`ServerServices`] from concrete/custom port implementations.
    pub fn from_concrete(
        auth: Arc<dyn AuthPort>,
        clubs: Arc<dyn ClubPort>,
        ledger: Arc<InMemoryClubLedger>,
        billing: Arc<dyn BillingPort>,
        wal: Arc<dyn WalStore>,
        history: Arc<InMemoryHistoryStore>,
    ) -> Self {
        let directory = Arc::new(RegionDirectory::default());
        let t_ms = now_ms();
        directory.register_node("mumbai-node-1", REGION_MUMBAI, t_ms);
        directory.register_node("hyderabad-dr-1", REGION_HYDERABAD, t_ms);

        Self {
            auth,
            clubs,
            ledger: Arc::clone(&ledger) as Arc<dyn LedgerPort>,
            billing,
            wal: SharedWalStore(wal),
            wal_cipher: None,
            history_sink: Arc::clone(&history) as Arc<dyn HistorySink>,
            history_query: Arc::clone(&history) as Arc<dyn HistoryQueryPort>,
            ledger_exporter: Some(ledger as Arc<dyn LedgerExportPort>),
            moderation: ModerationFilter::default(),
            default_region: REGION_MUMBAI.to_owned(),
            primary_node_id: "mumbai-node-1".to_owned(),
            directory,
            avatars: Arc::new(std::sync::RwLock::new(HashMap::new())),
            on_notify: None,
            quick_seat_llm: None,
        }
    }
}

/// Parameters for launching a Club-hosted table.
#[derive(Clone, Debug)]
pub struct LaunchClubTableRequest {
    /// Owning Club ID.
    pub club_id: ClubId,
    /// User requesting launch (Owner or permitted Manager).
    pub actor_id: UserId,
    /// Club Owner whose Shared Wallet funds hosting credits.
    pub owner_id: UserId,
    /// Table display name.
    pub table_name: String,
    /// Stake-independent billing tier (`Standard` or `Pro`).
    pub tier: TableTier,
    /// Core table rules and timer configuration.
    pub config: TableConfig,
    /// Optional region override (`None` uses server's default region).
    pub region: Option<String>,
}

/// Parameters for launching an ephemeral Quick Seat table with server-side opponents.
#[derive(Clone, Debug)]
pub struct LaunchQuickSeatRequest {
    /// Authenticated player joining or creating a shared 9-Max Quick Seat table.
    pub user_id: UserId,
    /// Player display name snapshot.
    pub display_name: String,
    /// Game variant (`Nlh`, `Plo4`, `Plo5`, or `Roe`).
    pub variant: poker_core::Variant,
    /// Seat count (always forced to `9` for shared Quick Seat tables).
    pub max_seats: u8,
    /// User IDs blocked by this player (matchmaker avoids tables containing them).
    pub blocked_user_ids: std::collections::HashSet<u64>,
}

/// Parameters for launching a Standalone ad-hoc table with a 6-character room code.
#[derive(Clone, Debug)]
pub struct LaunchStandaloneTableRequest {
    /// Hosting user ID whose Shared Wallet funds hosting credits.
    pub host_id: UserId,
    /// Table display name.
    pub table_name: String,
    /// Stake-independent billing tier (`Standard` or `Pro`).
    pub tier: TableTier,
    /// Core table rules and timer configuration.
    pub config: TableConfig,
    /// Optional region override (`None` uses server's default region).
    pub region: Option<String>,
}

/// Snapshot of a terminated table retained in memory (and mirrored in PostgreSQL when configured).
#[derive(Clone, Debug)]
pub struct TerminatedTableRecord {
    /// Static table metadata.
    pub meta: TableMetadata,
    /// Table rules/config at termination.
    pub config: TableConfig,
    /// All player sessions (both prior stand-ups and players flushed at termination).
    pub sessions: Vec<TableLedgerSessionEntry>,
    /// Termination timestamp in milliseconds.
    pub terminated_at_ms: u64,
    /// Cumulative virtual play chips collected into the Club Pool at termination.
    pub club_pool_collected: u64,
}

const MAX_TERMINATED_TABLES_IN_MEMORY: usize = 100;

#[derive(Default)]
struct ServerRegistry {
    tables: HashMap<TableId, TableActorHandle>,
    room_codes: HashMap<String, TableId>,
    table_meta: HashMap<TableId, TableMetadata>,
    terminated_tables: HashMap<TableId, TerminatedTableRecord>,
}

/// Deferred HTTP/WSS production listener returned by [`PokerServer::prepare_production`].
pub struct ProductionServerRunner {
    config: crate::config::ServerConfig,
    tls: Option<tokio_rustls::TlsAcceptor>,
    handle: ServerHandle,
    extras: crate::http_api::ProductionExtras,
    shutdown_rx: watch::Receiver<bool>,
}

impl ProductionServerRunner {
    /// Attach a pre-recovered [`TournamentManager`](crate::tournament::TournamentManager)
    /// so the HTTP/WS router shares the exact recovered coordinator and remote-config service.
    pub fn set_tournament_manager(
        &mut self,
        tm: Arc<crate::tournament::TournamentManager>,
    ) {
        self.extras.tournament_manager = Some(tm);
    }

    /// Bind the TCP listener and spawn the production Axum gateway task.
    pub fn spawn(mut self) -> Result<ServerHandle, ServerError> {
        let listener = block_on(TcpListener::bind(&self.config.bind_addr))
            .map_err(|e| ServerError::Io(format!("bind {}: {e}", self.config.bind_addr)))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| ServerError::Io(format!("local_addr: {e}")))?;
        self.handle.addr = local_addr;

        let h = self.handle.clone();
        let tls = self.tls;
        let config = self.config;
        let extras = self.extras;
        let shutdown_rx = self.shutdown_rx;
        spawn_task(async move {
            crate::http_api::serve_production(listener, tls, h, config, extras, shutdown_rx).await;
        });

        Ok(self.handle)
    }
}

/// Running poker server handle supporting HTTP/WebSocket connections and programmatic control.
pub struct PokerServer;

/// Handle to a running [`PokerServer`] instance.
#[derive(Clone)]
pub struct ServerHandle {
    addr: SocketAddr,
    tls_enabled: bool,
    services: ServerServices,
    redis_leases: Option<Arc<RedisLeaseCoordinator>>,
    pg_tables: Option<Arc<poker_pg::PgTableRepo>>,
    notification_hub: Option<Arc<crate::notifications::NotificationHub>>,
    registry: Arc<RwLock<ServerRegistry>>,
    next_table_id: Arc<AtomicU64>,
    next_conn_id: Arc<AtomicU64>,
    tournament_participants: Arc<RwLock<HashMap<u64, std::collections::HashSet<u64>>>>,
    running: Arc<AtomicBool>,
    shutdown_tx: watch::Sender<bool>,
}

impl PokerServer {
    /// Start the HTTP + binary WebSocket server bound to `addr` (e.g. `"127.0.0.1:0"`).
    pub fn start(addr: &str, services: ServerServices) -> Result<ServerHandle, ServerError> {
        let addr_owned = addr.to_owned();
        let listener = block_on(TcpListener::bind(&addr_owned))
            .map_err(|e| ServerError::Io(format!("bind {addr}: {e}")))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| ServerError::Io(format!("local_addr: {e}")))?;

        let registry = Arc::new(RwLock::new(ServerRegistry::default()));
        let running = Arc::new(AtomicBool::new(true));
        // Seed table IDs from epoch ms so restarts never collide with prior WAL subjects.
        let next_table_id = Arc::new(AtomicU64::new(now_ms().max(1)));
        let next_conn_id = Arc::new(AtomicU64::new(1));
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let handle = ServerHandle {
            addr: local_addr,
            tls_enabled: false,
            services: services.clone(),
            redis_leases: None,
            pg_tables: None,
            notification_hub: None,
            registry: Arc::clone(&registry),
            next_table_id,
            next_conn_id: Arc::clone(&next_conn_id),
            tournament_participants: Arc::new(RwLock::new(HashMap::new())),
            running: Arc::clone(&running),
            shutdown_tx,
        };

        let accept_handle = handle.clone();
        spawn_task(async move {
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, _peer)) => {
                                let _ = stream.set_nodelay(true);
                                let h = accept_handle.clone();
                                spawn_task(async move { handle_connection(stream, h).await });
                            }
                            Err(_) => {
                                if !accept_handle.running.load(Ordering::SeqCst) {
                                    break;
                                }
                                tokio::time::sleep(Duration::from_millis(10)).await;
                            }
                        }
                    }
                }
            }
        });

        Ok(handle)
    }

    /// Prepare the production [`ServerHandle`] and deferred [`ProductionServerRunner`] without
    /// binding/accepting HTTP or `/ws` traffic yet (allowing callers to restore persisted tables
    /// before opening the listening socket).
    pub fn prepare_production(
        config: crate::config::ServerConfig,
        mut services: ServerServices,
        mut extras: crate::http_api::ProductionExtras,
    ) -> Result<(ServerHandle, ProductionServerRunner), ServerError> {
        config
            .validate()
            .map_err(|e| ServerError::Io(format!("invalid config: {e}")))?;

        let tls = if config.tls_mode == crate::config::TlsMode::Native {
            match (&config.tls_cert_path, &config.tls_key_path) {
                (Some(cert), Some(key)) => Some(
                    crate::tls::load_tls_acceptor(cert, key)
                        .map_err(|e| ServerError::Io(format!("tls config: {e}")))?,
                ),
                _ => None,
            }
        } else {
            None
        };

        let configured_addr: SocketAddr = config
            .bind_addr
            .parse()
            .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));

        let registry = Arc::new(RwLock::new(ServerRegistry::default()));
        let stats_service = extras
            .stats_service
            .clone()
            .unwrap_or_else(|| Arc::new(crate::stats::StatsService::new(extras.pg_stats.clone())));
        if extras.pg_stats.is_none() {
            let inner_sink = Arc::clone(&services.history_sink);
            services.history_sink = Arc::new(StatsTapHistorySink {
                inner: inner_sink,
                stats: Arc::clone(&stats_service),
                registry: Arc::clone(&registry),
            });
        }
        extras.stats_service = Some(stats_service);
        let notification_hub = extras
            .notification_hub
            .clone()
            .unwrap_or_else(|| Arc::new(crate::notifications::NotificationHub::in_memory()));
        extras.notification_hub = Some(Arc::clone(&notification_hub));

        let running = Arc::new(AtomicBool::new(true));
        // Seed table IDs from epoch ms so restarts never collide with prior WAL subjects.
        let next_table_id = Arc::new(AtomicU64::new(now_ms().max(1)));
        let next_conn_id = Arc::new(AtomicU64::new(1));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let handle = ServerHandle {
            addr: configured_addr,
            tls_enabled: tls.is_some(),
            services,
            redis_leases: extras.redis_leases.clone(),
            pg_tables: extras.pg_tables.clone(),
            notification_hub: Some(notification_hub),
            registry,
            next_table_id,
            next_conn_id,
            tournament_participants: Arc::new(RwLock::new(HashMap::new())),
            running,
            shutdown_tx,
        };

        let runner = ProductionServerRunner {
            config,
            tls,
            handle: handle.clone(),
            extras,
            shutdown_rx,
        };
        Ok((handle, runner))
    }

    /// Start the production Axum HTTPS/WSS + REST gateway with native `rustls` TLS,
    /// Prometheus metrics, CORS, and sliding-window per-IP rate limiting.
    pub fn start_production(
        config: crate::config::ServerConfig,
        services: ServerServices,
        extras: crate::http_api::ProductionExtras,
    ) -> Result<ServerHandle, ServerError> {
        let (_handle, runner) = Self::prepare_production(config, services, extras)?;
        runner.spawn()
    }
}

impl ServerHandle {
    /// Socket address this server is listening on.
    pub const fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// Record or clear whether `user_id` is an authorized participant of `tournament_id`.
    /// Used to allow registered guest (non-club-member) players to join child tables via WS.
    pub fn set_tournament_participant(&self, tournament_id: u64, user_id: u64, active: bool) {
        if let Ok(mut guard) = self.tournament_participants.write() {
            if active {
                guard.entry(tournament_id).or_default().insert(user_id);
            } else if let Some(set) = guard.get_mut(&tournament_id) {
                set.remove(&user_id);
                if set.is_empty() {
                    guard.remove(&tournament_id);
                }
            }
        }
    }

    /// Returns `true` if `user_id` is registered/participating in `tournament_id`.
    pub fn is_tournament_participant(&self, tournament_id: u64, user_id: u64) -> bool {
        self.tournament_participants
            .read()
            .ok()
            .and_then(|g| g.get(&tournament_id).map(|s| s.contains(&user_id)))
            .unwrap_or(false)
    }

    /// Clear cached participant entries for a finished or cancelled tournament.
    pub fn clear_tournament_participants(&self, tournament_id: u64) {
        if let Ok(mut guard) = self.tournament_participants.write() {
            guard.remove(&tournament_id);
        }
    }

    /// Base HTTP URL (`http://...` or `https://...` when TLS is active).
    pub fn http_url(&self) -> String {
        if self.tls_enabled {
            format!("https://{}", self.addr)
        } else {
            format!("http://{}", self.addr)
        }
    }

    /// Base WebSocket URL (`ws://.../ws` or `wss://.../ws` when TLS is active).
    pub fn ws_url(&self) -> String {
        if self.tls_enabled {
            format!("wss://{}/ws", self.addr)
        } else {
            format!("ws://{}/ws", self.addr)
        }
    }

    /// Whether the server is actively accepting requests (not draining).
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }

    /// Number of active real hosted `TableActor` instances (excludes Quick Seat tables).
    pub fn active_table_count(&self) -> usize {
        self.registry
            .read()
            .expect("registry rwlock poisoned")
            .table_meta
            .values()
            .filter(|m| !m.is_quick_seat)
            .count()
    }

    /// Number of active ephemeral Quick Seat tables hosted by this node.
    pub fn quick_seat_table_count(&self) -> usize {
        self.registry
            .read()
            .expect("registry rwlock poisoned")
            .table_meta
            .values()
            .filter(|m| m.is_quick_seat)
            .count()
    }

    /// Logical node / machine identifier owning tables launched by this server handle.
    pub fn node_id(&self) -> &str {
        &self.services.primary_node_id
    }

    fn spawn_lease_heartbeat(&self, table_id: TableId) {
        let Some(leases) = self.redis_leases.clone() else {
            return;
        };
        let handle = self.clone();
        let node_id = self.services.primary_node_id.clone();
        spawn_task(async move {
            let mut ticker = tokio::time::interval(Duration::from_millis(
                crate::routing::DEFAULT_LEASE_HEARTBEAT_MS,
            ));
            loop {
                ticker.tick().await;
                if !handle.is_running() {
                    break;
                }
                let still_local = handle
                    .registry
                    .read()
                    .expect("registry rwlock poisoned")
                    .tables
                    .contains_key(&table_id);
                if !still_local {
                    break;
                }
                let _ = leases.renew_lease(table_id, &node_id).await;
                let _ = handle
                    .services
                    .directory
                    .renew_lease(table_id, &node_id, 0, now_ms());
            }
        });
    }

    pub(crate) fn allocate_conn_id(&self) -> ConnId {
        ConnId(self.next_conn_id.fetch_add(1, Ordering::SeqCst))
    }

    pub(crate) async fn authenticate_and_join_ws(
        &self,
        conn_id: ConnId,
        join: poker_proto::JoinOrResume,
        outbound: &BoundedWsOutbound,
    ) -> Result<(TableActorHandle, UserId), ServerError> {
        authenticate_and_join(conn_id, join, outbound, self).await
    }

    /// Access underlying [`ServerServices`].
    pub const fn services(&self) -> &ServerServices {
        &self.services
    }

    /// Access the [`RegionDirectory`] & lease coordinator.
    pub const fn region_directory(&self) -> &Arc<RegionDirectory> {
        &self.services.directory
    }

    /// Broadcast a fresh redacted snapshot to all connected clients on every active table
    /// (used when a user's profile avatar changes mid-session).
    pub fn refresh_all_table_snapshots(&self) {
        if let Ok(guard) = self.registry.read() {
            for handle in guard.tables.values() {
                let _ = handle.tx.try_send(ActorInput::RefreshSnapshots);
            }
        }
    }

    /// Update a player's display name across all active tables and push fresh snapshots.
    pub fn update_player_display_name(&self, user_id: UserId, display_name: String) {
        if let Ok(guard) = self.registry.read() {
            for handle in guard.tables.values() {
                let _ = handle.tx.try_send(ActorInput::UpdatePlayerDisplayName {
                    user_id,
                    display_name: display_name.clone(),
                });
            }
        }
    }

    /// Update a player's display name across all active tables belonging to `club_id`.
    pub fn update_club_player_display_name(
        &self,
        club_id: ClubId,
        user_id: UserId,
        display_name: String,
    ) {
        if let Ok(guard) = self.registry.read() {
            for (tid, handle) in &guard.tables {
                if guard
                    .table_meta
                    .get(tid)
                    .is_some_and(|meta| meta.club_id == Some(club_id))
                {
                    let _ = handle.tx.try_send(ActorInput::UpdatePlayerDisplayName {
                        user_id,
                        display_name: display_name.clone(),
                    });
                }
            }
        }
    }

    /// Launch a Club table synchronously (blocking wrapper over [`Self::launch_club_table_async`]).
    pub fn launch_club_table(&self, req: LaunchClubTableRequest) -> Result<TableId, ServerError> {
        block_on(self.launch_club_table_async(req))
    }

    /// Launch a Club table asynchronously after checking `ClubPort` and `BillingPort`.
    pub async fn launch_club_table_async(
        &self,
        req: LaunchClubTableRequest,
    ) -> Result<TableId, ServerError> {
        let permit = self
            .services
            .clubs
            .authorize_table_launch(
                poker_auth::ClubId(req.club_id.0),
                poker_auth::UserId(req.actor_id.0),
                &req.config,
            )
            .await
            .map_err(|e| ServerError::Club(format!("{e:?}")))?;
        let club_funding_owner_id = UserId(permit.funding_owner_id.0);

        let table_id = TableId(self.next_table_id.fetch_add(1, Ordering::SeqCst));
        let region = req
            .region
            .unwrap_or_else(|| self.services.default_region.clone());
        let ts_secs = now_secs();

        // Managers try their own wallet first and fall back to the club owner's wallet
        // (enforcing manager spend caps) only on InsufficientCredits. Club owners and
        // open-hosting members already have club_funding_owner_id == req.actor_id, so
        // members never fall back to the club owner's wallet.
        let funding_owner_id = if club_funding_owner_id != req.actor_id {
            match self
                .services
                .billing
                .preflight_table_launch(LaunchBillingCheck {
                    owner_id: poker_billing::UserId::from(req.actor_id.0.to_string()),
                    launched_by: poker_billing::UserId::from(req.actor_id.0.to_string()),
                    club_id: Some(poker_billing::ClubId::from(req.club_id.0.to_string())),
                    table_id: poker_billing::TableId::from(table_id.0.to_string()),
                    tier: req.tier,
                    region: Some(RegionId::from(region.clone())),
                    timestamp_secs: ts_secs,
                })
                .await
            {
                Ok(_) => req.actor_id,
                Err(poker_billing::BillingError::InsufficientCredits { .. }) => {
                    self.services
                        .billing
                        .preflight_table_launch(LaunchBillingCheck {
                            owner_id: poker_billing::UserId::from(
                                club_funding_owner_id.0.to_string(),
                            ),
                            launched_by: poker_billing::UserId::from(req.actor_id.0.to_string()),
                            club_id: Some(poker_billing::ClubId::from(req.club_id.0.to_string())),
                            table_id: poker_billing::TableId::from(table_id.0.to_string()),
                            tier: req.tier,
                            region: Some(RegionId::from(region.clone())),
                            timestamp_secs: ts_secs,
                        })
                        .await
                        .map_err(|e| ServerError::Billing(format!("{e:?}")))?;
                    club_funding_owner_id
                }
                Err(e) => return Err(ServerError::Billing(format!("{e:?}"))),
            }
        } else {
            self.services
                .billing
                .preflight_table_launch(LaunchBillingCheck {
                    owner_id: poker_billing::UserId::from(club_funding_owner_id.0.to_string()),
                    launched_by: poker_billing::UserId::from(req.actor_id.0.to_string()),
                    club_id: Some(poker_billing::ClubId::from(req.club_id.0.to_string())),
                    table_id: poker_billing::TableId::from(table_id.0.to_string()),
                    tier: req.tier,
                    region: Some(RegionId::from(region.clone())),
                    timestamp_secs: ts_secs,
                })
                .await
                .map_err(|e| ServerError::Billing(format!("{e:?}")))?;
            club_funding_owner_id
        };

        let t_ms = now_ms();
        self.services
            .directory
            .acquire_lease(table_id, &region, &self.services.primary_node_id, t_ms)
            .map_err(|e| ServerError::Routing(format!("{e}")))?;

        if let Some(leases) = &self.redis_leases {
            let acquired = leases
                .acquire_lease(table_id, &self.services.primary_node_id)
                .await
                .map_err(ServerError::Routing)?;
            if acquired.is_none() {
                return Err(ServerError::Routing(format!(
                    "table {} lease held by another node in Redis",
                    table_id.0
                )));
            }
        }

        let launcher_is_club_manager = self
            .services
            .clubs
            .authorize_floor_action(
                poker_auth::ClubId(req.club_id.0),
                poker_auth::UserId(req.actor_id.0),
                poker_clubs::FloorPermission::ManageTableFloor,
            )
            .await
            .is_ok();
        let initial_co_host_user_ids = if launcher_is_club_manager {
            Vec::new()
        } else {
            vec![req.actor_id.0]
        };

        let meta = TableMetadata {
            table_id,
            table_name: req.table_name,
            club_id: Some(req.club_id),
            owner_id: funding_owner_id,
            launched_by: req.actor_id,
            tier: req.tier,
            region,
            room_code: None,
            created_at_ms: t_ms,
            is_quick_seat: false,
            tournament_id: None,
            tournament_name: None,
            co_host_user_ids: initial_co_host_user_ids,
        };

        let actor_handle = spawn_new_table_actor(
            self.services.wal.clone(),
            meta.clone(),
            permit.validated_config,
            self.services.primary_node_id.clone(),
            self.actor_ports(),
        )
        .map_err(ServerError::Wal)?;

        let mut guard = self.registry.write().expect("registry rwlock poisoned");
        guard.table_meta.insert(table_id, meta);
        guard.tables.insert(table_id, actor_handle);
        drop(guard);
        self.spawn_lease_heartbeat(table_id);
        Ok(table_id)
    }

    /// Launch a Standalone ad-hoc table synchronously (blocking wrapper over [`Self::launch_standalone_table_async`]).
    pub fn launch_standalone_table(
        &self,
        req: LaunchStandaloneTableRequest,
    ) -> Result<(TableId, String), ServerError> {
        block_on(self.launch_standalone_table_async(req))
    }

    /// Launch a Standalone ad-hoc table asynchronously and return `(table_id, 6-char room_code)`.
    pub async fn launch_standalone_table_async(
        &self,
        req: LaunchStandaloneTableRequest,
    ) -> Result<(TableId, String), ServerError> {
        let table_id = TableId(self.next_table_id.fetch_add(1, Ordering::SeqCst));
        let region = req
            .region
            .unwrap_or_else(|| self.services.default_region.clone());
        let ts_secs = now_secs();

        self.services
            .billing
            .preflight_table_launch(LaunchBillingCheck {
                owner_id: poker_billing::UserId::from(req.host_id.0.to_string()),
                launched_by: poker_billing::UserId::from(req.host_id.0.to_string()),
                club_id: None,
                table_id: poker_billing::TableId::from(table_id.0.to_string()),
                tier: req.tier,
                region: Some(RegionId::from(region.clone())),
                timestamp_secs: ts_secs,
            })
            .await
            .map_err(|e| ServerError::Billing(format!("{e:?}")))?;

        let t_ms = now_ms();
        self.services
            .directory
            .acquire_lease(table_id, &region, &self.services.primary_node_id, t_ms)
            .map_err(|e| ServerError::Routing(format!("{e}")))?;

        let room_code = generate_room_code(table_id.0);
        self.services
            .directory
            .register_room_code(&room_code, table_id);

        if let Some(leases) = &self.redis_leases {
            let acquired = leases
                .acquire_lease(table_id, &self.services.primary_node_id)
                .await
                .map_err(ServerError::Routing)?;
            if acquired.is_none() {
                return Err(ServerError::Routing(format!(
                    "table {} lease held by another node in Redis",
                    table_id.0
                )));
            }
            leases
                .register_room_code(&room_code, table_id)
                .await
                .map_err(ServerError::Routing)?;
        }

        let meta = TableMetadata {
            table_id,
            table_name: req.table_name,
            club_id: None,
            owner_id: req.host_id,
            launched_by: req.host_id,
            tier: req.tier,
            region,
            room_code: Some(room_code.clone()),
            created_at_ms: t_ms,
            is_quick_seat: false,
            tournament_id: None,
            tournament_name: None,
            co_host_user_ids: Vec::new(),
        };

        let actor_handle = spawn_new_table_actor(
            self.services.wal.clone(),
            meta.clone(),
            req.config,
            self.services.primary_node_id.clone(),
            self.actor_ports(),
        )
        .map_err(ServerError::Wal)?;

        let mut guard = self.registry.write().expect("registry rwlock poisoned");
        guard.room_codes.insert(room_code.clone(), table_id);
        guard.table_meta.insert(table_id, meta);
        guard.tables.insert(table_id, actor_handle);
        drop(guard);
        self.spawn_lease_heartbeat(table_id);
        Ok((table_id, room_code))
    }

    /// Launch or match into a shared, DB-backed 9-Max Quick Seat table.
    ///
    /// Always forces 9-Max tables grouped by `variant` (`Nlh`, `Plo4`, `Plo5`, `Roe`), prefers tables
    /// with active real players (replacing a bot if needed), runs per-real-player credit
    /// preflight (bots strictly exempt), and persists state/history/ledger to Postgres.
    ///
    /// Returns `(table_id, table_name, created_new)`.
    pub async fn launch_quick_seat_table_async(
        &self,
        req: LaunchQuickSeatRequest,
    ) -> Result<(TableId, String, bool), ServerError> {
        let max_quick_seat: usize = std::env::var("POKER_MAX_QUICK_SEAT_TABLES")
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .filter(|&n| n > 0)
            .unwrap_or(40);

        let max_seats: u8 = 9;
        let variant_label = match req.variant {
            poker_core::Variant::Nlh => "NLH",
            poker_core::Variant::Plo4 => "PLO4",
            poker_core::Variant::Plo5 => "PLO5",
            poker_core::Variant::Roe => "ROE",
        };
        let t_ms = now_ms();
        let ts_secs = now_secs();

        // Snapshot active Quick Seat tables for matching / existing-seat check.
        let candidates: Vec<(TableId, String, crate::actor::TableActorHandle)> = {
            let guard = self.registry.read().expect("registry rwlock poisoned");
            guard
                .table_meta
                .values()
                .filter(|m| m.is_quick_seat && m.club_id.is_none())
                .filter_map(|m| {
                    let h = guard.tables.get(&m.table_id)?.clone();
                    Some((m.table_id, m.table_name.clone(), h))
                })
                .collect()
        };

        type RankedQuickSeatCandidate = (
            (u8, u8, u8, std::cmp::Reverse<usize>),
            TableId,
            String,
            crate::actor::TableActorHandle,
        );
        let mut ranked_matches: Vec<RankedQuickSeatCandidate> = Vec::new();
        for (tid, tname, handle) in candidates {
            let Ok(info) = handle.inspect_quick_seat_match_state_async().await else {
                continue;
            };
            if info.pending_terminate {
                continue;
            }
            if info.real_human_ids.contains(&req.user_id) {
                if info.variant == req.variant && info.max_seats == max_seats {
                    return Ok((tid, tname, false));
                }
                let _ = self.leave_quick_seat_table_async(tid, req.user_id).await;
                continue;
            }
            if info.variant != req.variant || info.max_seats != max_seats {
                continue;
            }
            if info
                .real_human_ids
                .iter()
                .any(|uid| req.blocked_user_ids.contains(&uid.0))
            {
                continue;
            }
            if info.empty_seats == 0
                && info.immediately_replaceable_bots == 0
                && info.mid_hand_replaceable_bots == 0
            {
                continue;
            }
            let has_humans = !info.real_human_ids.is_empty();
            let tier: u8 = if has_humans && info.empty_seats > 0 {
                0
            } else if has_humans && info.immediately_replaceable_bots > 0 {
                1
            } else if info.empty_seats > 0 || info.immediately_replaceable_bots > 0 {
                2
            } else {
                3
            };
            let sub_tier: u8 = if info.empty_seats > 0 {
                0
            } else if info.immediately_replaceable_bots > 0 {
                1
            } else {
                2
            };
            ranked_matches.push((
                (
                    tier,
                    sub_tier,
                    0,
                    std::cmp::Reverse(info.real_human_ids.len()),
                ),
                tid,
                tname,
                handle,
            ));
        }
        ranked_matches.sort_by_key(|(k, _, _, _)| *k);

        // Try matching into the best existing live 9-Max table of the same variant (Quick Seat is free).
        for (_, tid, tname, handle) in ranked_matches {
            match handle
                .join_quick_seat_human_async(req.user_id, req.display_name.clone(), 2_000)
                .await
            {
                Ok(crate::actor::QuickSeatJoinOutcome::SeatedImmediately(_))
                | Ok(crate::actor::QuickSeatJoinOutcome::QueuedForNextHand) => {
                    return Ok((tid, tname, false));
                }
                Ok(crate::actor::QuickSeatJoinOutcome::FullOfHumans) | Err(_) => {}
            }
        }

        // No open matching table — bootstrap a brand-new shared 9-Max table (Quick Seat is free).
        if self.quick_seat_table_count() >= max_quick_seat {
            return Err(ServerError::Billing(
                "Quick Seat tables are temporarily full. Please try again shortly.".to_owned(),
            ));
        }

        let table_id = TableId(self.next_table_id.fetch_add(1, Ordering::SeqCst));
        let table_name = format!("{variant_label} 10/20");
        let _ = ts_secs;

        let config = TableConfig {
            variant: req.variant,
            max_seats,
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

        let meta = TableMetadata {
            table_id,
            table_name: table_name.clone(),
            club_id: None,
            owner_id: req.user_id,
            launched_by: req.user_id,
            tier: TableTier::Standard,
            region: self.services.default_region.clone(),
            room_code: None,
            created_at_ms: t_ms,
            is_quick_seat: true,
            tournament_id: None,
            tournament_name: None,
            co_host_user_ids: Vec::new(),
        };

        let mut ports = self.actor_ports();
        ports.on_quick_seat_expired = Some(self.build_quick_seat_expiry_hook());

        let actor_handle = spawn_new_table_actor(
            self.services.wal.clone(),
            meta.clone(),
            config,
            self.services.primary_node_id.clone(),
            ports,
        )
        .map_err(ServerError::Wal)?;

        let hero_name_for_filter = req.display_name.clone();
        let _ = actor_handle
            .apply_command_async(
                poker_core::EngineCommand::SeatPlayer {
                    player_id: req.user_id,
                    display_name: req.display_name,
                    seat: 0,
                    buyin: 2_000,
                    now_ms: t_ms,
                },
                t_ms,
            )
            .await;

        let mut opp_seed = [0u8; 32];
        if ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut opp_seed).is_err()
        {
            opp_seed[0..8].copy_from_slice(&table_id.0.to_le_bytes());
            opp_seed[8..16].copy_from_slice(&t_ms.to_le_bytes());
        }
        let initial_opponents = crate::quick_seat_bots::sample_initial_quick_seat_roster(
            max_seats,
            &[hero_name_for_filter],
            20,
            400,
            4_000,
            opp_seed,
        );
        if let Ok(mut avatars) = self.services.avatars.write() {
            for opp in &initial_opponents {
                avatars.insert(opp.user_id, opp.avatar_id.to_owned());
            }
        }
        for opp in &initial_opponents {
            let _ = actor_handle
                .apply_command_async(
                    poker_core::EngineCommand::SeatPlayer {
                        player_id: opp.user_id,
                        display_name: opp.display_name.clone(),
                        seat: opp.seat,
                        buyin: opp.buyin,
                        now_ms: t_ms,
                    },
                    t_ms,
                )
                .await;
        }
        actor_handle.register_quick_seat_initial_roster(initial_opponents);

        let mut guard = self.registry.write().expect("registry rwlock poisoned");
        guard.table_meta.insert(table_id, meta);
        guard.tables.insert(table_id, actor_handle);
        drop(guard);
        crate::telemetry::record_quick_seat_tables_active(self.quick_seat_table_count());
        Ok((table_id, table_name, true))
    }

    fn build_quick_seat_expiry_hook(&self) -> Arc<dyn Fn(TableId) + Send + Sync> {
        let cleanup_registry = Arc::clone(&self.registry);
        let cleanup_pg = self.pg_tables.clone();
        let cleanup_hub = self.notification_hub.clone();
        Arc::new(move |tid| {
            let remaining_qs = {
                let mut guard = cleanup_registry.write().expect("registry rwlock poisoned");
                guard.table_meta.remove(&tid);
                guard.tables.remove(&tid);
                guard
                    .table_meta
                    .values()
                    .filter(|m| m.is_quick_seat)
                    .count()
            };
            if let Some(pg) = cleanup_pg.clone() {
                let ts = now_ms();
                spawn_task(async move {
                    let _ = pg.mark_table_terminated(tid, ts).await;
                });
            }
            if let Some(hub) = cleanup_hub.clone() {
                spawn_task(async move {
                    resolve_ended_table_alerts(&hub, tid).await;
                });
            }
            crate::telemetry::record_quick_seat_tables_active(remaining_qs);
        })
    }

    /// Leave a shared Quick Seat table for `user_id` without closing it for other real players.
    /// Shuts down and marks the table `Terminated` in Postgres only when the last human leaves.
    /// Returns `true` if the table was terminated.
    pub async fn leave_quick_seat_table_async(
        &self,
        table_id: TableId,
        user_id: UserId,
    ) -> Result<bool, ServerError> {
        let handle = match self.get_actor(table_id) {
            Ok(h) => h,
            Err(_) => return Ok(false),
        };
        if !handle.metadata.is_quick_seat {
            return Ok(false);
        }
        let outcome = handle
            .leave_quick_seat_human_async(user_id)
            .await
            .map_err(ServerError::Engine)?;
        if outcome.remaining_humans > 0 {
            return Ok(false);
        }
        let removed_actor = {
            let mut guard = self.registry.write().expect("registry rwlock poisoned");
            guard.table_meta.remove(&table_id);
            guard.tables.remove(&table_id)
        };
        if let Some(actor) = removed_actor {
            let _ = actor.tx.try_send(ActorInput::Shutdown);
        }
        if let Some(pg) = &self.pg_tables {
            let _ = pg.mark_table_terminated(table_id, now_ms()).await;
        }
        if let Some(hub) = &self.notification_hub {
            resolve_ended_table_alerts(hub, table_id).await;
        }
        crate::telemetry::record_quick_seat_tables_active(self.quick_seat_table_count());
        Ok(true)
    }

    /// Resolve a numeric table ID string or 6-char standalone room code (with optional `/t/` prefix).
    pub fn resolve_table_id(&self, id_or_code: &str) -> Option<TableId> {
        let trimmed = id_or_code.trim().trim_start_matches("/t/");
        if let Ok(num) = trimmed.parse::<u64>() {
            let tid = TableId(num);
            if self
                .registry
                .read()
                .expect("registry rwlock poisoned")
                .table_meta
                .contains_key(&tid)
            {
                return Some(tid);
            }
        }
        let upper = trimmed.to_ascii_uppercase();
        self.registry
            .read()
            .expect("registry rwlock poisoned")
            .room_codes
            .get(&upper)
            .copied()
    }

    /// Apply an [`EngineCommand`] directly on a table's single-writer actor.
    pub fn apply_table_command(
        &self,
        table_id: TableId,
        cmd: EngineCommand,
    ) -> Result<Vec<EngineEvent>, ServerError> {
        let handle = self.get_actor(table_id)?;
        handle
            .apply_command(cmd, now_ms())
            .map_err(ServerError::Engine)
    }

    /// Apply an [`EngineCommand`] asynchronously on a table's single-writer actor.
    pub async fn apply_table_command_async(
        &self,
        table_id: TableId,
        cmd: EngineCommand,
    ) -> Result<Vec<EngineEvent>, ServerError> {
        let handle = self.get_actor(table_id)?;
        handle
            .apply_command_async(cmd, now_ms())
            .await
            .map_err(ServerError::Engine)
    }

    /// Run the multi-party commit-reveal seed ceremony and start the next hand asynchronously.
    pub async fn start_hand_with_ceremony_async(
        &self,
        table_id: TableId,
        force_bomb_pot: bool,
    ) -> Result<Vec<EngineEvent>, ServerError> {
        let handle = self.get_actor(table_id)?;
        handle
            .start_hand_with_ceremony_async(force_bomb_pot, now_ms())
            .await
            .map_err(ServerError::Engine)
    }

    /// List metadata for all active tables hosted on this node.
    pub fn list_active_tables(&self) -> Vec<crate::actor::TableMetadata> {
        let guard = self.registry.read().expect("registry rwlock poisoned");
        let mut list: Vec<_> = guard.table_meta.values().cloned().collect();
        list.sort_by_key(|m| m.table_id.0);
        list
    }

    /// Retrieve metadata for a specific active table hosted on this node.
    pub fn table_metadata(&self, table_id: TableId) -> Option<TableMetadata> {
        self.registry
            .read()
            .expect("registry rwlock poisoned")
            .table_meta
            .get(&table_id)
            .cloned()
    }

    /// Restore a previously persisted active table on server startup (preserving `table_id` & `room_code`).
    pub fn restore_persisted_table(
        &self,
        rec: poker_pg::PersistedTableRecord,
    ) -> Result<(), ServerError> {
        let t_ms = now_ms();
        let _ = self.services.directory.acquire_lease(
            rec.table_id,
            &rec.region,
            &self.services.primary_node_id,
            t_ms,
        );
        if let Some(code) = &rec.room_code {
            self.services
                .directory
                .register_room_code(code, rec.table_id);
        }
        let mut co_host_user_ids: Vec<u64> = rec
            .co_host_user_ids_json
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_u64().filter(|&id| id > 0))
                    .collect()
            })
            .unwrap_or_default();
        co_host_user_ids.sort_unstable();
        co_host_user_ids.dedup();
        co_host_user_ids.truncate(crate::actor::MAX_TABLE_CO_HOSTS);

        let meta = TableMetadata {
            table_id: rec.table_id,
            table_name: rec.table_name,
            club_id: rec.club_id,
            owner_id: rec.owner_id,
            launched_by: rec.launched_by,
            tier: rec.tier,
            region: rec.region,
            room_code: rec.room_code.clone(),
            created_at_ms: rec.created_at_ms,
            is_quick_seat: rec.is_quick_seat,
            tournament_id: None,
            tournament_name: None,
            co_host_user_ids: co_host_user_ids.clone(),
        };
        let pending_chip_requests: Vec<PendingChipRequest> =
            serde_json::from_value(rec.pending_chip_requests_json.clone()).unwrap_or_default();
        let runtime_state = RecoveredRuntimeState {
            pending_terminate: rec.pending_terminate,
            pending_chip_requests,
            next_chip_request_id: rec.next_chip_request_id.max(1),
            co_host_user_ids,
        };
        let mut ports = self.actor_ports();
        if rec.is_quick_seat {
            ports.on_quick_seat_expired = Some(self.build_quick_seat_expiry_hook());
        }
        let actor_handle = match spawn_recovered_table_actor_with_runtime(
            self.services.wal.clone(),
            meta.clone(),
            self.services.primary_node_id.clone(),
            ports,
            t_ms,
            0,
            Some(runtime_state),
        ) {
            Ok((recovered, downtime_ms)) => {
                tracing::info!(
                    table_id = rec.table_id.0,
                    downtime_ms,
                    "recovered live table state from WAL"
                );
                recovered
            }
            Err(err) if err.contains("no WAL entries found for table") => {
                tracing::warn!(
                    table_id = rec.table_id.0,
                    error = %err,
                    "no WAL entries found for persisted table; initializing fresh WAL state"
                );
                spawn_new_table_actor(
                    self.services.wal.clone(),
                    meta.clone(),
                    rec.config,
                    self.services.primary_node_id.clone(),
                    self.actor_ports(),
                )
                .map_err(ServerError::Wal)?
            }
            Err(err) => {
                tracing::error!(
                    table_id = rec.table_id.0,
                    error = %err,
                    "WAL recovery failed for persisted table"
                );
                return Err(ServerError::Wal(err));
            }
        };

        let mut guard = self.registry.write().expect("registry rwlock poisoned");
        if let Some(code) = rec.room_code {
            guard.room_codes.insert(code, rec.table_id);
        }
        guard.table_meta.insert(rec.table_id, meta);
        guard.tables.insert(rec.table_id, actor_handle);
        drop(guard);
        self.spawn_lease_heartbeat(rec.table_id);
        Ok(())
    }

    /// Fetch the live table ledger snapshot (closed sessions + currently seated players).
    pub async fn snapshot_table_ledger_async(
        &self,
        table_id: TableId,
    ) -> Result<TableLedgerSnapshot, ServerError> {
        let handle = self.get_actor(table_id)?;
        handle
            .snapshot_ledger_async()
            .await
            .map_err(ServerError::Engine)
    }

    /// List terminated tables recorded in memory on this node (most recent first).
    pub fn list_terminated_tables_in_memory(&self) -> Vec<TerminatedTableRecord> {
        let mut out: Vec<TerminatedTableRecord> = self
            .registry
            .read()
            .expect("registry rwlock poisoned")
            .terminated_tables
            .values()
            .cloned()
            .collect();
        out.sort_by_key(|r| std::cmp::Reverse(r.terminated_at_ms));
        out
    }

    /// Fetch a terminated table record from memory on this node.
    pub fn get_terminated_table_in_memory(
        &self,
        table_id: TableId,
    ) -> Option<TerminatedTableRecord> {
        self.registry
            .read()
            .expect("registry rwlock poisoned")
            .terminated_tables
            .get(&table_id)
            .cloned()
    }

    /// Request graceful table termination:
    /// - If no hand is in progress, flushes seated stacks and terminates immediately.
    /// - If a hand is in progress, schedules termination right after the hand settles.
    pub async fn request_terminate_table_async(
        &self,
        table_id: TableId,
    ) -> Result<TerminateTableOutcome, ServerError> {
        let actor = self.get_actor(table_id)?;
        let config = actor
            .project_view_async(None)
            .await
            .map(|v| v.config)
            .map_err(ServerError::Engine)?;
        let meta = self
            .table_metadata(table_id)
            .ok_or_else(|| ServerError::NotFound(format!("table {}", table_id.0)))?;

        let registry = Arc::clone(&self.registry);
        let directory = Arc::clone(&self.services.directory);
        let billing = Arc::clone(&self.services.billing);
        let pg_tables = self.pg_tables.clone();
        let notification_hub = self.notification_hub.clone();
        let on_finalized: TableFinalizedHook = Arc::new(
            move |tid, newly_flushed, all_sessions, terminated_at_ms, club_pool_collected| {
                let registry = Arc::clone(&registry);
                let directory = Arc::clone(&directory);
                let billing = Arc::clone(&billing);
                let pg_tables = pg_tables.clone();
                let notification_hub = notification_hub.clone();
                let meta = meta.clone();
                let config = config.clone();
                Box::pin(async move {
                    let (remaining, removed_room_code) = {
                        let mut guard = registry.write().expect("registry rwlock poisoned");
                        let removed_code = guard.table_meta.remove(&tid).and_then(|m| {
                            if let Some(code) = m.room_code {
                                guard.room_codes.remove(&code);
                                Some(code)
                            } else {
                                None
                            }
                        });
                        guard.tables.remove(&tid);
                        guard.terminated_tables.insert(
                            tid,
                            TerminatedTableRecord {
                                meta: meta.clone(),
                                config,
                                sessions: all_sessions,
                                terminated_at_ms,
                                club_pool_collected,
                            },
                        );
                        while guard.terminated_tables.len() > MAX_TERMINATED_TABLES_IN_MEMORY {
                            let oldest_id = guard
                                .terminated_tables
                                .iter()
                                .min_by_key(|(id, rec)| (rec.terminated_at_ms, id.0))
                                .map(|(id, _)| *id);
                            if let Some(evict_id) = oldest_id {
                                guard.terminated_tables.remove(&evict_id);
                            } else {
                                break;
                            }
                        }
                        (guard.tables.len(), removed_code)
                    };
                    directory.remove_lease(tid);
                    if let Some(code) = removed_room_code {
                        directory.unregister_room_code(&code, tid);
                    }
                    crate::telemetry::record_tables_active(remaining);
                    let _ = billing
                        .close_table_billing(poker_billing::TableId::from(tid.0.to_string()))
                        .await;
                    if let Some(pg) = pg_tables {
                        for entry in newly_flushed {
                            if let Err(err) = pg
                                .record_table_session(&poker_pg::TableLedgerSessionRecord {
                                    table_id: tid,
                                    club_id: meta.club_id,
                                    user_id: entry.user_id,
                                    display_name: entry.display_name,
                                    chips_in: entry.chips_in,
                                    chips_out: entry.chips_out,
                                    net_delta: entry.net_delta,
                                    hands_played: entry.hands_played,
                                    closed_at_ms: entry.closed_at_ms.unwrap_or(terminated_at_ms),
                                })
                                .await
                            {
                                tracing::error!(
                                    table_id = tid.0,
                                    user_id = entry.user_id.0,
                                    error = %err,
                                    "failed to persist terminated table session"
                                );
                            }
                        }
                        if let Err(err) = pg.update_club_pool_collected(tid, club_pool_collected).await {
                            tracing::error!(
                                table_id = tid.0,
                                error = %err,
                                "failed to persist club_pool_collected"
                            );
                        }
                        if let Err(err) = pg.mark_table_terminated(tid, terminated_at_ms).await {
                            tracing::error!(
                                table_id = tid.0,
                                error = %err,
                                "failed to mark table terminated in PG"
                            );
                        }
                    }
                    if let Some(hub) = notification_hub {
                        resolve_ended_table_alerts(&hub, tid).await;
                    }
                })
            },
        );

        actor
            .request_terminate_async(on_finalized)
            .await
            .map_err(ServerError::Engine)
    }

    /// Shut down and remove a single active table by `table_id` (blocking wrapper over [`Self::close_table_async`]).
    /// Returns `true` if the table existed and was terminated.
    pub fn close_table(&self, table_id: TableId) -> bool {
        block_on(self.close_table_async(table_id))
    }

    /// Shut down and remove a single active table by `table_id`, closing its billing meter
    /// and marking it terminated in PostgreSQL if configured.
    pub async fn close_table_async(&self, table_id: TableId) -> bool {
        let (removed_meta, removed_actor, remaining) = {
            let mut guard = self.registry.write().expect("registry rwlock poisoned");
            let removed_meta = guard.table_meta.remove(&table_id);
            if let Some(meta) = &removed_meta {
                if let Some(code) = &meta.room_code {
                    guard.room_codes.remove(code);
                }
            }
            let removed_actor = guard.tables.remove(&table_id);
            let remaining = guard.tables.len();
            (removed_meta, removed_actor, remaining)
        };
        if let Some(actor) = &removed_actor {
            let _ = actor.tx.try_send(ActorInput::Shutdown);
        }
        let existed = removed_meta.is_some() || removed_actor.is_some();
        if existed {
            crate::telemetry::record_tables_active(remaining);
            let _ = self
                .services
                .billing
                .close_table_billing(poker_billing::TableId::from(table_id.0.to_string()))
                .await;
            if let Some(pg) = &self.pg_tables {
                let _ = pg.mark_table_terminated(table_id, now_ms()).await;
            }
            if let Some(hub) = &self.notification_hub {
                resolve_ended_table_alerts(hub, table_id).await;
            }
        }
        existed
    }

    /// Shut down and remove all active tables belonging to `club_id` (blocking wrapper over [`Self::close_club_tables_async`]).
    pub fn close_club_tables(&self, club_id: ClubId) -> usize {
        block_on(self.close_club_tables_async(club_id))
    }

    /// Shut down and remove all active tables belonging to `club_id` (used when deleting a club),
    /// closing each table's billing meter and marking it terminated in PostgreSQL if configured.
    pub async fn close_club_tables_async(&self, club_id: ClubId) -> usize {
        let (matching_ids, removed_actors, remaining) = {
            let mut guard = self.registry.write().expect("registry rwlock poisoned");
            let matching_ids: Vec<TableId> = guard
                .table_meta
                .iter()
                .filter_map(|(&tid, meta)| (meta.club_id == Some(club_id)).then_some(tid))
                .collect();
            let mut removed_actors = Vec::with_capacity(matching_ids.len());
            for tid in &matching_ids {
                if let Some(meta) = guard.table_meta.remove(tid) {
                    if let Some(code) = meta.room_code {
                        guard.room_codes.remove(&code);
                    }
                }
                if let Some(actor) = guard.tables.remove(tid) {
                    removed_actors.push(actor);
                }
            }
            let remaining = guard.tables.len();
            (matching_ids, removed_actors, remaining)
        };
        for actor in removed_actors {
            let _ = actor.tx.try_send(ActorInput::Shutdown);
        }
        if !matching_ids.is_empty() {
            crate::telemetry::record_tables_active(remaining);
            let terminated_at_ms = now_ms();
            for tid in &matching_ids {
                let _ = self
                    .services
                    .billing
                    .close_table_billing(poker_billing::TableId::from(tid.0.to_string()))
                    .await;
                if let Some(pg) = &self.pg_tables {
                    let _ = pg.mark_table_terminated(*tid, terminated_at_ms).await;
                }
                if let Some(hub) = &self.notification_hub {
                    resolve_ended_table_alerts(hub, *tid).await;
                }
            }
        }
        matching_ids.len()
    }

    /// Stand `user_id` up from any active tables hosted by `club_id` (used when removing a member).
    pub async fn kick_user_from_club_tables(&self, club_id: ClubId, user_id: UserId) {
        let actors: Vec<TableActorHandle> = {
            let guard = self.registry.read().expect("registry rwlock poisoned");
            guard
                .table_meta
                .iter()
                .filter_map(|(&tid, meta)| {
                    (meta.club_id == Some(club_id))
                        .then(|| guard.tables.get(&tid).cloned())
                        .flatten()
                })
                .collect()
        };
        for actor in actors {
            let _ = actor
                .apply_command_async(
                    EngineCommand::StandUp {
                        player_id: user_id,
                        now_ms: now_ms(),
                    },
                    now_ms(),
                )
                .await;
        }
    }

    /// Stand `user_id` up from every active table on this node (used on account deletion).
    pub async fn kick_user_from_all_tables(&self, user_id: UserId) {
        let actors: Vec<TableActorHandle> = {
            let guard = self.registry.read().expect("registry rwlock poisoned");
            guard.tables.values().cloned().collect()
        };
        for actor in actors {
            let _ = actor
                .apply_command_async(
                    EngineCommand::StandUp {
                        player_id: user_id,
                        now_ms: now_ms(),
                    },
                    now_ms(),
                )
                .await;
        }
    }

    /// Fetch a strictly redacted [`PlayerView`] from the table actor.
    pub fn project_table_view(
        &self,
        table_id: TableId,
        viewer: Option<UserId>,
    ) -> Result<PlayerView, ServerError> {
        let handle = self.get_actor(table_id)?;
        handle.project_view(viewer).map_err(ServerError::Engine)
    }

    /// Async version of [`ServerState::project_table_view`].
    pub async fn project_table_view_async(
        &self,
        table_id: TableId,
        viewer: Option<UserId>,
    ) -> Result<PlayerView, ServerError> {
        let handle = self.get_actor(table_id)?;
        handle
            .project_view_async(viewer)
            .await
            .map_err(ServerError::Engine)
    }

    /// Submit a pending buy-in or reload request awaiting floor approval on `table_id`.
    pub async fn submit_chip_request_async(
        &self,
        table_id: TableId,
        kind: ChipRequestKind,
        user_id: UserId,
        display_name: String,
        seat: u8,
        amount: u64,
    ) -> Result<PendingChipRequest, ServerError> {
        let handle = self.get_actor(table_id)?;
        handle
            .submit_chip_request_async(kind, user_id, display_name, seat, amount, now_ms())
            .await
            .map_err(ServerError::Engine)
    }

    /// List pending buy-in and reload requests on `table_id`.
    pub async fn list_chip_requests_async(
        &self,
        table_id: TableId,
    ) -> Result<Vec<PendingChipRequest>, ServerError> {
        let handle = self.get_actor(table_id)?;
        handle
            .list_chip_requests_async()
            .await
            .map_err(ServerError::Engine)
    }

    /// Approve or decline a pending buy-in or reload request on `table_id`.
    pub async fn decide_chip_request_async(
        &self,
        table_id: TableId,
        request_id: u64,
        actor_id: UserId,
        approve: bool,
    ) -> Result<DecidedChipRequest, ServerError> {
        let handle = self.get_actor(table_id)?;
        handle
            .decide_chip_request_async(request_id, actor_id, approve, now_ms())
            .await
            .map_err(ServerError::Engine)
    }

    /// Promote or revoke a delegated per-table co-host on a running table actor and mirror
    /// the updated list into the server metadata registry.
    pub async fn set_table_co_host_async(
        &self,
        table_id: TableId,
        target_user_id: UserId,
        promote: bool,
        display_name_hint: Option<String>,
    ) -> Result<Vec<u64>, ServerError> {
        let handle = self.get_actor(table_id)?;
        let updated = handle
            .set_co_host_async(target_user_id, promote, display_name_hint, now_ms())
            .await
            .map_err(ServerError::Engine)?;
        let mut guard = self.registry.write().expect("registry rwlock poisoned");
        if let Some(meta) = guard.table_meta.get_mut(&table_id) {
            meta.co_host_user_ids = updated.clone();
        }
        drop(guard);
        Ok(updated)
    }

    /// Override per-step all-in runout pacing in milliseconds for tests (`Some(0)` disables staging).
    pub fn set_table_all_in_runout_step_ms(
        &self,
        table_id: TableId,
        step_ms: Option<u64>,
    ) -> Result<(), ServerError> {
        let handle = self.get_actor(table_id)?;
        handle.set_all_in_runout_step_ms(step_ms);
        Ok(())
    }

    /// Override per-phase seed ceremony timeout in milliseconds for tests.
    pub fn set_table_seed_ceremony_timeout_ms(
        &self,
        table_id: TableId,
        timeout_ms: u64,
    ) -> Result<(), ServerError> {
        let handle = self.get_actor(table_id)?;
        handle
            .set_seed_ceremony_timeout_ms(timeout_ms)
            .map_err(ServerError::Engine)
    }

    /// Trigger a deterministic 15-minute billing tick on `table_id`.
    pub fn trigger_billing_tick(
        &self,
        table_id: TableId,
        tick_index: u64,
        ts_secs: u64,
    ) -> Result<TickOutcome, ServerError> {
        let handle = self.get_actor(table_id)?;
        handle
            .trigger_billing_tick(tick_index, ts_secs)
            .map_err(ServerError::Billing)
    }

    /// Simulate an abrupt worker crash (`SIGKILL`) for `table_id` and fail over to `standby_node_id`.
    ///
    /// Replays `WalStore::load_recovery_stream(table_id)`, shifts active turn/grace/RIT/waitlist
    /// deadlines forward by `downtime_ms`, preserves idempotent billing ticks, and attaches a new
    /// live `TableActor` on the standby node.
    pub fn simulate_worker_crash_and_failover(
        &self,
        table_id: TableId,
        standby_node_id: &str,
        downtime_ms: u64,
    ) -> Result<u64, ServerError> {
        let (old_handle, meta) = {
            let guard = self.registry.read().expect("registry rwlock poisoned");
            let h = guard
                .tables
                .get(&table_id)
                .cloned()
                .ok_or_else(|| ServerError::NotFound(format!("table {}", table_id.0)))?;
            let m = guard
                .table_meta
                .get(&table_id)
                .cloned()
                .ok_or_else(|| ServerError::NotFound(format!("meta {}", table_id.0)))?;
            (h, m)
        };

        let (prev_seq, _) = old_handle.diagnostics().unwrap_or((0, 0));
        let prior_owner = self
            .services
            .directory
            .get_lease(table_id)
            .map(|l| l.owner_node_id);

        // Crash primary actor abruptly without graceful shutdown.
        old_handle.crash();
        if let Some(owner) = prior_owner {
            self.services.directory.mark_node_unhealthy(&owner);
        }

        let recovery_now = now_ms().saturating_add(downtime_ms);
        self.services
            .directory
            .failover_to_standby(table_id, standby_node_id, recovery_now)
            .map_err(|e| ServerError::Routing(format!("{e}")))?;

        let (recovered_handle, actual_downtime) = spawn_recovered_table_actor(
            self.services.wal.clone(),
            meta,
            standby_node_id.to_owned(),
            self.actor_ports(),
            recovery_now,
            prev_seq,
        )
        .map_err(ServerError::Wal)?;

        self.registry
            .write()
            .expect("registry rwlock poisoned")
            .tables
            .insert(table_id, recovered_handle);

        Ok(actual_downtime)
    }

    /// Shut down the server listener and all running table actors.
    pub fn shutdown(&self) {
        self.running.store(false, Ordering::SeqCst);
        let _ = self.shutdown_tx.send(true);
        let handles: Vec<TableActorHandle> = self
            .registry
            .read()
            .expect("registry rwlock poisoned")
            .tables
            .values()
            .cloned()
            .collect();
        for h in handles {
            h.shutdown();
        }
    }

    /// Gracefully stop accepting connections, checkpoint all active WAL actors, and drain within `timeout`.
    pub async fn shutdown_gracefully(&self, timeout: Duration) {
        self.running.store(false, Ordering::SeqCst);
        let _ = self.shutdown_tx.send(true);
        let handles: Vec<TableActorHandle> = self
            .registry
            .read()
            .expect("registry rwlock poisoned")
            .tables
            .values()
            .cloned()
            .collect();
        let drain_fut = async {
            for h in handles {
                h.shutdown_and_flush().await;
            }
        };
        let _ = tokio::time::timeout(timeout, drain_fut).await;
    }

    /// Launch a tournament child table billed to `creator_user_id` (`1 credit / active table-hour`).
    #[allow(clippy::too_many_arguments)]
    pub async fn launch_tournament_table_async(
        &self,
        club_id: ClubId,
        creator_user_id: UserId,
        tournament_id: u64,
        tournament_name: String,
        table_number: u32,
        config: TableConfig,
        hook: crate::actor::TournamentTableEventHook,
    ) -> Result<(TableId, TableActorHandle), ServerError> {
        let table_id = TableId(self.next_table_id.fetch_add(1, Ordering::SeqCst));
        let region = self.services.default_region.clone();
        let ts_secs = now_secs();

        self.services
            .billing
            .preflight_table_launch(LaunchBillingCheck {
                owner_id: poker_billing::UserId::from(creator_user_id.0.to_string()),
                launched_by: poker_billing::UserId::from(creator_user_id.0.to_string()),
                club_id: Some(poker_billing::ClubId::from(club_id.0.to_string())),
                table_id: poker_billing::TableId::from(table_id.0.to_string()),
                tier: TableTier::Standard,
                region: Some(RegionId::from(region.clone())),
                timestamp_secs: ts_secs,
            })
            .await
            .map_err(|e| ServerError::Billing(format!("{e:?}")))?;

        let t_ms = now_ms();
        self.services
            .directory
            .acquire_lease(table_id, &region, &self.services.primary_node_id, t_ms)
            .map_err(|e| ServerError::Routing(format!("{e}")))?;

        if let Some(leases) = &self.redis_leases {
            let acquired = leases
                .acquire_lease(table_id, &self.services.primary_node_id)
                .await
                .map_err(ServerError::Routing)?;
            if acquired.is_none() {
                return Err(ServerError::Routing(format!(
                    "table {} lease held by another node in Redis",
                    table_id.0
                )));
            }
        }

        let table_name = format!("{tournament_name} - Table {table_number}");
        let meta = TableMetadata {
            table_id,
            table_name: table_name.clone(),
            club_id: Some(club_id),
            owner_id: creator_user_id,
            launched_by: creator_user_id,
            tier: TableTier::Standard,
            region: region.clone(),
            room_code: None,
            created_at_ms: t_ms,
            is_quick_seat: false,
            tournament_id: Some(tournament_id),
            tournament_name: Some(tournament_name),
            co_host_user_ids: Vec::new(),
        };

        let mut ports = self.actor_ports();
        ports.on_tournament_event = Some(hook);

        let actor_handle = spawn_new_table_actor(
            self.services.wal.clone(),
            meta.clone(),
            config.clone(),
            self.services.primary_node_id.clone(),
            ports,
        )
        .map_err(ServerError::Wal)?;

        if let Some(pg_tables) = &self.pg_tables {
            let rec = poker_pg::PersistedTableRecord {
                table_id,
                table_name,
                club_id: Some(club_id),
                owner_id: creator_user_id,
                launched_by: creator_user_id,
                tier: TableTier::Standard,
                region,
                room_code: None,
                config,
                created_at_ms: t_ms,
                status: "Active".to_owned(),
                terminated_at_ms: None,
                pending_terminate: false,
                pending_chip_requests_json: serde_json::Value::Array(Vec::new()),
                next_chip_request_id: 1,
                is_quick_seat: false,
                club_pool_collected: 0,
                co_host_user_ids_json: serde_json::Value::Array(Vec::new()),
            };
            let _ = pg_tables.save_table(&rec).await;
        }

        let mut guard = self.registry.write().expect("registry rwlock poisoned");
        guard.table_meta.insert(table_id, meta);
        guard.tables.insert(table_id, actor_handle.clone());
        drop(guard);
        self.spawn_lease_heartbeat(table_id);
        crate::telemetry::record_tables_active(self.active_table_count());
        Ok((table_id, actor_handle))
    }

    /// Look up a live table actor handle by `table_id` (public wrapper for tournament recovery).
    pub fn get_table_actor(&self, table_id: TableId) -> Result<TableActorHandle, ServerError> {
        self.get_actor(table_id)
    }

    /// Look up a live table actor handle by `table_id`.
    pub(crate) fn get_actor(&self, table_id: TableId) -> Result<TableActorHandle, ServerError> {
        self.registry
            .read()
            .expect("registry rwlock poisoned")
            .tables
            .get(&table_id)
            .cloned()
            .ok_or_else(|| ServerError::NotFound(format!("table {}", table_id.0)))
    }

    fn actor_ports(&self) -> ActorPorts {
        let on_session_closed: Option<TableSessionClosedHook> =
            self.pg_tables.as_ref().map(|pg| {
                let pg = Arc::clone(pg);
                let hook: TableSessionClosedHook = Arc::new(move |tid, club_id, entry| {
                    let pg = Arc::clone(&pg);
                    Box::pin(async move {
                        if let Err(err) = pg
                            .record_table_session(&poker_pg::TableLedgerSessionRecord {
                                table_id: tid,
                                club_id,
                                user_id: entry.user_id,
                                display_name: entry.display_name,
                                chips_in: entry.chips_in,
                                chips_out: entry.chips_out,
                                net_delta: entry.net_delta,
                                hands_played: entry.hands_played,
                                closed_at_ms: entry.closed_at_ms.unwrap_or_else(now_ms),
                            })
                            .await
                        {
                            tracing::error!(
                                table_id = tid.0,
                                user_id = entry.user_id.0,
                                error = %err,
                                "failed to persist closed table session"
                            );
                        }
                    })
                });
                hook
            });
        let on_runtime_state_changed: Option<TableRuntimeStateHook> =
            self.pg_tables.as_ref().map(|pg| {
                let pg = Arc::clone(pg);
                let hook: TableRuntimeStateHook = Arc::new(
                    move |tid, pending_terminate, pending_requests, next_request_id| {
                        let pg = Arc::clone(&pg);
                        Box::pin(async move {
                            let reqs_json = serde_json::to_value(&pending_requests)
                                .unwrap_or_else(|_| serde_json::Value::Array(Vec::new()));
                            if let Err(err) = pg
                                .update_table_runtime_state(
                                    tid,
                                    pending_terminate,
                                    reqs_json,
                                    next_request_id,
                                )
                                .await
                            {
                                tracing::error!(
                                    table_id = tid.0,
                                    error = %err,
                                    "failed to persist table runtime state"
                                );
                            }
                        })
                    },
                );
                hook
            });
        ActorPorts {
            clubs: Arc::clone(&self.services.clubs),
            ledger: Arc::clone(&self.services.ledger),
            billing: Arc::clone(&self.services.billing),
            history_sink: Arc::clone(&self.services.history_sink),
            directory: Arc::clone(&self.services.directory),
            moderation: self.services.moderation.clone(),
            on_session_closed,
            on_runtime_state_changed,
            on_notify: self.services.on_notify.clone(),
            avatars: Arc::clone(&self.services.avatars),
            on_quick_seat_expired: None,
            quick_seat_llm: self.services.quick_seat_llm.clone(),
            on_tournament_event: None,
            wal_cipher: self.services.wal_cipher.clone(),
        }
    }
}

async fn handle_connection(stream: TcpStream, handle: ServerHandle) {
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);

    let req = match read_http_request_async(&mut reader).await {
        Ok(Some(r)) => r,
        _ => return,
    };

    if is_ws_upgrade(&req) {
        if send_ws_handshake_async(&mut write_half, &req)
            .await
            .is_err()
        {
            return;
        }
        run_ws_session(reader, write_half, handle).await;
    } else {
        handle_http_request(&req, &mut write_half, &handle).await;
        let _ = write_half.shutdown().await;
    }
}

async fn run_ws_session<R, W>(mut reader: R, writer_half: W, handle: ServerHandle)
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let conn_id = ConnId(handle.next_conn_id.fetch_add(1, Ordering::SeqCst));
    let outbound = BoundedWsOutbound::new();
    let _writer_task = spawn_ws_writer_async(writer_half, outbound.clone());

    let mut bound_table: Option<(TableActorHandle, UserId)> = None;
    let ping_every = crate::ws::ws_keepalive_interval();
    let mut ping_interval =
        tokio::time::interval_at(tokio::time::Instant::now() + ping_every, ping_every);
    ping_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            _ = ping_interval.tick() => {
                outbound.push_control(WsOpcode::Ping, Vec::new());
            }
            inbound = read_ws_message_async(&mut reader) => {
                let Ok(Some(msg)) = inbound else {
                    break;
                };
                match msg.opcode {
                    WsOpcode::Close => break,
                    WsOpcode::Ping => {
                        outbound.push_control(WsOpcode::Pong, msg.payload);
                    }
                    WsOpcode::Pong => {}
                    WsOpcode::Binary => {
                        let Ok(env) = ClientEnvelope::decode(&msg.payload) else {
                            continue;
                        };
                        if let Some(ClientPayload::Join(join)) = &env.payload {
                            match authenticate_and_join(conn_id, join.clone(), &outbound, &handle).await {
                                Ok((actor, uid)) => {
                                    bound_table = Some((actor, uid));
                                }
                                Err(_) => {
                                    outbound.close();
                                    break;
                                }
                            }
                        } else if let Some((ref actor, uid)) = bound_table {
                            let _ = actor.tx.try_send(ActorInput::ClientEnvelope {
                                conn_id,
                                user_id: uid,
                                env,
                            });
                        }
                    }
                    WsOpcode::Text | WsOpcode::Continuation => {}
                }
            }
        }
    }

    if let Some((actor, uid)) = bound_table {
        let _ = actor.tx.try_send(ActorInput::ClientDisconnected {
            conn_id,
            user_id: uid,
        });
    }
    outbound.close();
}

async fn authenticate_and_join(
    conn_id: ConnId,
    join: poker_proto::JoinOrResume,
    outbound: &BoundedWsOutbound,
    handle: &ServerHandle,
) -> Result<(TableActorHandle, UserId), ServerError> {
    let claims = handle
        .services
        .auth
        .verify_jwt(&join.auth_jwt)
        .await
        .map_err(|e| ServerError::Unauthorized(format!("{e:?}")))?;
    handle
        .services
        .auth
        .require_gameplay_eligible(claims.sub)
        .await
        .map_err(|e| ServerError::Unauthorized(format!("{e:?}")))?;

    let table_id = handle
        .resolve_table_id(&join.table_id)
        .ok_or_else(|| ServerError::NotFound(join.table_id.clone()))?;
    let actor = handle.get_actor(table_id)?;

    if let Some(club_id) = actor.metadata.club_id {
        match handle
            .services
            .clubs
            .verify_table_join_eligible(poker_auth::ClubId(club_id.0), claims.sub)
            .await
        {
            Ok(_) => {}
            Err(poker_clubs::ClubError::NotAMember(_))
                if actor
                    .metadata
                    .tournament_id
                    .is_some_and(|tid| handle.is_tournament_participant(tid, claims.sub.0)) =>
            {
                // Registered guest participant of this tournament is permitted on its child tables.
            }
            Err(e) => return Err(ServerError::Club(format!("{e:?}"))),
        }
    } else if actor.metadata.is_quick_seat {
        // SEC-18: Quick Seat bot tables are private to their owner and matched participants.
        let is_owner = actor.metadata.owner_id.0 == claims.sub.0;
        let is_seated = if is_owner {
            true
        } else {
            actor
                .project_view_async(Some(UserId(claims.sub.0)))
                .await
                .is_ok_and(|v| {
                    v.seats
                        .iter()
                        .flatten()
                        .any(|s| s.player_id.0 == claims.sub.0)
                })
        };
        if !is_owner && !is_seated {
            return Err(ServerError::Unauthorized(
                "not authorized for this quick seat table".to_owned(),
            ));
        }
    } else {
        // SEC-18: Standalone private tables require room_code possession, owner, or active participant status.
        let is_owner = actor.metadata.owner_id.0 == claims.sub.0;
        let has_room_code = actor.metadata.room_code.as_deref().is_some_and(|rc| {
            !rc.is_empty() && rc.eq_ignore_ascii_case(join.table_id.trim())
        });
        let is_participant = if is_owner || has_room_code {
            true
        } else {
            actor
                .project_view_async(Some(UserId(claims.sub.0)))
                .await
                .is_ok_and(|v| {
                    v.seats
                        .iter()
                        .flatten()
                        .any(|s| s.player_id.0 == claims.sub.0)
                        || v.waitlist.iter().any(|w| w.0 == claims.sub.0)
                })
        };
        if !is_owner && !has_room_code && !is_participant {
            return Err(ServerError::Unauthorized(
                "room_code required to access standalone table".to_owned(),
            ));
        }
    }

    let _prior_conn = handle
        .services
        .auth
        .register_active_table_device(claims.sub, poker_auth::TableId(table_id.0), conn_id)
        .await
        .map_err(|e| ServerError::Unauthorized(format!("{e:?}")))?;

    let uid = UserId(claims.sub.0);
    if let Some(real_name) = handle.services.auth.get_display_name(claims.sub).await {
        let _ = actor.tx.try_send(ActorInput::UpdatePlayerDisplayName {
            user_id: uid,
            display_name: real_name,
        });
    }
    let (reply_tx, reply_rx) = oneshot::channel();
    actor
        .tx
        .try_send(ActorInput::ClientJoin {
            conn_id,
            user_id: uid,
            join,
            outbound: outbound.clone(),
            reply: reply_tx,
        })
        .map_err(|_| ServerError::NotFound("table actor offline".into()))?;

    reply_rx
        .await
        .map_err(|_| ServerError::NotFound("table actor closed".into()))?
        .map_err(ServerError::Engine)?;

    Ok((actor, uid))
}

async fn handle_http_request<W: tokio::io::AsyncWrite + Unpin>(
    req: &HttpRequest,
    writer: &mut W,
    handle: &ServerHandle,
) {
    if req.method == "GET" && (req.path == "/health" || req.path == "/healthz") {
        let body = format!(
            "{{\"status\":\"ok\",\"region\":\"{}\"}}",
            handle.services.default_region
        );
        let _ =
            write_http_response_async(writer, 200, "OK", "application/json", body.as_bytes()).await;
        return;
    }

    if req.method == "GET" && req.path.starts_with("/h/") {
        handle.services.history_query.flush_pending().await;
        let share_res = handle
            .services
            .history_query
            .get_public_share_replay(&req.path)
            .await;
        match share_res {
            Ok(replay) => {
                let body = format!(
                    "{{\"hand_id\":{},\"hand_number\":{},\"variant\":\"{:?}\",\"text_summary\":{:?}}}",
                    replay.hand_id.0, replay.display_hand_number(), replay.variant, replay.text_summary
                );
                let _ = write_http_response_async(
                    writer,
                    200,
                    "OK",
                    "application/json",
                    body.as_bytes(),
                )
                .await;
            }
            Err(_) => {
                let _ =
                    write_http_response_async(writer, 404, "Not Found", "text/plain", b"Not Found")
                        .await;
            }
        }
        return;
    }

    if req.method == "GET" && req.path.starts_with("/clubs/") {
        let rest = req.path.trim_start_matches("/clubs/");
        if let Some((cid_str, file)) = rest.split_once('/') {
            if let (Ok(cid), Some(ledger)) =
                (cid_str.parse::<u64>(), &handle.services.ledger_exporter)
            {
                let viewer = parse_query_u64(&req.query, "viewer").unwrap_or(1);
                let actor = LedgerActor {
                    user_id: poker_ledger::UserId(viewer),
                    role: LedgerRole::Owner,
                };
                if file == "ledger.csv" {
                    if let Ok(csv) = ledger
                        .export_club_period_csv_async(actor, poker_ledger::ClubId(cid), None)
                        .await
                    {
                        let _ = write_http_response_async(
                            writer,
                            200,
                            "OK",
                            "text/csv",
                            csv.as_bytes(),
                        )
                        .await;
                        return;
                    }
                } else if file == "ledger.png" {
                    if let Ok(card) = ledger
                        .export_club_period_png_async(actor, poker_ledger::ClubId(cid), None)
                        .await
                    {
                        let _ = write_http_response_async(
                            writer,
                            200,
                            "OK",
                            "image/png",
                            &card.png_bytes,
                        )
                        .await;
                        return;
                    }
                }
            }
        }
    }

    if req.method == "GET" && req.path.starts_with("/sessions/") {
        let rest = req.path.trim_start_matches("/sessions/");
        if let Some((tid_str, file)) = rest.split_once('/') {
            if let Ok(tid) = tid_str.parse::<u64>() {
                let viewer = parse_query_u64(&req.query, "viewer").unwrap_or(1);
                if let Ok(view) = handle.project_table_view_async(TableId(tid), None).await {
                    let seat = view
                        .seats
                        .iter()
                        .flatten()
                        .find(|s| s.player_id.0 == viewer)
                        .or_else(|| view.seats.iter().flatten().next());
                    if let Some(s) = seat {
                        let record = SessionChipRecord {
                            session_id: poker_ledger::SessionId(1),
                            club_id: poker_ledger::ClubId(view.club_id.map_or(0, |c| c.0)),
                            table_id: poker_ledger::TableId(tid),
                            period_id: PeriodId::new(1),
                            user_id: poker_ledger::UserId(s.player_id.0),
                            chips_in: s.stack,
                            chips_out: s.stack,
                            net_delta: 0,
                            hands_played: view.current_hand_id.map_or(0, |h| h.0 as u32),
                            closed_at: now_ms(),
                        };
                        if file == "ledger.csv" {
                            if let Ok(csv) = export_session_summary_csv(&record) {
                                let _ = write_http_response_async(
                                    writer,
                                    200,
                                    "OK",
                                    "text/csv",
                                    csv.as_bytes(),
                                )
                                .await;
                                return;
                            }
                        } else if file == "ledger.png" {
                            if let Ok(card) = export_session_summary_png(&record) {
                                let _ = write_http_response_async(
                                    writer,
                                    200,
                                    "OK",
                                    "image/png",
                                    &card.png_bytes,
                                )
                                .await;
                                return;
                            }
                        }
                    }
                }
            }
        }
    }

    if req.method == "GET" && req.path.starts_with("/tables/") {
        let code_or_id = req.path.trim_start_matches("/tables/");
        if let Some(tid) = handle.resolve_table_id(code_or_id) {
            let body = format!("{{\"table_id\":{}}}", tid.0);
            let _ =
                write_http_response_async(writer, 200, "OK", "application/json", body.as_bytes())
                    .await;
            return;
        }
    }

    let _ = write_http_response_async(writer, 404, "Not Found", "text/plain", b"Not Found").await;
}

fn parse_query_u64(query: &str, key: &str) -> Option<u64> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return v.parse::<u64>().ok();
            }
        }
    }
    None
}

struct StatsTapHistorySink {
    inner: Arc<dyn HistorySink>,
    stats: Arc<crate::stats::StatsService>,
    registry: Arc<RwLock<ServerRegistry>>,
}

impl HistorySink for StatsTapHistorySink {
    fn enqueue_hand_record(&self, record: poker_core::CompletedHandRecord) {
        let format = self
            .registry
            .read()
            .ok()
            .and_then(|r| {
                r.table_meta
                    .get(&record.table_id)
                    .map(|m| m.tournament_id.is_some())
            })
            .map_or("cash", |is_t| if is_t { "tournament" } else { "cash" });
        self.stats.ingest_hand_in_memory(&record, format);
        self.inner.enqueue_hand_record(record);
    }
}

async fn resolve_ended_table_alerts(
    hub: &crate::notifications::NotificationHub,
    table_id: TableId,
) {
    if let Err(e) = hub
        .resolve_by_table(
            table_id.0,
            &[
                "CLUB_TABLE_STARTED",
                "TABLE_RESUMED",
                "TABLE_RECOVERED",
                "TABLE_BUYIN_REQUEST",
            ],
            None,
            "Ended",
            now_secs() as i64,
        )
        .await
    {
        tracing::warn!(
            table_id = table_id.0,
            error = %e,
            "failed to resolve ended table notifications"
        );
    }
}

fn generate_room_code(_table_id: u64) -> String {
    // SEC-17: OS CSPRNG room code with 8 chars over a 32-symbol alphabet (40 bits uniform entropy).
    const ALPHABET: &[u8; 32] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
    let mut bytes = [0u8; 8];
    fill_os_random_bytes(&mut bytes);
    let mut code = String::with_capacity(8);
    for b in bytes {
        code.push(ALPHABET[(b & 31) as usize] as char);
    }
    code
}

pub(crate) fn fill_os_random_bytes(buf: &mut [u8]) {
    use std::io::Read as _;
    let mut f = std::fs::File::open("/dev/urandom").expect("failed to open OS CSPRNG");
    f.read_exact(buf).expect("failed to read OS CSPRNG");
}
