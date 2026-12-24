//! Module 10 (`poker-server`): Single-writer `TableActor` runtime, RFC 6455 binary WebSocket
//! gateway, Axum production HTTP/HTTPS REST API, native `rustls` TLS, regional lease routing,
//! and WAL-backed worker failover.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod actor;
pub mod anti_collusion;
pub mod club_schedules;
pub mod config;
pub mod executor;
pub mod fairness;
pub mod http_api;
pub mod notifications;
pub mod quick_seat_bots;
pub mod quick_seat_llm;
pub mod remote_config;
pub mod routing;
pub mod sentry_scrub;
pub mod server;
pub mod session_awards;
pub mod stats;
pub mod telemetry;
pub mod tls;
pub mod tournament;
pub mod ws;

pub use actor::{
    spawn_new_table_actor, spawn_recovered_table_actor, spawn_recovered_table_actor_with_runtime,
    ActorInput, ActorPorts, AvatarRegistry, ChipRequestKind, DecidedChipRequest,
    PendingChipRequest, RecoveredRuntimeState, SharedWalStore, TableActorHandle, TableMetadata,
    TableNotificationEvent, TableNotificationHook, TableRuntimeStateHook,
};
pub use config::{ConfigError, ServerConfig, TlsMode};
pub use executor::{block_on, now_ms, now_secs, runtime_handle, spawn_task};
pub use http_api::{build_router, PgPoolStatsProbe, ProductionExtras, ReadinessProbe};
pub use notifications::{
    channel_id_for_kind, is_action_required_kind, is_ephemeral_fyi_kind,
    should_deliver_notification, InMemoryNotificationStore, NotificationHub, NotificationStore,
    PgNotificationStore, EPHEMERAL_FYI_BADGE_TTL_SECS, EPHEMERAL_FYI_KINDS,
};
pub use routing::{
    EngineNodeInfo, RegionDirectory, RoutingError, TableLease, DEFAULT_LEASE_HEARTBEAT_MS,
    DEFAULT_LEASE_TTL_MS, REGION_FRANKFURT, REGION_HYDERABAD, REGION_MUMBAI, REGION_SINGAPORE,
    REGION_US_EAST,
};
pub use sentry_scrub::{scrub_sentry_breadcrumb, scrub_sentry_event, scrub_sentry_text};
pub use server::{
    LaunchClubTableRequest, LaunchQuickSeatRequest, LaunchStandaloneTableRequest, PokerServer,
    ProductionServerRunner, ServerError, ServerHandle, ServerServices,
};
pub use stats::{
    CreditPassOption, EntitlementView, GrantSubscriptionResponse, RedeemPassResponse,
    SelfStatsResponse, StatsService, StatsServiceError, TableHudPlayerView, TableHudResponse,
    TrialActivationResponse, UpsertNoteResponse, STATS_COMPLIANCE_NOTICE,
};
pub use telemetry::{init_prometheus, init_tracing, render_metrics};
pub use tls::{load_tls_acceptor, load_tls_acceptor_from_pem_bytes, TlsError};
pub use tournament::{
    CreateTournamentInput, DirectorActionInput, TournamentApiError, TournamentConfigInput,
    TournamentManager,
};
pub use ws::{
    base64_encode, compute_ws_accept_key, encode_ws_binary_frame, is_ws_upgrade, read_http_request,
    read_http_request_async, read_ws_message, read_ws_message_async, send_ws_handshake,
    send_ws_handshake_async, sha1, spawn_ws_writer, spawn_ws_writer_async, write_http_response,
    write_http_response_async, write_ws_frame, write_ws_frame_async, ws_keepalive_interval,
    BoundedWsOutbound, HttpRequest, OutboundItem, TournamentWsEnvelope, TournamentWsEvent,
    WsMessage, WsOpcode, DEFAULT_WS_KEEPALIVE_INTERVAL, MAX_WS_PAYLOAD_BYTES,
};
