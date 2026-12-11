//! Production Axum HTTP REST gateway, Prometheus metrics, CORS, sliding-window IP rate
//! limiting, native `rustls` TLS listener adapter, and WebSocket upgrade bridge (`/ws`).

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::header::HeaderName;
use axum::http::{header, HeaderMap, HeaderValue, Method, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use metrics_exporter_prometheus::PrometheusHandle;
use poker_auth::{
    AuthError, ClubId as AuthClubId, OidcProvider, OidcVerifierPort, Timestamp,
    UserId as AuthUserId,
};
use poker_billing::{
    BillingError, RawReceipt, ReceiptProvider, TableTier, UserId as BillingUserId,
};
use poker_clubs::{ClubError, FloorPermission};
use poker_core::{
    BombPotRule, ClubId, EngineCommand, GrantId, HandId, StraddleKind, TableConfig, UserId, Variant,
};
use poker_history::{HistoryError, ShareOptions};
use poker_infra::{JwksOidcVerifier, OidcVerifierConfig, RedisLeaseCoordinator};
use poker_ledger::{LedgerActor, LedgerRole};
use poker_pg::{PersistedTableRecord, PgAuthRepo, PgClubRepo, PgLedgerRepo, PgTableRepo};
use poker_proto::{ClientEnvelope, ClientPayload, ProtoMessage};
use serde::{Deserialize, Serialize};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio_rustls::server::TlsStream;
use tokio_rustls::TlsAcceptor;
use tower_http::cors::{Any, CorsLayer};
use tower_http::trace::TraceLayer;

use crate::actor::{ActorInput, TableActorHandle};
use crate::config::ServerConfig;
use crate::executor::{now_ms, now_secs, spawn_task};
use crate::server::{
    LaunchClubTableRequest, LaunchStandaloneTableRequest, ServerError, ServerHandle,
};
use crate::telemetry;
use crate::ws::{BoundedWsOutbound, OutboundItem, WsOpcode};

/// Async readiness probe callback checked on `GET /readyz`.
pub type ReadinessProbe = Arc<dyn Fn() -> Pin<Box<dyn Future<Output = bool> + Send>> + Send + Sync>;

/// Optional production adapters injected into [`PokerServer::start_production`](crate::PokerServer::start_production).
#[derive(Clone, Default)]
pub struct ProductionExtras {
    /// Prometheus exporter scrape handle for `GET /metrics`.
    pub prometheus: Option<PrometheusHandle>,
    /// PostgreSQL auth repository for compliance endpoints (age gate & grievances).
    pub pg_auth: Option<Arc<PgAuthRepo>>,
    /// PostgreSQL club repository for club creation & DB-backed RBAC lookups.
    pub pg_club: Option<Arc<PgClubRepo>>,
    /// PostgreSQL active table repository for persisting tables across restarts.
    pub pg_tables: Option<Arc<PgTableRepo>>,
    /// PostgreSQL ledger repository for club settlement cycle management.
    pub pg_ledger: Option<Arc<PgLedgerRepo>>,
    /// External readiness probe (e.g. `SELECT 1` on PostgreSQL / NATS / Redis).
    pub readiness_probe: Option<ReadinessProbe>,
    /// Shared Redis lease coordinator used for `Fly-Replay` cross-machine table routing.
    pub redis_leases: Option<Arc<RedisLeaseCoordinator>>,
}

#[derive(Clone)]
struct ApiState {
    handle: ServerHandle,
    config: Arc<ServerConfig>,
    prometheus: PrometheusHandle,
    pg_auth: Option<Arc<PgAuthRepo>>,
    pg_club: Option<Arc<PgClubRepo>>,
    pg_tables: Option<Arc<PgTableRepo>>,
    pg_ledger: Option<Arc<PgLedgerRepo>>,
    readiness_probe: Option<ReadinessProbe>,
    redis_leases: Option<Arc<RedisLeaseCoordinator>>,
    rate_limiter: Arc<IpRateLimiter>,
}

struct IpRateLimiter {
    limit_per_min: u32,
    buckets: Mutex<HashMap<std::net::IpAddr, VecDeque<Instant>>>,
}

impl IpRateLimiter {
    fn new(limit_per_min: u32) -> Self {
        Self {
            limit_per_min: limit_per_min.max(1),
            buckets: Mutex::new(HashMap::new()),
        }
    }

    fn allow(&self, ip: std::net::IpAddr) -> bool {
        let now = Instant::now();
        let window = Duration::from_secs(60);
        let mut guard = self.buckets.lock().expect("rate limiter mutex poisoned");
        let q = guard.entry(ip).or_default();
        while let Some(&front) = q.front() {
            if now.duration_since(front) >= window {
                q.pop_front();
            } else {
                break;
            }
        }
        if q.len() >= self.limit_per_min as usize {
            return false;
        }
        q.push_back(now);
        true
    }
}

/// JSON error envelope returned by HTTP gateway endpoints.
#[derive(Debug, Serialize)]
struct ApiErrorBody {
    error: &'static str,
    message: String,
}

struct ApiError {
    status: StatusCode,
    code: &'static str,
    message: String,
}

impl ApiError {
    fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(ApiErrorBody {
                error: self.code,
                message: self.message,
            }),
        )
            .into_response()
    }
}

impl From<AuthError> for ApiError {
    fn from(err: AuthError) -> Self {
        match err {
            AuthError::AgeVerificationRequired => Self::new(
                StatusCode::FORBIDDEN,
                "age_verification_required",
                "18+ age verification required before club or gameplay access",
            ),
            AuthError::Unauthenticated(_)
            | AuthError::InvalidToken(_)
            | AuthError::TokenExpired
            | AuthError::InvalidRefreshToken
            | AuthError::RefreshTokenReused => {
                Self::new(StatusCode::UNAUTHORIZED, "unauthorized", format!("{err:?}"))
            }
            AuthError::AccountSuspended { .. } => {
                Self::new(StatusCode::FORBIDDEN, "forbidden", format!("{err:?}"))
            }
            AuthError::OtpRateLimited { retry_after_secs }
            | AuthError::OtpLockedOut { retry_after_secs } => Self::new(
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                format!("retry after {retry_after_secs}s"),
            ),
            other => Self::new(StatusCode::BAD_REQUEST, "auth_error", format!("{other:?}")),
        }
    }
}

impl From<ClubError> for ApiError {
    fn from(err: ClubError) -> Self {
        match err {
            ClubError::Auth(a) => Self::from(a),
            ClubError::ClubNotFound(_)
            | ClubError::TemplateNotFound(_)
            | ClubError::TableNotFound(_)
            | ClubError::InviteNotFound => {
                Self::new(StatusCode::NOT_FOUND, "not_found", format!("{err:?}"))
            }
            ClubError::NotAMember(_) => Self::new(
                StatusCode::FORBIDDEN,
                "not_a_club_member",
                "Only approved members of this club can access this resource".to_owned(),
            ),
            ClubError::Unauthorized(_)
            | ClubError::MembershipPending(_)
            | ClubError::MemberBanned(_) => {
                Self::new(StatusCode::FORBIDDEN, "forbidden", format!("{err:?}"))
            }
            ClubError::AlreadyMember(_)
            | ClubError::OwnedClubLimitReached { .. }
            | ClubError::MemberLimitReached { .. }
            | ClubError::ConcurrentTableLimitReached { .. }
            | ClubError::TemplateLimitReached { .. }
            | ClubError::NicknameLocked => {
                Self::new(StatusCode::CONFLICT, "conflict", format!("{err:?}"))
            }
            ClubError::InvalidOperation(ref msg) if msg.starts_with("conflict:") => {
                Self::new(StatusCode::CONFLICT, "conflict", msg.clone())
            }
            other => Self::new(StatusCode::BAD_REQUEST, "club_error", format!("{other:?}")),
        }
    }
}

impl From<ServerError> for ApiError {
    fn from(err: ServerError) -> Self {
        match err {
            ServerError::Unauthorized(m) => Self::new(StatusCode::UNAUTHORIZED, "unauthorized", m),
            ServerError::Club(m) if m.contains("AgeVerificationRequired") => {
                Self::new(StatusCode::FORBIDDEN, "age_verification_required", m)
            }
            ServerError::Club(m) => Self::new(StatusCode::FORBIDDEN, "club_error", m),
            ServerError::Billing(m) => Self::new(StatusCode::PAYMENT_REQUIRED, "billing_error", m),
            ServerError::NotFound(m) => Self::new(StatusCode::NOT_FOUND, "not_found", m),
            other => Self::new(StatusCode::BAD_REQUEST, "server_error", format!("{other}")),
        }
    }
}

impl From<HistoryError> for ApiError {
    fn from(err: HistoryError) -> Self {
        match err {
            HistoryError::NotFound => Self::new(StatusCode::NOT_FOUND, "not_found", "not found"),
            HistoryError::NotParticipant => {
                Self::new(StatusCode::FORBIDDEN, "forbidden", "not a participant")
            }
            other => Self::new(
                StatusCode::BAD_REQUEST,
                "history_error",
                format!("{other:?}"),
            ),
        }
    }
}

impl From<BillingError> for ApiError {
    fn from(err: BillingError) -> Self {
        match err {
            BillingError::InvalidReceipt { .. } => Self::new(
                StatusCode::BAD_REQUEST,
                "invalid_receipt",
                format!("{err:?}"),
            ),
            BillingError::InsufficientCredits { .. } => Self::new(
                StatusCode::PAYMENT_REQUIRED,
                "insufficient_credits",
                format!("{err:?}"),
            ),
            other => Self::new(
                StatusCode::BAD_REQUEST,
                "billing_error",
                format!("{other:?}"),
            ),
        }
    }
}

/// Build the configured Axum [`Router`] for HTTP API, health probes, Prometheus `/metrics`, and `/ws`.
pub fn build_router(
    handle: ServerHandle,
    config: ServerConfig,
    extras: ProductionExtras,
) -> Router {
    let prometheus = extras.prometheus.unwrap_or_else(telemetry::init_prometheus);
    let rate_limiter = Arc::new(IpRateLimiter::new(config.rate_limit_rpm));
    let cors = build_cors_layer(&config.cors_allowed_origins);

    let state = ApiState {
        handle,
        config: Arc::new(config),
        prometheus,
        pg_auth: extras.pg_auth,
        pg_club: extras.pg_club,
        pg_tables: extras.pg_tables,
        pg_ledger: extras.pg_ledger,
        readiness_probe: extras.readiness_probe,
        redis_leases: extras.redis_leases,
        rate_limiter,
    };

    Router::new()
        .route("/healthz", get(healthz_handler))
        .route("/health", get(healthz_handler))
        .route("/readyz", get(readyz_handler))
        .route("/metrics", get(metrics_handler))
        .route("/ws", get(ws_upgrade_handler))
        .route("/h/{slug}", get(public_share_handler))
        .route("/join/{club_code}", get(public_club_invite_landing_handler))
        .route("/tables/{id_or_code}", get(resolve_table_handler))
        .route("/clubs/{club_id}/ledger.csv", get(club_ledger_csv_handler))
        .route("/clubs/{club_id}/ledger.png", get(club_ledger_png_handler))
        .route(
            "/v1/clubs/{club_id}/ledger/export.csv",
            get(v1_club_ledger_csv_handler),
        )
        .route(
            "/v1/clubs/{club_id}/ledger/export.png",
            get(v1_club_ledger_png_handler),
        )
        .route(
            "/v1/clubs/{club_id}/ledger/cycles",
            get(list_club_ledger_cycles_handler),
        )
        .route(
            "/v1/clubs/{club_id}/ledger/cycles/close",
            post(close_club_ledger_cycle_handler),
        )
        .route(
            "/v1/clubs/{club_id}/ledger/tables",
            get(list_club_cycle_tables_handler),
        )
        .route("/v1/auth/google", post(google_auth_handler))
        .route("/v1/auth/dev", post(dev_auth_handler))
        .route("/v1/auth/age/confirm", post(confirm_age_handler))
        .route("/v1/users/me", get(get_my_profile_handler))
        .route("/v1/users/me/avatar", put(update_my_avatar_handler))
        .route("/v1/compliance/grievances", post(submit_grievance_handler))
        .route(
            "/v1/clubs",
            post(create_club_handler).get(list_clubs_handler),
        )
        .route("/v1/clubs/join-by-code", post(join_club_by_code_handler))
        .route("/v1/clubs/{club_id}", delete(delete_club_handler))
        .route("/v1/clubs/{club_id}/join", post(join_club_handler))
        .route(
            "/v1/clubs/{club_id}/invites",
            post(create_club_invite_handler),
        )
        .route("/v1/clubs/{club_id}/members", get(list_club_members_handler))
        .route(
            "/v1/clubs/{club_id}/members/{user_id}",
            delete(remove_club_member_handler),
        )
        .route(
            "/v1/clubs/{club_id}/requests/{user_id}/approve",
            post(approve_club_request_handler),
        )
        .route(
            "/v1/clubs/{club_id}/requests/{user_id}/reject",
            post(reject_club_request_handler),
        )
        .route("/v1/tables/active", get(list_active_tables_handler))
        .route("/v1/tables/terminated", get(list_terminated_tables_handler))
        .route("/v1/tables/club", post(launch_club_table_handler))
        .route(
            "/v1/tables/standalone",
            post(launch_standalone_table_handler),
        )
        .route(
            "/v1/tables/{id_or_code}",
            get(get_table_view_handler).delete(terminate_table_handler),
        )
        .route(
            "/v1/tables/{id_or_code}/ledger",
            get(get_table_ledger_handler),
        )
        .route("/v1/tables/{id_or_code}/seat", post(seat_player_handler))
        .route("/v1/tables/{id_or_code}/stand", post(stand_up_handler))
        .route("/v1/tables/{id_or_code}/topup", post(topup_player_handler))
        .route("/v1/tables/{id_or_code}/sit-out", post(sit_out_handler))
        .route(
            "/v1/tables/{id_or_code}/start-hand",
            post(start_hand_handler),
        )
        .route(
            "/v1/tables/{id_or_code}/hands",
            get(list_table_hands_handler),
        )
        .route("/v1/hands/{hand_id}/replay", get(get_hand_replay_handler))
        .route("/v1/hands/{hand_id}/share", post(create_share_link_handler))
        .route("/v1/billing/wallet", get(get_wallet_handler))
        .route("/v1/billing/runway", get(get_runway_handler))
        .route("/v1/webhooks/apple", post(apple_webhook_handler))
        .route("/v1/webhooks/google", post(google_webhook_handler))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            rate_limit_middleware,
        ))
        .layer(cors)
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

fn build_cors_layer(origins: &[String]) -> CorsLayer {
    let base = CorsLayer::new()
        .allow_methods([Method::GET, Method::POST, Method::DELETE, Method::OPTIONS])
        .allow_headers([header::AUTHORIZATION, header::CONTENT_TYPE]);

    if origins.is_empty() || origins.iter().any(|o| o == "*") {
        base.allow_origin(Any)
    } else {
        let parsed: Vec<HeaderValue> = origins
            .iter()
            .filter_map(|o| HeaderValue::from_str(o).ok())
            .collect();
        base.allow_origin(parsed)
    }
}

async fn rate_limit_middleware(
    State(state): State<ApiState>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let path = req.uri().path();
    if path == "/healthz" || path == "/health" || path == "/readyz" || path == "/metrics" {
        return next.run(req).await;
    }

    let ip = extract_client_ip(&req, state.config.tls_mode);

    if !state.rate_limiter.allow(ip) {
        return ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "rate limit exceeded",
        )
        .into_response();
    }

    next.run(req).await
}

/// Serve the production Axum router over either `TlsAcceptor` (`https`/`wss`) or plaintext `TcpListener`.
pub(crate) async fn serve_production(
    listener: TcpListener,
    tls: Option<TlsAcceptor>,
    handle: ServerHandle,
    config: ServerConfig,
    extras: ProductionExtras,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let app =
        build_router(handle, config, extras).into_make_service_with_connect_info::<PeerAddr>();
    let shutdown_signal = async move {
        while !*shutdown_rx.borrow() {
            if shutdown_rx.changed().await.is_err() {
                break;
            }
        }
    };

    if let Some(acceptor) = tls {
        let tls_listener = TlsStreamListener::spawn(listener, acceptor);
        let _ = axum::serve(tls_listener, app)
            .with_graceful_shutdown(shutdown_signal)
            .await;
    } else {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(shutdown_signal)
            .await;
    }
}

struct TlsStreamListener {
    local_addr: SocketAddr,
    rx: mpsc::Receiver<(TlsStream<TcpStream>, SocketAddr)>,
}

impl TlsStreamListener {
    fn spawn(listener: TcpListener, acceptor: TlsAcceptor) -> Self {
        let local_addr = listener
            .local_addr()
            .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));
        let (tx, rx) = mpsc::channel::<(TlsStream<TcpStream>, SocketAddr)>(256);
        spawn_task(async move {
            loop {
                match listener.accept().await {
                    Ok((tcp, peer)) => {
                        let _ = tcp.set_nodelay(true);
                        let acc = acceptor.clone();
                        let tx_clone = tx.clone();
                        spawn_task(async move {
                            if let Ok(tls_stream) = acc.accept(tcp).await {
                                let _ = tx_clone.send((tls_stream, peer)).await;
                            }
                        });
                    }
                    Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
                }
            }
        });
        Self { local_addr, rx }
    }
}

impl axum::serve::Listener for TlsStreamListener {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match self.rx.recv().await {
            Some(pair) => pair,
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        Ok(self.local_addr)
    }
}

#[derive(Clone, Copy, Debug)]
struct PeerAddr(SocketAddr);

impl axum::extract::connect_info::Connected<axum::serve::IncomingStream<'_, TcpListener>>
    for PeerAddr
{
    fn connect_info(target: axum::serve::IncomingStream<'_, TcpListener>) -> Self {
        Self(*target.remote_addr())
    }
}

impl axum::extract::connect_info::Connected<axum::serve::IncomingStream<'_, TlsStreamListener>>
    for PeerAddr
{
    fn connect_info(target: axum::serve::IncomingStream<'_, TlsStreamListener>) -> Self {
        Self(*target.remote_addr())
    }
}

async fn authenticate_bearer(
    headers: &HeaderMap,
    state: &ApiState,
) -> Result<poker_auth::AuthClaims, ApiError> {
    let raw = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::UNAUTHORIZED,
                "unauthorized",
                "missing Authorization header",
            )
        })?;
    let token = raw
        .strip_prefix("Bearer ")
        .or_else(|| raw.strip_prefix("bearer "))
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::UNAUTHORIZED,
                "unauthorized",
                "expected Bearer token",
            )
        })?;
    let claims = state.handle.services().auth.verify_jwt(token).await?;
    Ok(claims)
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    region: String,
    node_id: String,
    active_tables: usize,
    tls_enabled: bool,
    tls_mode: &'static str,
}

async fn healthz_handler(State(state): State<ApiState>) -> impl IntoResponse {
    let active = state.handle.active_table_count();
    telemetry::record_tables_active(active);
    Json(HealthResponse {
        status: "ok",
        region: state.config.region.clone(),
        node_id: state.config.node_id.clone(),
        active_tables: active,
        tls_enabled: state.config.tls_enabled(),
        tls_mode: state.config.tls_mode.as_str(),
    })
}

fn extract_client_ip(req: &Request<Body>, tls_mode: crate::config::TlsMode) -> std::net::IpAddr {
    if tls_mode == crate::config::TlsMode::Proxy {
        if let Some(ip) = parse_ip_header(req.headers(), "fly-client-ip")
            .or_else(|| parse_ip_header(req.headers(), "cf-connecting-ip"))
            .or_else(|| parse_ip_header(req.headers(), "x-real-ip"))
            .or_else(|| {
                req.headers()
                    .get("x-forwarded-for")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.split(',').next())
                    .and_then(|first| first.trim().parse::<std::net::IpAddr>().ok())
            })
        {
            return ip;
        }
    }

    req.extensions()
        .get::<ConnectInfo<PeerAddr>>()
        .map(|ci| ci.0 .0.ip())
        .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))
}

fn parse_ip_header(headers: &HeaderMap, name: &'static str) -> Option<std::net::IpAddr> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<std::net::IpAddr>().ok())
}

async fn readyz_handler(State(state): State<ApiState>) -> Response {
    if !state.handle.is_running() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "status": "draining" })),
        )
            .into_response();
    }
    if let Some(probe) = &state.readiness_probe {
        if !probe().await {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({ "status": "dependencies_unavailable" })),
            )
                .into_response();
        }
    }
    (
        StatusCode::OK,
        Json(serde_json::json!({ "status": "ready" })),
    )
        .into_response()
}

async fn metrics_handler(State(state): State<ApiState>) -> impl IntoResponse {
    telemetry::record_tables_active(state.handle.active_table_count());
    let body = telemetry::render_metrics(&state.prometheus);
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        body,
    )
}

#[derive(Deserialize)]
struct WsQuery {
    table_id: Option<String>,
}

async fn ws_upgrade_handler(
    headers: HeaderMap,
    Query(q): Query<WsQuery>,
    State(state): State<ApiState>,
    ws: Result<WebSocketUpgrade, axum::extract::ws::rejection::WebSocketUpgradeRejection>,
) -> Result<Response, ApiError> {
    let target = q
        .table_id
        .as_deref()
        .or_else(|| headers.get("x-table-id").and_then(|v| v.to_str().ok()));
    if let Some(id_or_code) = target {
        if let Some(replay_resp) = maybe_fly_replay(&state, &headers, id_or_code).await? {
            return Ok(replay_resp);
        }
    }
    let ws = match ws {
        Ok(up) => up,
        Err(rej) => return Ok(rej.into_response()),
    };
    let handle = state.handle.clone();
    Ok(ws.on_upgrade(move |socket| handle_axum_ws(socket, handle)))
}

async fn maybe_fly_replay(
    state: &ApiState,
    headers: &HeaderMap,
    id_or_code: &str,
) -> Result<Option<Response>, ApiError> {
    if state.handle.resolve_table_id(id_or_code).is_some() {
        return Ok(None);
    }

    // Prevent infinite replay loops if a request already bounced through Fly-Replay from a peer.
    if headers.contains_key("fly-replay-src") {
        return Ok(None);
    }

    let trimmed = id_or_code.trim().trim_start_matches("/t/");
    let tid = if let Ok(num) = trimmed.parse::<u64>() {
        Some(poker_core::TableId(num))
    } else if let Some(tid) = state.handle.region_directory().resolve_room_code(trimmed) {
        Some(tid)
    } else if let Some(leases) = &state.redis_leases {
        leases.resolve_room_code(trimmed).await.ok().flatten()
    } else {
        None
    };

    let Some(tid) = tid else {
        return Ok(None);
    };

    let owner = if let Some(leases) = &state.redis_leases {
        leases.current_owner(tid).await.ok().flatten()
    } else {
        None
    }
    .or_else(|| {
        state
            .handle
            .region_directory()
            .get_lease(tid)
            .map(|l| l.owner_node_id)
    });

    if let Some(owner_node_id) = owner {
        if owner_node_id != state.handle.node_id() && owner_node_id != state.config.node_id {
            if let Ok(val) = HeaderValue::from_str(&format!("instance={owner_node_id}")) {
                return Ok(Some(
                    (
                        StatusCode::OK,
                        [(HeaderName::from_static("fly-replay"), val)],
                        "",
                    )
                        .into_response(),
                ));
            }
        }
    }

    Ok(None)
}

async fn handle_axum_ws(mut socket: WebSocket, handle: ServerHandle) {
    let conn_id = handle.allocate_conn_id();
    let outbound = BoundedWsOutbound::new();
    let mut bound_table: Option<(TableActorHandle, UserId)> = None;

    loop {
        tokio::select! {
            outbound_item = outbound.pop_async() => {
                match outbound_item {
                    OutboundItem::Frame(WsOpcode::Binary, bytes) => {
                        if socket.send(Message::Binary(bytes.into())).await.is_err() {
                            break;
                        }
                    }
                    OutboundItem::Frame(WsOpcode::Pong, data) => {
                        if socket.send(Message::Pong(data.into())).await.is_err() {
                            break;
                        }
                    }
                    OutboundItem::Frame(_, _) => {}
                    OutboundItem::Close => break,
                }
            }
            inbound = socket.recv() => {
                match inbound {
                    Some(Ok(Message::Binary(bytes))) => {
                        let Ok(env) = ClientEnvelope::decode(&bytes) else {
                            continue;
                        };
                        let start = Instant::now();
                        if let Some(ClientPayload::Join(join)) = &env.payload {
                            match handle
                                .authenticate_and_join_ws(conn_id, join.clone(), &outbound)
                                .await
                            {
                                Ok((actor, uid)) => {
                                    bound_table = Some((actor, uid));
                                    telemetry::observe_ws_reconnect_duration_ms(
                                        start.elapsed().as_secs_f64() * 1000.0,
                                    );
                                }
                                Err(_) => {
                                    outbound.close();
                                    break;
                                }
                            }
                        } else if let Some((ref actor, uid)) = bound_table {
                            let _ = actor.tx.send(ActorInput::ClientEnvelope {
                                conn_id,
                                user_id: uid,
                                env,
                            });
                            telemetry::observe_action_latency_ms(
                                start.elapsed().as_secs_f64() * 1000.0,
                            );
                        }
                    }
                    Some(Ok(Message::Ping(data))) => {
                        outbound.push_control(WsOpcode::Pong, data.to_vec());
                    }
                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                    _ => {}
                }
            }
        }
    }

    if let Some((actor, uid)) = bound_table {
        let _ = actor.tx.send(ActorInput::ClientDisconnected {
            conn_id,
            user_id: uid,
        });
    }
    outbound.close();
}

async fn public_share_handler(
    Path(slug): Path<String>,
    State(state): State<ApiState>,
) -> Result<impl IntoResponse, ApiError> {
    let services = state.handle.services();
    services.history_query.flush_pending().await;
    let replay = services
        .history_query
        .get_public_share_replay(&slug)
        .await?;
    Ok(Json(serde_json::json!({
        "hand_id": replay.hand_id.0,
        "variant": format!("{:?}", replay.variant),
        "small_blind": replay.small_blind,
        "big_blind": replay.big_blind,
        "total_pot": replay.total_pot,
        "anonymized": replay.anonymized,
        "text_summary": replay.text_summary,
    })))
}

async fn resolve_table_handler(
    headers: HeaderMap,
    Path(id_or_code): Path<String>,
    State(state): State<ApiState>,
) -> Result<Response, ApiError> {
    if let Some(replay_resp) = maybe_fly_replay(&state, &headers, &id_or_code).await? {
        return Ok(replay_resp);
    }
    let tid = state
        .handle
        .resolve_table_id(&id_or_code)
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "not_found", "table not found"))?;
    Ok(Json(serde_json::json!({ "table_id": tid.0 })).into_response())
}

#[derive(Deserialize)]
struct LedgerExportQuery {
    period_id: Option<u64>,
}

async fn club_ledger_csv_handler(
    headers: HeaderMap,
    Path(club_id): Path<u64>,
    Query(q): Query<LedgerExportQuery>,
    State(state): State<ApiState>,
) -> Result<Response, ApiError> {
    v1_club_ledger_csv_handler(headers, Path(club_id), Query(q), State(state)).await
}

async fn club_ledger_png_handler(
    headers: HeaderMap,
    Path(club_id): Path<u64>,
    Query(q): Query<LedgerExportQuery>,
    State(state): State<ApiState>,
) -> Result<Response, ApiError> {
    v1_club_ledger_png_handler(headers, Path(club_id), Query(q), State(state)).await
}

async fn v1_club_ledger_csv_handler(
    headers: HeaderMap,
    Path(club_id): Path<u64>,
    Query(q): Query<LedgerExportQuery>,
    State(state): State<ApiState>,
) -> Result<Response, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    state
        .handle
        .services()
        .auth
        .require_gameplay_eligible(claims.sub)
        .await?;
    state
        .handle
        .services()
        .clubs
        .authorize_floor_action(
            AuthClubId(club_id),
            claims.sub,
            FloorPermission::ViewFullLedger,
        )
        .await?;
    let exporter = state
        .handle
        .services()
        .ledger_exporter
        .as_ref()
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_IMPLEMENTED,
                "not_configured",
                "ledger exporter missing",
            )
        })?;
    let actor = LedgerActor {
        user_id: poker_ledger::UserId(claims.sub.0),
        role: LedgerRole::Owner,
    };
    let period = q.period_id.map(poker_ledger::PeriodId::new);
    let csv = exporter
        .export_club_period_csv_async(actor, poker_ledger::ClubId(club_id), period)
        .await
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, "ledger_error", format!("{e:?}")))?;
    Ok(([(header::CONTENT_TYPE, "text/csv; charset=utf-8")], csv).into_response())
}

async fn v1_club_ledger_png_handler(
    headers: HeaderMap,
    Path(club_id): Path<u64>,
    Query(q): Query<LedgerExportQuery>,
    State(state): State<ApiState>,
) -> Result<Response, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    state
        .handle
        .services()
        .auth
        .require_gameplay_eligible(claims.sub)
        .await?;
    state
        .handle
        .services()
        .clubs
        .authorize_floor_action(
            AuthClubId(club_id),
            claims.sub,
            FloorPermission::ViewFullLedger,
        )
        .await?;
    let exporter = state
        .handle
        .services()
        .ledger_exporter
        .as_ref()
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_IMPLEMENTED,
                "not_configured",
                "ledger exporter missing",
            )
        })?;
    let actor = LedgerActor {
        user_id: poker_ledger::UserId(claims.sub.0),
        role: LedgerRole::Owner,
    };
    let period = q.period_id.map(poker_ledger::PeriodId::new);
    let card = exporter
        .export_club_period_png_async(actor, poker_ledger::ClubId(club_id), period)
        .await
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, "ledger_error", format!("{e:?}")))?;
    Ok(([(header::CONTENT_TYPE, "image/png")], card.png_bytes).into_response())
}

async fn list_club_ledger_cycles_handler(
    headers: HeaderMap,
    Path(club_id): Path<u64>,
    State(state): State<ApiState>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    state
        .handle
        .services()
        .clubs
        .authorize_floor_action(
            AuthClubId(club_id),
            claims.sub,
            FloorPermission::ViewFullLedger,
        )
        .await?;

    let can_close = state
        .handle
        .services()
        .clubs
        .authorize_floor_action(
            AuthClubId(club_id),
            claims.sub,
            FloorPermission::ResetAndArchiveLedger,
        )
        .await
        .is_ok();

    let running_club_tables = state
        .handle
        .list_active_tables()
        .into_iter()
        .filter(|m| m.club_id == Some(ClubId(club_id)))
        .count();

    let cycles = if let Some(pg_ledger) = &state.pg_ledger {
        pg_ledger
            .list_club_cycles(poker_ledger::ClubId(club_id))
            .await
            .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "ledger_error", e))?
    } else {
        Vec::new()
    };

    let rows: Vec<serde_json::Value> = cycles
        .into_iter()
        .map(|c| {
            serde_json::json!({
                "period_id": c.period_id,
                "status": c.status,
                "opened_at_ms": c.opened_at_ms,
                "closed_at_ms": c.closed_at_ms,
                "session_count": c.session_count,
            })
        })
        .collect();

    Ok(Json(serde_json::json!({
        "club_id": club_id,
        "can_close_cycle": can_close,
        "running_club_tables": running_club_tables,
        "cycles": rows,
    })))
}

async fn close_club_ledger_cycle_handler(
    headers: HeaderMap,
    Path(club_id): Path<u64>,
    State(state): State<ApiState>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    state
        .handle
        .services()
        .clubs
        .authorize_floor_action(
            AuthClubId(club_id),
            claims.sub,
            FloorPermission::ResetAndArchiveLedger,
        )
        .await?;

    let pg_ledger = state.pg_ledger.as_ref().ok_or_else(|| {
        ApiError::new(
            StatusCode::NOT_IMPLEMENTED,
            "not_configured",
            "PostgreSQL ledger repository not configured",
        )
    })?;

    let (archived_id, new_id) = pg_ledger
        .close_and_start_new_cycle(poker_ledger::ClubId(club_id), now_ms())
        .await
        .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "ledger_error", e))?;

    Ok(Json(serde_json::json!({
        "club_id": club_id,
        "archived_period_id": archived_id,
        "new_period_id": new_id,
    })))
}

async fn list_club_cycle_tables_handler(
    headers: HeaderMap,
    Path(club_id): Path<u64>,
    Query(q): Query<LedgerExportQuery>,
    State(state): State<ApiState>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    state
        .handle
        .services()
        .clubs
        .authorize_floor_action(
            AuthClubId(club_id),
            claims.sub,
            FloorPermission::ViewFullLedger,
        )
        .await?;

    let period = q.period_id.map(poker_ledger::PeriodId::new);
    let tables = if let Some(pg_ledger) = &state.pg_ledger {
        pg_ledger
            .list_cycle_tables(poker_ledger::ClubId(club_id), period)
            .await
            .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "ledger_error", e))?
    } else {
        Vec::new()
    };

    let rows: Vec<serde_json::Value> = tables
        .into_iter()
        .map(|t| {
            serde_json::json!({
                "table_id": t.table_id,
                "table_name": t.table_name,
                "status": t.status,
                "player_count": t.player_count,
                "session_count": t.session_count,
                "total_buy_in": t.total_buy_in,
                "total_cash_out": t.total_cash_out,
                "last_activity_ms": t.last_activity_ms,
            })
        })
        .collect();

    Ok(Json(serde_json::json!({
        "club_id": club_id,
        "period_id": q.period_id,
        "tables": rows,
    })))
}

#[derive(Deserialize)]
struct GoogleAuthRequest {
    id_token: String,
    #[serde(default)]
    display_name: Option<String>,
}

async fn google_auth_handler(
    State(state): State<ApiState>,
    Json(body): Json<GoogleAuthRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let pg_auth = state.pg_auth.as_ref().ok_or_else(|| {
        ApiError::new(
            StatusCode::NOT_IMPLEMENTED,
            "not_configured",
            "PostgreSQL auth repository not configured",
        )
    })?;
    let google_client_id = std::env::var("POKER_GOOGLE_CLIENT_ID")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let verifier = JwksOidcVerifier::new(OidcVerifierConfig {
        google_client_id,
        ..OidcVerifierConfig::default()
    });
    let oidc = verifier
        .verify_id_token(OidcProvider::Google, body.id_token.trim())
        .await?;

    let chosen_name = body
        .display_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or(oidc.display_name.as_deref())
        .or(oidc.email.as_deref())
        .unwrap_or("Player")
        .to_owned();

    let now = now_secs();
    let (user_id, is_new_user) = pg_auth
        .upsert_user_binding(
            "google",
            &oidc.subject,
            &chosen_name,
            None,
            None,
            Timestamp::from_secs(now),
        )
        .await?;

    let _ = state
        .handle
        .services()
        .billing
        .grant_starter_credits(BillingUserId::from(user_id.0.to_string()), now)
        .await;

    let (display_name, age_verified, avatar_id) = pg_auth.get_user_profile_with_avatar(user_id).await?;
    if let Some(ref av) = avatar_id {
        if !av.is_empty() {
            if let Ok(mut map) = state.handle.services().avatars.write() {
                map.insert(UserId(user_id.0), av.clone());
            }
        }
    }
    let access_token = pg_auth.issue_access_token(user_id, age_verified)?;

    Ok(Json(serde_json::json!({
        "access_token": access_token,
        "user_id": user_id.0,
        "display_name": display_name,
        "age_verified_18_plus": age_verified,
        "is_new_user": is_new_user,
        "avatar_id": avatar_id,
    })))
}

#[derive(Deserialize)]
struct DevAuthRequest {
    display_name: String,
}

async fn dev_auth_handler(
    State(state): State<ApiState>,
    Json(body): Json<DevAuthRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let allow_dev = std::env::var("POKER_ALLOW_DEV_LOGIN")
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false);
    if !allow_dev {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "dev_login_disabled",
            "Sandbox dev login is disabled on this server",
        ));
    }
    let pg_auth = state.pg_auth.as_ref().ok_or_else(|| {
        ApiError::new(
            StatusCode::NOT_IMPLEMENTED,
            "not_configured",
            "PostgreSQL auth repository not configured",
        )
    })?;
    let name = body.display_name.trim();
    if name.is_empty() || name.len() > 32 {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_name",
            "display_name must be 1..=32 characters",
        ));
    }
    let subject = format!("dev:{}", name.to_ascii_lowercase());
    let now = now_secs();
    let (user_id, is_new_user) = pg_auth
        .upsert_user_binding("dev", &subject, name, None, None, Timestamp::from_secs(now))
        .await?;
    pg_auth
        .confirm_age_18_plus(user_id, Timestamp::from_secs(now))
        .await?;
    let _ = state
        .handle
        .services()
        .billing
        .grant_starter_credits(BillingUserId::from(user_id.0.to_string()), now)
        .await;

    let (saved_name, _age_ok, avatar_id) = pg_auth.get_user_profile_with_avatar(user_id).await?;
    if let Some(ref av) = avatar_id {
        if !av.is_empty() {
            if let Ok(mut map) = state.handle.services().avatars.write() {
                map.insert(UserId(user_id.0), av.clone());
            }
        }
    }
    let access_token = pg_auth.issue_access_token(user_id, true)?;
    Ok(Json(serde_json::json!({
        "access_token": access_token,
        "user_id": user_id.0,
        "display_name": saved_name,
        "age_verified_18_plus": true,
        "is_new_user": is_new_user,
        "avatar_id": avatar_id,
    })))
}

/// Curated allowlist of preset avatar identifiers supported by clients.
pub const ALLOWED_AVATAR_IDS: &[&str] = &[
    "shark",
    "fox",
    "lion",
    "owl",
    "wolf",
    "panda",
    "tiger",
    "bear",
    "eagle",
    "dragon",
    "maverick",
    "grinder",
    "high_roller",
    "gentleman",
    "joker",
    "gto_bot",
];

#[derive(Deserialize)]
struct UpdateAvatarRequest {
    avatar_id: Option<String>,
}

async fn get_my_profile_handler(
    headers: HeaderMap,
    State(state): State<ApiState>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    if let Some(pg_auth) = state.pg_auth.as_ref() {
        let (display_name, age_verified, avatar_id) =
            pg_auth.get_user_profile_with_avatar(claims.sub).await?;
        Ok(Json(serde_json::json!({
            "user_id": claims.sub.0,
            "display_name": display_name,
            "age_verified_18_plus": age_verified,
            "avatar_id": avatar_id,
        })))
    } else {
        let avatar_id = state
            .handle
            .services()
            .avatars
            .read()
            .ok()
            .and_then(|map| map.get(&UserId(claims.sub.0)).cloned());
        Ok(Json(serde_json::json!({
            "user_id": claims.sub.0,
            "display_name": format!("Player #{}", claims.sub.0),
            "age_verified_18_plus": claims.age_verified_18_plus,
            "avatar_id": avatar_id,
        })))
    }
}

async fn update_my_avatar_handler(
    headers: HeaderMap,
    State(state): State<ApiState>,
    Json(body): Json<UpdateAvatarRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    let normalized = body
        .avatar_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);

    if let Some(ref id) = normalized {
        if !ALLOWED_AVATAR_IDS.contains(&id.as_str()) {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_avatar_id",
                format!("Unsupported avatar_id '{id}'"),
            ));
        }
    }

    if let Some(pg_auth) = state.pg_auth.as_ref() {
        pg_auth
            .update_user_avatar(claims.sub, normalized.as_deref())
            .await?;
    }

    if let Ok(mut map) = state.handle.services().avatars.write() {
        match normalized {
            Some(ref id) => {
                map.insert(UserId(claims.sub.0), id.clone());
            }
            None => {
                map.remove(&UserId(claims.sub.0));
            }
        }
    }

    state.handle.refresh_all_table_snapshots();

    Ok(Json(serde_json::json!({
        "user_id": claims.sub.0,
        "avatar_id": normalized,
    })))
}

#[derive(Deserialize)]
struct ConfirmAgeRequest {
    confirmed_18_plus: bool,
}

async fn confirm_age_handler(
    headers: HeaderMap,
    State(state): State<ApiState>,
    Json(body): Json<ConfirmAgeRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    if !body.confirmed_18_plus {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "age_not_confirmed",
            "confirmed_18_plus must be true",
        ));
    }
    let pg_auth = state.pg_auth.as_ref().ok_or_else(|| {
        ApiError::new(
            StatusCode::NOT_IMPLEMENTED,
            "not_configured",
            "PostgreSQL auth repository not configured",
        )
    })?;
    pg_auth
        .confirm_age_18_plus(claims.sub, Timestamp::from_secs(now_secs()))
        .await?;
    Ok(Json(serde_json::json!({
        "user_id": claims.sub.0,
        "age_verified_18_plus": true,
    })))
}

#[derive(Deserialize)]
struct GrievancePayload {
    category: String,
    subject: String,
    description: String,
}

async fn submit_grievance_handler(
    headers: HeaderMap,
    State(state): State<ApiState>,
    Json(body): Json<GrievancePayload>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    let category = body.category.trim();
    let subject = body.subject.trim();
    let description = body.description.trim();
    if category.is_empty() || category.len() > 40 {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_grievance",
            "category must be 1..=40 characters",
        ));
    }
    if subject.is_empty() || subject.len() > 120 {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_grievance",
            "subject must be 1..=120 characters",
        ));
    }
    if description.is_empty() || description.len() > 2000 {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_grievance",
            "description must be 1..=2000 characters",
        ));
    }
    let pg_auth = state.pg_auth.as_ref().ok_or_else(|| {
        ApiError::new(
            StatusCode::NOT_IMPLEMENTED,
            "not_configured",
            "PostgreSQL auth repository not configured",
        )
    })?;
    let now = now_secs();
    let ticket_id = pg_auth
        .submit_grievance(
            claims.sub,
            category,
            subject,
            description,
            Timestamp::from_secs(now),
            Timestamp::from_secs(now + 24 * 3600),
            Timestamp::from_secs(now + 15 * 24 * 3600),
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({ "ticket_id": ticket_id })),
    ))
}

#[derive(Deserialize)]
struct CreateClubPayload {
    club_id: u64,
    name: String,
    owner_nickname: String,
}

async fn create_club_handler(
    headers: HeaderMap,
    State(state): State<ApiState>,
    Json(body): Json<CreateClubPayload>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    state
        .handle
        .services()
        .auth
        .require_gameplay_eligible(claims.sub)
        .await?;
    let pg_club = state.pg_club.as_ref().ok_or_else(|| {
        ApiError::new(
            StatusCode::NOT_IMPLEMENTED,
            "not_configured",
            "PostgreSQL club repository not configured",
        )
    })?;
    let trimmed_name = body.name.trim();
    pg_club
        .create_club(
            AuthClubId(body.club_id),
            claims.sub,
            trimmed_name,
            &body.owner_nickname,
            Timestamp::from_secs(now_secs()),
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({ "club_id": body.club_id, "name": trimmed_name })),
    ))
}

async fn list_clubs_handler(
    headers: HeaderMap,
    State(state): State<ApiState>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    let pg_club = state.pg_club.as_ref().ok_or_else(|| {
        ApiError::new(
            StatusCode::NOT_IMPLEMENTED,
            "not_configured",
            "PostgreSQL club repository not configured",
        )
    })?;
    let clubs = pg_club.list_user_clubs(claims.sub).await?;
    let rows: Vec<_> = clubs
        .into_iter()
        .map(|c| {
            serde_json::json!({
                "club_id": c.club_id.0,
                "name": c.name,
                "owner_id": c.owner_id.0,
                "role": c.role,
                "nickname": c.nickname,
                "status": c.status,
            })
        })
        .collect();
    Ok(Json(serde_json::json!({ "clubs": rows })))
}

#[derive(Deserialize, Default)]
struct JoinClubPayload {
    #[serde(default)]
    nickname: Option<String>,
}

async fn join_club_handler(
    headers: HeaderMap,
    Path(club_id): Path<u64>,
    State(state): State<ApiState>,
    Json(body): Json<JoinClubPayload>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    state
        .handle
        .services()
        .auth
        .require_gameplay_eligible(claims.sub)
        .await?;
    let pg_club = state.pg_club.as_ref().ok_or_else(|| {
        ApiError::new(
            StatusCode::NOT_IMPLEMENTED,
            "not_configured",
            "PostgreSQL club repository not configured",
        )
    })?;
    let summary = pg_club
        .join_club(
            AuthClubId(club_id),
            claims.sub,
            body.nickname.as_deref(),
            Timestamp::from_secs(now_secs()),
        )
        .await?;
    let code = if summary.status == "Pending" {
        StatusCode::ACCEPTED
    } else {
        StatusCode::OK
    };
    Ok((
        code,
        Json(serde_json::json!({
            "club_id": summary.club_id.0,
            "name": summary.name,
            "owner_id": summary.owner_id.0,
            "role": summary.role,
            "nickname": summary.nickname,
            "status": summary.status,
        })),
    ))
}

#[derive(Deserialize)]
struct JoinClubByCodePayload {
    code: String,
    #[serde(default)]
    nickname: Option<String>,
}

async fn join_club_by_code_handler(
    headers: HeaderMap,
    State(state): State<ApiState>,
    Json(body): Json<JoinClubByCodePayload>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    state
        .handle
        .services()
        .auth
        .require_gameplay_eligible(claims.sub)
        .await?;
    let pg_club = state.pg_club.as_ref().ok_or_else(|| {
        ApiError::new(
            StatusCode::NOT_IMPLEMENTED,
            "not_configured",
            "PostgreSQL club repository not configured",
        )
    })?;
    let summary = pg_club
        .request_join_by_code(
            &body.code,
            claims.sub,
            body.nickname.as_deref(),
            Timestamp::from_secs(now_secs()),
        )
        .await?;
    let status_code = if summary.status == "Pending" {
        StatusCode::ACCEPTED
    } else {
        StatusCode::OK
    };
    Ok((
        status_code,
        Json(serde_json::json!({
            "club_id": summary.club_id.0,
            "name": summary.name,
            "owner_id": summary.owner_id.0,
            "role": summary.role,
            "nickname": summary.nickname,
            "status": summary.status,
        })),
    ))
}

async fn delete_club_handler(
    headers: HeaderMap,
    Path(club_id): Path<u64>,
    State(state): State<ApiState>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    let pg_club = state.pg_club.as_ref().ok_or_else(|| {
        ApiError::new(
            StatusCode::NOT_IMPLEMENTED,
            "not_configured",
            "PostgreSQL club repository not configured",
        )
    })?;
    pg_club.delete_club(AuthClubId(club_id), claims.sub).await?;
    let closed_tables = state.handle.close_club_tables(ClubId(club_id));
    if let Some(pg_tables) = &state.pg_tables {
        let _ = pg_tables.delete_club_tables(ClubId(club_id)).await;
    }
    telemetry::record_tables_active(state.handle.active_table_count());
    Ok(Json(serde_json::json!({
        "club_id": club_id,
        "deleted": true,
        "closed_tables": closed_tables,
    })))
}

async fn create_club_invite_handler(
    headers: HeaderMap,
    Path(club_id): Path<u64>,
    State(state): State<ApiState>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    let pg_club = state.pg_club.as_ref().ok_or_else(|| {
        ApiError::new(
            StatusCode::NOT_IMPLEMENTED,
            "not_configured",
            "PostgreSQL club repository not configured",
        )
    })?;
    let invite = pg_club
        .create_or_get_active_invite(AuthClubId(club_id), claims.sub, Timestamp::from_secs(now_secs()))
        .await?;
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("club-poker-backend.fly.dev");
    let scheme = if host.starts_with("127.0.0.1") || host.starts_with("localhost") {
        "http"
    } else {
        "https"
    };
    let invite_url = format!("{scheme}://{host}/join/{}", invite.club_code);
    let deep_link = format!("clubpoker://join/{}", invite.club_code);
    Ok(Json(serde_json::json!({
        "invite_id": invite.invite_id,
        "club_id": invite.club_id.0,
        "club_code": invite.club_code,
        "invite_url": invite_url,
        "deep_link": deep_link,
        "uses_count": invite.uses_count,
    })))
}

async fn public_club_invite_landing_handler(
    Path(club_code): Path<String>,
    State(state): State<ApiState>,
) -> Result<impl IntoResponse, ApiError> {
    let pg_club = state.pg_club.as_ref().ok_or_else(|| {
        ApiError::new(
            StatusCode::NOT_IMPLEMENTED,
            "not_configured",
            "PostgreSQL club repository not configured",
        )
    })?;
    let preview = pg_club.get_invite_preview(&club_code).await?;
    let escaped_name = preview
        .club_name
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    let html = format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Join {escaped_name} — Club Poker</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, sans-serif; background: #071310; color: #f3f8f5; display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; padding: 20px; }}
  .card {{ background: #0e211b; border: 1px solid #d9b25f55; border-radius: 20px; padding: 28px; max-width: 380px; width: 100%; text-align: center; }}
  .code {{ font-family: monospace; font-size: 26px; letter-spacing: 3px; color: #d9b25f; background: #153128; padding: 12px 16px; border-radius: 12px; margin: 16px 0; }}
  .btn {{ display: inline-block; background: #d9b25f; color: #1b1405; font-weight: 700; text-decoration: none; padding: 14px 24px; border-radius: 12px; width: 100%; box-sizing: border-box; }}
  p {{ color: #9bb8ac; font-size: 14px; }}
</style>
</head>
<body>
  <div class="card">
    <h2>You're invited to {escaped_name}</h2>
    <p>Request to join this private Club Poker club. An admin or manager will approve your request.</p>
    <div class="code">{code}</div>
    <a class="btn" href="clubpoker://join/{code}">Open in Club Poker</a>
  </div>
</body>
</html>"#,
        code = preview.club_code
    );
    Ok(Html(html))
}

async fn list_club_members_handler(
    headers: HeaderMap,
    Path(club_id): Path<u64>,
    State(state): State<ApiState>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    let pg_club = state.pg_club.as_ref().ok_or_else(|| {
        ApiError::new(
            StatusCode::NOT_IMPLEMENTED,
            "not_configured",
            "PostgreSQL club repository not configured",
        )
    })?;
    let all = pg_club
        .list_club_members(AuthClubId(club_id), claims.sub)
        .await?;
    let mut members = Vec::new();
    let mut pending_requests = Vec::new();
    let avatar_map = state
        .handle
        .services()
        .avatars
        .read()
        .ok()
        .map(|g| g.clone())
        .unwrap_or_default();
    for m in all {
        let avatar_id = avatar_map.get(&UserId(m.user_id.0)).cloned();
        let obj = serde_json::json!({
            "user_id": m.user_id.0,
            "nickname": m.nickname,
            "role": m.role,
            "status": m.status,
            "joined_at_secs": m.joined_at_secs,
            "avatar_id": avatar_id,
        });
        if m.status == "Pending" {
            pending_requests.push(obj);
        } else {
            members.push(obj);
        }
    }
    Ok(Json(serde_json::json!({
        "club_id": club_id,
        "members": members,
        "pending_requests": pending_requests,
    })))
}

async fn approve_club_request_handler(
    headers: HeaderMap,
    Path((club_id, target_user_id)): Path<(u64, u64)>,
    State(state): State<ApiState>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    let pg_club = state.pg_club.as_ref().ok_or_else(|| {
        ApiError::new(
            StatusCode::NOT_IMPLEMENTED,
            "not_configured",
            "PostgreSQL club repository not configured",
        )
    })?;
    pg_club
        .decide_join_request(
            AuthClubId(club_id),
            claims.sub,
            AuthUserId(target_user_id),
            true,
        )
        .await?;
    Ok(Json(serde_json::json!({
        "club_id": club_id,
        "user_id": target_user_id,
        "approved": true,
    })))
}

async fn reject_club_request_handler(
    headers: HeaderMap,
    Path((club_id, target_user_id)): Path<(u64, u64)>,
    State(state): State<ApiState>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    let pg_club = state.pg_club.as_ref().ok_or_else(|| {
        ApiError::new(
            StatusCode::NOT_IMPLEMENTED,
            "not_configured",
            "PostgreSQL club repository not configured",
        )
    })?;
    pg_club
        .decide_join_request(
            AuthClubId(club_id),
            claims.sub,
            AuthUserId(target_user_id),
            false,
        )
        .await?;
    Ok(Json(serde_json::json!({
        "club_id": club_id,
        "user_id": target_user_id,
        "approved": false,
    })))
}

async fn remove_club_member_handler(
    headers: HeaderMap,
    Path((club_id, target_user_id)): Path<(u64, u64)>,
    State(state): State<ApiState>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    let pg_club = state.pg_club.as_ref().ok_or_else(|| {
        ApiError::new(
            StatusCode::NOT_IMPLEMENTED,
            "not_configured",
            "PostgreSQL club repository not configured",
        )
    })?;
    pg_club
        .remove_member(AuthClubId(club_id), claims.sub, AuthUserId(target_user_id))
        .await?;
    state
        .handle
        .kick_user_from_club_tables(ClubId(club_id), UserId(target_user_id))
        .await;
    Ok(Json(serde_json::json!({
        "club_id": club_id,
        "user_id": target_user_id,
        "removed": true,
    })))
}

#[derive(Deserialize)]
struct LaunchTableConfigFields {
    #[serde(default)]
    pro_tier: bool,
    #[serde(default)]
    variant: Option<String>,
    max_seats: u8,
    small_blind: u64,
    big_blind: u64,
    #[serde(default)]
    ante: u64,
    #[serde(default)]
    big_blind_ante: bool,
    min_buyin: u64,
    max_buyin: u64,
    action_clock_ms: Option<u64>,
    #[serde(default = "default_timebank")]
    timebank_initial_ms: u64,
    #[serde(default = "default_replenish")]
    timebank_replenish_hands: u32,
    #[serde(default = "default_grace")]
    disconnect_grace_ms: u64,
    #[serde(default)]
    allow_utg_straddle: bool,
    #[serde(default)]
    allow_mississippi_straddle: bool,
    #[serde(default)]
    allow_run_it_twice: bool,
    #[serde(default)]
    allow_rabbit_hunt: bool,
    region: Option<String>,
}

impl LaunchTableConfigFields {
    fn tier(&self) -> TableTier {
        if self.pro_tier {
            TableTier::Pro
        } else {
            TableTier::Standard
        }
    }

    fn into_table_config(self) -> (TableConfig, Option<String>) {
        let _unused: Option<BombPotRule> = None;
        let _unused2: Option<StraddleKind> = None;
        let cfg = TableConfig {
            variant: match self.variant.as_deref() {
                Some(v) if v.eq_ignore_ascii_case("plo4") => Variant::Plo4,
                _ => Variant::Nlh,
            },
            max_seats: self.max_seats,
            small_blind: self.small_blind,
            big_blind: self.big_blind,
            ante: self.ante,
            big_blind_ante: self.big_blind_ante,
            min_buyin: self.min_buyin,
            max_buyin: self.max_buyin,
            action_clock_ms: self.action_clock_ms,
            timebank_initial_ms: self.timebank_initial_ms,
            timebank_replenish_hands: self.timebank_replenish_hands,
            disconnect_grace_ms: self.disconnect_grace_ms,
            allow_utg_straddle: self.allow_utg_straddle,
            allow_mississippi_straddle: self.allow_mississippi_straddle,
            allow_run_it_twice: self.allow_run_it_twice,
            bomb_pot_rule: None,
            allow_rabbit_hunt: self.allow_rabbit_hunt,
        };
        (cfg, self.region)
    }
}

#[derive(Deserialize)]
struct LaunchClubTablePayload {
    club_id: u64,
    #[serde(default)]
    owner_id: Option<u64>,
    table_name: String,
    #[serde(flatten)]
    fields: LaunchTableConfigFields,
}

#[derive(Deserialize)]
struct LaunchStandalonePayload {
    table_name: String,
    #[serde(flatten)]
    fields: LaunchTableConfigFields,
}

const fn default_timebank() -> u64 {
    30_000
}
const fn default_replenish() -> u32 {
    10
}
const fn default_grace() -> u64 {
    60_000
}

async fn launch_club_table_handler(
    headers: HeaderMap,
    State(state): State<ApiState>,
    Json(body): Json<LaunchClubTablePayload>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    state
        .handle
        .services()
        .auth
        .require_gameplay_eligible(claims.sub)
        .await?;

    let tier = body.fields.tier();
    let (config, region) = body.fields.into_table_config();
    let req = LaunchClubTableRequest {
        club_id: ClubId(body.club_id),
        actor_id: UserId(claims.sub.0),
        owner_id: UserId(body.owner_id.unwrap_or(claims.sub.0)),
        table_name: body.table_name,
        tier,
        config,
        region,
    };
    let tid = state.handle.launch_club_table_async(req).await?;
    if let (Some(pg_tables), Some(meta)) = (&state.pg_tables, state.handle.table_metadata(tid)) {
        if let Ok(view) = state.handle.project_table_view_async(tid, None).await {
            let _ = pg_tables
                .save_table(&PersistedTableRecord {
                    table_id: meta.table_id,
                    table_name: meta.table_name,
                    club_id: meta.club_id,
                    owner_id: meta.owner_id,
                    launched_by: meta.launched_by,
                    tier: meta.tier,
                    region: meta.region,
                    room_code: meta.room_code,
                    config: view.config,
                    created_at_ms: meta.created_at_ms,
                    status: "Active".to_owned(),
                    terminated_at_ms: None,
                })
                .await;
        }
    }
    telemetry::record_tables_active(state.handle.active_table_count());
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({ "table_id": tid.0, "club_id": body.club_id })),
    ))
}

async fn launch_standalone_table_handler(
    headers: HeaderMap,
    State(state): State<ApiState>,
    Json(body): Json<LaunchStandalonePayload>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    state
        .handle
        .services()
        .auth
        .require_gameplay_eligible(claims.sub)
        .await?;

    let tier = body.fields.tier();
    let (config, region) = body.fields.into_table_config();
    let req = LaunchStandaloneTableRequest {
        host_id: UserId(claims.sub.0),
        table_name: body.table_name,
        tier,
        config,
        region,
    };
    let (tid, room_code) = state.handle.launch_standalone_table_async(req).await?;
    if let (Some(pg_tables), Some(meta)) = (&state.pg_tables, state.handle.table_metadata(tid)) {
        if let Ok(view) = state.handle.project_table_view_async(tid, None).await {
            let _ = pg_tables
                .save_table(&PersistedTableRecord {
                    table_id: meta.table_id,
                    table_name: meta.table_name,
                    club_id: meta.club_id,
                    owner_id: meta.owner_id,
                    launched_by: meta.launched_by,
                    tier: meta.tier,
                    region: meta.region,
                    room_code: meta.room_code,
                    config: view.config,
                    created_at_ms: meta.created_at_ms,
                    status: "Active".to_owned(),
                    terminated_at_ms: None,
                })
                .await;
        }
    }
    telemetry::record_tables_active(state.handle.active_table_count());
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({ "table_id": tid.0, "room_code": room_code })),
    ))
}

async fn ensure_club_table_member(
    state: &ApiState,
    tid: poker_core::TableId,
    user_id: AuthUserId,
) -> Result<(), ApiError> {
    if let Some(meta) = state.handle.table_metadata(tid) {
        if let Some(cid) = meta.club_id {
            state
                .handle
                .services()
                .clubs
                .verify_table_join_eligible(AuthClubId(cid.0), user_id)
                .await?;
        }
    }
    Ok(())
}

async fn can_terminate_table(
    state: &ApiState,
    meta: &crate::actor::TableMetadata,
    user_id: AuthUserId,
) -> bool {
    if let Some(cid) = meta.club_id {
        state
            .handle
            .services()
            .clubs
            .authorize_floor_action(
                AuthClubId(cid.0),
                user_id,
                FloorPermission::LaunchOrCloseTable,
            )
            .await
            .is_ok()
    } else {
        meta.owner_id.0 == user_id.0 || meta.launched_by.0 == user_id.0
    }
}

async fn terminate_table_handler(
    headers: HeaderMap,
    Path(id_or_code): Path<String>,
    State(state): State<ApiState>,
) -> Result<Response, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    if let Some(replay_resp) = maybe_fly_replay(&state, &headers, &id_or_code).await? {
        return Ok(replay_resp);
    }
    let tid = state
        .handle
        .resolve_table_id(&id_or_code)
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "not_found", "table not found"))?;
    let meta = state
        .handle
        .table_metadata(tid)
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "not_found", "table not found"))?;

    if !can_terminate_table(&state, &meta, claims.sub).await {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "only the table host, club admin, or club manager can terminate this table",
        ));
    }

    match state.handle.request_terminate_table_async(tid).await? {
        crate::actor::TerminateTableOutcome::TerminatedNow => Ok((
            StatusCode::OK,
            Json(serde_json::json!({
                "table_id": tid.0,
                "terminated": true,
                "status": "terminated",
            })),
        )
            .into_response()),
        crate::actor::TerminateTableOutcome::ScheduledAfterHand => Ok((
            StatusCode::ACCEPTED,
            Json(serde_json::json!({
                "table_id": tid.0,
                "terminated": false,
                "status": "terminating_after_hand",
            })),
        )
            .into_response()),
    }
}

async fn list_terminated_tables_handler(
    headers: HeaderMap,
    State(state): State<ApiState>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    let mut rows = Vec::new();
    let mut seen_ids = std::collections::HashSet::new();

    if let Some(pg_tables) = &state.pg_tables {
        if let Ok(records) = pg_tables.list_terminated_tables(50).await {
            for rec in records {
                let allowed = if let Some(cid) = rec.club_id {
                    state
                        .handle
                        .services()
                        .clubs
                        .verify_table_join_eligible(AuthClubId(cid.0), claims.sub)
                        .await
                        .is_ok()
                } else {
                    rec.owner_id.0 == claims.sub.0
                        || rec.launched_by.0 == claims.sub.0
                        || pg_tables
                            .user_participated_in_table(rec.table_id, UserId(claims.sub.0))
                            .await
                            .unwrap_or(false)
                };
                if !allowed {
                    continue;
                }
                seen_ids.insert(rec.table_id.0);
                rows.push(serde_json::json!({
                    "table_id": rec.table_id.0,
                    "table_name": rec.table_name,
                    "club_id": rec.club_id.map(|c| c.0),
                    "room_code": rec.room_code,
                    "variant": format!("{:?}", rec.config.variant),
                    "small_blind": rec.config.small_blind,
                    "big_blind": rec.config.big_blind,
                    "max_seats": rec.config.max_seats,
                    "created_at_ms": rec.created_at_ms,
                    "terminated_at_ms": rec.terminated_at_ms,
                }));
            }
        }
    }

    // Also include in-memory terminated tables (for non-PG tests / dev runs).
    for rec in state.handle.list_terminated_tables_in_memory() {
        if seen_ids.contains(&rec.meta.table_id.0) {
            continue;
        }
        let allowed = if let Some(cid) = rec.meta.club_id {
            state
                .handle
                .services()
                .clubs
                .verify_table_join_eligible(AuthClubId(cid.0), claims.sub)
                .await
                .is_ok()
        } else {
            rec.meta.owner_id.0 == claims.sub.0
                || rec.meta.launched_by.0 == claims.sub.0
                || rec.sessions.iter().any(|s| s.user_id.0 == claims.sub.0)
        };
        if !allowed {
            continue;
        }
        rows.push(serde_json::json!({
            "table_id": rec.meta.table_id.0,
            "table_name": rec.meta.table_name,
            "club_id": rec.meta.club_id.map(|c| c.0),
            "room_code": rec.meta.room_code,
            "variant": format!("{:?}", rec.config.variant),
            "small_blind": rec.config.small_blind,
            "big_blind": rec.config.big_blind,
            "max_seats": rec.config.max_seats,
            "created_at_ms": rec.meta.created_at_ms,
            "terminated_at_ms": rec.terminated_at_ms,
        }));
    }

    Ok(Json(serde_json::json!({ "tables": rows })))
}

struct AggregatedPlayerLedger {
    user_id: u64,
    display_name: String,
    chips_in: u64,
    chips_out: u64,
    net_delta: i64,
    hands_played: u32,
    sessions_count: u32,
    is_seated: bool,
}

fn aggregate_table_ledger_rows(
    entries: &[crate::actor::TableLedgerSessionEntry],
) -> Vec<serde_json::Value> {
    let mut by_user: std::collections::BTreeMap<u64, AggregatedPlayerLedger> =
        std::collections::BTreeMap::new();
    for e in entries {
        let row = by_user
            .entry(e.user_id.0)
            .or_insert_with(|| AggregatedPlayerLedger {
                user_id: e.user_id.0,
                display_name: e.display_name.clone(),
                chips_in: 0,
                chips_out: 0,
                net_delta: 0,
                hands_played: 0,
                sessions_count: 0,
                is_seated: false,
            });
        if !e.display_name.is_empty() && !e.display_name.starts_with("Player #") {
            row.display_name = e.display_name.clone();
        }
        row.chips_in = row.chips_in.saturating_add(e.chips_in);
        row.chips_out = row.chips_out.saturating_add(e.chips_out);
        row.net_delta = row.net_delta.saturating_add(e.net_delta);
        row.hands_played = row.hands_played.saturating_add(e.hands_played);
        row.sessions_count = row.sessions_count.saturating_add(1);
        if e.is_seated {
            row.is_seated = true;
        }
    }
    let mut sorted: Vec<AggregatedPlayerLedger> = by_user.into_values().collect();
    sorted.sort_by(|a, b| {
        b.net_delta
            .cmp(&a.net_delta)
            .then_with(|| a.user_id.cmp(&b.user_id))
    });
    sorted
        .into_iter()
        .map(|r| {
            serde_json::json!({
                "user_id": r.user_id,
                "display_name": if r.display_name.is_empty() { format!("Player #{}", r.user_id) } else { r.display_name },
                "chips_in": r.chips_in,
                "chips_out": r.chips_out,
                "net_delta": r.net_delta,
                "hands_played": r.hands_played,
                "sessions_count": r.sessions_count,
                "is_seated": r.is_seated,
            })
        })
        .collect()
}

async fn get_table_ledger_handler(
    headers: HeaderMap,
    Path(id_or_code): Path<String>,
    State(state): State<ApiState>,
) -> Result<Response, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;

    // 1. Check if table is currently running.
    if let Some(tid) = state.handle.resolve_table_id(&id_or_code) {
        ensure_club_table_member(&state, tid, claims.sub).await?;
        let meta = state
            .handle
            .table_metadata(tid)
            .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "not_found", "table not found"))?;
        let view = state
            .handle
            .project_table_view_async(tid, None)
            .await?;
        let snap = state.handle.snapshot_table_ledger_async(tid).await?;

        // Merge persisted closed sessions (if PG is present and table restarted) with live actor entries.
        let mut entries = snap.entries;
        if let Some(pg_tables) = &state.pg_tables {
            if let Ok(pg_sessions) = pg_tables.list_table_sessions(tid).await {
                // Only add PG sessions whose closed_at_ms isn't already represented in actor's in-memory closed list.
                let existing_closed: std::collections::HashSet<(u64, u64)> = entries
                    .iter()
                    .filter(|e| !e.is_seated)
                    .filter_map(|e| e.closed_at_ms.map(|ts| (e.user_id.0, ts)))
                    .collect();
                for s in pg_sessions {
                    if !existing_closed.contains(&(s.user_id.0, s.closed_at_ms)) {
                        entries.push(crate::actor::TableLedgerSessionEntry {
                            user_id: s.user_id,
                            display_name: s.display_name,
                            chips_in: s.chips_in,
                            chips_out: s.chips_out,
                            net_delta: s.net_delta,
                            hands_played: s.hands_played,
                            is_seated: false,
                            closed_at_ms: Some(s.closed_at_ms),
                        });
                    }
                }
            }
        }

        let total_buy_in: u64 = entries.iter().map(|e| e.chips_in).sum();
        let total_chips_out: u64 = entries.iter().map(|e| e.chips_out).sum();
        let rows = aggregate_table_ledger_rows(&entries);
        let status = if snap.terminating {
            "Terminating"
        } else {
            "Running"
        };
        return Ok(Json(serde_json::json!({
            "table_id": tid.0,
            "table_name": meta.table_name,
            "club_id": meta.club_id.map(|c| c.0),
            "room_code": meta.room_code,
            "status": status,
            "variant": format!("{:?}", view.config.variant),
            "small_blind": view.config.small_blind,
            "big_blind": view.config.big_blind,
            "created_at_ms": meta.created_at_ms,
            "terminated_at_ms": serde_json::Value::Null,
            "total_buy_in": total_buy_in,
            "total_chips_out": total_chips_out,
            "net_check": total_chips_out as i64 - total_buy_in as i64,
            "rows": rows,
        }))
        .into_response());
    }

    // 2. Otherwise check terminated tables (numeric table ID).
    let numeric_tid = id_or_code
        .trim()
        .parse::<u64>()
        .map(poker_core::TableId)
        .map_err(|_| ApiError::new(StatusCode::NOT_FOUND, "not_found", "table not found"))?;

    if let Some(pg_tables) = &state.pg_tables {
        if let Ok(Some(rec)) = pg_tables.get_table_record(numeric_tid).await {
            if let Some(cid) = rec.club_id {
                state
                    .handle
                    .services()
                    .clubs
                    .verify_table_join_eligible(AuthClubId(cid.0), claims.sub)
                    .await?;
            }
            let pg_sessions = pg_tables
                .list_table_sessions(numeric_tid)
                .await
                .unwrap_or_default();
            let entries: Vec<crate::actor::TableLedgerSessionEntry> = pg_sessions
                .into_iter()
                .map(|s| crate::actor::TableLedgerSessionEntry {
                    user_id: s.user_id,
                    display_name: s.display_name,
                    chips_in: s.chips_in,
                    chips_out: s.chips_out,
                    net_delta: s.net_delta,
                    hands_played: s.hands_played,
                    is_seated: false,
                    closed_at_ms: Some(s.closed_at_ms),
                })
                .collect();
            let total_buy_in: u64 = entries.iter().map(|e| e.chips_in).sum();
            let total_chips_out: u64 = entries.iter().map(|e| e.chips_out).sum();
            let rows = aggregate_table_ledger_rows(&entries);
            return Ok(Json(serde_json::json!({
                "table_id": rec.table_id.0,
                "table_name": rec.table_name,
                "club_id": rec.club_id.map(|c| c.0),
                "room_code": rec.room_code,
                "status": "Terminated",
                "variant": format!("{:?}", rec.config.variant),
                "small_blind": rec.config.small_blind,
                "big_blind": rec.config.big_blind,
                "created_at_ms": rec.created_at_ms,
                "terminated_at_ms": rec.terminated_at_ms,
                "total_buy_in": total_buy_in,
                "total_chips_out": total_chips_out,
                "net_check": total_chips_out as i64 - total_buy_in as i64,
                "rows": rows,
            }))
            .into_response());
        }
    }

    if let Some(rec) = state.handle.get_terminated_table_in_memory(numeric_tid) {
        if let Some(cid) = rec.meta.club_id {
            state
                .handle
                .services()
                .clubs
                .verify_table_join_eligible(AuthClubId(cid.0), claims.sub)
                .await?;
        }
        let total_buy_in: u64 = rec.sessions.iter().map(|e| e.chips_in).sum();
        let total_chips_out: u64 = rec.sessions.iter().map(|e| e.chips_out).sum();
        let rows = aggregate_table_ledger_rows(&rec.sessions);
        return Ok(Json(serde_json::json!({
            "table_id": rec.meta.table_id.0,
            "table_name": rec.meta.table_name,
            "club_id": rec.meta.club_id.map(|c| c.0),
            "room_code": rec.meta.room_code,
            "status": "Terminated",
            "variant": format!("{:?}", rec.config.variant),
            "small_blind": rec.config.small_blind,
            "big_blind": rec.config.big_blind,
            "created_at_ms": rec.meta.created_at_ms,
            "terminated_at_ms": rec.terminated_at_ms,
            "total_buy_in": total_buy_in,
            "total_chips_out": total_chips_out,
            "net_check": total_chips_out as i64 - total_buy_in as i64,
            "rows": rows,
        }))
        .into_response());
    }

    Err(ApiError::new(
        StatusCode::NOT_FOUND,
        "not_found",
        "table not found",
    ))
}

async fn list_active_tables_handler(
    headers: HeaderMap,
    State(state): State<ApiState>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    let metas = state.handle.list_active_tables();
    let mut rows = Vec::with_capacity(metas.len());
    for m in metas {
        if let Some(cid) = m.club_id {
            if state
                .handle
                .services()
                .clubs
                .verify_table_join_eligible(AuthClubId(cid.0), claims.sub)
                .await
                .is_err()
            {
                continue;
            }
        }
        let can_terminate = can_terminate_table(&state, &m, claims.sub).await;
        let terminating = state
            .handle
            .snapshot_table_ledger_async(m.table_id)
            .await
            .map(|s| s.terminating)
            .unwrap_or(false);
        if let Ok(view) = state.handle.project_table_view_async(m.table_id, None).await {
            rows.push(serde_json::json!({
                "table_id": m.table_id.0,
                "room_code": m.room_code,
                "club_id": m.club_id.map(|c| c.0),
                "table_name": m.table_name,
                "variant": format!("{:?}", view.config.variant),
                "small_blind": view.config.small_blind,
                "big_blind": view.config.big_blind,
                "min_buyin": view.config.min_buyin,
                "max_buyin": view.config.max_buyin,
                "max_seats": view.config.max_seats,
                "seated_players": view.seats.iter().flatten().count(),
                "can_terminate": can_terminate,
                "terminating": terminating,
            }));
        }
    }
    Ok(Json(serde_json::json!({ "tables": rows })))
}

#[derive(Deserialize)]
struct SeatPlayerPayload {
    seat: u8,
    buyin: u64,
    #[serde(default)]
    display_name: Option<String>,
}

async fn seat_player_handler(
    headers: HeaderMap,
    Path(id_or_code): Path<String>,
    State(state): State<ApiState>,
    Json(body): Json<SeatPlayerPayload>,
) -> Result<Response, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    state
        .handle
        .services()
        .auth
        .require_gameplay_eligible(claims.sub)
        .await?;
    if let Some(replay_resp) = maybe_fly_replay(&state, &headers, &id_or_code).await? {
        return Ok(replay_resp);
    }
    let tid = state
        .handle
        .resolve_table_id(&id_or_code)
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "not_found", "table not found"))?;
    let mut club_nickname: Option<String> = None;
    if let Some(meta) = state.handle.table_metadata(tid) {
        if let Some(cid) = meta.club_id {
            let profile = state
                .handle
                .services()
                .clubs
                .verify_table_join_eligible(AuthClubId(cid.0), claims.sub)
                .await?;
            if !profile.club_nickname.trim().is_empty() {
                club_nickname = Some(profile.club_nickname);
            }
        }
    }
    let resolved_name = match body
        .display_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(n) => n.to_owned(),
        None => {
            if let Some(nick) = club_nickname {
                nick
            } else if let Some(pg_auth) = &state.pg_auth {
                pg_auth
                    .get_user_profile(claims.sub)
                    .await
                    .map(|(n, _)| n)
                    .unwrap_or_else(|_| format!("Player {}", claims.sub.0))
            } else {
                format!("Player {}", claims.sub.0)
            }
        }
    };
    state
        .handle
        .apply_table_command_async(
            tid,
            EngineCommand::SeatPlayer {
                player_id: UserId(claims.sub.0),
                display_name: resolved_name,
                seat: body.seat,
                buyin: body.buyin,
                now_ms: now_ms(),
            },
        )
        .await?;
    Ok(Json(serde_json::json!({
        "table_id": tid.0,
        "seat": body.seat,
        "buyin": body.buyin,
    }))
    .into_response())
}

async fn stand_up_handler(
    headers: HeaderMap,
    Path(id_or_code): Path<String>,
    State(state): State<ApiState>,
) -> Result<Response, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    if let Some(replay_resp) = maybe_fly_replay(&state, &headers, &id_or_code).await? {
        return Ok(replay_resp);
    }
    let tid = state
        .handle
        .resolve_table_id(&id_or_code)
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "not_found", "table not found"))?;
    ensure_club_table_member(&state, tid, claims.sub).await?;
    state
        .handle
        .apply_table_command_async(
            tid,
            EngineCommand::StandUp {
                player_id: UserId(claims.sub.0),
                now_ms: now_ms(),
            },
        )
        .await?;
    Ok(Json(serde_json::json!({ "table_id": tid.0, "stood_up": true })).into_response())
}

#[derive(Deserialize)]
struct TopUpPayload {
    amount: u64,
    #[serde(default)]
    grant_id: Option<u64>,
}

async fn topup_player_handler(
    headers: HeaderMap,
    Path(id_or_code): Path<String>,
    State(state): State<ApiState>,
    Json(body): Json<TopUpPayload>,
) -> Result<Response, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    if let Some(replay_resp) = maybe_fly_replay(&state, &headers, &id_or_code).await? {
        return Ok(replay_resp);
    }
    let tid = state
        .handle
        .resolve_table_id(&id_or_code)
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "not_found", "table not found"))?;
    ensure_club_table_member(&state, tid, claims.sub).await?;

    if body.amount == 0 {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_amount",
            "Top-up amount must be greater than 0",
        ));
    }

    let player_id = UserId(claims.sub.0);
    let before_view = state
        .handle
        .project_table_view_async(tid, Some(player_id))
        .await?;
    let seat_before = before_view
        .seats
        .iter()
        .flatten()
        .find(|s| s.player_id == player_id)
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "not_seated",
                "You must be seated at the table to top up chips",
            )
        })?;

    let max_buyin = before_view.config.max_buyin;
    let current_total = seat_before.stack.saturating_add(seat_before.pending_topup);
    if current_total >= max_buyin {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "at_max_buyin",
            format!("Your stack is already at or above the max buy-in ({max_buyin})"),
        ));
    }
    let max_add = max_buyin - current_total;
    if body.amount > max_add {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "exceeds_max_buyin",
            format!("Top-up exceeds table max buy-in ({max_buyin}). You can add up to {max_add} chips."),
        ));
    }

    static NEXT_GRANT_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let t_ms = now_ms();
    let grant_id = GrantId(body.grant_id.unwrap_or_else(|| {
        let seq = NEXT_GRANT_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        (t_ms << 16) ^ (claims.sub.0 << 8) ^ seq
    }));

    let prev_pending = seat_before.pending_topup;
    state
        .handle
        .apply_table_command_async(
            tid,
            EngineCommand::ApplyStackGrant {
                player_id,
                amount: body.amount,
                grant_id,
                now_ms: t_ms,
            },
        )
        .await?;

    let after_view = state
        .handle
        .project_table_view_async(tid, Some(player_id))
        .await?;
    let seat_after = after_view
        .seats
        .iter()
        .flatten()
        .find(|s| s.player_id == player_id);
    let new_stack = seat_after.map_or(seat_before.stack, |s| s.stack);
    let new_pending = seat_after.map_or(prev_pending, |s| s.pending_topup);
    let pending = new_pending > prev_pending;

    Ok(Json(serde_json::json!({
        "table_id": tid.0,
        "amount": body.amount,
        "pending": pending,
        "stack": new_stack,
        "pending_topup": new_pending,
    }))
    .into_response())
}

#[derive(Deserialize)]
struct SitOutPayload {
    sitting_out: bool,
}

async fn sit_out_handler(
    headers: HeaderMap,
    Path(id_or_code): Path<String>,
    State(state): State<ApiState>,
    Json(body): Json<SitOutPayload>,
) -> Result<Response, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    if let Some(replay_resp) = maybe_fly_replay(&state, &headers, &id_or_code).await? {
        return Ok(replay_resp);
    }
    let tid = state
        .handle
        .resolve_table_id(&id_or_code)
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "not_found", "table not found"))?;
    ensure_club_table_member(&state, tid, claims.sub).await?;
    state
        .handle
        .apply_table_command_async(
            tid,
            EngineCommand::SetSitOut {
                player_id: UserId(claims.sub.0),
                sitting_out: body.sitting_out,
                now_ms: now_ms(),
            },
        )
        .await?;
    Ok(Json(serde_json::json!({
        "table_id": tid.0,
        "sitting_out": body.sitting_out,
    }))
    .into_response())
}

fn generate_hand_seed(table_id: u64) -> [u8; 32] {
    let mut seed = [0u8; 32];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        use std::io::Read;
        if f.read_exact(&mut seed).is_ok() {
            return seed;
        }
    }
    let t = now_ms();
    let mix = table_id
        .wrapping_mul(0x9E37_79B9_7F4A_7C15)
        .wrapping_add(t);
    for (i, chunk) in seed.chunks_exact_mut(8).enumerate() {
        let v = mix.rotate_left((i as u32) * 17) ^ (t.wrapping_add(i as u64));
        chunk.copy_from_slice(&v.to_le_bytes());
    }
    seed
}

async fn start_hand_handler(
    headers: HeaderMap,
    Path(id_or_code): Path<String>,
    State(state): State<ApiState>,
) -> Result<Response, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    state
        .handle
        .services()
        .auth
        .require_gameplay_eligible(claims.sub)
        .await?;
    if let Some(replay_resp) = maybe_fly_replay(&state, &headers, &id_or_code).await? {
        return Ok(replay_resp);
    }
    let tid = state
        .handle
        .resolve_table_id(&id_or_code)
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "not_found", "table not found"))?;
    ensure_club_table_member(&state, tid, claims.sub).await?;
    let events = state
        .handle
        .apply_table_command_async(
            tid,
            EngineCommand::StartHand {
                rng_seed: generate_hand_seed(tid.0),
                force_bomb_pot: false,
                now_ms: now_ms(),
            },
        )
        .await?;
    Ok(Json(serde_json::json!({
        "table_id": tid.0,
        "events": events.len(),
    }))
    .into_response())
}

async fn get_table_view_handler(
    headers: HeaderMap,
    Path(id_or_code): Path<String>,
    State(state): State<ApiState>,
) -> Result<Response, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    state
        .handle
        .services()
        .auth
        .require_gameplay_eligible(claims.sub)
        .await?;
    if let Some(replay_resp) = maybe_fly_replay(&state, &headers, &id_or_code).await? {
        return Ok(replay_resp);
    }
    let tid = state
        .handle
        .resolve_table_id(&id_or_code)
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "not_found", "table not found"))?;
    ensure_club_table_member(&state, tid, claims.sub).await?;
    let meta = state.handle.table_metadata(tid);
    let can_terminate = match &meta {
        Some(m) => can_terminate_table(&state, m, claims.sub).await,
        None => false,
    };
    let view = state
        .handle
        .project_table_view_async(tid, Some(UserId(claims.sub.0)))
        .await?;
    let pot_total: u64 = view.pots.iter().map(|p| p.amount).sum::<u64>() + view.dead_pot;
    Ok(Json(serde_json::json!({
        "table_id": view.table_id.0,
        "club_id": view.club_id.map(|c| c.0),
        "owner_id": meta.as_ref().map_or(0, |m| m.owner_id.0),
        "room_code": meta.as_ref().and_then(|m| m.room_code.clone()),
        "table_name": meta.as_ref().map_or_else(|| format!("Table #{}", view.table_id.0), |m| m.table_name.clone()),
        "variant": format!("{:?}", view.config.variant),
        "max_seats": view.config.max_seats,
        "small_blind": view.config.small_blind,
        "big_blind": view.config.big_blind,
        "min_buyin": view.config.min_buyin,
        "max_buyin": view.config.max_buyin,
        "phase": format!("{:?}", view.phase),
        "hand_id": view.current_hand_id.map(|h| h.0),
        "street": format!("{:?}", view.street),
        "pot_total": pot_total,
        "seated_players": view.seats.iter().flatten().count(),
        "can_terminate": can_terminate,
    }))
    .into_response())
}

#[derive(Deserialize)]
struct HandsQuery {
    cursor: Option<u64>,
}

async fn list_table_hands_handler(
    headers: HeaderMap,
    Path(id_or_code): Path<String>,
    Query(q): Query<HandsQuery>,
    State(state): State<ApiState>,
) -> Result<Response, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    if let Some(replay_resp) = maybe_fly_replay(&state, &headers, &id_or_code).await? {
        return Ok(replay_resp);
    }
    let tid = match state.handle.resolve_table_id(&id_or_code) {
        Some(tid) => tid,
        None => {
            let trimmed = id_or_code.trim().trim_start_matches("/t/");
            let num = trimmed.parse::<u64>().map_err(|_| {
                ApiError::new(StatusCode::NOT_FOUND, "not_found", "table not found")
            })?;
            poker_core::TableId(num)
        }
    };
    let services = state.handle.services();
    services.history_query.flush_pending().await;
    let list = services
        .history_query
        .list_session_hands(tid, UserId(claims.sub.0), q.cursor)
        .await?;
    let json_list: Vec<_> = list
        .into_iter()
        .map(|h| {
            serde_json::json!({
                "hand_id": h.hand_id.0,
                "timestamp_ms": h.timestamp_ms,
                "total_pot": h.total_pot,
                "viewer_net_delta": h.viewer_net_delta,
                "went_to_showdown": h.went_to_showdown,
                "has_rabbit_hunt": h.has_rabbit_hunt,
                "bookmarked": h.bookmarked,
            })
        })
        .collect();
    Ok(Json(serde_json::json!({ "hands": json_list })).into_response())
}

async fn get_hand_replay_handler(
    headers: HeaderMap,
    Path(hand_id): Path<u64>,
    State(state): State<ApiState>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    let services = state.handle.services();
    services.history_query.flush_pending().await;
    let replay = services
        .history_query
        .get_hand_replay(HandId(hand_id), UserId(claims.sub.0))
        .await?;
    let avatar_map = services
        .avatars
        .read()
        .ok()
        .map(|g| g.clone())
        .unwrap_or_default();
    let participants: Vec<_> = replay
        .participants
        .iter()
        .map(|p| {
            let avatar_id = p
                .user_id
                .and_then(|u| avatar_map.get(&u).cloned());
            serde_json::json!({
                "seat": p.seat,
                "user_id": p.user_id.map(|u| u.0),
                "display_name": p.display_name,
                "avatar_id": avatar_id,
                "starting_stack": p.starting_stack,
                "ending_stack": p.ending_stack,
                "net_delta": p.net_delta,
                "hole_cards": p.hole_cards.iter().map(|c| c.map(|x| x.0)).collect::<Vec<Option<u8>>>(),
                "revealed_mask": p.revealed_mask,
            })
        })
        .collect();

    let mut winner_seats: Vec<u8> = Vec::new();
    let mut board_a_winner_seats: Vec<u8> = Vec::new();
    let mut board_b_winner_seats: Vec<u8> = Vec::new();
    let mut winning_categories: std::collections::HashMap<u8, String> =
        std::collections::HashMap::new();
    let mut timeline_json = Vec::with_capacity(replay.timeline.len());

    for entry in &replay.timeline {
        let street = format!("{:?}", entry.street);
        let ev = match &entry.kind {
            poker_core::TimelineEventKind::PostBlind {
                seat,
                amount,
                is_small_blind,
            } => serde_json::json!({
                "street": street,
                "kind": if *is_small_blind { "post_sb" } else { "post_bb" },
                "seat": seat,
                "amount": amount,
                "label": if *is_small_blind { format!("SB {amount}") } else { format!("BB {amount}") },
            }),
            poker_core::TimelineEventKind::PostAnte { seat, amount, .. } => serde_json::json!({
                "street": street,
                "kind": "post_ante",
                "seat": seat,
                "amount": amount,
                "label": format!("ANTE {amount}"),
            }),
            poker_core::TimelineEventKind::Straddle { seat, amount, .. } => serde_json::json!({
                "street": street,
                "kind": "straddle",
                "seat": seat,
                "amount": amount,
                "label": format!("STRADDLE {amount}"),
            }),
            poker_core::TimelineEventKind::BombPotAnte { seat, amount } => serde_json::json!({
                "street": street,
                "kind": "bomb_ante",
                "seat": seat,
                "amount": amount,
                "label": format!("BOMB {amount}"),
            }),
            poker_core::TimelineEventKind::Check { seat } => serde_json::json!({
                "street": street,
                "kind": "check",
                "seat": seat,
                "label": "CHECK",
            }),
            poker_core::TimelineEventKind::Bet { seat, amount } => serde_json::json!({
                "street": street,
                "kind": "bet",
                "seat": seat,
                "amount": amount,
                "label": format!("BET {amount}"),
            }),
            poker_core::TimelineEventKind::Call { seat, amount } => serde_json::json!({
                "street": street,
                "kind": "call",
                "seat": seat,
                "amount": amount,
                "label": format!("CALL {amount}"),
            }),
            poker_core::TimelineEventKind::RaiseTo { seat, amount } => serde_json::json!({
                "street": street,
                "kind": "raise_to",
                "seat": seat,
                "amount": amount,
                "label": format!("RAISE {amount}"),
            }),
            poker_core::TimelineEventKind::Fold { seat } => serde_json::json!({
                "street": street,
                "kind": "fold",
                "seat": seat,
                "label": "FOLD",
            }),
            poker_core::TimelineEventKind::DisconnectAutoAction { seat, action } => {
                let is_fold = matches!(action, poker_core::BetAction::Fold);
                serde_json::json!({
                    "street": street,
                    "kind": if is_fold { "fold" } else { "check" },
                    "seat": seat,
                    "label": if is_fold { "AUTO FOLD" } else { "AUTO CHECK" },
                })
            }
            poker_core::TimelineEventKind::BoardDealt { board_index, cards } => serde_json::json!({
                "street": street,
                "kind": "board_dealt",
                "board_index": board_index,
                "cards": cards.iter().map(|c| c.0).collect::<Vec<u8>>(),
                "label": format!("DEAL {street}"),
            }),
            poker_core::TimelineEventKind::ShowdownEval {
                seat, category, ..
            } => {
                let cat_label = format_hand_category(*category);
                winning_categories.insert(*seat, cat_label.to_owned());
                serde_json::json!({
                    "street": street,
                    "kind": "showdown",
                    "seat": seat,
                    "category": cat_label,
                    "label": cat_label,
                })
            }
            poker_core::TimelineEventKind::PotAward {
                board_index,
                seat,
                amount,
                ..
            } => {
                if !winner_seats.contains(seat) {
                    winner_seats.push(*seat);
                }
                if *board_index == 1 {
                    if !board_b_winner_seats.contains(seat) {
                        board_b_winner_seats.push(*seat);
                    }
                } else if !board_a_winner_seats.contains(seat) {
                    board_a_winner_seats.push(*seat);
                }
                serde_json::json!({
                    "street": street,
                    "kind": "pot_award",
                    "board_index": board_index,
                    "seat": seat,
                    "amount": amount,
                    "label": format!("WON {amount}"),
                })
            }
            poker_core::TimelineEventKind::RabbitHuntPeek { cards, .. } => serde_json::json!({
                "street": street,
                "kind": "rabbit_hunt",
                "cards": cards.iter().map(|c| c.0).collect::<Vec<u8>>(),
                "label": "RABBIT HUNT",
            }),
            poker_core::TimelineEventKind::SidePotFormed { .. }
            | poker_core::TimelineEventKind::RitConsent { .. } => continue,
        };
        timeline_json.push(ev);
    }

    let seats_to_names = |seats: &[u8]| -> Vec<String> {
        seats
            .iter()
            .filter_map(|ws| {
                replay
                    .participants
                    .iter()
                    .find(|p| p.seat == *ws)
                    .map(|p| p.display_name.clone())
            })
            .collect()
    };
    let winner_names = seats_to_names(&winner_seats);
    let board_a_winner_names = if board_a_winner_seats.is_empty() {
        winner_names.clone()
    } else {
        seats_to_names(&board_a_winner_seats)
    };
    let board_b_winner_names = seats_to_names(&board_b_winner_seats);

    let had_showdown = !winning_categories.is_empty();
    let eval_for_board = |board: &[poker_eval::Card], seat_list: &[u8]| {
        let winner = seat_list
            .first()
            .and_then(|ws| replay.participants.iter().find(|p| p.seat == *ws))
            .or_else(|| {
                replay
                    .participants
                    .iter()
                    .filter(|p| p.net_delta > 0)
                    .max_by_key(|p| p.net_delta)
            })?;
        if board.len() < 3 {
            return None;
        }
        let visible_hole: Vec<poker_eval::Card> =
            winner.hole_cards.iter().flatten().copied().collect();
        match replay.variant {
            poker_core::Variant::Nlh if visible_hole.len() == 2 => {
                poker_eval::eval_nlh_7([visible_hole[0], visible_hole[1]], board).ok()
            }
            poker_core::Variant::Plo4 if visible_hole.len() == 4 && board.len() == 5 => {
                poker_eval::eval_plo4(
                    [
                        visible_hole[0],
                        visible_hole[1],
                        visible_hole[2],
                        visible_hole[3],
                    ],
                    [board[0], board[1], board[2], board[3], board[4]],
                )
                .ok()
            }
            _ => None,
        }
    };

    let board_a_seats_ref = if board_a_winner_seats.is_empty() {
        &winner_seats
    } else {
        &board_a_winner_seats
    };
    let evaluated_winner_a = eval_for_board(&replay.board_a, board_a_seats_ref);
    let winning_cards: Vec<u8> = evaluated_winner_a
        .map(|ev| ev.best_five.iter().map(|c| c.0).collect())
        .unwrap_or_default();
    let winning_hand = if had_showdown {
        evaluated_winner_a
            .map(|ev| ev.description().to_string())
            .or_else(|| {
                board_a_seats_ref
                    .iter()
                    .find_map(|ws| winning_categories.get(ws).cloned())
            })
            .unwrap_or_else(|| "Showdown".to_owned())
    } else {
        "Won without showdown".to_owned()
    };

    let evaluated_winner_b = replay
        .board_b
        .as_deref()
        .and_then(|b| eval_for_board(b, &board_b_winner_seats));
    let winning_cards_b: Vec<u8> = evaluated_winner_b
        .map(|ev| ev.best_five.iter().map(|c| c.0).collect())
        .unwrap_or_default();
    let winning_hand_b: Option<String> = replay.board_b.as_ref().map(|_| {
        evaluated_winner_b
            .map(|ev| ev.description().to_string())
            .or_else(|| {
                board_b_winner_seats
                    .iter()
                    .find_map(|ws| winning_categories.get(ws).cloned())
            })
            .unwrap_or_else(|| "Showdown".to_owned())
    });

    Ok(Json(serde_json::json!({
        "hand_id": hand_id,
        "table_id": replay.table_id.0,
        "variant": format!("{:?}", replay.variant),
        "small_blind": replay.small_blind,
        "big_blind": replay.big_blind,
        "dealer_seat": replay.dealer_seat,
        "total_pot": replay.total_pot,
        "winner_names": winner_names,
        "board_a_winner_names": board_a_winner_names,
        "board_b_winner_names": board_b_winner_names,
        "winning_hand": winning_hand,
        "winning_cards": winning_cards,
        "winning_hand_b": winning_hand_b,
        "winning_cards_b": winning_cards_b,
        "board_a": replay.board_a.iter().map(|c| c.0).collect::<Vec<u8>>(),
        "board_b": replay.board_b.as_ref().map(|b| b.iter().map(|c| c.0).collect::<Vec<u8>>()),
        "rabbit_hunt_cards": replay.rabbit_hunt_cards.iter().map(|c| c.0).collect::<Vec<u8>>(),
        "participants": participants,
        "timeline": timeline_json,
        "anonymized": replay.anonymized,
        "text_summary": replay.text_summary,
    })))
}

fn format_hand_category(cat: poker_core::HandCategory) -> &'static str {
    match cat {
        poker_core::HandCategory::HighCard => "High Card",
        poker_core::HandCategory::OnePair => "One Pair",
        poker_core::HandCategory::TwoPair => "Two Pair",
        poker_core::HandCategory::ThreeOfAKind => "Three of a Kind",
        poker_core::HandCategory::Straight => "Straight",
        poker_core::HandCategory::Flush => "Flush",
        poker_core::HandCategory::FullHouse => "Full House",
        poker_core::HandCategory::FourOfAKind => "Four of a Kind",
        poker_core::HandCategory::StraightFlush => "Straight Flush",
    }
}

#[derive(Deserialize)]
struct SharePayload {
    #[serde(default)]
    anonymize_names: bool,
    #[serde(default = "default_show_hole")]
    show_sharer_hole_cards: bool,
}

const fn default_show_hole() -> bool {
    true
}

async fn create_share_link_handler(
    headers: HeaderMap,
    Path(hand_id): Path<u64>,
    State(state): State<ApiState>,
    Json(body): Json<SharePayload>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    let services = state.handle.services();
    services.history_query.flush_pending().await;
    let slug = services
        .history_query
        .create_share_link(
            HandId(hand_id),
            UserId(claims.sub.0),
            ShareOptions {
                anonymize_names: body.anonymize_names,
                show_sharer_hole_cards: body.show_sharer_hole_cards,
            },
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({
            "slug": slug.0,
            "path": format!("/h/{}", slug.0),
        })),
    ))
}

async fn get_wallet_handler(
    headers: HeaderMap,
    State(state): State<ApiState>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    let uid = BillingUserId::from(claims.sub.0.to_string());
    let snap = state.handle.services().billing.get_wallet(uid).await?;
    Ok(Json(serde_json::json!({
        "owner_id": claims.sub.0,
        "balance_centi_credits": snap.balance,
        "starter_grant_claimed": snap.starter_grant_claimed,
        "active_tables": snap.active_tables.into_iter().map(|t| t.to_string()).collect::<Vec<_>>(),
    })))
}

async fn get_runway_handler(
    headers: HeaderMap,
    State(state): State<ApiState>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    let uid = BillingUserId::from(claims.sub.0.to_string());
    let est = state.handle.services().billing.check_runway(uid).await?;
    Ok(Json(serde_json::json!({
        "owner_id": claims.sub.0,
        "balance_centi_credits": est.balance,
        "total_hourly_burn": est.total_hourly_burn,
        "remaining_seconds": est.remaining_seconds,
        "remaining_minutes": est.remaining_minutes,
        "warning": format!("{:?}", est.warning),
    })))
}

#[derive(Deserialize)]
struct WebhookReceiptPayload {
    external_tx_id: String,
    owner_id: u64,
    product_sku: String,
    payload_token: String,
    issued_at_secs: Option<u64>,
}

async fn apple_webhook_handler(
    State(state): State<ApiState>,
    Json(body): Json<WebhookReceiptPayload>,
) -> Result<impl IntoResponse, ApiError> {
    handle_receipt_webhook(ReceiptProvider::AppleIap, body, &state).await
}

async fn google_webhook_handler(
    State(state): State<ApiState>,
    Json(body): Json<WebhookReceiptPayload>,
) -> Result<impl IntoResponse, ApiError> {
    handle_receipt_webhook(ReceiptProvider::GooglePlay, body, &state).await
}

async fn handle_receipt_webhook(
    provider: ReceiptProvider,
    body: WebhookReceiptPayload,
    state: &ApiState,
) -> Result<impl IntoResponse, ApiError> {
    let raw = RawReceipt {
        provider,
        external_tx_id: body.external_tx_id,
        owner_id: BillingUserId::from(body.owner_id.to_string()),
        product_sku: body.product_sku,
        payload_token: body.payload_token,
        issued_at_secs: body.issued_at_secs.unwrap_or_else(now_secs),
    };
    let outcome = state
        .handle
        .services()
        .billing
        .verify_and_grant_receipt(raw)
        .await?;
    Ok(Json(serde_json::json!({
        "new_balance": outcome.new_balance,
        "credited_amount": outcome.credited_amount,
        "already_processed": outcome.already_processed,
    })))
}

#[allow(dead_code)]
fn _unused_auth_uid(_: AuthUserId, _: TableActorHandle, _: fn() -> u64) -> u64 {
    now_ms()
}
