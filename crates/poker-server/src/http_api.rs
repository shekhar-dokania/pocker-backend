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
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use metrics_exporter_prometheus::PrometheusHandle;
use poker_auth::{AuthError, ClubId as AuthClubId, Timestamp, UserId as AuthUserId};
use poker_billing::{
    BillingError, RawReceipt, ReceiptProvider, TableTier, UserId as BillingUserId,
};
use poker_clubs::ClubError;
use poker_core::{BombPotRule, ClubId, HandId, StraddleKind, TableConfig, UserId, Variant};
use poker_history::{HistoryError, ShareOptions};
use poker_infra::RedisLeaseCoordinator;
use poker_ledger::{LedgerActor, LedgerRole};
use poker_pg::{PgAuthRepo, PgClubRepo};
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
            | ClubError::InviteNotFound
            | ClubError::NotAMember(_) => {
                Self::new(StatusCode::NOT_FOUND, "not_found", format!("{err:?}"))
            }
            ClubError::Unauthorized(_)
            | ClubError::MembershipPending(_)
            | ClubError::MemberBanned(_) => {
                Self::new(StatusCode::FORBIDDEN, "forbidden", format!("{err:?}"))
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
        .route("/v1/auth/age/confirm", post(confirm_age_handler))
        .route("/v1/compliance/grievances", post(submit_grievance_handler))
        .route("/v1/clubs", post(create_club_handler))
        .route("/v1/tables/club", post(launch_club_table_handler))
        .route(
            "/v1/tables/standalone",
            post(launch_standalone_table_handler),
        )
        .route("/v1/tables/{id_or_code}", get(get_table_view_handler))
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
        .allow_methods([Method::GET, Method::POST, Method::OPTIONS])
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
    viewer: Option<u64>,
    period_id: Option<u64>,
}

async fn club_ledger_csv_handler(
    Path(club_id): Path<u64>,
    Query(q): Query<LedgerExportQuery>,
    State(state): State<ApiState>,
) -> Result<Response, ApiError> {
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
        user_id: poker_ledger::UserId(q.viewer.unwrap_or(1)),
        role: LedgerRole::Owner,
    };
    let period = q.period_id.map(poker_ledger::PeriodId::new);
    let csv = exporter
        .export_club_period_csv_async(actor, poker_ledger::ClubId(club_id), period)
        .await
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, "ledger_error", format!("{e:?}")))?;
    Ok(([(header::CONTENT_TYPE, "text/csv; charset=utf-8")], csv).into_response())
}

async fn club_ledger_png_handler(
    Path(club_id): Path<u64>,
    Query(q): Query<LedgerExportQuery>,
    State(state): State<ApiState>,
) -> Result<Response, ApiError> {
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
        user_id: poker_ledger::UserId(q.viewer.unwrap_or(1)),
        role: LedgerRole::Owner,
    };
    let period = q.period_id.map(poker_ledger::PeriodId::new);
    let card = exporter
        .export_club_period_png_async(actor, poker_ledger::ClubId(club_id), period)
        .await
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, "ledger_error", format!("{e:?}")))?;
    Ok(([(header::CONTENT_TYPE, "image/png")], card.png_bytes).into_response())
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
            &body.category,
            &body.subject,
            &body.description,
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
    pg_club
        .create_club(
            AuthClubId(body.club_id),
            claims.sub,
            &body.name,
            &body.owner_nickname,
            Timestamp::from_secs(now_secs()),
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({ "club_id": body.club_id, "name": body.name })),
    ))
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
    owner_id: u64,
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
        owner_id: UserId(body.owner_id),
        table_name: body.table_name,
        tier,
        config,
        region,
    };
    let tid = state.handle.launch_club_table_async(req).await?;
    telemetry::record_tables_active(state.handle.active_table_count());
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({ "table_id": tid.0 })),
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
    telemetry::record_tables_active(state.handle.active_table_count());
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({ "table_id": tid.0, "room_code": room_code })),
    ))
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
    let view = state
        .handle
        .project_table_view_async(tid, Some(UserId(claims.sub.0)))
        .await?;
    let pot_total: u64 = view.pots.iter().map(|p| p.amount).sum::<u64>() + view.dead_pot;
    Ok(Json(serde_json::json!({
        "table_id": view.table_id.0,
        "club_id": view.club_id.map(|c| c.0),
        "phase": format!("{:?}", view.phase),
        "hand_id": view.current_hand_id.map(|h| h.0),
        "street": format!("{:?}", view.street),
        "pot_total": pot_total,
        "seated_players": view.seats.iter().flatten().count(),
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
    let tid = state
        .handle
        .resolve_table_id(&id_or_code)
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "not_found", "table not found"))?;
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
    Ok(Json(serde_json::json!({
        "hand_id": replay.hand_id.0,
        "variant": format!("{:?}", replay.variant),
        "total_pot": replay.total_pot,
        "anonymized": replay.anonymized,
        "text_summary": replay.text_summary,
    })))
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
