//! Production Axum HTTP REST gateway, Prometheus metrics, CORS, sliding-window IP rate
//! limiting, native `rustls` TLS listener adapter, and WebSocket upgrade bridge (`/ws`).

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes};
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, DefaultBodyLimit, Extension, Path, Query, State};
use axum::http::header::HeaderName;
use axum::http::{header, HeaderMap, HeaderValue, Method, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::serve::ListenerExt;
use axum::{Json, Router};
use metrics_exporter_prometheus::PrometheusHandle;
use poker_auth::{
    extract_calling_code, is_india_phone, mask_phone_e164, validate_e164_phone, AuthError,
    ClubId as AuthClubId, OAuthCodeExchangeRequest, OidcProvider, SmsProviderPort,
    SocialAuthVerifierPort, Timestamp, UserId as AuthUserId,
};
use poker_billing::{
    BillingError, CatalogPack, CreditHistoryQuery, CreditLedgerFilter, CreditLedgerKind,
    CreditPack, PromoCodeConfig, RawReceipt, ReceiptProvider, RevokeReceiptOutcome,
    RevokeReceiptRequest, TableTier, UserId as BillingUserId, BILLING_TICK_DURATION_SECS,
    STANDARD_HOURLY_CENTI_CREDITS, STANDARD_TICK_CENTI_CREDITS, STARTER_GRANT_CENTI_CREDITS,
};
use poker_clubs::{ClubError, FloorPermission};
use poker_core::{
    BombPotRule, ClubId, EngineCommand, GrantId, HandId, StraddleKind, TableConfig, UserId, Variant,
};
use poker_history::{HistoryError, RedactedHandReplay, ShareOptions};
use poker_infra::{
    GoogleRtdnEvent, JwksOidcVerifier, ProductionReceiptVerifier, RedisLeaseCoordinator,
    WebhookVerifyError,
};
use poker_ledger::{LedgerActor, LedgerRole};
use poker_pg::{
    NotificationPreferences, PersistedTableRecord, PgAuthRepo, PgClubRepo, PgLedgerRepo,
    PgTableRepo, UserClubSummary,
};
use poker_proto::{ClientEnvelope, ClientPayload, ProtoMessage};
use serde::{Deserialize, Serialize};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio_rustls::server::TlsStream;
use tokio_rustls::TlsAcceptor;
use tower_http::compression::CompressionLayer;
use tower_http::cors::{Any, CorsLayer};
use tower_http::trace::TraceLayer;

use crate::actor::{ActorInput, ChipRequestKind, TableActorHandle};
use crate::config::ServerConfig;
use crate::executor::{now_ms, now_secs, spawn_task};
use crate::notifications::NotificationHub;
use crate::server::{
    LaunchClubTableRequest, LaunchQuickSeatRequest, LaunchStandaloneTableRequest, ServerError,
    ServerHandle,
};
use crate::telemetry;
use crate::ws::{BoundedWsOutbound, OutboundItem, WsOpcode};

/// Async readiness probe callback checked on `GET /readyz`.
pub type ReadinessProbe = Arc<dyn Fn() -> Pin<Box<dyn Future<Output = bool> + Send>> + Send + Sync>;

/// Synchronous Postgres pool metrics probe returning `(total_conns, idle_conns, max_conns)`.
pub type PgPoolStatsProbe = Arc<dyn Fn() -> (u32, usize, u32) + Send + Sync>;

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
    /// PostgreSQL remote configuration repository for dynamic `patch_json` overrides.
    pub pg_remote_config: Option<Arc<poker_pg::PgRemoteConfigRepo>>,
    /// PostgreSQL tournament repository for durable Club Tournaments.
    pub pg_tournaments: Option<Arc<poker_pg::PgTournamentRepo>>,
    /// Optional pre-constructed [`TournamentManager`](crate::tournament::TournamentManager)
    /// (used when `poker-serverd` runs crash recovery before accepting traffic).
    pub tournament_manager: Option<Arc<crate::tournament::TournamentManager>>,
    /// PostgreSQL Player & Opponent Stats repository ("Table Intel & Smart HUD").
    pub pg_stats: Option<Arc<poker_pg::PgStatsRepo>>,
    /// PostgreSQL club game schedules repository (UX Delight Wave 3).
    pub pg_club_schedules: Option<Arc<poker_pg::PgClubScheduleRepo>>,
    /// Optional shared [`ClubScheduleService`](crate::club_schedules::ClubScheduleService)
    /// wired by `poker-serverd` so the 60s reminder/rollover loop shares the same instance.
    pub club_schedule_service: Option<Arc<crate::club_schedules::ClubScheduleService>>,
    /// Optional shared [`StatsService`](crate::stats::StatsService) wired by
    /// `PokerServer::prepare_production` for in-memory hand ingestion.
    pub stats_service: Option<Arc<crate::stats::StatsService>>,
    /// External readiness probe (e.g. `SELECT 1` on PostgreSQL / NATS / Redis).
    pub readiness_probe: Option<ReadinessProbe>,
    /// In-memory PostgreSQL connection pool stats probe polled on `GET /metrics`.
    pub pg_pool_stats: Option<PgPoolStatsProbe>,
    /// Shared Redis lease coordinator used for `Fly-Replay` cross-machine table routing.
    pub redis_leases: Option<Arc<RedisLeaseCoordinator>>,
    /// Production IAP receipt and signed Apple/Google webhook verifier.
    pub receipt_verifier: Option<Arc<ProductionReceiptVerifier>>,
    /// Shared social auth (Google, Apple, Facebook JWKS/OAuth2/Graph) verifier.
    pub social_verifier: Option<Arc<dyn SocialAuthVerifierPort>>,
    /// SMS OTP delivery adapter (e.g., [`poker_infra::TwilioSmsProvider`]) for phone login.
    pub sms_provider: Option<Arc<dyn SmsProviderPort>>,
    /// In-app notifications and push dispatch hub (defaults to in-memory no-op if `None`).
    pub notification_hub: Option<Arc<NotificationHub>>,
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
    pg_pool_stats: Option<PgPoolStatsProbe>,
    redis_leases: Option<Arc<RedisLeaseCoordinator>>,
    receipt_verifier: Arc<ProductionReceiptVerifier>,
    social_verifier: Arc<dyn SocialAuthVerifierPort>,
    sms_provider: Option<Arc<dyn SmsProviderPort>>,
    notification_hub: Arc<NotificationHub>,
    remote_config: Arc<crate::remote_config::RemoteConfigService>,
    tournaments: Arc<crate::tournament::TournamentManager>,
    stats: Arc<crate::stats::StatsService>,
    club_schedules: Arc<crate::club_schedules::ClubScheduleService>,
    rate_limiter: Arc<IpRateLimiter>,
    redeem_limiter: Arc<RedeemRateLimiter>,
    stats_user_limiter: Arc<UserRateLimiter>,
    name_check_limiter: Arc<UserRateLimiter>,
    admin_limiter: Arc<IpRateLimiter>,
    ws_limits: Arc<WsConnectionLimiter>,
    collusion_tracker: Arc<crate::anti_collusion::TableCollusionTracker>,
    png_export_semaphore: Arc<tokio::sync::Semaphore>,
}

fn platform_from_headers(headers: &HeaderMap) -> &'static str {
    telemetry::normalize_client_platform(
        headers
            .get("x-app-platform")
            .or_else(|| headers.get("x-platform"))
            .and_then(|v| v.to_str().ok()),
    )
}

/// Normalizes IPv4 addresses directly and collapses IPv6 addresses to their `/64` prefix
/// (`SEC-26`) so an attacker cannot bypass per-IP rate or connection limits by rotating IID bits.
fn normalize_ip_prefix(ip: std::net::IpAddr) -> std::net::IpAddr {
    match ip {
        std::net::IpAddr::V4(v4) => std::net::IpAddr::V4(v4),
        std::net::IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                std::net::IpAddr::V4(mapped)
            } else {
                let segs = v6.segments();
                std::net::IpAddr::V6(std::net::Ipv6Addr::new(
                    segs[0], segs[1], segs[2], segs[3], 0, 0, 0, 0,
                ))
            }
        }
    }
}

struct UserRateLimiter {
    limit_per_min: u32,
    buckets: Mutex<HashMap<u64, RateWindow>>,
}

impl UserRateLimiter {
    fn new(limit_per_min: u32) -> Self {
        Self {
            limit_per_min: limit_per_min.max(1),
            buckets: Mutex::new(HashMap::new()),
        }
    }

    fn allow(&self, user_id: u64) -> bool {
        let now = Instant::now();
        let mut guard = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        if !rate_window_allows(&guard, &user_id, self.limit_per_min, now) {
            return false;
        }
        rate_window_record(&mut guard, user_id, now);
        true
    }
}

/// Per-socket WebSocket inbound token-bucket limiter (`SEC-26`: 20 msg/s sustained, burst 40).
struct WsMsgTokenBucket {
    tokens: f64,
    capacity: f64,
    refill_per_sec: f64,
    last_refill: Instant,
}

impl WsMsgTokenBucket {
    fn new(rate_per_sec: f64, burst: f64) -> Self {
        Self {
            tokens: burst,
            capacity: burst,
            refill_per_sec: rate_per_sec,
            last_refill: Instant::now(),
        }
    }

    fn try_consume(&mut self) -> bool {
        let now = Instant::now();
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();
        self.last_refill = now;
        self.tokens = (self.tokens + elapsed * self.refill_per_sec).min(self.capacity);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

const MAX_GLOBAL_WS_CONNECTIONS: usize = 1_000;
const MAX_PER_IP_WS_CONNECTIONS: usize = 10;
const MAX_CONCURRENT_PNG_EXPORTS: usize = 2;
const PNG_EXPORT_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(2);

struct WsLimitState {
    global: usize,
    per_ip: HashMap<std::net::IpAddr, usize>,
}

struct WsConnectionLimiter {
    inner: Mutex<WsLimitState>,
    max_global: usize,
    max_per_ip: usize,
}

impl WsConnectionLimiter {
    fn new(max_global: usize, max_per_ip: usize) -> Self {
        Self {
            inner: Mutex::new(WsLimitState {
                global: 0,
                per_ip: HashMap::new(),
            }),
            max_global,
            max_per_ip,
        }
    }

    fn try_acquire(self: &Arc<Self>, ip: std::net::IpAddr) -> Option<WsConnectionGuard> {
        let ip = normalize_ip_prefix(ip);
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let ip_count = g.per_ip.get(&ip).copied().unwrap_or(0);
        if g.global >= self.max_global || ip_count >= self.max_per_ip {
            return None;
        }
        g.global += 1;
        *g.per_ip.entry(ip).or_insert(0) += 1;
        Some(WsConnectionGuard {
            limiter: Arc::clone(self),
            ip,
        })
    }
}

struct WsConnectionGuard {
    limiter: Arc<WsConnectionLimiter>,
    ip: std::net::IpAddr,
}

impl Drop for WsConnectionGuard {
    fn drop(&mut self) {
        let mut g = self.limiter.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.global = g.global.saturating_sub(1);
        if let Some(count) = g.per_ip.get_mut(&self.ip) {
            if *count <= 1 {
                g.per_ip.remove(&self.ip);
            } else {
                *count -= 1;
            }
        }
    }
}

#[derive(Clone, Copy)]
struct ClientIp(std::net::IpAddr);

const MAX_RATE_LIMIT_ENTRIES: usize = 4096;
const RATE_LIMIT_WINDOW: Duration = Duration::from_secs(60);

#[derive(Clone, Copy)]
struct RateWindow {
    window_start: Instant,
    count: u32,
}

fn rate_window_allows<K: Eq + std::hash::Hash>(
    buckets: &HashMap<K, RateWindow>,
    key: &K,
    limit: u32,
    now: Instant,
) -> bool {
    match buckets.get(key) {
        Some(w) if now.duration_since(w.window_start) < RATE_LIMIT_WINDOW => w.count < limit,
        _ => true,
    }
}

fn rate_window_record<K: Copy + Eq + std::hash::Hash>(
    buckets: &mut HashMap<K, RateWindow>,
    key: K,
    now: Instant,
) {
    if let Some(w) = buckets.get_mut(&key) {
        if now.duration_since(w.window_start) >= RATE_LIMIT_WINDOW {
            w.window_start = now;
            w.count = 1;
        } else {
            w.count = w.count.saturating_add(1);
        }
        return;
    }
    if buckets.len() >= MAX_RATE_LIMIT_ENTRIES {
        buckets.retain(|_, w| now.duration_since(w.window_start) < RATE_LIMIT_WINDOW);
        if buckets.len() >= MAX_RATE_LIMIT_ENTRIES {
            if let Some(oldest_key) = buckets
                .iter()
                .min_by_key(|(_, w)| w.window_start)
                .map(|(k, _)| *k)
            {
                buckets.remove(&oldest_key);
            }
        }
    }
    buckets.insert(
        key,
        RateWindow {
            window_start: now,
            count: 1,
        },
    );
}

struct IpRateLimiter {
    limit_per_min: u32,
    buckets: Mutex<HashMap<std::net::IpAddr, RateWindow>>,
}

impl IpRateLimiter {
    fn new(limit_per_min: u32) -> Self {
        Self {
            limit_per_min: limit_per_min.max(1),
            buckets: Mutex::new(HashMap::new()),
        }
    }

    fn allow(&self, ip: std::net::IpAddr) -> bool {
        let ip = normalize_ip_prefix(ip);
        let now = Instant::now();
        let mut guard = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        if !rate_window_allows(&guard, &ip, self.limit_per_min, now) {
            return false;
        }
        rate_window_record(&mut guard, ip, now);
        true
    }
}

#[derive(Default)]
struct RedeemRateState {
    owners: HashMap<u64, RateWindow>,
    ips: HashMap<std::net::IpAddr, RateWindow>,
}

struct RedeemRateLimiter {
    limit_per_min: u32,
    state: Mutex<RedeemRateState>,
}

impl RedeemRateLimiter {
    fn new(limit_per_min: u32) -> Self {
        Self {
            limit_per_min: limit_per_min.max(1),
            state: Mutex::new(RedeemRateState::default()),
        }
    }

    fn allow(&self, owner_id: u64, ip: std::net::IpAddr) -> bool {
        let ip = normalize_ip_prefix(ip);
        let now = Instant::now();
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if !rate_window_allows(&guard.owners, &owner_id, self.limit_per_min, now)
            || !rate_window_allows(&guard.ips, &ip, self.limit_per_min, now)
        {
            return false;
        }
        rate_window_record(&mut guard.owners, owner_id, now);
        rate_window_record(&mut guard.ips, ip, now);
        true
    }

    fn allow_ip(&self, ip: std::net::IpAddr) -> bool {
        let ip = normalize_ip_prefix(ip);
        let now = Instant::now();
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if !rate_window_allows(&guard.ips, &ip, self.limit_per_min, now) {
            return false;
        }
        rate_window_record(&mut guard.ips, ip, now);
        true
    }
}

/// JSON error envelope returned by HTTP gateway endpoints.
#[derive(Debug, Serialize)]
struct ApiErrorBody {
    error: &'static str,
    message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    retry_after_secs: Option<u64>,
}

struct ApiError {
    status: StatusCode,
    code: &'static str,
    message: String,
    retry_after_secs: Option<u64>,
}

impl ApiError {
    fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            retry_after_secs: None,
        }
    }

    fn with_retry_after(
        status: StatusCode,
        code: &'static str,
        message: impl Into<String>,
        retry_after_secs: u64,
    ) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            retry_after_secs: Some(retry_after_secs),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let retry_after_secs = self.retry_after_secs;
        let mut resp = (
            self.status,
            Json(ApiErrorBody {
                error: self.code,
                message: self.message,
                retry_after_secs,
            }),
        )
            .into_response();
        if let Some(secs) = retry_after_secs {
            if let Ok(val) = HeaderValue::from_str(&secs.to_string()) {
                resp.headers_mut().insert(header::RETRY_AFTER, val);
            }
        }
        resp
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
            | AuthError::TokenExpired => {
                tracing::warn!(error = ?err, "auth unauthorized");
                Self::new(
                    StatusCode::UNAUTHORIZED,
                    "unauthorized",
                    "Your session has expired. Please sign in again.",
                )
            }
            AuthError::InvalidRefreshToken => {
                tracing::warn!("invalid refresh token");
                Self::new(
                    StatusCode::UNAUTHORIZED,
                    "invalid_refresh_token",
                    "Your session has expired. Please sign in again.",
                )
            }
            AuthError::RefreshTokenReused => {
                tracing::warn!("refresh token reused");
                Self::new(
                    StatusCode::UNAUTHORIZED,
                    "refresh_token_reused",
                    "Your session has expired. Please sign in again.",
                )
            }
            AuthError::InvalidOidcToken(_) => {
                tracing::warn!(error = ?err, "invalid oidc token");
                Self::new(
                    StatusCode::UNAUTHORIZED,
                    "invalid_oidc_token",
                    "Sign-in could not be verified. Please try again.",
                )
            }
            AuthError::AccountSuspended { reason } => {
                let msg = if reason.trim().is_empty() {
                    "Your account has been suspended.".to_owned()
                } else {
                    format!("Your account has been suspended: {}", reason.trim())
                };
                Self::new(StatusCode::FORBIDDEN, "account_suspended", msg)
            }
            AuthError::OtpRateLimited { retry_after_secs } => Self::with_retry_after(
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                format!("Too many attempts. Please try again in {retry_after_secs} seconds."),
                retry_after_secs,
            ),
            AuthError::OtpLockedOut { retry_after_secs } => Self::with_retry_after(
                StatusCode::TOO_MANY_REQUESTS,
                "otp_locked_out",
                format!("Too many failed verification attempts. Please try again in {retry_after_secs} seconds."),
                retry_after_secs,
            ),
            AuthError::InvalidPhoneNumber(_) => Self::new(
                StatusCode::BAD_REQUEST,
                "invalid_phone_number",
                "Please enter a valid phone number in international format.",
            ),
            AuthError::PhoneRegionUnsupported(msg) => {
                let clean = msg.trim();
                Self::new(
                    StatusCode::BAD_REQUEST,
                    "phone_region_unsupported",
                    if clean.is_empty() {
                        "SMS verification is not currently available for this region."
                    } else {
                        clean
                    },
                )
            }
            AuthError::InvalidDisplayName(msg) => Self::new(
                StatusCode::BAD_REQUEST,
                "invalid_display_name",
                msg,
            ),
            AuthError::DisplayNameTaken { .. } => Self::new(
                StatusCode::CONFLICT,
                "display_name_taken",
                "That player name is already taken. Try another name.",
            ),
            AuthError::DisplayNameReserved { reason, .. } => Self::new(
                StatusCode::CONFLICT,
                "display_name_reserved",
                reason,
            ),
            AuthError::DisplayNameCooldown {
                retry_after_secs, ..
            } => {
                let days = retry_after_secs.div_ceil(86_400).max(1);
                Self::new(
                    StatusCode::CONFLICT,
                    "display_name_cooldown",
                    format!("You can change your player name again in {days} day(s)."),
                )
            }
            AuthError::InvalidOtpCode => Self::new(
                StatusCode::BAD_REQUEST,
                "invalid_otp_code",
                "Invalid verification code. Please check and try again.",
            ),
            AuthError::OtpChallengeExpired => Self::new(
                StatusCode::BAD_REQUEST,
                "otp_expired",
                "Your verification code has expired. Please request a new one.",
            ),
            AuthError::ProviderAlreadyBound => Self::new(
                StatusCode::CONFLICT,
                "provider_already_bound",
                "This phone number or sign-in account is already linked.",
            ),
            AuthError::UserNotFound(_) => {
                Self::new(StatusCode::BAD_REQUEST, "auth_error", "Account not found.")
            }
            AuthError::ModerationRejected { .. } => Self::new(
                StatusCode::BAD_REQUEST,
                "auth_error",
                "That text contains restricted language. Please choose another.",
            ),
            AuthError::InvalidComplianceInput(msg) => {
                let clean = msg.trim();
                Self::new(
                    StatusCode::BAD_REQUEST,
                    "auth_error",
                    if clean.is_empty() {
                        "Please check your details and try again."
                    } else {
                        clean
                    },
                )
            }
            AuthError::DltConfigurationMissing(_) => {
                tracing::warn!(error = ?err, "india DLT configuration missing for +91 SMS");
                Self::new(
                    StatusCode::BAD_REQUEST,
                    "phone_region_unsupported",
                    "SMS verification is not currently available for +91 numbers.",
                )
            }
            AuthError::SmsDeliveryFailed(_) => {
                tracing::error!(error = ?err, "sms verification delivery failed");
                Self::new(
                    StatusCode::BAD_GATEWAY,
                    "sms_delivery_failed",
                    "Unable to send verification code right now. Please try again.",
                )
            }
            other => {
                tracing::warn!(error = ?other, "auth error");
                Self::new(
                    StatusCode::BAD_REQUEST,
                    "auth_error",
                    "Unable to complete authentication. Please try again.",
                )
            }
        }
    }
}

impl From<ClubError> for ApiError {
    fn from(err: ClubError) -> Self {
        match err {
            ClubError::Auth(a) => Self::from(a),
            ClubError::ClubNotFound(_) => {
                Self::new(StatusCode::NOT_FOUND, "not_found", "Club not found.")
            }
            ClubError::TemplateNotFound(_) => Self::new(
                StatusCode::NOT_FOUND,
                "not_found",
                "Table template not found.",
            ),
            ClubError::TableNotFound(_) => {
                Self::new(StatusCode::NOT_FOUND, "not_found", "Table not found.")
            }
            ClubError::InviteNotFound => Self::new(
                StatusCode::NOT_FOUND,
                "not_found",
                "Invite code or link not found.",
            ),
            ClubError::NotAMember(_) => Self::new(
                StatusCode::FORBIDDEN,
                "not_a_club_member",
                "Only approved members of this club can access this resource".to_owned(),
            ),
            ClubError::MembershipPending(_) => Self::new(
                StatusCode::FORBIDDEN,
                "forbidden",
                "Your membership request is pending approval.",
            ),
            ClubError::MemberBanned(_) => Self::new(
                StatusCode::FORBIDDEN,
                "forbidden",
                "You do not have access to this club.",
            ),
            ClubError::Unauthorized(msg) => {
                tracing::warn!(detail = %msg, "club unauthorized");
                Self::new(
                    StatusCode::FORBIDDEN,
                    "forbidden",
                    "You don't have permission to perform this action.",
                )
            }
            ClubError::AlreadyMember(_) => Self::new(
                StatusCode::CONFLICT,
                "conflict",
                "You are already a member of this club.",
            ),
            ClubError::OwnedClubLimitReached { limit } => Self::new(
                StatusCode::CONFLICT,
                "conflict",
                format!("You can own at most {limit} clubs."),
            ),
            ClubError::MemberLimitReached { limit } => Self::new(
                StatusCode::CONFLICT,
                "conflict",
                format!("This club has reached its limit of {limit} members."),
            ),
            ClubError::ConcurrentTableLimitReached { limit } => Self::new(
                StatusCode::CONFLICT,
                "conflict",
                format!("This club has reached its limit of {limit} active tables."),
            ),
            ClubError::TemplateLimitReached { limit } => Self::new(
                StatusCode::CONFLICT,
                "conflict",
                format!("This club has reached its limit of {limit} saved templates."),
            ),
            ClubError::NicknameLocked => Self::new(
                StatusCode::CONFLICT,
                "conflict",
                "Club nicknames are locked by the club admin.",
            ),
            ClubError::InviteRevoked => Self::new(
                StatusCode::BAD_REQUEST,
                "club_error",
                "This invite link has been revoked.",
            ),
            ClubError::InviteExpired => Self::new(
                StatusCode::BAD_REQUEST,
                "club_error",
                "This invite link has expired.",
            ),
            ClubError::InviteExhausted => Self::new(
                StatusCode::BAD_REQUEST,
                "club_error",
                "This invite link has reached its usage limit.",
            ),
            ClubError::GuardrailViolation(msg) => {
                Self::new(StatusCode::BAD_REQUEST, "club_error", msg)
            }
            ClubError::InvalidOperation(ref msg) if msg.starts_with("conflict:") => {
                let clean = msg.trim_start_matches("conflict:").trim();
                Self::new(
                    StatusCode::CONFLICT,
                    "conflict",
                    if clean.is_empty() {
                        "That action isn't allowed right now."
                    } else {
                        clean
                    },
                )
            }
            ClubError::InvalidOperation(msg) => {
                let clean = msg.trim();
                Self::new(
                    StatusCode::BAD_REQUEST,
                    "club_error",
                    if clean.is_empty() {
                        "That action isn't allowed right now."
                    } else {
                        clean
                    },
                )
            }
        }
    }
}

impl From<ServerError> for ApiError {
    fn from(err: ServerError) -> Self {
        match err {
            ServerError::Unauthorized(m) => {
                tracing::warn!(detail = %m, "server unauthorized");
                Self::new(
                    StatusCode::UNAUTHORIZED,
                    "unauthorized",
                    "Your session has expired. Please sign in again.",
                )
            }
            ServerError::Club(m) if m.contains("AgeVerificationRequired") => {
                Self::new(StatusCode::FORBIDDEN, "age_verification_required", m)
            }
            ServerError::Club(m) => Self::new(StatusCode::FORBIDDEN, "club_error", m),
            ServerError::Billing(m) => {
                if m.contains("InsufficientCredits") {
                    tracing::info!(detail = %m, "table launch rejected: insufficient hosting credits");
                    Self::new(
                        StatusCode::PAYMENT_REQUIRED,
                        "insufficient_credits",
                        "You don't have enough hosting credits. Top up your wallet to join or launch a table.",
                    )
                } else if m.contains("ManagerDailyCapExceeded") {
                    Self::new(
                        StatusCode::PAYMENT_REQUIRED,
                        "manager_cap_exceeded",
                        "Your daily club hosting spend limit has been reached.",
                    )
                } else if m.contains("ManagerPerTableCapExceeded") {
                    Self::new(
                        StatusCode::PAYMENT_REQUIRED,
                        "manager_cap_exceeded",
                        "This table exceeds your per-table hosting spend limit.",
                    )
                } else if m.contains("InternalError") {
                    tracing::error!(detail = %m, "billing internal error during table launch");
                    Self::new(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "billing_internal_error",
                        "Something went wrong while checking your hosting credits. Please try again.",
                    )
                } else {
                    tracing::warn!(detail = %m, "billing error during table launch");
                    Self::new(StatusCode::PAYMENT_REQUIRED, "billing_error", m)
                }
            }
            ServerError::NotFound(m) => {
                let clean = m.trim();
                Self::new(
                    StatusCode::NOT_FOUND,
                    "not_found",
                    if clean.is_empty() {
                        "Requested resource was not found."
                    } else {
                        clean
                    },
                )
            }
            ServerError::Io(e) | ServerError::Wal(e) | ServerError::Routing(e) => {
                tracing::error!(error = %e, "internal server error");
                Self::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "server_error",
                    "Something went wrong on the server. Please try again.",
                )
            }
            ServerError::Engine(m) => {
                tracing::warn!(error = %m, "engine command rejected");
                let friendly = if m.contains("SeatOccupied") {
                    "That seat is already taken."
                } else if m.contains("PlayerAlreadySeated") || m.contains("AlreadySeated") {
                    "You are already seated at this table."
                } else if m.contains("HandInProgress") {
                    "A hand is already in progress."
                } else if m.contains("NotEnoughPlayers") || m.contains("InsufficientPlayers") {
                    "Need at least 2 players to deal."
                } else if m.contains("InvalidBuyin") {
                    "Buy-in is outside the table limits."
                } else if m.contains("NotYourTurn") {
                    "It isn't your turn to act."
                } else if m.contains("TablePaused") {
                    "This table is currently paused."
                } else {
                    m.as_str()
                };
                Self::new(StatusCode::BAD_REQUEST, "server_error", friendly)
            }
        }
    }
}

impl From<HistoryError> for ApiError {
    fn from(err: HistoryError) -> Self {
        match err {
            HistoryError::NotFound => Self::new(
                StatusCode::NOT_FOUND,
                "not_found",
                "Hand history not found.",
            ),
            HistoryError::NotParticipant => Self::new(
                StatusCode::FORBIDDEN,
                "forbidden",
                "Only players in this hand can perform this action.",
            ),
            HistoryError::BookmarkLimitReached { limit } => Self::new(
                StatusCode::BAD_REQUEST,
                "history_error",
                format!("You've reached the maximum of {limit} saved hands."),
            ),
            HistoryError::InvalidShareSlug => Self::new(
                StatusCode::BAD_REQUEST,
                "history_error",
                "Invalid share link.",
            ),
            HistoryError::Storage(msg) => {
                tracing::error!(error = %msg, "hand history storage error");
                Self::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "storage_error",
                    "Something went wrong loading hand history. Please try again.",
                )
            }
        }
    }
}

impl From<BillingError> for ApiError {
    fn from(err: BillingError) -> Self {
        match err {
            BillingError::ReceiptConflict { .. } => {
                tracing::warn!(error = %err, "billing receipt rejected");
                Self::new(StatusCode::CONFLICT, "receipt_conflict", err.to_string())
            }
            BillingError::InvalidReceipt { .. } => {
                tracing::warn!(error = %err, "billing receipt rejected");
                Self::new(StatusCode::BAD_REQUEST, "invalid_receipt", err.to_string())
            }
            BillingError::InvalidInput { .. } => {
                Self::new(StatusCode::BAD_REQUEST, "invalid_input", err.to_string())
            }
            BillingError::InsufficientCredits { .. } => Self::new(
                StatusCode::PAYMENT_REQUIRED,
                "insufficient_credits",
                err.to_string(),
            ),
            BillingError::PromoCodeNotFound { .. } => {
                Self::new(StatusCode::NOT_FOUND, "promo_not_found", err.to_string())
            }
            BillingError::PromoCodeInvalid { .. } | BillingError::PromoCodeExpired { .. } => {
                Self::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_promo_code",
                    err.to_string(),
                )
            }
            BillingError::PromoAlreadyRedeemed { .. } => Self::new(
                StatusCode::CONFLICT,
                "promo_already_redeemed",
                err.to_string(),
            ),
            BillingError::PromoCodeExhausted { .. } => {
                Self::new(StatusCode::CONFLICT, "promo_exhausted", err.to_string())
            }
            other => Self::new(StatusCode::BAD_REQUEST, "billing_error", other.to_string()),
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
    let redeem_limiter = Arc::new(RedeemRateLimiter::new(config.redeem_rate_limit_rpm));
    let stats_user_limiter = Arc::new(UserRateLimiter::new(15));
    let name_check_limiter = Arc::new(UserRateLimiter::new(30));
    let admin_limiter = Arc::new(IpRateLimiter::new(5));
    let ws_limits = Arc::new(WsConnectionLimiter::new(
        MAX_GLOBAL_WS_CONNECTIONS,
        MAX_PER_IP_WS_CONNECTIONS,
    ));
    let collusion_tracker = Arc::new(crate::anti_collusion::TableCollusionTracker::default());
    let png_export_semaphore = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_PNG_EXPORTS));
    let receipt_verifier = extras.receipt_verifier.unwrap_or_else(|| {
        Arc::new(ProductionReceiptVerifier::new(
            config.receipt_verifier_config(),
        ))
    });
    let social_verifier = extras
        .social_verifier
        .unwrap_or_else(|| Arc::new(JwksOidcVerifier::new(config.oidc_verifier_config())));
    let notification_hub = extras
        .notification_hub
        .unwrap_or_else(|| Arc::new(NotificationHub::in_memory()));
    let config_arc = Arc::new(config);
    let (remote_config, tournaments) = if let Some(tm) = extras.tournament_manager {
        (tm.remote_config(), tm)
    } else {
        let rc = Arc::new(crate::remote_config::RemoteConfigService::new(
            extras.pg_remote_config,
        ));
        let tm = Arc::new(crate::tournament::TournamentManager::new(
            handle.clone(),
            Arc::clone(&config_arc),
            Arc::clone(&rc),
            Arc::clone(&notification_hub),
            extras.pg_tournaments,
            extras.pg_club.clone(),
        ));
        (rc, tm)
    };
    let stats = extras
        .stats_service
        .unwrap_or_else(|| Arc::new(crate::stats::StatsService::new(extras.pg_stats)));
    let club_schedules = extras.club_schedule_service.unwrap_or_else(|| {
        Arc::new(crate::club_schedules::ClubScheduleService::new(
            extras.pg_club_schedules,
        ))
    });
    let cors = build_cors_layer(&config_arc.cors_allowed_origins);

    let state = ApiState {
        handle,
        config: config_arc,
        prometheus,
        pg_auth: extras.pg_auth,
        pg_club: extras.pg_club,
        pg_tables: extras.pg_tables,
        pg_ledger: extras.pg_ledger,
        readiness_probe: extras.readiness_probe,
        pg_pool_stats: extras.pg_pool_stats,
        redis_leases: extras.redis_leases,
        receipt_verifier,
        social_verifier,
        sms_provider: extras.sms_provider,
        notification_hub,
        remote_config,
        tournaments,
        stats,
        club_schedules,
        rate_limiter,
        redeem_limiter,
        stats_user_limiter,
        name_check_limiter,
        admin_limiter,
        ws_limits,
        collusion_tracker,
        png_export_semaphore,
    };

    Router::new()
        .route("/", get(public_home_page_handler))
        .route("/v1/config", get(get_remote_config_handler))
        .route("/v1/admin/config", put(put_admin_remote_config_handler))
        .route("/styles.css", get(public_styles_handler))
        .route("/assets/icon.png", get(public_icon_handler))
        .route(
            "/assets/feature-banner.png",
            get(public_feature_banner_handler),
        )
        .route("/privacy", get(public_privacy_policy_handler))
        .route("/terms", get(public_terms_handler))
        .route("/data-deletion", get(public_data_deletion_handler))
        .route("/healthz", get(healthz_handler))
        .route("/health", get(healthz_handler))
        .route("/readyz", get(readyz_handler))
        .route("/metrics", get(metrics_handler))
        .route("/ws", get(ws_upgrade_handler))
        .route(
            "/.well-known/apple-app-site-association",
            get(apple_app_site_association_handler),
        )
        .route(
            "/.well-known/assetlinks.json",
            get(android_assetlinks_handler),
        )
        .route("/h/{slug}", get(public_share_handler))
        .route("/t/{room_code}", get(public_table_invite_landing_handler))
        .route("/join/{club_code}", get(public_club_invite_landing_handler))
        .route(
            "/tourney/{invite_code}",
            get(public_tournament_invite_landing_handler),
        )
        .route(
            "/tourney/{invite_code}/calendar.ics",
            get(public_tournament_calendar_ics_handler),
        )
        .route("/game/{invite_code}", get(public_schedule_invite_landing_handler))
        .route(
            "/game/{invite_code}/calendar.ics",
            get(public_schedule_calendar_ics_handler),
        )
        .route(
            "/v1/schedules/invite/{invite_code}",
            get(get_schedule_by_invite_handler),
        )
        .route(
            "/v1/schedules/invite/{invite_code}/rsvp",
            post(rsvp_schedule_by_invite_handler),
        )
        .route(
            "/v1/tournaments/invite/{invite_code}",
            get(resolve_tournament_invite_handler),
        )
        .route("/v1/tournaments/mine", get(list_my_tournaments_handler))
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
        .route("/v1/clubs/{club_id}/tables", get(list_club_tables_handler))
        .route(
            "/v1/clubs/{club_id}/schedules",
            get(list_club_schedules_handler).post(create_club_schedule_handler),
        )
        .route(
            "/v1/clubs/{club_id}/schedules/{schedule_id}/rsvp",
            post(rsvp_club_schedule_handler),
        )
        .route(
            "/v1/clubs/{club_id}/schedules/{schedule_id}",
            axum::routing::put(update_club_schedule_handler).delete(cancel_club_schedule_handler),
        )
        .route(
            "/v1/clubs/{club_id}/tournaments",
            post(create_club_tournament_handler).get(list_club_tournaments_handler),
        )
        .route(
            "/v1/clubs/{club_id}/tournaments/{tournament_id}",
            get(get_club_tournament_lobby_handler),
        )
        .route(
            "/v1/clubs/{club_id}/tournaments/{tournament_id}/register",
            post(register_club_tournament_handler).delete(unregister_club_tournament_handler),
        )
        .route(
            "/v1/clubs/{club_id}/tournaments/{tournament_id}/reenter",
            post(reenter_club_tournament_handler),
        )
        .route(
            "/v1/clubs/{club_id}/tournaments/{tournament_id}/rebuy",
            post(rebuy_club_tournament_handler),
        )
        .route(
            "/v1/clubs/{club_id}/tournaments/{tournament_id}/addon",
            post(addon_club_tournament_handler),
        )
        .route(
            "/v1/clubs/{club_id}/tournaments/{tournament_id}/director",
            post(director_club_tournament_handler),
        )
        .route(
            "/v1/clubs/{club_id}/tournaments/{tournament_id}/results",
            get(get_club_tournament_results_handler),
        )
        .route(
            "/v1/clubs/{club_id}/tournaments/{tournament_id}/join-club",
            post(join_club_from_tournament_handler),
        )
        .route(
            "/v1/clubs/{club_id}/ledger/combined",
            post(combined_club_ledger_handler),
        )
        .route(
            "/v1/clubs/{club_id}/leaderboard",
            get(get_club_leaderboard_handler),
        )
        .route("/v1/auth/providers", get(auth_providers_handler))
        .route("/v1/auth/google", post(google_auth_handler))
        .route("/v1/auth/google/callback", get(google_callback_get_handler))
        .route("/v1/auth/apple", post(apple_auth_handler))
        .route(
            "/v1/auth/apple/callback",
            get(apple_callback_get_handler).post(apple_callback_post_handler),
        )
        .route("/v1/auth/apple/revocation", post(apple_revocation_handler))
        .route("/v1/auth/facebook", post(facebook_auth_handler))
        .route("/v1/auth/facebook/callback", get(facebook_callback_get_handler))
        .route("/v1/auth/phone/request", post(phone_auth_request_handler))
        .route("/v1/auth/phone/verify", post(phone_auth_verify_handler))
        .route("/v1/auth/phone/link", post(phone_auth_link_handler))
        .route("/v1/auth/dev", post(dev_auth_handler))
        .route("/v1/auth/refresh", post(refresh_auth_handler))
        .route("/v1/auth/logout", post(logout_auth_handler))
        .route("/v1/auth/age/confirm", post(confirm_age_handler))
        .route(
            "/v1/users/me",
            get(get_my_profile_handler).delete(delete_my_account_handler),
        )
        .route("/v1/users/me/avatar", put(update_my_avatar_handler))
        .route("/v1/users/me/profile", put(update_my_profile_handler))
        .route(
            "/v1/users/me/display-name/check",
            get(check_display_name_handler),
        )
        .route("/v1/compliance/grievances", post(submit_grievance_handler))
        .route(
            "/v1/moderation/blocks",
            get(list_blocked_users_handler).post(block_user_handler),
        )
        .route(
            "/v1/moderation/blocks/{target_user_id}",
            delete(unblock_user_handler),
        )
        .route("/v1/moderation/reports", post(submit_abuse_report_handler))
        .route(
            "/v1/clubs",
            post(create_club_handler).get(list_clubs_handler),
        )
        .route("/v1/clubs/join-by-code", post(join_club_by_code_handler))
        .route("/v1/clubs/{club_id}", delete(delete_club_handler))
        .route("/v1/clubs/{club_id}/join", post(join_club_handler))
        .route("/v1/clubs/{club_id}/leave", post(leave_club_handler))
        .route(
            "/v1/clubs/{club_id}/settings",
            get(get_club_settings_handler)
                .put(update_club_settings_handler)
                .patch(update_club_settings_handler),
        )
        .route(
            "/v1/clubs/{club_id}/invites",
            post(create_club_invite_handler),
        )
        .route(
            "/v1/clubs/{club_id}/members",
            get(list_club_members_handler),
        )
        .route(
            "/v1/clubs/{club_id}/members/{user_id}",
            delete(remove_club_member_handler),
        )
        .route(
            "/v1/clubs/{club_id}/members/{user_id}/nickname",
            put(update_club_nickname_handler).patch(update_club_nickname_handler),
        )
        .route(
            "/v1/clubs/{club_id}/managers/{user_id}",
            put(appoint_club_manager_handler).delete(revoke_club_manager_handler),
        )
        .route(
            "/v1/clubs/{club_id}/requests/{user_id}/approve",
            post(approve_club_request_handler),
        )
        .route(
            "/v1/clubs/{club_id}/requests/{user_id}/reject",
            post(reject_club_request_handler),
        )
        .route("/v1/notifications", get(list_notifications_handler))
        .route(
            "/v1/notifications/read",
            post(mark_notifications_read_handler),
        )
        .route(
            "/v1/notifications/read-context",
            post(mark_notifications_read_context_handler),
        )
        .route(
            "/v1/notifications/preferences",
            get(get_notification_prefs_handler).put(update_notification_prefs_handler),
        )
        .route(
            "/v1/devices/push-token",
            post(register_push_token_handler).delete(unregister_push_token_handler),
        )
        .route("/v1/tables/active", get(list_active_tables_handler))
        .route("/v1/tables/terminated", get(list_terminated_tables_handler))
        .route("/v1/tables/club", post(launch_club_table_handler))
        .route(
            "/v1/tables/standalone",
            post(launch_standalone_table_handler),
        )
        .route(
            "/v1/tables/quick-seat",
            post(launch_quick_seat_table_handler),
        )
        .route(
            "/v1/tables/{id_or_code}",
            get(get_table_view_handler).delete(terminate_table_handler),
        )
        .route(
            "/v1/tables/{id_or_code}/ledger",
            get(get_table_ledger_handler),
        )
        .route(
            "/v1/tables/{id_or_code}/awards",
            get(get_table_awards_handler),
        )
        .route(
            "/v1/tables/{id_or_code}/rematch",
            post(rematch_table_handler),
        )
        .route(
            "/v1/tables/{id_or_code}/rules",
            post(update_table_rules_handler),
        )
        .route(
            "/v1/tables/{id_or_code}/co-hosts",
            post(add_table_co_host_handler),
        )
        .route(
            "/v1/tables/{id_or_code}/co-hosts/{user_id}",
            delete(remove_table_co_host_handler),
        )
        .route("/v1/tables/{id_or_code}/seat", post(seat_player_handler))
        .route("/v1/tables/{id_or_code}/stand", post(stand_up_handler))
        .route("/v1/tables/{id_or_code}/topup", post(topup_player_handler))
        .route(
            "/v1/tables/{id_or_code}/buyin-requests",
            get(list_buyin_requests_handler),
        )
        .route(
            "/v1/tables/{id_or_code}/reload-requests",
            get(list_buyin_requests_handler),
        )
        .route(
            "/v1/tables/{id_or_code}/buyin-requests/{request_id}/decision",
            post(decide_buyin_request_handler),
        )
        .route(
            "/v1/tables/{id_or_code}/reload-requests/{request_id}/decision",
            post(decide_buyin_request_handler),
        )
        .route("/v1/tables/{id_or_code}/sit-out", post(sit_out_handler))
        .route(
            "/v1/tables/{id_or_code}/start-hand",
            post(start_hand_handler),
        )
        .route(
            "/v1/tables/{id_or_code}/hands",
            get(list_table_hands_handler),
        )
        .route("/v1/hands/bookmarks", get(list_bookmarked_hands_handler))
        .route(
            "/v1/hands/shared/{slug}/replay",
            get(get_shared_hand_replay_handler),
        )
        .route(
            "/v1/hands/{hand_id}/bookmark",
            post(bookmark_hand_handler).delete(unbookmark_hand_handler),
        )
        .route("/v1/hands/{hand_id}/replay", get(get_hand_replay_handler))
        .route("/v1/hands/{hand_id}/share", post(create_share_link_handler))
        .route("/v1/stats/entitlement", get(get_stats_entitlement_handler))
        .route("/v1/stats/trial", post(activate_stats_trial_handler))
        .route("/v1/stats/redeem-pass", post(redeem_stats_pass_handler))
        .route(
            "/v1/stats/subscription/verify",
            post(verify_stats_subscription_handler),
        )
        .route("/v1/stats/me", get(get_self_stats_handler))
        .route(
            "/v1/stats/table/{table_id}/hud",
            get(get_table_hud_handler),
        )
        .route(
            "/v1/stats/players/{target_user_id}",
            get(get_player_stats_handler),
        )
        .route(
            "/v1/stats/notes/{target_user_id}",
            put(upsert_player_note_handler),
        )
        .route("/v1/billing/wallet", get(get_wallet_handler))
        .route("/v1/billing/runway", get(get_runway_handler))
        .route("/v1/billing/catalog", get(get_billing_catalog_handler))
        .route("/v1/billing/redeem", post(redeem_promo_handler))
        .route("/v1/billing/purchase", post(purchase_credits_handler))
        .route("/v1/billing/receipts", post(submit_receipt_handler))
        .route("/v1/billing/history", get(get_billing_history_handler))
        .route("/v1/billing/promo-codes", post(create_promo_code_handler))
        .route("/v1/webhooks/apple", post(apple_webhook_handler))
        .route("/v1/webhooks/google", post(google_webhook_handler))
        .route(
            "/v1/diagnostics/report",
            post(submit_diagnostic_report_handler),
        )
        .route_layer(middleware::from_fn(http_metrics_middleware))
        .layer(middleware::from_fn(security_headers_middleware))
        .layer(DefaultBodyLimit::max(256 * 1024))
        .layer(middleware::from_fn(request_id_middleware))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            rate_limit_middleware,
        ))
        .layer(cors)
        .layer(CompressionLayer::new())
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

fn build_cors_layer(origins: &[String]) -> CorsLayer {
    let base = CorsLayer::new()
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::PATCH,
            Method::DELETE,
            Method::OPTIONS,
        ])
        .allow_headers([
            header::AUTHORIZATION,
            header::CONTENT_TYPE,
            header::IF_NONE_MATCH,
            HeaderName::from_static("x-admin-secret"),
            HeaderName::from_static("x-platform"),
            HeaderName::from_static("x-app-platform"),
            HeaderName::from_static("x-app-version"),
            HeaderName::from_static("x-app-build"),
            HeaderName::from_static("x-device-id"),
        ]);

    if origins.iter().any(|o| o == "*") {
        base.allow_origin(Any)
    } else {
        let parsed: Vec<HeaderValue> = origins
            .iter()
            .filter_map(|o| HeaderValue::from_str(o).ok())
            .collect();
        base.allow_origin(parsed)
    }
}

async fn http_metrics_middleware(req: Request<Body>, next: Next) -> Response {
    let path = req.uri().path();
    if path == "/metrics" || path == "/healthz" || path == "/health" || path == "/readyz" {
        return next.run(req).await;
    }

    let method = req.method().as_str().to_owned();
    let route = req
        .extensions()
        .get::<axum::extract::MatchedPath>()
        .map(|m| m.as_str().to_owned())
        .unwrap_or_else(|| "unmatched".to_owned());
    let platform = telemetry::normalize_client_platform(
        req.headers()
            .get("x-app-platform")
            .or_else(|| req.headers().get("x-platform"))
            .and_then(|v| v.to_str().ok()),
    );
    let app_version = telemetry::sanitize_app_version(
        req.headers()
            .get("x-app-version")
            .and_then(|v| v.to_str().ok()),
    );
    let start = Instant::now();
    let resp = next.run(req).await;
    telemetry::record_http_request(
        &method,
        &route,
        resp.status().as_u16(),
        start.elapsed().as_secs_f64() * 1000.0,
    );
    telemetry::record_http_client_request(platform, &app_version);
    resp
}

async fn security_headers_middleware(req: Request<Body>, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert(
        header::STRICT_TRANSPORT_SECURITY,
        HeaderValue::from_static("max-age=31536000; includeSubDomains"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    let is_html = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.starts_with("text/html"));
    if is_html {
        headers.insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(
                "default-src 'self'; img-src 'self' https: data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'",
            ),
        );
    }
    resp
}

async fn rate_limit_middleware(
    State(state): State<ApiState>,
    mut req: Request<Body>,
    next: Next,
) -> Response {
    let path = req.uri().path();
    // Health probes remain exempt; `/metrics` is now rate-limited (`SEC-24`).
    if path == "/healthz" || path == "/health" || path == "/readyz" {
        return next.run(req).await;
    }

    let ip = extract_client_ip(&req, state.config.tls_mode);
    req.extensions_mut().insert(ClientIp(ip));

    if !state.rate_limiter.allow(ip) {
        telemetry::inc_rate_limit_rejected("ip");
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
        build_router(handle, config, extras).into_make_service_with_connect_info::<SocketAddr>();
    let shutdown_signal = async move {
        while !*shutdown_rx.borrow() {
            if shutdown_rx.changed().await.is_err() {
                break;
            }
        }
    };

    if let Some(acceptor) = tls {
        let tls_listener = TlsStreamListener::spawn(listener, acceptor).tap_io(|tls| {
            let _ = tls.get_ref().0.set_nodelay(true);
        });
        let _ = axum::serve(tls_listener, app)
            .with_graceful_shutdown(shutdown_signal)
            .await;
    } else {
        let nodelay_listener = listener.tap_io(|tcp| {
            let _ = tcp.set_nodelay(true);
        });
        let _ = axum::serve(nodelay_listener, app)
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
    tracing::Span::current().record("user_id", claims.sub.0);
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

async fn public_home_page_handler() -> Html<&'static str> {
    Html(include_str!("../../../landing/index.html"))
}

async fn public_styles_handler() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "text/css; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=3600"),
        ],
        include_str!("../../../landing/styles.css"),
    )
}

async fn public_icon_handler() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "image/png"),
            (header::CACHE_CONTROL, "public, max-age=86400"),
        ],
        include_bytes!("../../../landing/assets/icon.png").as_slice(),
    )
}

async fn public_feature_banner_handler() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "image/png"),
            (header::CACHE_CONTROL, "public, max-age=86400"),
        ],
        include_bytes!("../../../landing/assets/feature-banner.png").as_slice(),
    )
}

fn support_email() -> String {
    std::env::var("POKER_SUPPORT_EMAIL")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "support@acekicker.app".to_owned())
}

async fn public_terms_handler() -> Html<String> {
    let email = support_email();
    Html(format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Ace Kicker — Terms of Service &amp; Community Guidelines</title>
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0c1a14; color: #eef3ef; margin: 0; padding: 40px 20px; line-height: 1.6; }}
    main {{ max-width: 720px; margin: 0 auto; background: #13281f; border: 1px solid #244738; border-radius: 14px; padding: 32px; }}
    h1, h2 {{ color: #e2be76; }}
    a {{ color: #e2be76; }}
  </style>
</head>
<body>
  <main>
    <h1>Ace Kicker Terms of Service &amp; Community Guidelines</h1>
    <p><strong>Effective Date:</strong> December 2026</p>
    <h2>1. Adult Social Home Games Only (18+)</h2>
    <p>You must be at least 18 years old to use Ace Kicker. Ace Kicker is intended strictly for entertainment and private social home games among friends.</p>
    <h2>2. Virtual Play Chips — Zero Cash Value</h2>
    <p>All chips, stacks, and club ledger balances in Ace Kicker are virtual play chips with zero real-world monetary value. Chips cannot be cashed out, redeemed, or transferred for money or prizes. Ace Kicker does not offer real-money gambling.</p> <!-- compliance-allow: legal disclaimer -->
    <h2>3. Optional Hosting Credits (In-App Purchases)</h2>
    <p>Optional Hosting Credit packs are consumable digital utility credits used solely to host private tables. Hosting Credits have no cash value and are non-transferable. Purchases are processed by Apple App Store or Google Play under their respective billing and refund terms.</p>
    <h2>4. Zero Tolerance for Objectionable Content &amp; Abusive Behavior</h2>
    <p>Ace Kicker maintains a strict zero-tolerance policy for harassment, hate speech, profanity, spam, impersonation, collusion, or other objectionable content in player names, club names, table names, or table chat. Players may report abusive messages or block abusive users directly in the table chat drawer. We review abuse reports and may immediately suspend or terminate violating accounts without notice.</p>
    <h2>5. Account Deletion</h2>
    <p>You may permanently delete your account at any time in-app (<strong>Lobby &rarr; Profile Avatar &rarr; Delete Account</strong>) or by following our <a href="/data-deletion">Data Deletion page</a>. Contact: <a href="mailto:{email}">{email}</a>.</p>
    <p><a href="/privacy">Privacy Policy</a> &middot; <a href="/data-deletion">Data Deletion</a> &middot; <a href="/">Back to Ace Kicker</a></p>
  </main>
</body>
</html>"#
    ))
}

async fn public_privacy_policy_handler() -> Html<&'static str> {
    Html(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Ace Kicker — Privacy Policy</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0c1a14; color: #eef3ef; margin: 0; padding: 40px 20px; line-height: 1.6; }
    main { max-width: 720px; margin: 0 auto; background: #13281f; border: 1px solid #244738; border-radius: 14px; padding: 32px; }
    h1, h2 { color: #e2be76; }
    a { color: #e2be76; }
  </style>
</head>
<body>
  <main>
    <h1>Ace Kicker Privacy Policy</h1>
    <p><strong>Effective Date:</strong> December 2026</p>
    <h2>1. Information We Collect</h2>
    <p>When you sign in to Ace Kicker using your phone number, Google, Apple, or Facebook, we receive your verified phone number or basic account identifier, display name, and email address (when granted) solely to create and link your Ace Kicker player account.</p>
    <h2>2. How We Use Information</h2>
    <p>We use this information strictly to authenticate your sessions, deliver one-time SMS verification codes when you sign in by phone, identify you at private club tables, maintain private club ledgers and hand histories, and support account recovery.</p>
    <h2>3. Data Sharing</h2>
    <p>We do not sell your personal information or share it with third-party advertisers. Your phone number is never shown to other players. Your display name and selected preset avatar are visible only to members of private clubs or tables you join.</p>
    <h2>4. Data Retention &amp; Deletion</h2>
    <p>You may permanently delete your Ace Kicker account at any time in-app (<strong>Lobby &rarr; Profile Avatar &rarr; Delete Account</strong>) or by following our <a href="/data-deletion">Data Deletion page</a>. When you delete your account, your sign-in links (phone number, Google, Apple, Facebook), email address, avatar, push notification tokens, and active sessions are permanently deleted and your account is deactivated. Only your display name may remain visible on historical private club ledgers and hand histories for club record integrity.</p>
    <p><a href="/terms">Terms of Service</a> &middot; <a href="/">Back to Ace Kicker</a></p>
  </main>
</body>
</html>"#,
    )
}

async fn public_data_deletion_handler() -> Html<String> {
    let email = support_email();
    Html(format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Ace Kicker — Data Deletion Instructions</title>
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0c1a14; color: #eef3ef; margin: 0; padding: 40px 20px; line-height: 1.6; }}
    main {{ max-width: 720px; margin: 0 auto; background: #13281f; border: 1px solid #244738; border-radius: 14px; padding: 32px; }}
    h1, h2 {{ color: #e2be76; }}
    a {{ color: #e2be76; }}
  </style>
</head>
<body>
  <main>
    <h1>Ace Kicker User Data Deletion</h1>
    <h2>Option 1: Delete Immediately In-App</h2>
    <p>Open the Ace Kicker app on iOS or Android, tap your profile avatar in the Lobby header, scroll to the bottom, and tap <strong>Delete Account</strong>. Your sign-in links (phone number, Google, Apple, Facebook), email address, avatar, push notification tokens, and active sessions are deleted immediately and your account is permanently deactivated. Only your display name may remain on historical private club ledgers and hand histories for club record integrity.</p>
    <h2>Option 2: Request Deletion by Email</h2>
    <p>To request permanent deletion of your Ace Kicker account and all linked phone number, Google, Apple, or Facebook authentication bindings via email:</p>
    <ol>
      <li>Send an email to <a href="mailto:{email}">{email}</a> with the subject <strong>"Delete Ace Kicker Account"</strong> from the email address linked to your account (or include your masked phone number if you signed in by phone).</li>
      <li>Include your Ace Kicker display name and the sign-in provider(s) used (Phone, Google, Facebook, or Apple).</li>
      <li>Your account, authentication tokens, and personal profile data will be deleted within 7 days, and you will receive email confirmation.</li>
    </ol>
    <p><a href="/terms">Terms of Service</a> &middot; <a href="/privacy">Privacy Policy</a> &middot; <a href="/">Back to Ace Kicker</a></p>
  </main>
</body>
</html>"#
    ))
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
    // SEC-26: Trust strictly Fly-Client-IP when behind Fly Proxy (no spoofable fallback headers).
    if tls_mode == crate::config::TlsMode::Proxy {
        if let Some(ip) = parse_ip_header(req.headers(), "fly-client-ip") {
            return ip;
        }
    }

    req.extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip())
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

async fn metrics_handler(headers: HeaderMap, State(state): State<ApiState>) -> Response {
    // SEC-24: Gate `/metrics` behind bearer `POKER_METRICS_TOKEN`; fail closed in non-dev.
    if let Some(expected) = state.config.metrics_token.as_deref() {
        let provided = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| {
                s.strip_prefix("Bearer ")
                    .or_else(|| s.strip_prefix("bearer "))
            })
            .map(str::trim);
        if !provided.is_some_and(|tok| constant_time_eq(expected.as_bytes(), tok.as_bytes())) {
            return ApiError::new(
                StatusCode::UNAUTHORIZED,
                "unauthorized",
                "metrics endpoint requires valid bearer token",
            )
            .into_response();
        }
    } else if !state.config.allow_dev_login && !state.config.allow_insecure_plaintext {
        return ApiError::new(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "metrics endpoint disabled until POKER_METRICS_TOKEN is configured",
        )
        .into_response();
    }
    telemetry::record_tables_active(state.handle.active_table_count());
    telemetry::record_quick_seat_tables_active(state.handle.quick_seat_table_count());
    if let Some(probe) = &state.pg_pool_stats {
        let (total, idle, max) = probe();
        telemetry::record_pg_pool_stats(total, idle, max);
    }
    let body = telemetry::render_metrics(&state.prometheus);
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        body,
    )
        .into_response()
}

#[derive(Deserialize)]
struct WsQuery {
    table_id: Option<String>,
    tournament_id: Option<u64>,
    invite_code: Option<String>,
}

async fn ws_upgrade_handler(
    headers: HeaderMap,
    client_ip: Option<Extension<ClientIp>>,
    Query(q): Query<WsQuery>,
    State(state): State<ApiState>,
    ws: Result<WebSocketUpgrade, axum::extract::ws::rejection::WebSocketUpgradeRejection>,
) -> Result<Response, ApiError> {
    let ip = client_ip
        .map(|Extension(ClientIp(addr))| addr)
        .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
    let ws_guard = state.ws_limits.try_acquire(ip).ok_or_else(|| {
        telemetry::inc_ws_upgrade_error("connection_limit");
        ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "ws_connection_limit_exceeded",
            "Too many concurrent WebSocket connections. Please retry shortly.",
        )
    })?;

    if let Some(tid) = q.tournament_id {
        let jwt = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer ").or_else(|| s.strip_prefix("bearer ")))
            .map(str::trim)
            .ok_or_else(|| {
                ApiError::new(
                    StatusCode::UNAUTHORIZED,
                    "unauthorized",
                    "Missing bearer token for tournament stream.",
                )
            })?;
        let claims = state
            .handle
            .services()
            .auth
            .verify_jwt(jwt)
            .await
            .map_err(|_| {
                ApiError::new(
                    StatusCode::UNAUTHORIZED,
                    "unauthorized",
                    "Invalid session token.",
                )
            })?;
        let club_id = state
            .tournaments
            .tournament_club_id(tid as i64)
            .await
            .ok_or_else(|| {
                ApiError::new(
                    StatusCode::NOT_FOUND,
                    "tournament_not_found",
                    "Tournament not found.",
                )
            })?;
        ensure_tournament_access(
            &state,
            club_id,
            tid as i64,
            claims.sub,
            q.invite_code.as_deref(),
        )
        .await?;
        let ws = match ws {
            Ok(up) => up
                .read_buffer_size(8 * 1024)
                .write_buffer_size(16 * 1024)
                .max_write_buffer_size(64 * 1024)
                .max_message_size(64 * 1024)
                .max_frame_size(32 * 1024),
            Err(rej) => {
                telemetry::inc_ws_upgrade_error("upgrade_rejected");
                return Ok(rej.into_response());
            }
        };
        let handle = state.handle.clone();
        let tournaments = Arc::clone(&state.tournaments);
        let uid = claims.sub.0;
        return Ok(ws.on_upgrade(move |socket| {
            handle_tournament_observer_ws(socket, handle, tournaments, tid, uid, ws_guard)
        }));
    }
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
        Ok(up) => up
            .read_buffer_size(8 * 1024)
            .write_buffer_size(16 * 1024)
            .max_write_buffer_size(64 * 1024)
            .max_message_size(64 * 1024)
            .max_frame_size(32 * 1024),
        Err(rej) => {
            telemetry::inc_ws_upgrade_error("upgrade_rejected");
            return Ok(rej.into_response());
        }
    };
    let handle = state.handle.clone();
    let collusion_tracker = Arc::clone(&state.collusion_tracker);
    let device_id = headers
        .get("x-device-id")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    Ok(ws.on_upgrade(move |socket| {
        handle_axum_ws(socket, handle, ws_guard, collusion_tracker, ip, device_id)
    }))
}

async fn handle_tournament_observer_ws(
    mut socket: WebSocket,
    handle: ServerHandle,
    tournaments: Arc<crate::tournament::TournamentManager>,
    tournament_id: u64,
    user_id: u64,
    _ws_guard: WsConnectionGuard,
) {
    let conn_id = handle.allocate_conn_id();
    let outbound = BoundedWsOutbound::new();
    crate::telemetry::inc_ws_connections();
    if !tournaments
        .register_observer(tournament_id, conn_id, Some(user_id), outbound.clone())
        .await
    {
        telemetry::inc_ws_upgrade_error("observer_limit_reached");
        let _ = socket
            .send(Message::Close(Some(axum::extract::ws::CloseFrame {
                code: 1008u16,
                reason: "observer_limit_reached".into(),
            })))
            .await;
        outbound.close();
        crate::telemetry::dec_ws_connections();
        return;
    }
    let ping_every = crate::ws::ws_keepalive_interval();
    let mut ping_interval =
        tokio::time::interval_at(tokio::time::Instant::now() + ping_every, ping_every);
    ping_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            _ = ping_interval.tick() => {
                if !send_ws_or_drop(&mut socket, Message::Ping(Bytes::new()), conn_id.0, None).await {
                    break;
                }
            }
            outbound_item = outbound.pop_async() => {
                match outbound_item {
                    OutboundItem::Frame(WsOpcode::Text, bytes) => {
                        if let Ok(text) = String::from_utf8(bytes) {
                            if !send_ws_or_drop(&mut socket, Message::Text(text.into()), conn_id.0, None).await {
                                break;
                            }
                        }
                    }
                    OutboundItem::Frame(WsOpcode::Ping, data) => {
                        if !send_ws_or_drop(&mut socket, Message::Ping(data.into()), conn_id.0, None).await {
                            break;
                        }
                    }
                    OutboundItem::Frame(WsOpcode::Pong, data) => {
                        if !send_ws_or_drop(&mut socket, Message::Pong(data.into()), conn_id.0, None).await {
                            break;
                        }
                    }
                    OutboundItem::Frame(_, _) => {}
                    OutboundItem::Close => {
                        let _ = socket.send(Message::Close(None)).await;
                        break;
                    }
                }
            }
            inbound = socket.recv() => {
                match inbound {
                    Some(Ok(Message::Ping(data))) => {
                        outbound.push_control(WsOpcode::Pong, data.to_vec());
                    }
                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                    _ => {}
                }
            }
        }
    }

    tournaments
        .unregister_observer(tournament_id, conn_id)
        .await;
    outbound.close();
    crate::telemetry::dec_ws_connections();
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

async fn handle_axum_ws(
    mut socket: WebSocket,
    handle: ServerHandle,
    _ws_guard: WsConnectionGuard,
    collusion_tracker: Arc<crate::anti_collusion::TableCollusionTracker>,
    client_ip: std::net::IpAddr,
    device_id: Option<String>,
) {
    let conn_id = handle.allocate_conn_id();
    let outbound = BoundedWsOutbound::new();
    crate::telemetry::inc_ws_connections();
    let mut bound_table: Option<(TableActorHandle, UserId)> = None;
    let mut _presence_guard: Option<crate::anti_collusion::TablePresenceGuard> = None;
    let mut msg_limiter = WsMsgTokenBucket::new(20.0, 40.0);
    let ping_every = crate::ws::ws_keepalive_interval();
    let mut ping_interval =
        tokio::time::interval_at(tokio::time::Instant::now() + ping_every, ping_every);
    ping_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let join_deadline = tokio::time::sleep(Duration::from_secs(10));
    tokio::pin!(join_deadline);

    loop {
        tokio::select! {
            _ = &mut join_deadline, if bound_table.is_none() => {
                telemetry::inc_ws_upgrade_error("join_timeout");
                let _ = socket
                    .send(Message::Close(Some(axum::extract::ws::CloseFrame {
                        code: 1008u16,
                        reason: "join_timeout".into(),
                    })))
                    .await;
                outbound.close();
                break;
            }
            _ = ping_interval.tick() => {
                if !send_ws_or_drop(&mut socket, Message::Ping(Bytes::new()), conn_id.0, bound_table.as_ref()).await {
                    break;
                }
            }
            outbound_item = outbound.pop_async() => {
                match outbound_item {
                    OutboundItem::Frame(WsOpcode::Binary, bytes) => {
                        if !send_ws_or_drop(&mut socket, Message::Binary(bytes.into()), conn_id.0, bound_table.as_ref()).await {
                            break;
                        }
                    }
                    OutboundItem::Frame(WsOpcode::Text, bytes) => {
                        if let Ok(text) = String::from_utf8(bytes) {
                            if !send_ws_or_drop(&mut socket, Message::Text(text.into()), conn_id.0, bound_table.as_ref()).await {
                                break;
                            }
                        }
                    }
                    OutboundItem::Frame(WsOpcode::Ping, data) => {
                        if !send_ws_or_drop(&mut socket, Message::Ping(data.into()), conn_id.0, bound_table.as_ref()).await {
                            break;
                        }
                    }
                    OutboundItem::Frame(WsOpcode::Pong, data) => {
                        if !send_ws_or_drop(&mut socket, Message::Pong(data.into()), conn_id.0, bound_table.as_ref()).await {
                            break;
                        }
                    }
                    OutboundItem::Frame(_, _) => {}
                    OutboundItem::Close => {
                        let _ = tokio::time::timeout(
                            Duration::from_secs(2),
                            socket.send(Message::Close(None)),
                        )
                        .await;
                        break;
                    }
                }
            }
            inbound = socket.recv() => {
                match inbound {
                    Some(Ok(Message::Binary(bytes))) => {
                        if !msg_limiter.try_consume() {
                            telemetry::inc_rate_limit_rejected("ws_msg");
                            let _ = socket
                                .send(Message::Close(Some(axum::extract::ws::CloseFrame {
                                    code: 1008u16,
                                    reason: "rate_limited".into(),
                                })))
                                .await;
                            outbound.close();
                            break;
                        }
                        let Ok(env) = ClientEnvelope::decode(&bytes) else {
                            continue;
                        };
                        let start = Instant::now();
                        if let Some(ClientPayload::Join(join)) = &env.payload {
                            // SEC-26: Detach prior actor cleanly on duplicate Join to prevent orphaned seats/listeners.
                            _presence_guard = None;
                            if let Some((prev_actor, prev_uid)) = bound_table.take() {
                                let _ = prev_actor.tx.try_send(ActorInput::ClientDisconnected {
                                    conn_id,
                                    user_id: prev_uid,
                                });
                            }
                            match handle
                                .authenticate_and_join_ws(conn_id, join.clone(), &outbound)
                                .await
                            {
                                Ok((actor, uid)) => {
                                    _presence_guard = Some(collusion_tracker.register(
                                        actor.table_id.0,
                                        conn_id.0,
                                        uid.0,
                                        client_ip,
                                        device_id.as_deref(),
                                    ));
                                    bound_table = Some((actor, uid));
                                    telemetry::observe_ws_reconnect_duration_ms(
                                        start.elapsed().as_secs_f64() * 1000.0,
                                    );
                                }
                                Err(err) => {
                                    let (code, reason) = match err {
                                        ServerError::Unauthorized(_) => (1008u16, "unauthorized"),
                                        ServerError::Club(_) => (1008u16, "not_a_club_member"),
                                        ServerError::NotFound(_) => (1008u16, "table_not_found"),
                                        _ => (1008u16, "join_rejected"),
                                    };
                                    telemetry::inc_ws_upgrade_error(reason);
                                    let _ = socket
                                        .send(Message::Close(Some(
                                            axum::extract::ws::CloseFrame {
                                                code,
                                                reason: reason.into(),
                                            },
                                        )))
                                        .await;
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

    outbound.close();
    crate::telemetry::dec_ws_connections();
    if let Some((actor, uid)) = bound_table {
        let _ = actor.tx.try_send(ActorInput::ClientDisconnected {
            conn_id,
            user_id: uid,
        });
    }
}

const WS_SEND_TIMEOUT: Duration = Duration::from_secs(5);

async fn send_ws_or_drop(
    socket: &mut WebSocket,
    msg: Message,
    conn_id: u64,
    bound_table: Option<&(TableActorHandle, UserId)>,
) -> bool {
    match tokio::time::timeout(WS_SEND_TIMEOUT, socket.send(msg)).await {
        Ok(Ok(())) => true,
        Ok(Err(err)) => {
            let msg = err.to_string();
            if msg.contains("WriteBufferFull") || msg.contains("Send queue is full") {
                crate::telemetry::inc_ws_drop("write_buffer_full");
                let (table_id, user_id) = bound_table
                    .map(|(a, u)| (Some(a.table_id.0), Some(u.0)))
                    .unwrap_or((None, None));
                tracing::warn!(
                    conn_id,
                    table_id,
                    user_id,
                    error = %msg,
                    "dropping slow WebSocket consumer (WriteBufferFull)"
                );
            } else {
                crate::telemetry::inc_ws_drop("send_error");
            }
            false
        }
        Err(_) => {
            crate::telemetry::inc_ws_drop("send_timeout");
            let (table_id, user_id) = bound_table
                .map(|(a, u)| (Some(a.table_id.0), Some(u.0)))
                .unwrap_or((None, None));
            tracing::warn!(
                conn_id,
                table_id,
                user_id,
                timeout_secs = WS_SEND_TIMEOUT.as_secs(),
                "dropping slow WebSocket consumer (send timeout)"
            );
            false
        }
    }
}

const PLAY_STORE_URL: &str =
    "https://play.google.com/store/apps/details?id=com.shekhardokania.clubpoker";
const APP_STORE_URL: &str = "https://apps.apple.com/app/id6846965652";
const OG_IMAGE_URL: &str = "https://acekicker.app/assets/feature-banner.png";

const INVITE_COPY_SCRIPT: &str = r#"<script>
function fallbackCopyCode(text, done){
  var ta = document.createElement('textarea');
  ta.value = text;
  ta.setAttribute('readonly', '');
  ta.style.position = 'fixed';
  ta.style.opacity = '0';
  document.body.appendChild(ta);
  ta.select();
  try { document.execCommand('copy'); done(); } catch (e) {}
  document.body.removeChild(ta);
}
function copyInviteCode(btn){
  var code = btn.getAttribute('data-code') || '';
  var done = function(){
    var orig = btn.getAttribute('data-label') || 'Copy Code';
    btn.textContent = 'Code Copied!';
    setTimeout(function(){ btn.textContent = orig; }, 2000);
  };
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(code).then(done).catch(function(){ fallbackCopyCode(code, done); });
  } else {
    fallbackCopyCode(code, done);
  }
}
</script>"#;

fn render_store_buttons_html() -> String {
    format!(
        r#"<div class="store-row"><a class="btn-store" href="{APP_STORE_URL}" target="_blank" rel="noopener noreferrer">Download on the App Store</a><a class="btn-store" href="{PLAY_STORE_URL}" target="_blank" rel="noopener noreferrer">Get on Google Play</a></div>"#
    )
}

fn is_link_preview_crawler(headers: &HeaderMap) -> bool {
    let ua = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    if ua.is_empty() {
        return false;
    }
    const CRAWLERS: &[&str] = &[
        "whatsapp",
        "facebookexternalhit",
        "facebot",
        "twitterbot",
        "slackbot",
        "telegrambot",
        "discordbot",
        "imessage",
        "applebot",
        "linkedinbot",
        "googlebot",
        "bingbot",
        "pinterest",
        "skypeuripreview",
        "embedly",
        "bot",
        "crawler",
        "spider",
        "preview",
    ];
    CRAWLERS.iter().any(|needle| ua.contains(needle))
}

fn render_smart_app_redirect_head_meta(web_path: &str) -> String {
    let clean_path = web_path.trim_start_matches('/');
    format!(
        r#"<meta name="apple-itunes-app" content="app-id=6846965652, app-argument=https://acekicker.app/{clean_path}" />"#
    )
}

fn render_smart_app_redirect_script(
    custom_scheme_url: &str,
    web_path: &str,
    is_crawler: bool,
) -> String {
    if is_crawler {
        return String::new();
    }
    let clean_path = web_path.trim_start_matches('/');
    let js_scheme = custom_scheme_url
        .replace('\\', "\\\\")
        .replace('\'', "\\'");
    let js_path = clean_path.replace('\\', "\\\\").replace('\'', "\\'");
    let js_play = PLAY_STORE_URL.replace('\\', "\\\\").replace('\'', "\\'");
    let js_app_store = APP_STORE_URL.replace('\\', "\\\\").replace('\'', "\\'");
    format!(
        r#"<script>
(function(){{
  var ua = navigator.userAgent || '';
  var isAndroid = /android/i.test(ua);
  var isIOS = /iPad|iPhone|iPod/.test(ua) || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
  var appUrl = '{js_scheme}';
  var playUrl = '{js_play}';
  var appStoreUrl = '{js_app_store}';
  var intentUrl = 'intent://acekicker.app/{js_path}#Intent;scheme=https;package=com.shekhardokania.clubpoker;S.browser_fallback_url=' + encodeURIComponent(playUrl) + ';end';
  var cancelled = false;
  var cancel = function(){{ cancelled = true; }};
  document.addEventListener('visibilitychange', function(){{ if (document.hidden) cancel(); }});
  window.addEventListener('pagehide', cancel);
  function openOrStore(isAuto){{
    if (isAndroid) {{
      window.location.href = intentUrl;
      return;
    }}
    if (isIOS) {{
      var t = setTimeout(function(){{
        if (!cancelled && !document.hidden) {{
          window.location.href = appStoreUrl;
        }}
      }}, isAuto ? 1400 : 1200);
      window.location.href = appUrl;
      window.addEventListener('pagehide', function(){{ clearTimeout(t); }}, {{ once: true }});
    }}
  }}
  var btn = document.getElementById('open-app-btn');
  if (btn && (isAndroid || isIOS)) {{
    btn.addEventListener('click', function(ev){{
      ev.preventDefault();
      cancelled = false;
      openOrStore(false);
    }});
  }}
  var key = 'ak_dl_' + '{js_path}';
  var tried = false;
  try {{ tried = sessionStorage.getItem(key) === '1'; if (!tried) sessionStorage.setItem(key, '1'); }} catch (e) {{}}
  if (!tried && (isAndroid || isIOS)) {{
    setTimeout(function(){{ openOrStore(true); }}, 250);
  }}
}})();
</script>"#
    )
}

fn escape_html(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

const fn format_variant_wire(variant: Variant) -> &'static str {
    match variant {
        Variant::Nlh => "NLH",
        Variant::Plo4 => "PLO4",
        Variant::Plo5 => "PLO5",
        Variant::Roe => "ROE",
    }
}

fn format_readable_session_name(variant: Variant, ts_secs: u64) -> String {
    let days_since_epoch = ts_secs / 86_400;
    // 1970-01-01 was Thursday (index 4 where 0 = Sunday).
    let weekday = match (days_since_epoch + 4) % 7 {
        0 => "Sunday",
        1 => "Monday",
        2 => "Tuesday",
        3 => "Wednesday",
        4 => "Thursday",
        5 => "Friday",
        _ => "Saturday",
    };
    let hour = (ts_secs % 86_400) / 3_600;
    let time_of_day = match hour {
        5..=11 => "Morning",
        12..=16 => "Afternoon",
        17..=20 => "Evening",
        _ => "Night",
    };
    let game = match variant {
        Variant::Nlh => "Hold'em",
        Variant::Plo4 => "Omaha",
        Variant::Plo5 => "5-Card Omaha",
        Variant::Roe => "Mixed",
    };
    format!("{weekday} {time_of_day} {game}")
}

fn resolve_table_name(
    raw: Option<String>,
    variant: Variant,
    _small_blind: u64,
    _big_blind: u64,
    ts_secs: u64,
) -> String {
    if let Some(name) = raw.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        return name.to_owned();
    }
    format_readable_session_name(variant, ts_secs)
}

fn render_card_html(card_idx: u8, highlight: bool, mini: bool) -> String {
    let card = poker_eval::Card(card_idx);
    let rank_ch = card.rank().as_char();
    let rank = if rank_ch == 'T' {
        "10".to_owned()
    } else {
        rank_ch.to_string()
    };
    let (suit_glyph, suit_class) = match card.suit().as_char() {
        'h' => ("♥", "red"),
        'd' => ("♦", "red"),
        'c' => ("♣", "blk"),
        _ => ("♠", "blk"),
    };
    let hl = if highlight { " hl" } else { "" };
    let sz = if mini { " mini" } else { "" };
    format!(
        r#"<span class="pc {suit_class}{hl}{sz}"><span class="rk">{rank}</span><span class="st">{suit_glyph}</span></span>"#
    )
}

fn render_shared_hand_html(
    replay: &RedactedHandReplay,
    slug: &str,
    services: &crate::server::ServerServices,
) -> String {
    let data = build_hand_replay_json(replay, services);
    let variant_str = format_variant_wire(replay.variant);
    let escaped_slug = escape_html(slug);
    let winning_hand = data
        .get("winning_hand")
        .and_then(|v| v.as_str())
        .unwrap_or("Showdown");
    let winner_names: Vec<&str> = data
        .get("winner_names")
        .and_then(|v| v.as_array())
        .map(|arr| arr.iter().filter_map(|x| x.as_str()).collect())
        .unwrap_or_default();
    let winning_cards: std::collections::HashSet<u8> = data
        .get("winning_cards")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_u64().map(|n| n as u8))
                .collect()
        })
        .unwrap_or_default();
    let winning_cards_b: std::collections::HashSet<u8> = data
        .get("winning_cards_b")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_u64().map(|n| n as u8))
                .collect()
        })
        .unwrap_or_default();

    let winners_title = if winner_names.is_empty() {
        "Hand Complete".to_owned()
    } else {
        format!(
            "{} won {}",
            escape_html(&winner_names.join(" & ")),
            replay.total_pot
        )
    };
    let badge_class = if winning_hand.eq_ignore_ascii_case("Won without showdown") {
        "badge muted"
    } else {
        "badge"
    };

    let board_a_html: String = if replay.board_a.is_empty() {
        r#"<span class="empty-note">Ended preflop</span>"#.to_owned()
    } else {
        replay
            .board_a
            .iter()
            .map(|c| render_card_html(c.0, winning_cards.contains(&c.0), false))
            .collect()
    };
    let board_b_html: String = replay
        .board_b
        .as_ref()
        .map(|b| {
            let cards: String = b
                .iter()
                .map(|c| render_card_html(c.0, winning_cards_b.contains(&c.0), false))
                .collect();
            format!(r#"<div class="board-label">Board 2</div><div class="cards">{cards}</div>"#)
        })
        .unwrap_or_default();

    let mut players_html = String::new();
    for p in &replay.participants {
        let name = format_display_name_for_read(&p.display_name);
        let initial = name
            .chars()
            .next()
            .map(|c| c.to_ascii_uppercase().to_string())
            .unwrap_or_else(|| "?".to_owned());
        let cards_html: String = if p.hole_cards.iter().any(|c| c.is_some()) {
            p.hole_cards
                .iter()
                .map(|c| match c {
                    Some(card) => render_card_html(
                        card.0,
                        winning_cards.contains(&card.0) || winning_cards_b.contains(&card.0),
                        true,
                    ),
                    None => r#"<span class="pc back mini"></span>"#.to_owned(),
                })
                .collect()
        } else {
            r#"<span class="pc back mini"></span>"#.repeat(p.hole_cards.len().max(2))
        };
        let (delta_str, delta_cls) = if p.net_delta > 0 {
            (format!("+{}", p.net_delta), "pos")
        } else if p.net_delta < 0 {
            (format!("{}", p.net_delta), "neg")
        } else {
            ("0".to_owned(), "zero")
        };
        players_html.push_str(&format!(
            r#"<div class="prow"><div class="pleft"><span class="av">{initial}</span><div class="pmeta"><div class="pname">{pname}</div><div class="cards">{cards_html}</div></div></div><div class="delta {delta_cls}">{delta_str}</div></div>"#,
            initial = escape_html(&initial),
            pname = escape_html(&name),
        ));
    }

    let seat_names: std::collections::HashMap<u8, String> = replay
        .participants
        .iter()
        .map(|p| (p.seat, format_display_name_for_read(&p.display_name)))
        .collect();
    let timeline_arr = data
        .get("timeline")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let mut actions_html = String::new();
    let mut last_street = String::new();
    let mut step_count = 0usize;
    for ev in &timeline_arr {
        let street = ev
            .get("street")
            .and_then(|v| v.as_str())
            .unwrap_or("Preflop");
        let label = ev.get("label").and_then(|v| v.as_str()).unwrap_or("");
        if label.is_empty() {
            continue;
        }
        step_count += 1;
        if street != last_street {
            last_street = street.to_owned();
            actions_html.push_str(&format!(
                r#"<div class="st-hdr">{}</div>"#,
                escape_html(&street.to_ascii_uppercase())
            ));
        }
        let actor = ev
            .get("seat")
            .and_then(|v| v.as_u64())
            .and_then(|s| seat_names.get(&(s as u8)))
            .map(|s| escape_html(s))
            .unwrap_or_default();
        if actor.is_empty() {
            actions_html.push_str(&format!(
                r#"<div class="act"><span class="pill">{}</span></div>"#,
                escape_html(label)
            ));
        } else {
            actions_html.push_str(&format!(
                r#"<div class="act"><span class="aactor">{actor}</span><span class="pill">{}</span></div>"#,
                escape_html(label)
            ));
        }
    }

    let fairness_html = render_fairness_section_html(&data);
    let store_buttons_html = render_store_buttons_html();
    let og_title = format!(
        "Hand #{} ({} {}/{}) — Ace Kicker",
        replay.display_hand_number(),
        variant_str,
        replay.small_blind,
        replay.big_blind
    );
    let og_desc = format!(
        "{} • {}/{} • Pot {} • Watch this Play Chips hand replay in Ace Kicker (No Cash Value).",
        variant_str, replay.small_blind, replay.big_blind, replay.total_pot
    );

    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Hand #{hand_id} ({variant_str} {sb}/{bb}) — Ace Kicker</title>
<meta property="og:type" content="website" />
<meta property="og:title" content="{og_title_esc}" />
<meta property="og:description" content="{og_desc_esc}" />
<meta property="og:image" content="{OG_IMAGE_URL}" />
<style>
  * {{ box-sizing: border-box; }}
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background: radial-gradient(circle at top, #0f2920 0%, #071310 60%); color: #f3f8f5; margin: 0; padding: 18px; min-height: 100vh; display: flex; justify-content: center; align-items: flex-start; }}
  .wrap {{ width: 100%; max-width: 460px; display: flex; flex-direction: column; gap: 14px; }}
  .brand {{ text-align: center; font-size: 12px; letter-spacing: 0.12em; text-transform: uppercase; color: #9ab3a8; font-weight: 700; }}
  .brand span {{ color: #d9b25f; }}
  .hero {{ background: #0e211b; border: 1px solid #d9b25f55; border-radius: 20px; padding: 20px; box-shadow: 0 12px 32px rgba(0,0,0,0.4); }}
  .meta {{ color: #d9b25f; font-size: 12px; font-weight: 700; letter-spacing: 0.04em; margin-bottom: 6px; }}
  .winner {{ font-size: 22px; font-weight: 800; color: #f8e4a8; margin: 0 0 10px 0; }}
  .badge {{ display: inline-block; background: #1c4a38; color: #9ef0c2; border: 1px solid #358062; border-radius: 999px; font-size: 12px; font-weight: 700; padding: 4px 12px; margin-bottom: 16px; }}
  .badge.muted {{ background: #152b23; color: #a7beb4; border-color: #29463c; }}
  .board-label {{ font-size: 10px; text-transform: uppercase; letter-spacing: 0.1em; color: #9ab3a8; font-weight: 700; margin: 8px 0 6px 0; }}
  .cards {{ display: flex; gap: 6px; flex-wrap: wrap; align-items: center; }}
  .pc {{ width: 42px; height: 58px; background: #fff; border-radius: 7px; display: inline-flex; flex-direction: column; align-items: center; justify-content: center; font-weight: 800; box-shadow: 0 3px 8px rgba(0,0,0,0.35); border: 1.5px solid #d7dcd9; line-height: 1; }}
  .pc.mini {{ width: 28px; height: 38px; border-radius: 5px; }}
  .pc.hl {{ border-color: #d9b25f; box-shadow: 0 0 0 2px #d9b25f55, 0 4px 10px rgba(0,0,0,0.4); }}
  .pc.red {{ color: #c92a2a; }}
  .pc.blk {{ color: #16201c; }}
  .pc.back {{ background: linear-gradient(135deg, #1a3b5c 0%, #0f253b 100%); border-color: #365c80; }}
  .rk {{ font-size: 15px; }}
  .st {{ font-size: 16px; margin-top: 2px; }}
  .pc.mini .rk {{ font-size: 11px; }}
  .pc.mini .st {{ font-size: 11px; margin-top: 1px; }}
  .empty-note {{ font-size: 12px; color: #9ab3a8; }}
  .card {{ background: #0e211b; border: 1px solid #224136; border-radius: 16px; padding: 14px 16px; }}
  .prow {{ display: flex; justify-content: space-between; align-items: center; padding: 8px 0; border-bottom: 1px solid #18342a; }}
  .prow:last-child {{ border-bottom: none; }}
  .pleft {{ display: flex; align-items: center; gap: 10px; }}
  .av {{ width: 32px; height: 32px; border-radius: 50%; background: #193b2f; border: 1px solid #d9b25f66; color: #d9b25f; display: inline-flex; align-items: center; justify-content: center; font-weight: 800; font-size: 13px; }}
  .pmeta {{ display: flex; flex-direction: column; gap: 4px; }}
  .pname {{ font-size: 13px; font-weight: 700; color: #eef5f1; }}
  .delta {{ font-size: 14px; font-weight: 800; font-variant-numeric: tabular-nums; }}
  .delta.pos {{ color: #69db7c; }}
  .delta.neg {{ color: #ff8787; }}
  .delta.zero {{ color: #9ab3a8; }}
  details {{ background: #0e211b; border: 1px solid #224136; border-radius: 16px; padding: 12px 16px; }}
  summary {{ cursor: pointer; font-weight: 700; font-size: 13px; color: #d9b25f; list-style: none; display: flex; justify-content: space-between; align-items: center; }}
  summary::-webkit-details-marker {{ display: none; }}
  .st-hdr {{ font-size: 10px; letter-spacing: 0.1em; color: #9ab3a8; font-weight: 800; margin: 12px 0 6px 0; }}
  .act {{ display: flex; justify-content: space-between; align-items: center; padding: 4px 0; font-size: 12.5px; }}
  .aactor {{ color: #dce9e2; font-weight: 600; }}
  .pill {{ background: #163329; color: #f3f8f5; border: 1px solid #275243; border-radius: 999px; padding: 2px 9px; font-size: 11px; font-weight: 700; }}
  .btns {{ display: flex; flex-direction: column; gap: 8px; }}
  .btn {{ display: block; background: #d9b25f; color: #1b1405; font-weight: 800; text-decoration: none; padding: 14px 20px; border-radius: 12px; text-align: center; font-size: 14px; border: none; cursor: pointer; width: 100%; }}
  .btn.sec {{ background: #132b22; color: #d9b25f; border: 1px solid #d9b25f55; font-weight: 700; padding: 11px 20px; }}
  .store-row {{ display: grid; grid-template-columns: 1fr 1fr; gap: 8px; margin-top: 2px; }}
  .btn-store {{ display: block; background: #132b22; color: #f3f8f5; border: 1px solid #35806288; font-weight: 700; text-decoration: none; padding: 10px 10px; border-radius: 10px; text-align: center; font-size: 12px; }}
  .compliance {{ font-size: 11px; color: #7f9c90; text-align: center; margin: 2px 0 0; }}
  .fair-card {{ background: #0e211b; border: 1px solid #35806288; border-radius: 16px; padding: 14px 16px; display: flex; flex-direction: column; gap: 10px; }}
  .fair-card.warn {{ border-color: #ff6b6b88; }}
  .fair-hdr {{ display: flex; align-items: center; gap: 8px; font-size: 13.5px; font-weight: 800; color: #69db7c; }}
  .fair-card.warn .fair-hdr {{ color: #ff8787; }}
  .fair-sub {{ font-size: 12px; color: #9ab3a8; line-height: 1.4; }}
  .fair-list {{ list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 5px; font-size: 12px; color: #dce9e2; }}
  .fair-list li::before {{ content: "✓ "; color: #69db7c; font-weight: 800; }}
  .fair-card.warn .fair-list li.bad::before {{ content: "! "; color: #ff8787; }}
  .tech-details {{ background: #091712; border: 1px solid #224136; border-radius: 12px; padding: 10px 12px; }}
  .tech-details summary {{ font-size: 12px; color: #9ab3a8; }}
  .mono-lbl {{ font-size: 10px; letter-spacing: 0.06em; text-transform: uppercase; color: #9ab3a8; font-weight: 700; margin-top: 10px; }}
  .mono-val {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 11px; color: #d9b25f; word-break: break-all; margin-top: 2px; line-height: 1.35; }}
</style>
</head>
<body>
  <div class="wrap">
    <div class="brand"><span>Ace Kicker</span> • Hand Replay</div>
    <div class="hero">
      <div class="meta">{variant_str} • {sb}/{bb} • Pot {pot} • Hand #{hand_id}</div>
      <h1 class="winner">{winners_title}</h1>
      <div class="{badge_class}">{winning_hand_esc}</div>
      <div class="board-label">Board</div>
      <div class="cards">{board_a_html}</div>
      {board_b_html}
    </div>
    <div class="card">{players_html}</div>
    <details>
      <summary><span>Action by street ({step_count} steps)</span><span>▾</span></summary>
      {actions_html}
    </details>
    {fairness_html}
    <div class="btns">
      <a class="btn" href="clubpoker://h/{escaped_slug}">Open Hand Replay in Ace Kicker</a>
      <button class="btn sec" onclick="navigator.clipboard?.writeText(location.href);this.textContent='Link Copied!';">Copy Link</button>
      {store_buttons_html}
      <p class="compliance">18+ • Virtual Play Chips Only • No Cash Value</p>
    </div>
  </div>
</body>
</html>"#,
        hand_id = replay.display_hand_number(),
        sb = replay.small_blind,
        bb = replay.big_blind,
        pot = replay.total_pot,
        winning_hand_esc = escape_html(winning_hand),
        og_title_esc = escape_html(&og_title),
        og_desc_esc = escape_html(&og_desc),
    )
}

fn render_fairness_section_html(data: &serde_json::Value) -> String {
    let fairness = data.get("fairness").filter(|v| v.is_object());
    let seed = data.get("seed_ceremony").filter(|v| v.is_object());
    if fairness.is_none() && seed.is_none() {
        return String::new();
    }

    let hash = fairness
        .and_then(|f| f.get("hash"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty());
    let salt = fairness
        .and_then(|f| f.get("salt"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty());
    let preimage = fairness
        .and_then(|f| f.get("preimage"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty());
    let server_commit = seed
        .and_then(|s| s.get("server_commit"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty());
    let verification = seed.and_then(|s| s.get("verification"));
    let seed_verified = verification
        .and_then(|v| v.get("verified"))
        .and_then(|v| v.as_bool());
    let has_failed = seed_verified == Some(false);
    let has_revealed_runout = preimage.is_some();

    let (title, subtitle, card_cls) = if has_failed {
        (
            "Fairness Check Warning",
            "One or more verification checks did not pass for this hand.",
            "fair-card warn",
        )
    } else if has_revealed_runout || seed_verified == Some(true) {
        (
            "Fair Deal Verified ✓",
            "The dealt community cards matched the tamper-proof seal locked before betting.",
            "fair-card",
        )
    } else {
        (
            "Sealed Pre-Flop",
            "The upcoming board was sealed before betting. Unopened cards stay hidden to protect folded hands.",
            "fair-card",
        )
    };

    let mut bullets = String::new();
    if seed.is_some() {
        if has_failed {
            bullets.push_str(r#"<li class="bad">Shuffle verification needs attention</li>"#);
        } else {
            let count = seed
                .and_then(|s| s.get("contributions"))
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter(|c| c.get("verified").and_then(|v| v.as_bool()) == Some(true))
                        .count()
                })
                .unwrap_or(0);
            if count > 1 {
                bullets.push_str(&format!(
                    "<li>Deck cut by {count} players &amp; dealer</li>"
                ));
            } else {
                bullets.push_str("<li>Deck shuffle verified</li>");
            }
        }
    }
    if has_revealed_runout {
        bullets.push_str("<li>Flop, Turn &amp; River matched the pre-flop seal</li>");
    } else if hash.is_some() {
        bullets.push_str("<li>Board runout sealed before betting began</li>");
    }
    bullets.push_str("<li>Folded &amp; mucked hole cards stay private</li>");

    let mut tech = String::new();
    if let Some(h) = hash {
        tech.push_str(&format!(
            r#"<div class="mono-lbl">SHA-256 Hash</div><div class="mono-val">{}</div>"#,
            escape_html(h)
        ));
    }
    if let Some(s) = salt {
        tech.push_str(&format!(
            r#"<div class="mono-lbl">Salt (256-bit)</div><div class="mono-val">{}</div>"#,
            escape_html(s)
        ));
    }
    if let Some(p) = preimage {
        tech.push_str(&format!(
            r#"<div class="mono-lbl">Canonical Preimage</div><div class="mono-val">{}</div>"#,
            escape_html(p)
        ));
    }
    if let Some(sc) = server_commit {
        tech.push_str(&format!(
            r#"<div class="mono-lbl">Server Commit</div><div class="mono-val">{}</div>"#,
            escape_html(sc)
        ));
    }
    if let Some(contribs) = seed
        .and_then(|s| s.get("contributions"))
        .and_then(|v| v.as_array())
    {
        for c in contribs {
            let seat = c.get("seat").and_then(|v| v.as_u64()).unwrap_or(0) + 1;
            let commit = c
                .get("client_commit")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let ok = c.get("verified").and_then(|v| v.as_bool()) == Some(true);
            if !commit.is_empty() {
                let tag = if ok { "Verified" } else { "Excluded" };
                tech.push_str(&format!(
                    r#"<div class="mono-lbl">Seat {seat} Commit • {tag}</div><div class="mono-val">{}</div>"#,
                    escape_html(commit)
                ));
            }
        }
    }

    let open_attr = if has_failed { " open" } else { "" };
    format!(
        r#"<div class="{card_cls}">
      <div class="fair-hdr">🛡 {title}</div>
      <div class="fair-sub">{subtitle}</div>
      <ul class="fair-list">{bullets}</ul>
      <details class="tech-details"{open_attr}>
        <summary><span>Technical Details</span><span>▾</span></summary>
        {tech}
      </details>
    </div>"#
    )
}

fn canonical_web_origin(base_url: &str) -> String {
    let trimmed = base_url.trim().trim_end_matches('/');
    if trimmed.contains("://api.acekicker.app") {
        return "https://acekicker.app".to_owned();
    }
    if trimmed.contains("://staging-api.acekicker.app") {
        return "https://staging.acekicker.app".to_owned();
    }
    trimmed.to_owned()
}

async fn apple_app_site_association_handler() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "application/json")],
        serde_json::json!({
            "applinks": {
                "details": [
                    {
                        "appIDs": ["RNUYCRA6B6.com.shekhardokania.clubpoker"],
                        "components": [
                            { "/": "/h/*" },
                            { "/": "/t/*" },
                            { "/": "/join/*" },
                            { "/": "/tourney/*" },
                            { "/": "/game/*" }
                        ]
                    }
                ]
            }
        })
        .to_string(),
    )
}

async fn android_assetlinks_handler() -> impl IntoResponse {
    let mut fingerprints: Vec<String> = vec![
        // Upload keystore cert (Google Play Console / release)
        "43:17:8B:A2:DE:99:D1:9E:E2:42:81:E5:D6:F4:36:43:D3:67:BB:F2:98:D9:46:B3:51:F1:C2:63:2C:A7:07:89".to_owned(),
        // Local debug keystore cert
        "FE:5B:FB:E7:39:C0:AF:05:7B:DA:F6:20:51:30:D4:C1:CD:26:A4:65:CC:C8:45:01:ED:5D:D7:BE:77:C1:CE:DB".to_owned(),
    ];
    if let Ok(extra) = std::env::var("ANDROID_PLAY_SIGNING_SHA256") {
        for fp in extra.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let fp_owned = fp.to_owned();
            if !fingerprints.contains(&fp_owned) {
                fingerprints.push(fp_owned);
            }
        }
    }
    (
        [(header::CONTENT_TYPE, "application/json")],
        serde_json::json!([
            {
                "relation": ["delegate_permission/common.handle_all_urls"],
                "target": {
                    "namespace": "android_app",
                    "package_name": "com.shekhardokania.clubpoker",
                    "sha256_cert_fingerprints": fingerprints
                }
            }
        ])
        .to_string(),
    )
}

async fn public_share_handler(
    headers: HeaderMap,
    Path(slug): Path<String>,
    State(state): State<ApiState>,
) -> Result<Response, ApiError> {
    let services = state.handle.services();
    services.history_query.flush_pending().await;
    let replay = services
        .history_query
        .get_public_share_replay(&slug)
        .await?;
    let wants_html = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|a| a.contains("text/html"));
    if wants_html {
        let html = render_shared_hand_html(&replay, &slug, services);
        return Ok(Html(html).into_response());
    }
    Ok(Json(serde_json::json!({
        "hand_id": replay.hand_id.0,
        "hand_number": replay.display_hand_number(),
        "variant": format!("{:?}", replay.variant),
        "small_blind": replay.small_blind,
        "big_blind": replay.big_blind,
        "total_pot": replay.total_pot,
        "anonymized": replay.anonymized,
        "text_summary": replay.text_summary,
    }))
    .into_response())
}

async fn public_table_invite_landing_handler(
    headers: HeaderMap,
    Path(room_code): Path<String>,
    State(state): State<ApiState>,
) -> Result<Response, ApiError> {
    // SEC-17: Reject purely numeric table IDs on the unauthenticated invite landing to stop room_code enumeration.
    if room_code.trim().chars().all(|c| c.is_ascii_digit()) {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "not_found",
            "table not found",
        ));
    }
    if let Some(replay_resp) = maybe_fly_replay(&state, &headers, &room_code).await? {
        return Ok(replay_resp);
    }
    let tid = state
        .handle
        .resolve_table_id(&room_code)
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "not_found", "table not found"))?;
    let meta = state.handle.table_metadata(tid);
    let view = state.handle.project_table_view_async(tid, None).await.ok();
    let code = room_code.trim().to_ascii_uppercase();
    let table_name = meta
        .as_ref()
        .map(|m| m.table_name.clone())
        .unwrap_or_else(|| format!("Table #{}", tid.0));
    let escaped_name = escape_html(&table_name);
    let escaped_code = escape_html(&code);
    let subtitle = if let Some(v) = view {
        format!(
            "{} • {}/{}",
            format_variant_wire(v.config.variant),
            v.config.small_blind,
            v.config.big_blind
        )
    } else {
        "Private Poker Room".to_owned()
    };
    let escaped_subtitle = escape_html(&subtitle);
    let og_title = escape_html(&format!("Join {table_name} — Ace Kicker"));
    let og_desc = escape_html(&format!(
        "{subtitle} • Room Code {code} • Join this private Play Chips table in Ace Kicker (No Cash Value)."
    ));
    let store_buttons_html = render_store_buttons_html();
    let web_path = format!("t/{code}");
    let custom_scheme = format!("clubpoker://t/{code}");
    let smart_meta = render_smart_app_redirect_head_meta(&web_path);
    let smart_script =
        render_smart_app_redirect_script(&custom_scheme, &web_path, is_link_preview_crawler(&headers));
    let html = format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Join {escaped_name} — Ace Kicker</title>
{smart_meta}
<meta property="og:type" content="website" />
<meta property="og:title" content="{og_title}" />
<meta property="og:description" content="{og_desc}" />
<meta property="og:image" content="{OG_IMAGE_URL}" />
<style>
  * {{ box-sizing: border-box; }}
  body {{ font-family: -apple-system, BlinkMacSystemFont, sans-serif; background: radial-gradient(circle at top, #0f2920 0%, #071310 60%); color: #f3f8f5; display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; padding: 20px; }}
  .card {{ background: #0e211b; border: 1px solid #d9b25f55; border-radius: 20px; padding: 28px; max-width: 400px; width: 100%; text-align: center; box-shadow: 0 18px 40px rgba(0,0,0,0.45); }}
  .badge {{ display: inline-block; background: #d9b25f22; color: #d9b25f; border: 1px solid #d9b25f55; border-radius: 999px; font-size: 11px; font-weight: 700; letter-spacing: 0.06em; padding: 4px 12px; margin-bottom: 10px; }}
  .code {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 26px; letter-spacing: 3px; color: #d9b25f; background: #153128; padding: 12px 16px; border-radius: 12px; margin: 16px 0 10px; }}
  .btn {{ display: block; background: #d9b25f; color: #1b1405; font-weight: 800; text-decoration: none; padding: 14px 20px; border-radius: 12px; width: 100%; font-size: 15px; border: none; cursor: pointer; margin-top: 8px; }}
  .btn.sec {{ background: #132b22; color: #d9b25f; border: 1px solid #d9b25f55; font-weight: 700; padding: 11px 16px; font-size: 13.5px; margin-top: 0; }}
  .store-row {{ display: grid; grid-template-columns: 1fr 1fr; gap: 8px; margin-top: 12px; }}
  .btn-store {{ display: block; background: #132b22; color: #f3f8f5; border: 1px solid #35806288; font-weight: 700; text-decoration: none; padding: 10px 10px; border-radius: 10px; text-align: center; font-size: 12px; }}
  p {{ color: #9bb8ac; font-size: 14px; margin: 8px 0; }}
  .compliance {{ font-size: 11px; color: #7f9c90; margin-top: 14px; }}
</style>
</head>
<body>
  <div class="card">
    <div class="badge">PRIVATE TABLE INVITE</div>
    <h2>Join {escaped_name}</h2>
    <p>{escaped_subtitle}</p>
    <div class="code">{escaped_code}</div>
    <button type="button" class="btn sec" data-code="{escaped_code}" data-label="Copy Code" onclick="copyInviteCode(this)">Copy Code</button>
    <a id="open-app-btn" class="btn" href="clubpoker://t/{escaped_code}">Open in Ace Kicker</a>
    {store_buttons_html}
    <p class="compliance">18+ • Virtual Play Chips Only • No Cash Value</p>
  </div>
  {INVITE_COPY_SCRIPT}
  {smart_script}
</body>
</html>"#
    );
    Ok(Html(html).into_response())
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
    authorize_view_club_ledger(&state, club_id, claims.sub).await?;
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
    let role = if is_club_owner_or_manager(&state, club_id, claims.sub).await {
        LedgerRole::Owner
    } else {
        LedgerRole::Member
    };
    let actor = LedgerActor {
        user_id: poker_ledger::UserId(claims.sub.0),
        role,
    };
    let period = q.period_id.map(poker_ledger::PeriodId::new);
    let csv = exporter
        .export_club_period_csv_async(actor, poker_ledger::ClubId(club_id), period)
        .await
        .map_err(|e| {
            if matches!(e, poker_ledger::LedgerError::Unauthorized) {
                return ApiError::new(
                    StatusCode::FORBIDDEN,
                    "forbidden",
                    "You don't have permission to export this ledger.",
                );
            }
            tracing::error!(error = ?e, club_id, "failed to export club ledger csv");
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "ledger_error",
                "Unable to export ledger right now. Please try again.",
            )
        })?;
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
    authorize_view_club_ledger(&state, club_id, claims.sub).await?;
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
    let role = if is_club_owner_or_manager(&state, club_id, claims.sub).await {
        LedgerRole::Owner
    } else {
        LedgerRole::Member
    };
    let actor = LedgerActor {
        user_id: poker_ledger::UserId(claims.sub.0),
        role,
    };
    let period = q.period_id.map(poker_ledger::PeriodId::new);
    // SEC-11: Bound concurrent PNG renders on the 256 MB Fly VM.
    let _permit = tokio::time::timeout(
        PNG_EXPORT_ACQUIRE_TIMEOUT,
        Arc::clone(&state.png_export_semaphore).acquire_owned(),
    )
    .await
    .map_err(|_| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "export_busy",
            "Ledger image export is busy. Please retry in a moment.",
        )
    })?
    .map_err(|_| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "export_busy",
            "Ledger image export is temporarily unavailable.",
        )
    })?;
    let card = exporter
        .export_club_period_png_async(actor, poker_ledger::ClubId(club_id), period)
        .await
        .map_err(|e| {
            if matches!(e, poker_ledger::LedgerError::Unauthorized) {
                return ApiError::new(
                    StatusCode::FORBIDDEN,
                    "forbidden",
                    "You don't have permission to export this ledger.",
                );
            }
            tracing::error!(error = ?e, club_id, "failed to export club ledger png");
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "ledger_error",
                "Unable to export ledger right now. Please try again.",
            )
        })?;
    Ok(([(header::CONTENT_TYPE, "image/png")], card.png_bytes).into_response())
}

async fn list_club_ledger_cycles_handler(
    headers: HeaderMap,
    Path(club_id): Path<u64>,
    State(state): State<ApiState>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    authorize_view_club_ledger(&state, club_id, claims.sub).await?;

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
            .map_err(|e| {
                tracing::error!(error = %e, club_id, "failed to list club cycles");
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "ledger_error",
                    "Unable to load ledger right now. Please try again.",
                )
            })?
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
        .map_err(|e| {
            tracing::error!(error = %e, club_id, "failed to close ledger cycle");
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "ledger_error",
                "Unable to close cycle right now. Please try again.",
            )
        })?;

    if let Some(pg_club) = state.pg_club.clone() {
        let hub = Arc::clone(&state.notification_hub);
        let actor_id = claims.sub.0;
        tokio::spawn(async move {
            let club_name = pg_club
                .get_club_name(AuthClubId(club_id))
                .await
                .ok()
                .flatten()
                .unwrap_or_else(|| "Your Club".to_string());
            let members = pg_club
                .list_active_member_ids(AuthClubId(club_id))
                .await
                .unwrap_or_default();
            let recipients: Vec<u64> = members
                .into_iter()
                .map(|u| u.0)
                .filter(|&uid| uid != actor_id)
                .collect();
            hub.notify_users(
                recipients,
                "CLUB_LEDGER_CLOSED",
                Some(club_id),
                None,
                format!("Cycle summary ready • {club_name}"),
                format!("Ledger period #{archived_id} was closed. View your final Chips In/Out summary."),
                serde_json::json!({
                    "archived_period_id": archived_id,
                    "new_period_id": new_id,
                }),
            )
            .await;
        });
    }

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
    authorize_view_club_ledger(&state, club_id, claims.sub).await?;

    let period = q.period_id.map(poker_ledger::PeriodId::new);
    let tables = if let Some(pg_ledger) = &state.pg_ledger {
        pg_ledger
            .list_cycle_tables(poker_ledger::ClubId(club_id), period)
            .await
            .map_err(|e| {
                tracing::error!(error = %e, club_id, "failed to list cycle tables");
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "ledger_error",
                    "Unable to load ledger right now. Please try again.",
                )
            })?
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
struct LeaderboardQuery {
    window: Option<String>,
}

async fn get_club_leaderboard_handler(
    headers: HeaderMap,
    Path(club_id): Path<u64>,
    Query(q): Query<LeaderboardQuery>,
    State(state): State<ApiState>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    // SEC-15: Leaderboard aggregates Chips In/Out/Net Delta and must respect show_ledger_to_all RBAC.
    authorize_view_club_ledger(&state, club_id, claims.sub).await?;

    let window = poker_pg::LeaderboardWindow::from_query(q.window.as_deref()).ok_or_else(|| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_window",
            "window must be one of 24h, 7d, 30d, cycle, all_time",
        )
    })?;

    let summary = if let Some(pg_ledger) = &state.pg_ledger {
        pg_ledger
            .get_club_leaderboard(poker_ledger::ClubId(club_id), window, now_ms())
            .await
            .map_err(|e| {
                tracing::error!(error = ?e, club_id, "failed to load club leaderboard");
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "ledger_error",
                    "Unable to load leaderboard right now. Please try again.",
                )
            })?
    } else {
        poker_pg::ClubLeaderboardSummary {
            club_id,
            window,
            window_start_ms: window.bounds_ms(now_ms()).0,
            window_end_ms: now_ms(),
            total_hands: 0,
            entries: Vec::new(),
        }
    };

    let entries: Vec<serde_json::Value> = summary
        .entries
        .into_iter()
        .enumerate()
        .map(|(idx, row)| {
            let display_name =
                poker_auth::normalize_player_name_or_random(&row.raw_display_name, row.user_id);
            serde_json::json!({
                "rank": idx + 1,
                "user_id": row.user_id,
                "display_name": display_name,
                "avatar_id": row.avatar_id,
                "role": row.role,
                "net_delta": row.net_delta,
                "chips_in": row.chips_in,
                "chips_out": row.chips_out,
                "hands_played": row.hands_played,
                "sessions_count": row.sessions_count,
                "best_session_delta": row.best_session_delta,
            })
        })
        .collect();

    let hero_entry = entries
        .iter()
        .find(|e| e.get("user_id").and_then(|v| v.as_u64()) == Some(claims.sub.0))
        .cloned();

    Ok(Json(serde_json::json!({
        "club_id": summary.club_id,
        "window": summary.window.as_str(),
        "window_start_ms": summary.window_start_ms,
        "window_end_ms": summary.window_end_ms,
        "total_players": entries.len(),
        "total_hands": summary.total_hands,
        "hero_entry": hero_entry,
        "entries": entries,
    })))
}

#[derive(Serialize)]
struct GoogleProviderCapabilities {
    enabled: bool,
    client_id: Option<String>,
    ios_client_id: Option<String>,
    android_client_id: Option<String>,
    redirect_uri: Option<String>,
    scopes: [&'static str; 3],
}

#[derive(Serialize)]
struct AppleProviderCapabilities {
    enabled: bool,
    service_id: Option<String>,
    bundle_id: Option<String>,
    redirect_uri: Option<String>,
    scopes: [&'static str; 2],
}

#[derive(Serialize)]
struct FacebookProviderCapabilities {
    enabled: bool,
    app_id: Option<String>,
    redirect_uri: String,
    oauth_supported: bool,
    limited_login_supported: bool,
    scopes: [&'static str; 2],
}

#[derive(Serialize)]
struct PhoneProviderCapabilities {
    enabled: bool,
    otp_length: u8,
    resend_cooldown_secs: u64,
    allowed_country_codes: Vec<String>,
    india_dlt_enabled: bool,
    default_country_code: String,
}

#[derive(Serialize)]
struct AuthProvidersResponse {
    dev_login_enabled: bool,
    google: GoogleProviderCapabilities,
    apple: AppleProviderCapabilities,
    facebook: FacebookProviderCapabilities,
    phone: PhoneProviderCapabilities,
}

async fn auth_providers_handler(State(state): State<ApiState>) -> impl IntoResponse {
    let cfg = &state.config;
    let google_enabled = !cfg.effective_google_client_ids().is_empty();
    let apple_enabled = !cfg.effective_apple_client_ids().is_empty();
    let fb_enabled = cfg
        .facebook_app_id
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());
    let phone_enabled = state
        .remote_config
        .is_phone_auth_enabled(cfg, state.sms_provider.is_some())
        .await;

    Json(AuthProvidersResponse {
        dev_login_enabled: cfg.allow_dev_login,
        google: GoogleProviderCapabilities {
            enabled: google_enabled,
            client_id: cfg.primary_google_web_client_id(),
            ios_client_id: cfg.google_ios_client_id.clone(),
            android_client_id: cfg.google_android_client_id.clone(),
            redirect_uri: cfg.effective_google_redirect_uri(),
            scopes: ["openid", "email", "profile"],
        },
        apple: AppleProviderCapabilities {
            enabled: apple_enabled,
            service_id: cfg.apple_services_id.clone(),
            bundle_id: cfg.apple_bundle_id.clone(),
            redirect_uri: cfg.effective_apple_redirect_uri(),
            scopes: ["name", "email"],
        },
        facebook: FacebookProviderCapabilities {
            enabled: fb_enabled,
            app_id: cfg.facebook_app_id.clone(),
            redirect_uri: cfg.effective_facebook_redirect_uri(),
            oauth_supported: cfg.facebook_oauth_supported(),
            limited_login_supported: fb_enabled,
            scopes: ["public_profile", "email"],
        },
        phone: PhoneProviderCapabilities {
            enabled: phone_enabled,
            otp_length: 6,
            resend_cooldown_secs: 60,
            allowed_country_codes: cfg.phone_allowed_country_codes.clone(),
            india_dlt_enabled: cfg.india_dlt_config().is_some(),
            default_country_code: cfg.default_phone_country_code(),
        },
    })
}

#[derive(Debug, Clone, Serialize)]
struct AuthResponse {
    access_token: String,
    expires_at_secs: u64,
    refresh_token: String,
    refresh_expires_at_secs: u64,
    session_id: String,
    user_id: u64,
    display_name: String,
    age_verified_18_plus: bool,
    is_new_user: bool,
    avatar_id: Option<String>,
    provider: String,
}

#[allow(clippy::too_many_arguments)]
async fn complete_login_session(
    state: &ApiState,
    pg_auth: &PgAuthRepo,
    provider: &str,
    subject: &str,
    initial_display_name: &str,
    email: Option<&str>,
    email_verified: bool,
    is_private_relay: bool,
    auto_confirm_18_plus: bool,
    platform: &'static str,
) -> Result<Json<AuthResponse>, ApiError> {
    let now = now_secs();
    let (user_id, is_new_user) = pg_auth
        .upsert_social_binding(
            provider,
            subject,
            initial_display_name,
            email,
            email_verified,
            is_private_relay,
            Timestamp::from_secs(now),
        )
        .await?;

    finalize_login_session(
        state,
        pg_auth,
        user_id,
        is_new_user,
        provider,
        auto_confirm_18_plus,
        platform,
        now,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn finalize_login_session(
    state: &ApiState,
    pg_auth: &PgAuthRepo,
    user_id: AuthUserId,
    is_new_user: bool,
    provider: &str,
    auto_confirm_18_plus: bool,
    platform: &'static str,
    now: u64,
) -> Result<Json<AuthResponse>, ApiError> {
    let mut profile = pg_auth.get_user_auth_profile(user_id).await?;
    if profile.globally_suspended {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "account_suspended",
            "account globally suspended",
        ));
    }

    if auto_confirm_18_plus && !profile.age_verified_18_plus {
        pg_auth
            .confirm_age_18_plus(user_id, Timestamp::from_secs(now))
            .await?;
        profile.age_verified_18_plus = true;
    }

    // SEC-08: Do not re-grant starter Hosting Credits to recreated tombstoned identities.
    if !profile.identity_tombstoned {
        let _ = state
            .handle
            .services()
            .billing
            .grant_starter_credits(BillingUserId::from(user_id.0.to_string()), now)
            .await;
    }

    if let Some(ref av) = profile.avatar_id {
        if !av.is_empty() {
            if let Ok(mut map) = state.handle.services().avatars.write() {
                map.insert(UserId(user_id.0), av.clone());
            }
        }
    }

    let tokens = pg_auth
        .issue_session_tokens(
            user_id,
            profile.age_verified_18_plus,
            provider,
            Timestamp::from_secs(now),
        )
        .await?;

    if is_new_user {
        telemetry::record_funnel_event(telemetry::FunnelEvent::AuthRegister, platform);
    }

    Ok(Json(AuthResponse {
        access_token: tokens.access_token,
        expires_at_secs: tokens.expires_at.as_secs(),
        refresh_token: tokens.refresh_token,
        refresh_expires_at_secs: tokens.refresh_expires_at.as_secs(),
        session_id: tokens.session_id,
        user_id: user_id.0,
        display_name: profile.display_name,
        age_verified_18_plus: profile.age_verified_18_plus,
        is_new_user,
        avatar_id: profile.avatar_id,
        provider: provider.to_owned(),
    }))
}

fn format_display_name_for_read(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "Player".to_owned();
    }
    if trimmed == "Deleted User" || trimmed.starts_with("Player #") || trimmed.starts_with("Seat ")
    {
        return trimmed.to_owned();
    }
    poker_auth::normalize_player_name(trimmed).unwrap_or_else(|| "Player".to_owned())
}

fn resolve_display_name(candidates: &[Option<&str>], email: Option<&str>) -> String {
    for c in candidates {
        if let Some(normalized) = c.and_then(poker_auth::normalize_player_name) {
            return normalized;
        }
    }
    if let Some(normalized) = email
        .and_then(|e| e.split('@').next())
        .and_then(poker_auth::normalize_player_name)
    {
        return normalized;
    }
    let email_hash = email.unwrap_or("").bytes().fold(0u64, |acc, b| {
        acc.wrapping_mul(31).wrapping_add(u64::from(b))
    });
    poker_auth::random_poker_alias(now_secs() ^ email_hash)
}

#[derive(Deserialize)]
struct GoogleAuthRequest {
    #[serde(default)]
    id_token: Option<String>,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    code_verifier: Option<String>,
    #[serde(default)]
    redirect_uri: Option<String>,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    nonce: Option<String>,
    #[serde(default)]
    display_name: Option<String>,
}

async fn google_auth_handler(
    headers: HeaderMap,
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

    let id_token = body
        .id_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let code = body
        .code
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let oidc = if let Some(tok) = id_token {
        state
            .social_verifier
            .verify_oidc_id_token(OidcProvider::Google, tok, body.nonce.as_deref())
            .await?
    } else if let Some(auth_code) = code {
        state
            .social_verifier
            .exchange_oauth_code(
                OidcProvider::Google,
                OAuthCodeExchangeRequest {
                    code: auth_code,
                    code_verifier: body.code_verifier.as_deref(),
                    redirect_uri: body.redirect_uri.as_deref(),
                    client_id: body.client_id.as_deref(),
                    nonce: body.nonce.as_deref(),
                },
            )
            .await?
    } else {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "bad_request",
            "id_token or code is required",
        ));
    };

    let chosen_name = resolve_display_name(
        &[body.display_name.as_deref(), oidc.display_name.as_deref()],
        oidc.email.as_deref(),
    );

    complete_login_session(
        &state,
        pg_auth,
        "google",
        &oidc.subject,
        &chosen_name,
        oidc.email.as_deref(),
        oidc.email_verified,
        false,
        false,
        platform_from_headers(&headers),
    )
    .await
}

#[derive(Deserialize)]
struct AppleAuthRequest {
    #[serde(default)]
    id_token: Option<String>,
    #[serde(default, alias = "code")]
    authorization_code: Option<String>,
    #[serde(default)]
    code_verifier: Option<String>,
    #[serde(default)]
    redirect_uri: Option<String>,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    nonce: Option<String>,
    #[serde(default)]
    full_name: Option<String>,
    #[serde(default)]
    display_name: Option<String>,
}

async fn apple_auth_handler(
    headers: HeaderMap,
    State(state): State<ApiState>,
    Json(body): Json<AppleAuthRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let pg_auth = state.pg_auth.as_ref().ok_or_else(|| {
        ApiError::new(
            StatusCode::NOT_IMPLEMENTED,
            "not_configured",
            "PostgreSQL auth repository not configured",
        )
    })?;

    let id_token = body
        .id_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let auth_code = body
        .authorization_code
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let oidc = if let Some(tok) = id_token {
        state
            .social_verifier
            .verify_oidc_id_token(OidcProvider::Apple, tok, body.nonce.as_deref())
            .await?
    } else if let Some(code) = auth_code {
        state
            .social_verifier
            .exchange_oauth_code(
                OidcProvider::Apple,
                OAuthCodeExchangeRequest {
                    code,
                    code_verifier: body.code_verifier.as_deref(),
                    redirect_uri: body.redirect_uri.as_deref(),
                    client_id: body.client_id.as_deref(),
                    nonce: body.nonce.as_deref(),
                },
            )
            .await?
    } else {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "bad_request",
            "id_token or authorization_code is required",
        ));
    };

    let chosen_name = resolve_display_name(
        &[
            body.full_name.as_deref(),
            body.display_name.as_deref(),
            oidc.display_name.as_deref(),
        ],
        oidc.email.as_deref(),
    );

    complete_login_session(
        &state,
        pg_auth,
        "apple",
        &oidc.subject,
        &chosen_name,
        oidc.email.as_deref(),
        oidc.email_verified,
        oidc.is_private_relay,
        false,
        platform_from_headers(&headers),
    )
    .await
}

#[derive(Deserialize)]
struct FacebookAuthRequest {
    #[serde(default)]
    id_token: Option<String>,
    #[serde(default)]
    access_token: Option<String>,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    code_verifier: Option<String>,
    #[serde(default)]
    redirect_uri: Option<String>,
    #[serde(default)]
    nonce: Option<String>,
    #[serde(default)]
    display_name: Option<String>,
}

async fn facebook_auth_handler(
    headers: HeaderMap,
    State(state): State<ApiState>,
    Json(body): Json<FacebookAuthRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let pg_auth = state.pg_auth.as_ref().ok_or_else(|| {
        ApiError::new(
            StatusCode::NOT_IMPLEMENTED,
            "not_configured",
            "PostgreSQL auth repository not configured",
        )
    })?;

    let id_token = body
        .id_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let code = body
        .code
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let access_token = body
        .access_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let oidc = if let Some(tok) = id_token {
        state
            .social_verifier
            .verify_oidc_id_token(OidcProvider::Facebook, tok, body.nonce.as_deref())
            .await?
    } else if let Some(auth_code) = code {
        if !state.config.facebook_oauth_supported() {
            return Err(ApiError::new(
                StatusCode::NOT_IMPLEMENTED,
                "facebook_oauth_not_configured",
                "Facebook OAuth2 requires POKER_FACEBOOK_APP_ID and POKER_FACEBOOK_APP_SECRET",
            ));
        }
        state
            .social_verifier
            .exchange_oauth_code(
                OidcProvider::Facebook,
                OAuthCodeExchangeRequest {
                    code: auth_code,
                    code_verifier: body.code_verifier.as_deref(),
                    redirect_uri: body.redirect_uri.as_deref(),
                    client_id: None,
                    nonce: body.nonce.as_deref(),
                },
            )
            .await?
    } else if let Some(fb_tok) = access_token {
        if !state.config.facebook_oauth_supported() {
            return Err(ApiError::new(
                StatusCode::NOT_IMPLEMENTED,
                "facebook_oauth_not_configured",
                "Facebook Graph API verification requires POKER_FACEBOOK_APP_ID and POKER_FACEBOOK_APP_SECRET",
            ));
        }
        state
            .social_verifier
            .verify_facebook_access_token(fb_tok)
            .await?
    } else {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "bad_request",
            "id_token, code, or access_token is required",
        ));
    };

    let chosen_name = resolve_display_name(
        &[body.display_name.as_deref(), oidc.display_name.as_deref()],
        oidc.email.as_deref(),
    );

    complete_login_session(
        &state,
        pg_auth,
        "facebook",
        &oidc.subject,
        &chosen_name,
        oidc.email.as_deref(),
        oidc.email_verified,
        false,
        false,
        platform_from_headers(&headers),
    )
    .await
}

#[derive(Deserialize)]
struct RefreshAuthRequest {
    refresh_token: String,
}

async fn refresh_auth_handler(
    State(state): State<ApiState>,
    Json(body): Json<RefreshAuthRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let pg_auth = state.pg_auth.as_ref().ok_or_else(|| {
        ApiError::new(
            StatusCode::NOT_IMPLEMENTED,
            "not_configured",
            "PostgreSQL auth repository not configured",
        )
    })?;
    let outcome = pg_auth
        .refresh_session(&body.refresh_token, Timestamp::from_secs(now_secs()))
        .await?;

    Ok(Json(AuthResponse {
        access_token: outcome.tokens.access_token,
        expires_at_secs: outcome.tokens.expires_at.as_secs(),
        refresh_token: outcome.tokens.refresh_token,
        refresh_expires_at_secs: outcome.tokens.refresh_expires_at.as_secs(),
        session_id: outcome.tokens.session_id,
        user_id: outcome.user_id.0,
        display_name: outcome.display_name,
        age_verified_18_plus: outcome.age_verified_18_plus,
        is_new_user: false,
        avatar_id: outcome.avatar_id,
        provider: outcome.provider.unwrap_or_else(|| "session".to_owned()),
    }))
}

#[derive(Deserialize)]
struct LogoutAuthRequest {
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    all_sessions: bool,
}

async fn logout_auth_handler(
    headers: HeaderMap,
    State(state): State<ApiState>,
    Json(body): Json<LogoutAuthRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let pg_auth = state.pg_auth.as_ref().ok_or_else(|| {
        ApiError::new(
            StatusCode::NOT_IMPLEMENTED,
            "not_configured",
            "PostgreSQL auth repository not configured",
        )
    })?;

    let has_refresh = body
        .refresh_token
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());
    let bearer_res = authenticate_bearer(&headers, &state).await;
    let bearer_claims = if body.all_sessions || !has_refresh {
        Some(bearer_res?)
    } else {
        bearer_res.ok()
    };

    let revoked_sessions = pg_auth
        .logout_session(
            bearer_claims.as_ref(),
            body.refresh_token.as_deref(),
            body.all_sessions,
            Timestamp::from_secs(now_secs()),
        )
        .await?;

    Ok(Json(serde_json::json!({
        "logged_out": true,
        "revoked_sessions": revoked_sessions,
    })))
}

#[derive(Deserialize)]
struct AppleRevocationPayload {
    payload: String,
}

async fn apple_revocation_handler(
    State(state): State<ApiState>,
    Json(body): Json<AppleRevocationPayload>,
) -> Result<impl IntoResponse, ApiError> {
    let pg_auth = state.pg_auth.as_ref().ok_or_else(|| {
        ApiError::new(
            StatusCode::NOT_IMPLEMENTED,
            "not_configured",
            "PostgreSQL auth repository not configured",
        )
    })?;
    let event = state
        .social_verifier
        .verify_apple_revocation_jws(&body.payload)
        .await?;
    let user_id = pg_auth
        .handle_apple_revocation(&event, Timestamp::from_secs(now_secs()))
        .await?;

    Ok(Json(serde_json::json!({
        "status": "ok",
        "user_id": user_id.map(|u| u.0),
    })))
}

const ALLOWED_OAUTH_CALLBACK_KEYS: &[&str] = &[
    "code",
    "id_token",
    "state",
    "user",
    "scope",
    "error",
    "error_description",
    "error_reason",
];

fn build_oauth_relay_redirect(provider: &str, pairs: Vec<(String, String)>) -> Response {
    let mut query_parts = Vec::new();
    for (k, v) in pairs {
        if ALLOWED_OAUTH_CALLBACK_KEYS.contains(&k.as_str()) {
            query_parts.push(format!(
                "{}={}",
                percent_encode_oauth(&k),
                percent_encode_oauth(&v)
            ));
        }
    }
    let location = if query_parts.is_empty() {
        format!("clubpoker://auth/{provider}")
    } else {
        format!("clubpoker://auth/{provider}?{}", query_parts.join("&"))
    };
    let mut resp_headers = HeaderMap::new();
    if let Ok(val) = HeaderValue::from_str(&location) {
        resp_headers.insert(header::LOCATION, val);
    }
    (StatusCode::SEE_OTHER, resp_headers, "").into_response()
}

fn percent_encode_oauth(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

fn parse_urlencoded_pairs(raw: &str) -> Vec<(String, String)> {
    raw.split('&')
        .filter(|s| !s.is_empty())
        .map(|pair| {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            (percent_decode_oauth(k), percent_decode_oauth(v))
        })
        .collect()
}

fn percent_decode_oauth(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
            out.push(bytes[i]);
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).to_string()
}

async fn google_callback_get_handler(
    Query(pairs): Query<Vec<(String, String)>>,
) -> impl IntoResponse {
    build_oauth_relay_redirect("google", pairs)
}

async fn apple_callback_get_handler(
    Query(pairs): Query<Vec<(String, String)>>,
) -> impl IntoResponse {
    build_oauth_relay_redirect("apple", pairs)
}

async fn apple_callback_post_handler(body: Bytes) -> impl IntoResponse {
    let raw = String::from_utf8_lossy(&body);
    let pairs = parse_urlencoded_pairs(&raw);
    build_oauth_relay_redirect("apple", pairs)
}

async fn facebook_callback_get_handler(
    Query(pairs): Query<Vec<(String, String)>>,
) -> impl IntoResponse {
    build_oauth_relay_redirect("facebook", pairs)
}

#[derive(Deserialize)]
struct PhoneOtpRequestBody {
    phone: String,
}

#[derive(Serialize)]
struct PhoneOtpDispatchResponse {
    sent: bool,
    phone_masked: String,
    expires_in_secs: u64,
    resend_cooldown_secs: u64,
}

#[derive(Deserialize)]
struct PhoneOtpVerifyBody {
    phone: String,
    code: String,
    #[serde(default)]
    display_name: Option<String>,
}

#[derive(Deserialize)]
struct PhoneOtpLinkBody {
    phone: String,
    code: String,
}

#[derive(Serialize)]
struct PhoneLinkResponse {
    linked: bool,
    user_id: u64,
    phone_masked: String,
}

async fn require_phone_sms_provider(
    state: &ApiState,
) -> Result<&Arc<dyn SmsProviderPort>, ApiError> {
    let enabled = state
        .remote_config
        .is_phone_auth_enabled(&state.config, state.sms_provider.is_some())
        .await;
    if !enabled {
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "phone_auth_not_configured",
            "Phone number sign-in is not currently available.",
        ));
    }
    state.sms_provider.as_ref().ok_or_else(|| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "phone_auth_not_configured",
            "Phone number sign-in is not currently available.",
        )
    })
}

fn validate_phone_region_and_dlt(
    config: &ServerConfig,
    raw_phone: &str,
) -> Result<(String, Option<poker_auth::DltConfig>), ApiError> {
    let e164 = validate_e164_phone(raw_phone)?;
    if !config.phone_allowed_country_codes.is_empty() {
        let cc = extract_calling_code(&e164);
        let allowed = cc.is_some_and(|code| {
            config
                .phone_allowed_country_codes
                .iter()
                .any(|allowed_cc| allowed_cc == code)
        });
        if !allowed {
            return Err(ApiError::from(AuthError::PhoneRegionUnsupported(
                "SMS verification is not currently available for this region.".to_owned(),
            )));
        }
    }
    let dlt = if is_india_phone(&e164) {
        let cfg = config.india_dlt_config().ok_or_else(|| {
            ApiError::from(AuthError::DltConfigurationMissing(
                "Indian +91 SMS DLT credentials are not configured".to_owned(),
            ))
        })?;
        Some(cfg)
    } else {
        None
    };
    Ok((e164, dlt))
}

async fn phone_auth_request_handler(
    client_ip: Option<Extension<ClientIp>>,
    State(state): State<ApiState>,
    Json(body): Json<PhoneOtpRequestBody>,
) -> Result<impl IntoResponse, ApiError> {
    let sms_provider = require_phone_sms_provider(&state).await?;
    let (e164, dlt_cfg) = match validate_phone_region_and_dlt(&state.config, &body.phone) {
        Ok(pair) => pair,
        Err(err) => {
            telemetry::inc_phone_otp_request("invalid");
            return Err(err);
        }
    };

    let pg_auth = state.pg_auth.as_ref().ok_or_else(|| {
        ApiError::new(
            StatusCode::NOT_IMPLEMENTED,
            "not_configured",
            "PostgreSQL auth repository not configured",
        )
    })?;

    let ip = client_ip
        .map(|Extension(ClientIp(addr))| addr)
        .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
    let ip_prefix = normalize_ip_prefix(ip).to_string();
    let now = Timestamp::from_secs(now_secs());

    let issued = match pg_auth
        .issue_phone_otp_challenge(&e164, &ip_prefix, now)
        .await
    {
        Ok(ch) => ch,
        Err(err) => {
            match &err {
                AuthError::OtpRateLimited { .. } | AuthError::OtpLockedOut { .. } => {
                    telemetry::inc_phone_otp_request("rate_limited");
                }
                AuthError::InvalidPhoneNumber(_)
                | AuthError::PhoneRegionUnsupported(_)
                | AuthError::DltConfigurationMissing(_) => {
                    telemetry::inc_phone_otp_request("invalid");
                }
                _ => {
                    telemetry::inc_phone_otp_request("failed");
                }
            }
            return Err(err.into());
        }
    };

    if let Err(sms_err) = sms_provider
        .send_otp(&e164, &issued.code, dlt_cfg.as_ref())
        .await
    {
        if let Err(rb_err) = pg_auth
            .rollback_phone_otp_challenge(
                &e164,
                &ip_prefix,
                &issued.challenge_id,
                issued.created_at,
                Timestamp::from_secs(now_secs()),
            )
            .await
        {
            tracing::warn!(error = ?rb_err, "failed to rollback phone OTP challenge after SMS failure");
        }
        telemetry::inc_phone_otp_request("failed");
        return Err(sms_err.into());
    }

    telemetry::inc_phone_otp_request("sent");
    Ok(Json(PhoneOtpDispatchResponse {
        sent: true,
        phone_masked: mask_phone_e164(&e164),
        expires_in_secs: issued.expires_at.as_secs().saturating_sub(issued.created_at.as_secs()),
        resend_cooldown_secs: 60,
    }))
}

async fn phone_auth_verify_handler(
    headers: HeaderMap,
    client_ip: Option<Extension<ClientIp>>,
    State(state): State<ApiState>,
    Json(body): Json<PhoneOtpVerifyBody>,
) -> Result<impl IntoResponse, ApiError> {
    let _sms_provider = require_phone_sms_provider(&state).await?;
    let e164 = validate_e164_phone(&body.phone)?;
    let pg_auth = state.pg_auth.as_ref().ok_or_else(|| {
        ApiError::new(
            StatusCode::NOT_IMPLEMENTED,
            "not_configured",
            "PostgreSQL auth repository not configured",
        )
    })?;

    let code = body.code.trim();
    if code.is_empty() {
        telemetry::inc_phone_otp_verify("invalid_code");
        return Err(AuthError::InvalidOtpCode.into());
    }

    let ip = client_ip
        .map(|Extension(ClientIp(addr))| addr)
        .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
    let ip_prefix = normalize_ip_prefix(ip).to_string();
    let now = now_secs();

    if let Err(err) = pg_auth
        .verify_and_consume_phone_otp(&e164, &ip_prefix, code, Timestamp::from_secs(now))
        .await
    {
        match &err {
            AuthError::OtpChallengeExpired => telemetry::inc_phone_otp_verify("expired"),
            AuthError::OtpLockedOut { .. } => telemetry::inc_phone_otp_verify("locked_out"),
            _ => telemetry::inc_phone_otp_verify("invalid_code"),
        }
        return Err(err.into());
    }
    telemetry::inc_phone_otp_verify("success");

    let chosen_name = body
        .display_name
        .as_deref()
        .and_then(poker_auth::normalize_player_name)
        .unwrap_or_else(|| {
            let mut rand_bytes = [0u8; 8];
            poker_auth::crypto::fill_random_bytes(&mut rand_bytes);
            let alias_seed = u64::from_le_bytes(rand_bytes) ^ now;
            poker_auth::random_poker_alias(alias_seed)
        });

    let dlt_cfg = if is_india_phone(&e164) {
        state.config.india_dlt_config()
    } else {
        None
    };

    let (user_id, is_new_user) = pg_auth
        .upsert_user_binding(
            "phone_e164",
            &e164,
            &chosen_name,
            dlt_cfg.as_ref().map(|d| d.entity_id.as_str()),
            dlt_cfg.as_ref().map(|d| d.otp_template_id.as_str()),
            Timestamp::from_secs(now),
        )
        .await?;

    finalize_login_session(
        &state,
        pg_auth,
        user_id,
        is_new_user,
        "phone_e164",
        false,
        platform_from_headers(&headers),
        now,
    )
    .await
}

async fn phone_auth_link_handler(
    headers: HeaderMap,
    client_ip: Option<Extension<ClientIp>>,
    State(state): State<ApiState>,
    Json(body): Json<PhoneOtpLinkBody>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    let _sms_provider = require_phone_sms_provider(&state).await?;
    let e164 = validate_e164_phone(&body.phone)?;
    let pg_auth = state.pg_auth.as_ref().ok_or_else(|| {
        ApiError::new(
            StatusCode::NOT_IMPLEMENTED,
            "not_configured",
            "PostgreSQL auth repository not configured",
        )
    })?;

    let code = body.code.trim();
    if code.is_empty() {
        telemetry::inc_phone_otp_verify("invalid_code");
        return Err(AuthError::InvalidOtpCode.into());
    }

    let ip = client_ip
        .map(|Extension(ClientIp(addr))| addr)
        .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
    let ip_prefix = normalize_ip_prefix(ip).to_string();
    let now = now_secs();

    if let Err(err) = pg_auth
        .verify_and_consume_phone_otp(&e164, &ip_prefix, code, Timestamp::from_secs(now))
        .await
    {
        match &err {
            AuthError::OtpChallengeExpired => telemetry::inc_phone_otp_verify("expired"),
            AuthError::OtpLockedOut { .. } => telemetry::inc_phone_otp_verify("locked_out"),
            _ => telemetry::inc_phone_otp_verify("invalid_code"),
        }
        return Err(err.into());
    }
    telemetry::inc_phone_otp_verify("success");

    let dlt_cfg = if is_india_phone(&e164) {
        state.config.india_dlt_config()
    } else {
        None
    };

    pg_auth
        .link_phone_binding(
            claims.sub,
            &e164,
            dlt_cfg.as_ref().map(|d| d.entity_id.as_str()),
            dlt_cfg.as_ref().map(|d| d.otp_template_id.as_str()),
            Timestamp::from_secs(now),
        )
        .await?;

    Ok(Json(PhoneLinkResponse {
        linked: true,
        user_id: claims.sub.0,
        phone_masked: mask_phone_e164(&e164),
    }))
}

#[derive(Deserialize)]
struct DevAuthRequest {
    display_name: String,
}

async fn dev_auth_handler(
    headers: HeaderMap,
    State(state): State<ApiState>,
    Json(body): Json<DevAuthRequest>,
) -> Result<impl IntoResponse, ApiError> {
    if !state.config.allow_dev_login {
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
    complete_login_session(
        &state,
        pg_auth,
        "dev",
        &subject,
        name,
        None,
        false,
        false,
        true,
        platform_from_headers(&headers),
    )
    .await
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

#[derive(Deserialize)]
struct UpdateProfileRequest {
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    avatar_id: Option<String>,
    #[serde(default)]
    update_avatar: Option<bool>,
}

#[derive(Deserialize)]
struct DisplayNameCheckQuery {
    #[serde(default)]
    name: String,
}

async fn get_my_profile_handler(
    headers: HeaderMap,
    State(state): State<ApiState>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    let avatar_cached = state
        .handle
        .services()
        .avatars
        .read()
        .ok()
        .and_then(|map| map.get(&UserId(claims.sub.0)).cloned());
    if let Some(pg_auth) = state.pg_auth.as_ref() {
        let meta = pg_auth.get_user_profile_meta_pg(claims.sub).await?;
        let phone_masked = pg_auth.get_linked_phone_masked(claims.sub).await?;
        Ok(Json(serde_json::json!({
            "user_id": claims.sub.0,
            "display_name": meta.display_name,
            "age_verified_18_plus": meta.age_verified_18_plus,
            "avatar_id": meta.avatar_id,
            "free_rename_available": meta.free_rename_available,
            "rename_cooldown_remaining_secs": meta.rename_cooldown_remaining_secs,
            "next_rename_available_at_secs": meta.next_rename_available_at_secs,
            "phone_masked": phone_masked,
        })))
    } else if let Ok(meta) = state
        .handle
        .services()
        .auth
        .get_user_profile_meta(claims.sub)
        .await
    {
        Ok(Json(serde_json::json!({
            "user_id": claims.sub.0,
            "display_name": meta.display_name,
            "age_verified_18_plus": meta.age_verified_18_plus,
            "avatar_id": avatar_cached,
            "free_rename_available": meta.free_rename_available,
            "rename_cooldown_remaining_secs": meta.rename_cooldown_remaining_secs,
            "next_rename_available_at_secs": meta.next_rename_available_at_secs,
            "phone_masked": serde_json::Value::Null,
        })))
    } else {
        Ok(Json(serde_json::json!({
            "user_id": claims.sub.0,
            "display_name": format!("Player #{}", claims.sub.0),
            "age_verified_18_plus": claims.age_verified_18_plus,
            "avatar_id": avatar_cached,
            "free_rename_available": false,
            "rename_cooldown_remaining_secs": 0,
            "next_rename_available_at_secs": serde_json::Value::Null,
            "phone_masked": serde_json::Value::Null,
        })))
    }
}

async fn check_display_name_handler(
    headers: HeaderMap,
    Query(query): Query<DisplayNameCheckQuery>,
    State(state): State<ApiState>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    if !state.name_check_limiter.allow(claims.sub.0) {
        telemetry::inc_rate_limit_rejected("display_name_check");
        return Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "Too many name checks. Please pause a moment and try again.",
        ));
    }
    let result = if let Some(pg_auth) = state.pg_auth.as_ref() {
        pg_auth
            .check_display_name_availability_pg(claims.sub, &query.name)
            .await?
    } else {
        state
            .handle
            .services()
            .auth
            .check_display_name_availability(claims.sub, &query.name)
            .await?
    };
    Ok(Json(serde_json::json!({
        "available": result.available,
        "normalized": result.normalized,
        "reason": result.reason,
        "suggestions": result.suggestions,
    })))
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

async fn delete_my_account_handler(
    headers: HeaderMap,
    State(state): State<ApiState>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    let revoked_sessions = if let Some(pg_auth) = state.pg_auth.as_ref() {
        pg_auth
            .delete_user_account(
                claims.sub,
                Some(claims.session_id.as_str()),
                Timestamp::from_secs(now_secs()),
            )
            .await?
    } else {
        0
    };

    // Immediately stand the user up (or defer stand-up at end of current hand) from all active tables
    // so a deleted account is never dealt another hand.
    state
        .handle
        .kick_user_from_all_tables(UserId(claims.sub.0))
        .await;

    if let Ok(mut map) = state.handle.services().avatars.write() {
        map.remove(&UserId(claims.sub.0));
    }

    tracing::info!(
        user_id = claims.sub.0,
        revoked_sessions,
        "Account deleted via DELETE /v1/users/me"
    );

    Ok(Json(serde_json::json!({
        "deleted": true,
        "user_id": claims.sub.0,
        "revoked_sessions": revoked_sessions,
    })))
}

async fn update_my_profile_handler(
    headers: HeaderMap,
    State(state): State<ApiState>,
    Json(body): Json<UpdateProfileRequest>,
) -> Result<Response, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;

    let validated_name = match body.display_name.as_deref() {
        Some(raw) => {
            if raw.chars().any(char::is_control) {
                return Err(ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_display_name",
                    "Display name contains invalid control characters.",
                ));
            }
            let Some(normalized) = poker_auth::normalize_player_name(raw) else {
                return Err(ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_display_name",
                    format!(
                        "Display name must be {} to {} letters or numbers.",
                        poker_auth::MIN_PLAYER_NAME_LEN,
                        poker_auth::MAX_PLAYER_NAME_LEN
                    ),
                ));
            };
            if !(poker_auth::MIN_PLAYER_NAME_LEN..=poker_auth::MAX_PLAYER_NAME_LEN)
                .contains(&normalized.chars().count())
            {
                return Err(ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_display_name",
                    format!(
                        "Display name must be {} to {} letters or numbers.",
                        poker_auth::MIN_PLAYER_NAME_LEN,
                        poker_auth::MAX_PLAYER_NAME_LEN
                    ),
                ));
            }
            if state
                .handle
                .services()
                .moderation
                .contains_profanity(&normalized)
            {
                return Err(ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_display_name",
                    "Display name contains disallowed words.",
                ));
            }
            Some(normalized)
        }
        None => None,
    };

    let should_update_avatar = body.update_avatar.unwrap_or(body.avatar_id.is_some());
    let normalized_avatar = body
        .avatar_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);

    if should_update_avatar {
        if let Some(ref id) = normalized_avatar {
            if !ALLOWED_AVATAR_IDS.contains(&id.as_str()) {
                return Err(ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_avatar_id",
                    format!("Unsupported avatar_id '{id}'"),
                ));
            }
        }
    }

    // Block canonical renames while seated at any active table (avatar-only updates and
    // casing/spacing tweaks of the user's own canonical name stay permitted).
    if let Some(ref candidate) = validated_name {
        let current_name = if let Some(pg_auth) = state.pg_auth.as_ref() {
            pg_auth
                .get_user_profile_meta_pg(claims.sub)
                .await
                .map(|m| m.display_name)
                .ok()
        } else {
            state.handle.services().auth.get_display_name(claims.sub).await
        };
        let canonical_changed = current_name.as_deref().is_none_or(|prev| {
            poker_auth::canonical_player_name_key(prev)
                != poker_auth::canonical_player_name_key(candidate)
        });
        if canonical_changed {
            let active_tables = state.handle.list_active_tables();
            for meta in active_tables {
                if let Ok(view) = state
                    .handle
                    .project_table_view_async(meta.table_id, None)
                    .await
                {
                    if view
                        .seats
                        .iter()
                        .flatten()
                        .any(|seat| seat.player_id == UserId(claims.sub.0))
                    {
                        return Ok((
                            StatusCode::CONFLICT,
                            Json(serde_json::json!({
                                "code": "seated_at_active_table",
                                "error": "Stand up from your active table before changing your player name.",
                                "message": "Stand up from your active table before changing your player name.",
                            })),
                        )
                            .into_response());
                    }
                }
            }
        }
    }

    let profile_res: Result<poker_auth::UserProfileMeta, AuthError> =
        if let Some(pg_auth) = state.pg_auth.as_ref() {
            pg_auth
                .update_user_profile(
                    claims.sub,
                    validated_name.as_deref(),
                    should_update_avatar,
                    normalized_avatar.as_deref(),
                )
                .await
        } else {
            let avatar_out = if should_update_avatar {
                normalized_avatar.clone()
            } else {
                state
                    .handle
                    .services()
                    .avatars
                    .read()
                    .ok()
                    .and_then(|map| map.get(&UserId(claims.sub.0)).cloned())
            };
            match validated_name.as_deref() {
                Some(new_name) => state
                    .handle
                    .services()
                    .auth
                    .update_user_display_name(claims.sub, new_name)
                    .await
                    .map(|mut m| {
                        m.avatar_id = avatar_out;
                        m
                    }),
                None => state
                    .handle
                    .services()
                    .auth
                    .get_user_profile_meta(claims.sub)
                    .await
                    .map(|mut m| {
                        m.avatar_id = avatar_out;
                        m
                    }),
            }
        };

    let meta = match profile_res {
        Ok(m) => m,
        Err(AuthError::DisplayNameTaken { suggestions }) => {
            return Ok((
                StatusCode::CONFLICT,
                Json(serde_json::json!({
                    "code": "display_name_taken",
                    "error": "That player name is already taken.",
                    "message": "That player name is already taken.",
                    "suggestions": suggestions,
                })),
            )
                .into_response());
        }
        Err(AuthError::DisplayNameReserved {
            reason,
            suggestions,
        }) => {
            return Ok((
                StatusCode::CONFLICT,
                Json(serde_json::json!({
                    "code": "display_name_reserved",
                    "error": reason,
                    "message": reason,
                    "suggestions": suggestions,
                })),
            )
                .into_response());
        }
        Err(AuthError::DisplayNameCooldown {
            retry_after_secs,
            next_allowed_at_secs,
        }) => {
            let days = retry_after_secs.div_ceil(86_400).max(1);
            return Ok((
                StatusCode::CONFLICT,
                Json(serde_json::json!({
                    "code": "display_name_cooldown",
                    "error": "You can change your player name once every 30 days.",
                    "message": format!("You can change your player name again in {days} day(s)."),
                    "retry_after_secs": retry_after_secs,
                    "next_allowed_at_secs": next_allowed_at_secs,
                })),
            )
                .into_response());
        }
        Err(other) => return Err(other.into()),
    };

    if should_update_avatar {
        if let Ok(mut map) = state.handle.services().avatars.write() {
            match meta.avatar_id {
                Some(ref id) => {
                    map.insert(UserId(claims.sub.0), id.clone());
                }
                None => {
                    map.remove(&UserId(claims.sub.0));
                }
            }
        }
    }

    if validated_name.is_some() {
        state
            .handle
            .update_player_display_name(UserId(claims.sub.0), meta.display_name.clone());
    } else {
        state.handle.refresh_all_table_snapshots();
    }

    Ok(Json(serde_json::json!({
        "user_id": claims.sub.0,
        "display_name": meta.display_name,
        "avatar_id": meta.avatar_id,
        "free_rename_available": meta.free_rename_available,
        "rename_cooldown_remaining_secs": meta.rename_cooldown_remaining_secs,
        "next_rename_available_at_secs": meta.next_rename_available_at_secs,
    }))
    .into_response())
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

#[derive(Deserialize)]
struct BlockUserPayload {
    target_user_id: u64,
}

#[derive(Deserialize)]
struct SubmitAbuseReportPayload {
    target_user_id: u64,
    table_id: Option<u64>,
    #[serde(default = "default_report_category")]
    category: String,
    #[serde(default)]
    details: String,
}

fn default_report_category() -> String {
    "abusive_chat".to_owned()
}

async fn list_blocked_users_handler(
    headers: HeaderMap,
    State(state): State<ApiState>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    let blocked_user_ids = if let Some(pg_auth) = state.pg_auth.as_ref() {
        pg_auth.list_blocked_users(claims.sub).await?
    } else {
        Vec::new()
    };
    Ok(Json(serde_json::json!({
        "blocked_user_ids": blocked_user_ids,
    })))
}

async fn block_user_handler(
    headers: HeaderMap,
    State(state): State<ApiState>,
    Json(body): Json<BlockUserPayload>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    if body.target_user_id == claims.sub.0 {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_moderation_action",
            "You cannot block yourself.",
        ));
    }
    if let Some(pg_auth) = state.pg_auth.as_ref() {
        pg_auth
            .block_user(
                claims.sub,
                poker_auth::UserId(body.target_user_id),
                Timestamp::from_secs(now_secs()),
            )
            .await?;
    }
    Ok(Json(serde_json::json!({
        "blocked": true,
        "blocked_user_id": body.target_user_id,
    })))
}

async fn unblock_user_handler(
    headers: HeaderMap,
    Path(target_user_id): Path<u64>,
    State(state): State<ApiState>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    if let Some(pg_auth) = state.pg_auth.as_ref() {
        pg_auth
            .unblock_user(claims.sub, poker_auth::UserId(target_user_id))
            .await?;
    }
    Ok(Json(serde_json::json!({
        "unblocked": true,
        "blocked_user_id": target_user_id,
    })))
}

async fn submit_abuse_report_handler(
    headers: HeaderMap,
    State(state): State<ApiState>,
    Json(body): Json<SubmitAbuseReportPayload>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    if body.target_user_id == claims.sub.0 {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_moderation_action",
            "You cannot report yourself.",
        ));
    }
    let category = body.category.trim();
    let clean_category = if category.is_empty() {
        "abusive_chat"
    } else {
        category
    };
    let clean_details = body.details.trim().chars().take(500).collect::<String>();
    let report_id = if let Some(pg_auth) = state.pg_auth.as_ref() {
        pg_auth
            .submit_abuse_report(
                claims.sub,
                poker_auth::UserId(body.target_user_id),
                body.table_id,
                clean_category,
                &clean_details,
                Timestamp::from_secs(now_secs()),
            )
            .await?
    } else {
        0
    };
    tracing::info!(
        reporter = claims.sub.0,
        target = body.target_user_id,
        table_id = ?body.table_id,
        category = clean_category,
        report_id,
        "Abuse report submitted"
    );
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({
            "report_id": report_id,
            "status": "Open",
        })),
    ))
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
    #[serde(default)]
    owner_nickname: Option<String>,
    #[serde(default)]
    allow_members_to_host: Option<bool>,
    #[serde(default)]
    show_ledger_to_all: Option<bool>,
    #[serde(default)]
    show_members_to_all: Option<bool>,
    #[serde(default)]
    auto_approve_join_requests: Option<bool>,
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
    if state
        .handle
        .services()
        .moderation
        .contains_profanity(trimmed_name)
    {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "moderation_rejected",
            "Club name contains disallowed words.",
        ));
    }
    let global_owner_name = if let Some(pg_auth) = &state.pg_auth {
        pg_auth
            .get_user_profile(claims.sub)
            .await
            .ok()
            .and_then(|(n, _)| poker_auth::normalize_player_name(&n))
    } else {
        state
            .handle
            .services()
            .auth
            .get_display_name(claims.sub)
            .await
            .as_deref()
            .and_then(poker_auth::normalize_player_name)
    }
    .or_else(|| {
        body.owner_nickname
            .as_deref()
            .and_then(poker_auth::normalize_player_name)
    })
    .unwrap_or_else(|| poker_auth::random_poker_alias(claims.sub.0 ^ now_secs()));
    pg_club
        .create_club(
            AuthClubId(body.club_id),
            claims.sub,
            trimmed_name,
            &global_owner_name,
            Timestamp::from_secs(now_secs()),
            Some(poker_pg::UpdateClubSettingsPatch {
                allow_members_to_host: body.allow_members_to_host,
                show_ledger_to_all: body.show_ledger_to_all,
                show_members_to_all: body.show_members_to_all,
                auto_approve_join_requests: body.auto_approve_join_requests,
                ..Default::default()
            }),
        )
        .await?;
    telemetry::record_funnel_event(
        telemetry::FunnelEvent::ClubCreated,
        platform_from_headers(&headers),
    );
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
                "allow_members_to_host": c.allow_members_to_host,
                "show_ledger_to_all": c.show_ledger_to_all,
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
    // Ignore custom club nicknames: player identity uses a single global display_name.
    let _ = body.nickname.as_deref();
    let global_name = if let Some(pg_auth) = &state.pg_auth {
        pg_auth
            .get_user_profile(claims.sub)
            .await
            .ok()
            .and_then(|(n, _)| poker_auth::normalize_player_name(&n))
    } else {
        state
            .handle
            .services()
            .auth
            .get_display_name(claims.sub)
            .await
            .as_deref()
            .and_then(poker_auth::normalize_player_name)
    };
    let summary = pg_club
        .join_club(
            AuthClubId(club_id),
            claims.sub,
            global_name.as_deref(),
            Timestamp::from_secs(now_secs()),
        )
        .await?;
    if summary.status == "Pending" {
        let pg_club_bg = Arc::clone(pg_club);
        let hub = Arc::clone(&state.notification_hub);
        let club_name = summary.name.clone();
        let applicant_nick = summary.nickname.clone();
        let applicant_id = claims.sub.0;
        tokio::spawn(async move {
            let admins = pg_club_bg
                .list_club_admin_ids(AuthClubId(club_id))
                .await
                .unwrap_or_default();
            let recipients: Vec<u64> = admins
                .into_iter()
                .map(|u| u.0)
                .filter(|&uid| uid != applicant_id)
                .collect();
            hub.notify_users(
                recipients,
                "CLUB_JOIN_REQUEST",
                Some(club_id),
                None,
                format!("Join request • {club_name}"),
                format!("{applicant_nick} requested to join {club_name}."),
                serde_json::json!({ "applicant_user_id": applicant_id }),
            )
            .await;
        });
    }
    let code = if summary.status == "Pending" {
        StatusCode::ACCEPTED
    } else {
        StatusCode::OK
    };
    telemetry::record_funnel_event(
        telemetry::FunnelEvent::ClubJoined,
        platform_from_headers(&headers),
    );
    Ok((
        code,
        Json(serde_json::json!({
            "club_id": summary.club_id.0,
            "name": summary.name,
            "owner_id": summary.owner_id.0,
            "role": summary.role,
            "nickname": summary.nickname,
            "status": summary.status,
            "allow_members_to_host": summary.allow_members_to_host,
            "show_ledger_to_all": summary.show_ledger_to_all,
        })),
    ))
}

async fn is_club_owner_or_manager(
    state: &ApiState,
    club_id: u64,
    user_id: AuthUserId,
) -> bool {
    if let Some(pg_club) = &state.pg_club {
        pg_club
            .is_club_owner_or_manager(AuthClubId(club_id), user_id)
            .await
    } else {
        state
            .handle
            .services()
            .clubs
            .authorize_floor_action(
                AuthClubId(club_id),
                user_id,
                FloorPermission::ViewFullLedger,
            )
            .await
            .is_ok()
    }
}

async fn authorize_view_club_ledger(
    state: &ApiState,
    club_id: u64,
    user_id: AuthUserId,
) -> Result<(), ApiError> {
    if let Some(pg_club) = &state.pg_club {
        pg_club
            .authorize_view_club_ledger(AuthClubId(club_id), user_id)
            .await?;
        Ok(())
    } else {
        let clubs = &state.handle.services().clubs;
        if clubs
            .authorize_floor_action(
                AuthClubId(club_id),
                user_id,
                FloorPermission::ViewFullLedger,
            )
            .await
            .is_ok()
        {
            return Ok(());
        }
        clubs
            .verify_table_join_eligible(AuthClubId(club_id), user_id)
            .await?;
        if clubs.is_show_ledger_to_all(AuthClubId(club_id)).await {
            Ok(())
        } else {
            Err(poker_clubs::ClubError::Unauthorized(
                "club ledger is restricted to the owner and managers".to_owned(),
            )
            .into())
        }
    }
}

async fn leave_club_handler(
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
    pg_club.leave_club(AuthClubId(club_id), claims.sub).await?;
    state
        .handle
        .kick_user_from_club_tables(ClubId(club_id), UserId(claims.sub.0))
        .await;
    Ok(Json(
        serde_json::json!({ "left": true, "club_id": club_id }),
    ))
}

async fn get_club_settings_handler(
    headers: HeaderMap,
    Path(club_id): Path<u64>,
    State(state): State<ApiState>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    let Some(pg_club) = state.pg_club.as_ref() else {
        state
            .handle
            .services()
            .clubs
            .verify_table_join_eligible(AuthClubId(club_id), claims.sub)
            .await?;
        let allow_opponent_hud = match state.stats.club_hud_allowed_override(club_id) {
            Some(v) => v,
            None => {
                state
                    .handle
                    .services()
                    .clubs
                    .is_opponent_hud_allowed(AuthClubId(club_id))
                    .await
            }
        };
        return Ok(Json(serde_json::json!({
            "club_id": club_id,
            "allow_opponent_hud": allow_opponent_hud,
        })));
    };
    let settings = pg_club
        .get_club_settings(AuthClubId(club_id), claims.sub)
        .await?;
    let is_director = is_club_owner_or_manager(&state, club_id, claims.sub).await;
    let mut resp = serde_json::json!({
        "club_id": settings.club_id.0,
        "name": settings.name,
        "allow_members_to_host": settings.allow_members_to_host,
        "show_ledger_to_all": settings.show_ledger_to_all,
        "show_members_to_all": settings.show_members_to_all,
        "auto_approve_join_requests": settings.auto_approve_join_requests,
        "allow_straddles": settings.allow_straddles,
        "allow_run_it_twice": settings.allow_run_it_twice,
        "allow_rabbit_hunt": settings.allow_rabbit_hunt,
        "allow_bomb_pots": settings.allow_bomb_pots,
        "allow_opponent_hud": settings.allow_opponent_hud,
    });
    // SEC-15: Club Pool configuration is strictly Owner/Manager-only.
    if is_director {
        resp["default_club_pool_bps"] = serde_json::json!(settings.default_club_pool_bps);
        resp["default_club_pool_cap_chips"] =
            serde_json::json!(settings.default_club_pool_cap_chips);
        resp["default_club_pool_no_flop_no_drop"] =
            serde_json::json!(settings.default_club_pool_no_flop_no_drop);
    }
    Ok(Json(resp))
}

#[derive(Deserialize, Default)]
struct UpdateClubSettingsPayload {
    name: Option<String>,
    allow_members_to_host: Option<bool>,
    show_ledger_to_all: Option<bool>,
    show_members_to_all: Option<bool>,
    auto_approve_join_requests: Option<bool>,
    allow_straddles: Option<bool>,
    allow_run_it_twice: Option<bool>,
    allow_rabbit_hunt: Option<bool>,
    allow_bomb_pots: Option<bool>,
    default_club_pool_bps: Option<u16>,
    default_club_pool_cap_chips: Option<u64>,
    default_club_pool_no_flop_no_drop: Option<bool>,
    allow_opponent_hud: Option<bool>,
}

async fn update_club_settings_handler(
    headers: HeaderMap,
    Path(club_id): Path<u64>,
    State(state): State<ApiState>,
    Json(body): Json<UpdateClubSettingsPayload>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    let Some(pg_club) = state.pg_club.as_ref() else {
        state
            .handle
            .services()
            .clubs
            .authorize_floor_action(
                AuthClubId(club_id),
                claims.sub,
                FloorPermission::EditClubRulesAndTemplates,
            )
            .await?;
        let allow_opponent_hud = match body.allow_opponent_hud {
            Some(v) => {
                state.stats.set_club_hud_allowed_override(club_id, v);
                v
            }
            None => match state.stats.club_hud_allowed_override(club_id) {
                Some(v) => v,
                None => {
                    state
                        .handle
                        .services()
                        .clubs
                        .is_opponent_hud_allowed(AuthClubId(club_id))
                        .await
                }
            },
        };
        return Ok(Json(serde_json::json!({
            "club_id": club_id,
            "allow_opponent_hud": allow_opponent_hud,
        })));
    };
    let settings = pg_club
        .update_club_settings(
            AuthClubId(club_id),
            claims.sub,
            poker_pg::UpdateClubSettingsPatch {
                name: body.name,
                allow_members_to_host: body.allow_members_to_host,
                show_ledger_to_all: body.show_ledger_to_all,
                show_members_to_all: body.show_members_to_all,
                auto_approve_join_requests: body.auto_approve_join_requests,
                allow_straddles: body.allow_straddles,
                allow_run_it_twice: body.allow_run_it_twice,
                allow_rabbit_hunt: body.allow_rabbit_hunt,
                allow_bomb_pots: body.allow_bomb_pots,
                default_club_pool_bps: body.default_club_pool_bps,
                default_club_pool_cap_chips: body.default_club_pool_cap_chips,
                default_club_pool_no_flop_no_drop: body.default_club_pool_no_flop_no_drop,
                allow_opponent_hud: body.allow_opponent_hud,
            },
        )
        .await?;
    Ok(Json(serde_json::json!({
        "club_id": settings.club_id.0,
        "name": settings.name,
        "allow_members_to_host": settings.allow_members_to_host,
        "show_ledger_to_all": settings.show_ledger_to_all,
        "show_members_to_all": settings.show_members_to_all,
        "auto_approve_join_requests": settings.auto_approve_join_requests,
        "allow_straddles": settings.allow_straddles,
        "allow_run_it_twice": settings.allow_run_it_twice,
        "allow_rabbit_hunt": settings.allow_rabbit_hunt,
        "allow_bomb_pots": settings.allow_bomb_pots,
        "default_club_pool_bps": settings.default_club_pool_bps,
        "default_club_pool_cap_chips": settings.default_club_pool_cap_chips,
        "default_club_pool_no_flop_no_drop": settings.default_club_pool_no_flop_no_drop,
        "allow_opponent_hud": settings.allow_opponent_hud,
    })))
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
    // Ignore custom club nicknames: player identity uses a single global display_name.
    let _ = body.nickname.as_deref();
    let global_name = if let Some(pg_auth) = &state.pg_auth {
        pg_auth
            .get_user_profile(claims.sub)
            .await
            .ok()
            .and_then(|(n, _)| poker_auth::normalize_player_name(&n))
    } else {
        state
            .handle
            .services()
            .auth
            .get_display_name(claims.sub)
            .await
            .as_deref()
            .and_then(poker_auth::normalize_player_name)
    };
    let summary = pg_club
        .request_join_by_code(
            &body.code,
            claims.sub,
            global_name.as_deref(),
            Timestamp::from_secs(now_secs()),
        )
        .await?;
    if summary.status == "Pending" {
        let pg_club_bg = Arc::clone(pg_club);
        let hub = Arc::clone(&state.notification_hub);
        let joined_club_id = summary.club_id.0;
        let club_name = summary.name.clone();
        let applicant_nick = summary.nickname.clone();
        let applicant_id = claims.sub.0;
        tokio::spawn(async move {
            let admins = pg_club_bg
                .list_club_admin_ids(AuthClubId(joined_club_id))
                .await
                .unwrap_or_default();
            let recipients: Vec<u64> = admins
                .into_iter()
                .map(|u| u.0)
                .filter(|&uid| uid != applicant_id)
                .collect();
            hub.notify_users(
                recipients,
                "CLUB_JOIN_REQUEST",
                Some(joined_club_id),
                None,
                format!("Join request • {club_name}"),
                format!("{applicant_nick} requested to join {club_name}."),
                serde_json::json!({ "applicant_user_id": applicant_id }),
            )
            .await;
        });
    }
    let status_code = if summary.status == "Pending" {
        StatusCode::ACCEPTED
    } else {
        StatusCode::OK
    };
    telemetry::record_funnel_event(
        telemetry::FunnelEvent::ClubJoined,
        platform_from_headers(&headers),
    );
    Ok((
        status_code,
        Json(serde_json::json!({
            "club_id": summary.club_id.0,
            "name": summary.name,
            "owner_id": summary.owner_id.0,
            "role": summary.role,
            "nickname": summary.nickname,
            "status": summary.status,
            "allow_members_to_host": summary.allow_members_to_host,
            "show_ledger_to_all": summary.show_ledger_to_all,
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
    let closed_tables = state.handle.close_club_tables_async(ClubId(club_id)).await;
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
        .create_or_get_active_invite(
            AuthClubId(club_id),
            claims.sub,
            Timestamp::from_secs(now_secs()),
        )
        .await?;
    let base_url = state
        .config
        .public_base_url
        .as_deref()
        .map(str::trim)
        .filter(|u| !u.is_empty())
        .map(|u| u.trim_end_matches('/').to_owned())
        .unwrap_or_else(|| {
            let host = headers
                .get(header::HOST)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("acekicker.app");
            let scheme = if host.starts_with("127.0.0.1") || host.starts_with("localhost") {
                "http"
            } else {
                "https"
            };
            format!("{scheme}://{host}")
        });
    let web_origin = canonical_web_origin(&base_url);
    let invite_url = format!("{web_origin}/join/{}", invite.club_code);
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
    headers: HeaderMap,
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
    let escaped_name = escape_html(&preview.club_name);
    let escaped_code = escape_html(&preview.club_code);
    let og_title = escape_html(&format!("Join {} — Ace Kicker", preview.club_name));
    let og_desc = escape_html(&format!(
        "Request to join {} on Ace Kicker. Club Code {} • Virtual Play Chips Only (No Cash Value).",
        preview.club_name, preview.club_code
    ));
    let store_buttons_html = render_store_buttons_html();
    let web_path = format!("join/{}", preview.club_code);
    let custom_scheme = format!("clubpoker://join/{}", preview.club_code);
    let smart_meta = render_smart_app_redirect_head_meta(&web_path);
    let smart_script =
        render_smart_app_redirect_script(&custom_scheme, &web_path, is_link_preview_crawler(&headers));
    let html = format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Join {escaped_name} — Ace Kicker</title>
{smart_meta}
<meta property="og:type" content="website" />
<meta property="og:title" content="{og_title}" />
<meta property="og:description" content="{og_desc}" />
<meta property="og:image" content="{OG_IMAGE_URL}" />
<style>
  * {{ box-sizing: border-box; }}
  body {{ font-family: -apple-system, BlinkMacSystemFont, sans-serif; background: radial-gradient(circle at top, #0f2920 0%, #071310 60%); color: #f3f8f5; display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; padding: 20px; }}
  .card {{ background: #0e211b; border: 1px solid #d9b25f55; border-radius: 20px; padding: 28px; max-width: 400px; width: 100%; text-align: center; box-shadow: 0 18px 40px rgba(0,0,0,0.45); }}
  .badge {{ display: inline-block; background: #d9b25f22; color: #d9b25f; border: 1px solid #d9b25f55; border-radius: 999px; font-size: 11px; font-weight: 700; letter-spacing: 0.06em; padding: 4px 12px; margin-bottom: 10px; }}
  .code {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 26px; letter-spacing: 3px; color: #d9b25f; background: #153128; padding: 12px 16px; border-radius: 12px; margin: 16px 0 10px; }}
  .btn {{ display: block; background: #d9b25f; color: #1b1405; font-weight: 800; text-decoration: none; padding: 14px 20px; border-radius: 12px; width: 100%; font-size: 15px; border: none; cursor: pointer; margin-top: 8px; }}
  .btn.sec {{ background: #132b22; color: #d9b25f; border: 1px solid #d9b25f55; font-weight: 700; padding: 11px 16px; font-size: 13.5px; margin-top: 0; }}
  .store-row {{ display: grid; grid-template-columns: 1fr 1fr; gap: 8px; margin-top: 12px; }}
  .btn-store {{ display: block; background: #132b22; color: #f3f8f5; border: 1px solid #35806288; font-weight: 700; text-decoration: none; padding: 10px 10px; border-radius: 10px; text-align: center; font-size: 12px; }}
  p {{ color: #9bb8ac; font-size: 14px; margin: 8px 0; }}
  .compliance {{ font-size: 11px; color: #7f9c90; margin-top: 14px; }}
</style>
</head>
<body>
  <div class="card">
    <div class="badge">PRIVATE CLUB INVITE</div>
    <h2>You're invited to {escaped_name}</h2>
    <p>Request to join this private Ace Kicker club. An admin or manager will approve your request.</p>
    <div class="code">{escaped_code}</div>
    <button type="button" class="btn sec" data-code="{escaped_code}" data-label="Copy Code" onclick="copyInviteCode(this)">Copy Code</button>
    <a id="open-app-btn" class="btn" href="clubpoker://join/{escaped_code}">Open in Ace Kicker</a>
    {store_buttons_html}
    <p class="compliance">18+ • Virtual Play Chips Only • No Cash Value</p>
  </div>
  {INVITE_COPY_SCRIPT}
  {smart_script}
</body>
</html>"#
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
            "nickname": format_display_name_for_read(&m.nickname),
            "role": m.role,
            "status": m.status,
            "joined_at_secs": m.joined_at_secs,
            "avatar_id": avatar_id,
            "nickname_locked": m.nickname_locked,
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

#[derive(Deserialize)]
struct UpdateClubNicknamePayload {
    #[allow(dead_code)]
    nickname: String,
}

async fn update_club_nickname_handler(
    headers: HeaderMap,
    Path((_club_id, _target_user_id)): Path<(u64, u64)>,
    State(state): State<ApiState>,
    Json(_body): Json<UpdateClubNicknamePayload>,
) -> Result<Response, ApiError> {
    let _claims = authenticate_bearer(&headers, &state).await?;
    Ok((
        StatusCode::BAD_REQUEST,
        Json(serde_json::json!({
            "code": "club_nicknames_removed",
            "error": "Club nicknames have been removed. Update your player name from your profile instead.",
            "message": "Club nicknames have been removed. Update your player name from your profile instead.",
        })),
    )
        .into_response())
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
    if let Err(e) = state
        .notification_hub
        .resolve_by_club_kind(
            club_id,
            &["CLUB_JOIN_REQUEST"],
            Some(target_user_id),
            "Approved",
            now_secs() as i64,
        )
        .await
    {
        tracing::warn!(
            club_id,
            target_user_id,
            error = %e,
            "failed to resolve CLUB_JOIN_REQUEST on approve"
        );
    }
    {
        let pg_club_bg = Arc::clone(pg_club);
        let hub = Arc::clone(&state.notification_hub);
        tokio::spawn(async move {
            let club_name = pg_club_bg
                .get_club_name(AuthClubId(club_id))
                .await
                .ok()
                .flatten()
                .unwrap_or_else(|| "Your Club".to_string());
            hub.notify_users(
                vec![target_user_id],
                "CLUB_JOIN_DECISION",
                Some(club_id),
                None,
                format!("Welcome to {club_name}"),
                format!("Your request to join {club_name} was approved."),
                serde_json::json!({ "approved": true }),
            )
            .await;
        });
    }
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
    if let Err(e) = state
        .notification_hub
        .resolve_by_club_kind(
            club_id,
            &["CLUB_JOIN_REQUEST"],
            Some(target_user_id),
            "Rejected",
            now_secs() as i64,
        )
        .await
    {
        tracing::warn!(
            club_id,
            target_user_id,
            error = %e,
            "failed to resolve CLUB_JOIN_REQUEST on reject"
        );
    }
    {
        let pg_club_bg = Arc::clone(pg_club);
        let hub = Arc::clone(&state.notification_hub);
        tokio::spawn(async move {
            let club_name = pg_club_bg
                .get_club_name(AuthClubId(club_id))
                .await
                .ok()
                .flatten()
                .unwrap_or_else(|| "Your Club".to_string());
            hub.notify_users(
                vec![target_user_id],
                "CLUB_JOIN_DECISION",
                Some(club_id),
                None,
                format!("Request declined • {club_name}"),
                format!("Your request to join {club_name} was declined."),
                serde_json::json!({ "approved": false }),
            )
            .await;
        });
    }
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
    {
        let pg_club_bg = Arc::clone(pg_club);
        let hub = Arc::clone(&state.notification_hub);
        tokio::spawn(async move {
            let club_name = pg_club_bg
                .get_club_name(AuthClubId(club_id))
                .await
                .ok()
                .flatten()
                .unwrap_or_else(|| "Your Club".to_string());
            hub.notify_users(
                vec![target_user_id],
                "CLUB_MEMBER_REMOVED",
                Some(club_id),
                None,
                format!("Removed from {club_name}"),
                format!("You were removed from {club_name} by a club administrator."),
                serde_json::json!({}),
            )
            .await;
        });
    }
    Ok(Json(serde_json::json!({
        "club_id": club_id,
        "user_id": target_user_id,
        "removed": true,
    })))
}

async fn appoint_club_manager_handler(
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
        .appoint_manager(AuthClubId(club_id), claims.sub, AuthUserId(target_user_id))
        .await?;
    {
        let pg_club_bg = Arc::clone(pg_club);
        let hub = Arc::clone(&state.notification_hub);
        tokio::spawn(async move {
            let club_name = pg_club_bg
                .get_club_name(AuthClubId(club_id))
                .await
                .ok()
                .flatten()
                .unwrap_or_else(|| "Your Club".to_string());
            hub.notify_users(
                vec![target_user_id],
                "CLUB_ROLE_CHANGED",
                Some(club_id),
                None,
                format!("Promoted to Manager • {club_name}"),
                format!("You are now a Manager in {club_name}."),
                serde_json::json!({ "role": "Manager" }),
            )
            .await;
        });
    }
    Ok(Json(serde_json::json!({
        "club_id": club_id,
        "user_id": target_user_id,
        "role": "Manager",
    })))
}

async fn revoke_club_manager_handler(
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
        .revoke_manager(AuthClubId(club_id), claims.sub, AuthUserId(target_user_id))
        .await?;
    {
        let pg_club_bg = Arc::clone(pg_club);
        let hub = Arc::clone(&state.notification_hub);
        tokio::spawn(async move {
            let club_name = pg_club_bg
                .get_club_name(AuthClubId(club_id))
                .await
                .ok()
                .flatten()
                .unwrap_or_else(|| "Your Club".to_string());
            hub.notify_users(
                vec![target_user_id],
                "CLUB_ROLE_CHANGED",
                Some(club_id),
                None,
                format!("Role updated • {club_name}"),
                format!("Your Manager role in {club_name} was changed to Member."),
                serde_json::json!({ "role": "Member" }),
            )
            .await;
        });
    }
    Ok(Json(serde_json::json!({
        "club_id": club_id,
        "user_id": target_user_id,
        "role": "Member",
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
    #[serde(default)]
    timebank_max_chips: Option<u8>,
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
    #[serde(default, alias = "require_reload_approval")]
    require_buyin_approval: bool,
    #[serde(default)]
    club_pool_bps: u16,
    #[serde(default)]
    club_pool_cap_chips: u64,
    #[serde(default = "default_true_bool")]
    club_pool_no_flop_no_drop: bool,
    region: Option<String>,
}

const fn default_true_bool() -> bool {
    true
}

impl LaunchTableConfigFields {
    fn validate(&self) -> Result<(), ApiError> {
        if self.timebank_initial_ms > 120_000 {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_config",
                "timebank_initial_ms must be between 0 and 120000 ms",
            ));
        }
        if let Some(chips) = self.timebank_max_chips {
            if chips > 10 {
                return Err(ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_config",
                    "timebank_max_chips must be between 0 and 10",
                ));
            }
        }
        if self.club_pool_bps > 1_000 {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_config",
                "club_pool_bps must be between 0 and 1000",
            ));
        }
        if self.club_pool_bps > 0 && self.club_pool_cap_chips == 0 {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_config",
                "club_pool_cap_chips must be > 0 when club_pool_bps > 0",
            ));
        }
        Ok(())
    }

    fn tier(&self) -> TableTier {
        let _ = self.pro_tier;
        TableTier::Standard
    }

    fn into_table_config(self) -> (TableConfig, Option<String>) {
        let _unused: Option<BombPotRule> = None;
        let _unused2: Option<StraddleKind> = None;
        let timebank_max_chips = self
            .timebank_max_chips
            .unwrap_or(if self.timebank_initial_ms > 0 { 3 } else { 0 });
        let cfg = TableConfig {
            variant: match self.variant.as_deref() {
                Some(v) if v.eq_ignore_ascii_case("plo5") => Variant::Plo5,
                Some(v) if v.eq_ignore_ascii_case("plo4") => Variant::Plo4,
                Some(v) if v.eq_ignore_ascii_case("roe") => Variant::Roe,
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
            timebank_max_chips,
            timebank_replenish_hands: self.timebank_replenish_hands,
            disconnect_grace_ms: self.disconnect_grace_ms,
            allow_utg_straddle: self.allow_utg_straddle,
            allow_mississippi_straddle: self.allow_mississippi_straddle,
            allow_run_it_twice: self.allow_run_it_twice,
            bomb_pot_rule: None,
            allow_rabbit_hunt: self.allow_rabbit_hunt,
            require_buyin_approval: self.require_buyin_approval,
            club_pool_bps: self.club_pool_bps,
            club_pool_cap_chips: self.club_pool_cap_chips,
            club_pool_no_flop_no_drop: self.club_pool_no_flop_no_drop,
            tournament_mode: false,
        };
        (cfg, self.region)
    }
}

#[derive(Deserialize)]
struct LaunchClubTablePayload {
    club_id: u64,
    #[serde(default)]
    owner_id: Option<u64>,
    #[serde(default)]
    table_name: Option<String>,
    #[serde(default)]
    schedule_id: Option<i64>,
    #[serde(flatten)]
    fields: LaunchTableConfigFields,
}

#[derive(Deserialize)]
struct LaunchStandalonePayload {
    #[serde(default)]
    table_name: Option<String>,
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
    30_000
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

    body.fields.validate()?;
    let tier = body.fields.tier();
    let (mut config, region) = body.fields.into_table_config();
    if config.club_pool_bps > 0 && !is_club_owner_or_manager(&state, body.club_id, claims.sub).await {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "club_pool_forbidden",
            "Only club owners or managers can enable Club Pool on a table.",
        ));
    }
    config.club_pool_bps = config.club_pool_bps.min(1_000);
    let resolved_table_name = resolve_table_name(
        body.table_name,
        config.variant,
        config.small_blind,
        config.big_blind,
        now_secs(),
    );
    if state
        .handle
        .services()
        .moderation
        .contains_profanity(&resolved_table_name)
    {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "moderation_rejected",
            "Table name contains disallowed words.",
        ));
    }
    let notify_table_name = resolved_table_name.clone();
    let notify_variant = format_variant_wire(config.variant);
    let (notify_sb, notify_bb) = (config.small_blind, config.big_blind);
    let req = LaunchClubTableRequest {
        club_id: ClubId(body.club_id),
        actor_id: UserId(claims.sub.0),
        owner_id: UserId(body.owner_id.unwrap_or(claims.sub.0)),
        table_name: resolved_table_name,
        tier,
        config,
        region,
    };
    let tid = state.handle.launch_club_table_async(req).await?;
    if let Some(pg_club_bg) = state.pg_club.clone() {
        let hub = Arc::clone(&state.notification_hub);
        let launched_club_id = body.club_id;
        let launched_by = claims.sub.0;
        let launched_tid = tid.0;
        tokio::spawn(async move {
            let club_name = pg_club_bg
                .get_club_name(AuthClubId(launched_club_id))
                .await
                .ok()
                .flatten()
                .unwrap_or_else(|| "Your Club".to_string());
            let members = pg_club_bg
                .list_active_member_ids(AuthClubId(launched_club_id))
                .await
                .unwrap_or_default();
            let recipients: Vec<u64> = members
                .into_iter()
                .map(|u| u.0)
                .filter(|&uid| uid != launched_by)
                .collect();
            hub.notify_users(
                recipients,
                "CLUB_TABLE_STARTED",
                Some(launched_club_id),
                Some(launched_tid),
                format!("New game in {club_name}"),
                format!("{notify_table_name} ({notify_variant} {notify_sb}/{notify_bb}) is live!"),
                serde_json::json!({
                    "table_name": notify_table_name,
                    "variant": notify_variant,
                    "small_blind": notify_sb,
                    "big_blind": notify_bb,
                }),
            )
            .await;
        });
    }
    persist_launched_table(&state, tid).await?;
    if let Some(sched_id) = body.schedule_id.filter(|&id| id > 0) {
        if let Ok(club_id_i64) = i64::try_from(body.club_id) {
            let cur_ms = i64::try_from(now_ms()).unwrap_or(i64::MAX);
            if let Err(err) = state
                .club_schedules
                .mark_table_launched(club_id_i64, sched_id, tid.0, cur_ms)
                .await
            {
                tracing::warn!(
                    table_id = tid.0,
                    club_id = body.club_id,
                    schedule_id = sched_id,
                    error = %err,
                    "failed to link launched club table to schedule"
                );
            }
        }
    }
    telemetry::record_tables_active(state.handle.active_table_count());
    telemetry::record_funnel_event(
        telemetry::FunnelEvent::TableCreated,
        platform_from_headers(&headers),
    );
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({ "table_id": tid.0, "club_id": body.club_id })),
    ))
}

#[derive(Deserialize)]
struct DiagnosticReportPayload {
    table_id: Option<u64>,
    hand_id: Option<u64>,
    platform: String,
    app_version: String,
    summary: String,
    #[serde(default)]
    recent_events: Vec<String>,
}

async fn request_id_middleware(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    static REQ_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let req_id = req
        .headers()
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 64 && s.is_ascii())
        .map(str::to_owned)
        .unwrap_or_else(|| {
            let seq = REQ_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            format!("req_{}_{}", now_ms(), seq)
        });
    let platform = telemetry::normalize_client_platform(
        req.headers()
            .get("x-app-platform")
            .or_else(|| req.headers().get("x-platform"))
            .and_then(|v| v.to_str().ok()),
    );
    let app_version = telemetry::sanitize_app_version(
        req.headers()
            .get("x-app-version")
            .and_then(|v| v.to_str().ok()),
    );
    let app_build = telemetry::sanitize_app_build(
        req.headers()
            .get("x-app-build")
            .and_then(|v| v.to_str().ok()),
    );
    use tracing::Instrument;
    let span = tracing::info_span!(
        "http_req",
        request_id = %req_id,
        platform = %platform,
        app_version = %app_version,
        app_build = tracing::field::Empty,
        user_id = tracing::field::Empty,
        table_id = tracing::field::Empty,
        tournament_id = tracing::field::Empty,
    );
    if let Some(build) = app_build.as_deref() {
        span.record("app_build", build);
    }
    let mut resp = next.run(req).instrument(span).await;
    if let Ok(hv) = axum::http::HeaderValue::from_str(&req_id) {
        resp.headers_mut().insert("x-request-id", hv);
    }
    resp
}

async fn submit_diagnostic_report_handler(
    headers: HeaderMap,
    State(state): State<ApiState>,
    Json(body): Json<DiagnosticReportPayload>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    let raw_summary: String = body.summary.trim().chars().take(500).collect();
    if raw_summary.is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_report",
            "Diagnostic summary cannot be empty.",
        ));
    }
    let summary = crate::sentry_scrub::scrub_sentry_text(&raw_summary);
    let platform: String = body.platform.trim().chars().take(32).collect();
    let app_version: String = body.app_version.trim().chars().take(32).collect();
    let events: Vec<String> = body
        .recent_events
        .into_iter()
        .take(100)
        .map(|s| {
            let truncated: String = s.chars().take(256).collect();
            crate::sentry_scrub::scrub_sentry_text(&truncated)
        })
        .collect();
    let report_id = format!("diag_{}_{}", claims.sub.0, now_ms());

    tracing::info!(
        user_id = claims.sub.0,
        table_id = ?body.table_id,
        hand_id = ?body.hand_id,
        platform = %platform,
        app_version = %app_version,
        event_count = events.len(),
        report_id = %report_id,
        "client diagnostic report received"
    );

    sentry::with_scope(
        |scope| {
            scope.set_user(Some(sentry::User {
                id: Some(claims.sub.0.to_string()),
                ..Default::default()
            }));
            scope.set_tag("user_id", claims.sub.0.to_string());
            scope.set_tag("platform", &platform);
            scope.set_tag("app_version", &app_version);
            if let Some(tid) = body.table_id {
                scope.set_tag("table_id", tid.to_string());
            }
            if let Some(hid) = body.hand_id {
                scope.set_tag("hand_id", hid.to_string());
            }
            let timeline: Vec<serde_json::Value> = events
                .iter()
                .map(|ev| serde_json::Value::String(ev.clone()))
                .collect();
            scope.set_extra("recent_events", serde_json::Value::Array(timeline));
        },
        || {
            sentry::capture_message(
                &format!("[ClientReport:{platform}] {summary}"),
                sentry::Level::Info,
            );
        },
    );

    Ok((
        StatusCode::ACCEPTED,
        Json(serde_json::json!({
            "accepted": true,
            "report_id": report_id,
        })),
    ))
}

async fn persist_launched_table(
    state: &ApiState,
    tid: poker_core::TableId,
) -> Result<(), ApiError> {
    let (Some(pg_tables), Some(meta)) = (&state.pg_tables, state.handle.table_metadata(tid)) else {
        return Ok(());
    };
    let view = state.handle.project_table_view_async(tid, None).await?;
    let rec = PersistedTableRecord {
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
        pending_terminate: false,
        pending_chip_requests_json: serde_json::Value::Array(Vec::new()),
        next_chip_request_id: 1,
        is_quick_seat: meta.is_quick_seat,
        club_pool_collected: 0,
        co_host_user_ids_json: serde_json::json!(meta.co_host_user_ids),
    };
    if let Err(first_err) = pg_tables.save_table(&rec).await {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        if let Err(second_err) = pg_tables.save_table(&rec).await {
            tracing::error!(
                table_id = tid.0,
                first_error = %first_err,
                second_error = %second_err,
                "failed to persist newly launched table; terminating orphan actor"
            );
            let _ = state.handle.request_terminate_table_async(tid).await;
            return Err(ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "table_persist_failed",
                "Failed to persist newly launched table.",
            ));
        }
    }
    Ok(())
}

async fn launch_quick_seat_table_handler(
    headers: HeaderMap,
    State(state): State<ApiState>,
    body: Option<Json<LaunchQuickSeatPayload>>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    state
        .handle
        .services()
        .auth
        .require_gameplay_eligible(claims.sub)
        .await?;

    let payload = body.map(|Json(p)| p).unwrap_or_default();
    let variant = match payload
        .variant
        .as_deref()
        .map(|s| s.trim().to_ascii_uppercase())
        .as_deref()
    {
        Some("PLO5") => poker_core::Variant::Plo5,
        Some("PLO4") | Some("PLO") => poker_core::Variant::Plo4,
        Some("ROE") => poker_core::Variant::Roe,
        _ => poker_core::Variant::Nlh,
    };
    let max_seats = match payload.max_seats {
        Some(2) => 2,
        Some(9) => 9,
        _ => 6,
    };
    let display_name = match &state.pg_auth {
        Some(pg) => match pg.get_user_profile(claims.sub).await {
            Ok((name, _)) if !name.trim().is_empty() => format_display_name_for_read(&name),
            _ => "Player".to_owned(),
        },
        None => "Player".to_owned(),
    };
    let blocked_user_ids: std::collections::HashSet<u64> = match &state.pg_auth {
        Some(pg) => pg
            .list_blocked_users(claims.sub)
            .await
            .unwrap_or_default()
            .into_iter()
            .collect(),
        None => std::collections::HashSet::new(),
    };
    let _ = max_seats;
    let (tid, table_name, created_new) = state
        .handle
        .launch_quick_seat_table_async(LaunchQuickSeatRequest {
            user_id: UserId(claims.sub.0),
            display_name,
            variant,
            max_seats: 9,
            blocked_user_ids,
        })
        .await?;
    if created_new {
        persist_launched_table(&state, tid).await?;
    }
    telemetry::record_quick_seat_tables_active(state.handle.quick_seat_table_count());
    telemetry::record_funnel_event(
        telemetry::FunnelEvent::QuickSeatJoined,
        platform_from_headers(&headers),
    );
    Ok((
        if created_new {
            StatusCode::CREATED
        } else {
            StatusCode::OK
        },
        Json(serde_json::json!({
            "table_id": tid.0,
            "table_name": table_name,
            "is_quick_seat": true,
            "max_seats": 9,
            "matched_existing": !created_new,
        })),
    ))
}

#[derive(Default, Deserialize)]
struct LaunchQuickSeatPayload {
    variant: Option<String>,
    max_seats: Option<u8>,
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

    body.fields.validate()?;
    let tier = body.fields.tier();
    let (mut config, region) = body.fields.into_table_config();
    config.club_pool_bps = 0;
    config.club_pool_cap_chips = 0;
    config.club_pool_no_flop_no_drop = true;
    let resolved_table_name = resolve_table_name(
        body.table_name,
        config.variant,
        config.small_blind,
        config.big_blind,
        now_secs(),
    );
    if state
        .handle
        .services()
        .moderation
        .contains_profanity(&resolved_table_name)
    {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "moderation_rejected",
            "Table name contains disallowed words.",
        ));
    }
    let req = LaunchStandaloneTableRequest {
        host_id: UserId(claims.sub.0),
        table_name: resolved_table_name,
        tier,
        config,
        region,
    };
    let (tid, room_code) = state.handle.launch_standalone_table_async(req).await?;
    persist_launched_table(&state, tid).await?;
    telemetry::record_tables_active(state.handle.active_table_count());
    telemetry::record_funnel_event(
        telemetry::FunnelEvent::TableCreated,
        platform_from_headers(&headers),
    );
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({ "table_id": tid.0, "room_code": room_code })),
    ))
}

/// Verifies club membership (or tournament registration) AND standalone/Quick-Seat access (`SEC-18`).
async fn ensure_table_access(
    state: &ApiState,
    tid: poker_core::TableId,
    id_or_code: &str,
    user_id: AuthUserId,
) -> Result<(), ApiError> {
    tracing::Span::current().record("table_id", tid.0);
    if let Some(meta) = state.handle.table_metadata(tid) {
        if let Some(cid) = meta.club_id {
            match state
                .handle
                .services()
                .clubs
                .verify_table_join_eligible(AuthClubId(cid.0), user_id)
                .await
            {
                Ok(_) => return Ok(()),
                Err(poker_clubs::ClubError::NotAMember(_)) => {
                    if let Some(tourney_id) = meta.tournament_id {
                        if state
                            .tournaments
                            .is_tournament_participant(tourney_id as i64, user_id.0)
                            .await
                        {
                            return Ok(());
                        }
                    }
                    return Err(poker_clubs::ClubError::NotAMember(user_id).into());
                }
                Err(e) => return Err(e.into()),
            }
        }
        let is_owner = meta.owner_id.0 == user_id.0;
        if is_owner {
            return Ok(());
        }
        if meta.is_quick_seat {
            let is_seated = state
                .handle
                .project_table_view_async(tid, Some(UserId(user_id.0)))
                .await
                .is_ok_and(|v| {
                    v.seats
                        .iter()
                        .flatten()
                        .any(|s| s.player_id.0 == user_id.0)
                });
            if is_seated {
                return Ok(());
            }
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "forbidden",
                "Quick Seat table is restricted to its participants.",
            ));
        }
        let has_room_code = meta.room_code.as_deref().is_some_and(|rc| {
            !rc.is_empty() && rc.eq_ignore_ascii_case(id_or_code.trim())
        });
        if has_room_code {
            return Ok(());
        }
        let is_participant = state
            .handle
            .project_table_view_async(tid, Some(UserId(user_id.0)))
            .await
            .is_ok_and(|v| {
                v.seats
                    .iter()
                    .flatten()
                    .any(|s| s.player_id.0 == user_id.0)
                    || v.waitlist.iter().any(|w| w.0 == user_id.0)
            });
        if is_participant {
            return Ok(());
        }
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "room_code_required",
            "Enter the room code or join the table first.",
        ));
    }
    Ok(())
}

async fn ensure_club_table_member_any(
    state: &ApiState,
    tid: poker_core::TableId,
    user_id: AuthUserId,
) -> Result<(), ApiError> {
    if let Some(meta) = state.handle.table_metadata(tid) {
        if let Some(cid) = meta.club_id {
            match state
                .handle
                .services()
                .clubs
                .verify_table_join_eligible(AuthClubId(cid.0), user_id)
                .await
            {
                Ok(_) => {}
                Err(poker_clubs::ClubError::NotAMember(_)) => {
                    if let Some(tourney_id) = meta.tournament_id {
                        if state
                            .tournaments
                            .is_tournament_participant(tourney_id as i64, user_id.0)
                            .await
                        {
                            return Ok(());
                        }
                    }
                    return Err(poker_clubs::ClubError::NotAMember(user_id).into());
                }
                Err(e) => return Err(e.into()),
            }
        }
        return Ok(());
    }
    if let Some(pg_tables) = &state.pg_tables {
        if let Ok(Some(rec)) = pg_tables.get_table_record(tid).await {
            if let Some(cid) = rec.club_id {
                match state
                    .handle
                    .services()
                    .clubs
                    .verify_table_join_eligible(AuthClubId(cid.0), user_id)
                    .await
                {
                    Ok(_) => {}
                    Err(poker_clubs::ClubError::NotAMember(_)) => {
                        if !state
                            .tournaments
                            .is_tournament_table_participant(tid.0, user_id.0)
                            .await
                        {
                            return Err(poker_clubs::ClubError::NotAMember(user_id).into());
                        }
                    }
                    Err(e) => return Err(e.into()),
                }
            }
            return Ok(());
        }
    }
    if let Some(rec) = state.handle.get_terminated_table_in_memory(tid) {
        if let Some(cid) = rec.meta.club_id {
            match state
                .handle
                .services()
                .clubs
                .verify_table_join_eligible(AuthClubId(cid.0), user_id)
                .await
            {
                Ok(_) => {}
                Err(poker_clubs::ClubError::NotAMember(_)) => {
                    if let Some(tourney_id) = rec.meta.tournament_id {
                        if state
                            .tournaments
                            .is_tournament_participant(tourney_id as i64, user_id.0)
                            .await
                        {
                            return Ok(());
                        }
                    }
                    return Err(poker_clubs::ClubError::NotAMember(user_id).into());
                }
                Err(e) => return Err(e.into()),
            }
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
        if state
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
        {
            return true;
        }
        if meta.launched_by.0 == user_id.0 && meta.co_host_user_ids.contains(&user_id.0) {
            return state
                .handle
                .services()
                .clubs
                .verify_table_join_eligible(AuthClubId(cid.0), user_id)
                .await
                .is_ok();
        }
        false
    } else {
        meta.owner_id.0 == user_id.0 || meta.launched_by.0 == user_id.0
    }
}

#[derive(Debug, Deserialize)]
struct UpdateTableRulesRequest {
    variant: Option<String>,
    small_blind: Option<u64>,
    big_blind: Option<u64>,
    ante: Option<u64>,
    big_blind_ante: Option<bool>,
    min_buyin: Option<u64>,
    max_buyin: Option<u64>,
    action_clock_secs: Option<u64>,
    allow_utg_straddle: Option<bool>,
    allow_mississippi_straddle: Option<bool>,
    allow_run_it_twice: Option<bool>,
    allow_rabbit_hunt: Option<bool>,
    require_buyin_approval: Option<bool>,
}

async fn update_table_rules_handler(
    headers: HeaderMap,
    Path(id_or_code): Path<String>,
    State(state): State<ApiState>,
    Json(req): Json<UpdateTableRulesRequest>,
) -> Result<Response, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    if let Some(replay_resp) = maybe_fly_replay(&state, &headers, &id_or_code).await? {
        return Ok(replay_resp);
    }
    let tid = state
        .handle
        .resolve_table_id(&id_or_code)
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "not_found", "table not found"))?;
    tracing::Span::current().record("table_id", tid.0);
    let meta = state
        .handle
        .table_metadata(tid)
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "not_found", "table not found"))?;

    if meta.is_quick_seat {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "quick seat table rules cannot be edited",
        ));
    }

    if !is_table_floor_authorized(&state, &meta, claims.sub).await {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "only the table host, co-host, club owner, or club manager can update game settings",
        ));
    }

    let view = state.handle.project_table_view_async(tid, None).await?;
    // SEC-02: Block direct rule edits on tournament child tables.
    if meta.tournament_id.is_some() || view.config.tournament_mode {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "tournament_table_managed",
            "Tournament table rules are managed by the tournament director.",
        ));
    }
    let mut next_config = view.config;

    if let Some(v) = req.variant {
        next_config.variant = match v.trim().to_ascii_lowercase().as_str() {
            "nlh" => poker_core::Variant::Nlh,
            "plo4" | "plo" => poker_core::Variant::Plo4,
            "plo5" => poker_core::Variant::Plo5,
            "roe" => poker_core::Variant::Roe,
            _ => {
                return Err(ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_variant",
                    "variant must be nlh, plo4, plo5, or roe",
                ));
            }
        };
    }
    if let Some(sb) = req.small_blind {
        next_config.small_blind = sb;
    }
    if let Some(bb) = req.big_blind {
        next_config.big_blind = bb;
    }
    if let Some(ante) = req.ante {
        next_config.ante = ante;
    }
    if let Some(bba) = req.big_blind_ante {
        next_config.big_blind_ante = bba;
    }
    if let Some(min_b) = req.min_buyin {
        next_config.min_buyin = min_b;
    }
    if let Some(max_b) = req.max_buyin {
        next_config.max_buyin = max_b;
    }
    if let Some(secs) = req.action_clock_secs {
        next_config.action_clock_ms = if secs == 0 {
            None
        } else {
            Some(secs.clamp(5, 120) * 1_000)
        };
    }
    if let Some(v) = req.allow_utg_straddle {
        next_config.allow_utg_straddle = v;
    }
    if let Some(v) = req.allow_mississippi_straddle {
        next_config.allow_mississippi_straddle = v;
    }
    if let Some(v) = req.allow_run_it_twice {
        next_config.allow_run_it_twice = v;
    }
    if let Some(v) = req.allow_rabbit_hunt {
        next_config.allow_rabbit_hunt = v;
    }
    if let Some(v) = req.require_buyin_approval {
        next_config.require_buyin_approval = v;
    }

    next_config
        .validate()
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, "invalid_config", e.to_string()))?;

    if let Some(club_id) = meta.club_id {
        let auth_actor = if is_club_owner_or_manager(&state, club_id.0, claims.sub).await {
            claims.sub
        } else {
            poker_auth::UserId(meta.owner_id.0)
        };
        match state
            .handle
            .services()
            .clubs
            .authorize_table_launch(poker_auth::ClubId(club_id.0), auth_actor, &next_config)
            .await
        {
            Ok(_) => {}
            Err(poker_clubs::ClubError::ConcurrentTableLimitReached { .. }) => {}
            Err(poker_clubs::ClubError::GuardrailViolation(msg)) => {
                return Err(ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "guardrail_violation",
                    msg,
                ));
            }
            Err(err) => return Err(ApiError::from(err)),
        }
    }

    let events = state
        .handle
        .apply_table_command_async(
            tid,
            poker_core::EngineCommand::UpdateRules {
                next_config,
                now_ms: now_ms(),
            },
        )
        .await?;
    let applied_immediately = events
        .iter()
        .any(|e| matches!(e, poker_core::EngineEvent::RulesUpdated { .. }));
    let message = if applied_immediately {
        "Game settings updated."
    } else {
        "Game settings saved — will apply on the next hand."
    };
    Ok(Json(serde_json::json!({
        "table_id": tid.0,
        "applied_immediately": applied_immediately,
        "message": message,
    }))
    .into_response())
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
    tracing::Span::current().record("table_id", tid.0);
    let meta = state
        .handle
        .table_metadata(tid)
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "not_found", "table not found"))?;

    if meta.is_quick_seat {
        let terminated = state
            .handle
            .leave_quick_seat_table_async(tid, UserId(claims.sub.0))
            .await?;
        return Ok((
            StatusCode::OK,
            Json(serde_json::json!({
                "table_id": tid.0,
                "terminated": terminated,
                "left": true,
                "status": if terminated { "terminated" } else { "left" },
            })),
        )
            .into_response());
    }

    if !can_terminate_table(&state, &meta, claims.sub).await {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "only the table host, club admin, or club manager can terminate this table",
        ));
    }
    // SEC-02: Block direct termination of tournament child tables.
    let is_tournament_cfg = state
        .handle
        .project_table_view_async(tid, None)
        .await
        .ok()
        .is_some_and(|v| v.config.tournament_mode);
    if meta.tournament_id.is_some() || is_tournament_cfg {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "tournament_table_managed",
            "Tournament tables cannot be terminated directly. Cancel the tournament instead.",
        ));
    }

    match state.handle.request_terminate_table_async(tid).await? {
        crate::actor::TerminateTableOutcome::TerminatedNow => {
            state
                .club_schedules
                .on_table_terminated(tid.0, i64::try_from(now_ms()).unwrap_or(i64::MAX))
                .await;
            Ok((
                StatusCode::OK,
                Json(serde_json::json!({
                    "table_id": tid.0,
                    "terminated": true,
                    "status": "terminated",
                })),
            )
                .into_response())
        }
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

async fn resolve_club_name(
    state: &ApiState,
    club_id: Option<ClubId>,
    cache: &mut HashMap<u64, Option<String>>,
) -> Option<String> {
    let cid = club_id?;
    if let Some(cached) = cache.get(&cid.0) {
        return cached.clone();
    }
    let resolved = if let Some(pg_club) = &state.pg_club {
        pg_club
            .get_club_name(AuthClubId(cid.0))
            .await
            .ok()
            .flatten()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
    } else {
        None
    };
    cache.insert(cid.0, resolved.clone());
    resolved
}

async fn resolve_table_name_for_billing(
    state: &ApiState,
    table_id_str: Option<&str>,
    cache: &mut HashMap<u64, Option<String>>,
) -> Option<String> {
    let tid_num = table_id_str?.trim().parse::<u64>().ok()?;
    if let Some(cached) = cache.get(&tid_num) {
        return cached.clone();
    }
    let tid = poker_core::TableId(tid_num);
    let mut resolved = state
        .handle
        .table_metadata(tid)
        .map(|m| m.table_name)
        .or_else(|| {
            state
                .handle
                .get_terminated_table_in_memory(tid)
                .map(|r| r.meta.table_name)
        });
    if resolved.is_none() {
        if let Some(pg_tables) = &state.pg_tables {
            if let Ok(Some(rec)) = pg_tables.get_table_record(tid).await {
                resolved = Some(rec.table_name);
            }
        }
    }
    let clean = resolved
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    cache.insert(tid_num, clean.clone());
    clean
}

async fn list_terminated_tables_handler(
    headers: HeaderMap,
    State(state): State<ApiState>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    let mut rows = Vec::new();
    let mut seen_ids = std::collections::HashSet::new();
    let mut club_names: HashMap<u64, Option<String>> = HashMap::new();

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
                let club_name = resolve_club_name(&state, rec.club_id, &mut club_names).await;
                rows.push(serde_json::json!({
                    "table_id": rec.table_id.0,
                    "table_name": rec.table_name,
                    "club_id": rec.club_id.map(|c| c.0),
                    "club_name": club_name,
                    "room_code": rec.room_code,
                    "variant": format_variant_wire(rec.config.variant),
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
        let club_name = resolve_club_name(&state, rec.meta.club_id, &mut club_names).await;
        rows.push(serde_json::json!({
            "table_id": rec.meta.table_id.0,
            "table_name": rec.meta.table_name,
            "club_id": rec.meta.club_id.map(|c| c.0),
            "club_name": club_name,
            "room_code": rec.meta.room_code,
            "variant": format_variant_wire(rec.config.variant),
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
                "display_name": format_display_name_for_read(&r.display_name),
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
        let meta = state
            .handle
            .table_metadata(tid)
            .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "not_found", "table not found"))?;
        if let Some(cid) = meta.club_id {
            // SEC-18: Club table ledger must enforce authorize_view_club_ledger RBAC.
            // Preserve registered guest participant access on tournament child tables.
            if let Err(err) = authorize_view_club_ledger(&state, cid.0, claims.sub).await {
                let allowed_tourney_guest = if err.code == "not_a_club_member" {
                    if let Some(tourney_id) = meta.tournament_id {
                        state
                            .tournaments
                            .is_tournament_participant(tourney_id as i64, claims.sub.0)
                            .await
                    } else {
                        false
                    }
                } else {
                    false
                };
                if !allowed_tourney_guest {
                    return Err(err);
                }
            }
        } else {
            ensure_table_access(&state, tid, &id_or_code, claims.sub).await?;
        }
        let view = state.handle.project_table_view_async(tid, None).await?;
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
        let mut club_names: HashMap<u64, Option<String>> = HashMap::new();
        let club_name = resolve_club_name(&state, meta.club_id, &mut club_names).await;
        let is_host_or_manager = meta.owner_id.0 == claims.sub.0
            || match meta.club_id {
                Some(cid) => is_club_owner_or_manager(&state, cid.0, claims.sub).await,
                None => false,
            };
        let club_pool_active = view.config.club_pool_bps > 0 || snap.club_pool_collected > 0;
        let show_club_pool = is_host_or_manager;
        let show_summary_totals = !club_pool_active || is_host_or_manager;
        let mut resp = serde_json::json!({
            "table_id": tid.0,
            "table_name": meta.table_name,
            "owner_id": meta.owner_id.0,
            "is_tournament_mode": view.config.tournament_mode || meta.tournament_id.is_some(),
            "is_quick_seat": meta.is_quick_seat,
            "club_id": meta.club_id.map(|c| c.0),
            "club_name": club_name,
            "room_code": meta.room_code,
            "status": status,
            "variant": format_variant_wire(view.config.variant),
            "small_blind": view.config.small_blind,
            "big_blind": view.config.big_blind,
            "created_at_ms": meta.created_at_ms,
            "terminated_at_ms": serde_json::Value::Null,
            "rows": rows,
        });
        // SEC-15: Strip summary totals and show_summary_totals oracle when Club Pool is active for non-directors.
        if show_summary_totals {
            let pool_chips = if show_club_pool {
                snap.club_pool_collected
            } else {
                0
            };
            let net_check =
                (total_chips_out.saturating_add(pool_chips)) as i64 - total_buy_in as i64;
            resp["total_buy_in"] = serde_json::json!(total_buy_in);
            resp["total_chips_out"] = serde_json::json!(total_chips_out);
            resp["net_check"] = serde_json::json!(net_check);
        }
        if show_club_pool {
            resp["total_club_pool_chips"] = serde_json::json!(snap.club_pool_collected);
        }
        return Ok(Json(resp).into_response());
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
                authorize_view_club_ledger(&state, cid.0, claims.sub).await?;
            }
            let pg_sessions = pg_tables
                .list_table_sessions(numeric_tid)
                .await
                .unwrap_or_default();
            if rec.club_id.is_none()
                && rec.owner_id.0 != claims.sub.0
                && !pg_sessions.iter().any(|s| s.user_id.0 == claims.sub.0)
                && !rec
                    .room_code
                    .as_deref()
                    .is_some_and(|rc| !rc.is_empty() && rc.eq_ignore_ascii_case(id_or_code.trim()))
            {
                return Err(ApiError::new(
                    StatusCode::FORBIDDEN,
                    "forbidden",
                    "You do not have access to this table ledger.",
                ));
            }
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
            let mut club_names: HashMap<u64, Option<String>> = HashMap::new();
            let club_name = resolve_club_name(&state, rec.club_id, &mut club_names).await;
            let is_host_or_manager = rec.owner_id.0 == claims.sub.0
                || match rec.club_id {
                    Some(cid) => is_club_owner_or_manager(&state, cid.0, claims.sub).await,
                    None => false,
                };
            let club_pool_active = rec.config.club_pool_bps > 0 || rec.club_pool_collected > 0;
            let show_club_pool = is_host_or_manager;
            let show_summary_totals = !club_pool_active || is_host_or_manager;
            let mut resp = serde_json::json!({
                "table_id": rec.table_id.0,
                "table_name": rec.table_name,
                "owner_id": rec.owner_id.0,
                "is_tournament_mode": rec.config.tournament_mode,
                "is_quick_seat": rec.is_quick_seat,
                "club_id": rec.club_id.map(|c| c.0),
                "club_name": club_name,
                "room_code": rec.room_code,
                "status": "Terminated",
                "variant": format_variant_wire(rec.config.variant),
                "small_blind": rec.config.small_blind,
                "big_blind": rec.config.big_blind,
                "created_at_ms": rec.created_at_ms,
                "terminated_at_ms": rec.terminated_at_ms,
                "rows": rows,
            });
            if show_summary_totals {
                let pool_chips = if show_club_pool {
                    rec.club_pool_collected
                } else {
                    0
                };
                let net_check =
                    (total_chips_out.saturating_add(pool_chips)) as i64 - total_buy_in as i64;
                resp["total_buy_in"] = serde_json::json!(total_buy_in);
                resp["total_chips_out"] = serde_json::json!(total_chips_out);
                resp["net_check"] = serde_json::json!(net_check);
            }
            if show_club_pool {
                resp["total_club_pool_chips"] = serde_json::json!(rec.club_pool_collected);
            }
            return Ok(Json(resp).into_response());
        }
    }

    if let Some(rec) = state.handle.get_terminated_table_in_memory(numeric_tid) {
        if let Some(cid) = rec.meta.club_id {
            if let Err(err) = authorize_view_club_ledger(&state, cid.0, claims.sub).await {
                let allowed_tourney_guest = if err.code == "not_a_club_member" {
                    if let Some(tourney_id) = rec.meta.tournament_id {
                        state
                            .tournaments
                            .is_tournament_participant(tourney_id as i64, claims.sub.0)
                            .await
                    } else {
                        false
                    }
                } else {
                    false
                };
                if !allowed_tourney_guest {
                    return Err(err);
                }
            }
        } else if rec.meta.owner_id.0 != claims.sub.0
            && !rec.sessions.iter().any(|s| s.user_id.0 == claims.sub.0)
            && !rec
                .meta
                .room_code
                .as_deref()
                .is_some_and(|rc| !rc.is_empty() && rc.eq_ignore_ascii_case(id_or_code.trim()))
        {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "forbidden",
                "You do not have access to this table ledger.",
            ));
        }
        let total_buy_in: u64 = rec.sessions.iter().map(|e| e.chips_in).sum();
        let total_chips_out: u64 = rec.sessions.iter().map(|e| e.chips_out).sum();
        let rows = aggregate_table_ledger_rows(&rec.sessions);
        let mut club_names: HashMap<u64, Option<String>> = HashMap::new();
        let club_name = resolve_club_name(&state, rec.meta.club_id, &mut club_names).await;
        let is_host_or_manager = rec.meta.owner_id.0 == claims.sub.0
            || match rec.meta.club_id {
                Some(cid) => is_club_owner_or_manager(&state, cid.0, claims.sub).await,
                None => false,
            };
        let club_pool_active = rec.config.club_pool_bps > 0 || rec.club_pool_collected > 0;
        let show_club_pool = is_host_or_manager;
        let show_summary_totals = !club_pool_active || is_host_or_manager;
        let mut resp = serde_json::json!({
            "table_id": rec.meta.table_id.0,
            "table_name": rec.meta.table_name,
            "owner_id": rec.meta.owner_id.0,
            "is_tournament_mode": rec.config.tournament_mode || rec.meta.tournament_id.is_some(),
            "is_quick_seat": rec.meta.is_quick_seat,
            "club_id": rec.meta.club_id.map(|c| c.0),
            "club_name": club_name,
            "room_code": rec.meta.room_code,
            "status": "Terminated",
            "variant": format_variant_wire(rec.config.variant),
            "small_blind": rec.config.small_blind,
            "big_blind": rec.config.big_blind,
            "created_at_ms": rec.meta.created_at_ms,
            "terminated_at_ms": rec.terminated_at_ms,
            "rows": rows,
        });
        if show_summary_totals {
            let pool_chips = if show_club_pool {
                rec.club_pool_collected
            } else {
                0
            };
            let net_check =
                (total_chips_out.saturating_add(pool_chips)) as i64 - total_buy_in as i64;
            resp["total_buy_in"] = serde_json::json!(total_buy_in);
            resp["total_chips_out"] = serde_json::json!(total_chips_out);
            resp["net_check"] = serde_json::json!(net_check);
        }
        if show_club_pool {
            resp["total_club_pool_chips"] = serde_json::json!(rec.club_pool_collected);
        }
        return Ok(Json(resp).into_response());
    }

    Err(ApiError::new(
        StatusCode::NOT_FOUND,
        "not_found",
        "table not found",
    ))
}

async fn get_table_awards_handler(
    headers: HeaderMap,
    Path(id_or_code): Path<String>,
    State(state): State<ApiState>,
) -> Result<Response, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;

    // Resolve table metadata and ledger entries with the exact same RBAC / access rules
    // as `get_table_ledger_handler`. Never expose Club Pool totals or hidden hole cards.
    let (tid, table_name, club_id, entries) =
        if let Some(tid) = state.handle.resolve_table_id(&id_or_code) {
            let meta = state.handle.table_metadata(tid).ok_or_else(|| {
                ApiError::new(StatusCode::NOT_FOUND, "not_found", "table not found")
            })?;
            if let Some(cid) = meta.club_id {
                if let Err(err) = authorize_view_club_ledger(&state, cid.0, claims.sub).await {
                    let allowed_tourney_guest = if err.code == "not_a_club_member" {
                        if let Some(tourney_id) = meta.tournament_id {
                            state
                                .tournaments
                                .is_tournament_participant(tourney_id as i64, claims.sub.0)
                                .await
                        } else {
                            false
                        }
                    } else {
                        false
                    };
                    if !allowed_tourney_guest {
                        return Err(err);
                    }
                }
            } else {
                ensure_table_access(&state, tid, &id_or_code, claims.sub).await?;
            }
            let snap = state.handle.snapshot_table_ledger_async(tid).await?;
            let mut entries = snap.entries;
            if let Some(pg_tables) = &state.pg_tables {
                if let Ok(pg_sessions) = pg_tables.list_table_sessions(tid).await {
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
            (tid, meta.table_name, meta.club_id.map(|c| c.0), entries)
        } else {
            let numeric_tid = id_or_code
                .trim()
                .parse::<u64>()
                .map(poker_core::TableId)
                .map_err(|_| {
                    ApiError::new(StatusCode::NOT_FOUND, "not_found", "table not found")
                })?;
            let mut found: Option<(
                poker_core::TableId,
                String,
                Option<u64>,
                Vec<crate::actor::TableLedgerSessionEntry>,
            )> = None;
            if let Some(pg_tables) = &state.pg_tables {
                if let Ok(Some(rec)) = pg_tables.get_table_record(numeric_tid).await {
                    if let Some(cid) = rec.club_id {
                        authorize_view_club_ledger(&state, cid.0, claims.sub).await?;
                    }
                    let pg_sessions = pg_tables
                        .list_table_sessions(numeric_tid)
                        .await
                        .unwrap_or_default();
                    if rec.club_id.is_none()
                        && rec.owner_id.0 != claims.sub.0
                        && !pg_sessions.iter().any(|s| s.user_id.0 == claims.sub.0)
                        && !rec.room_code.as_deref().is_some_and(|rc| {
                            !rc.is_empty() && rc.eq_ignore_ascii_case(id_or_code.trim())
                        })
                    {
                        return Err(ApiError::new(
                            StatusCode::FORBIDDEN,
                            "forbidden",
                            "You do not have access to this table awards recap.",
                        ));
                    }
                    let entries = pg_sessions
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
                    found = Some((
                        rec.table_id,
                        rec.table_name,
                        rec.club_id.map(|c| c.0),
                        entries,
                    ));
                }
            }
            if found.is_none() {
                if let Some(rec) = state.handle.get_terminated_table_in_memory(numeric_tid) {
                    if let Some(cid) = rec.meta.club_id {
                        if let Err(err) = authorize_view_club_ledger(&state, cid.0, claims.sub).await
                        {
                            let allowed_tourney_guest = if err.code == "not_a_club_member" {
                                if let Some(tourney_id) = rec.meta.tournament_id {
                                    state
                                        .tournaments
                                        .is_tournament_participant(tourney_id as i64, claims.sub.0)
                                        .await
                                } else {
                                    false
                                }
                            } else {
                                false
                            };
                            if !allowed_tourney_guest {
                                return Err(err);
                            }
                        }
                    } else if rec.meta.owner_id.0 != claims.sub.0
                        && !rec.sessions.iter().any(|s| s.user_id.0 == claims.sub.0)
                        && !rec.meta.room_code.as_deref().is_some_and(|rc| {
                            !rc.is_empty() && rc.eq_ignore_ascii_case(id_or_code.trim())
                        })
                    {
                        return Err(ApiError::new(
                            StatusCode::FORBIDDEN,
                            "forbidden",
                            "You do not have access to this table awards recap.",
                        ));
                    }
                    found = Some((
                        rec.meta.table_id,
                        rec.meta.table_name,
                        rec.meta.club_id.map(|c| c.0),
                        rec.sessions,
                    ));
                }
            }
            found.ok_or_else(|| {
                ApiError::new(StatusCode::NOT_FOUND, "not_found", "table not found")
            })?
        };

    // Aggregate per-player ledger totals.
    let mut by_user: std::collections::BTreeMap<u64, (String, i64, u32)> =
        std::collections::BTreeMap::new();
    for e in &entries {
        let entry = by_user
            .entry(e.user_id.0)
            .or_insert_with(|| (format_display_name_for_read(&e.display_name), 0, 0));
        if !e.display_name.trim().is_empty() {
            entry.0 = format_display_name_for_read(&e.display_name);
        }
        entry.1 = entry.1.saturating_add(e.net_delta);
        entry.2 = entry.2.saturating_add(e.hands_played);
    }

    let mut name_to_uid: HashMap<String, (u64, String)> = HashMap::new();
    let ledger_players: Vec<crate::session_awards::AwardLedgerPlayer> = by_user
        .iter()
        .map(|(&uid, (name, net_delta, hands_played))| {
            name_to_uid.insert(name.trim().to_ascii_lowercase(), (uid, name.clone()));
            crate::session_awards::AwardLedgerPlayer {
                user_id: uid,
                display_name: name.clone(),
                net_delta: *net_delta,
                hands_played: *hands_played,
            }
        })
        .collect();

    // Load VPIP stats for Action Magnet (>= 5 hands).
    let participant_ids: Vec<u64> = by_user.keys().copied().collect();
    let vpip_map = state
        .stats
        .load_player_vpip_counters(club_id, &participant_ids)
        .await;
    let vpip_players: Vec<crate::session_awards::AwardVpipPlayer> = by_user
        .iter()
        .filter_map(|(&uid, (name, _, _))| {
            let &(hands_dealt, vpip_hands) = vpip_map.get(&uid)?;
            Some(crate::session_awards::AwardVpipPlayer {
                user_id: uid,
                display_name: name.clone(),
                hands_dealt,
                vpip_hands,
            })
        })
        .collect();

    // Load public hand summaries (no hidden hole cards) for showdown pot award & total_hands.
    let services = state.handle.services();
    services.history_query.flush_pending().await;
    let mut cursor: Option<u64> = None;
    let mut total_hands: u64 = 0;
    let mut showdown_wins = Vec::new();
    // Cap pagination to 20 pages (up to 1,000 hands) to keep latency & memory bounded.
    for _ in 0..20 {
        let Ok(page) = services
            .history_query
            .list_session_hands(tid, UserId(claims.sub.0), cursor)
            .await
        else {
            break;
        };
        if page.is_empty() {
            break;
        }
        total_hands = total_hands.saturating_add(page.len() as u64);
        for h in &page {
            if h.went_to_showdown && h.total_pot > 0 {
                if let Some(raw_winner) = h.winner_names.first() {
                    let formatted = format_display_name_for_read(raw_winner);
                    if let Some(&(uid, ref name)) =
                        name_to_uid.get(&formatted.trim().to_ascii_lowercase())
                    {
                        showdown_wins.push(crate::session_awards::AwardShowdownWin {
                            winner_user_id: uid,
                            winner_name: name.clone(),
                            pot: h.total_pot,
                        });
                    }
                }
            }
        }
        let next_cursor = page.last().map(|h| h.hand_id.0);
        if page.len() < 50 || next_cursor == cursor {
            break;
        }
        cursor = next_cursor;
    }

    // Fallback cooler candidates from ledger net swings (when per-hand All-In EV isn't stored).
    let cooler_candidates: Vec<crate::session_awards::AwardCoolerCandidate> = ledger_players
        .iter()
        .filter(|p| p.net_delta < 0)
        .map(|p| crate::session_awards::AwardCoolerCandidate {
            user_id: p.user_id,
            display_name: p.display_name.clone(),
            ev_shortfall: None,
            single_hand_net_delta: p.net_delta,
        })
        .collect();

    let awards = crate::session_awards::compute_session_awards(
        &crate::session_awards::SessionAwardsInput {
            ledger_players,
            vpip_players,
            showdown_wins,
            cooler_candidates,
        },
    );

    let resp = crate::session_awards::TableAwardsResponse {
        table_id: tid.0,
        table_name,
        total_hands,
        awards,
        share_url: crate::session_awards::DEFAULT_AWARDS_SHARE_URL.to_owned(),
    };
    Ok(Json(resp).into_response())
}

async fn rematch_table_handler(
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

    struct RematchSource {
        table_name: String,
        club_id: Option<ClubId>,
        owner_id: UserId,
        tier: poker_billing::TableTier,
        region: String,
        config: TableConfig,
        is_quick_seat: bool,
        is_tournament: bool,
        prior_participants: Vec<u64>,
    }

    let source: RematchSource = if let Some(tid) = state.handle.resolve_table_id(&id_or_code) {
        let meta = state
            .handle
            .table_metadata(tid)
            .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "not_found", "table not found"))?;
        let view = state.handle.project_table_view_async(tid, None).await?;
        let snap = state.handle.snapshot_table_ledger_async(tid).await?;
        let mut prior: std::collections::BTreeSet<u64> =
            snap.entries.iter().map(|e| e.user_id.0).collect();
        if let Some(pg_tables) = &state.pg_tables {
            if let Ok(pg_sessions) = pg_tables.list_table_sessions(tid).await {
                prior.extend(pg_sessions.into_iter().map(|s| s.user_id.0));
            }
        }
        RematchSource {
            table_name: meta.table_name,
            club_id: meta.club_id,
            owner_id: meta.owner_id,
            tier: meta.tier,
            region: meta.region,
            is_quick_seat: meta.is_quick_seat,
            is_tournament: view.config.tournament_mode || meta.tournament_id.is_some(),
            config: view.config,
            prior_participants: prior.into_iter().collect(),
        }
    } else {
        let numeric_tid = id_or_code
            .trim()
            .parse::<u64>()
            .map(poker_core::TableId)
            .map_err(|_| ApiError::new(StatusCode::NOT_FOUND, "not_found", "table not found"))?;
        let mut found: Option<RematchSource> = None;
        if let Some(pg_tables) = &state.pg_tables {
            if let Ok(Some(rec)) = pg_tables.get_table_record(numeric_tid).await {
                let pg_sessions = pg_tables
                    .list_table_sessions(numeric_tid)
                    .await
                    .unwrap_or_default();
                let prior: std::collections::BTreeSet<u64> =
                    pg_sessions.into_iter().map(|s| s.user_id.0).collect();
                found = Some(RematchSource {
                    table_name: rec.table_name,
                    club_id: rec.club_id,
                    owner_id: rec.owner_id,
                    tier: rec.tier,
                    region: rec.region,
                    is_quick_seat: rec.is_quick_seat,
                    is_tournament: rec.config.tournament_mode,
                    config: rec.config,
                    prior_participants: prior.into_iter().collect(),
                });
            }
        }
        if found.is_none() {
            if let Some(rec) = state.handle.get_terminated_table_in_memory(numeric_tid) {
                let prior: std::collections::BTreeSet<u64> =
                    rec.sessions.iter().map(|s| s.user_id.0).collect();
                found = Some(RematchSource {
                    table_name: rec.meta.table_name,
                    club_id: rec.meta.club_id,
                    owner_id: rec.meta.owner_id,
                    tier: rec.meta.tier,
                    region: rec.meta.region,
                    is_quick_seat: rec.meta.is_quick_seat,
                    is_tournament: rec.config.tournament_mode || rec.meta.tournament_id.is_some(),
                    config: rec.config,
                    prior_participants: prior.into_iter().collect(),
                });
            }
        }
        found.ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "not_found", "table not found"))?
    };

    if source.is_tournament {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "tournament_rematch_not_supported",
            "Tournament tables cannot be rematched as ring games.",
        ));
    }
    if source.is_quick_seat {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "quick_seat_rematch_not_supported",
            "Quick Seat tables cannot be rematched directly.",
        ));
    }

    let is_owner = source.owner_id.0 == claims.sub.0;
    let is_club_director = match source.club_id {
        Some(cid) => is_club_owner_or_manager(&state, cid.0, claims.sub).await,
        None => false,
    };
    if !is_owner && !is_club_director {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "rematch_forbidden",
            "Only the table host or a club Owner/Manager can start a rematch.",
        ));
    }

    let mut cloned_config = source.config;
    cloned_config.tournament_mode = false;
    if source.club_id.is_none() {
        cloned_config.club_pool_bps = 0;
        cloned_config.club_pool_cap_chips = 0;
        cloned_config.club_pool_no_flop_no_drop = true;
    } else {
        cloned_config.club_pool_bps = cloned_config.club_pool_bps.min(1_000);
    }

    let (new_tid, room_code): (poker_core::TableId, Option<String>) =
        if let Some(cid) = source.club_id {
            let req = LaunchClubTableRequest {
                club_id: cid,
                actor_id: UserId(claims.sub.0),
                owner_id: source.owner_id,
                table_name: source.table_name.clone(),
                tier: source.tier,
                config: cloned_config,
                region: Some(source.region),
            };
            let tid = state.handle.launch_club_table_async(req).await?;
            (tid, None)
        } else {
            let req = LaunchStandaloneTableRequest {
                host_id: UserId(claims.sub.0),
                table_name: source.table_name.clone(),
                tier: source.tier,
                config: cloned_config,
                region: Some(source.region),
            };
            let (tid, code) = state.handle.launch_standalone_table_async(req).await?;
            (tid, Some(code))
        };

    persist_launched_table(&state, new_tid).await?;
    telemetry::record_tables_active(state.handle.active_table_count());
    telemetry::record_funnel_event(
        telemetry::FunnelEvent::TableCreated,
        platform_from_headers(&headers),
    );

    let recipients: Vec<u64> = source
        .prior_participants
        .into_iter()
        .filter(|&uid| uid != claims.sub.0 && uid > 0)
        .take(50)
        .collect();
    let invited_count = recipients.len();

    if !recipients.is_empty() {
        let hub = Arc::clone(&state.notification_hub);
        let pg_auth = state.pg_auth.clone();
        let caller_id = claims.sub;
        let club_id_num = source.club_id.map(|c| c.0);
        let rematch_tid = new_tid.0;
        let rematch_name = source.table_name.clone();
        tokio::spawn(async move {
            let host_name = match pg_auth {
                Some(pg) => match pg.get_user_profile(caller_id).await {
                    Ok((name, _)) if !name.trim().is_empty() => {
                        format_display_name_for_read(&name)
                    }
                    _ => "Host".to_owned(),
                },
                None => "Host".to_owned(),
            };
            hub.notify_users(
                recipients,
                "TABLE_REMATCH_STARTED",
                club_id_num,
                Some(rematch_tid),
                format!("Run It Back! {host_name} started a rematch of {rematch_name}"),
                format!("Tap to jump back into {rematch_name}."),
                serde_json::json!({
                    "table_id": rematch_tid,
                    "table_name": rematch_name,
                    "rematch": true,
                }),
            )
            .await;
        });
    }

    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({
            "table_id": new_tid.0,
            "room_code": room_code,
            "table_name": source.table_name,
            "invited_count": invited_count,
        })),
    )
        .into_response())
}

#[derive(Deserialize)]
struct ClubTablesQuery {
    limit: Option<i64>,
}

async fn resolve_user_display_name_cached(
    state: &ApiState,
    user_id: u64,
    seated_hint: Option<&str>,
    cache: &mut HashMap<u64, Option<String>>,
) -> Option<String> {
    if user_id == 0 {
        return None;
    }
    if let Some(hint) = seated_hint.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(format_display_name_for_read(hint));
    }
    if let Some(cached) = cache.get(&user_id) {
        return cached.clone();
    }
    let resolved = state
        .handle
        .services()
        .auth
        .get_display_name(AuthUserId(user_id))
        .await
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .map(|s| format_display_name_for_read(&s));
    cache.insert(user_id, resolved.clone());
    resolved
}

async fn resolve_table_club_manager_user_ids(
    state: &ApiState,
    club_id: u64,
    candidate_ids: &std::collections::HashSet<u64>,
) -> Vec<u64> {
    if candidate_ids.is_empty() {
        return Vec::new();
    }
    let mut ids: Vec<u64> = if let Some(pg_club) = &state.pg_club {
        pg_club
            .list_club_admin_ids(AuthClubId(club_id))
            .await
            .unwrap_or_default()
            .into_iter()
            .map(|u| u.0)
            .filter(|uid| candidate_ids.contains(uid))
            .collect()
    } else {
        let mut out = Vec::new();
        for &uid in candidate_ids {
            if state
                .handle
                .services()
                .clubs
                .authorize_floor_action(
                    AuthClubId(club_id),
                    AuthUserId(uid),
                    FloorPermission::ManageTableFloor,
                )
                .await
                .is_ok()
            {
                out.push(uid);
            }
        }
        out
    };
    ids.sort_unstable();
    ids.dedup();
    ids
}

async fn list_club_tables_handler(
    headers: HeaderMap,
    Path(club_id): Path<u64>,
    Query(q): Query<ClubTablesQuery>,
    State(state): State<ApiState>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    state
        .handle
        .services()
        .clubs
        .verify_table_join_eligible(AuthClubId(club_id), claims.sub)
        .await?;

    let limit = q.limit.unwrap_or(150).clamp(1, 250);
    let can_floor_terminate = state
        .handle
        .services()
        .clubs
        .authorize_floor_action(
            AuthClubId(club_id),
            claims.sub,
            FloorPermission::LaunchOrCloseTable,
        )
        .await
        .is_ok();

    let mut live_rows: Vec<(u64, serde_json::Value)> = Vec::new();
    let mut ended_rows: Vec<(u64, serde_json::Value)> = Vec::new();
    let mut seen_ids = std::collections::HashSet::new();
    let mut launcher_names: HashMap<u64, Option<String>> = HashMap::new();

    for m in state.handle.list_active_tables() {
        if m.club_id != Some(ClubId(club_id)) || m.is_quick_seat || m.tournament_id.is_some() {
            continue;
        }
        seen_ids.insert(m.table_id.0);
        let ledger_snap = state
            .handle
            .snapshot_table_ledger_async(m.table_id)
            .await
            .ok();
        let terminating = ledger_snap.as_ref().map(|s| s.terminating).unwrap_or(false);
        let mut entries = ledger_snap.map(|s| s.entries).unwrap_or_default();
        if let Some(pg_tables) = &state.pg_tables {
            if let Ok(pg_sessions) = pg_tables.list_table_sessions(m.table_id).await {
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
        let distinct_players: std::collections::HashSet<u64> =
            entries.iter().map(|e| e.user_id.0).collect();
        let total_buy_in: u64 = entries.iter().map(|e| e.chips_in).sum();
        let hands_played: u64 = entries.iter().map(|e| e.hands_played as u64).sum();

        let (
            variant,
            small_blind,
            big_blind,
            min_buyin,
            max_buyin,
            max_seats,
            seated_players,
            is_hero_seated,
            is_hero_turn,
            launcher_hint,
        ) = if let Ok(view) = state
            .handle
            .project_table_view_async(m.table_id, None)
            .await
        {
            let hero_seat = view
                .seats
                .iter()
                .flatten()
                .find(|s| s.player_id.0 == claims.sub.0 && !s.leaving_after_hand)
                .map(|s| s.seat);
            let launcher_hint = view
                .seats
                .iter()
                .flatten()
                .find(|s| s.player_id.0 == m.launched_by.0)
                .map(|s| s.display_name.clone());
            (
                format_variant_wire(view.config.variant),
                view.config.small_blind,
                view.config.big_blind,
                view.config.min_buyin,
                view.config.max_buyin,
                view.config.max_seats,
                view.seats.iter().flatten().count(),
                hero_seat.is_some(),
                hero_seat.is_some() && view.acting_seat == hero_seat,
                launcher_hint,
            )
        } else {
            continue;
        };
        let entry_hint = entries
            .iter()
            .find(|e| e.user_id.0 == m.launched_by.0)
            .map(|e| e.display_name.as_str());
        let launched_by_name = resolve_user_display_name_cached(
            &state,
            m.launched_by.0,
            launcher_hint.as_deref().or(entry_hint),
            &mut launcher_names,
        )
        .await;

        // `list_club_tables_handler` already verified active membership in `club_id` above.
        let can_terminate = can_floor_terminate || m.launched_by.0 == claims.sub.0;
        let status = if terminating {
            "Terminating"
        } else {
            "Running"
        };
        live_rows.push((
            m.created_at_ms,
            serde_json::json!({
                "table_id": m.table_id.0,
                "table_name": m.table_name,
                "club_id": club_id,
                "room_code": m.room_code,
                "status": status,
                "variant": variant,
                "small_blind": small_blind,
                "big_blind": big_blind,
                "min_buyin": min_buyin,
                "max_buyin": max_buyin,
                "max_seats": max_seats,
                "seated_players": seated_players,
                "player_count": distinct_players.len().max(seated_players),
                "total_buy_in": total_buy_in,
                "hands_played": hands_played,
                "created_at_ms": m.created_at_ms,
                "terminated_at_ms": serde_json::Value::Null,
                "is_hero_seated": is_hero_seated,
                "is_hero_turn": is_hero_turn,
                "can_terminate": can_terminate,
                "terminating": terminating,
                "launched_by_user_id": m.launched_by.0,
                "launched_by_name": launched_by_name,
            }),
        ));
    }

    if let Some(pg_tables) = &state.pg_tables {
        if let Ok(records) = pg_tables.list_club_tables(ClubId(club_id), limit).await {
            for (rec, stats) in records {
                if seen_ids.contains(&rec.table_id.0)
                    || rec.status != "Terminated"
                    || rec.config.tournament_mode
                {
                    continue;
                }
                seen_ids.insert(rec.table_id.0);
                let launched_by_name = resolve_user_display_name_cached(
                    &state,
                    rec.launched_by.0,
                    None,
                    &mut launcher_names,
                )
                .await;
                let sort_ts = rec.terminated_at_ms.unwrap_or(rec.created_at_ms);
                ended_rows.push((
                    sort_ts,
                    serde_json::json!({
                        "table_id": rec.table_id.0,
                        "table_name": rec.table_name,
                        "club_id": club_id,
                        "room_code": rec.room_code,
                        "status": "Terminated",
                        "variant": format_variant_wire(rec.config.variant),
                        "small_blind": rec.config.small_blind,
                        "big_blind": rec.config.big_blind,
                        "min_buyin": rec.config.min_buyin,
                        "max_buyin": rec.config.max_buyin,
                        "max_seats": rec.config.max_seats,
                        "seated_players": 0,
                        "player_count": stats.player_count,
                        "total_buy_in": stats.total_buy_in,
                        "hands_played": stats.hands_played,
                        "created_at_ms": rec.created_at_ms,
                        "terminated_at_ms": rec.terminated_at_ms,
                        "is_hero_seated": false,
                        "is_hero_turn": false,
                        "can_terminate": false,
                        "terminating": false,
                        "launched_by_user_id": rec.launched_by.0,
                        "launched_by_name": launched_by_name,
                    }),
                ));
            }
        }
    }

    for rec in state.handle.list_terminated_tables_in_memory() {
        if rec.meta.club_id != Some(ClubId(club_id))
            || rec.meta.is_quick_seat
            || rec.meta.tournament_id.is_some()
            || rec.config.tournament_mode
            || seen_ids.contains(&rec.meta.table_id.0)
        {
            continue;
        }
        seen_ids.insert(rec.meta.table_id.0);
        let distinct_players: std::collections::HashSet<u64> =
            rec.sessions.iter().map(|e| e.user_id.0).collect();
        let total_buy_in: u64 = rec.sessions.iter().map(|e| e.chips_in).sum();
        let hands_played: u64 = rec.sessions.iter().map(|e| e.hands_played as u64).sum();
        let session_hint = rec
            .sessions
            .iter()
            .find(|e| e.user_id.0 == rec.meta.launched_by.0)
            .map(|e| e.display_name.as_str());
        let launched_by_name = resolve_user_display_name_cached(
            &state,
            rec.meta.launched_by.0,
            session_hint,
            &mut launcher_names,
        )
        .await;
        let sort_ts = rec.terminated_at_ms;
        ended_rows.push((
            sort_ts,
            serde_json::json!({
                "table_id": rec.meta.table_id.0,
                "table_name": rec.meta.table_name,
                "club_id": club_id,
                "room_code": rec.meta.room_code,
                "status": "Terminated",
                "variant": format_variant_wire(rec.config.variant),
                "small_blind": rec.config.small_blind,
                "big_blind": rec.config.big_blind,
                "min_buyin": rec.config.min_buyin,
                "max_buyin": rec.config.max_buyin,
                "max_seats": rec.config.max_seats,
                "seated_players": 0,
                "player_count": distinct_players.len(),
                "total_buy_in": total_buy_in,
                "hands_played": hands_played,
                "created_at_ms": rec.meta.created_at_ms,
                "terminated_at_ms": rec.terminated_at_ms,
                "is_hero_seated": false,
                "is_hero_turn": false,
                "can_terminate": false,
                "terminating": false,
                "launched_by_user_id": rec.meta.launched_by.0,
                "launched_by_name": launched_by_name,
            }),
        ));
    }

    live_rows.sort_by_key(|a| std::cmp::Reverse(a.0));
    ended_rows.sort_by_key(|a| std::cmp::Reverse(a.0));

    let mut tables: Vec<serde_json::Value> = live_rows
        .into_iter()
        .map(|(_, v)| v)
        .chain(ended_rows.into_iter().map(|(_, v)| v))
        .collect();
    tables.truncate(limit as usize);

    Ok(Json(serde_json::json!({
        "club_id": club_id,
        "tables": tables,
    })))
}

#[derive(Deserialize)]
struct CombinedClubLedgerPayload {
    table_ids: Vec<u64>,
}

async fn combined_club_ledger_handler(
    headers: HeaderMap,
    Path(club_id): Path<u64>,
    State(state): State<ApiState>,
    Json(body): Json<CombinedClubLedgerPayload>,
) -> Result<Response, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    state
        .handle
        .services()
        .auth
        .require_gameplay_eligible(claims.sub)
        .await?;
    authorize_view_club_ledger(&state, club_id, claims.sub).await?;

    let mut seen_tids = std::collections::HashSet::new();
    let mut table_ids = Vec::new();
    for tid in body.table_ids {
        if seen_tids.insert(tid) {
            table_ids.push(tid);
        }
    }
    if table_ids.is_empty() || table_ids.len() > 100 {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_table_selection",
            "Select between 1 and 100 tables to combine.",
        ));
    }

    let mut member_nicknames: HashMap<u64, String> = HashMap::new();
    let mut club_names: HashMap<u64, Option<String>> = HashMap::new();
    if let Some(pg_club) = &state.pg_club {
        if let Ok(members) = pg_club
            .list_club_members(AuthClubId(club_id), claims.sub)
            .await
        {
            for m in members {
                let nick = m.nickname.trim();
                if !nick.is_empty() {
                    member_nicknames.insert(m.user_id.0, nick.to_owned());
                }
            }
        }
    }
    let club_name = resolve_club_name(&state, Some(ClubId(club_id)), &mut club_names).await;

    struct CombinedPlayerAgg {
        user_id: u64,
        display_name: String,
        chips_in: u64,
        chips_out: u64,
        net_delta: i64,
        hands_played: u32,
        sessions_count: u32,
        tables_played: std::collections::HashSet<u64>,
        is_seated: bool,
    }

    let show_club_pool = is_club_owner_or_manager(&state, club_id, claims.sub).await;
    let mut by_user: std::collections::BTreeMap<u64, CombinedPlayerAgg> =
        std::collections::BTreeMap::new();
    let mut table_summaries: Vec<serde_json::Value> = Vec::with_capacity(table_ids.len());
    let mut has_live_tables = false;
    let mut total_buy_in: u64 = 0;
    let mut total_chips_out: u64 = 0;
    let mut total_club_pool_chips: u64 = 0;
    let mut any_club_pool_active = false;

    for tid_u64 in table_ids {
        let tid = poker_core::TableId(tid_u64);
        let (
            table_name,
            status,
            variant,
            small_blind,
            big_blind,
            created_at_ms,
            terminated_at_ms,
            entries,
            tbl_pool_chips,
            tbl_pool_bps,
        ) = if let Some(meta) = state.handle.table_metadata(tid) {
            if meta.club_id != Some(ClubId(club_id)) || meta.is_quick_seat {
                return Err(ApiError::new(
                    StatusCode::FORBIDDEN,
                    "cross_club_table",
                    "Selected table does not belong to this club.",
                ));
            }
            let view = state.handle.project_table_view_async(tid, None).await?;
            let snap = state.handle.snapshot_table_ledger_async(tid).await?;
            let mut entries = snap.entries;
            if let Some(pg_tables) = &state.pg_tables {
                if let Ok(pg_sessions) = pg_tables.list_table_sessions(tid).await {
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
            has_live_tables = true;
            let status = if snap.terminating {
                "Terminating"
            } else {
                "Running"
            };
            (
                meta.table_name,
                status,
                format_variant_wire(view.config.variant),
                view.config.small_blind,
                view.config.big_blind,
                meta.created_at_ms,
                None,
                entries,
                snap.club_pool_collected,
                view.config.club_pool_bps,
            )
        } else if let Some(rec) = match &state.pg_tables {
            Some(pg_tables) => pg_tables.get_table_record(tid).await.ok().flatten(),
            None => None,
        } {
            if rec.club_id != Some(ClubId(club_id)) || rec.is_quick_seat {
                return Err(ApiError::new(
                    StatusCode::FORBIDDEN,
                    "cross_club_table",
                    "Selected table does not belong to this club.",
                ));
            }
            let pg_sessions = state
                .pg_tables
                .as_ref()
                .map(|pg| pg.list_table_sessions(tid))
                .expect("pg_tables checked")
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
            (
                rec.table_name,
                "Terminated",
                format_variant_wire(rec.config.variant),
                rec.config.small_blind,
                rec.config.big_blind,
                rec.created_at_ms,
                rec.terminated_at_ms,
                entries,
                rec.club_pool_collected,
                rec.config.club_pool_bps,
            )
        } else if let Some(rec) = state.handle.get_terminated_table_in_memory(tid) {
            if rec.meta.club_id != Some(ClubId(club_id)) || rec.meta.is_quick_seat {
                return Err(ApiError::new(
                    StatusCode::FORBIDDEN,
                    "cross_club_table",
                    "Selected table does not belong to this club.",
                ));
            }
            (
                rec.meta.table_name,
                "Terminated",
                format_variant_wire(rec.config.variant),
                rec.config.small_blind,
                rec.config.big_blind,
                rec.meta.created_at_ms,
                Some(rec.terminated_at_ms),
                rec.sessions,
                rec.club_pool_collected,
                rec.config.club_pool_bps,
            )
        } else {
            return Err(ApiError::new(
                StatusCode::NOT_FOUND,
                "not_found",
                "One or more selected tables could not be found.",
            ));
        };

        let tbl_players: std::collections::HashSet<u64> =
            entries.iter().map(|e| e.user_id.0).collect();
        let tbl_in: u64 = entries.iter().map(|e| e.chips_in).sum();
        let tbl_out: u64 = entries.iter().map(|e| e.chips_out).sum();
        let tbl_hands: u64 = entries.iter().map(|e| e.hands_played as u64).sum();
        total_buy_in = total_buy_in.saturating_add(tbl_in);
        total_chips_out = total_chips_out.saturating_add(tbl_out);
        if tbl_pool_bps > 0 || tbl_pool_chips > 0 {
            any_club_pool_active = true;
        }
        if show_club_pool {
            total_club_pool_chips = total_club_pool_chips.saturating_add(tbl_pool_chips);
        }

        for e in entries {
            let agg = by_user
                .entry(e.user_id.0)
                .or_insert_with(|| CombinedPlayerAgg {
                    user_id: e.user_id.0,
                    display_name: member_nicknames
                        .get(&e.user_id.0)
                        .cloned()
                        .unwrap_or_else(|| e.display_name.clone()),
                    chips_in: 0,
                    chips_out: 0,
                    net_delta: 0,
                    hands_played: 0,
                    sessions_count: 0,
                    tables_played: std::collections::HashSet::new(),
                    is_seated: false,
                });
            if !member_nicknames.contains_key(&e.user_id.0)
                && !e.display_name.is_empty()
                && !e.display_name.starts_with("Player #")
            {
                agg.display_name = e.display_name;
            }
            agg.chips_in = agg.chips_in.saturating_add(e.chips_in);
            agg.chips_out = agg.chips_out.saturating_add(e.chips_out);
            agg.net_delta = agg.net_delta.saturating_add(e.net_delta);
            agg.hands_played = agg.hands_played.saturating_add(e.hands_played);
            agg.sessions_count = agg.sessions_count.saturating_add(1);
            agg.tables_played.insert(tid_u64);
            if e.is_seated {
                agg.is_seated = true;
            }
        }

        let mut summary_json = serde_json::json!({
            "table_id": tid_u64,
            "table_name": table_name,
            "status": status,
            "variant": variant,
            "small_blind": small_blind,
            "big_blind": big_blind,
            "created_at_ms": created_at_ms,
            "terminated_at_ms": terminated_at_ms,
            "player_count": tbl_players.len(),
            "total_buy_in": tbl_in,
            "total_chips_out": tbl_out,
            "hands_played": tbl_hands,
        });
        if show_club_pool {
            summary_json["club_pool_chips"] = serde_json::json!(tbl_pool_chips);
        }
        table_summaries.push(summary_json);
    }

    let mut sorted: Vec<CombinedPlayerAgg> = by_user.into_values().collect();
    sorted.sort_by(|a, b| {
        b.net_delta
            .cmp(&a.net_delta)
            .then_with(|| a.user_id.cmp(&b.user_id))
    });
    let player_rows: Vec<serde_json::Value> = sorted
        .into_iter()
        .map(|r| {
            serde_json::json!({
                "user_id": r.user_id,
                "display_name": format_display_name_for_read(&r.display_name),
                "chips_in": r.chips_in,
                "chips_out": r.chips_out,
                "net_delta": r.net_delta,
                "hands_played": r.hands_played,
                "sessions_count": r.sessions_count,
                "tables_played": r.tables_played.len(),
                "is_seated": r.is_seated,
            })
        })
        .collect();

    let show_summary_totals = !any_club_pool_active || show_club_pool;
    let mut resp = serde_json::json!({
        "club_id": club_id,
        "club_name": club_name,
        "table_count": table_summaries.len(),
        "has_live_tables": has_live_tables,
        "tables": table_summaries,
        "rows": player_rows,
    });
    // SEC-15: Strip summary totals and show_summary_totals oracle when Club Pool is active for non-directors.
    if show_summary_totals {
        let net_check =
            (total_chips_out.saturating_add(total_club_pool_chips)) as i64 - total_buy_in as i64;
        resp["total_buy_in"] = serde_json::json!(total_buy_in);
        resp["total_chips_out"] = serde_json::json!(total_chips_out);
        resp["net_check"] = serde_json::json!(net_check);
    }
    if show_club_pool {
        resp["total_club_pool_chips"] = serde_json::json!(total_club_pool_chips);
    }
    Ok(Json(resp).into_response())
}

async fn list_active_tables_handler(
    headers: HeaderMap,
    State(state): State<ApiState>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    let metas = state.handle.list_active_tables();
    let mut rows = Vec::with_capacity(metas.len());

    // Pre-fetch the caller's club memberships and gameplay eligibility once per request
    // instead of querying Postgres per table (N+1).
    let preloaded_clubs: Option<(bool, HashMap<u64, UserClubSummary>)> =
        if let Some(pg_club) = &state.pg_club {
            let eligible = state
                .handle
                .services()
                .auth
                .require_gameplay_eligible(claims.sub)
                .await
                .is_ok();
            let clubs = pg_club
                .list_user_clubs(claims.sub)
                .await
                .map_err(ApiError::from)?
                .into_iter()
                .filter(|c| c.status == "Active")
                .map(|c| (c.club_id.0, c))
                .collect();
            Some((eligible, clubs))
        } else {
            None
        };

    let mut fallback_eligible_cache: HashMap<u64, bool> = HashMap::new();
    let mut club_terminate_cache: HashMap<u64, bool> = HashMap::new();
    let mut club_names: HashMap<u64, Option<String>> = HashMap::new();
    let mut launcher_names: HashMap<u64, Option<String>> = HashMap::new();

    for m in metas {
        let mut preloaded_summary: Option<&UserClubSummary> = None;
        if let Some(cid) = m.club_id {
            if m.tournament_id.is_some() {
                // Tournament child tables can seat non-club guest entrants via invite links;
                // only populate preloaded_summary for club_name lookup and enforce seated-only
                // visibility below.
                if let Some((_, clubs)) = &preloaded_clubs {
                    preloaded_summary = clubs.get(&cid.0);
                }
            } else if let Some((eligible, clubs)) = &preloaded_clubs {
                if !eligible {
                    continue;
                }
                match clubs.get(&cid.0) {
                    Some(summary) => preloaded_summary = Some(summary),
                    None => continue,
                }
            } else {
                let ok = if let Some(&cached) = fallback_eligible_cache.get(&cid.0) {
                    cached
                } else {
                    let allowed = state
                        .handle
                        .services()
                        .clubs
                        .verify_table_join_eligible(AuthClubId(cid.0), claims.sub)
                        .await
                        .is_ok();
                    fallback_eligible_cache.insert(cid.0, allowed);
                    allowed
                };
                if !ok {
                    continue;
                }
            }
        }
        let ledger_snap = state
            .handle
            .snapshot_table_ledger_async(m.table_id)
            .await
            .ok();
        let terminating = ledger_snap.as_ref().map(|s| s.terminating).unwrap_or(false);
        if let Ok(view) = state
            .handle
            .project_table_view_async(m.table_id, None)
            .await
        {
            let hero_seat = view
                .seats
                .iter()
                .flatten()
                .find(|s| s.player_id.0 == claims.sub.0 && !s.leaving_after_hand)
                .map(|s| s.seat);
            let is_hero_seated = hero_seat.is_some();
            if m.tournament_id.is_some() && !is_hero_seated {
                continue;
            }
            let is_hero_turn = hero_seat.is_some() && view.acting_seat == hero_seat;
            if m.tournament_id.is_none() && m.is_quick_seat {
                let is_pending = if is_hero_seated {
                    false
                } else if let Ok(actor) = state.handle.get_actor(m.table_id) {
                    actor
                        .inspect_quick_seat_match_state_async()
                        .await
                        .is_ok_and(|info| info.real_human_ids.contains(&UserId(claims.sub.0)))
                } else {
                    false
                };
                if !is_hero_seated && !is_pending {
                    continue;
                }
            } else if m.tournament_id.is_none() && m.club_id.is_none() {
                let is_owner_or_launcher =
                    m.owner_id.0 == claims.sub.0 || m.launched_by.0 == claims.sub.0;
                let participated = ledger_snap
                    .as_ref()
                    .map(|s| s.entries.iter().any(|p| p.user_id.0 == claims.sub.0))
                    .unwrap_or(false);
                if !is_owner_or_launcher && !is_hero_seated && !participated {
                    continue;
                }
            }
            let can_terminate = if m.tournament_id.is_some() {
                false
            } else if m.is_quick_seat {
                true
            } else if m.club_id.is_none() && m.launched_by.0 == claims.sub.0 {
                true
            } else if m.launched_by.0 == claims.sub.0 && preloaded_summary.is_some() {
                // `preloaded_summary` is populated only from active club memberships.
                true
            } else {
                match (m.club_id, preloaded_summary) {
                    (Some(_), Some(summary)) => match summary.role.as_str() {
                        "Owner" | "Admin" => true,
                        "Member" => false,
                        _ => {
                            let cid = summary.club_id.0;
                            if let Some(&cached) = club_terminate_cache.get(&cid) {
                                cached
                            } else {
                                let allowed = can_terminate_table(&state, &m, claims.sub).await;
                                club_terminate_cache.insert(cid, allowed);
                                allowed
                            }
                        }
                    },
                    (Some(cid), None) => {
                        if let Some(&cached) = club_terminate_cache.get(&cid.0) {
                            cached
                        } else {
                            let allowed = can_terminate_table(&state, &m, claims.sub).await;
                            club_terminate_cache.insert(cid.0, allowed);
                            allowed
                        }
                    }
                    (None, _) => can_terminate_table(&state, &m, claims.sub).await,
                }
            };
            let club_name = if let Some(summary) = preloaded_summary {
                let trimmed = summary.name.trim();
                (!trimmed.is_empty()).then(|| trimmed.to_owned())
            } else {
                resolve_club_name(&state, m.club_id, &mut club_names).await
            };
            let (launched_by_user_id, launched_by_name) =
                if m.is_quick_seat || m.tournament_id.is_some() {
                    (0u64, None)
                } else {
                    let hint = view
                        .seats
                        .iter()
                        .flatten()
                        .find(|s| s.player_id.0 == m.launched_by.0)
                        .map(|s| s.display_name.as_str());
                    let name = resolve_user_display_name_cached(
                        &state,
                        m.launched_by.0,
                        hint,
                        &mut launcher_names,
                    )
                    .await;
                    (m.launched_by.0, name)
                };
            rows.push(serde_json::json!({
                "table_id": m.table_id.0,
                "room_code": m.room_code,
                "club_id": m.club_id.map(|c| c.0),
                "club_name": club_name,
                "table_name": m.table_name,
                "variant": format_variant_wire(view.config.variant),
                "is_roe": view.config.variant.is_roe(),
                "require_buyin_approval": view.config.require_buyin_approval,
                "timebank_initial_ms": view.config.timebank_initial_ms,
                "timebank_max_chips": view.config.timebank_max_chips,
                "small_blind": view.config.small_blind,
                "big_blind": view.config.big_blind,
                "min_buyin": view.config.min_buyin,
                "max_buyin": view.config.max_buyin,
                "max_seats": view.config.max_seats,
                "seated_players": view.seats.iter().flatten().count(),
                "is_hero_seated": is_hero_seated,
                "is_hero_turn": is_hero_turn,
                "can_terminate": can_terminate,
                "terminating": terminating,
                "is_quick_seat": m.is_quick_seat,
                "tournament_id": m.tournament_id,
                "tournament_name": m.tournament_name,
                "created_at_ms": m.created_at_ms,
                "launched_by_user_id": launched_by_user_id,
                "launched_by_name": launched_by_name,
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

async fn is_table_floor_authorized(
    state: &ApiState,
    meta: &crate::actor::TableMetadata,
    user_id: AuthUserId,
) -> bool {
    if meta.is_quick_seat || meta.tournament_id.is_some() {
        return false;
    }
    if let Some(cid) = meta.club_id {
        if state
            .handle
            .services()
            .clubs
            .authorize_floor_action(
                AuthClubId(cid.0),
                user_id,
                FloorPermission::ManageTableFloor,
            )
            .await
            .is_ok()
        {
            return true;
        }
        if meta.co_host_user_ids.contains(&user_id.0) {
            return state
                .handle
                .services()
                .clubs
                .verify_table_join_eligible(AuthClubId(cid.0), user_id)
                .await
                .is_ok();
        }
        false
    } else {
        meta.owner_id.0 == user_id.0
            || meta.launched_by.0 == user_id.0
            || meta.co_host_user_ids.contains(&user_id.0)
    }
}

async fn can_manage_table_co_hosts(
    state: &ApiState,
    meta: &crate::actor::TableMetadata,
    user_id: AuthUserId,
) -> bool {
    if meta.is_quick_seat || meta.tournament_id.is_some() {
        return false;
    }
    if let Some(cid) = meta.club_id {
        if state
            .handle
            .services()
            .clubs
            .authorize_floor_action(
                AuthClubId(cid.0),
                user_id,
                FloorPermission::ManageTableFloor,
            )
            .await
            .is_ok()
        {
            return true;
        }
        if meta.launched_by.0 == user_id.0 && meta.co_host_user_ids.contains(&user_id.0) {
            return state
                .handle
                .services()
                .clubs
                .verify_table_join_eligible(AuthClubId(cid.0), user_id)
                .await
                .is_ok();
        }
        false
    } else {
        meta.owner_id.0 == user_id.0 || meta.launched_by.0 == user_id.0
    }
}

#[derive(Debug, Deserialize)]
struct AddCoHostPayload {
    user_id: u64,
}

async fn add_table_co_host_handler(
    headers: HeaderMap,
    Path(id_or_code): Path<String>,
    State(state): State<ApiState>,
    Json(body): Json<AddCoHostPayload>,
) -> Result<Response, ApiError> {
    set_table_co_host_inner(headers, id_or_code, state, body.user_id, true).await
}

async fn remove_table_co_host_handler(
    headers: HeaderMap,
    Path((id_or_code, target_user_id)): Path<(String, u64)>,
    State(state): State<ApiState>,
) -> Result<Response, ApiError> {
    set_table_co_host_inner(headers, id_or_code, state, target_user_id, false).await
}

async fn set_table_co_host_inner(
    headers: HeaderMap,
    id_or_code: String,
    state: ApiState,
    target_user_id: u64,
    promote: bool,
) -> Result<Response, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    if let Some(replay_resp) = maybe_fly_replay(&state, &headers, &id_or_code).await? {
        return Ok(replay_resp);
    }
    let tid = state
        .handle
        .resolve_table_id(&id_or_code)
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "not_found", "table not found"))?;
    tracing::Span::current().record("table_id", tid.0);
    let meta = state
        .handle
        .table_metadata(tid)
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "not_found", "table not found"))?;

    if meta.is_quick_seat {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "Co-hosts are unavailable on Quick Seat tables.",
        ));
    }
    let view = state.handle.project_table_view_async(tid, None).await?;
    if meta.tournament_id.is_some() || view.config.tournament_mode {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "tournament_table_managed",
            "Co-hosts are disabled on tournament tables.",
        ));
    }
    if !can_manage_table_co_hosts(&state, &meta, claims.sub).await {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "Only the table host, club owner, or club manager can manage co-hosts.",
        ));
    }
    if promote && target_user_id == claims.sub.0 {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "already_host",
            "You already have host or manager controls for this table.",
        ));
    }
    if !promote && target_user_id == claims.sub.0 {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "cannot_self_revoke",
            "You cannot remove your own table host status.",
        ));
    }
    if let Some(cid) = meta.club_id {
        if state
            .handle
            .services()
            .clubs
            .authorize_floor_action(
                AuthClubId(cid.0),
                AuthUserId(target_user_id),
                FloorPermission::ManageTableFloor,
            )
            .await
            .is_ok()
        {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "already_club_manager",
                "Club owners and managers already have full floor controls.",
            ));
        }
    }

    let mut display_name_hint: Option<String> = None;
    if promote {
        if let Some(cid) = meta.club_id {
            let _profile = state
                .handle
                .services()
                .clubs
                .verify_table_join_eligible(AuthClubId(cid.0), AuthUserId(target_user_id))
                .await
                .map_err(|_| {
                    ApiError::new(
                        StatusCode::BAD_REQUEST,
                        "invalid_co_host",
                        "Co-host must be an active member of this club.",
                    )
                })?;
        }
        let global_name = if let Some(pg_auth) = &state.pg_auth {
            pg_auth
                .get_user_profile(AuthUserId(target_user_id))
                .await
                .ok()
                .and_then(|(n, _)| poker_auth::normalize_player_name(&n))
        } else {
            state
                .handle
                .services()
                .auth
                .get_display_name(AuthUserId(target_user_id))
                .await
                .as_deref()
                .and_then(poker_auth::normalize_player_name)
        };
        if let Some(trimmed) = global_name {
            display_name_hint = Some(trimmed);
        }
    }

    let updated_ids = state
        .handle
        .set_table_co_host_async(tid, UserId(target_user_id), promote, display_name_hint)
        .await
        .map_err(|e| match e {
            crate::server::ServerError::Engine(msg) => {
                ApiError::new(StatusCode::BAD_REQUEST, "invalid_co_host", msg)
            }
            other => ApiError::from(other),
        })?;

    if let Some(pg_tables) = &state.pg_tables {
        if !meta.is_quick_seat {
            if let Err(err) = pg_tables
                .update_co_hosts(tid, serde_json::json!(&updated_ids))
                .await
            {
                tracing::warn!(
                    table_id = tid.0,
                    error = %err,
                    "failed to persist updated table co-hosts"
                );
            }
        }
    }

    Ok(Json(serde_json::json!({
        "table_id": tid.0,
        "user_id": target_user_id,
        "is_co_host": promote,
        "co_host_user_ids": updated_ids,
    }))
    .into_response())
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
    let meta = state.handle.table_metadata(tid);
    if let Some(meta) = &meta {
        if meta.tournament_id.is_some() {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "tournament_seating_managed",
                "Tournament seats are assigned automatically. Register or re-enter from the Tournament Lobby.",
            ));
        }
        if let Some(cid) = meta.club_id {
            let _profile = state
                .handle
                .services()
                .clubs
                .verify_table_join_eligible(AuthClubId(cid.0), claims.sub)
                .await?;
        } else {
            ensure_table_access(&state, tid, &id_or_code, claims.sub).await?;
        }
    }
    // Server-authoritative single global display name resolution:
    // 1. Global account display_name (pg_auth or in-memory auth)
    // 2. Fallback to client-supplied body.display_name only if no server record exists
    // 3. Deterministic random alias
    let resolved_name = if let Some(pg_auth) = &state.pg_auth {
        pg_auth
            .get_user_profile(claims.sub)
            .await
            .ok()
            .and_then(|(n, _)| poker_auth::normalize_player_name(&n))
            .or_else(|| {
                body.display_name
                    .as_deref()
                    .and_then(poker_auth::normalize_player_name)
            })
            .unwrap_or_else(|| poker_auth::random_poker_alias(claims.sub.0 ^ now_secs()))
    } else {
        state
            .handle
            .services()
            .auth
            .get_display_name(claims.sub)
            .await
            .as_deref()
            .and_then(poker_auth::normalize_player_name)
            .or_else(|| {
                body.display_name
                    .as_deref()
                    .and_then(poker_auth::normalize_player_name)
            })
            .unwrap_or_else(|| format!("Player {}", claims.sub.0))
    };
    let view = state
        .handle
        .project_table_view_async(tid, Some(UserId(claims.sub.0)))
        .await?;
    let floor_authorized = match &meta {
        Some(m) => is_table_floor_authorized(&state, m, claims.sub).await,
        None => false,
    };
    if view.config.require_buyin_approval && !floor_authorized {
        let now_ms_val = now_ms();
        if let (Some(req_min), Some(exp_ms)) = (
            view.viewer_rathole_min_buyin,
            view.viewer_rathole_expires_at_ms,
        ) {
            if exp_ms > now_ms_val && body.buyin < req_min {
                let rem_secs = exp_ms.saturating_sub(now_ms_val).div_ceil(1_000).max(1);
                let mins = rem_secs / 60;
                let secs = rem_secs % 60;
                let msg = if mins > 0 {
                    format!("Anti-rathole cooldown active: buy in for at least {req_min} chips or wait {mins}m {secs}s.")
                } else {
                    format!("Anti-rathole cooldown active: buy in for at least {req_min} chips or wait {secs}s.")
                };
                return Err(ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "rathole_cooldown",
                    msg,
                ));
            }
        }
        let req = state
            .handle
            .submit_chip_request_async(
                tid,
                ChipRequestKind::BuyIn,
                UserId(claims.sub.0),
                resolved_name,
                body.seat,
                body.buyin,
            )
            .await?;
        return Ok(Json(serde_json::json!({
            "table_id": tid.0,
            "seat": body.seat,
            "buyin": body.buyin,
            "pending_approval": true,
            "request_id": req.request_id,
        }))
        .into_response());
    }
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
    if let Err(e) = state
        .notification_hub
        .resolve_by_table(
            tid.0,
            &[
                "CLUB_TABLE_STARTED",
                "TOURNAMENT_STARTED",
                "TOURNAMENT_ENTRY_APPROVED",
            ],
            Some(claims.sub.0),
            "Seated",
            now_secs() as i64,
        )
        .await
    {
        tracing::warn!(
            table_id = tid.0,
            user_id = claims.sub.0,
            error = %e,
            "failed to resolve seated table notifications"
        );
    }
    Ok(Json(serde_json::json!({
        "table_id": tid.0,
        "seat": body.seat,
        "buyin": body.buyin,
        "pending_approval": false,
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
    ensure_table_access(&state, tid, &id_or_code, claims.sub).await?;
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
    // Accepted for backwards-compatible JSON deserialization; ignored server-side (SEC-03).
    #[serde(default)]
    #[allow(dead_code)]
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
    ensure_table_access(&state, tid, &id_or_code, claims.sub).await?;

    if body.amount == 0 {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_amount",
            "Top-up amount must be greater than 0",
        ));
    }

    let player_id = UserId(claims.sub.0);
    let meta = state.handle.table_metadata(tid);
    let before_view = state
        .handle
        .project_table_view_async(tid, Some(player_id))
        .await?;
    // SEC-01: Never allow free cash-table top-ups on tournament child tables.
    if meta.as_ref().is_some_and(|m| m.tournament_id.is_some()) || before_view.config.tournament_mode
    {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "tournament_topup_forbidden",
            "Direct top-ups are not allowed on tournament tables.",
        ));
    }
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
            format!(
                "Top-up exceeds table max buy-in ({max_buyin}). You can add up to {max_add} chips."
            ),
        ));
    }

    let floor_authorized = match &meta {
        Some(m) => is_table_floor_authorized(&state, m, claims.sub).await,
        None => false,
    };
    if before_view.config.require_buyin_approval && !floor_authorized {
        let req = state
            .handle
            .submit_chip_request_async(
                tid,
                ChipRequestKind::Reload,
                player_id,
                seat_before.display_name.clone(),
                seat_before.seat,
                body.amount,
            )
            .await?;
        return Ok(Json(serde_json::json!({
            "table_id": tid.0,
            "amount": body.amount,
            "pending": false,
            "pending_approval": true,
            "request_id": req.request_id,
            "stack": seat_before.stack,
            "pending_topup": seat_before.pending_topup,
        }))
        .into_response());
    }

    // SEC-03: Always generate grant_id server-side with disjoint namespace prefix (0xB000_...);
    // ignore any client-supplied body.grant_id.
    static NEXT_GRANT_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let t_ms = now_ms();
    let seq = NEXT_GRANT_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let grant_id = GrantId(
        0xB000_0000_0000_0000 | ((t_ms & 0xFFFF_FFFF) << 28) | (seq & 0x0FFF_FFFF),
    );

    let prev_pending = seat_before.pending_topup;
    state
        .handle
        .apply_table_command_async(
            tid,
            EngineCommand::ApplyStackGrant {
                player_id,
                amount: body.amount,
                grant_id,
                source: poker_core::StackGrantSource::External,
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
        "pending_approval": false,
        "stack": new_stack,
        "pending_topup": new_pending,
    }))
    .into_response())
}

async fn list_buyin_requests_handler(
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
    if !is_table_floor_authorized(&state, &meta, claims.sub).await {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "Only table hosts, club owners, or managers can view buy-in requests",
        ));
    }
    let requests = state.handle.list_chip_requests_async(tid).await?;
    let rows: Vec<_> = requests
        .into_iter()
        .map(|r| {
            serde_json::json!({
                "request_id": r.request_id,
                "kind": r.kind.as_str(),
                "user_id": r.user_id.0,
                "display_name": format_display_name_for_read(&r.display_name),
                "seat": r.seat,
                "amount": r.amount,
                "created_at_ms": r.created_at_ms,
            })
        })
        .collect();
    Ok(Json(serde_json::json!({ "requests": rows })).into_response())
}

#[derive(Deserialize)]
struct DecideBuyinRequestPayload {
    #[serde(alias = "approved")]
    approve: bool,
}

async fn decide_buyin_request_handler(
    headers: HeaderMap,
    Path((id_or_code, request_id)): Path<(String, u64)>,
    State(state): State<ApiState>,
    Json(body): Json<DecideBuyinRequestPayload>,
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
    if !is_table_floor_authorized(&state, &meta, claims.sub).await {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "Only table hosts, club owners, or managers can decide buy-in requests",
        ));
    }
    let decided = state
        .handle
        .decide_chip_request_async(tid, request_id, UserId(claims.sub.0), body.approve)
        .await?;
    let decision_label = if decided.approved {
        "Approved"
    } else {
        "Rejected"
    };
    if let Err(e) = state
        .notification_hub
        .resolve_by_table(
            tid.0,
            &["TABLE_BUYIN_REQUEST"],
            None,
            decision_label,
            now_secs() as i64,
        )
        .await
    {
        tracing::warn!(
            table_id = tid.0,
            request_id,
            error = %e,
            "failed to resolve TABLE_BUYIN_REQUEST"
        );
    }
    if decided.approved && decided.kind == ChipRequestKind::BuyIn {
        if let Err(e) = state
            .notification_hub
            .resolve_by_table(
                tid.0,
                &["CLUB_TABLE_STARTED"],
                Some(decided.user_id.0),
                "Seated",
                now_secs() as i64,
            )
            .await
        {
            tracing::warn!(
                table_id = tid.0,
                user_id = decided.user_id.0,
                error = %e,
                "failed to resolve CLUB_TABLE_STARTED on approved buy-in"
            );
        }
    }
    Ok(Json(serde_json::json!({
        "request_id": decided.request_id,
        "approved": decided.approved,
        "kind": decided.kind.as_str(),
        "user_id": decided.user_id.0,
        "amount": decided.amount,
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
    ensure_table_access(&state, tid, &id_or_code, claims.sub).await?;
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

#[cfg(test)]
fn read_os_seed_from_path(path: &std::path::Path) -> std::io::Result<[u8; 32]> {
    use std::io::Read;
    let mut seed = [0u8; 32];
    let mut f = std::fs::File::open(path)?;
    f.read_exact(&mut seed)?;
    Ok(seed)
}

#[cfg(test)]
fn generate_hand_seed() -> std::io::Result<[u8; 32]> {
    read_os_seed_from_path(std::path::Path::new("/dev/urandom"))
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
    ensure_table_access(&state, tid, &id_or_code, claims.sub).await?;
    // SEC-18: Require seated player or floor/owner role to trigger start-hand.
    let meta = state.handle.table_metadata(tid);
    let is_floor = match &meta {
        Some(m) => is_table_floor_authorized(&state, m, claims.sub).await,
        None => false,
    };
    if !is_floor {
        let is_seated = state
            .handle
            .project_table_view_async(tid, Some(UserId(claims.sub.0)))
            .await
            .is_ok_and(|v| {
                v.seats
                    .iter()
                    .flatten()
                    .any(|s| s.player_id.0 == claims.sub.0)
            });
        if !is_seated {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "forbidden",
                "Only seated players or table floor staff can start a hand.",
            ));
        }
    }
    let events = state
        .handle
        .start_hand_with_ceremony_async(tid, false)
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
    ensure_table_access(&state, tid, &id_or_code, claims.sub).await?;
    let meta = state.handle.table_metadata(tid);
    let can_terminate = match &meta {
        Some(m) if m.is_quick_seat => true,
        Some(m) => can_terminate_table(&state, m, claims.sub).await,
        None => false,
    };
    let view = state
        .handle
        .project_table_view_async(tid, Some(UserId(claims.sub.0)))
        .await?;
    let is_tournament = meta.as_ref().is_some_and(|m| m.tournament_id.is_some())
        || view.config.tournament_mode;
    let can_manage_floor = match &meta {
        Some(m) if !m.is_quick_seat && !is_tournament => {
            is_table_floor_authorized(&state, m, claims.sub).await
        }
        _ => false,
    };
    let can_manage_co_hosts = match &meta {
        Some(m) if !m.is_quick_seat && !is_tournament => {
            can_manage_table_co_hosts(&state, m, claims.sub).await
        }
        _ => false,
    };
    let co_host_user_ids: Vec<u64> = match &meta {
        Some(m) if !m.is_quick_seat && !is_tournament => m.co_host_user_ids.clone(),
        _ => Vec::new(),
    };
    let (launched_by_user_id, launched_by_name) = match &meta {
        Some(m) if !m.is_quick_seat && !is_tournament && m.launched_by.0 > 0 => {
            let hint = view
                .seats
                .iter()
                .flatten()
                .find(|s| s.player_id.0 == m.launched_by.0)
                .map(|s| s.display_name.as_str());
            let mut cache = HashMap::new();
            let name =
                resolve_user_display_name_cached(&state, m.launched_by.0, hint, &mut cache).await;
            (m.launched_by.0, name)
        }
        _ => (0u64, None),
    };
    let club_manager_user_ids: Vec<u64> = match &meta {
        Some(m) if !m.is_quick_seat && !is_tournament => {
            if let Some(cid) = m.club_id {
                let mut candidates: std::collections::HashSet<u64> = view
                    .seats
                    .iter()
                    .flatten()
                    .map(|s| s.player_id.0)
                    .filter(|&uid| uid > 0)
                    .collect();
                if m.launched_by.0 > 0 {
                    candidates.insert(m.launched_by.0);
                }
                resolve_table_club_manager_user_ids(&state, cid.0, &candidates).await
            } else {
                Vec::new()
            }
        }
        _ => Vec::new(),
    };
    let pot_total: u64 = view.pots.iter().map(|p| p.amount).sum::<u64>()
        + view
            .seats
            .iter()
            .flatten()
            .map(|s| s.street_bet)
            .sum::<u64>();
    Ok(Json(serde_json::json!({
        "table_id": view.table_id.0,
        "club_id": view.club_id.map(|c| c.0),
        "owner_id": meta.as_ref().map_or(0, |m| m.owner_id.0),
        "launched_by_user_id": launched_by_user_id,
        "launched_by_name": launched_by_name,
        "club_manager_user_ids": club_manager_user_ids,
        "room_code": meta.as_ref().and_then(|m| m.room_code.clone()),
        "table_name": meta.as_ref().map_or_else(|| format!("Table #{}", view.table_id.0), |m| m.table_name.clone()),
        "variant": format_variant_wire(view.config.variant),
        "is_roe": view.config.variant.is_roe(),
        "require_buyin_approval": view.config.require_buyin_approval,
        "timebank_initial_ms": view.config.timebank_initial_ms,
        "timebank_max_chips": view.config.timebank_max_chips,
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
        "can_manage_floor": can_manage_floor,
        "can_manage_co_hosts": can_manage_co_hosts,
        "co_host_user_ids": co_host_user_ids,
        "is_quick_seat": meta.as_ref().is_some_and(|m| m.is_quick_seat),
        "tournament_id": meta.as_ref().and_then(|m| m.tournament_id),
        "tournament_name": meta.as_ref().and_then(|m| m.tournament_name.clone()),
        "is_tournament_mode": view.config.tournament_mode,
    }))
    .into_response())
}

#[derive(Deserialize)]
struct HandsQuery {
    cursor: Option<u64>,
}

fn hand_summary_to_json(h: &poker_history::HandSummary) -> serde_json::Value {
    serde_json::json!({
        "hand_id": h.hand_id.0,
        "hand_number": h.hand_number,
        "timestamp_ms": h.timestamp_ms,
        "variant": format_variant_wire(h.variant),
        "small_blind": h.small_blind,
        "big_blind": h.big_blind,
        "total_pot": h.total_pot,
        "viewer_net_delta": h.viewer_net_delta,
        "viewer_hole_cards": h.viewer_hole_cards.iter().map(|c| c.map(|x| x.0)).collect::<Vec<Option<u8>>>(),
        "winner_names": h.winner_names.iter().map(|n| format_display_name_for_read(n)).collect::<Vec<String>>(),
        "winning_hand": h.winning_hand,
        "board_a": h.board_a.iter().map(|c| c.0).collect::<Vec<u8>>(),
        "went_to_showdown": h.went_to_showdown,
        "has_rabbit_hunt": h.has_rabbit_hunt,
        "bookmarked": h.bookmarked,
    })
}

async fn authorize_hand_replay_viewer(
    state: &ApiState,
    replay: &RedactedHandReplay,
    auth_user_id: AuthUserId,
    viewer: UserId,
) -> Result<(), ApiError> {
    // Hand ids are global and sequential, so authorize per hand: only participants of the hand
    // or members of the club that hosted it may view or bookmark it. Everyone else gets a plain
    // 404 so the endpoints cannot be used to probe which hand ids exist.
    let is_participant = replay
        .participants
        .iter()
        .any(|p| p.user_id == Some(viewer));
    if !is_participant {
        let services = state.handle.services();
        let is_club_member = match replay.club_id {
            Some(cid) => services
                .clubs
                .verify_table_join_eligible(AuthClubId(cid.0), auth_user_id)
                .await
                .is_ok(),
            None => false,
        };
        if !is_club_member {
            return Err(HistoryError::NotFound.into());
        }
    }
    Ok(())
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
    if state.handle.table_metadata(tid).is_some() {
        ensure_table_access(&state, tid, &id_or_code, claims.sub).await?;
    } else {
        ensure_club_table_member_any(&state, tid, claims.sub).await?;
    }
    let services = state.handle.services();
    services.history_query.flush_pending().await;
    let list = services
        .history_query
        .list_session_hands(tid, UserId(claims.sub.0), q.cursor)
        .await?;
    let json_list: Vec<_> = list.iter().map(hand_summary_to_json).collect();
    let (table_created_at_ms, table_terminated_at_ms) =
        if let Some(meta) = state.handle.table_metadata(tid) {
            (Some(meta.created_at_ms), None)
        } else if let Some(pg_tables) = &state.pg_tables {
            if let Ok(Some(rec)) = pg_tables.get_table_record(tid).await {
                (Some(rec.created_at_ms), rec.terminated_at_ms)
            } else {
                (None, None)
            }
        } else if let Some(rec) = state.handle.get_terminated_table_in_memory(tid) {
            (Some(rec.meta.created_at_ms), Some(rec.terminated_at_ms))
        } else {
            (None, None)
        };
    Ok(Json(serde_json::json!({
        "hands": json_list,
        "table_created_at_ms": table_created_at_ms,
        "table_terminated_at_ms": table_terminated_at_ms,
    }))
    .into_response())
}

async fn list_bookmarked_hands_handler(
    headers: HeaderMap,
    State(state): State<ApiState>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    let services = state.handle.services();
    let viewer = UserId(claims.sub.0);
    services.history_query.flush_pending().await;
    let list = services.history_query.list_bookmarked_hands(viewer).await?;

    let mut table_names: HashMap<poker_core::TableId, String> = HashMap::new();
    let mut missing_table_ids: Vec<poker_core::TableId> = Vec::new();
    let mut seen_tables: std::collections::HashSet<poker_core::TableId> =
        std::collections::HashSet::new();
    let mut club_ids: Vec<AuthClubId> = Vec::new();
    let mut seen_clubs: std::collections::HashSet<AuthClubId> = std::collections::HashSet::new();

    for h in &list {
        if seen_tables.insert(h.table_id) {
            if let Some(meta) = state.handle.table_metadata(h.table_id) {
                let trimmed = meta.table_name.trim();
                if !trimmed.is_empty() {
                    table_names.insert(h.table_id, trimmed.to_owned());
                }
            } else if let Some(rec) = state.handle.get_terminated_table_in_memory(h.table_id) {
                let trimmed = rec.meta.table_name.trim();
                if !trimmed.is_empty() {
                    table_names.insert(h.table_id, trimmed.to_owned());
                }
            } else {
                missing_table_ids.push(h.table_id);
            }
        }
        if let Some(cid) = h.club_id {
            let auth_cid = AuthClubId(cid.0);
            if seen_clubs.insert(auth_cid) {
                club_ids.push(auth_cid);
            }
        }
    }

    if !missing_table_ids.is_empty() {
        if let Some(pg_tables) = &state.pg_tables {
            if let Ok(resolved) = pg_tables.get_table_names_by_ids(&missing_table_ids).await {
                table_names.extend(resolved);
            }
        }
    }
    let club_names: HashMap<AuthClubId, String> = if !club_ids.is_empty() {
        if let Some(pg_club) = &state.pg_club {
            pg_club
                .get_club_names_by_ids(&club_ids)
                .await
                .unwrap_or_default()
        } else {
            HashMap::new()
        }
    } else {
        HashMap::new()
    };

    let json_list: Vec<_> = list
        .iter()
        .map(|h| {
            let mut obj = hand_summary_to_json(h);
            let table_name = table_names.get(&h.table_id).cloned();
            let club_name = h
                .club_id
                .and_then(|c| club_names.get(&AuthClubId(c.0)).cloned());
            if let Some(map) = obj.as_object_mut() {
                map.insert("table_id".to_owned(), serde_json::json!(h.table_id.0));
                map.insert(
                    "club_id".to_owned(),
                    serde_json::json!(h.club_id.map(|c| c.0)),
                );
                map.insert("table_name".to_owned(), serde_json::json!(table_name));
                map.insert("club_name".to_owned(), serde_json::json!(club_name));
            }
            obj
        })
        .collect();

    Ok(Json(serde_json::json!({
        "hands": json_list,
        "limit": poker_history::MAX_BOOKMARKS_PER_USER,
    })))
}

async fn bookmark_hand_handler(
    headers: HeaderMap,
    Path(hand_id): Path<u64>,
    State(state): State<ApiState>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    let services = state.handle.services();
    let viewer = UserId(claims.sub.0);
    services.history_query.flush_pending().await;
    let replay = services
        .history_query
        .get_hand_replay(HandId(hand_id), viewer)
        .await?;
    authorize_hand_replay_viewer(&state, &replay, claims.sub, viewer).await?;
    services
        .history_query
        .bookmark_hand(HandId(hand_id), viewer)
        .await?;
    Ok(Json(serde_json::json!({
        "hand_id": hand_id,
        "bookmarked": true,
    })))
}

async fn unbookmark_hand_handler(
    headers: HeaderMap,
    Path(hand_id): Path<u64>,
    State(state): State<ApiState>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    let services = state.handle.services();
    services
        .history_query
        .unbookmark_hand(HandId(hand_id), UserId(claims.sub.0))
        .await?;
    Ok(Json(serde_json::json!({
        "hand_id": hand_id,
        "bookmarked": false,
    })))
}

async fn get_hand_replay_handler(
    headers: HeaderMap,
    Path(hand_id): Path<u64>,
    State(state): State<ApiState>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    let services = state.handle.services();
    let viewer = UserId(claims.sub.0);
    services.history_query.flush_pending().await;
    let replay = services
        .history_query
        .get_hand_replay(HandId(hand_id), viewer)
        .await?;
    authorize_hand_replay_viewer(&state, &replay, claims.sub, viewer).await?;
    let bookmarked = services
        .history_query
        .is_hand_bookmarked(HandId(hand_id), viewer)
        .await?;
    let mut json = build_hand_replay_json(&replay, services);
    if let Some(obj) = json.as_object_mut() {
        obj.insert("bookmarked".to_owned(), serde_json::json!(bookmarked));
    }
    Ok(Json(json))
}

async fn get_shared_hand_replay_handler(
    Path(slug): Path<String>,
    State(state): State<ApiState>,
) -> Result<impl IntoResponse, ApiError> {
    let services = state.handle.services();
    services.history_query.flush_pending().await;
    let replay = services
        .history_query
        .get_public_share_replay(&slug)
        .await?;
    let mut json = build_hand_replay_json(&replay, services);
    if let Some(obj) = json.as_object_mut() {
        obj.insert("bookmarked".to_owned(), serde_json::json!(false));
    }
    Ok(Json(json))
}

fn build_hand_replay_json(
    replay: &RedactedHandReplay,
    services: &crate::server::ServerServices,
) -> serde_json::Value {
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
                "display_name": format_display_name_for_read(&p.display_name),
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
            poker_core::TimelineEventKind::ShowdownEval { seat, category, .. } => {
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
                    .map(|p| format_display_name_for_read(&p.display_name))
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

    let revealed_player_count = replay
        .participants
        .iter()
        .filter(|p| p.hole_cards.iter().any(|c| c.is_some()))
        .count();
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
        if replay.is_bomb_pot {
            if visible_hole.len() == 4 && board.len() == 5 {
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
            } else {
                None
            }
        } else {
            match replay.variant {
                poker_core::Variant::Nlh | poker_core::Variant::Roe if visible_hole.len() == 2 => {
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
                poker_core::Variant::Plo5 if visible_hole.len() == 5 && board.len() == 5 => {
                    poker_eval::eval_plo5(
                        [
                            visible_hole[0],
                            visible_hole[1],
                            visible_hole[2],
                            visible_hole[3],
                            visible_hole[4],
                        ],
                        [board[0], board[1], board[2], board[3], board[4]],
                    )
                    .ok()
                }
                _ => None,
            }
        }
    };

    let board_a_seats_ref = if board_a_winner_seats.is_empty() {
        &winner_seats
    } else {
        &board_a_winner_seats
    };
    let evaluated_winner_a = eval_for_board(&replay.board_a, board_a_seats_ref);
    let had_showdown = !winning_categories.is_empty()
        || (replay.board_a.len() >= 5
            && revealed_player_count >= 2
            && evaluated_winner_a.is_some());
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

    // Only expose the full runout cards + salt when the runout was legitimately dealt to river
    // (or revealed via rabbit hunt); otherwise return only the commitment hash so preflop/early
    // folds do not leak undealt cards for free.
    let board_b_complete = !replay.is_double_board && !replay.is_run_it_twice
        || replay.board_b.as_ref().is_some_and(|b| b.len() >= 5);
    let runout_revealed =
        (replay.board_a.len() >= 5 && board_b_complete) || !replay.rabbit_hunt_cards.is_empty();

    let fairness_json = match (&replay.fairness_hash, &replay.fairness_salt) {
        (Some(hash), Some(salt)) if !hash.is_empty() && !salt.is_empty() && runout_revealed => {
            let runout_strs: Vec<String> = replay
                .fairness_runout
                .iter()
                .map(|c| c.to_string())
                .collect();
            let runout_cards: Vec<u8> = replay.fairness_runout.iter().map(|c| c.0).collect();
            let preimage = poker_eval::format_fairness_preimage(&replay.fairness_runout, salt);
            serde_json::json!({
                "hash": hash,
                "runout": runout_strs,
                "runout_cards": runout_cards,
                "salt": salt,
                "preimage": preimage,
            })
        }
        (Some(hash), _) if !hash.is_empty() => serde_json::json!({
            "hash": hash,
        }),
        _ => serde_json::Value::Null,
    };

    // SECURITY: never serialize `server_seed`, `final_seed` or any `client_secret`. The final seed
    // fully determines the shuffled deck, so publishing it (even after the hand) lets anyone rebuild
    // every folded/mucked hole hand. Only the public commitments and the server-computed
    // verification verdict are exposed.
    let seed_ceremony_json = match &replay.seed_proof {
        Some(proof) => {
            let verification = crate::fairness::verify_redacted_replay_deal(replay);
            let contribs: Vec<serde_json::Value> = proof
                .contributions
                .iter()
                .map(|c| {
                    let mut obj = serde_json::json!({
                        "seat": c.seat,
                        "client_commit": c.client_commit,
                        "verified": c.verified,
                    });
                    if !replay.anonymized {
                        obj["player_id"] = serde_json::json!(c.player_id.0);
                    }
                    obj
                })
                .collect();
            serde_json::json!({
                "server_commit": proof.server_commit,
                "contributions": contribs,
                "verification": verification,
            })
        }
        None => serde_json::Value::Null,
    };

    serde_json::json!({
        "hand_id": replay.hand_id.0,
        "hand_number": replay.display_hand_number(),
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
        "fairness": fairness_json,
        "seed_ceremony": seed_ceremony_json,
    })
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
    let opts = ShareOptions {
        anonymize_names: body.anonymize_names,
        show_sharer_hole_cards: body.show_sharer_hole_cards,
    };
    services.history_query.flush_pending().await;
    let slug = services
        .history_query
        .create_share_link(HandId(hand_id), UserId(claims.sub.0), opts)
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
        "delinquent": snap.delinquent,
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

async fn get_billing_catalog_handler(
    headers: HeaderMap,
    State(state): State<ApiState>,
) -> Result<impl IntoResponse, ApiError> {
    let _claims = authenticate_bearer(&headers, &state).await?;
    let packs: Vec<serde_json::Value> = CatalogPack::mvp_catalog()
        .into_iter()
        .map(|p| {
            serde_json::json!({
                "sku": p.sku,
                "title": p.title,
                "subtitle": p.subtitle,
                "centi_credits": p.centi_credits,
                "credits": p.credits,
                "estimated_hours": p.estimated_hours,
                "display_price": p.display_price,
                "currency": p.currency,
                "badge": p.badge,
            })
        })
        .collect();
    Ok(Json(serde_json::json!({
        "hourly_rate_centi_credits": STANDARD_HOURLY_CENTI_CREDITS,
        "tick_cost_centi_credits": STANDARD_TICK_CENTI_CREDITS,
        "tick_duration_secs": BILLING_TICK_DURATION_SECS,
        "starter_grant_centi_credits": STARTER_GRANT_CENTI_CREDITS,
        "preflight_min_centi_credits": TableTier::Standard.preflight_required_credits(),
        "beta_purchase_enabled": state.config.allow_beta_purchase,
        "packs": packs,
    })))
}

fn normalize_promo_code_input(raw: &str) -> Result<String, ApiError> {
    let code = raw.trim().to_ascii_uppercase();
    if code.is_empty()
        || code.len() > 64
        || !code
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
    {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_promo_code",
            "promo code must be 1..=64 characters of [A-Z0-9_-]",
        ));
    }
    Ok(code)
}

#[derive(Deserialize)]
struct RedeemPromoPayload {
    code: String,
}

async fn redeem_promo_handler(
    headers: HeaderMap,
    client_ip: Option<Extension<ClientIp>>,
    State(state): State<ApiState>,
    Json(body): Json<RedeemPromoPayload>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    // SEC-07: Enforce remote_config.billing.promo_redemption_enabled server-side.
    let platform = headers.get("x-platform").and_then(|v| v.to_str().ok());
    if !state
        .remote_config
        .promo_redemption_enabled(&state.config, platform)
        .await
    {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "promo_redemption_disabled",
            "Promo code redemption is currently disabled.",
        ));
    }
    // SEC-08: Block promo redemption for recreated tombstoned identities.
    if let Some(pg_auth) = state.pg_auth.as_ref() {
        if pg_auth.is_identity_tombstoned(claims.sub).await? {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "promo_not_eligible",
                "This account is not eligible for promo code redemptions.",
            ));
        }
    }
    let ip = client_ip
        .map(|Extension(ClientIp(addr))| addr)
        .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
    if !state.redeem_limiter.allow(claims.sub.0, ip) {
        telemetry::inc_rate_limit_rejected("redeem");
        return Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "promo redemption rate limit exceeded",
        ));
    }
    let code = normalize_promo_code_input(&body.code)?;
    let uid = BillingUserId::from(claims.sub.0.to_string());
    let outcome = state
        .handle
        .services()
        .billing
        .redeem_promo_code(uid, code, now_secs())
        .await?;
    if outcome.credited_amount > 0 {
        if let Err(e) = state
            .notification_hub
            .resolve_for_user_kind(
                claims.sub.0,
                &["LOW_HOSTING_CREDITS"],
                "Topped Up",
                now_secs() as i64,
            )
            .await
        {
            tracing::warn!(
                user_id = claims.sub.0,
                error = %e,
                "failed to resolve LOW_HOSTING_CREDITS after promo redeem"
            );
        }
    }
    Ok(Json(serde_json::json!({
        "owner_id": claims.sub.0,
        "code": outcome.code,
        "credited_centi_credits": outcome.credited_amount,
        "new_balance_centi_credits": outcome.new_balance,
    })))
}

fn provider_wire_name(provider: ReceiptProvider) -> &'static str {
    match provider {
        ReceiptProvider::BetaSandbox => "beta_sandbox",
        ReceiptProvider::GooglePlay => "google_play",
        ReceiptProvider::AppleIap => "apple_iap",
        ReceiptProvider::WebCheckout => "web_checkout",
        ReceiptProvider::StarterGrant => "starter_grant",
    }
}

fn parse_purchase_provider(raw: Option<&str>) -> Result<ReceiptProvider, ApiError> {
    let s = raw.unwrap_or("beta_sandbox").trim();
    match s {
        "beta_sandbox" => Ok(ReceiptProvider::BetaSandbox),
        "google_play" => Ok(ReceiptProvider::GooglePlay),
        "apple_iap" => Ok(ReceiptProvider::AppleIap),
        "web_checkout" => Ok(ReceiptProvider::WebCheckout),
        other => Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_receipt",
            format!("unsupported purchase provider '{other}'"),
        )),
    }
}

fn parse_iap_receipt_provider(raw: &str) -> Result<ReceiptProvider, ApiError> {
    match raw.trim() {
        "google_play" => Ok(ReceiptProvider::GooglePlay),
        "apple_iap" => Ok(ReceiptProvider::AppleIap),
        "web_checkout" => Ok(ReceiptProvider::WebCheckout),
        other => Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_receipt",
            format!("unsupported receipt provider '{other}'"),
        )),
    }
}

#[derive(Deserialize)]
struct PurchaseCreditsPayload {
    product_sku: String,
    #[serde(default)]
    idempotency_key: Option<String>,
    #[serde(default)]
    provider: Option<String>,
    #[serde(default)]
    external_tx_id: Option<String>,
    #[serde(default)]
    payload_token: Option<String>,
    #[serde(default)]
    issued_at_secs: Option<u64>,
}

async fn purchase_credits_handler(
    headers: HeaderMap,
    State(state): State<ApiState>,
    Json(body): Json<PurchaseCreditsPayload>,
) -> Result<impl IntoResponse, ApiError> {
    static NEXT_BETA_TX_SEQ: AtomicU64 = AtomicU64::new(1);

    let claims = authenticate_bearer(&headers, &state).await?;
    let provider = parse_purchase_provider(body.provider.as_deref())?;
    let sku = body.product_sku.trim().to_owned();
    if !CreditPack::mvp_catalog().iter().any(|p| p.sku == sku) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_receipt",
            format!("unknown_sku: '{sku}'"),
        ));
    }

    if provider == ReceiptProvider::BetaSandbox && !state.config.allow_beta_purchase {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "beta_purchase_disabled",
            "Beta sandbox purchases are disabled on this server",
        ));
    }

    let (external_tx_id, payload_token) = if provider == ReceiptProvider::BetaSandbox {
        let tx_id = body
            .idempotency_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                body.external_tx_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            })
            .map(str::to_owned)
            .unwrap_or_else(|| {
                let seq = NEXT_BETA_TX_SEQ.fetch_add(1, Ordering::Relaxed);
                format!("beta-{}-{}-{seq}", claims.sub.0, now_ms())
            });
        let token = body
            .payload_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("beta-sandbox-ok")
            .to_owned();
        (tx_id, token)
    } else {
        let tx_id = body
            .external_tx_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_receipt",
                    "external_tx_id is required",
                )
            })?
            .to_owned();
        let token = body
            .payload_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_receipt",
                    "payload_token is required",
                )
            })?
            .to_owned();
        (tx_id, token)
    };

    let raw = RawReceipt {
        provider,
        external_tx_id: external_tx_id.clone(),
        owner_id: BillingUserId::from(claims.sub.0.to_string()),
        product_sku: sku.clone(),
        payload_token,
        issued_at_secs: body.issued_at_secs.unwrap_or_else(now_secs),
    };
    let outcome = state
        .handle
        .services()
        .billing
        .verify_and_grant_receipt(raw)
        .await?;
    if !outcome.already_processed && outcome.credited_amount > 0 {
        if let Err(e) = state
            .notification_hub
            .resolve_for_user_kind(
                claims.sub.0,
                &["LOW_HOSTING_CREDITS"],
                "Topped Up",
                now_secs() as i64,
            )
            .await
        {
            tracing::warn!(
                user_id = claims.sub.0,
                error = %e,
                "failed to resolve LOW_HOSTING_CREDITS after purchase"
            );
        }
    }

    Ok(Json(serde_json::json!({
        "owner_id": claims.sub.0,
        "provider": provider_wire_name(provider),
        "product_sku": sku,
        "external_tx_id": external_tx_id,
        "credited_centi_credits": outcome.credited_amount,
        "new_balance_centi_credits": outcome.new_balance,
        "already_processed": outcome.already_processed,
    })))
}

#[derive(Deserialize)]
struct SubmitReceiptPayload {
    provider: String,
    external_tx_id: String,
    product_sku: String,
    payload_token: String,
    #[serde(default)]
    issued_at_secs: Option<u64>,
}

async fn submit_receipt_handler(
    headers: HeaderMap,
    State(state): State<ApiState>,
    Json(body): Json<SubmitReceiptPayload>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    let provider = parse_iap_receipt_provider(&body.provider)?;
    let external_tx_id = body.external_tx_id.trim().to_owned();
    let product_sku = body.product_sku.trim().to_owned();
    let payload_token = body.payload_token.trim().to_owned();
    if external_tx_id.is_empty() || product_sku.is_empty() || payload_token.is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_receipt",
            "external_tx_id, product_sku, and payload_token must be non-empty",
        ));
    }

    let raw = RawReceipt {
        provider,
        external_tx_id: external_tx_id.clone(),
        owner_id: BillingUserId::from(claims.sub.0.to_string()),
        product_sku: product_sku.clone(),
        payload_token,
        issued_at_secs: body.issued_at_secs.unwrap_or_else(now_secs),
    };
    let outcome = state
        .handle
        .services()
        .billing
        .verify_and_grant_receipt(raw)
        .await?;
    if !outcome.already_processed && outcome.credited_amount > 0 {
        if let Err(e) = state
            .notification_hub
            .resolve_for_user_kind(
                claims.sub.0,
                &["LOW_HOSTING_CREDITS"],
                "Topped Up",
                now_secs() as i64,
            )
            .await
        {
            tracing::warn!(
                user_id = claims.sub.0,
                error = %e,
                "failed to resolve LOW_HOSTING_CREDITS after receipt grant"
            );
        }
    }

    Ok(Json(serde_json::json!({
        "owner_id": claims.sub.0,
        "provider": provider_wire_name(provider),
        "product_sku": product_sku,
        "external_tx_id": external_tx_id,
        "credited_centi_credits": outcome.credited_amount,
        "new_balance_centi_credits": outcome.new_balance,
        "already_processed": outcome.already_processed,
    })))
}

#[derive(Deserialize)]
struct BillingHistoryQueryParams {
    limit: Option<u32>,
    before_entry_id: Option<i64>,
    kind: Option<String>,
}

async fn get_billing_history_handler(
    headers: HeaderMap,
    Query(q): Query<BillingHistoryQueryParams>,
    State(state): State<ApiState>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    let limit = q.limit.unwrap_or(30).clamp(1, 100) as usize;
    let before_entry_id = match q.before_entry_id {
        None => None,
        Some(v) if v > 0 => Some(v as u64),
        Some(_) => Some(0),
    };
    let filter = match q.kind.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        None | Some("all") => CreditLedgerFilter::All,
        Some("credits") => CreditLedgerFilter::CreditsOnly,
        Some("charges") => CreditLedgerFilter::ChargesOnly,
        Some("starter_grant") => CreditLedgerFilter::Kind(CreditLedgerKind::StarterGrant),
        Some("pack_purchase") => CreditLedgerFilter::Kind(CreditLedgerKind::PackPurchase),
        Some("promo_redemption") => CreditLedgerFilter::Kind(CreditLedgerKind::PromoRedemption),
        Some("table_tick") => CreditLedgerFilter::Kind(CreditLedgerKind::TableTick),
        Some("refund_reversal") => CreditLedgerFilter::Kind(CreditLedgerKind::RefundReversal),
        Some(other) => {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_filter",
                format!("unknown history filter '{other}'"),
            ));
        }
    };

    let uid = BillingUserId::from(claims.sub.0.to_string());
    let page = state
        .handle
        .services()
        .billing
        .list_credit_history(CreditHistoryQuery {
            owner_id: uid,
            limit,
            before_entry_id,
            filter,
        })
        .await?;

    let mut table_names: HashMap<u64, Option<String>> = HashMap::new();
    let mut entries = Vec::with_capacity(page.entries.len());
    for e in page.entries {
        let table_name =
            resolve_table_name_for_billing(&state, e.table_id.as_deref(), &mut table_names).await;
        entries.push(serde_json::json!({
            "entry_id": e.entry_id,
            "delta_centi_credits": e.delta_centi,
            "balance_after_centi_credits": e.balance_after_centi,
            "kind": e.kind.as_str(),
            "reason": e.reason,
            "table_id": e.table_id,
            "table_name": table_name,
            "created_at_secs": e.created_at_secs,
        }));
    }

    Ok(Json(serde_json::json!({
        "owner_id": claims.sub.0,
        "balance_centi_credits": page.balance,
        "entries": entries,
        "next_cursor": page.next_cursor,
        "has_more": page.has_more,
    })))
}

const fn default_promo_active() -> bool {
    true
}

#[derive(Deserialize)]
struct CreatePromoCodePayload {
    code: String,
    amount_centi_credits: u64,
    #[serde(default)]
    max_redemptions: Option<u32>,
    #[serde(default)]
    expires_at_secs: Option<u64>,
    #[serde(default = "default_promo_active")]
    active: bool,
    #[serde(default)]
    description: String,
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    // SEC-24: Hash both inputs with SHA-256 first to eliminate length side-channel.
    let da = poker_auth::sha256(a);
    let db = poker_auth::sha256(b);
    let mut diff = 0u8;
    for (&x, &y) in da.iter().zip(db.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

async fn create_promo_code_handler(
    headers: HeaderMap,
    client_ip: Option<Extension<ClientIp>>,
    State(state): State<ApiState>,
    Json(body): Json<CreatePromoCodePayload>,
) -> Result<impl IntoResponse, ApiError> {
    let ip = client_ip
        .map(|Extension(c)| c.0)
        .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
    if !state.admin_limiter.allow(ip) {
        telemetry::inc_rate_limit_rejected("admin");
        return Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "Too many admin requests. Please try again shortly.",
        ));
    }
    let header_secret = headers
        .get("x-admin-secret")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    // SEC-24: Never allow unauthenticated admin access even when allow_dev_login is enabled.
    let authorized = match &state.config.promo_admin_secret {
        Some(expected) => header_secret
            .is_some_and(|provided| constant_time_eq(expected.as_bytes(), provided.as_bytes())),
        None => false,
    };
    if !authorized {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "promo code creation is forbidden",
        ));
    }

    let code = normalize_promo_code_input(&body.code)?;
    if body.amount_centi_credits == 0 {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_input",
            "amount_centi_credits must be greater than zero",
        ));
    }
    if body.max_redemptions == Some(0) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_input",
            "max_redemptions must be greater than zero when specified",
        ));
    }

    state
        .handle
        .services()
        .billing
        .create_promo_code(PromoCodeConfig {
            code: code.clone(),
            amount_centi: body.amount_centi_credits,
            max_redemptions: body.max_redemptions,
            expires_at_secs: body.expires_at_secs,
            active: body.active,
            description: body.description.clone(),
            created_at_secs: now_secs(),
        })
        .await?;

    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({
            "code": code,
            "amount_centi_credits": body.amount_centi_credits,
            "max_redemptions": body.max_redemptions,
            "expires_at_secs": body.expires_at_secs,
            "active": body.active,
            "description": body.description,
        })),
    ))
}

#[derive(Deserialize)]
struct AppleWebhookPayload {
    #[serde(rename = "signedPayload")]
    signed_payload: String,
}

fn map_webhook_verify_error(err: WebhookVerifyError) -> ApiError {
    match err {
        WebhookVerifyError::Unauthorized(msg) => {
            ApiError::new(StatusCode::UNAUTHORIZED, "invalid_webhook_signature", msg)
        }
        WebhookVerifyError::BadRequest(msg) => {
            ApiError::new(StatusCode::BAD_REQUEST, "bad_request", msg)
        }
    }
}

fn revoke_outcome_response(outcome: RevokeReceiptOutcome, fallback_tx_id: &str) -> Response {
    match outcome {
        RevokeReceiptOutcome::Revoked {
            owner_id,
            external_tx_id,
            reversed_centi,
            deducted_centi,
            new_balance,
            delinquent,
        } => Json(serde_json::json!({
            "status": "revoked",
            "revoked": true,
            "already_processed": false,
            "owner_id": owner_id.0,
            "external_tx_id": external_tx_id,
            "reversed_centi_credits": reversed_centi,
            "deducted_centi_credits": deducted_centi,
            "new_balance": new_balance,
            "delinquent": delinquent,
        }))
        .into_response(),
        RevokeReceiptOutcome::AlreadyRevoked {
            owner_id,
            external_tx_id,
            current_balance,
            delinquent,
        } => Json(serde_json::json!({
            "status": "already_processed",
            "revoked": true,
            "already_processed": true,
            "owner_id": owner_id.0,
            "external_tx_id": external_tx_id,
            "new_balance": current_balance,
            "delinquent": delinquent,
        }))
        .into_response(),
        RevokeReceiptOutcome::NotFound => Json(serde_json::json!({
            "status": "ignored",
            "revoked": false,
            "already_processed": false,
            "reason": "receipt_not_found",
            "external_tx_id": fallback_tx_id,
        }))
        .into_response(),
    }
}

fn revoke_outcome_response_with_subscription(
    outcome: RevokeReceiptOutcome,
    fallback_tx_id: &str,
    subscription_revoked: bool,
) -> Response {
    match outcome {
        RevokeReceiptOutcome::NotFound if subscription_revoked => Json(serde_json::json!({
            "status": "revoked",
            "revoked": true,
            "already_processed": false,
            "subscription_updated": true,
            "external_tx_id": fallback_tx_id,
        }))
        .into_response(),
        other => revoke_outcome_response(other, fallback_tx_id),
    }
}

async fn apple_webhook_handler(
    State(state): State<ApiState>,
    raw_body: Bytes,
) -> Result<Response, ApiError> {
    let body: AppleWebhookPayload = serde_json::from_slice(&raw_body).map_err(|e| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "bad_request",
            format!("invalid Apple webhook JSON: {e}"),
        )
    })?;
    let signed_payload = body.signed_payload.trim();
    if signed_payload.is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "bad_request",
            "signedPayload must be non-empty",
        ));
    }

    let notif = state
        .receipt_verifier
        .verify_apple_notification_v2(signed_payload)
        .map_err(map_webhook_verify_error)?;

    let mut tx_ids = Vec::with_capacity(2);
    if let Some(orig) = notif
        .original_transaction_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        tx_ids.push(orig.to_owned());
    }
    if !notif.transaction_id.trim().is_empty()
        && !tx_ids.iter().any(|id| id == notif.transaction_id.trim())
    {
        tx_ids.push(notif.transaction_id.trim().to_owned());
    }

    let now = now_secs();
    match notif.notification_type.as_str() {
        "REFUND" | "REVOKE" => {
            let outcome = state
                .handle
                .services()
                .billing
                .revoke_receipt(RevokeReceiptRequest {
                    provider: ReceiptProvider::AppleIap,
                    external_tx_id: Some(notif.transaction_id.clone()),
                    token_hash: None,
                    reason: format!("Apple {} ({})", notif.notification_type, notif.product_id),
                    revoked_at_secs: now,
                })
                .await?;
            let sub_revoked = state
                .stats
                .apply_subscription_webhook_status(
                    "apple_sub",
                    &tx_ids,
                    "revoked",
                    notif.revocation_date_secs,
                    now,
                )
                .await?;
            Ok(revoke_outcome_response_with_subscription(
                outcome,
                &notif.transaction_id,
                sub_revoked,
            ))
        }
        "EXPIRED" | "GRACE_PERIOD_EXPIRED" => {
            let updated = state
                .stats
                .apply_subscription_webhook_status(
                    "apple_sub",
                    &tx_ids,
                    "expired",
                    notif.expires_date_secs,
                    now,
                )
                .await?;
            Ok(Json(serde_json::json!({
                "status": "processed",
                "revoked": false,
                "already_processed": false,
                "subscription_status": "expired",
                "subscription_updated": updated,
                "notification_type": notif.notification_type,
                "notification_uuid": notif.notification_uuid,
            }))
            .into_response())
        }
        "DID_FAIL_TO_RENEW" => {
            let sub_status = if notif.subtype.as_deref() == Some("GRACE_PERIOD") {
                "grace"
            } else {
                "expired"
            };
            let updated = state
                .stats
                .apply_subscription_webhook_status(
                    "apple_sub",
                    &tx_ids,
                    sub_status,
                    notif.expires_date_secs,
                    now,
                )
                .await?;
            Ok(Json(serde_json::json!({
                "status": "processed",
                "revoked": false,
                "already_processed": false,
                "subscription_status": sub_status,
                "subscription_updated": updated,
                "notification_type": notif.notification_type,
                "notification_uuid": notif.notification_uuid,
            }))
            .into_response())
        }
        "DID_RENEW" | "SUBSCRIBED" => {
            let updated = state
                .stats
                .apply_subscription_webhook_status(
                    "apple_sub",
                    &tx_ids,
                    "active",
                    notif.expires_date_secs,
                    now,
                )
                .await?;
            Ok(Json(serde_json::json!({
                "status": "processed",
                "revoked": false,
                "already_processed": false,
                "subscription_status": "active",
                "subscription_updated": updated,
                "notification_type": notif.notification_type,
                "notification_uuid": notif.notification_uuid,
            }))
            .into_response())
        }
        other => Ok(Json(serde_json::json!({
            "status": "ignored",
            "revoked": false,
            "already_processed": false,
            "notification_type": other,
            "notification_uuid": notif.notification_uuid,
        }))
        .into_response()),
    }
}

async fn google_webhook_handler(
    headers: HeaderMap,
    State(state): State<ApiState>,
    raw_body: Bytes,
) -> Result<Response, ApiError> {
    let auth_header = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    let rtdn = state
        .receipt_verifier
        .verify_google_pubsub_rtdn(auth_header, &raw_body)
        .await
        .map_err(map_webhook_verify_error)?;

    let now = now_secs();
    match rtdn.event {
        GoogleRtdnEvent::OneTimeProduct {
            notification_type,
            purchase_token,
            sku,
        } if notification_type == 2 || notification_type == 12 => {
            let token_hash =
                poker_auth::crypto::hex_encode(&poker_auth::sha256(purchase_token.as_bytes()));
            let reason = match sku.as_deref() {
                Some(s) => format!("Google Play RTDN revocation ({s})"),
                None => "Google Play RTDN revocation".to_owned(),
            };
            let outcome = state
                .handle
                .services()
                .billing
                .revoke_receipt(RevokeReceiptRequest {
                    provider: ReceiptProvider::GooglePlay,
                    external_tx_id: None,
                    token_hash: Some(token_hash),
                    reason,
                    revoked_at_secs: now,
                })
                .await?;
            Ok(revoke_outcome_response(outcome, ""))
        }
        GoogleRtdnEvent::VoidedPurchase {
            purchase_token,
            order_id,
        } => {
            let token_hash =
                poker_auth::crypto::hex_encode(&poker_auth::sha256(purchase_token.as_bytes()));
            let fallback = order_id.clone().unwrap_or_default();
            let mut tx_ids = vec![purchase_token, token_hash.clone()];
            if let Some(oid) = order_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                tx_ids.push(oid.to_owned());
            }
            let outcome = state
                .handle
                .services()
                .billing
                .revoke_receipt(RevokeReceiptRequest {
                    provider: ReceiptProvider::GooglePlay,
                    external_tx_id: order_id,
                    token_hash: Some(token_hash),
                    reason: "Google Play RTDN revocation".to_owned(),
                    revoked_at_secs: now,
                })
                .await?;
            let sub_revoked = state
                .stats
                .apply_subscription_webhook_status("google_sub", &tx_ids, "revoked", None, now)
                .await?;
            Ok(revoke_outcome_response_with_subscription(
                outcome,
                &fallback,
                sub_revoked,
            ))
        }
        GoogleRtdnEvent::Subscription {
            notification_type,
            purchase_token,
            subscription_id,
        } => {
            let mapped_status = match notification_type {
                12 => Some("revoked"),
                13 | 5 | 10 => Some("expired"),
                6 => Some("grace"),
                1 | 2 | 7 => Some("active"),
                _ => None,
            };
            let Some(sub_status) = mapped_status else {
                return Ok(Json(serde_json::json!({
                    "status": "ignored",
                    "revoked": false,
                    "already_processed": false,
                    "notification_type": notification_type,
                    "subscription_id": subscription_id,
                    "package_name": rtdn.package_name,
                }))
                .into_response());
            };
            let token_hash =
                poker_auth::crypto::hex_encode(&poker_auth::sha256(purchase_token.as_bytes()));
            let tx_ids = vec![purchase_token, token_hash];
            let updated = state
                .stats
                .apply_subscription_webhook_status("google_sub", &tx_ids, sub_status, None, now)
                .await?;
            let is_revoked = sub_status == "revoked" && updated;
            Ok(Json(serde_json::json!({
                "status": if is_revoked { "revoked" } else { "processed" },
                "revoked": is_revoked,
                "already_processed": false,
                "subscription_status": sub_status,
                "subscription_updated": updated,
                "notification_type": notification_type,
                "subscription_id": subscription_id,
                "package_name": rtdn.package_name,
            }))
            .into_response())
        }
        _ => Ok(Json(serde_json::json!({
            "status": "ignored",
            "revoked": false,
            "already_processed": false,
            "package_name": rtdn.package_name,
        }))
        .into_response()),
    }
}

#[derive(Deserialize)]
struct ListNotificationsQuery {
    #[serde(default = "default_notif_limit")]
    limit: i64,
}

const fn default_notif_limit() -> i64 {
    40
}

async fn list_notifications_handler(
    headers: HeaderMap,
    Query(q): Query<ListNotificationsQuery>,
    State(state): State<ApiState>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    let (notifications, unread_count, action_required_count) = state
        .notification_hub
        .store()
        .list_notifications_with_counts(claims.sub.0, q.limit)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, user_id = claims.sub.0, "failed to list notifications");
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "notif_error",
                "Unable to load notifications right now. Please try again.",
            )
        })?;
    Ok(Json(serde_json::json!({
        "unread_count": unread_count,
        "action_required_count": action_required_count,
        "notifications": notifications,
    })))
}

#[derive(Deserialize)]
struct MarkNotificationsReadPayload {
    #[serde(default)]
    notification_ids: Vec<i64>,
    #[serde(default)]
    all: bool,
    #[serde(default)]
    fyi_only: bool,
}

async fn mark_notifications_read_handler(
    headers: HeaderMap,
    State(state): State<ApiState>,
    Json(body): Json<MarkNotificationsReadPayload>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    let store = state.notification_hub.store();
    if body.fyi_only {
        store.mark_fyi_read(claims.sub.0).await
    } else {
        store
            .mark_read(claims.sub.0, body.notification_ids, body.all)
            .await
    }
    .map_err(|e| {
        tracing::error!(error = %e, user_id = claims.sub.0, "failed to mark notifications read");
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "notif_error",
            "Unable to update notifications right now. Please try again.",
        )
    })?;
    let (unread_count, action_required_count) =
        store.badge_counts(claims.sub.0).await.map_err(|e| {
            tracing::error!(error = %e, user_id = claims.sub.0, "failed to count notifications");
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "notif_error",
                "Unable to update notifications right now. Please try again.",
            )
        })?;
    Ok(Json(serde_json::json!({
        "unread_count": unread_count,
        "action_required_count": action_required_count,
    })))
}

#[derive(Deserialize)]
struct MarkNotificationsReadContextPayload {
    #[serde(default)]
    club_id: Option<u64>,
    #[serde(default)]
    table_id: Option<u64>,
    #[serde(default)]
    tournament_id: Option<i64>,
}

async fn mark_notifications_read_context_handler(
    headers: HeaderMap,
    State(state): State<ApiState>,
    Json(body): Json<MarkNotificationsReadContextPayload>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    let store = state.notification_hub.store();
    store
        .mark_context_read(
            claims.sub.0,
            body.club_id,
            body.table_id,
            body.tournament_id,
        )
        .await
        .map_err(|e| {
            tracing::error!(error = %e, user_id = claims.sub.0, "failed to mark context notifications read");
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "notif_error",
                "Unable to update notifications right now. Please try again.",
            )
        })?;
    let (unread_count, action_required_count) =
        store.badge_counts(claims.sub.0).await.map_err(|e| {
            tracing::error!(error = %e, user_id = claims.sub.0, "failed to count notifications");
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "notif_error",
                "Unable to update notifications right now. Please try again.",
            )
        })?;
    Ok(Json(serde_json::json!({
        "unread_count": unread_count,
        "action_required_count": action_required_count,
    })))
}

async fn get_notification_prefs_handler(
    headers: HeaderMap,
    State(state): State<ApiState>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    let prefs = state
        .notification_hub
        .store()
        .get_preferences(claims.sub.0)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, user_id = claims.sub.0, "failed to load notification preferences");
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "notif_error",
                "Unable to load notification settings right now. Please try again.",
            )
        })?;
    Ok(Json(prefs))
}

async fn update_notification_prefs_handler(
    headers: HeaderMap,
    State(state): State<ApiState>,
    Json(body): Json<NotificationPreferences>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    let saved = state
        .notification_hub
        .store()
        .save_preferences(claims.sub.0, body, now_secs() as i64)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, user_id = claims.sub.0, "failed to save notification preferences");
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "notif_error",
                "Unable to update notification settings right now. Please try again.",
            )
        })?;
    Ok(Json(saved))
}

#[derive(Deserialize)]
struct RegisterPushTokenPayload {
    platform: String,
    token: String,
    #[serde(default)]
    apns_environment: Option<String>,
}

async fn register_push_token_handler(
    headers: HeaderMap,
    State(state): State<ApiState>,
    Json(body): Json<RegisterPushTokenPayload>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    let platform = body.platform.trim().to_ascii_lowercase();
    if platform != "ios" && platform != "android" {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_platform",
            "platform must be 'ios' or 'android'",
        ));
    }
    let token = body.token.trim().to_owned();
    if token.is_empty() || token.len() > 512 {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_token",
            "push token must be 1..=512 characters",
        ));
    }
    let apns_env = match body.apns_environment.as_deref().map(str::trim) {
        Some(s) if s.eq_ignore_ascii_case("sandbox") => "sandbox".to_owned(),
        _ => "production".to_owned(),
    };
    state
        .notification_hub
        .store()
        .upsert_device_token(
            claims.sub.0,
            platform.clone(),
            token.clone(),
            apns_env.clone(),
            now_secs() as i64,
        )
        .await
        .map_err(|e| {
            tracing::error!(error = %e, user_id = claims.sub.0, "failed to register device token");
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "notif_error",
                "Unable to update notification settings right now. Please try again.",
            )
        })?;
    tracing::info!(
        user_id = claims.sub.0,
        platform = %platform,
        apns_env = %apns_env,
        token_len = token.len(),
        "registered device push token"
    );
    Ok(Json(serde_json::json!({ "registered": true })))
}

#[derive(Deserialize)]
struct UnregisterPushTokenPayload {
    token: String,
}

async fn unregister_push_token_handler(
    headers: HeaderMap,
    State(state): State<ApiState>,
    Json(body): Json<UnregisterPushTokenPayload>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    let token = body.token.trim().to_owned();
    if !token.is_empty() {
        state
            .notification_hub
            .store()
            .delete_user_device_token(claims.sub.0, token)
            .await
            .map_err(|e| {
                tracing::error!(error = %e, user_id = claims.sub.0, "failed to delete device token");
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "notif_error",
                    "Unable to update notification settings right now. Please try again.",
                )
            })?;
    }
    Ok(Json(serde_json::json!({ "unregistered": true })))
}

#[allow(dead_code)]
fn _unused_auth_uid(_: AuthUserId, _: TableActorHandle, _: fn() -> u64) -> u64 {
    now_ms()
}

#[cfg(test)]
mod tests {
    use super::{generate_hand_seed, read_os_seed_from_path};

    #[test]
    fn hand_seed_reads_os_csprng_and_fails_closed_on_missing_source() {
        let seed = generate_hand_seed().expect("/dev/urandom should supply 32 bytes");
        assert_ne!(seed, [0u8; 32]);

        let err = read_os_seed_from_path(std::path::Path::new(
            "/nonexistent_csprng_device_path_for_test",
        ))
        .expect_err("missing entropy source must fail closed instead of falling back");
        assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
    }

    #[test]
    fn ip_and_redeem_rate_limiters_enforce_fixed_window_and_cap() {
        use std::net::{IpAddr, Ipv4Addr};

        let limiter = super::IpRateLimiter::new(3);
        let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        assert!(limiter.allow(ip));
        assert!(limiter.allow(ip));
        assert!(limiter.allow(ip));
        assert!(!limiter.allow(ip));

        // Verify hard cap at MAX_RATE_LIMIT_ENTRIES (4096) across distinct IPs.
        for i in 0..(super::MAX_RATE_LIMIT_ENTRIES + 64) {
            let octets = (i as u32).to_be_bytes();
            let next_ip = IpAddr::V4(Ipv4Addr::new(11, octets[1], octets[2], octets[3]));
            assert!(limiter.allow(next_ip));
        }
        assert_eq!(
            limiter.buckets.lock().unwrap().len(),
            super::MAX_RATE_LIMIT_ENTRIES
        );

        // Verify RedeemRateLimiter blocks on owner limit without consuming a second IP's quota.
        let redeem = super::RedeemRateLimiter::new(2);
        let ip_a = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1));
        let ip_b = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2));
        assert!(redeem.allow(1, ip_a));
        assert!(redeem.allow(1, ip_a));
        assert!(!redeem.allow(1, ip_b));
        assert!(redeem.allow(2, ip_b));
        assert!(redeem.allow(2, ip_b));
        assert!(!redeem.allow(2, ip_b));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn metrics_endpoint_exposes_http_red_and_pg_pool_gauges() {
        use axum::body::Body;
        use axum::http::{Request, StatusCode};
        use std::sync::Arc;
        use tower::ServiceExt;

        let (services, _, _, _, _, _, _) = crate::server::ServerServices::in_memory();
        let handle = crate::server::PokerServer::start("127.0.0.1:0", services).unwrap();
        let cfg = crate::config::ServerConfig::local_dev("127.0.0.1:0");
        let pool_probe: super::PgPoolStatsProbe = Arc::new(|| (8, 3, 32));
        let extras = super::ProductionExtras {
            pg_pool_stats: Some(pool_probe),
            ..super::ProductionExtras::default()
        };
        let app = super::build_router(handle, cfg, extras);

        // Hit a parameterized route so MatchedPath normalization is exercised.
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/v1/clubs/999999/settings")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        let metrics_resp = app
            .oneshot(
                Request::builder()
                    .uri("/metrics")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(metrics_resp.status(), StatusCode::OK);
        let body_bytes = axum::body::to_bytes(metrics_resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let body = String::from_utf8(body_bytes.to_vec()).unwrap();

        assert!(
            body.contains("poker_http_requests_total"),
            "missing poker_http_requests_total in:\n{body}"
        );
        assert!(
            body.contains("poker_http_request_duration_ms_bucket"),
            "missing poker_http_request_duration_ms_bucket in:\n{body}"
        );
        assert!(
            body.contains("route=\"/v1/clubs/{club_id}/settings\""),
            "expected normalized MatchedPath route label in:\n{body}"
        );
        assert!(
            body.contains("poker_pg_pool_connections_total 8"),
            "missing poker_pg_pool_connections_total 8 in:\n{body}"
        );
        assert!(
            body.contains("poker_pg_pool_connections_idle 3"),
            "missing poker_pg_pool_connections_idle 3 in:\n{body}"
        );
        assert!(
            body.contains("poker_pg_pool_connections_active 5"),
            "missing poker_pg_pool_connections_active 5 in:\n{body}"
        );
        assert!(
            body.contains("poker_pg_pool_max_connections 32"),
            "missing poker_pg_pool_max_connections 32 in:\n{body}"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn quick_seat_http_lifecycle_is_private_ephemeral_and_natural() {
        use axum::body::Body;
        use axum::http::{Method, Request, StatusCode};
        use poker_auth::{
            AuthServiceConfig, InMemoryAuthService, MockOidcVerifier, MockSmsProvider, OidcClaims,
            OidcProvider,
        };
        use std::sync::Arc;
        use tower::ServiceExt;

        let (mut services, _, _, _, _, _, _) = crate::server::ServerServices::in_memory();
        let sms = Arc::new(MockSmsProvider::default());
        let oidc = Arc::new(MockOidcVerifier::default());
        oidc.register_token(
            "tok_owner",
            OidcClaims {
                provider: OidcProvider::Google,
                subject: "sub_owner".to_owned(),
                email: Some("owner@example.com".to_owned()),
                email_verified: true,
                is_private_relay: false,
                display_name: Some("Shekhar".to_owned()),
            },
        );
        oidc.register_token(
            "tok_other",
            OidcClaims {
                provider: OidcProvider::Google,
                subject: "sub_other".to_owned(),
                email: Some("other@example.com".to_owned()),
                email_verified: true,
                is_private_relay: false,
                display_name: Some("Stranger".to_owned()),
            },
        );
        let auth = Arc::new(InMemoryAuthService::new(
            sms,
            oidc,
            AuthServiceConfig::default(),
        ));
        let owner = auth
            .sign_in_with_oidc(OidcProvider::Google, "tok_owner", None)
            .await
            .unwrap();
        auth.confirm_age_18_plus(owner.account.user_id).unwrap();
        let owner_jwt = owner.tokens.access_token;

        let other = auth
            .sign_in_with_oidc(OidcProvider::Google, "tok_other", None)
            .await
            .unwrap();
        auth.confirm_age_18_plus(other.account.user_id).unwrap();
        let other_jwt = other.tokens.access_token;

        // Grant starter credits to owner for the private standalone table; leave other at 0 credits to confirm Quick Seat is free.
        let billing_for_test = Arc::clone(&services.billing);
        let _ = billing_for_test
            .grant_starter_credits(
                poker_billing::UserId::from(owner.account.user_id.0.to_string()),
                crate::now_secs(),
            )
            .await
            .unwrap();

        services.auth = auth;
        let handle = crate::server::PokerServer::start("127.0.0.1:0", services).unwrap();
        let cfg = crate::config::ServerConfig::local_dev("127.0.0.1:0");
        let app = super::build_router(handle.clone(), cfg, super::ProductionExtras::default());

        // Launch a standalone private NLH table first — Quick Seat must NEVER match into it.
        let _private_tid = handle
            .launch_standalone_table_async(crate::server::LaunchStandaloneTableRequest {
                host_id: poker_core::UserId(owner.account.user_id.0),
                table_name: "Private Home Game".to_owned(),
                tier: poker_billing::TableTier::Standard,
                config: poker_core::TableConfig {
                    variant: poker_core::Variant::Nlh,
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
                    allow_utg_straddle: false,
                    allow_mississippi_straddle: false,
                    allow_run_it_twice: true,
                    bomb_pot_rule: None,
                    allow_rabbit_hunt: true,
                    require_buyin_approval: false,
                    club_pool_bps: 0,
                    club_pool_cap_chips: 0,
                    club_pool_no_flop_no_drop: true,
                    tournament_mode: false,
                },
                region: None,
            })
            .await
            .unwrap()
            .0;

        // Owner launches Quick Seat (even passing max_seats=6 is normalized to 9-Max).
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/tables/quick-seat")
                    .header("authorization", format!("Bearer {owner_jwt}"))
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"variant":"NLH","max_seats":6}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        let created_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        let tid = created_json["table_id"].as_u64().unwrap();
        let table_name = created_json["table_name"].as_str().unwrap();
        let lower_name = table_name.to_ascii_lowercase();
        assert_ne!(
            tid, _private_tid.0,
            "Quick Seat must never match private tables"
        );
        assert_eq!(table_name, "NLH 10/20");
        assert!(!lower_name.contains("ai"));
        assert!(!lower_name.contains("bot"));
        assert!(!lower_name.contains("practice"));
        assert_eq!(created_json["is_quick_seat"], true);
        assert_eq!(created_json["max_seats"], 9);
        assert_eq!(created_json["matched_existing"], false);
        assert_eq!(handle.quick_seat_table_count(), 1);
        assert_eq!(handle.active_table_count(), 1);

        // Owner sees a non-full 9-Max table (hero + 4..=7 opponents = 5..=8 seated) with straddles enabled.
        let view_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/v1/tables/{tid}"))
                    .header("authorization", format!("Bearer {owner_jwt}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(view_resp.status(), StatusCode::OK);
        let view_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(view_resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(view_json["is_quick_seat"], true);
        assert_eq!(view_json["max_seats"], 9);
        let seated_initial = view_json["seated_players"].as_u64().unwrap();
        assert!(
            (5..=8).contains(&seated_initial),
            "expected non-full 9-Max start (5..=8 players), got {seated_initial}"
        );

        // Second real player (0 credits) matches into the SAME shared 9-Max Quick Seat table for free.
        let join2_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/tables/quick-seat")
                    .header("authorization", format!("Bearer {other_jwt}"))
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"variant":"NLH"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(join2_resp.status(), StatusCode::OK);
        let join2_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(join2_resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(join2_json["table_id"], tid);
        assert_eq!(join2_json["matched_existing"], true);
        assert_eq!(handle.quick_seat_table_count(), 1);

        // Both real players see the shared Quick Seat table in /v1/tables/active.
        for jwt in [&owner_jwt, &other_jwt] {
            let list_resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri("/v1/tables/active")
                        .header("authorization", format!("Bearer {jwt}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(list_resp.status(), StatusCode::OK);
            let list_json: serde_json::Value = serde_json::from_slice(
                &axum::body::to_bytes(list_resp.into_body(), usize::MAX)
                    .await
                    .unwrap(),
            )
            .unwrap();
            let tables = list_json["tables"].as_array().unwrap();
            let qs_row = tables.iter().find(|t| t["table_id"] == tid).unwrap();
            assert_eq!(qs_row["is_quick_seat"], true);
            assert_eq!(qs_row["can_terminate"], true);
        }

        // First human leaving keeps the table alive for the second real player.
        let del1_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::DELETE)
                    .uri(format!("/v1/tables/{tid}"))
                    .header("authorization", format!("Bearer {owner_jwt}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(del1_resp.status(), StatusCode::OK);
        let del1_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(del1_resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(del1_json["left"], true);
        assert_eq!(del1_json["terminated"], false);
        assert_eq!(handle.quick_seat_table_count(), 1);

        // Last human leaving terminates and cleans up the Quick Seat table.
        let del2_resp = app
            .oneshot(
                Request::builder()
                    .method(Method::DELETE)
                    .uri(format!("/v1/tables/{tid}"))
                    .header("authorization", format!("Bearer {other_jwt}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(del2_resp.status(), StatusCode::OK);
        let del2_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(del2_resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(del2_json["terminated"], true);
        assert_eq!(handle.quick_seat_table_count(), 0);
    }

    #[test]
    fn resolve_table_name_uses_readable_day_time_and_game() {
        use super::{resolve_table_name, Variant};
        // 1970-01-01 18:00 UTC -> Thursday Evening Mixed
        assert_eq!(
            resolve_table_name(None, Variant::Roe, 10, 20, 18 * 3_600),
            "Thursday Evening Mixed"
        );
        // 1970-01-02 22:00 UTC -> Friday Night Hold'em
        assert_eq!(
            resolve_table_name(
                Some("   ".to_owned()),
                Variant::Nlh,
                25,
                50,
                86_400 + 22 * 3_600
            ),
            "Friday Night Hold'em"
        );
        // 1970-01-04 14:00 UTC -> Sunday Afternoon Omaha
        assert_eq!(
            resolve_table_name(None, Variant::Plo4, 5, 10, 3 * 86_400 + 14 * 3_600),
            "Sunday Afternoon Omaha"
        );
        // Custom name is preserved trimmed
        assert_eq!(
            resolve_table_name(Some("  Main Game  ".to_owned()), Variant::Nlh, 10, 20, 0),
            "Main Game"
        );
    }

    #[test]
    fn render_fairness_section_html_is_layman_friendly_with_collapsed_tech_details() {
        use super::render_fairness_section_html;
        let data = serde_json::json!({
            "fairness": {
                "hash": "abc123hash",
                "salt": "salt456",
                "preimage": "v1:runout=AsKsQs:salt=salt456",
            },
            "seed_ceremony": {
                "server_commit": "srvcommit789",
                "contributions": [
                    { "seat": 0, "client_commit": "c0", "verified": true },
                    { "seat": 2, "client_commit": "c2", "verified": true }
                ],
                "verification": { "verified": true }
            }
        });
        let html = render_fairness_section_html(&data);
        assert!(html.contains("Fair Deal Verified"));
        assert!(html.contains("Deck cut by 2 players"));
        assert!(html.contains("Flop, Turn &amp; River matched the pre-flop seal"));
        assert!(html.contains("Folded &amp; mucked hole cards stay private"));
        assert!(html.contains(r#"<details class="tech-details">"#));
        assert!(html.contains("Technical Details"));
        assert!(html.contains("abc123hash"));
        assert!(html.contains("salt456"));
        assert!(html.contains("v1:runout=AsKsQs:salt=salt456"));
        assert!(html.contains("srvcommit789"));

        let empty = render_fairness_section_html(&serde_json::json!({}));
        assert!(empty.is_empty());

        let unrevealed = render_fairness_section_html(&serde_json::json!({
            "fairness": { "hash": "onlyhash" }
        }));
        assert!(unrevealed.contains("Sealed Pre-Flop"));
        assert!(unrevealed.contains("onlyhash"));
    }

    #[test]
    fn billing_error_maps_to_friendly_insufficient_credits() {
        use super::{ApiError, ServerError};
        use axum::http::StatusCode;
        let err = ApiError::from(ServerError::Billing(
            "InsufficientCredits { required: 100, available: 0 }".to_owned(),
        ));
        assert_eq!(err.status, StatusCode::PAYMENT_REQUIRED);
        assert_eq!(err.code, "insufficient_credits");
        assert!(err.message.contains("hosting credits"));
        assert!(!err.message.contains("InsufficientCredits"));

        let full = ApiError::from(ServerError::Billing(
            "Quick Seat tables are temporarily full. Please try again shortly.".to_owned(),
        ));
        assert_eq!(full.status, StatusCode::PAYMENT_REQUIRED);
        assert_eq!(full.code, "billing_error");
        assert!(full.message.contains("temporarily full"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn remote_config_etag_304_and_admin_patch_enforces_security_boundaries() {
        use axum::body::{to_bytes, Body};
        use axum::http::{header, Request, StatusCode};
        use tower::ServiceExt;

        let (services, _, _, _, _, _, _) = crate::server::ServerServices::in_memory();
        let handle = crate::server::PokerServer::start("127.0.0.1:0", services).unwrap();
        let mut cfg = crate::config::ServerConfig::local_dev("127.0.0.1:0");
        cfg.allow_dev_login = false;
        cfg.allow_beta_purchase = false;
        cfg.promo_admin_secret = Some("top-secret-admin".to_owned());
        let app = super::build_router(handle, cfg, super::ProductionExtras::default());

        // 1. Public GET /v1/config returns 200 with ETag & Cache-Control
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/v1/config")
                    .header("x-platform", "ios")
                    .header("x-app-version", "1.0")
                    .header("x-app-build", "46")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let etag = resp
            .headers()
            .get(header::ETAG)
            .expect("ETag header")
            .to_str()
            .unwrap()
            .to_owned();
        assert!(resp.headers().get(header::CACHE_CONTROL).is_some());
        let body = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["schema_version"], 1);
        assert_eq!(json["urls"]["terms_url"], "https://acekicker.app/terms");
        assert_eq!(json["billing"]["beta_purchase_enabled"], false);
        assert_eq!(json["auth"]["dev_login_enabled"], false);

        // 2. If-None-Match returns 304 Not Modified
        let resp_304 = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/v1/config")
                    .header(header::IF_NONE_MATCH, etag.as_str())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_304.status(), StatusCode::NOT_MODIFIED);

        // 3. PUT /v1/admin/config without secret returns 403
        let patch_body = serde_json::json!({
            "patch": {
                "urls": { "terms_url": "https://legal.acekicker.app/terms" },
                "auth": { "dev_login_enabled": true },
                "billing": { "beta_purchase_enabled": true }
            },
            "updated_by": "test"
        });
        let resp_403 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/v1/admin/config")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(patch_body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_403.status(), StatusCode::FORBIDDEN);

        // 4. PUT /v1/admin/config with valid secret applies patch, rotates ETag, keeps security flags locked
        let resp_200 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/v1/admin/config")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header("x-admin-secret", "top-secret-admin")
                    .body(Body::from(patch_body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_200.status(), StatusCode::OK);
        let new_etag = resp_200
            .headers()
            .get(header::ETAG)
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        assert_ne!(new_etag, etag);
        let updated_body = to_bytes(resp_200.into_body(), 1024 * 1024).await.unwrap();
        let updated_json: serde_json::Value = serde_json::from_slice(&updated_body).unwrap();
        assert_eq!(
            updated_json["urls"]["terms_url"],
            "https://legal.acekicker.app/terms"
        );
        assert_eq!(updated_json["billing"]["beta_purchase_enabled"], false);
        assert_eq!(updated_json["auth"]["dev_login_enabled"], false);
    }
}

async fn get_remote_config_handler(
    headers: HeaderMap,
    State(state): State<ApiState>,
) -> Response {
    let cached = state.remote_config.get_cached(&state.config).await;
    let if_none_match = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .map(str::trim);
    let cache_control = HeaderValue::from_static("public, max-age=60, stale-while-revalidate=300");
    let etag_val = HeaderValue::from_str(&cached.etag)
        .unwrap_or_else(|_| HeaderValue::from_static("\"v1\""));

    if if_none_match == Some(cached.etag.as_str()) {
        return (
            StatusCode::NOT_MODIFIED,
            [
                (header::ETAG, etag_val),
                (header::CACHE_CONTROL, cache_control),
            ],
        )
            .into_response();
    }

    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, HeaderValue::from_static("application/json")),
            (header::ETAG, etag_val),
            (header::CACHE_CONTROL, cache_control),
        ],
        cached.json_bytes,
    )
        .into_response()
}

#[derive(Debug, serde::Deserialize)]
struct AdminRemoteConfigUpdatePayload {
    #[serde(default)]
    patch: Option<serde_json::Value>,
    #[serde(default)]
    updated_by: Option<String>,
}

async fn put_admin_remote_config_handler(
    headers: HeaderMap,
    client_ip: Option<Extension<ClientIp>>,
    State(state): State<ApiState>,
    Json(raw_body): Json<serde_json::Value>,
) -> Result<Response, ApiError> {
    let ip = client_ip
        .map(|Extension(c)| c.0)
        .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
    if !state.admin_limiter.allow(ip) {
        telemetry::inc_rate_limit_rejected("admin");
        return Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "Too many admin requests. Please try again shortly.",
        ));
    }
    let header_secret = headers
        .get("x-admin-secret")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    // SEC-24: Never allow unauthenticated admin access even when allow_dev_login is enabled.
    let authorized = match &state.config.promo_admin_secret {
        Some(expected) => header_secret
            .is_some_and(|provided| constant_time_eq(expected.as_bytes(), provided.as_bytes())),
        None => false,
    };
    if !authorized {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "remote config update is forbidden",
        ));
    }

    let (patch, updated_by) = if raw_body.get("patch").is_some() {
        let parsed: AdminRemoteConfigUpdatePayload = serde_json::from_value(raw_body)
            .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, "invalid_input", e.to_string()))?;
        (
            parsed.patch.unwrap_or_else(|| serde_json::json!({})),
            parsed.updated_by,
        )
    } else {
        (raw_body, None)
    };

    let updated = state
        .remote_config
        .update_patch(&state.config, patch, updated_by.as_deref())
        .await
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, "invalid_input", e))?;
    telemetry::tag_sentry_remote_config_bytes(&updated.json_bytes);

    let etag_val = HeaderValue::from_str(&updated.etag)
        .unwrap_or_else(|_| HeaderValue::from_static("\"v1\""));
    let cache_control = HeaderValue::from_static("no-store");
    Ok((
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, HeaderValue::from_static("application/json")),
            (header::ETAG, etag_val),
            (header::CACHE_CONTROL, cache_control),
        ],
        updated.json_bytes,
    )
        .into_response())
}

impl From<crate::tournament::TournamentApiError> for ApiError {
    fn from(err: crate::tournament::TournamentApiError) -> Self {
        use crate::tournament::TournamentApiError as T;
        match err {
            T::Disabled(m) => Self::new(StatusCode::FORBIDDEN, "tournaments_disabled", m),
            T::Forbidden(m) => Self::new(StatusCode::FORBIDDEN, "forbidden", m),
            T::NotFound(m) => Self::new(StatusCode::NOT_FOUND, "not_found", m),
            T::BadRequest(m) => Self::new(StatusCode::BAD_REQUEST, "invalid_input", m),
            T::Conflict(m) => Self::new(StatusCode::CONFLICT, "conflict", m),
            T::Billing(m) => {
                if m.contains("InsufficientCredits") {
                    Self::new(
                        StatusCode::PAYMENT_REQUIRED,
                        "insufficient_credits",
                        "You don't have enough hosting credits to launch tournament tables.",
                    )
                } else {
                    Self::new(StatusCode::PAYMENT_REQUIRED, "billing_error", m)
                }
            }
            T::Internal(m) => {
                tracing::error!(error = %m, "tournament internal error");
                Self::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "server_error",
                    "Something went wrong while processing the tournament request.",
                )
            }
        }
    }
}

#[derive(Deserialize, Default)]
struct TournamentInviteQuery {
    #[serde(default)]
    invite_code: Option<String>,
}

#[derive(Deserialize, Default)]
struct JoinClubFromTournamentPayload {
    #[serde(default)]
    nickname: Option<String>,
}

fn resolve_public_web_origin(headers: &HeaderMap, state: &ApiState) -> String {
    let base_url = state
        .config
        .public_base_url
        .as_deref()
        .map(str::trim)
        .filter(|u| !u.is_empty())
        .map(|u| u.trim_end_matches('/').to_owned())
        .unwrap_or_else(|| {
            let host = headers
                .get(header::HOST)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("acekicker.app");
            let scheme = if host.starts_with("127.0.0.1") || host.starts_with("localhost") {
                "http"
            } else {
                "https"
            };
            format!("{scheme}://{host}")
        });
    canonical_web_origin(&base_url)
}

async fn ensure_club_tournament_member(
    state: &ApiState,
    club_id: u64,
    user_id: AuthUserId,
) -> Result<(), ApiError> {
    state
        .handle
        .services()
        .clubs
        .verify_table_join_eligible(AuthClubId(club_id), user_id)
        .await?;
    Ok(())
}

async fn ensure_tournament_access(
    state: &ApiState,
    club_id: u64,
    tournament_id: i64,
    user_id: AuthUserId,
    invite_code: Option<&str>,
) -> Result<(), ApiError> {
    tracing::Span::current().record("tournament_id", tournament_id);
    match state
        .handle
        .services()
        .clubs
        .verify_table_join_eligible(AuthClubId(club_id), user_id)
        .await
    {
        Ok(_) => Ok(()),
        Err(poker_clubs::ClubError::MemberBanned(_)) => {
            Err(poker_clubs::ClubError::MemberBanned(user_id).into())
        }
        Err(poker_clubs::ClubError::NotAMember(_)) => {
            if state
                .tournaments
                .is_tournament_participant(tournament_id, user_id.0)
                .await
            {
                return Ok(());
            }
            if let Some(code) = invite_code {
                if state
                    .tournaments
                    .verify_invite_code_for_tournament(club_id, tournament_id, code)
                    .await
                {
                    return Ok(());
                }
            }
            Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "not_a_member",
                "Join this tournament via an invite link or join the club first.",
            ))
        }
        Err(e) => Err(e.into()),
    }
}

async fn enrich_tournament_lobby_response(
    headers: &HeaderMap,
    state: &ApiState,
    club_id: u64,
    viewer_id: AuthUserId,
    is_director: bool,
    mut lobby: serde_json::Value,
) -> serde_json::Value {
    let web_origin = resolve_public_web_origin(headers, state);
    if let Some(code) = lobby
        .get("invite_code")
        .and_then(|v| v.as_str())
        .map(str::to_owned)
        .filter(|s| !s.is_empty())
    {
        lobby["invite_url"] = serde_json::json!(format!("{web_origin}/tourney/{code}"));
        lobby["deep_link"] = serde_json::json!(format!("clubpoker://tourney/{code}"));
    }

    if let Some(pg_club) = &state.pg_club {
        if let Ok(Some(info)) = pg_club
            .get_club_recruitment_info(AuthClubId(club_id), Some(viewer_id))
            .await
        {
            lobby["club_name"] = serde_json::json!(info.club_name);
            lobby["club_member_count"] = serde_json::json!(info.active_member_count);
            lobby["club_membership_status"] = serde_json::json!(info.viewer_status);
            lobby["club_auto_approve"] = serde_json::json!(info.auto_approve_join_requests);
        }
        if is_director {
            let user_ids: Vec<u64> = lobby
                .get("standings")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|item| item.get("user_id").and_then(|u| u.as_u64()))
                        .collect()
                })
                .unwrap_or_default();
            if !user_ids.is_empty() {
                if let Ok(status_map) = pg_club
                    .list_membership_statuses_for_users(AuthClubId(club_id), &user_ids)
                    .await
                {
                    if let Some(arr) = lobby.get_mut("standings").and_then(|v| v.as_array_mut()) {
                        for item in arr {
                            if let Some(uid) = item.get("user_id").and_then(|u| u.as_u64()) {
                                let status = status_map
                                    .get(&uid)
                                    .map(String::as_str)
                                    .unwrap_or("none");
                                item["club_membership_status"] = serde_json::json!(status);
                            }
                        }
                    }
                }
            }
        }
    } else {
        let fallback_status = if state
            .handle
            .services()
            .clubs
            .verify_table_join_eligible(AuthClubId(club_id), viewer_id)
            .await
            .is_ok()
        {
            "active"
        } else {
            "none"
        };
        lobby["club_membership_status"] = serde_json::json!(fallback_status);
        lobby["club_auto_approve"] = serde_json::json!(false);
    }

    lobby
}

async fn public_tournament_invite_landing_handler(
    headers: HeaderMap,
    client_ip: Option<Extension<ClientIp>>,
    Path(invite_code): Path<String>,
    State(state): State<ApiState>,
) -> Result<Response, ApiError> {
    let ip = client_ip
        .map(|Extension(c)| c.0)
        .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
    if !state.redeem_limiter.allow_ip(ip) {
        telemetry::inc_rate_limit_rejected("tourney_invite");
        return Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "Too many invite lookups. Please try again in a minute.",
        ));
    }
    let preview = state
        .tournaments
        .get_public_invite_preview(&invite_code)
        .await
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                "not_found",
                "Tournament invite not found.",
            )
        })?;
    if !preview.allow_guest_link {
        let store_buttons_html = render_store_buttons_html();
        let html = format!(
            r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Guest Invite Disabled — Ace Kicker</title>
<meta property="og:type" content="website" />
<meta property="og:title" content="Club Tournament — Ace Kicker" />
<meta property="og:description" content="This private tournament requires club membership to join in Ace Kicker." />
<meta property="og:image" content="{OG_IMAGE_URL}" />
<style>
  * {{ box-sizing: border-box; }}
  body {{ font-family: -apple-system, BlinkMacSystemFont, sans-serif; background: radial-gradient(circle at top, #0f2920 0%, #071310 60%); color: #f3f8f5; display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; padding: 20px; }}
  .card {{ background: #0e211b; border: 1px solid #d9b25f55; border-radius: 20px; padding: 28px; max-width: 400px; width: 100%; text-align: center; box-shadow: 0 18px 40px rgba(0,0,0,0.45); }}
  .badge {{ display: inline-block; background: #ff6b6b22; color: #ff8787; border: 1px solid #ff6b6b55; border-radius: 999px; font-size: 11px; font-weight: 700; letter-spacing: 0.06em; padding: 4px 12px; margin-bottom: 10px; }}
  .store-row {{ display: grid; grid-template-columns: 1fr 1fr; gap: 8px; margin-top: 16px; }}
  .btn-store {{ display: block; background: #132b22; color: #f3f8f5; border: 1px solid #35806288; font-weight: 700; text-decoration: none; padding: 10px 10px; border-radius: 10px; text-align: center; font-size: 12px; }}
  p {{ color: #9bb8ac; font-size: 14px; line-height: 1.5; margin: 8px 0; }}
  .compliance {{ font-size: 11px; color: #7f9c90; margin-top: 14px; }}
</style>
</head>
<body>
  <div class="card">
    <div class="badge">INVITE RESTRICTED</div>
    <h2>Guest Invite Link Disabled</h2>
    <p>This tournament is limited to club members. Ask the host for a club invite, or open Ace Kicker to view your clubs.</p>
    {store_buttons_html}
    <p class="compliance">18+ • Virtual Play Chips Only • No Cash Value</p>
  </div>
</body>
</html>"#
        );
        return Ok((StatusCode::FORBIDDEN, Html(html)).into_response());
    }
    let (club_name, member_count) = if let Some(pg_club) = &state.pg_club {
        match pg_club
            .get_club_recruitment_info(AuthClubId(preview.club_id), None)
            .await
            .ok()
            .flatten()
        {
            Some(info) => (info.club_name, info.active_member_count),
            None => ("Ace Kicker Club".to_owned(), 0),
        }
    } else {
        ("Ace Kicker Club".to_owned(), 0)
    };
    let escaped_tourney = escape_html(&preview.name);
    let escaped_club = escape_html(&club_name);
    let escaped_code = escape_html(&preview.invite_code);
    let escaped_variant = escape_html(&preview.variant);
    let members_note = if member_count > 0 {
        format!(" • {member_count} members")
    } else {
        String::new()
    };
    let sched_ms_opt = preview.scheduled_start_ms.filter(|&ms| ms > 0);
    let sched_tz = preview.timezone.as_deref().unwrap_or("UTC");
    let escaped_tz = escape_html(sched_tz);
    let host_time_label = match sched_ms_opt {
        Some(ms) => {
            state
                .club_schedules
                .format_event_time_in_tz(i64::try_from(ms).unwrap_or(0), sched_tz)
                .await
        }
        None => String::new(),
    };
    let escaped_host_time = escape_html(&host_time_label);
    let og_desc = if let Some(_ms) = sched_ms_opt {
        format!(
            "{escaped_host_time} • {escaped_variant} • {} starting Play Chips • {}-Max • Tap to register in Ace Kicker",
            preview.starting_stack, preview.table_size
        )
    } else {
        format!(
            "{escaped_variant} • {} starting Play Chips • {}-Max • Tap to register in Ace Kicker",
            preview.starting_stack, preview.table_size
        )
    };
    let (sched_html_block, sched_script_block) = if let Some(ms) = sched_ms_opt {
        (
            format!(
                r#"<div class="meta" id="start-time" data-ms="{ms}" data-tz="{escaped_tz}" data-host-label="{escaped_host_time}">{escaped_host_time}</div>
    <div class="meta" id="countdown" style="color:#d9b25f;font-weight:700;display:none"></div>
    <div class="meta" id="host-time-note" style="font-size:12px;color:#9bb8ac;display:none"></div>"#
            ),
            SMART_INVITE_TIME_SCRIPT,
        )
    } else {
        (String::new(), "")
    };
    let calendar_btn_html = if sched_ms_opt.is_some() {
        format!(
            r#"<a class="btn sec" style="margin-top:8px" href="/tourney/{escaped_code}/calendar.ics">Add to Calendar (.ics)</a>"#
        )
    } else {
        String::new()
    };
    let store_buttons_html = render_store_buttons_html();
    let web_path = format!("tourney/{}", preview.invite_code);
    let custom_scheme = format!("clubpoker://tourney/{}", preview.invite_code);
    let smart_meta = render_smart_app_redirect_head_meta(&web_path);
    let smart_script =
        render_smart_app_redirect_script(&custom_scheme, &web_path, is_link_preview_crawler(&headers));
    let html = format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Join {escaped_tourney} — Ace Kicker</title>
{smart_meta}
<meta property="og:type" content="website" />
<meta property="og:title" content="Join {escaped_tourney} — {escaped_club}" />
<meta property="og:description" content="{og_desc}" />
<meta property="og:image" content="{OG_IMAGE_URL}" />
<style>
  * {{ box-sizing: border-box; }}
  body {{ font-family: -apple-system, BlinkMacSystemFont, sans-serif; background: radial-gradient(circle at top, #0f2920 0%, #071310 60%); color: #f3f8f5; display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; padding: 20px; }}
  .card {{ background: #0e211b; border: 1px solid #d9b25f55; border-radius: 20px; padding: 28px; max-width: 400px; width: 100%; text-align: center; box-shadow: 0 18px 40px rgba(0,0,0,0.45); }}
  .badge {{ display: inline-block; background: #d9b25f22; color: #d9b25f; border: 1px solid #d9b25f55; border-radius: 999px; font-size: 11px; font-weight: 700; letter-spacing: 0.06em; padding: 4px 12px; margin-bottom: 10px; }}
  .code {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 26px; letter-spacing: 3px; color: #d9b25f; background: #153128; padding: 12px 16px; border-radius: 12px; margin: 16px 0 10px; }}
  .meta {{ color: #c7dcd3; font-size: 14px; margin: 8px 0 4px; }}
  .btn {{ display: block; background: #d9b25f; color: #1b1405; font-weight: 800; text-decoration: none; padding: 14px 20px; border-radius: 12px; width: 100%; font-size: 15px; border: none; cursor: pointer; margin-top: 8px; }}
  .btn.sec {{ background: #132b22; color: #d9b25f; border: 1px solid #d9b25f55; font-weight: 700; padding: 11px 16px; font-size: 13.5px; margin-top: 0; }}
  .store-row {{ display: grid; grid-template-columns: 1fr 1fr; gap: 8px; margin-top: 12px; }}
  .btn-store {{ display: block; background: #132b22; color: #f3f8f5; border: 1px solid #35806288; font-weight: 700; text-decoration: none; padding: 10px 10px; border-radius: 10px; text-align: center; font-size: 12px; }}
  p {{ color: #9bb8ac; font-size: 14px; margin: 8px 0; }}
  .compliance {{ font-size: 11px; color: #7f9c90; margin-top: 14px; }}
</style>
</head>
<body>
  <div class="card">
    <div class="badge">CLUB TOURNAMENT INVITE</div>
    <h2>{escaped_tourney}</h2>
    <p>Hosted by <strong>{escaped_club}</strong>{members_note}</p>
    <div class="meta">{escaped_variant} • {}-Max • {} starting Play Chips</div>
    {sched_html_block}
    <div class="meta">{}/{} players registered</div>
    <div class="code">{escaped_code}</div>
    <button type="button" class="btn sec" data-code="{escaped_code}" data-label="Copy Code" onclick="copyInviteCode(this)">Copy Code</button>
    {calendar_btn_html}
    <a id="open-app-btn" class="btn" href="clubpoker://tourney/{escaped_code}">Open in Ace Kicker</a>
    {store_buttons_html}
    <p class="compliance">18+ • Virtual Play Chips Only • No Cash Value</p>
  </div>
  {sched_script_block}
  {INVITE_COPY_SCRIPT}
  {smart_script}
</body>
</html>"#,
        preview.table_size,
        preview.starting_stack,
        preview.total_entries,
        preview.max_players
    );
    Ok(Html(html).into_response())
}

async fn public_tournament_calendar_ics_handler(
    Path(invite_code): Path<String>,
    State(state): State<ApiState>,
) -> Result<Response, ApiError> {
    let preview = state
        .tournaments
        .get_public_invite_preview(&invite_code)
        .await
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                "not_found",
                "Tournament invite not found.",
            )
        })?;
    if !preview.allow_guest_link {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "guest_link_disabled",
            "This tournament is limited to club members.",
        ));
    }
    let start_ms = preview
        .scheduled_start_ms
        .filter(|&ms| ms > 0)
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                "not_scheduled",
                "This tournament does not have a scheduled start time.",
            )
        })?;
    let invite_url = format!("https://acekicker.app/tourney/{}", preview.invite_code);
    let desc = format!(
        "{} • {}-Max • {} starting Play Chips (No Cash Value)\nRegister in Ace Kicker:\n{}",
        preview.variant, preview.table_size, preview.starting_stack, invite_url
    );
    let ics = crate::club_schedules::render_ics_calendar(
        &format!("tourney-{}@acekicker.app", preview.tournament_id),
        &preview.name,
        &desc,
        i64::try_from(start_ms).unwrap_or(0),
        3 * 3_600 * 1_000,
        false,
        &invite_url,
        i64::try_from(now_ms()).unwrap_or(0),
    );
    Ok((
        [
            (header::CONTENT_TYPE, "text/calendar; charset=utf-8"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"ace-kicker-tournament.ics\"",
            ),
            (header::CACHE_CONTROL, "public, max-age=60"),
        ],
        ics,
    )
        .into_response())
}

async fn resolve_tournament_invite_handler(
    headers: HeaderMap,
    client_ip: Option<Extension<ClientIp>>,
    Path(invite_code): Path<String>,
    State(state): State<ApiState>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    let ip = client_ip
        .map(|Extension(c)| c.0)
        .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
    if !state.redeem_limiter.allow(claims.sub.0, ip) {
        telemetry::inc_rate_limit_rejected("tourney_invite");
        return Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "Too many invite lookups. Please try again in a minute.",
        ));
    }
    let (club_id, tournament_id, _allow_guest) = state
        .tournaments
        .resolve_invite_code(&invite_code)
        .await
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                "tournament_not_found",
                "Tournament invite code not found.",
            )
        })?;
    ensure_tournament_access(
        &state,
        club_id,
        tournament_id,
        claims.sub,
        Some(&invite_code),
    )
    .await?;
    let is_director = is_club_owner_or_manager(&state, club_id, claims.sub).await;
    let lobby = state
        .tournaments
        .get_tournament_lobby(club_id, tournament_id, claims.sub.0, is_director)
        .await?;
    let lobby =
        enrich_tournament_lobby_response(&headers, &state, club_id, claims.sub, is_director, lobby)
            .await;
    Ok((StatusCode::OK, Json(lobby)))
}

async fn list_my_tournaments_handler(
    headers: HeaderMap,
    State(state): State<ApiState>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    let items = state.tournaments.list_user_tournaments(claims.sub.0).await;
    let mut club_cache: HashMap<u64, (String, String)> = HashMap::new();
    let mut out = Vec::with_capacity(items.len());
    for t in items {
        let (club_name, club_status) = if let Some(cached) = club_cache.get(&t.club_id) {
            cached.clone()
        } else {
            let val = if let Some(pg_club) = &state.pg_club {
                match pg_club
                    .get_club_recruitment_info(AuthClubId(t.club_id), Some(claims.sub))
                    .await
                    .ok()
                    .flatten()
                {
                    Some(info) => (info.club_name, info.viewer_status),
                    None => (format!("Club #{}", t.club_id), "none".to_owned()),
                }
            } else {
                let st = if state
                    .handle
                    .services()
                    .clubs
                    .verify_table_join_eligible(AuthClubId(t.club_id), claims.sub)
                    .await
                    .is_ok()
                {
                    "active"
                } else {
                    "none"
                };
                (format!("Club #{}", t.club_id), st.to_owned())
            };
            club_cache.insert(t.club_id, val.clone());
            val
        };
        out.push(serde_json::json!({
            "tournament_id": t.tournament_id,
            "club_id": t.club_id,
            "club_name": club_name,
            "club_membership_status": club_status,
            "name": t.name,
            "invite_code": t.invite_code,
            "status": t.status,
            "my_status": t.my_status,
            "table_id": t.table_id,
            "variant": t.variant,
            "players_remaining": t.players_remaining,
            "total_entries": t.total_entries,
            "scheduled_start_ms": t.scheduled_start_ms,
            "timezone": t.timezone,
            "updated_at_ms": t.updated_at_ms,
            "ended_at_ms": t.ended_at_ms,
        }));
    }
    Ok(Json(serde_json::json!({ "tournaments": out })))
}

async fn join_club_from_tournament_handler(
    headers: HeaderMap,
    Path((club_id, tournament_id)): Path<(u64, i64)>,
    State(state): State<ApiState>,
    body: Option<Json<JoinClubFromTournamentPayload>>,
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
    // Ensure user is not banned and actually registered in this tournament.
    if let Err(poker_clubs::ClubError::MemberBanned(_)) = state
        .handle
        .services()
        .clubs
        .verify_table_join_eligible(AuthClubId(club_id), claims.sub)
        .await
    {
        return Err(poker_clubs::ClubError::MemberBanned(claims.sub).into());
    }
    // SEC-12: Verify tournament actually belongs to path club_id before checking participation.
    let actual_club_id = state
        .tournaments
        .get_tournament_club_id(tournament_id)
        .await
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                "tournament_not_found",
                "Tournament not found.",
            )
        })?;
    if actual_club_id != club_id {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "Tournament does not belong to this club.",
        ));
    }
    if !state
        .tournaments
        .is_tournament_participant(tournament_id, claims.sub.0)
        .await
    {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "Register for this tournament before joining the host club.",
        ));
    }
    let nickname = body.and_then(|Json(p)| p.nickname);
    if let Some(nick) = nickname.as_deref() {
        if state.handle.services().moderation.contains_profanity(nick) {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "moderation_rejected",
                "Club nickname contains disallowed words.",
            ));
        }
    }
    let tourney_name = state
        .tournaments
        .get_tournament_lobby(club_id, tournament_id, claims.sub.0, false)
        .await
        .ok()
        .and_then(|v| v.get("name").and_then(|n| n.as_str()).map(str::to_owned))
        .unwrap_or_else(|| format!("Tournament #{tournament_id}"));
    let summary = pg_club
        .join_club(
            AuthClubId(club_id),
            claims.sub,
            nickname.as_deref(),
            Timestamp::from_secs(now_secs()),
        )
        .await?;
    if summary.status == "Pending" {
        let pg_club_bg = Arc::clone(pg_club);
        let hub = Arc::clone(&state.notification_hub);
        let club_name = summary.name.clone();
        let applicant_nick = summary.nickname.clone();
        let applicant_id = claims.sub.0;
        let t_name = tourney_name.clone();
        tokio::spawn(async move {
            let admins = pg_club_bg
                .list_club_admin_ids(AuthClubId(club_id))
                .await
                .unwrap_or_default();
            let recipients: Vec<u64> = admins
                .into_iter()
                .map(|u| u.0)
                .filter(|&uid| uid != applicant_id)
                .collect();
            hub.notify_users(
                recipients,
                "CLUB_JOIN_REQUEST",
                Some(club_id),
                None,
                format!("Join request • {club_name}"),
                format!("{applicant_nick} (from {t_name}) requested to join {club_name}."),
                serde_json::json!({ "applicant_user_id": applicant_id, "tournament_id": tournament_id }),
            )
            .await;
        });
    }
    telemetry::record_funnel_event(
        telemetry::FunnelEvent::ClubJoined,
        platform_from_headers(&headers),
    );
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
            "allow_members_to_host": summary.allow_members_to_host,
            "show_ledger_to_all": summary.show_ledger_to_all,
        })),
    ))
}

async fn resolve_player_display_name(state: &ApiState, user_id: AuthUserId) -> String {
    state
        .handle
        .services()
        .auth
        .get_display_name(user_id)
        .await
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("Player #{}", user_id.0))
}

async fn create_club_tournament_handler(
    headers: HeaderMap,
    Path(club_id): Path<u64>,
    State(state): State<ApiState>,
    Json(body): Json<crate::tournament::CreateTournamentInput>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    state
        .handle
        .services()
        .auth
        .require_gameplay_eligible(claims.sub)
        .await?;
    if !is_club_owner_or_manager(&state, club_id, claims.sub).await {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "Only club owners or managers can create tournaments.",
        ));
    }
    let mut body = body;
    if body.config.timezone.as_deref().is_some_and(|s| !s.trim().is_empty()) {
        let canonical = state
            .club_schedules
            .validate_timezone(body.config.timezone.as_deref())
            .await
            .map_err(map_club_schedule_error)?;
        body.config.timezone = Some(canonical);
    }
    let created = state
        .tournaments
        .create_tournament(club_id, claims.sub.0, body)
        .await?;
    let created =
        enrich_tournament_lobby_response(&headers, &state, club_id, claims.sub, true, created)
            .await;

    // Notify active club members (excluding creator) about the new tournament.
    if let Some(pg_club) = &state.pg_club {
        let pg_club_bg = Arc::clone(pg_club);
        let hub = Arc::clone(&state.notification_hub);
        let creator_id = claims.sub.0;
        let t_id = created.get("id").and_then(|v| v.as_i64()).unwrap_or(0);
        let t_name = created
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("New Tournament")
            .to_owned();
        let club_name = created
            .get("club_name")
            .and_then(|v| v.as_str())
            .unwrap_or("Your Club")
            .to_owned();
        let sched_ms = created
            .get("scheduled_start_ms")
            .and_then(|v| v.as_u64())
            .filter(|&ms| ms > 0);
        let tz_opt = created
            .get("timezone")
            .and_then(|v| v.as_str())
            .map(str::to_owned);
        let formatted_start = match sched_ms {
            Some(ms) => Some(
                state
                    .club_schedules
                    .format_event_time_in_tz(
                        i64::try_from(ms).unwrap_or(0),
                        tz_opt.as_deref().unwrap_or("UTC"),
                    )
                    .await,
            ),
            None => None,
        };
        tokio::spawn(async move {
            let members = pg_club_bg
                .list_active_member_ids(AuthClubId(club_id))
                .await
                .unwrap_or_default();
            let recipients: Vec<u64> = members
                .into_iter()
                .map(|u| u.0)
                .filter(|&uid| uid != creator_id)
                .collect();
            if !recipients.is_empty() {
                let body_text = match &formatted_start {
                    Some(ts) => format!("{t_name} starts {ts} — open for registration!"),
                    None => format!("{t_name} is open for registration!"),
                };
                hub.notify_users(
                    recipients,
                    "TOURNAMENT_CREATED",
                    Some(club_id),
                    None,
                    format!("New Tournament • {club_name}"),
                    body_text,
                    serde_json::json!({
                        "tournament_id": t_id,
                        "scheduled_start_ms": sched_ms,
                        "timezone": tz_opt,
                    }),
                )
                .await;
            }
        });
    }

    Ok((StatusCode::CREATED, Json(created)))
}

async fn list_club_tournaments_handler(
    headers: HeaderMap,
    Path(club_id): Path<u64>,
    State(state): State<ApiState>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    ensure_club_tournament_member(&state, club_id, claims.sub).await?;
    let is_director = is_club_owner_or_manager(&state, club_id, claims.sub).await;
    let list = state
        .tournaments
        .list_club_tournaments(club_id, is_director)
        .await?;
    Ok((StatusCode::OK, Json(list)))
}

async fn get_club_tournament_lobby_handler(
    headers: HeaderMap,
    Path((club_id, tournament_id)): Path<(u64, i64)>,
    Query(q): Query<TournamentInviteQuery>,
    State(state): State<ApiState>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    ensure_tournament_access(
        &state,
        club_id,
        tournament_id,
        claims.sub,
        q.invite_code.as_deref(),
    )
    .await?;
    let is_director = is_club_owner_or_manager(&state, club_id, claims.sub).await;
    let lobby = state
        .tournaments
        .get_tournament_lobby(club_id, tournament_id, claims.sub.0, is_director)
        .await?;
    let lobby =
        enrich_tournament_lobby_response(&headers, &state, club_id, claims.sub, is_director, lobby)
            .await;
    Ok((StatusCode::OK, Json(lobby)))
}

async fn register_club_tournament_handler(
    headers: HeaderMap,
    Path((club_id, tournament_id)): Path<(u64, i64)>,
    Query(q): Query<TournamentInviteQuery>,
    State(state): State<ApiState>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    state
        .handle
        .services()
        .auth
        .require_gameplay_eligible(claims.sub)
        .await?;
    ensure_tournament_access(
        &state,
        club_id,
        tournament_id,
        claims.sub,
        q.invite_code.as_deref(),
    )
    .await?;
    let is_director = is_club_owner_or_manager(&state, club_id, claims.sub).await;
    let display_name = resolve_player_display_name(&state, claims.sub).await;
    let lobby = state
        .tournaments
        .register_player(club_id, tournament_id, claims.sub.0, display_name, is_director)
        .await?;
    let lobby =
        enrich_tournament_lobby_response(&headers, &state, club_id, claims.sub, is_director, lobby)
            .await;
    telemetry::record_funnel_event(
        telemetry::FunnelEvent::TournamentRegistered,
        platform_from_headers(&headers),
    );
    Ok((StatusCode::OK, Json(lobby)))
}

async fn unregister_club_tournament_handler(
    headers: HeaderMap,
    Path((club_id, tournament_id)): Path<(u64, i64)>,
    State(state): State<ApiState>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    ensure_tournament_access(&state, club_id, tournament_id, claims.sub, None).await?;
    let is_director = is_club_owner_or_manager(&state, club_id, claims.sub).await;
    let lobby = state
        .tournaments
        .unregister_player(club_id, tournament_id, claims.sub.0, is_director)
        .await?;
    let lobby =
        enrich_tournament_lobby_response(&headers, &state, club_id, claims.sub, is_director, lobby)
            .await;
    Ok((StatusCode::OK, Json(lobby)))
}

async fn reenter_club_tournament_handler(
    headers: HeaderMap,
    Path((club_id, tournament_id)): Path<(u64, i64)>,
    State(state): State<ApiState>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    state
        .handle
        .services()
        .auth
        .require_gameplay_eligible(claims.sub)
        .await?;
    ensure_tournament_access(&state, club_id, tournament_id, claims.sub, None).await?;
    let is_director = is_club_owner_or_manager(&state, club_id, claims.sub).await;
    let lobby = state
        .tournaments
        .reenter_player(club_id, tournament_id, claims.sub.0, is_director)
        .await?;
    let lobby =
        enrich_tournament_lobby_response(&headers, &state, club_id, claims.sub, is_director, lobby)
            .await;
    Ok((StatusCode::OK, Json(lobby)))
}

async fn rebuy_club_tournament_handler(
    headers: HeaderMap,
    Path((club_id, tournament_id)): Path<(u64, i64)>,
    State(state): State<ApiState>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    state
        .handle
        .services()
        .auth
        .require_gameplay_eligible(claims.sub)
        .await?;
    ensure_tournament_access(&state, club_id, tournament_id, claims.sub, None).await?;
    let is_director = is_club_owner_or_manager(&state, club_id, claims.sub).await;
    let lobby = state
        .tournaments
        .rebuy_player(club_id, tournament_id, claims.sub.0, is_director)
        .await?;
    let lobby =
        enrich_tournament_lobby_response(&headers, &state, club_id, claims.sub, is_director, lobby)
            .await;
    Ok((StatusCode::OK, Json(lobby)))
}

async fn addon_club_tournament_handler(
    headers: HeaderMap,
    Path((club_id, tournament_id)): Path<(u64, i64)>,
    State(state): State<ApiState>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    state
        .handle
        .services()
        .auth
        .require_gameplay_eligible(claims.sub)
        .await?;
    ensure_tournament_access(&state, club_id, tournament_id, claims.sub, None).await?;
    let is_director = is_club_owner_or_manager(&state, club_id, claims.sub).await;
    let lobby = state
        .tournaments
        .addon_player(club_id, tournament_id, claims.sub.0, is_director)
        .await?;
    let lobby =
        enrich_tournament_lobby_response(&headers, &state, club_id, claims.sub, is_director, lobby)
            .await;
    Ok((StatusCode::OK, Json(lobby)))
}

async fn director_club_tournament_handler(
    headers: HeaderMap,
    Path((club_id, tournament_id)): Path<(u64, i64)>,
    State(state): State<ApiState>,
    Json(body): Json<crate::tournament::DirectorActionInput>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    tracing::Span::current().record("tournament_id", tournament_id);
    if !is_club_owner_or_manager(&state, club_id, claims.sub).await {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "Only club owners or managers can perform tournament director actions.",
        ));
    }
    let lobby = state
        .tournaments
        .director_action(club_id, tournament_id, claims.sub.0, body)
        .await?;
    let lobby =
        enrich_tournament_lobby_response(&headers, &state, club_id, claims.sub, true, lobby).await;
    Ok((StatusCode::OK, Json(lobby)))
}

async fn get_club_tournament_results_handler(
    headers: HeaderMap,
    Path((club_id, tournament_id)): Path<(u64, i64)>,
    State(state): State<ApiState>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    ensure_tournament_access(&state, club_id, tournament_id, claims.sub, None).await?;
    let is_director = is_club_owner_or_manager(&state, club_id, claims.sub).await;
    let results = state
        .tournaments
        .get_tournament_results(club_id, tournament_id, is_director)
        .await?;
    Ok((StatusCode::OK, Json(results)))
}

impl From<crate::stats::StatsServiceError> for ApiError {
    fn from(err: crate::stats::StatsServiceError) -> Self {
        use crate::stats::StatsServiceError as S;
        match err {
            S::BadRequest(m) => Self::new(StatusCode::BAD_REQUEST, "invalid_input", m),
            S::ProRequired(m) => Self::new(StatusCode::FORBIDDEN, "pro_required", m),
            S::InsufficientCredits {
                available_centi,
                required_centi,
            } => Self::new(
                StatusCode::PAYMENT_REQUIRED,
                "insufficient_credits",
                format!(
                    "You need {required_centi} centi-credits in Hosting Credits (available: {available_centi})."
                ),
            ),
            S::WalletDelinquent => Self::new(
                StatusCode::PAYMENT_REQUIRED,
                "wallet_delinquent",
                "Your Hosting Credit wallet is temporarily suspended pending billing resolution.",
            ),
            S::Internal(m) => {
                tracing::error!(error = %m, "stats service internal error");
                Self::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "server_error",
                    "Unable to load Table Intel stats right now.",
                )
            }
        }
    }
}

async fn require_stats_enabled(
    state: &ApiState,
) -> Result<crate::remote_config::RemoteStatsConfig, ApiError> {
    let cfg = state.remote_config.stats_config(&state.config).await;
    if !cfg.enabled {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "stats_disabled",
            "Table Intel & Smart HUD is currently disabled.",
        ));
    }
    Ok(cfg)
}

async fn resolve_club_hud_enabled(state: &ApiState, club_id: u64) -> bool {
    if let Some(v) = state.stats.club_hud_allowed_override(club_id) {
        return v;
    }
    state
        .handle
        .services()
        .clubs
        .is_opponent_hud_allowed(AuthClubId(club_id))
        .await
}

async fn get_stats_entitlement_handler(
    headers: HeaderMap,
    State(state): State<ApiState>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    let cfg = require_stats_enabled(&state).await?;
    let view = state
        .stats
        .get_entitlement(claims.sub.0, &cfg, now_secs())
        .await?;
    Ok((StatusCode::OK, Json(view)))
}

async fn activate_stats_trial_handler(
    headers: HeaderMap,
    State(state): State<ApiState>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    let cfg = require_stats_enabled(&state).await?;
    // SEC-08: Block 7-day Stats Pro trial grants for recreated tombstoned identities.
    if let Some(pg_auth) = state.pg_auth.as_ref() {
        if pg_auth.is_identity_tombstoned(claims.sub).await? {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "trial_not_eligible",
                "This account is not eligible for a free trial.",
            ));
        }
    }
    let resp = state
        .stats
        .activate_trial(claims.sub.0, &cfg, now_secs())
        .await?;
    telemetry::record_funnel_event(
        telemetry::FunnelEvent::StatsTrialStarted,
        platform_from_headers(&headers),
    );
    Ok((StatusCode::OK, Json(resp)))
}

#[derive(Deserialize)]
struct RedeemStatsPassPayload {
    pass_kind: String,
    #[serde(default)]
    idempotency_key: Option<String>,
}

async fn redeem_stats_pass_handler(
    headers: HeaderMap,
    State(state): State<ApiState>,
    Json(body): Json<RedeemStatsPassPayload>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    let cfg = require_stats_enabled(&state).await?;
    let resp = state
        .stats
        .redeem_credit_pass(
            state.handle.services().billing.as_ref(),
            claims.sub.0,
            &body.pass_kind,
            body.idempotency_key,
            &cfg,
            now_secs(),
        )
        .await?;
    telemetry::record_funnel_event(
        telemetry::FunnelEvent::StatsProUnlocked,
        platform_from_headers(&headers),
    );
    Ok((StatusCode::OK, Json(resp)))
}

#[derive(Deserialize)]
struct VerifyStatsSubscriptionPayload {
    provider: String,
    product_sku: String,
    payload_token: String,
    #[serde(default)]
    external_tx_id: Option<String>,
    #[serde(default)]
    expires_at_secs: Option<u64>,
}

async fn verify_stats_subscription_handler(
    headers: HeaderMap,
    State(state): State<ApiState>,
    Json(body): Json<VerifyStatsSubscriptionPayload>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    let cfg = require_stats_enabled(&state).await?;

    let (receipt_provider, stats_provider) = match body.provider.trim().to_ascii_lowercase().as_str()
    {
        "apple" | "apple_iap" | "apple_sub" => (ReceiptProvider::AppleIap, "apple_sub"),
        "google" | "google_play" | "google_sub" => (ReceiptProvider::GooglePlay, "google_sub"),
        _ => {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_provider",
                "provider must be 'apple_iap'/'apple_sub' or 'google_play'/'google_sub'",
            ));
        }
    };

    let product_sku = body.product_sku.trim().to_owned();
    let payload_token = body.payload_token.trim().to_owned();
    let external_tx_id = body
        .external_tx_id
        .as_deref()
        .map(str::trim)
        .unwrap_or("")
        .to_owned();
    if product_sku.is_empty() || payload_token.is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_receipt",
            "product_sku and payload_token must be non-empty",
        ));
    }

    let monthly = cfg.pro_monthly_sku.trim();
    let annual = cfg.pro_annual_sku.trim();
    let sku_allowed = (!monthly.is_empty() && product_sku == monthly)
        || (!annual.is_empty() && product_sku == annual);
    if !sku_allowed {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_sku",
            "product_sku must match configured pro_monthly_sku or pro_annual_sku",
        ));
    }

    let now = now_secs();
    let raw = RawReceipt {
        provider: receipt_provider,
        external_tx_id,
        owner_id: BillingUserId::from(claims.sub.0.to_string()),
        product_sku: product_sku.clone(),
        payload_token,
        issued_at_secs: now,
    };
    let verified = state
        .receipt_verifier
        .verify_subscription_receipt(raw)
        .await
        .map_err(ApiError::from)?;

    let expires_at_secs = verified
        .expires_at_secs
        .or(body.expires_at_secs)
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_receipt",
                "subscription expiration timestamp missing from verified receipt",
            )
        })?;
    if expires_at_secs <= now {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "subscription_expired",
            "subscription receipt is already expired",
        ));
    }

    let resp = state
        .stats
        .grant_subscription_entitlement(
            claims.sub.0,
            stats_provider,
            &product_sku,
            &verified.original_tx_id,
            expires_at_secs,
            "active",
            &cfg,
            now,
        )
        .await?;
    telemetry::record_funnel_event(
        telemetry::FunnelEvent::StatsProUnlocked,
        platform_from_headers(&headers),
    );
    Ok((StatusCode::OK, Json(resp)))
}

#[derive(Deserialize, Default)]
struct SelfStatsQuery {
    #[serde(default)]
    club_id: Option<u64>,
    #[serde(default)]
    variant: Option<String>,
    #[serde(default)]
    format: Option<String>,
}

async fn get_self_stats_handler(
    headers: HeaderMap,
    Query(query): Query<SelfStatsQuery>,
    State(state): State<ApiState>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    let cfg = require_stats_enabled(&state).await?;
    if let Some(cid) = query.club_id {
        state
            .handle
            .services()
            .clubs
            .verify_table_join_eligible(AuthClubId(cid), claims.sub)
            .await?;
    }
    let resp = state
        .stats
        .get_self_stats(
            claims.sub.0,
            query.club_id,
            query.variant.as_deref(),
            query.format.as_deref(),
            &cfg,
            now_secs(),
        )
        .await?;
    Ok((StatusCode::OK, Json(resp)))
}

async fn get_table_hud_handler(
    headers: HeaderMap,
    Path(id_or_code): Path<String>,
    State(state): State<ApiState>,
) -> Result<Response, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    let cfg = require_stats_enabled(&state).await?;
    if let Some(replay_resp) = maybe_fly_replay(&state, &headers, &id_or_code).await? {
        return Ok(replay_resp);
    }
    let tid = state
        .handle
        .resolve_table_id(&id_or_code)
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "not_found", "table not found"))?;
    ensure_table_access(&state, tid, &id_or_code, claims.sub).await?;
    let meta = state.handle.table_metadata(tid);
    let view = state
        .handle
        .project_table_view_async(tid, Some(UserId(claims.sub.0)))
        .await?;
    // SEC-16: Table HUD requires viewer to be seated at the table (or table owner/floor).
    let is_seated = view
        .seats
        .iter()
        .flatten()
        .any(|s| s.player_id.0 == claims.sub.0);
    let is_floor = match &meta {
        Some(m) => is_table_floor_authorized(&state, m, claims.sub).await,
        None => false,
    };
    if !is_seated && !is_floor {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "Take a seat at this table to view the Table Intel HUD.",
        ));
    }
    let club_id = view.club_id.map(|c| c.0).or_else(|| meta.as_ref().and_then(|m| m.club_id.map(|c| c.0)));
    let club_hud_enabled = match club_id {
        Some(cid) => resolve_club_hud_enabled(&state, cid).await,
        None => false,
    };
    let variant = match view.config.variant {
        poker_core::Variant::Nlh => "Nlh",
        poker_core::Variant::Plo4 => "Plo4",
        poker_core::Variant::Plo5 => "Plo5",
        poker_core::Variant::Roe => "Roe",
    };
    let format = if meta.as_ref().is_some_and(|m| m.tournament_id.is_some())
        || view.config.tournament_mode
    {
        "tournament"
    } else {
        "cash"
    };
    let seated: Vec<(u8, u64, String)> = view
        .seats
        .iter()
        .enumerate()
        .filter_map(|(idx, slot)| {
            slot.as_ref()
                .map(|s| (idx as u8, s.player_id.0, s.display_name.clone()))
        })
        .collect();
    let resp = state
        .stats
        .get_table_hud(
            claims.sub.0,
            tid.0,
            club_id,
            variant,
            format,
            club_hud_enabled,
            seated,
            &cfg,
            now_secs(),
        )
        .await?;
    Ok((StatusCode::OK, Json(resp)).into_response())
}

#[derive(Deserialize, Default)]
struct PlayerStatsQuery {
    #[serde(default)]
    club_id: Option<u64>,
    #[serde(default)]
    variant: Option<String>,
}

async fn get_player_stats_handler(
    headers: HeaderMap,
    Path(target_user_id): Path<u64>,
    Query(query): Query<PlayerStatsQuery>,
    State(state): State<ApiState>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    let cfg = require_stats_enabled(&state).await?;
    // SEC-16: Strict per-user 15 req/min rate limit to prevent club-wide stats scraping.
    if !state.stats_user_limiter.allow(claims.sub.0) {
        telemetry::inc_rate_limit_rejected("stats_player");
        return Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "Too many player stats lookups. Please try again in a minute.",
        ));
    }
    let is_self = claims.sub.0 == target_user_id;
    let (club_hud_enabled, show_profit_split) = if let Some(cid) = query.club_id {
        state
            .handle
            .services()
            .clubs
            .verify_table_join_eligible(AuthClubId(cid), claims.sub)
            .await?;
        if !is_self {
            // SEC-16: Verify target_user_id is an active member of club_id.
            state
                .handle
                .services()
                .clubs
                .verify_table_join_eligible(AuthClubId(cid), AuthUserId(target_user_id))
                .await
                .map_err(|_| {
                    ApiError::new(
                        StatusCode::NOT_FOUND,
                        "not_found",
                        "Player is not an active member of this club.",
                    )
                })?;
            // SEC-16: Require at least 1 shared hand in this club (or currently seated together).
            let shared = state
                .stats
                .has_shared_hands(cid, claims.sub.0, target_user_id)
                .await
                .unwrap_or(false);
            if !shared {
                let mut seated_together = false;
                for m in state.handle.list_active_tables() {
                    if m.club_id.map(|c| c.0) == Some(cid) {
                        if let Ok(v) = state.handle.project_table_view_async(m.table_id, None).await
                        {
                            let has_viewer = v
                                .seats
                                .iter()
                                .flatten()
                                .any(|s| s.player_id.0 == claims.sub.0);
                            let has_target = v
                                .seats
                                .iter()
                                .flatten()
                                .any(|s| s.player_id.0 == target_user_id);
                            if has_viewer && has_target {
                                seated_together = true;
                                break;
                            }
                        }
                    }
                }
                if !seated_together {
                    return Err(ApiError::new(
                        StatusCode::FORBIDDEN,
                        "shared_hand_required",
                        "Play at least one hand with this player in the club to view their profile.",
                    ));
                }
            }
        }
        let ledger_visible = is_self
            || authorize_view_club_ledger(&state, cid, claims.sub)
                .await
                .is_ok();
        (resolve_club_hud_enabled(&state, cid).await, ledger_visible)
    } else if !is_self {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_input",
            "club_id is required when viewing another player's stats",
        ));
    } else {
        (true, true)
    };
    let resp = state
        .stats
        .get_player_profile(
            claims.sub.0,
            target_user_id,
            query.club_id,
            query.variant.as_deref(),
            club_hud_enabled,
            show_profit_split,
            &cfg,
            now_secs(),
        )
        .await?;
    Ok((StatusCode::OK, Json(resp)))
}

#[derive(Deserialize)]
struct UpsertPlayerNotePayload {
    color_tag: String,
    #[serde(default)]
    note_text: Option<String>,
}

async fn upsert_player_note_handler(
    headers: HeaderMap,
    Path(target_user_id): Path<u64>,
    State(state): State<ApiState>,
    Json(body): Json<UpsertPlayerNotePayload>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    let cfg = require_stats_enabled(&state).await?;
    let resp = state
        .stats
        .upsert_note(
            claims.sub.0,
            target_user_id,
            &body.color_tag,
            body.note_text.as_deref(),
            &cfg,
            now_secs(),
            now_ms(),
        )
        .await?;
    Ok((StatusCode::OK, Json(resp)))
}

// ---------------------------------------------------------------------------
// Club Game Schedules & RSVPs (UX Delight Wave 3)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct ClubScheduleRsvpRequest {
    status: String,
}

async fn is_active_club_member(
    state: &ApiState,
    club_id: u64,
    user_id: AuthUserId,
) -> bool {
    if let Some(pg_club) = &state.pg_club {
        pg_club.is_active_member(AuthClubId(club_id), user_id).await
    } else if is_club_owner_or_manager(state, club_id, user_id).await {
        true
    } else {
        state
            .handle
            .services()
            .clubs
            .verify_table_join_eligible(AuthClubId(club_id), user_id)
            .await
            .is_ok()
    }
}

fn map_club_schedule_error(err: crate::club_schedules::ClubScheduleError) -> ApiError {
    match err {
        crate::club_schedules::ClubScheduleError::Validation(msg) => {
            ApiError::new(StatusCode::BAD_REQUEST, "validation_error", msg)
        }
        crate::club_schedules::ClubScheduleError::NotFound => {
            ApiError::new(StatusCode::NOT_FOUND, "not_found", "scheduled game not found")
        }
        crate::club_schedules::ClubScheduleError::LimitExceeded(msg) => {
            ApiError::new(StatusCode::CONFLICT, "limit_exceeded", msg)
        }
        crate::club_schedules::ClubScheduleError::Internal(msg) => {
            tracing::error!(error = %msg, "club schedule storage error");
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "failed to process scheduled game request",
            )
        }
    }
}

fn schedule_view_to_json(
    schedule: &poker_pg::ClubGameScheduleView,
    web_origin: &str,
) -> serde_json::Value {
    let mut val = serde_json::to_value(schedule).unwrap_or_else(|_| serde_json::json!({}));
    if let Some(obj) = val.as_object_mut() {
        obj.insert(
            "invite_url".to_owned(),
            serde_json::json!(format!("{web_origin}/game/{}", schedule.invite_code)),
        );
    }
    val
}

async fn list_club_schedules_handler(
    headers: HeaderMap,
    Path(club_id): Path<u64>,
    State(state): State<ApiState>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    let can_manage = is_club_owner_or_manager(&state, club_id, claims.sub).await;
    if !can_manage && !is_active_club_member(&state, club_id, claims.sub).await {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "only active club members can view scheduled games",
        ));
    }
    let club_id_i64 = i64::try_from(club_id).map_err(|_| {
        ApiError::new(StatusCode::BAD_REQUEST, "validation_error", "invalid club_id")
    })?;
    let schedules = state
        .club_schedules
        .list_schedules(club_id_i64, claims.sub.0, can_manage)
        .await
        .map_err(map_club_schedule_error)?;
    let web_origin = resolve_public_web_origin(&headers, &state);
    let enriched: Vec<serde_json::Value> = schedules
        .iter()
        .map(|s| schedule_view_to_json(s, &web_origin))
        .collect();
    Ok((StatusCode::OK, Json(serde_json::json!({ "schedules": enriched }))))
}

async fn create_club_schedule_handler(
    headers: HeaderMap,
    Path(club_id): Path<u64>,
    State(state): State<ApiState>,
    Json(body): Json<crate::club_schedules::CreateClubScheduleInput>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    if !is_club_owner_or_manager(&state, club_id, claims.sub).await {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "only club owners or managers can schedule games",
        ));
    }
    let club_id_i64 = i64::try_from(club_id).map_err(|_| {
        ApiError::new(StatusCode::BAD_REQUEST, "validation_error", "invalid club_id")
    })?;
    let cur_ms = i64::try_from(now_ms()).unwrap_or(i64::MAX);
    let schedule = state
        .club_schedules
        .create_schedule(club_id_i64, claims.sub.0, &body, cur_ms)
        .await
        .map_err(map_club_schedule_error)?;

    if let Some(pg_club) = state.pg_club.clone() {
        let hub = Arc::clone(&state.notification_hub);
        let creator_id = claims.sub;
        let sched_id = schedule.id;
        let title_text = schedule.title.clone();
        let variant = schedule.variant.clone();
        let sb = schedule.small_blind;
        let bb = schedule.big_blind;
        let start_ms = schedule.scheduled_start_ms;
        let tz = schedule.timezone.clone();
        let formatted_start = state
            .club_schedules
            .format_event_time_in_tz(start_ms, &tz)
            .await;
        tokio::spawn(async move {
            if let Ok(members) = pg_club.list_active_member_ids(AuthClubId(club_id)).await {
                let recipients: Vec<u64> = members
                    .into_iter()
                    .filter(|uid| *uid != creator_id)
                    .map(|uid| uid.0)
                    .collect();
                if !recipients.is_empty() {
                    let title = format!("New game scheduled: {title_text}");
                    let body = format!(
                        "{variant} {sb}/{bb} Play Chips • {formatted_start} • Tap to RSVP."
                    );
                    let payload = serde_json::json!({
                        "schedule_id": sched_id,
                        "club_id": club_id,
                        "scheduled_start_ms": start_ms,
                        "timezone": tz,
                        "variant": variant,
                    });
                    hub.notify_users(
                        recipients,
                        crate::club_schedules::NOTIFICATION_KIND_SCHEDULED,
                        Some(club_id),
                        None,
                        title,
                        body,
                        payload,
                    )
                    .await;
                }
            }
        });
    }

    let web_origin = resolve_public_web_origin(&headers, &state);
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({ "schedule": schedule_view_to_json(&schedule, &web_origin) })),
    ))
}

async fn rsvp_club_schedule_handler(
    headers: HeaderMap,
    Path((club_id, schedule_id)): Path<(u64, i64)>,
    State(state): State<ApiState>,
    Json(body): Json<ClubScheduleRsvpRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    let can_manage = is_club_owner_or_manager(&state, club_id, claims.sub).await;
    if !can_manage && !is_active_club_member(&state, club_id, claims.sub).await {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "only active club members can RSVP to scheduled games",
        ));
    }
    let club_id_i64 = i64::try_from(club_id).map_err(|_| {
        ApiError::new(StatusCode::BAD_REQUEST, "validation_error", "invalid club_id")
    })?;
    let cur_ms = i64::try_from(now_ms()).unwrap_or(i64::MAX);
    let schedule = state
        .club_schedules
        .rsvp_schedule(club_id_i64, schedule_id, claims.sub.0, &body.status, can_manage, cur_ms)
        .await
        .map_err(map_club_schedule_error)?;
    let web_origin = resolve_public_web_origin(&headers, &state);
    Ok((
        StatusCode::OK,
        Json(serde_json::json!({ "schedule": schedule_view_to_json(&schedule, &web_origin) })),
    ))
}

async fn public_schedule_invite_landing_handler(
    headers: HeaderMap,
    client_ip: Option<Extension<ClientIp>>,
    Path(invite_code): Path<String>,
    State(state): State<ApiState>,
) -> Result<Response, ApiError> {
    let ip = client_ip
        .map(|Extension(c)| c.0)
        .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
    if !state.redeem_limiter.allow_ip(ip) {
        telemetry::inc_rate_limit_rejected("schedule_invite");
        return Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "Too many invite lookups. Please try again in a minute.",
        ));
    }
    let schedule = state
        .club_schedules
        .get_by_invite_code(&invite_code, 0, false)
        .await
        .map_err(map_club_schedule_error)?
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                "not_found",
                "Scheduled game invite not found or cancelled.",
            )
        })?;
    let club_id = u64::try_from(schedule.club_id).unwrap_or(0);
    let snapshot = state
        .handle
        .services()
        .clubs
        .club_recruitment_snapshot(AuthClubId(club_id), None)
        .await
        .ok()
        .flatten();
    let club_name = snapshot
        .as_ref()
        .map(|s| s.club_name.clone())
        .unwrap_or_else(|| "Ace Kicker Club".to_owned());
    let member_count = snapshot.as_ref().map(|s| s.active_member_count).unwrap_or(0);
    let members_note = if member_count > 0 {
        format!(" • {member_count} members")
    } else {
        String::new()
    };
    let escaped_title = escape_html(&schedule.title);
    let escaped_club = escape_html(&club_name);
    let escaped_code = escape_html(&schedule.invite_code);
    let escaped_variant = escape_html(&schedule.variant);
    let start_ms = schedule.scheduled_start_ms;
    let escaped_tz = escape_html(&schedule.timezone);
    let host_time_label = state
        .club_schedules
        .format_event_time_in_tz(start_ms, &schedule.timezone)
        .await;
    let escaped_host_time = escape_html(&host_time_label);
    let og_desc = escape_html(&format!(
        "{} • {} {}/{} • {}-Max • {}/{} In • Tap to RSVP in Ace Kicker (Virtual Play Chips Only).",
        host_time_label,
        schedule.variant,
        schedule.small_blind,
        schedule.big_blind,
        schedule.max_seats,
        schedule.in_count,
        schedule.max_seats
    ));
    let store_buttons_html = render_store_buttons_html();
    let web_path = format!("game/{}", schedule.invite_code);
    let custom_scheme = format!("clubpoker://game/{}", schedule.invite_code);
    let smart_meta = render_smart_app_redirect_head_meta(&web_path);
    let smart_script =
        render_smart_app_redirect_script(&custom_scheme, &web_path, is_link_preview_crawler(&headers));
    let badge_html = if schedule.launched_table_id.is_some() {
        r#"<div class="badge" style="background:#167a5233;color:#34d399;border-color:#34d39966">LIVE NOW • CLUB GAME</div>"#
    } else {
        r#"<div class="badge">UPCOMING CLUB GAME</div>"#
    };
    let html = format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>{escaped_title} — Ace Kicker</title>
{smart_meta}
<meta property="og:type" content="website" />
<meta property="og:title" content="{escaped_title} — {escaped_club}" />
<meta property="og:description" content="{og_desc}" />
<meta property="og:image" content="{OG_IMAGE_URL}" />
<style>
  * {{ box-sizing: border-box; }}
  body {{ font-family: -apple-system, BlinkMacSystemFont, sans-serif; background: radial-gradient(circle at top, #0f2920 0%, #071310 60%); color: #f3f8f5; display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; padding: 20px; }}
  .card {{ background: #0e211b; border: 1px solid #d9b25f55; border-radius: 20px; padding: 28px; max-width: 400px; width: 100%; text-align: center; box-shadow: 0 18px 40px rgba(0,0,0,0.45); }}
  .badge {{ display: inline-block; background: #d9b25f22; color: #d9b25f; border: 1px solid #d9b25f55; border-radius: 999px; font-size: 11px; font-weight: 700; letter-spacing: 0.06em; padding: 4px 12px; margin-bottom: 10px; }}
  .code {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 26px; letter-spacing: 3px; color: #d9b25f; background: #153128; padding: 12px 16px; border-radius: 12px; margin: 16px 0 10px; }}
  .meta {{ color: #c7dcd3; font-size: 14px; margin: 8px 0 4px; }}
  .btn {{ display: block; background: #d9b25f; color: #1b1405; font-weight: 800; text-decoration: none; padding: 14px 20px; border-radius: 12px; width: 100%; font-size: 15px; border: none; cursor: pointer; margin-top: 8px; }}
  .btn.sec {{ background: #132b22; color: #d9b25f; border: 1px solid #d9b25f55; font-weight: 700; padding: 11px 16px; font-size: 13.5px; margin-top: 0; }}
  .store-row {{ display: grid; grid-template-columns: 1fr 1fr; gap: 8px; margin-top: 12px; }}
  .btn-store {{ display: block; background: #132b22; color: #f3f8f5; border: 1px solid #35806288; font-weight: 700; text-decoration: none; padding: 10px 10px; border-radius: 10px; text-align: center; font-size: 12px; }}
  p {{ color: #9bb8ac; font-size: 14px; margin: 8px 0; }}
  .compliance {{ font-size: 11px; color: #7f9c90; margin-top: 14px; }}
</style>
</head>
<body>
  <div class="card">
    {badge_html}
    <h2>{escaped_title}</h2>
    <p>Hosted by <strong>{escaped_club}</strong>{members_note}</p>
    <div class="meta">{escaped_variant} • {}/{} • {}-Max</div>
    <div class="meta" id="start-time" data-ms="{start_ms}" data-tz="{escaped_tz}" data-host-label="{escaped_host_time}">{escaped_host_time}</div>
    <div class="meta" id="countdown" style="color:#d9b25f;font-weight:700;display:none"></div>
    <div class="meta" id="host-time-note" style="font-size:12px;color:#9bb8ac;display:none"></div>
    <div class="meta">{}/{} In • {} Maybe</div>
    <div class="code">{escaped_code}</div>
    <button type="button" class="btn sec" data-code="{escaped_code}" data-label="Copy Code" onclick="copyInviteCode(this)">Copy Code</button>
    <a class="btn sec" style="margin-top:8px" href="/game/{escaped_code}/calendar.ics">Add to Calendar (.ics)</a>
    <a id="open-app-btn" class="btn" href="clubpoker://game/{escaped_code}">Open in Ace Kicker</a>
    {store_buttons_html}
    <p class="compliance">18+ • Virtual Play Chips Only • No Cash Value</p>
  </div>
  {SMART_INVITE_TIME_SCRIPT}
  {INVITE_COPY_SCRIPT}
  {smart_script}
</body>
</html>"#,
        schedule.small_blind,
        schedule.big_blind,
        schedule.max_seats,
        schedule.in_count,
        schedule.max_seats,
        schedule.maybe_count,
    );
    Ok(Html(html).into_response())
}

const SMART_INVITE_TIME_SCRIPT: &str = r#"<script>
(function(){
  var el = document.getElementById('start-time');
  var cd = document.getElementById('countdown');
  var hn = document.getElementById('host-time-note');
  if (!el) return;
  var ms = Number(el.getAttribute('data-ms') || '0');
  var hostTz = el.getAttribute('data-tz') || 'UTC';
  var hostLabel = el.getAttribute('data-host-label') || '';
  if (ms <= 0) return;
  try {
    var viewerTz = '';
    try { viewerTz = Intl.DateTimeFormat().resolvedOptions().timeZone || ''; } catch (_) {}
    if (typeof Temporal !== 'undefined' && viewerTz) {
      var zdt = Temporal.Instant.fromEpochMilliseconds(ms).toZonedDateTimeISO(viewerTz);
      el.textContent = zdt.toLocaleString(undefined, { weekday:'short', month:'short', day:'numeric', hour:'numeric', minute:'2-digit', timeZoneName:'short' });
    } else {
      el.textContent = new Date(ms).toLocaleString(undefined, { weekday:'short', month:'short', day:'numeric', hour:'numeric', minute:'2-digit', timeZoneName:'short' });
    }
    if (hn && hostLabel && viewerTz && viewerTz.toLowerCase() !== hostTz.toLowerCase()) {
      hn.textContent = 'Host time: ' + hostLabel;
      hn.style.display = 'block';
    }
    if (cd) {
      var diffMin = Math.round((ms - Date.now()) / 60000);
      if (diffMin >= 0 && diffMin <= 2) { cd.textContent = 'Starting soon'; cd.style.display = 'block'; }
      else if (diffMin > 2 && diffMin < 60) { cd.textContent = 'Starts in ' + diffMin + 'm'; cd.style.display = 'block'; }
      else if (diffMin >= 60 && diffMin < 1440) { var h = Math.floor(diffMin/60), m = diffMin%60; cd.textContent = 'Starts in ' + h + 'h' + (m>0 ? ' ' + m + 'm' : ''); cd.style.display = 'block'; }
      else if (diffMin >= 1440 && diffMin < 2880) { var d = Math.floor(diffMin/1440), rh = Math.floor((diffMin%1440)/60); cd.textContent = 'Starts in ' + d + 'd' + (rh>0 ? ' ' + rh + 'h' : ''); cd.style.display = 'block'; }
      else if (diffMin < 0 && diffMin >= -120) { cd.textContent = 'Started ' + Math.abs(diffMin) + 'm ago'; cd.style.display = 'block'; }
    }
  } catch (e) {
    el.textContent = hostLabel || new Date(ms).toUTCString();
  }
})();
</script>"#;

async fn public_schedule_calendar_ics_handler(
    Path(invite_code): Path<String>,
    State(state): State<ApiState>,
) -> Result<Response, ApiError> {
    let schedule = state
        .club_schedules
        .get_by_invite_code(&invite_code, 0, false)
        .await
        .map_err(map_club_schedule_error)?
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                "not_found",
                "Scheduled game invite not found or cancelled.",
            )
        })?;
    let invite_url = format!("https://acekicker.app/game/{}", schedule.invite_code);
    let desc = format!(
        "{} {}/{} Play Chips • {}-Max (No Cash Value)\nRSVP in Ace Kicker:\n{}",
        schedule.variant, schedule.small_blind, schedule.big_blind, schedule.max_seats, invite_url
    );
    let ics = crate::club_schedules::render_ics_calendar(
        &format!("schedule-{}@acekicker.app", schedule.id),
        &schedule.title,
        &desc,
        schedule.scheduled_start_ms,
        3 * 3_600 * 1_000,
        schedule.recurrence.eq_ignore_ascii_case("weekly"),
        &invite_url,
        i64::try_from(now_ms()).unwrap_or(0),
    );
    Ok((
        [
            (header::CONTENT_TYPE, "text/calendar; charset=utf-8"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"ace-kicker-game.ics\"",
            ),
            (header::CACHE_CONTROL, "public, max-age=60"),
        ],
        ics,
    )
        .into_response())
}

async fn get_schedule_by_invite_handler(
    headers: HeaderMap,
    client_ip: Option<Extension<ClientIp>>,
    Path(invite_code): Path<String>,
    State(state): State<ApiState>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    let ip = client_ip
        .map(|Extension(c)| c.0)
        .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
    if !state.redeem_limiter.allow(claims.sub.0, ip) {
        telemetry::inc_rate_limit_rejected("schedule_invite");
        return Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "Too many invite lookups. Please try again in a minute.",
        ));
    }
    let initial = state
        .club_schedules
        .get_by_invite_code(&invite_code, claims.sub.0, false)
        .await
        .map_err(map_club_schedule_error)?
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                "not_found",
                "Scheduled game invite not found or cancelled.",
            )
        })?;
    let club_id = u64::try_from(initial.club_id).map_err(|_| {
        ApiError::new(StatusCode::BAD_REQUEST, "validation_error", "invalid club_id")
    })?;
    let snapshot = state
        .handle
        .services()
        .clubs
        .club_recruitment_snapshot(AuthClubId(club_id), Some(claims.sub))
        .await?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "club_not_found", "Club not found."))?;
    if snapshot.viewer_status == "Banned" {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "member_banned",
            "You are banned from this club.",
        ));
    }
    let can_manage = is_club_owner_or_manager(&state, club_id, claims.sub).await;
    let schedule = if can_manage {
        state
            .club_schedules
            .get_by_invite_code(&invite_code, claims.sub.0, true)
            .await
            .map_err(map_club_schedule_error)?
            .unwrap_or(initial)
    } else {
        initial
    };
    let web_origin = resolve_public_web_origin(&headers, &state);
    let invite_url = format!("{web_origin}/game/{}", schedule.invite_code);
    Ok(Json(serde_json::json!({
        "schedule": schedule_view_to_json(&schedule, &web_origin),
        "club_id": club_id,
        "club_name": snapshot.club_name,
        "club_membership_status": snapshot.viewer_status,
        "auto_approve_join_requests": snapshot.auto_approve_join_requests,
        "invite_url": invite_url,
    })))
}

async fn rsvp_schedule_by_invite_handler(
    headers: HeaderMap,
    client_ip: Option<Extension<ClientIp>>,
    Path(invite_code): Path<String>,
    State(state): State<ApiState>,
    Json(body): Json<ClubScheduleRsvpRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    let ip = client_ip
        .map(|Extension(c)| c.0)
        .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
    if !state.redeem_limiter.allow(claims.sub.0, ip) {
        telemetry::inc_rate_limit_rejected("schedule_invite");
        return Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "Too many requests. Please try again in a minute.",
        ));
    }
    let status = body.status.trim().to_ascii_lowercase();
    if !matches!(status.as_str(), "in" | "maybe" | "out") {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "validation_error",
            "status must be one of in, maybe, or out",
        ));
    }
    let target = state
        .club_schedules
        .get_by_invite_code(&invite_code, claims.sub.0, false)
        .await
        .map_err(map_club_schedule_error)?
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                "not_found",
                "Scheduled game invite not found or cancelled.",
            )
        })?;
    let club_id = u64::try_from(target.club_id).map_err(|_| {
        ApiError::new(StatusCode::BAD_REQUEST, "validation_error", "invalid club_id")
    })?;

    let (club_name, membership_status, joined_club, club_join_pending) = if status == "out" {
        let snapshot = state
            .handle
            .services()
            .clubs
            .club_recruitment_snapshot(AuthClubId(club_id), Some(claims.sub))
            .await?
            .ok_or_else(|| {
                ApiError::new(StatusCode::NOT_FOUND, "club_not_found", "Club not found.")
            })?;
        if snapshot.viewer_status == "Banned" {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "member_banned",
                "You are banned from this club.",
            ));
        }
        (snapshot.club_name, snapshot.viewer_status, false, false)
    } else {
        let outcome = state
            .handle
            .services()
            .clubs
            .ensure_member_for_schedule_invite(AuthClubId(club_id), claims.sub, None)
            .await?;
        if outcome.newly_pending {
            if let Some(pg_club) = state.pg_club.clone() {
                let hub = Arc::clone(&state.notification_hub);
                let club_name_bg = outcome.club_name.clone();
                let applicant_nick = outcome.nickname.clone();
                let applicant_id = claims.sub.0;
                let game_title = target.title.clone();
                let sched_id = target.id;
                tokio::spawn(async move {
                    let admins = pg_club
                        .list_club_admin_ids(AuthClubId(club_id))
                        .await
                        .unwrap_or_default();
                    let recipients: Vec<u64> = admins
                        .into_iter()
                        .map(|u| u.0)
                        .filter(|&uid| uid != applicant_id)
                        .collect();
                    if !recipients.is_empty() {
                        hub.notify_users(
                            recipients,
                            "CLUB_JOIN_REQUEST",
                            Some(club_id),
                            None,
                            format!("Join request • {club_name_bg}"),
                            format!(
                                "{applicant_nick} RSVP'd to {game_title} and requested to join {club_name_bg}."
                            ),
                            serde_json::json!({
                                "applicant_user_id": applicant_id,
                                "schedule_id": sched_id,
                            }),
                        )
                        .await;
                    }
                });
            }
        }
        (
            outcome.club_name,
            outcome.membership_status,
            outcome.newly_active,
            outcome.newly_pending,
        )
    };

    let can_manage = is_club_owner_or_manager(&state, club_id, claims.sub).await;
    let cur_ms = i64::try_from(now_ms()).unwrap_or(i64::MAX);
    let schedule = state
        .club_schedules
        .rsvp_schedule(target.club_id, target.id, claims.sub.0, &status, can_manage, cur_ms)
        .await
        .map_err(map_club_schedule_error)?;
    let web_origin = resolve_public_web_origin(&headers, &state);
    let invite_url = format!("{web_origin}/game/{}", schedule.invite_code);
    Ok(Json(serde_json::json!({
        "schedule": schedule_view_to_json(&schedule, &web_origin),
        "club_id": club_id,
        "club_name": club_name,
        "club_membership_status": membership_status,
        "joined_club": joined_club,
        "club_join_pending": club_join_pending,
        "invite_url": invite_url,
    })))
}

async fn update_club_schedule_handler(
    headers: HeaderMap,
    Path((club_id, schedule_id)): Path<(u64, i64)>,
    State(state): State<ApiState>,
    Json(body): Json<crate::club_schedules::CreateClubScheduleInput>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    if !is_club_owner_or_manager(&state, club_id, claims.sub).await {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "only club owners or managers can edit scheduled games",
        ));
    }
    let club_id_i64 = i64::try_from(club_id).map_err(|_| {
        ApiError::new(StatusCode::BAD_REQUEST, "validation_error", "invalid club_id")
    })?;
    let cur_ms = i64::try_from(now_ms()).unwrap_or(i64::MAX);
    let (schedule, time_changed) = state
        .club_schedules
        .update_schedule(club_id_i64, schedule_id, claims.sub.0, &body, cur_ms)
        .await
        .map_err(map_club_schedule_error)?;

    if time_changed {
        let editor_id = claims.sub.0;
        let recipients: Vec<u64> = state
            .club_schedules
            .list_rsvp_recipient_ids(schedule.id)
            .await
            .into_iter()
            .filter(|uid| *uid != editor_id)
            .collect();
        if !recipients.is_empty() {
            let hub = Arc::clone(&state.notification_hub);
            let sched_id = schedule.id;
            let title_text = schedule.title.clone();
            let variant = schedule.variant.clone();
            let sb = schedule.small_blind;
            let bb = schedule.big_blind;
            let start_ms = schedule.scheduled_start_ms;
            let tz = schedule.timezone.clone();
            let formatted_start = state
                .club_schedules
                .format_event_time_in_tz(start_ms, &tz)
                .await;
            tokio::spawn(async move {
                let title = format!("Game rescheduled: {title_text}");
                let body = format!(
                    "{variant} {sb}/{bb} Play Chips • Now {formatted_start} • Tap to review RSVP."
                );
                let payload = serde_json::json!({
                    "schedule_id": sched_id,
                    "club_id": club_id,
                    "scheduled_start_ms": start_ms,
                    "timezone": tz,
                    "variant": variant,
                    "rescheduled": true,
                });
                hub.notify_users(
                    recipients,
                    crate::club_schedules::NOTIFICATION_KIND_SCHEDULED,
                    Some(club_id),
                    None,
                    title,
                    body,
                    payload,
                )
                .await;
            });
        }
    }

    let web_origin = resolve_public_web_origin(&headers, &state);
    Ok((
        StatusCode::OK,
        Json(serde_json::json!({ "schedule": schedule_view_to_json(&schedule, &web_origin) })),
    ))
}

async fn cancel_club_schedule_handler(
    headers: HeaderMap,
    Path((club_id, schedule_id)): Path<(u64, i64)>,
    State(state): State<ApiState>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = authenticate_bearer(&headers, &state).await?;
    if !is_club_owner_or_manager(&state, club_id, claims.sub).await {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "only club owners or managers can cancel scheduled games",
        ));
    }
    let club_id_i64 = i64::try_from(club_id).map_err(|_| {
        ApiError::new(StatusCode::BAD_REQUEST, "validation_error", "invalid club_id")
    })?;
    let cur_ms = i64::try_from(now_ms()).unwrap_or(i64::MAX);
    state
        .club_schedules
        .cancel_schedule(club_id_i64, schedule_id, cur_ms)
        .await
        .map_err(map_club_schedule_error)?;
    Ok((StatusCode::OK, Json(serde_json::json!({ "cancelled": true }))))
}

#[cfg(test)]
mod sec11_tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn ws_connection_limiter_enforces_per_ip_and_global_caps_with_raii_cleanup() {
        let limiter = Arc::new(WsConnectionLimiter::new(3, 2));
        let ip_a = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let ip_b = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));

        let g1 = limiter.try_acquire(ip_a).expect("1st from A");
        let g2 = limiter.try_acquire(ip_a).expect("2nd from A");
        assert!(
            limiter.try_acquire(ip_a).is_none(),
            "3rd from A must exceed per-IP limit of 2"
        );

        let g3 = limiter.try_acquire(ip_b).expect("1st from B");
        assert!(
            limiter.try_acquire(ip_b).is_none(),
            "4th overall must exceed global limit of 3"
        );

        drop(g1);
        drop(g2);
        {
            let inner = limiter.inner.lock().unwrap();
            assert!(!inner.per_ip.contains_key(&ip_a), "IP map entry must be pruned at 0");
            assert_eq!(inner.global, 1);
        }
        drop(g3);
        let inner = limiter.inner.lock().unwrap();
        assert_eq!(inner.global, 0);
        assert!(inner.per_ip.is_empty());
    }
}
