//! Production configuration for `poker-serverd` with environment loading, validation,
//! and secret-safe `Debug` redaction.

use std::fmt;
use std::path::PathBuf;

use poker_auth::{validate_e164_phone, DltConfig, JwtConfig};
use poker_infra::{OidcVerifierConfig, ReceiptVerifierConfig, TwilioSmsConfig};

/// Errors returned when loading or validating [`ServerConfig`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    /// A required configuration variable was missing or empty.
    MissingRequired(&'static str),
    /// TLS is required (`allow_insecure_plaintext == false`) but cert/key paths were omitted.
    TlsRequired,
    /// A numeric or boolean environment variable failed to parse.
    InvalidValue {
        /// Variable name.
        key: &'static str,
        /// Parse error description.
        reason: String,
    },
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingRequired(k) => write!(f, "missing required config: {k}"),
            Self::TlsRequired => write!(
                f,
                "TLS cert and key paths are required unless POKER_ALLOW_INSECURE_PLAINTEXT=true"
            ),
            Self::InvalidValue { key, reason } => write!(f, "invalid config {key}: {reason}"),
        }
    }
}

impl std::error::Error for ConfigError {}

/// Where `wss://` and `https://` TLS termination occurs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TlsMode {
    /// Terminate TLS inside `poker-serverd` via native `tokio-rustls` PEM certificates.
    #[default]
    Native,
    /// Terminate TLS at an upstream edge load balancer / reverse proxy (Fly Proxy, ALB, Cloudflare, Nginx)
    /// and accept forwarded plaintext HTTP/WS inside the private network.
    Proxy,
}

impl TlsMode {
    /// Lowercase wire/config name (`"native"` or `"proxy"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::Proxy => "proxy",
        }
    }
}

/// Cloud-agnostic runtime configuration for a Club Poker regional node.
#[derive(Clone)]
pub struct ServerConfig {
    /// Socket address to bind (`0.0.0.0:8443` by default).
    pub bind_addr: String,
    /// Logical geographic region identifier (e.g. `mumbai`, `hyderabad`, `singapore`).
    pub region: String,
    /// Unique engine node identifier within the region.
    pub node_id: String,
    /// PostgreSQL connection string (`DATABASE_URL`).
    pub database_url: Option<String>,
    /// Redis connection string (`REDIS_URL`).
    pub redis_url: Option<String>,
    /// NATS JetStream connection string (`NATS_URL`).
    pub nats_url: Option<String>,
    /// TLS termination mode (`native` inside `poker-serverd` or `proxy` at edge LB).
    pub tls_mode: TlsMode,
    /// Path to PEM-encoded TLS certificate chain (`POKER_TLS_CERT_PATH`).
    pub tls_cert_path: Option<PathBuf>,
    /// Path to PEM-encoded TLS private key (`POKER_TLS_KEY_PATH`).
    pub tls_key_path: Option<PathBuf>,
    /// Explicit escape hatch allowing plaintext HTTP/WS in local dev/tests.
    pub allow_insecure_plaintext: bool,
    /// HMAC secret for signing & verifying access JWTs (`POKER_JWT_SECRET`).
    pub jwt_secret: String,
    /// JWT issuer claim (`POKER_JWT_ISSUER`).
    pub jwt_issuer: String,
    /// Hex-encoded 32-byte WAL encryption master key (`POKER_WAL_MASTER_KEY_HEX`).
    pub wal_master_key_hex: Option<String>,
    /// Comma-separated WAL encryption keyring `<key_id>:<64-hex>,...` (`POKER_WAL_KEYRING_HEX`, first entry is active).
    pub wal_keyring_hex: Option<String>,
    /// WAL encryption key id (`POKER_WAL_KEY_ID`, default `1`).
    pub wal_key_id: u32,
    /// Optional dedicated secret/hex key for deleted-identity HMAC tombstones (`POKER_TOMBSTONE_HMAC_KEY`).
    pub tombstone_hmac_key: Option<String>,
    /// Allowed CORS origins (`POKER_CORS_ORIGINS`, comma-separated).
    pub cors_allowed_origins: Vec<String>,
    /// Per-IP HTTP API rate limit per minute (`POKER_RATE_LIMIT_RPM`).
    pub rate_limit_rpm: u32,
    /// Graceful drain deadline in seconds on `SIGTERM`/`SIGINT`.
    pub shutdown_grace_secs: u64,
    /// Emit structured JSON logs when `true` (`POKER_LOG_JSON`).
    pub json_logs: bool,
    /// Run embedded PostgreSQL migrations automatically on startup (`POKER_RUN_MIGRATIONS`).
    pub run_migrations: bool,
    /// Allow local/dev passwordless login (`POKER_ALLOW_DEV_LOGIN`, default `false`).
    pub allow_dev_login: bool,
    /// Allow `beta_sandbox` credit pack purchases (`POKER_ALLOW_BETA_PURCHASE`, default `false`).
    pub allow_beta_purchase: bool,
    /// Allow Apple/Google IAP receipts without configured store verification URL (`POKER_ALLOW_UNVERIFIED_IAP`, default `false`).
    pub allow_unverified_iap: bool,
    /// Require `appAccountToken` / `obfuscatedExternalAccountId` on Apple/Google IAP receipts (`POKER_STRICT_IAP_ACCOUNT_BINDING`, default `false`).
    pub strict_iap_account_binding: bool,
    /// Optional Apple App Store receipt verification endpoint (`POKER_APPLE_VERIFY_URL`).
    pub apple_verify_url: Option<String>,
    /// Optional Google Play receipt verification endpoint (`POKER_GOOGLE_VERIFY_URL`).
    pub google_verify_url: Option<String>,
    /// Allow deferred Web Checkout stub verification (`POKER_ALLOW_STUB_WEB_CHECKOUT`, default `false`).
    pub allow_stub_web_checkout: bool,
    /// Optional admin secret authorizing `POST /v1/billing/promo-codes` and `PUT /v1/admin/config` (`POKER_PROMO_ADMIN_SECRET`).
    pub promo_admin_secret: Option<String>,
    /// Optional bearer token protecting `GET /metrics` (`POKER_METRICS_TOKEN`).
    pub metrics_token: Option<String>,
    /// Per-owner/IP rate limit per minute on `POST /v1/billing/redeem` (`POKER_REDEEM_RATE_LIMIT_RPM`, default `10`).
    pub redeem_rate_limit_rpm: u32,
    /// Expected Apple App Store bundle ID (`POKER_APPLE_BUNDLE_ID`).
    pub apple_bundle_id: Option<String>,
    /// App Store Connect API Issuer ID (`POKER_APPLE_ISSUER_ID`).
    pub apple_issuer_id: Option<String>,
    /// App Store Connect API Key ID (`POKER_APPLE_KEY_ID`).
    pub apple_key_id: Option<String>,
    /// App Store Connect API PKCS#8 ECDSA P-256 private key PEM (`POKER_APPLE_PRIVATE_KEY_PEM`).
    pub apple_private_key_pem: Option<String>,
    /// Optional Apple Root CA PEM override for tests (`POKER_APPLE_ROOT_CA_PEM`).
    pub apple_root_ca_pem: Option<String>,
    /// Allowed Apple environments (`POKER_APPLE_ALLOWED_ENVIRONMENTS`, default `["Production"]`).
    pub apple_allowed_environments: Vec<String>,
    /// Android package name for Google Play Developer API & RTDN (`POKER_GOOGLE_PACKAGE_NAME`).
    pub google_package_name: Option<String>,
    /// Google service account email (`POKER_GOOGLE_SERVICE_ACCOUNT_EMAIL`).
    pub google_service_account_email: Option<String>,
    /// Google service account PKCS#8 RSA private key PEM (`POKER_GOOGLE_SERVICE_ACCOUNT_PRIVATE_KEY_PEM`).
    pub google_service_account_private_key_pem: Option<String>,
    /// Google OAuth2 token URL (`POKER_GOOGLE_OAUTH_TOKEN_URL`).
    pub google_oauth_token_url: String,
    /// Google Cloud Pub/Sub OIDC JWKS URL (`POKER_GOOGLE_PUBSUB_JWKS_URL`).
    pub google_pubsub_jwks_url: String,
    /// Expected `aud` claim for Google Cloud Pub/Sub push OIDC JWTs (`POKER_GOOGLE_PUBSUB_AUDIENCE`).
    pub google_pubsub_audience: Option<String>,
    /// Expected `email` claim for Google Cloud Pub/Sub push OIDC JWTs (`POKER_GOOGLE_PUBSUB_SERVICE_ACCOUNT_EMAIL`).
    pub google_pubsub_service_account_email: Option<String>,
    /// Public external HTTPS base URL for OAuth callback defaults (`POKER_PUBLIC_BASE_URL`).
    pub public_base_url: Option<String>,
    /// Access JWT TTL in seconds (`POKER_JWT_ACCESS_TTL_SECS`, default `900`).
    pub jwt_access_ttl_secs: u64,
    /// Refresh token TTL in seconds (`POKER_JWT_REFRESH_TTL_SECS`, default `2592000`).
    pub jwt_refresh_ttl_secs: u64,
    /// Primary Google Web OAuth client ID (`POKER_GOOGLE_CLIENT_ID`).
    pub google_client_id: Option<String>,
    /// Additional/comma-separated Google OAuth client IDs (`POKER_GOOGLE_CLIENT_IDS`).
    pub google_client_ids: Vec<String>,
    /// Google iOS OAuth client ID (`POKER_GOOGLE_IOS_CLIENT_ID`).
    pub google_ios_client_id: Option<String>,
    /// Google Android OAuth client ID (`POKER_GOOGLE_ANDROID_CLIENT_ID`).
    pub google_android_client_id: Option<String>,
    /// Google Web OAuth client secret (`POKER_GOOGLE_CLIENT_SECRET`).
    pub google_client_secret: Option<String>,
    /// Google OAuth redirect URI (`POKER_GOOGLE_REDIRECT_URI`).
    pub google_redirect_uri: Option<String>,
    /// Google OIDC JWKS URL (`POKER_GOOGLE_JWKS_URL`).
    pub google_jwks_url: String,
    /// Google OAuth2 token URL (`POKER_GOOGLE_TOKEN_URL`).
    pub google_token_url: String,
    /// Accepted Apple Bundle/Services IDs (`POKER_APPLE_CLIENT_IDS`).
    pub apple_client_ids: Vec<String>,
    /// Apple Sign-In Services ID (`POKER_APPLE_SERVICES_ID`).
    pub apple_services_id: Option<String>,
    /// Apple Developer Team ID (`POKER_APPLE_TEAM_ID`).
    pub apple_team_id: Option<String>,
    /// Sign in with Apple `.p8` Key ID (`POKER_APPLE_AUTH_KEY_ID`, separate from IAP `POKER_APPLE_KEY_ID`).
    pub apple_auth_key_id: Option<String>,
    /// Sign in with Apple `.p8` private key PEM (`POKER_APPLE_AUTH_PRIVATE_KEY_PEM`).
    pub apple_auth_private_key_pem: Option<String>,
    /// Sign in with Apple OAuth redirect URI (`POKER_APPLE_REDIRECT_URI`).
    pub apple_redirect_uri: Option<String>,
    /// Apple OIDC JWKS URL (`POKER_APPLE_JWKS_URL`).
    pub apple_jwks_url: String,
    /// Apple OAuth2 token URL (`POKER_APPLE_TOKEN_URL`).
    pub apple_token_url: String,
    /// Facebook App ID (`POKER_FACEBOOK_APP_ID`).
    pub facebook_app_id: Option<String>,
    /// Facebook App Secret (`POKER_FACEBOOK_APP_SECRET`).
    pub facebook_app_secret: Option<String>,
    /// Facebook Client Token (`POKER_FACEBOOK_CLIENT_TOKEN`).
    pub facebook_client_token: Option<String>,
    /// Facebook OAuth redirect URI (`POKER_FACEBOOK_REDIRECT_URI`).
    pub facebook_redirect_uri: Option<String>,
    /// Facebook Limited Login OIDC JWKS URL (`POKER_FACEBOOK_JWKS_URL`).
    pub facebook_jwks_url: String,
    /// Facebook Graph API base URL (`POKER_FACEBOOK_GRAPH_URL`).
    pub facebook_graph_url: String,
    /// Twilio Account SID for Programmable Messaging SMS OTP (`POKER_TWILIO_ACCOUNT_SID`).
    pub twilio_account_sid: Option<String>,
    /// Twilio Auth Token (`POKER_TWILIO_AUTH_TOKEN`, redacted in `Debug`).
    pub twilio_auth_token: Option<String>,
    /// Twilio E.164 sender phone number (`POKER_TWILIO_FROM_NUMBER`).
    pub twilio_from_number: Option<String>,
    /// Twilio Messaging Service SID (`POKER_TWILIO_MESSAGING_SERVICE_SID`).
    pub twilio_messaging_service_sid: Option<String>,
    /// Twilio REST API base URL (`POKER_TWILIO_API_BASE_URL`, default `"https://api.twilio.com"`).
    pub twilio_api_base_url: String,
    /// Optional dedicated HMAC key for phone OTP challenges & rate limits (`POKER_OTP_HMAC_KEY`, redacted in `Debug`).
    pub otp_hmac_key: Option<String>,
    /// Allowed numeric calling codes for phone OTP (`POKER_PHONE_ALLOWED_COUNTRY_CODES`, empty = all valid E.164).
    pub phone_allowed_country_codes: Vec<String>,
    /// Indian Telecom DLT Principal Entity ID (`POKER_INDIA_DLT_ENTITY_ID`).
    pub india_dlt_entity_id: Option<String>,
    /// Indian Telecom DLT 6-char Sender ID (`POKER_INDIA_DLT_SENDER_ID`).
    pub india_dlt_sender_id: Option<String>,
    /// Indian Telecom DLT Content Template ID (`POKER_INDIA_DLT_TEMPLATE_ID`).
    pub india_dlt_template_id: Option<String>,
    /// Indian Telecom DLT message template containing `{#var#}` (`POKER_INDIA_DLT_TEMPLATE_TEXT`).
    pub india_dlt_template_text: String,
    /// Local-dev-only escape hatch allowing `StubIndiaDltSmsProvider` when `POKER_ALLOW_DEV_LOGIN=true` and Twilio is unset (`POKER_ALLOW_DEV_SMS_STUB`).
    pub allow_dev_sms_stub: bool,
}

impl fmt::Debug for ServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerConfig")
            .field("bind_addr", &self.bind_addr)
            .field("region", &self.region)
            .field("node_id", &self.node_id)
            .field(
                "database_url",
                &self.database_url.as_ref().map(|_| "[REDACTED]"),
            )
            .field("redis_url", &self.redis_url.as_ref().map(|_| "[REDACTED]"))
            .field("nats_url", &self.nats_url.as_deref())
            .field("tls_mode", &self.tls_mode)
            .field("tls_cert_path", &self.tls_cert_path)
            .field("tls_key_path", &self.tls_key_path)
            .field("allow_insecure_plaintext", &self.allow_insecure_plaintext)
            .field("jwt_secret", &"[REDACTED]")
            .field("jwt_issuer", &self.jwt_issuer)
            .field(
                "wal_master_key_hex",
                &self.wal_master_key_hex.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "wal_keyring_hex",
                &self.wal_keyring_hex.as_ref().map(|_| "[REDACTED]"),
            )
            .field("wal_key_id", &self.wal_key_id)
            .field(
                "tombstone_hmac_key",
                &self.tombstone_hmac_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("cors_allowed_origins", &self.cors_allowed_origins)
            .field("rate_limit_rpm", &self.rate_limit_rpm)
            .field("shutdown_grace_secs", &self.shutdown_grace_secs)
            .field("json_logs", &self.json_logs)
            .field("run_migrations", &self.run_migrations)
            .field("allow_dev_login", &self.allow_dev_login)
            .field("allow_beta_purchase", &self.allow_beta_purchase)
            .field("allow_unverified_iap", &self.allow_unverified_iap)
            .field(
                "strict_iap_account_binding",
                &self.strict_iap_account_binding,
            )
            .field("apple_verify_url", &self.apple_verify_url)
            .field("google_verify_url", &self.google_verify_url)
            .field("allow_stub_web_checkout", &self.allow_stub_web_checkout)
            .field(
                "promo_admin_secret",
                &self.promo_admin_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "metrics_token",
                &self.metrics_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("redeem_rate_limit_rpm", &self.redeem_rate_limit_rpm)
            .field("apple_bundle_id", &self.apple_bundle_id)
            .field("apple_issuer_id", &self.apple_issuer_id)
            .field("apple_key_id", &self.apple_key_id)
            .field(
                "apple_private_key_pem",
                &self.apple_private_key_pem.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "apple_root_ca_pem",
                &self.apple_root_ca_pem.as_ref().map(|_| "[PEM]"),
            )
            .field(
                "apple_allowed_environments",
                &self.apple_allowed_environments,
            )
            .field("google_package_name", &self.google_package_name)
            .field(
                "google_service_account_email",
                &self.google_service_account_email,
            )
            .field(
                "google_service_account_private_key_pem",
                &self
                    .google_service_account_private_key_pem
                    .as_ref()
                    .map(|_| "[REDACTED]"),
            )
            .field("google_oauth_token_url", &self.google_oauth_token_url)
            .field("google_pubsub_jwks_url", &self.google_pubsub_jwks_url)
            .field("google_pubsub_audience", &self.google_pubsub_audience)
            .field(
                "google_pubsub_service_account_email",
                &self.google_pubsub_service_account_email,
            )
            .field("public_base_url", &self.public_base_url)
            .field("jwt_access_ttl_secs", &self.jwt_access_ttl_secs)
            .field("jwt_refresh_ttl_secs", &self.jwt_refresh_ttl_secs)
            .field("google_client_id", &self.google_client_id)
            .field("google_client_ids", &self.google_client_ids)
            .field("google_ios_client_id", &self.google_ios_client_id)
            .field("google_android_client_id", &self.google_android_client_id)
            .field(
                "google_client_secret",
                &self.google_client_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("google_redirect_uri", &self.google_redirect_uri)
            .field("google_jwks_url", &self.google_jwks_url)
            .field("google_token_url", &self.google_token_url)
            .field("apple_client_ids", &self.apple_client_ids)
            .field("apple_services_id", &self.apple_services_id)
            .field("apple_team_id", &self.apple_team_id)
            .field("apple_auth_key_id", &self.apple_auth_key_id)
            .field(
                "apple_auth_private_key_pem",
                &self
                    .apple_auth_private_key_pem
                    .as_ref()
                    .map(|_| "[REDACTED]"),
            )
            .field("apple_redirect_uri", &self.apple_redirect_uri)
            .field("apple_jwks_url", &self.apple_jwks_url)
            .field("apple_token_url", &self.apple_token_url)
            .field("facebook_app_id", &self.facebook_app_id)
            .field(
                "facebook_app_secret",
                &self.facebook_app_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "facebook_client_token",
                &self.facebook_client_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("facebook_redirect_uri", &self.facebook_redirect_uri)
            .field("facebook_jwks_url", &self.facebook_jwks_url)
            .field("facebook_graph_url", &self.facebook_graph_url)
            .field("twilio_account_sid", &self.twilio_account_sid)
            .field(
                "twilio_auth_token",
                &self.twilio_auth_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("twilio_from_number", &self.twilio_from_number)
            .field(
                "twilio_messaging_service_sid",
                &self.twilio_messaging_service_sid,
            )
            .field("twilio_api_base_url", &self.twilio_api_base_url)
            .field(
                "otp_hmac_key",
                &self.otp_hmac_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "phone_allowed_country_codes",
                &self.phone_allowed_country_codes,
            )
            .field("india_dlt_entity_id", &self.india_dlt_entity_id)
            .field("india_dlt_sender_id", &self.india_dlt_sender_id)
            .field("india_dlt_template_id", &self.india_dlt_template_id)
            .field("india_dlt_template_text", &self.india_dlt_template_text)
            .field("allow_dev_sms_stub", &self.allow_dev_sms_stub)
            .finish()
    }
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self::local_dev("0.0.0.0:8443")
    }
}

impl ServerConfig {
    /// Construct a plaintext local development configuration for tests/local runs.
    #[must_use]
    pub fn local_dev(bind_addr: impl Into<String>) -> Self {
        Self {
            bind_addr: bind_addr.into(),
            region: "local".to_owned(),
            node_id: "local-node-1".to_owned(),
            database_url: None,
            redis_url: None,
            nats_url: None,
            tls_mode: TlsMode::Native,
            tls_cert_path: None,
            tls_key_path: None,
            allow_insecure_plaintext: true,
            jwt_secret: "local-dev-insecure-jwt-secret-change-in-prod".to_owned(),
            jwt_issuer: "poker-backend".to_owned(),
            wal_master_key_hex: None,
            wal_keyring_hex: None,
            wal_key_id: 1,
            tombstone_hmac_key: None,
            cors_allowed_origins: vec!["*".to_owned()],
            rate_limit_rpm: 600,
            shutdown_grace_secs: 5,
            json_logs: false,
            run_migrations: false,
            allow_dev_login: false,
            allow_beta_purchase: false,
            allow_unverified_iap: false,
            strict_iap_account_binding: false,
            apple_verify_url: None,
            google_verify_url: None,
            allow_stub_web_checkout: false,
            promo_admin_secret: None,
            metrics_token: None,
            redeem_rate_limit_rpm: 10,
            apple_bundle_id: None,
            apple_issuer_id: None,
            apple_key_id: None,
            apple_private_key_pem: None,
            apple_root_ca_pem: None,
            apple_allowed_environments: vec!["Production".to_owned()],
            google_package_name: None,
            google_service_account_email: None,
            google_service_account_private_key_pem: None,
            google_oauth_token_url: "https://oauth2.googleapis.com/token".to_owned(),
            google_pubsub_jwks_url: "https://www.googleapis.com/oauth2/v3/certs".to_owned(),
            google_pubsub_audience: None,
            google_pubsub_service_account_email: None,
            public_base_url: None,
            jwt_access_ttl_secs: 900,
            jwt_refresh_ttl_secs: 2_592_000,
            google_client_id: None,
            google_client_ids: Vec::new(),
            google_ios_client_id: None,
            google_android_client_id: None,
            google_client_secret: None,
            google_redirect_uri: None,
            google_jwks_url: "https://www.googleapis.com/oauth2/v3/certs".to_owned(),
            google_token_url: "https://oauth2.googleapis.com/token".to_owned(),
            apple_client_ids: Vec::new(),
            apple_services_id: None,
            apple_team_id: None,
            apple_auth_key_id: None,
            apple_auth_private_key_pem: None,
            apple_redirect_uri: None,
            apple_jwks_url: "https://appleid.apple.com/auth/keys".to_owned(),
            apple_token_url: "https://appleid.apple.com/auth/token".to_owned(),
            facebook_app_id: None,
            facebook_app_secret: None,
            facebook_client_token: None,
            facebook_redirect_uri: None,
            facebook_jwks_url: "https://www.facebook.com/.well-known/oauth/openid/jwks/".to_owned(),
            facebook_graph_url: "https://graph.facebook.com/v20.0".to_owned(),
            twilio_account_sid: None,
            twilio_auth_token: None,
            twilio_from_number: None,
            twilio_messaging_service_sid: None,
            twilio_api_base_url: "https://api.twilio.com".to_owned(),
            otp_hmac_key: None,
            phone_allowed_country_codes: Vec::new(),
            india_dlt_entity_id: None,
            india_dlt_sender_id: None,
            india_dlt_template_id: None,
            india_dlt_template_text: DEFAULT_INDIA_DLT_TEMPLATE_TEXT.to_owned(),
            allow_dev_sms_stub: false,
        }
    }

    /// Load [`ServerConfig`] from process environment variables and validate it.
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_lookup(|k| std::env::var(k).ok())
    }

    /// Load [`ServerConfig`] from a custom key lookup closure (useful for deterministic unit tests).
    pub fn from_lookup<F>(lookup: F) -> Result<Self, ConfigError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let non_empty = |k: &str| {
            lookup(k)
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
        };

        let bind_addr = non_empty("POKER_BIND_ADDR")
            .or_else(|| non_empty("PORT").map(|p| format!("0.0.0.0:{p}")))
            .unwrap_or_else(|| "0.0.0.0:8443".to_owned());
        let region = non_empty("POKER_REGION")
            .or_else(|| non_empty("FLY_REGION"))
            .unwrap_or_else(|| "bom".to_owned());
        let node_id = non_empty("POKER_NODE_ID")
            .or_else(|| non_empty("FLY_MACHINE_ID"))
            .unwrap_or_else(|| "node-1".to_owned());

        let tls_mode = match non_empty("POKER_TLS_MODE") {
            None => TlsMode::Native,
            Some(v) if v.eq_ignore_ascii_case("native") => TlsMode::Native,
            Some(v) if v.eq_ignore_ascii_case("proxy") => TlsMode::Proxy,
            Some(other) => {
                return Err(ConfigError::InvalidValue {
                    key: "POKER_TLS_MODE",
                    reason: format!("expected 'native' or 'proxy', got '{other}'"),
                });
            }
        };
        let tls_cert_path = non_empty("POKER_TLS_CERT_PATH").map(PathBuf::from);
        let tls_key_path = non_empty("POKER_TLS_KEY_PATH").map(PathBuf::from);
        let allow_insecure_plaintext = parse_bool_env(
            non_empty("POKER_ALLOW_INSECURE_PLAINTEXT"),
            "POKER_ALLOW_INSECURE_PLAINTEXT",
            false,
        )?;

        let jwt_secret = match non_empty("POKER_JWT_SECRET") {
            Some(s) => s,
            None if allow_insecure_plaintext => {
                "local-dev-insecure-jwt-secret-change-in-prod".to_owned()
            }
            None => return Err(ConfigError::MissingRequired("POKER_JWT_SECRET")),
        };

        let jwt_issuer =
            non_empty("POKER_JWT_ISSUER").unwrap_or_else(|| "poker-backend".to_owned());
        let wal_master_key_hex = non_empty("POKER_WAL_MASTER_KEY_HEX");
        let wal_keyring_hex = non_empty("POKER_WAL_KEYRING_HEX");
        let wal_key_id = parse_u32_env(non_empty("POKER_WAL_KEY_ID"), "POKER_WAL_KEY_ID", 1)?;
        let tombstone_hmac_key = non_empty("POKER_TOMBSTONE_HMAC_KEY");

        let explicit_cors_origins = non_empty("POKER_CORS_ORIGINS").map(|raw| {
            raw.split(',')
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
        });

        let rate_limit_rpm = parse_u32_env(
            non_empty("POKER_RATE_LIMIT_RPM"),
            "POKER_RATE_LIMIT_RPM",
            120,
        )?;
        let shutdown_grace_secs = parse_u64_env(
            non_empty("POKER_SHUTDOWN_GRACE_SECS"),
            "POKER_SHUTDOWN_GRACE_SECS",
            15,
        )?;
        let json_logs = parse_bool_env(non_empty("POKER_LOG_JSON"), "POKER_LOG_JSON", true)?;
        let run_migrations = parse_bool_env(
            non_empty("POKER_RUN_MIGRATIONS"),
            "POKER_RUN_MIGRATIONS",
            true,
        )?;
        let allow_dev_login = parse_bool_env(
            non_empty("POKER_ALLOW_DEV_LOGIN"),
            "POKER_ALLOW_DEV_LOGIN",
            false,
        )?;
        let allow_beta_purchase = parse_bool_env(
            non_empty("POKER_ALLOW_BETA_PURCHASE"),
            "POKER_ALLOW_BETA_PURCHASE",
            false,
        )?;
        let allow_unverified_iap = parse_bool_env(
            non_empty("POKER_ALLOW_UNVERIFIED_IAP"),
            "POKER_ALLOW_UNVERIFIED_IAP",
            false,
        )?;
        let strict_iap_account_binding = parse_bool_env(
            non_empty("POKER_STRICT_IAP_ACCOUNT_BINDING"),
            "POKER_STRICT_IAP_ACCOUNT_BINDING",
            false,
        )?;
        let apple_verify_url = non_empty("POKER_APPLE_VERIFY_URL");
        let google_verify_url = non_empty("POKER_GOOGLE_VERIFY_URL");
        let allow_stub_web_checkout = parse_bool_env(
            non_empty("POKER_ALLOW_STUB_WEB_CHECKOUT"),
            "POKER_ALLOW_STUB_WEB_CHECKOUT",
            false,
        )?;
        let promo_admin_secret = non_empty("POKER_PROMO_ADMIN_SECRET");
        let metrics_token = non_empty("POKER_METRICS_TOKEN");
        let redeem_rate_limit_rpm = parse_u32_env(
            non_empty("POKER_REDEEM_RATE_LIMIT_RPM"),
            "POKER_REDEEM_RATE_LIMIT_RPM",
            10,
        )?;
        let apple_bundle_id = non_empty("POKER_APPLE_BUNDLE_ID");
        let apple_issuer_id = non_empty("POKER_APPLE_ISSUER_ID");
        let apple_key_id = non_empty("POKER_APPLE_KEY_ID");
        let apple_private_key_pem =
            non_empty("POKER_APPLE_PRIVATE_KEY_PEM").map(|s| s.replace("\\n", "\n"));
        let apple_root_ca_pem =
            non_empty("POKER_APPLE_ROOT_CA_PEM").map(|s| s.replace("\\n", "\n"));
        let apple_allowed_environments = non_empty("POKER_APPLE_ALLOWED_ENVIRONMENTS")
            .map(|raw| {
                raw.split(',')
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
            })
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| vec!["Production".to_owned()]);
        let google_package_name = non_empty("POKER_GOOGLE_PACKAGE_NAME");
        let google_service_account_email = non_empty("POKER_GOOGLE_SERVICE_ACCOUNT_EMAIL");
        let google_service_account_private_key_pem =
            non_empty("POKER_GOOGLE_SERVICE_ACCOUNT_PRIVATE_KEY_PEM")
                .map(|s| s.replace("\\n", "\n"));
        let google_oauth_token_url = non_empty("POKER_GOOGLE_OAUTH_TOKEN_URL")
            .unwrap_or_else(|| "https://oauth2.googleapis.com/token".to_owned());
        let google_pubsub_jwks_url = non_empty("POKER_GOOGLE_PUBSUB_JWKS_URL")
            .unwrap_or_else(|| "https://www.googleapis.com/oauth2/v3/certs".to_owned());
        let google_pubsub_audience = non_empty("POKER_GOOGLE_PUBSUB_AUDIENCE");
        let google_pubsub_service_account_email =
            non_empty("POKER_GOOGLE_PUBSUB_SERVICE_ACCOUNT_EMAIL");
        let public_base_url =
            non_empty("POKER_PUBLIC_BASE_URL").map(|s| s.trim_end_matches('/').to_owned());
        let cors_allowed_origins = match explicit_cors_origins {
            Some(origins) => origins,
            None if !allow_dev_login && !allow_insecure_plaintext => {
                let mut defaults = vec![
                    "https://acekicker.app".to_owned(),
                    "https://www.acekicker.app".to_owned(),
                    "https://staging.acekicker.app".to_owned(),
                ];
                if let Some(base) = public_base_url.as_deref() {
                    if !base.is_empty() && !defaults.iter().any(|o| o == base) {
                        defaults.push(base.to_owned());
                    }
                }
                defaults
            }
            None => vec!["*".to_owned()],
        };
        let jwt_access_ttl_secs = parse_u64_env(
            non_empty("POKER_JWT_ACCESS_TTL_SECS"),
            "POKER_JWT_ACCESS_TTL_SECS",
            900,
        )?;
        let jwt_refresh_ttl_secs = parse_u64_env(
            non_empty("POKER_JWT_REFRESH_TTL_SECS"),
            "POKER_JWT_REFRESH_TTL_SECS",
            2_592_000,
        )?;
        let google_client_id = non_empty("POKER_GOOGLE_CLIENT_ID");
        let google_client_ids = parse_csv_env(non_empty("POKER_GOOGLE_CLIENT_IDS"));
        let google_ios_client_id = non_empty("POKER_GOOGLE_IOS_CLIENT_ID");
        let google_android_client_id = non_empty("POKER_GOOGLE_ANDROID_CLIENT_ID");
        let google_client_secret = non_empty("POKER_GOOGLE_CLIENT_SECRET");
        let google_redirect_uri = non_empty("POKER_GOOGLE_REDIRECT_URI");
        let google_jwks_url = non_empty("POKER_GOOGLE_JWKS_URL")
            .unwrap_or_else(|| "https://www.googleapis.com/oauth2/v3/certs".to_owned());
        let google_token_url = non_empty("POKER_GOOGLE_TOKEN_URL")
            .unwrap_or_else(|| "https://oauth2.googleapis.com/token".to_owned());
        let apple_client_ids = parse_csv_env(non_empty("POKER_APPLE_CLIENT_IDS"));
        let apple_services_id = non_empty("POKER_APPLE_SERVICES_ID");
        let apple_team_id = non_empty("POKER_APPLE_TEAM_ID");
        let apple_auth_key_id = non_empty("POKER_APPLE_AUTH_KEY_ID");
        let apple_auth_private_key_pem =
            non_empty("POKER_APPLE_AUTH_PRIVATE_KEY_PEM").map(|s| s.replace("\\n", "\n"));
        let apple_redirect_uri = non_empty("POKER_APPLE_REDIRECT_URI");
        let apple_jwks_url = non_empty("POKER_APPLE_JWKS_URL")
            .unwrap_or_else(|| "https://appleid.apple.com/auth/keys".to_owned());
        let apple_token_url = non_empty("POKER_APPLE_TOKEN_URL")
            .unwrap_or_else(|| "https://appleid.apple.com/auth/token".to_owned());
        let facebook_app_id = non_empty("POKER_FACEBOOK_APP_ID");
        let facebook_app_secret = non_empty("POKER_FACEBOOK_APP_SECRET");
        let facebook_client_token = non_empty("POKER_FACEBOOK_CLIENT_TOKEN");
        let facebook_redirect_uri = non_empty("POKER_FACEBOOK_REDIRECT_URI");
        let facebook_jwks_url = non_empty("POKER_FACEBOOK_JWKS_URL").unwrap_or_else(|| {
            "https://www.facebook.com/.well-known/oauth/openid/jwks/".to_owned()
        });
        let facebook_graph_url = non_empty("POKER_FACEBOOK_GRAPH_URL")
            .unwrap_or_else(|| "https://graph.facebook.com/v20.0".to_owned());
        let twilio_account_sid = non_empty("POKER_TWILIO_ACCOUNT_SID");
        let twilio_auth_token = non_empty("POKER_TWILIO_AUTH_TOKEN");
        let twilio_from_number = non_empty("POKER_TWILIO_FROM_NUMBER");
        let twilio_messaging_service_sid = non_empty("POKER_TWILIO_MESSAGING_SERVICE_SID");
        let twilio_api_base_url = non_empty("POKER_TWILIO_API_BASE_URL")
            .unwrap_or_else(|| "https://api.twilio.com".to_owned());
        let otp_hmac_key = non_empty("POKER_OTP_HMAC_KEY");
        let phone_allowed_country_codes =
            parse_csv_env(non_empty("POKER_PHONE_ALLOWED_COUNTRY_CODES"))
                .into_iter()
                .map(|code| code.trim_start_matches('+').to_owned())
                .filter(|code| !code.is_empty())
                .collect();
        let india_dlt_entity_id = non_empty("POKER_INDIA_DLT_ENTITY_ID");
        let india_dlt_sender_id = non_empty("POKER_INDIA_DLT_SENDER_ID");
        let india_dlt_template_id = non_empty("POKER_INDIA_DLT_TEMPLATE_ID");
        let india_dlt_template_text = non_empty("POKER_INDIA_DLT_TEMPLATE_TEXT")
            .unwrap_or_else(|| DEFAULT_INDIA_DLT_TEMPLATE_TEXT.to_owned());
        let allow_dev_sms_stub = parse_bool_env(
            non_empty("POKER_ALLOW_DEV_SMS_STUB"),
            "POKER_ALLOW_DEV_SMS_STUB",
            false,
        )?;

        let cfg = Self {
            bind_addr,
            region,
            node_id,
            database_url: non_empty("DATABASE_URL"),
            redis_url: non_empty("REDIS_URL"),
            nats_url: non_empty("NATS_URL"),
            tls_mode,
            tls_cert_path,
            tls_key_path,
            allow_insecure_plaintext,
            jwt_secret,
            jwt_issuer,
            wal_master_key_hex,
            wal_keyring_hex,
            wal_key_id,
            tombstone_hmac_key,
            cors_allowed_origins,
            rate_limit_rpm,
            shutdown_grace_secs,
            json_logs,
            run_migrations,
            allow_dev_login,
            allow_beta_purchase,
            allow_unverified_iap,
            strict_iap_account_binding,
            apple_verify_url,
            google_verify_url,
            allow_stub_web_checkout,
            promo_admin_secret,
            metrics_token,
            redeem_rate_limit_rpm,
            apple_bundle_id,
            apple_issuer_id,
            apple_key_id,
            apple_private_key_pem,
            apple_root_ca_pem,
            apple_allowed_environments,
            google_package_name,
            google_service_account_email,
            google_service_account_private_key_pem,
            google_oauth_token_url,
            google_pubsub_jwks_url,
            google_pubsub_audience,
            google_pubsub_service_account_email,
            public_base_url,
            jwt_access_ttl_secs,
            jwt_refresh_ttl_secs,
            google_client_id,
            google_client_ids,
            google_ios_client_id,
            google_android_client_id,
            google_client_secret,
            google_redirect_uri,
            google_jwks_url,
            google_token_url,
            apple_client_ids,
            apple_services_id,
            apple_team_id,
            apple_auth_key_id,
            apple_auth_private_key_pem,
            apple_redirect_uri,
            apple_jwks_url,
            apple_token_url,
            facebook_app_id,
            facebook_app_secret,
            facebook_client_token,
            facebook_redirect_uri,
            facebook_jwks_url,
            facebook_graph_url,
            twilio_account_sid,
            twilio_auth_token,
            twilio_from_number,
            twilio_messaging_service_sid,
            twilio_api_base_url,
            otp_hmac_key,
            phone_allowed_country_codes,
            india_dlt_entity_id,
            india_dlt_sender_id,
            india_dlt_template_id,
            india_dlt_template_text,
            allow_dev_sms_stub,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validate invariants (TLS requirement unless explicitly plaintext, non-empty secret, rate limit > 0).
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.bind_addr.trim().is_empty() {
            return Err(ConfigError::MissingRequired("POKER_BIND_ADDR"));
        }
        if self.jwt_secret.trim().is_empty() {
            return Err(ConfigError::MissingRequired("POKER_JWT_SECRET"));
        }
        if self.tls_mode == TlsMode::Native
            && !self.allow_insecure_plaintext
            && (self.tls_cert_path.is_none() || self.tls_key_path.is_none())
        {
            return Err(ConfigError::TlsRequired);
        }
        if self.tls_cert_path.is_some() ^ self.tls_key_path.is_some() {
            return Err(ConfigError::TlsRequired);
        }
        if self.rate_limit_rpm == 0 {
            return Err(ConfigError::InvalidValue {
                key: "POKER_RATE_LIMIT_RPM",
                reason: "must be >= 1".to_owned(),
            });
        }
        if self.redeem_rate_limit_rpm == 0 {
            return Err(ConfigError::InvalidValue {
                key: "POKER_REDEEM_RATE_LIMIT_RPM",
                reason: "must be >= 1".to_owned(),
            });
        }
        if self.jwt_access_ttl_secs == 0 {
            return Err(ConfigError::InvalidValue {
                key: "POKER_JWT_ACCESS_TTL_SECS",
                reason: "must be >= 1".to_owned(),
            });
        }
        if self.jwt_refresh_ttl_secs == 0 {
            return Err(ConfigError::InvalidValue {
                key: "POKER_JWT_REFRESH_TTL_SECS",
                reason: "must be >= 1".to_owned(),
            });
        }
        if !self.allow_unverified_iap
            && self.google_package_name.is_some()
            && self.google_pubsub_service_account_email.is_none()
        {
            tracing::warn!(
                "POKER_GOOGLE_PUBSUB_SERVICE_ACCOUNT_EMAIL is unset while Google Play is configured; set it in production to pin Pub/Sub webhook sender identity"
            );
        }
        if let Some(hex) = &self.wal_master_key_hex {
            if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(ConfigError::InvalidValue {
                    key: "POKER_WAL_MASTER_KEY_HEX",
                    reason: "must be 64 hexadecimal characters (32 bytes)".to_owned(),
                });
            }
        }
        if let Some(ring) = &self.wal_keyring_hex {
            let mut count = 0usize;
            for raw in ring.split(',') {
                let entry = raw.trim();
                if entry.is_empty() {
                    continue;
                }
                let Some((id_s, hex_s)) = entry.split_once(':') else {
                    return Err(ConfigError::InvalidValue {
                        key: "POKER_WAL_KEYRING_HEX",
                        reason: "entries must be '<key_id>:<64-hex>'".to_owned(),
                    });
                };
                if id_s.trim().parse::<u32>().is_err()
                    || hex_s.trim().len() != 64
                    || !hex_s.trim().bytes().all(|b| b.is_ascii_hexdigit())
                {
                    return Err(ConfigError::InvalidValue {
                        key: "POKER_WAL_KEYRING_HEX",
                        reason: "entries must be '<u32>:<64-hex>'".to_owned(),
                    });
                }
                count += 1;
            }
            if count == 0 {
                return Err(ConfigError::InvalidValue {
                    key: "POKER_WAL_KEYRING_HEX",
                    reason: "must contain at least one key entry".to_owned(),
                });
            }
        }

        let any_twilio = self.twilio_account_sid.is_some()
            || self.twilio_auth_token.is_some()
            || self.twilio_from_number.is_some()
            || self.twilio_messaging_service_sid.is_some();
        if any_twilio {
            if self
                .twilio_account_sid
                .as_deref()
                .is_none_or(|s| s.trim().is_empty())
            {
                return Err(ConfigError::MissingRequired("POKER_TWILIO_ACCOUNT_SID"));
            }
            if self
                .twilio_auth_token
                .as_deref()
                .is_none_or(|s| s.trim().is_empty())
            {
                return Err(ConfigError::MissingRequired("POKER_TWILIO_AUTH_TOKEN"));
            }
            let has_from = self
                .twilio_from_number
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty());
            let has_ms = self
                .twilio_messaging_service_sid
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty());
            if !has_from && !has_ms {
                return Err(ConfigError::MissingRequired("POKER_TWILIO_FROM_NUMBER"));
            }
            if let Some(ref from_num) = self.twilio_from_number {
                validate_e164_phone(from_num).map_err(|e| ConfigError::InvalidValue {
                    key: "POKER_TWILIO_FROM_NUMBER",
                    reason: e.to_string(),
                })?;
            }
            let base = self.twilio_api_base_url.trim();
            if !(base.starts_with("https://") || base.starts_with("http://")) {
                return Err(ConfigError::InvalidValue {
                    key: "POKER_TWILIO_API_BASE_URL",
                    reason: "must start with https:// or http://".to_owned(),
                });
            }
        }

        let any_dlt = self.india_dlt_entity_id.is_some()
            || self.india_dlt_sender_id.is_some()
            || self.india_dlt_template_id.is_some();
        if any_dlt {
            let entity_id = self
                .india_dlt_entity_id
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .ok_or(ConfigError::MissingRequired("POKER_INDIA_DLT_ENTITY_ID"))?;
            let sender_id = self
                .india_dlt_sender_id
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .ok_or(ConfigError::MissingRequired("POKER_INDIA_DLT_SENDER_ID"))?;
            let template_id = self
                .india_dlt_template_id
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .ok_or(ConfigError::MissingRequired("POKER_INDIA_DLT_TEMPLATE_ID"))?;
            let dlt = DltConfig {
                entity_id: entity_id.to_owned(),
                sender_id: sender_id.to_owned(),
                otp_template_id: template_id.to_owned(),
                template_text: self.india_dlt_template_text.clone(),
            };
            dlt.validate().map_err(|e| ConfigError::InvalidValue {
                key: "POKER_INDIA_DLT_SENDER_ID",
                reason: e.to_string(),
            })?;
        }

        for code in &self.phone_allowed_country_codes {
            if code.is_empty()
                || code.len() > 3
                || code.starts_with('0')
                || !code.bytes().all(|b| b.is_ascii_digit())
            {
                return Err(ConfigError::InvalidValue {
                    key: "POKER_PHONE_ALLOWED_COUNTRY_CODES",
                    reason: format!("invalid calling code '{code}'"),
                });
            }
        }
        Ok(())
    }

    /// Validates that WAL encryption is configured in non-dev production deployments.
    ///
    /// Fails closed when `!allow_dev_login && !allow_insecure_plaintext` and neither
    /// `POKER_WAL_KEYRING_HEX` nor `POKER_WAL_MASTER_KEY_HEX` is set.
    pub fn require_wal_key_in_non_dev(&self) -> Result<(), String> {
        if !self.allow_dev_login
            && !self.allow_insecure_plaintext
            && self.wal_keyring_hex.is_none()
            && self.wal_master_key_hex.is_none()
        {
            return Err(
                "WAL encryption key is required in non-dev mode (set POKER_WAL_KEYRING_HEX or POKER_WAL_MASTER_KEY_HEX)"
                    .to_owned(),
            );
        }
        Ok(())
    }

    /// Whether native in-process TLS termination is active on this node.
    #[must_use]
    pub fn tls_enabled(&self) -> bool {
        self.tls_mode == TlsMode::Native
            && self.tls_cert_path.is_some()
            && self.tls_key_path.is_some()
    }

    /// Build [`ReceiptVerifierConfig`] from this [`ServerConfig`].
    #[must_use]
    pub fn receipt_verifier_config(&self) -> ReceiptVerifierConfig {
        ReceiptVerifierConfig {
            apple_verify_url: self.apple_verify_url.clone(),
            google_verify_url: self.google_verify_url.clone(),
            allow_stub_web_checkout: self.allow_stub_web_checkout,
            allow_beta_sandbox: self.allow_beta_purchase,
            allow_unverified_iap: self.allow_unverified_iap,
            google_package_name: self.google_package_name.clone(),
            google_service_account_email: self.google_service_account_email.clone(),
            google_service_account_private_key_pem: self
                .google_service_account_private_key_pem
                .clone(),
            google_oauth_token_url: self.google_oauth_token_url.clone(),
            google_pubsub_jwks_url: self.google_pubsub_jwks_url.clone(),
            google_pubsub_audience: self.google_pubsub_audience.clone(),
            google_pubsub_service_account_email: self.google_pubsub_service_account_email.clone(),
            apple_bundle_id: self.apple_bundle_id.clone(),
            apple_issuer_id: self.apple_issuer_id.clone(),
            apple_key_id: self.apple_key_id.clone(),
            apple_private_key_pem: self.apple_private_key_pem.clone(),
            apple_root_ca_pem: self.apple_root_ca_pem.clone(),
            apple_allowed_environments: self.apple_allowed_environments.clone(),
            strict_iap_account_binding: self.strict_iap_account_binding,
            ..ReceiptVerifierConfig::default()
        }
    }

    /// Returns the primary Google Web OAuth client ID (`POKER_GOOGLE_CLIENT_ID` or first entry of `POKER_GOOGLE_CLIENT_IDS`).
    #[must_use]
    pub fn primary_google_web_client_id(&self) -> Option<String> {
        self.google_client_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(|| {
                self.google_client_ids
                    .iter()
                    .map(|s| s.trim())
                    .find(|s| !s.is_empty())
                    .map(str::to_owned)
            })
    }

    /// Returns all accepted Google OAuth client IDs (Web + iOS + Android, deduplicated).
    #[must_use]
    pub fn effective_google_client_ids(&self) -> Vec<String> {
        dedup_strings(
            self.google_client_id
                .iter()
                .chain(self.google_client_ids.iter())
                .chain(self.google_ios_client_id.iter())
                .chain(self.google_android_client_id.iter()),
        )
    }

    /// Returns all accepted Apple Bundle / Services IDs (deduplicated).
    #[must_use]
    pub fn effective_apple_client_ids(&self) -> Vec<String> {
        dedup_strings(
            self.apple_bundle_id
                .iter()
                .chain(self.apple_services_id.iter())
                .chain(self.apple_client_ids.iter()),
        )
    }

    /// Effective Google OAuth redirect URI (`POKER_GOOGLE_REDIRECT_URI` or `{POKER_PUBLIC_BASE_URL}/v1/auth/google/callback`).
    #[must_use]
    pub fn effective_google_redirect_uri(&self) -> Option<String> {
        self.google_redirect_uri
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(|| {
                self.public_base_url
                    .as_deref()
                    .map(|base| format!("{}/v1/auth/google/callback", base.trim_end_matches('/')))
            })
    }

    /// Effective Apple OAuth redirect URI (`POKER_APPLE_REDIRECT_URI` or `{POKER_PUBLIC_BASE_URL}/v1/auth/apple/callback`).
    #[must_use]
    pub fn effective_apple_redirect_uri(&self) -> Option<String> {
        self.apple_redirect_uri
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(|| {
                self.public_base_url
                    .as_deref()
                    .map(|base| format!("{}/v1/auth/apple/callback", base.trim_end_matches('/')))
            })
    }

    /// Effective Facebook OAuth redirect URI (`POKER_FACEBOOK_REDIRECT_URI`, else `{POKER_PUBLIC_BASE_URL}/v1/auth/facebook/callback`, else `"clubpoker://auth/facebook"`).
    #[must_use]
    pub fn effective_facebook_redirect_uri(&self) -> String {
        self.facebook_redirect_uri
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(|| {
                self.public_base_url
                    .as_deref()
                    .map(|base| format!("{}/v1/auth/facebook/callback", base.trim_end_matches('/')))
            })
            .unwrap_or_else(|| "clubpoker://auth/facebook".to_owned())
    }

    /// Whether Facebook OAuth2 PKCE + Graph API verification is configured (`app_id` and `app_secret` both present).
    #[must_use]
    pub fn facebook_oauth_supported(&self) -> bool {
        self.facebook_app_id
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
            && self
                .facebook_app_secret
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
    }

    /// Build [`JwtConfig`] from this [`ServerConfig`].
    #[must_use]
    pub fn jwt_config(&self) -> JwtConfig {
        JwtConfig {
            issuer: self.jwt_issuer.clone(),
            secret: self.jwt_secret.clone().into_bytes(),
            access_ttl_secs: self.jwt_access_ttl_secs,
            refresh_ttl_secs: self.jwt_refresh_ttl_secs,
        }
    }

    /// Build [`OidcVerifierConfig`] from this [`ServerConfig`].
    #[must_use]
    pub fn oidc_verifier_config(&self) -> OidcVerifierConfig {
        let apple_ids = self.effective_apple_client_ids();
        OidcVerifierConfig {
            google_client_id: self.primary_google_web_client_id(),
            apple_client_id: apple_ids.first().cloned(),
            google_client_ids: self.effective_google_client_ids(),
            google_client_secret: self.google_client_secret.clone(),
            google_jwks_url: self.google_jwks_url.clone(),
            google_token_url: self.google_token_url.clone(),
            apple_client_ids: apple_ids,
            apple_team_id: self.apple_team_id.clone(),
            apple_auth_key_id: self.apple_auth_key_id.clone(),
            apple_auth_private_key_pem: self.apple_auth_private_key_pem.clone(),
            apple_jwks_url: self.apple_jwks_url.clone(),
            apple_token_url: self.apple_token_url.clone(),
            facebook_app_id: self.facebook_app_id.clone(),
            facebook_app_secret: self.facebook_app_secret.clone(),
            facebook_jwks_url: self.facebook_jwks_url.clone(),
            facebook_graph_base_url: self.facebook_graph_url.clone(),
            ..OidcVerifierConfig::default()
        }
    }

    /// Build [`TwilioSmsConfig`] when complete Twilio credentials and sender are configured.
    #[must_use]
    pub fn twilio_sms_config(&self) -> Option<TwilioSmsConfig> {
        let account_sid = self
            .twilio_account_sid
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())?
            .to_owned();
        let auth_token = self
            .twilio_auth_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())?
            .to_owned();
        let from_number = self
            .twilio_from_number
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let messaging_service_sid = self
            .twilio_messaging_service_sid
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        if from_number.is_none() && messaging_service_sid.is_none() {
            return None;
        }
        Some(TwilioSmsConfig {
            account_sid,
            auth_token,
            from_number,
            messaging_service_sid,
            api_base_url: self.twilio_api_base_url.clone(),
        })
    }

    /// Build validated [`DltConfig`] when all required Indian DLT parameters are configured.
    #[must_use]
    pub fn india_dlt_config(&self) -> Option<DltConfig> {
        let entity_id = self
            .india_dlt_entity_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())?
            .to_owned();
        let sender_id = self
            .india_dlt_sender_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())?
            .to_owned();
        let otp_template_id = self
            .india_dlt_template_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())?
            .to_owned();
        let dlt = DltConfig {
            entity_id,
            sender_id,
            otp_template_id,
            template_text: self.india_dlt_template_text.clone(),
        };
        if dlt.validate().is_ok() {
            Some(dlt)
        } else {
            None
        }
    }

    /// Whether phone OTP authentication is configured on this server node.
    #[must_use]
    pub fn phone_auth_enabled(&self) -> bool {
        self.twilio_sms_config().is_some() || (self.allow_dev_login && self.allow_dev_sms_stub)
    }

    /// Default numeric country calling code advertised to clients (`"1"` when unrestricted or allowed).
    #[must_use]
    pub fn default_phone_country_code(&self) -> String {
        if self.phone_allowed_country_codes.is_empty()
            || self
                .phone_allowed_country_codes
                .iter()
                .any(|c| c == "1")
        {
            "1".to_owned()
        } else {
            self.phone_allowed_country_codes[0].clone()
        }
    }
}

const DEFAULT_INDIA_DLT_TEMPLATE_TEXT: &str =
    "Your Ace Kicker verification code is {#var#}. Valid for 5 minutes.";

fn parse_csv_env(val: Option<String>) -> Vec<String> {
    val.map(|raw| {
        raw.split(',')
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect()
    })
    .unwrap_or_default()
}

fn dedup_strings<'a>(iter: impl Iterator<Item = &'a String>) -> Vec<String> {
    let mut out = Vec::new();
    for item in iter {
        let trimmed = item.trim();
        if !trimmed.is_empty() && !out.iter().any(|existing| existing == trimmed) {
            out.push(trimmed.to_owned());
        }
    }
    out
}

fn parse_bool_env(
    val: Option<String>,
    key: &'static str,
    default: bool,
) -> Result<bool, ConfigError> {
    match val {
        None => Ok(default),
        Some(s) => match s.to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" => Ok(true),
            "0" | "false" | "no" => Ok(false),
            _ => Err(ConfigError::InvalidValue {
                key,
                reason: format!("expected boolean, got '{s}'"),
            }),
        },
    }
}

fn parse_u32_env(val: Option<String>, key: &'static str, default: u32) -> Result<u32, ConfigError> {
    match val {
        None => Ok(default),
        Some(s) => s.parse::<u32>().map_err(|e| ConfigError::InvalidValue {
            key,
            reason: e.to_string(),
        }),
    }
}

fn parse_u64_env(val: Option<String>, key: &'static str, default: u64) -> Result<u64, ConfigError> {
    match val {
        None => Ok(default),
        Some(s) => s.parse::<u64>().map_err(|e| ConfigError::InvalidValue {
            key,
            reason: e.to_string(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn load_from_map(pairs: &[(&str, &str)]) -> ServerConfig {
        let map: HashMap<&str, String> = pairs
            .iter()
            .map(|(k, v)| (*k, (*v).to_owned()))
            .collect();
        ServerConfig::from_lookup(|k| map.get(k).cloned()).expect("valid ServerConfig")
    }

    #[test]
    fn wal_key_required_in_non_dev_and_allowed_in_dev() {
        let prod_missing = load_from_map(&[
            ("POKER_TLS_MODE", "proxy"),
            ("POKER_JWT_SECRET", "prod-jwt-secret"),
        ]);
        assert!(prod_missing.require_wal_key_in_non_dev().is_err());

        let prod_with_master = load_from_map(&[
            ("POKER_TLS_MODE", "proxy"),
            ("POKER_JWT_SECRET", "prod-jwt-secret"),
            ("POKER_WAL_MASTER_KEY_HEX", &"ab".repeat(32)),
        ]);
        assert!(prod_with_master.require_wal_key_in_non_dev().is_ok());

        let prod_with_keyring = load_from_map(&[
            ("POKER_TLS_MODE", "proxy"),
            ("POKER_JWT_SECRET", "prod-jwt-secret"),
            ("POKER_WAL_KEYRING_HEX", &format!("2:{}", "cd".repeat(32))),
        ]);
        assert!(prod_with_keyring.require_wal_key_in_non_dev().is_ok());

        let dev_cfg = load_from_map(&[
            ("POKER_TLS_MODE", "proxy"),
            ("POKER_JWT_SECRET", "dev-jwt-secret"),
            ("POKER_ALLOW_DEV_LOGIN", "true"),
        ]);
        assert!(dev_cfg.require_wal_key_in_non_dev().is_ok());

        let local = ServerConfig::local_dev("127.0.0.1:0");
        assert!(local.require_wal_key_in_non_dev().is_ok());
    }

    #[test]
    fn non_dev_cors_defaults_replace_wildcard_and_include_public_base_url() {
        let prod_cfg = load_from_map(&[
            ("POKER_TLS_MODE", "proxy"),
            ("POKER_JWT_SECRET", "prod-jwt-secret"),
            ("POKER_PUBLIC_BASE_URL", "https://play.acekicker.app/"),
        ]);
        assert!(
            !prod_cfg.cors_allowed_origins.iter().any(|o| o == "*"),
            "non-dev CORS default must never be wildcard"
        );
        assert_eq!(
            prod_cfg.cors_allowed_origins,
            vec![
                "https://acekicker.app".to_owned(),
                "https://www.acekicker.app".to_owned(),
                "https://staging.acekicker.app".to_owned(),
                "https://play.acekicker.app".to_owned(),
            ]
        );

        let dev_cfg = load_from_map(&[
            ("POKER_TLS_MODE", "proxy"),
            ("POKER_JWT_SECRET", "dev-jwt-secret"),
            ("POKER_ALLOW_DEV_LOGIN", "true"),
        ]);
        assert_eq!(dev_cfg.cors_allowed_origins, vec!["*".to_owned()]);
    }

    #[test]
    fn strict_iap_account_binding_defaults_false_and_wires_to_verifier() {
        let default_cfg = load_from_map(&[
            ("POKER_TLS_MODE", "proxy"),
            ("POKER_JWT_SECRET", "prod-jwt-secret"),
        ]);
        assert!(!default_cfg.strict_iap_account_binding);
        assert!(!default_cfg.receipt_verifier_config().strict_iap_account_binding);

        let strict_cfg = load_from_map(&[
            ("POKER_TLS_MODE", "proxy"),
            ("POKER_JWT_SECRET", "prod-jwt-secret"),
            ("POKER_STRICT_IAP_ACCOUNT_BINDING", "true"),
        ]);
        assert!(strict_cfg.strict_iap_account_binding);
        assert!(strict_cfg.receipt_verifier_config().strict_iap_account_binding);
    }

    #[test]
    fn twilio_and_dlt_partial_configs_fail_closed_and_secrets_redacted() {
        let missing_token = ServerConfig::from_lookup(|k| match k {
            "POKER_TLS_MODE" => Some("proxy".to_owned()),
            "POKER_JWT_SECRET" => Some("prod-jwt-secret".to_owned()),
            "POKER_TWILIO_ACCOUNT_SID" => Some("AC123".to_owned()),
            _ => None,
        });
        assert!(matches!(
            missing_token,
            Err(ConfigError::MissingRequired("POKER_TWILIO_AUTH_TOKEN"))
        ));

        let missing_sender = ServerConfig::from_lookup(|k| match k {
            "POKER_TLS_MODE" => Some("proxy".to_owned()),
            "POKER_JWT_SECRET" => Some("prod-jwt-secret".to_owned()),
            "POKER_TWILIO_ACCOUNT_SID" => Some("AC123".to_owned()),
            "POKER_TWILIO_AUTH_TOKEN" => Some("tok123".to_owned()),
            _ => None,
        });
        assert!(matches!(
            missing_sender,
            Err(ConfigError::MissingRequired("POKER_TWILIO_FROM_NUMBER"))
        ));

        let partial_dlt = ServerConfig::from_lookup(|k| match k {
            "POKER_TLS_MODE" => Some("proxy".to_owned()),
            "POKER_JWT_SECRET" => Some("prod-jwt-secret".to_owned()),
            "POKER_INDIA_DLT_ENTITY_ID" => Some("1101000000000000001".to_owned()),
            _ => None,
        });
        assert!(matches!(
            partial_dlt,
            Err(ConfigError::MissingRequired("POKER_INDIA_DLT_SENDER_ID"))
        ));

        let invalid_dlt_sender = ServerConfig::from_lookup(|k| match k {
            "POKER_TLS_MODE" => Some("proxy".to_owned()),
            "POKER_JWT_SECRET" => Some("prod-jwt-secret".to_owned()),
            "POKER_INDIA_DLT_ENTITY_ID" => Some("1101000000000000001".to_owned()),
            "POKER_INDIA_DLT_SENDER_ID" => Some("BAD".to_owned()),
            "POKER_INDIA_DLT_TEMPLATE_ID" => Some("1107160000000000001".to_owned()),
            _ => None,
        });
        assert!(matches!(
            invalid_dlt_sender,
            Err(ConfigError::InvalidValue {
                key: "POKER_INDIA_DLT_SENDER_ID",
                ..
            })
        ));

        let invalid_cc = ServerConfig::from_lookup(|k| match k {
            "POKER_TLS_MODE" => Some("proxy".to_owned()),
            "POKER_JWT_SECRET" => Some("prod-jwt-secret".to_owned()),
            "POKER_PHONE_ALLOWED_COUNTRY_CODES" => Some("1,abc".to_owned()),
            _ => None,
        });
        assert!(matches!(
            invalid_cc,
            Err(ConfigError::InvalidValue {
                key: "POKER_PHONE_ALLOWED_COUNTRY_CODES",
                ..
            })
        ));

        let full_cfg = load_from_map(&[
            ("POKER_TLS_MODE", "proxy"),
            ("POKER_JWT_SECRET", "prod-jwt-secret"),
            ("POKER_TWILIO_ACCOUNT_SID", "AC123456"),
            ("POKER_TWILIO_AUTH_TOKEN", "super-secret-twilio-token"),
            ("POKER_TWILIO_MESSAGING_SERVICE_SID", "MG999"),
            ("POKER_OTP_HMAC_KEY", "super-secret-otp-hmac-key"),
            ("POKER_PHONE_ALLOWED_COUNTRY_CODES", "+1, 91, 44"),
            ("POKER_INDIA_DLT_ENTITY_ID", "1101000000000000001"),
            ("POKER_INDIA_DLT_SENDER_ID", "ACEKCK"),
            ("POKER_INDIA_DLT_TEMPLATE_ID", "1107160000000000001"),
        ]);
        assert!(full_cfg.phone_auth_enabled());
        assert!(full_cfg.twilio_sms_config().is_some());
        assert!(full_cfg.india_dlt_config().is_some());
        assert_eq!(
            full_cfg.phone_allowed_country_codes,
            vec!["1".to_owned(), "91".to_owned(), "44".to_owned()]
        );
        assert_eq!(full_cfg.default_phone_country_code(), "1");
        let dbg = format!("{full_cfg:?}");
        assert!(!dbg.contains("super-secret-twilio-token"));
        assert!(!dbg.contains("super-secret-otp-hmac-key"));
    }
}
