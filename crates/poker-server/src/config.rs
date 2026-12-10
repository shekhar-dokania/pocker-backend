//! Production configuration for `poker-serverd` with environment loading, validation,
//! and secret-safe `Debug` redaction.

use std::fmt;
use std::path::PathBuf;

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
    /// WAL encryption key id (`POKER_WAL_KEY_ID`, default `1`).
    pub wal_key_id: u32,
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
            .field("wal_key_id", &self.wal_key_id)
            .field("cors_allowed_origins", &self.cors_allowed_origins)
            .field("rate_limit_rpm", &self.rate_limit_rpm)
            .field("shutdown_grace_secs", &self.shutdown_grace_secs)
            .field("json_logs", &self.json_logs)
            .field("run_migrations", &self.run_migrations)
            .finish()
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
            wal_key_id: 1,
            cors_allowed_origins: vec!["*".to_owned()],
            rate_limit_rpm: 600,
            shutdown_grace_secs: 5,
            json_logs: false,
            run_migrations: false,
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
        let wal_key_id = parse_u32_env(non_empty("POKER_WAL_KEY_ID"), "POKER_WAL_KEY_ID", 1)?;

        let cors_allowed_origins = non_empty("POKER_CORS_ORIGINS")
            .map(|raw| {
                raw.split(',')
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();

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
            wal_key_id,
            cors_allowed_origins,
            rate_limit_rpm,
            shutdown_grace_secs,
            json_logs,
            run_migrations,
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
        if let Some(hex) = &self.wal_master_key_hex {
            if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(ConfigError::InvalidValue {
                    key: "POKER_WAL_MASTER_KEY_HEX",
                    reason: "must be 64 hexadecimal characters (32 bytes)".to_owned(),
                });
            }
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
