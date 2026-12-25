//! Core primitive types, identifiers, clock abstraction, and error definitions for `poker-auth`.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Async trait return future compatible with `tokio` and single-threaded executors.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Unique authenticated user identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct UserId(pub u64);

impl UserId {
    /// Returns the underlying `u64` identifier.
    #[must_use]
    pub const fn as_u64(self) -> u64 {
        self.0
    }
}

impl From<u64> for UserId {
    fn from(value: u64) -> Self {
        Self(value)
    }
}

impl fmt::Display for UserId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Unique poker table identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TableId(pub u64);

impl TableId {
    /// Returns the underlying `u64` identifier.
    #[must_use]
    pub const fn as_u64(self) -> u64 {
        self.0
    }
}

impl From<u64> for TableId {
    fn from(value: u64) -> Self {
        Self(value)
    }
}

impl fmt::Display for TableId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Unique WebSocket / transport connection identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ConnId(pub u64);

impl ConnId {
    /// Returns the underlying `u64` identifier.
    #[must_use]
    pub const fn as_u64(self) -> u64 {
        self.0
    }
}

impl From<u64> for ConnId {
    fn from(value: u64) -> Self {
        Self(value)
    }
}

impl fmt::Display for ConnId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Unique club identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ClubId(pub u64);

impl ClubId {
    /// Returns the underlying `u64` identifier.
    #[must_use]
    pub const fn as_u64(self) -> u64 {
        self.0
    }
}

impl From<u64> for ClubId {
    fn from(value: u64) -> Self {
        Self(value)
    }
}

impl fmt::Display for ClubId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Unix epoch timestamp in whole seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct Timestamp(pub u64);

impl Timestamp {
    /// Creates a `Timestamp` from Unix epoch seconds.
    #[must_use]
    pub const fn from_secs(secs: u64) -> Self {
        Self(secs)
    }

    /// Returns the Unix epoch timestamp in seconds.
    #[must_use]
    pub const fn as_secs(self) -> u64 {
        self.0
    }

    /// Returns the current system wall-clock time as a `Timestamp`.
    #[must_use]
    pub fn now() -> Self {
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        Self(secs)
    }

    /// Adds seconds with saturation on overflow.
    #[must_use]
    pub const fn saturating_add_secs(self, secs: u64) -> Self {
        Self(self.0.saturating_add(secs))
    }

    /// Subtracts seconds with saturation at zero.
    #[must_use]
    pub const fn saturating_sub_secs(self, secs: u64) -> Self {
        Self(self.0.saturating_sub(secs))
    }
}

impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Time source abstraction enabling deterministic unit tests.
pub trait Clock: Send + Sync {
    /// Returns the current Unix timestamp in seconds.
    fn now(&self) -> Timestamp;
}

/// Production clock backed by `std::time::SystemTime`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Timestamp {
        Timestamp::now()
    }
}

/// Deterministic mock clock for testing time-sensitive flows (OTP rate limits, JWT expiry, SLA, reminders).
#[derive(Debug)]
pub struct MockClock {
    now_secs: AtomicU64,
}

impl MockClock {
    /// Creates a mock clock initialized to the given Unix timestamp in seconds.
    #[must_use]
    pub const fn new(initial_secs: u64) -> Self {
        Self {
            now_secs: AtomicU64::new(initial_secs),
        }
    }

    /// Advances the clock forward by `secs` seconds.
    pub fn advance(&self, secs: u64) {
        self.now_secs.fetch_add(secs, Ordering::SeqCst);
    }

    /// Sets the clock to an exact Unix timestamp in seconds.
    pub fn set(&self, secs: u64) {
        self.now_secs.store(secs, Ordering::SeqCst);
    }
}

impl Clock for MockClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_secs(self.now_secs.load(Ordering::SeqCst))
    }
}

/// Errors produced by authentication, verification, moderation, and compliance operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthError {
    /// Anonymous or unauthenticated access was attempted.
    Unauthenticated(String),
    /// JWT token is malformed, has an invalid signature, or uses an unsupported algorithm.
    InvalidToken(String),
    /// JWT token has expired.
    TokenExpired,
    /// Refresh token is missing, invalid, or revoked.
    InvalidRefreshToken,
    /// Refresh token reuse was detected; the entire session family has been revoked.
    RefreshTokenReused,
    /// The user has not completed mandatory 18+ age verification (`403 AgeVerificationRequired`).
    AgeVerificationRequired,
    /// The user account has been globally suspended.
    AccountSuspended {
        /// Reason for suspension.
        reason: String,
    },
    /// User account was not found.
    UserNotFound(UserId),
    /// Phone number is not valid E.164 (or invalid `+91` Indian mobile format).
    InvalidPhoneNumber(String),
    /// Phone region or country calling code is not supported for OTP delivery.
    PhoneRegionUnsupported(String),
    /// Display name is invalid (e.g., empty or out of bounds).
    InvalidDisplayName(String),
    /// Desired display name is already claimed by another player.
    DisplayNameTaken {
        /// Up to 3 currently available alternative display names.
        suggestions: Vec<String>,
    },
    /// Desired display name is reserved for platform staff, system, or brand protection.
    DisplayNameReserved {
        /// Human-readable reason.
        reason: String,
        /// Up to 3 currently available alternative display names.
        suggestions: Vec<String>,
    },
    /// User attempted a manual rename before the 30-day cooldown elapsed.
    DisplayNameCooldown {
        /// Seconds remaining until the next manual rename is allowed.
        retry_after_secs: u64,
        /// Epoch seconds when the next manual rename is allowed.
        next_allowed_at_secs: u64,
    },
    /// Indian `+91` OTP delivery requires valid DLT entity, sender, and template IDs.
    DltConfigurationMissing(String),
    /// SMS delivery failed at the provider boundary.
    SmsDeliveryFailed(String),
    /// OTP send request exceeded sliding-window rate limits.
    OtpRateLimited {
        /// Seconds until the caller may retry sending an OTP.
        retry_after_secs: u64,
    },
    /// Too many failed OTP verification attempts; account/phone is in cooldown.
    OtpLockedOut {
        /// Seconds remaining in the cooldown period.
        retry_after_secs: u64,
    },
    /// No active OTP challenge exists or the challenge expired.
    OtpChallengeExpired,
    /// Supplied OTP code does not match the active challenge.
    InvalidOtpCode,
    /// OIDC identity token failed verification.
    InvalidOidcToken(String),
    /// Provider identity is already bound to a different user account.
    ProviderAlreadyBound,
    /// Deferred deep-link URL or code is malformed.
    InvalidDeepLink(String),
    /// Deferred deep-link intent token was not found.
    DeepLinkNotFound,
    /// Deferred deep-link intent token has expired.
    DeepLinkExpired,
    /// Deferred deep-link intent token has already been consumed.
    DeepLinkAlreadyConsumed,
    /// User-generated content was rejected by the moderation filter.
    ModerationRejected {
        /// Reason the content was rejected.
        reason: String,
    },
    /// Invalid moderation or social safety action (e.g., blocking or muting oneself).
    InvalidModerationAction(String),
    /// Grievance ticket or abuse report validation error.
    InvalidComplianceInput(String),
    /// Grievance ticket was not found.
    GrievanceNotFound(String),
    /// Invalid state transition on a grievance ticket.
    InvalidGrievanceTransition(String),
}

impl AuthError {
    /// Returns the conventional HTTP status code for API gateway error mapping.
    #[must_use]
    pub const fn http_status(&self) -> u16 {
        match self {
            Self::Unauthenticated(_)
            | Self::InvalidToken(_)
            | Self::TokenExpired
            | Self::InvalidRefreshToken
            | Self::RefreshTokenReused
            | Self::InvalidOidcToken(_) => 401,
            Self::AgeVerificationRequired | Self::AccountSuspended { .. } => 403,
            Self::UserNotFound(_) | Self::DeepLinkNotFound | Self::GrievanceNotFound(_) => 404,
            Self::ProviderAlreadyBound
            | Self::DeepLinkAlreadyConsumed
            | Self::DisplayNameTaken { .. }
            | Self::DisplayNameReserved { .. }
            | Self::DisplayNameCooldown { .. } => 409,
            Self::DeepLinkExpired | Self::OtpChallengeExpired => 410,
            Self::OtpRateLimited { .. } | Self::OtpLockedOut { .. } => 429,
            Self::SmsDeliveryFailed(_) => 502,
            Self::InvalidPhoneNumber(_)
            | Self::PhoneRegionUnsupported(_)
            | Self::InvalidDisplayName(_)
            | Self::DltConfigurationMissing(_)
            | Self::InvalidOtpCode
            | Self::InvalidDeepLink(_)
            | Self::ModerationRejected { .. }
            | Self::InvalidModerationAction(_)
            | Self::InvalidComplianceInput(_)
            | Self::InvalidGrievanceTransition(_) => 400,
        }
    }

    /// Returns a stable machine-readable error code string.
    #[must_use]
    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::Unauthenticated(_) => "Unauthenticated",
            Self::InvalidToken(_) => "InvalidToken",
            Self::TokenExpired => "TokenExpired",
            Self::InvalidRefreshToken => "InvalidRefreshToken",
            Self::RefreshTokenReused => "RefreshTokenReused",
            Self::AgeVerificationRequired => "AgeVerificationRequired",
            Self::AccountSuspended { .. } => "AccountSuspended",
            Self::UserNotFound(_) => "UserNotFound",
            Self::InvalidPhoneNumber(_) => "InvalidPhoneNumber",
            Self::PhoneRegionUnsupported(_) => "PhoneRegionUnsupported",
            Self::InvalidDisplayName(_) => "InvalidDisplayName",
            Self::DisplayNameTaken { .. } => "DisplayNameTaken",
            Self::DisplayNameReserved { .. } => "DisplayNameReserved",
            Self::DisplayNameCooldown { .. } => "DisplayNameCooldown",
            Self::DltConfigurationMissing(_) => "DltConfigurationMissing",
            Self::SmsDeliveryFailed(_) => "SmsDeliveryFailed",
            Self::OtpRateLimited { .. } => "OtpRateLimited",
            Self::OtpLockedOut { .. } => "OtpLockedOut",
            Self::OtpChallengeExpired => "OtpChallengeExpired",
            Self::InvalidOtpCode => "InvalidOtpCode",
            Self::InvalidOidcToken(_) => "InvalidOidcToken",
            Self::ProviderAlreadyBound => "ProviderAlreadyBound",
            Self::InvalidDeepLink(_) => "InvalidDeepLink",
            Self::DeepLinkNotFound => "DeepLinkNotFound",
            Self::DeepLinkExpired => "DeepLinkExpired",
            Self::DeepLinkAlreadyConsumed => "DeepLinkAlreadyConsumed",
            Self::ModerationRejected { .. } => "ModerationRejected",
            Self::InvalidModerationAction(_) => "InvalidModerationAction",
            Self::InvalidComplianceInput(_) => "InvalidComplianceInput",
            Self::GrievanceNotFound(_) => "GrievanceNotFound",
            Self::InvalidGrievanceTransition(_) => "InvalidGrievanceTransition",
        }
    }
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unauthenticated(msg) => write!(f, "unauthenticated: {msg}"),
            Self::InvalidToken(msg) => write!(f, "invalid token: {msg}"),
            Self::TokenExpired => write!(f, "token expired"),
            Self::InvalidRefreshToken => write!(f, "invalid or revoked refresh token"),
            Self::RefreshTokenReused => write!(f, "refresh token reuse detected; session revoked"),
            Self::AgeVerificationRequired => {
                write!(f, "403 AgeVerificationRequired: 18+ confirmation required")
            }
            Self::AccountSuspended { reason } => write!(f, "account suspended: {reason}"),
            Self::UserNotFound(uid) => write!(f, "user not found: {uid}"),
            Self::InvalidPhoneNumber(msg) => write!(f, "invalid phone number: {msg}"),
            Self::PhoneRegionUnsupported(msg) => write!(f, "phone region unsupported: {msg}"),
            Self::InvalidDisplayName(msg) => write!(f, "invalid display name: {msg}"),
            Self::DisplayNameTaken { .. } => {
                write!(f, "that player name is already taken")
            }
            Self::DisplayNameReserved { reason, .. } => write!(f, "reserved display name: {reason}"),
            Self::DisplayNameCooldown {
                retry_after_secs, ..
            } => write!(
                f,
                "player name rename cooldown active; retry after {retry_after_secs}s"
            ),
            Self::DltConfigurationMissing(msg) => write!(f, "missing DLT configuration: {msg}"),
            Self::SmsDeliveryFailed(msg) => write!(f, "SMS delivery failed: {msg}"),
            Self::OtpRateLimited { retry_after_secs } => {
                write!(f, "OTP rate limited; retry after {retry_after_secs}s")
            }
            Self::OtpLockedOut { retry_after_secs } => {
                write!(f, "OTP verification locked out; retry after {retry_after_secs}s")
            }
            Self::OtpChallengeExpired => write!(f, "OTP challenge missing or expired"),
            Self::InvalidOtpCode => write!(f, "invalid OTP code"),
            Self::InvalidOidcToken(msg) => write!(f, "invalid OIDC token: {msg}"),
            Self::ProviderAlreadyBound => write!(f, "auth provider already bound to another user"),
            Self::InvalidDeepLink(msg) => write!(f, "invalid deep link: {msg}"),
            Self::DeepLinkNotFound => write!(f, "deep link intent not found"),
            Self::DeepLinkExpired => write!(f, "deep link intent expired"),
            Self::DeepLinkAlreadyConsumed => write!(f, "deep link intent already consumed"),
            Self::ModerationRejected { reason } => write!(f, "moderation rejected: {reason}"),
            Self::InvalidModerationAction(msg) => write!(f, "invalid moderation action: {msg}"),
            Self::InvalidComplianceInput(msg) => write!(f, "invalid compliance input: {msg}"),
            Self::GrievanceNotFound(id) => write!(f, "grievance ticket not found: {id}"),
            Self::InvalidGrievanceTransition(msg) => {
                write!(f, "invalid grievance transition: {msg}")
            }
        }
    }
}

impl std::error::Error for AuthError {}
