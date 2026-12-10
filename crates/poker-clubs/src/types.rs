//! Core identifiers, configurable club soft limits, and error types for `poker-clubs`.

use std::fmt;

use poker_auth::{AuthError, ClubId, TableId, UserId};

/// Unique identifier for a saved table template inside a club.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TemplateId(pub u64);

impl TemplateId {
    /// Returns the underlying `u64` identifier.
    #[must_use]
    pub const fn as_u64(self) -> u64 {
        self.0
    }
}

impl From<u64> for TemplateId {
    fn from(value: u64) -> Self {
        Self(value)
    }
}

impl fmt::Display for TemplateId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Unique identifier for a club invite link.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct InviteId(pub u64);

impl InviteId {
    /// Returns the underlying `u64` identifier.
    #[must_use]
    pub const fn as_u64(self) -> u64 {
        self.0
    }
}

impl From<u64> for InviteId {
    fn from(value: u64) -> Self {
        Self(value)
    }
}

impl fmt::Display for InviteId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Unique identifier for a pinned club announcement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AnnouncementId(pub u64);

impl AnnouncementId {
    /// Returns the underlying `u64` identifier.
    #[must_use]
    pub const fn as_u64(self) -> u64 {
        self.0
    }
}

impl From<u64> for AnnouncementId {
    fn from(value: u64) -> Self {
        Self(value)
    }
}

impl fmt::Display for AnnouncementId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Server-configurable soft limits for invite-only clubs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClubLimitsConfig {
    /// Maximum number of clubs a single account may own (default: `3`).
    pub max_owned_clubs_per_account: usize,
    /// Maximum total members (active + pending) per club (default: `250`).
    pub max_members_per_club: usize,
    /// Maximum concurrent active tables inside a single club (default: `5`).
    pub max_concurrent_tables_per_club: usize,
    /// Maximum saved reusable table templates per club (default: `5`).
    pub max_saved_templates_per_club: usize,
    /// Maximum pinned announcements per club (default: `5`).
    pub max_pinned_announcements: usize,
}

impl Default for ClubLimitsConfig {
    fn default() -> Self {
        Self {
            max_owned_clubs_per_account: 3,
            max_members_per_club: 250,
            max_concurrent_tables_per_club: 5,
            max_saved_templates_per_club: 5,
            max_pinned_announcements: 5,
        }
    }
}

/// Errors produced by club governance, invites, RBAC, guardrails, and ban enforcement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClubError {
    /// Underlying authentication / 18+ age verification / UGC moderation error.
    Auth(AuthError),
    /// Referenced club was not found.
    ClubNotFound(ClubId),
    /// Referenced saved template was not found.
    TemplateNotFound(TemplateId),
    /// Referenced active table was not found in this club.
    TableNotFound(TableId),
    /// Referenced invite code or link does not exist.
    InviteNotFound,
    /// Invite link has been revoked by an admin.
    InviteRevoked,
    /// Invite link has expired.
    InviteExpired,
    /// Single-use or max-use invite link has reached its usage limit.
    InviteExhausted,
    /// User is not a member of the club.
    NotAMember(UserId),
    /// Membership request is still awaiting admin approval.
    MembershipPending(UserId),
    /// User has been banned from this club and cannot enter or rejoin.
    MemberBanned(UserId),
    /// User is already an active or pending member of this club.
    AlreadyMember(UserId),
    /// Caller lacks the required RBAC role or Manager permission toggle.
    Unauthorized(String),
    /// Account has reached the maximum number of owned clubs.
    OwnedClubLimitReached {
        /// Configured limit.
        limit: usize,
    },
    /// Club has reached the maximum member capacity.
    MemberLimitReached {
        /// Configured limit.
        limit: usize,
    },
    /// Club has reached the maximum concurrent active table limit.
    ConcurrentTableLimitReached {
        /// Configured limit.
        limit: usize,
    },
    /// Club has reached the maximum saved table template limit.
    TemplateLimitReached {
        /// Configured limit.
        limit: usize,
    },
    /// Table configuration violates `poker-core` invariants or club owner guardrails.
    GuardrailViolation(String),
    /// Member nickname is locked by club policy and cannot be self-modified.
    NicknameLocked,
    /// Invalid club state transition or input parameter.
    InvalidOperation(String),
}

impl From<AuthError> for ClubError {
    fn from(err: AuthError) -> Self {
        Self::Auth(err)
    }
}

impl ClubError {
    /// Returns the conventional HTTP status code for API error mapping.
    #[must_use]
    pub const fn http_status(&self) -> u16 {
        match self {
            Self::Auth(e) => e.http_status(),
            Self::ClubNotFound(_)
            | Self::TemplateNotFound(_)
            | Self::TableNotFound(_)
            | Self::InviteNotFound
            | Self::NotAMember(_) => 404,
            Self::Unauthorized(_) | Self::MembershipPending(_) | Self::MemberBanned(_) => 403,
            Self::AlreadyMember(_)
            | Self::OwnedClubLimitReached { .. }
            | Self::MemberLimitReached { .. }
            | Self::ConcurrentTableLimitReached { .. }
            | Self::TemplateLimitReached { .. }
            | Self::NicknameLocked => 409,
            Self::InviteRevoked | Self::InviteExpired | Self::InviteExhausted => 410,
            Self::GuardrailViolation(_) | Self::InvalidOperation(_) => 400,
        }
    }

    /// Returns a stable machine-readable error code string.
    #[must_use]
    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::Auth(e) => e.error_code(),
            Self::ClubNotFound(_) => "ClubNotFound",
            Self::TemplateNotFound(_) => "TemplateNotFound",
            Self::TableNotFound(_) => "TableNotFound",
            Self::InviteNotFound => "InviteNotFound",
            Self::InviteRevoked => "InviteRevoked",
            Self::InviteExpired => "InviteExpired",
            Self::InviteExhausted => "InviteExhausted",
            Self::NotAMember(_) => "NotAMember",
            Self::MembershipPending(_) => "MembershipPending",
            Self::MemberBanned(_) => "MemberBanned",
            Self::AlreadyMember(_) => "AlreadyMember",
            Self::Unauthorized(_) => "Unauthorized",
            Self::OwnedClubLimitReached { .. } => "OwnedClubLimitReached",
            Self::MemberLimitReached { .. } => "MemberLimitReached",
            Self::ConcurrentTableLimitReached { .. } => "ConcurrentTableLimitReached",
            Self::TemplateLimitReached { .. } => "TemplateLimitReached",
            Self::GuardrailViolation(_) => "GuardrailViolation",
            Self::NicknameLocked => "NicknameLocked",
            Self::InvalidOperation(_) => "InvalidOperation",
        }
    }
}

impl fmt::Display for ClubError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Auth(e) => write!(f, "auth error: {e}"),
            Self::ClubNotFound(id) => write!(f, "club not found: {id}"),
            Self::TemplateNotFound(id) => write!(f, "template not found: {id}"),
            Self::TableNotFound(id) => write!(f, "table not found in club: {id}"),
            Self::InviteNotFound => write!(f, "invite code or link not found"),
            Self::InviteRevoked => write!(f, "invite link has been revoked"),
            Self::InviteExpired => write!(f, "invite link has expired"),
            Self::InviteExhausted => write!(f, "invite link usage limit reached"),
            Self::NotAMember(uid) => write!(f, "user {uid} is not a member of this club"),
            Self::MembershipPending(uid) => {
                write!(f, "user {uid} membership is pending admin approval")
            }
            Self::MemberBanned(uid) => write!(f, "user {uid} is banned from this club"),
            Self::AlreadyMember(uid) => write!(f, "user {uid} is already a club member"),
            Self::Unauthorized(msg) => write!(f, "unauthorized: {msg}"),
            Self::OwnedClubLimitReached { limit } => {
                write!(f, "owned club limit reached (max {limit})")
            }
            Self::MemberLimitReached { limit } => {
                write!(f, "club member limit reached (max {limit})")
            }
            Self::ConcurrentTableLimitReached { limit } => {
                write!(f, "concurrent club table limit reached (max {limit})")
            }
            Self::TemplateLimitReached { limit } => {
                write!(f, "club template limit reached (max {limit})")
            }
            Self::GuardrailViolation(msg) => write!(f, "guardrail violation: {msg}"),
            Self::NicknameLocked => write!(f, "member club nickname is locked"),
            Self::InvalidOperation(msg) => write!(f, "invalid operation: {msg}"),
        }
    }
}

impl std::error::Error for ClubError {}
