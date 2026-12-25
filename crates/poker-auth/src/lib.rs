//! Module 05 (`poker-auth`): Authentication, 18+ age verification gate, deferred deep links,
//! single active seat device registry, UGC moderation, session play-time reminders, and
//! Tier-1 Grievance Redressal.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod account;
pub mod compliance;
pub mod crypto;
pub mod deep_link;
pub mod jwt;
pub mod moderation;
pub mod names;
pub mod otp;
pub mod providers;
pub mod service;
pub mod types;

pub use account::{
    extract_calling_code, is_india_phone, mask_phone_e164, validate_e164_phone,
    AppleRevocationEvent, AppleRevocationEventType, AuthBinding, DisplayNameCheckResult, DltConfig,
    UserAccount, UserProfileMeta,
};
pub use compliance::{
    GrievanceCategory, GrievanceOfficerContact, GrievanceRegistry, GrievanceSlaStatus,
    GrievanceTicket, GrievanceTicketId, PlayTimeReminderConfig, PlayTimeReminderStatus,
    SessionPlayTracker, SubmitGrievanceRequest, GRIEVANCE_ACK_SLA_SECS,
    GRIEVANCE_RESOLUTION_SLA_SECS,
};
pub use crypto::{
    base64url_decode, base64url_encode, constant_time_eq, hex_encode, hmac_sha256, sha256,
};
pub use deep_link::{DeepLinkRegistry, DeepLinkTarget, DeferredDeepLinkIntent};
pub use jwt::{sign_jwt, verify_jwt, AuthClaims, AuthScope, JwtConfig, TokenPair};
pub use moderation::{
    AbuseCategory, AbuseReport, AbuseReportStatus, ModerationContext, ModerationFilter,
    ModerationStore, ReportAbuseRequest,
};
pub use names::{
    append_name_suffix, candidate_name_suggestions, canonical_player_name_key,
    fold_confusable_char, is_invisible_name_char, is_reserved_player_name, normalize_player_name,
    normalize_player_name_or_random, random_poker_alias, sanitize_signup_display_name,
    DISPLAY_NAME_RENAME_COOLDOWN_SECS, MAX_PLAYER_NAME_LEN, MIN_PLAYER_NAME_LEN,
};
pub use otp::{OtpChallenge, OtpConfig, OtpDispatchInfo, SlidingWindowOtpRateLimiter};
pub use providers::{
    MockOidcVerifier, MockSmsProvider, OAuthCodeExchangeRequest, OidcClaims, OidcProvider,
    OidcVerifierPort, SentSms, SmsDeliveryReceipt, SmsProviderPort, SocialAuthVerifierPort,
};
pub use service::{
    ActiveTableDevice, AuthPort, AuthServiceConfig, AuthSessionResult, InMemoryAuthService,
};
pub use types::{
    AuthError, BoxFuture, Clock, ClubId, ConnId, MockClock, SystemClock, TableId, Timestamp,
    UserId,
};
