//! `AuthPort` trait and `InMemoryAuthService` orchestrating authentication, token rotation,
//! 18+ age verification, deep links, device takeover, moderation, play-time reminders, and grievances.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use crate::account::{
    is_india_phone, validate_e164_phone, AppleRevocationEvent, AppleRevocationEventType,
    AuthBinding, DisplayNameCheckResult, DltConfig, UserAccount, UserProfileMeta,
};
use crate::compliance::{
    GrievanceOfficerContact, GrievanceRegistry, GrievanceTicket, GrievanceTicketId,
    PlayTimeReminderConfig, PlayTimeReminderStatus, SessionPlayTracker, SubmitGrievanceRequest,
};
use crate::crypto::{generate_opaque_token, sha256};
use crate::deep_link::{DeepLinkRegistry, DeepLinkTarget, DeferredDeepLinkIntent};
use crate::jwt::{sign_jwt, verify_jwt, AuthClaims, JwtConfig, TokenPair};
use crate::moderation::{
    AbuseReport, ModerationContext, ModerationFilter, ModerationStore, ReportAbuseRequest,
};
use crate::names::{
    append_name_suffix, candidate_name_suggestions, canonical_player_name_key,
    is_reserved_player_name, normalize_player_name, sanitize_signup_display_name,
    DISPLAY_NAME_RENAME_COOLDOWN_SECS, MAX_PLAYER_NAME_LEN, MIN_PLAYER_NAME_LEN,
};
use crate::otp::{OtpConfig, OtpDispatchInfo, SlidingWindowOtpRateLimiter};
use crate::providers::{OidcProvider, OidcVerifierPort, SmsProviderPort};
use crate::types::{AuthError, BoxFuture, Clock, ConnId, SystemClock, TableId, Timestamp, UserId};

/// Narrow async boundary trait consumed by `poker-clubs` and `poker-runtime`.
pub trait AuthPort: Send + Sync {
    /// Verifies a bearer JWT access token and returns its validated [`AuthClaims`].
    fn verify_jwt<'a>(&'a self, token: &'a str) -> BoxFuture<'a, Result<AuthClaims, AuthError>>;

    /// Verifies that `user_id` exists, is not globally suspended, and has passed the 18+ gate.
    fn require_gameplay_eligible<'a>(
        &'a self,
        user_id: UserId,
    ) -> BoxFuture<'a, Result<(), AuthError>>;

    /// Registers `(user_id, table_id)` -> `conn_id` for single active seat binding, returning
    /// `Some(prior_conn_id)` when a new connection cleanly takes over an existing seat.
    fn register_active_table_device<'a>(
        &'a self,
        user_id: UserId,
        table_id: TableId,
        conn_id: ConnId,
    ) -> BoxFuture<'a, Result<Option<ConnId>, AuthError>>;

    /// Best-effort lookup of a user's real display name (used so unseated spectators show their
    /// real name in table chat instead of a numeric ID).
    fn get_display_name<'a>(&'a self, _user_id: UserId) -> BoxFuture<'a, Option<String>> {
        Box::pin(async { None })
    }

    /// Fetch profile metadata including rename cooldown status for `user_id`.
    fn get_user_profile_meta<'a>(
        &'a self,
        user_id: UserId,
    ) -> BoxFuture<'a, Result<UserProfileMeta, AuthError>> {
        Box::pin(async move { Err(AuthError::UserNotFound(user_id)) })
    }

    /// Check whether `candidate` display name is available, valid, and not reserved.
    fn check_display_name_availability<'a>(
        &'a self,
        _user_id: UserId,
        candidate: &'a str,
    ) -> BoxFuture<'a, Result<DisplayNameCheckResult, AuthError>> {
        Box::pin(async move {
            let normalized = normalize_player_name(candidate).unwrap_or_default();
            Ok(DisplayNameCheckResult {
                available: false,
                normalized,
                reason: Some("Display name checks are not configured.".to_owned()),
                suggestions: Vec::new(),
            })
        })
    }

    /// Update a user's display name under global canonical uniqueness, reserved-name, and
    /// 30-day cooldown rules (one free initial rename).
    fn update_user_display_name<'a>(
        &'a self,
        user_id: UserId,
        _new_display_name: &'a str,
    ) -> BoxFuture<'a, Result<UserProfileMeta, AuthError>> {
        Box::pin(async move { Err(AuthError::UserNotFound(user_id)) })
    }
}

/// Configuration for [`InMemoryAuthService`].
#[derive(Debug, Clone)]
pub struct AuthServiceConfig {
    /// JWT signing/verification configuration.
    pub jwt: JwtConfig,
    /// OTP rate-limiter and challenge configuration.
    pub otp: OtpConfig,
    /// Indian telecom DLT configuration required for `+91` phone OTPs.
    pub india_dlt: Option<DltConfig>,
    /// Default TTL in seconds for deferred deep-link intent tokens (default: 7 days).
    pub deep_link_ttl_secs: u64,
    /// Play-time reminder thresholds.
    pub play_time_reminders: PlayTimeReminderConfig,
    /// Published Tier-1 Grievance Officer contact details.
    pub grievance_officer: GrievanceOfficerContact,
}

impl Default for AuthServiceConfig {
    fn default() -> Self {
        Self {
            jwt: JwtConfig::default(),
            otp: OtpConfig::default(),
            india_dlt: Some(DltConfig::default_india_sandbox()),
            deep_link_ttl_secs: 7 * 24 * 3600,
            play_time_reminders: PlayTimeReminderConfig::default(),
            grievance_officer: GrievanceOfficerContact::default(),
        }
    }
}

/// Result returned after successful authentication (OTP or OIDC).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthSessionResult {
    /// Authenticated user account snapshot.
    pub account: UserAccount,
    /// Short-lived JWT access token + rotating refresh token pair.
    pub tokens: TokenPair,
    /// True if a brand-new user account was created during this sign-in.
    pub is_new_user: bool,
}

/// Active device binding record for a seated player at a table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActiveTableDevice {
    /// Active connection ID bound to `(user_id, table_id)`.
    pub conn_id: ConnId,
    /// Timestamp when this binding was registered.
    pub registered_at: Timestamp,
}

#[derive(Debug, Clone)]
struct RefreshTokenRecord {
    user_id: UserId,
    session_id: String,
    expires_at: Timestamp,
    used: bool,
    revoked: bool,
}

struct AuthState {
    next_user_id: u64,
    users: HashMap<UserId, UserAccount>,
    last_display_name_change_at: HashMap<UserId, Timestamp>,
    free_rename_available: HashSet<UserId>,
    phone_index: HashMap<String, UserId>,
    oidc_index: HashMap<(OidcProvider, String), UserId>,
    suspensions: HashMap<UserId, String>,
    refresh_tokens: HashMap<[u8; 32], RefreshTokenRecord>,
    session_tokens: HashMap<String, Vec<[u8; 32]>>,
    user_sessions: HashMap<UserId, HashSet<String>>,
    revoked_sessions: HashSet<String>,
    active_table_devices: HashMap<(UserId, TableId), ActiveTableDevice>,
    otp_limiter: SlidingWindowOtpRateLimiter,
    deep_links: DeepLinkRegistry,
    moderation_filter: ModerationFilter,
    moderation_store: ModerationStore,
    play_tracker: SessionPlayTracker,
    grievances: GrievanceRegistry,
}

impl AuthState {
    fn new(config: &AuthServiceConfig) -> Self {
        Self {
            next_user_id: 1,
            users: HashMap::new(),
            last_display_name_change_at: HashMap::new(),
            free_rename_available: HashSet::new(),
            phone_index: HashMap::new(),
            oidc_index: HashMap::new(),
            suspensions: HashMap::new(),
            refresh_tokens: HashMap::new(),
            session_tokens: HashMap::new(),
            user_sessions: HashMap::new(),
            revoked_sessions: HashSet::new(),
            active_table_devices: HashMap::new(),
            otp_limiter: SlidingWindowOtpRateLimiter::new(config.otp.clone()),
            deep_links: DeepLinkRegistry::new(),
            moderation_filter: ModerationFilter::new(),
            moderation_store: ModerationStore::new(),
            play_tracker: SessionPlayTracker::new(config.play_time_reminders.clone()),
            grievances: GrievanceRegistry::new(config.grievance_officer.clone()),
        }
    }

    fn issue_tokens_for_session(
        &mut self,
        user_id: UserId,
        age_verified_18_plus: bool,
        session_id: String,
        config: &JwtConfig,
        now: Timestamp,
    ) -> Result<TokenPair, AuthError> {
        let jti = format!("jti_{}", generate_opaque_token(12));
        let claims = AuthClaims::for_user(
            user_id,
            &config.issuer,
            now,
            config.access_ttl_secs,
            jti,
            &session_id,
            age_verified_18_plus,
        );
        let access_token = sign_jwt(&claims, &config.secret)?;
        let refresh_token = format!("rt_{}", generate_opaque_token(24));
        let refresh_hash = sha256(refresh_token.as_bytes());
        let refresh_expires_at = now.saturating_add_secs(config.refresh_ttl_secs);

        self.refresh_tokens.insert(
            refresh_hash,
            RefreshTokenRecord {
                user_id,
                session_id: session_id.clone(),
                expires_at: refresh_expires_at,
                used: false,
                revoked: false,
            },
        );
        self.session_tokens
            .entry(session_id.clone())
            .or_default()
            .push(refresh_hash);
        self.user_sessions
            .entry(user_id)
            .or_default()
            .insert(session_id.clone());

        Ok(TokenPair {
            access_token,
            expires_at: claims.exp,
            refresh_token,
            refresh_expires_at,
            session_id,
        })
    }

    fn revoke_session(&mut self, session_id: &str) {
        self.revoked_sessions.insert(session_id.to_owned());
        if let Some(hashes) = self.session_tokens.get(session_id) {
            for h in hashes {
                if let Some(rec) = self.refresh_tokens.get_mut(h) {
                    rec.revoked = true;
                }
            }
        }
    }

    fn revoke_all_user_sessions(&mut self, user_id: UserId) {
        if let Some(sids) = self.user_sessions.get(&user_id).cloned() {
            for sid in sids {
                self.revoke_session(&sid);
            }
        }
    }

    fn ensure_not_suspended(&self, user_id: UserId) -> Result<(), AuthError> {
        if let Some(reason) = self.suspensions.get(&user_id) {
            return Err(AuthError::AccountSuspended {
                reason: reason.clone(),
            });
        }
        Ok(())
    }

    fn allocate_user_id(&mut self) -> UserId {
        let id = UserId(self.next_user_id);
        self.next_user_id += 1;
        id
    }

    fn resolve_initial_display_name(
        &self,
        user_id: UserId,
        explicit: Option<&str>,
        oidc_fallback: Option<&str>,
    ) -> Result<String, AuthError> {
        let seed = user_id.as_u64() ^ 0xA5A5_1234_5678_9ABC;
        let base = if let Some(name) = explicit {
            sanitize_signup_display_name(name, seed)
        } else if let Some(candidate) = oidc_fallback {
            sanitize_signup_display_name(candidate, seed)
        } else {
            format!("Player{}", user_id.as_u64())
                .chars()
                .take(MAX_PLAYER_NAME_LEN)
                .collect()
        };
        let is_taken = |cand: &str| {
            let key = canonical_player_name_key(cand);
            if key.is_empty() || is_reserved_player_name(cand) {
                return true;
            }
            self.users.values().any(|u| {
                u.user_id != user_id && {
                    let uk = canonical_player_name_key(&u.display_name);
                    uk != "deleteduser" && !uk.is_empty() && uk == key
                }
            })
        };
        if !is_taken(&base) {
            return Ok(base);
        }
        for n in 2..=9999u32 {
            let suffix = format!(" {n}");
            let cand = append_name_suffix(&base, &suffix);
            if !is_taken(&cand) {
                return Ok(cand);
            }
        }
        Ok(format!("Player {}", user_id.as_u64())
            .chars()
            .take(MAX_PLAYER_NAME_LEN)
            .collect())
    }

    fn is_display_name_key_taken(&self, user_id: UserId, key: &str) -> bool {
        if key.is_empty() || key == "deleteduser" {
            return false;
        }
        self.users.values().any(|u| {
            u.user_id != user_id && {
                let uk = canonical_player_name_key(&u.display_name);
                uk != "deleteduser" && !uk.is_empty() && uk == key
            }
        })
    }

    fn available_suggestions(&self, user_id: UserId, base: &str, seed: u64) -> Vec<String> {
        let mut out = Vec::with_capacity(3);
        let mut seen = HashSet::new();
        for cand in candidate_name_suggestions(base, seed) {
            let key = canonical_player_name_key(&cand);
            if key.is_empty()
                || is_reserved_player_name(&cand)
                || self.moderation_filter.contains_profanity(&cand)
                || !seen.insert(key.clone())
                || self.is_display_name_key_taken(user_id, &key)
            {
                continue;
            }
            out.push(cand);
            if out.len() == 3 {
                break;
            }
        }
        out
    }

    fn profile_meta_for(&self, user_id: UserId, now: Timestamp) -> Result<UserProfileMeta, AuthError> {
        let account = self.users.get(&user_id).ok_or(AuthError::UserNotFound(user_id))?;
        let free = self.free_rename_available.contains(&user_id);
        let (remaining, next_allowed) = if free {
            (0, None)
        } else if let Some(last) = self.last_display_name_change_at.get(&user_id) {
            let allowed = last.as_secs().saturating_add(DISPLAY_NAME_RENAME_COOLDOWN_SECS);
            if now.as_secs() < allowed {
                (allowed - now.as_secs(), Some(allowed))
            } else {
                (0, None)
            }
        } else {
            (0, None)
        };
        Ok(UserProfileMeta {
            display_name: account.display_name.clone(),
            age_verified_18_plus: account.age_verified_18_plus,
            avatar_id: None,
            free_rename_available: free,
            rename_cooldown_remaining_secs: remaining,
            next_rename_available_at_secs: next_allowed,
        })
    }
}

/// Full in-memory implementation of [`AuthPort`] and Module 05 identity/safety workflows.
pub struct InMemoryAuthService<S, O> {
    sms_provider: Arc<S>,
    oidc_verifier: Arc<O>,
    clock: Arc<dyn Clock>,
    config: AuthServiceConfig,
    state: Mutex<AuthState>,
}

impl<S, O> InMemoryAuthService<S, O>
where
    S: SmsProviderPort,
    O: OidcVerifierPort,
{
    /// Constructs a new [`InMemoryAuthService`] with the system wall clock.
    #[must_use]
    pub fn new(sms_provider: Arc<S>, oidc_verifier: Arc<O>, config: AuthServiceConfig) -> Self {
        Self::with_clock(sms_provider, oidc_verifier, Arc::new(SystemClock), config)
    }

    /// Constructs a new [`InMemoryAuthService`] with an explicit [`Clock`] implementation.
    #[must_use]
    pub fn with_clock(
        sms_provider: Arc<S>,
        oidc_verifier: Arc<O>,
        clock: Arc<dyn Clock>,
        config: AuthServiceConfig,
    ) -> Self {
        let state = AuthState::new(&config);
        Self {
            sms_provider,
            oidc_verifier,
            clock,
            config,
            state: Mutex::new(state),
        }
    }

    /// Requests a phone OTP for `raw_phone` from `ip_addr`, enforcing sliding-window rate limits
    /// and Indian `+91` DLT metadata requirements.
    pub async fn request_phone_otp(
        &self,
        raw_phone: &str,
        ip_addr: &str,
    ) -> Result<OtpDispatchInfo, AuthError> {
        let e164 = validate_e164_phone(raw_phone)?;
        let dlt = if is_india_phone(&e164) {
            let cfg = self.config.india_dlt.clone().ok_or_else(|| {
                AuthError::DltConfigurationMissing("india_dlt is not configured".to_owned())
            })?;
            cfg.validate()?;
            Some(cfg)
        } else {
            None
        };

        let now = self.clock.now();
        let challenge = {
            let mut guard = self.lock_state()?;
            guard
                .otp_limiter
                .check_and_issue_challenge(&e164, ip_addr, now)?
        };

        match self
            .sms_provider
            .send_otp(&e164, &challenge.code, dlt.as_ref())
            .await
        {
            Ok(receipt) => Ok(OtpDispatchInfo {
                e164,
                provider_message_id: receipt.provider_message_id,
                expires_at: challenge.expires_at,
            }),
            Err(err) => {
                if let Ok(mut guard) = self.state.lock() {
                    guard.otp_limiter.rollback_last_send(&e164, ip_addr);
                }
                Err(err)
            }
        }
    }

    /// Verifies a phone OTP code and signs in (or registers) the authenticated user account.
    pub fn verify_phone_otp(
        &self,
        raw_phone: &str,
        otp_code: &str,
        display_name: Option<&str>,
    ) -> Result<AuthSessionResult, AuthError> {
        let e164 = validate_e164_phone(raw_phone)?;
        let now = self.clock.now();
        let mut guard = self.lock_state()?;

        guard.otp_limiter.verify_code(&e164, otp_code, now)?;

        let (user_id, is_new_user) = if let Some(&uid) = guard.phone_index.get(&e164) {
            (uid, false)
        } else {
            let uid = guard.allocate_user_id();
            let clean_name = guard.resolve_initial_display_name(uid, display_name, None)?;
            let dlt_cfg = if is_india_phone(&e164) {
                self.config.india_dlt.clone()
            } else {
                None
            };
            let account = UserAccount {
                user_id: uid,
                display_name: clean_name,
                age_verified_18_plus: false,
                age_verified_at: None,
                auth_providers: vec![AuthBinding::PhoneE164 {
                    e164: e164.clone(),
                    dlt_config: dlt_cfg,
                }],
                blocked_user_ids: Vec::new(),
            };
            guard.phone_index.insert(e164, uid);
            guard.users.insert(uid, account);
            guard.free_rename_available.insert(uid);
            (uid, true)
        };

        guard.ensure_not_suspended(user_id)?;
        let account = guard
            .users
            .get(&user_id)
            .cloned()
            .ok_or(AuthError::UserNotFound(user_id))?;

        let session_id = format!("sess_{}", generate_opaque_token(16));
        let tokens = guard.issue_tokens_for_session(
            user_id,
            account.age_verified_18_plus,
            session_id,
            &self.config.jwt,
            now,
        )?;

        Ok(AuthSessionResult {
            account,
            tokens,
            is_new_user,
        })
    }

    /// Verifies a Google or Apple OIDC ID token and signs in (or registers) the user account.
    pub async fn sign_in_with_oidc(
        &self,
        provider: OidcProvider,
        id_token: &str,
        display_name_override: Option<&str>,
    ) -> Result<AuthSessionResult, AuthError> {
        let claims = self
            .oidc_verifier
            .verify_id_token(provider, id_token)
            .await?;

        let now = self.clock.now();
        let mut guard = self.lock_state()?;

        let key = (claims.provider, claims.subject.clone());
        let (user_id, is_new_user) = if let Some(&uid) = guard.oidc_index.get(&key) {
            (uid, false)
        } else {
            let uid = guard.allocate_user_id();
            let clean_name = guard.resolve_initial_display_name(
                uid,
                display_name_override,
                claims.display_name.as_deref(),
            )?;
            let binding = match claims.provider {
                OidcProvider::Google => AuthBinding::GoogleSub {
                    subject: claims.subject.clone(),
                    email: claims.email.clone(),
                },
                OidcProvider::Apple => AuthBinding::AppleSub {
                    subject: claims.subject.clone(),
                    email: claims.email.clone(),
                    is_private_relay: claims.is_private_relay,
                },
                OidcProvider::Facebook => AuthBinding::FacebookSub {
                    subject: claims.subject.clone(),
                    email: claims.email.clone(),
                },
            };
            let account = UserAccount {
                user_id: uid,
                display_name: clean_name,
                age_verified_18_plus: false,
                age_verified_at: None,
                auth_providers: vec![binding],
                blocked_user_ids: Vec::new(),
            };
            guard.oidc_index.insert(key, uid);
            guard.users.insert(uid, account);
            guard.free_rename_available.insert(uid);
            (uid, true)
        };

        guard.ensure_not_suspended(user_id)?;
        let account = guard
            .users
            .get(&user_id)
            .cloned()
            .ok_or(AuthError::UserNotFound(user_id))?;

        let session_id = format!("sess_{}", generate_opaque_token(16));
        let tokens = guard.issue_tokens_for_session(
            user_id,
            account.age_verified_18_plus,
            session_id,
            &self.config.jwt,
            now,
        )?;

        Ok(AuthSessionResult {
            account,
            tokens,
            is_new_user,
        })
    }

    /// Links a verified phone number (via active OTP code) to an existing authenticated user.
    pub fn link_phone_otp(
        &self,
        user_id: UserId,
        raw_phone: &str,
        otp_code: &str,
    ) -> Result<UserAccount, AuthError> {
        let e164 = validate_e164_phone(raw_phone)?;
        let now = self.clock.now();
        let mut guard = self.lock_state()?;
        if !guard.users.contains_key(&user_id) {
            return Err(AuthError::UserNotFound(user_id));
        }

        guard.otp_limiter.verify_code(&e164, otp_code, now)?;

        if let Some(&existing_uid) = guard.phone_index.get(&e164) {
            if existing_uid != user_id {
                return Err(AuthError::ProviderAlreadyBound);
            }
            return Ok(guard.users[&user_id].clone());
        }

        let dlt_cfg = if is_india_phone(&e164) {
            self.config.india_dlt.clone()
        } else {
            None
        };
        guard.phone_index.insert(e164.clone(), user_id);
        let account = guard
            .users
            .get_mut(&user_id)
            .ok_or(AuthError::UserNotFound(user_id))?;
        account.auth_providers.push(AuthBinding::PhoneE164 {
            e164,
            dlt_config: dlt_cfg,
        });
        Ok(account.clone())
    }

    /// Links a verified OIDC provider (`Google` or `Apple`) to an existing authenticated user.
    pub async fn link_oidc_provider(
        &self,
        user_id: UserId,
        provider: OidcProvider,
        id_token: &str,
    ) -> Result<UserAccount, AuthError> {
        let claims = self
            .oidc_verifier
            .verify_id_token(provider, id_token)
            .await?;

        let mut guard = self.lock_state()?;
        if !guard.users.contains_key(&user_id) {
            return Err(AuthError::UserNotFound(user_id));
        }

        let key = (claims.provider, claims.subject.clone());
        if let Some(&existing_uid) = guard.oidc_index.get(&key) {
            if existing_uid != user_id {
                return Err(AuthError::ProviderAlreadyBound);
            }
            return Ok(guard.users[&user_id].clone());
        }

        let binding = match claims.provider {
            OidcProvider::Google => AuthBinding::GoogleSub {
                subject: claims.subject.clone(),
                email: claims.email,
            },
            OidcProvider::Apple => AuthBinding::AppleSub {
                subject: claims.subject.clone(),
                email: claims.email,
                is_private_relay: claims.is_private_relay,
            },
            OidcProvider::Facebook => AuthBinding::FacebookSub {
                subject: claims.subject.clone(),
                email: claims.email,
            },
        };

        guard.oidc_index.insert(key, user_id);
        let account = guard
            .users
            .get_mut(&user_id)
            .ok_or(AuthError::UserNotFound(user_id))?;
        account.auth_providers.push(binding);
        Ok(account.clone())
    }

    /// Processes an Apple Sign-In revocation/deletion webhook event, unbinding Apple credentials
    /// and revoking active sessions when consent is revoked or the Apple ID is deleted.
    pub fn handle_apple_revocation(
        &self,
        event: AppleRevocationEvent,
    ) -> Result<Option<UserId>, AuthError> {
        let mut guard = self.lock_state()?;
        let key = (OidcProvider::Apple, event.subject.clone());
        let Some(&uid) = guard.oidc_index.get(&key) else {
            return Ok(None);
        };

        match event.event_type {
            AppleRevocationEventType::ConsentRevoked | AppleRevocationEventType::AccountDelete => {
                guard.oidc_index.remove(&key);
                if let Some(account) = guard.users.get_mut(&uid) {
                    account.auth_providers.retain(|b| {
                        !matches!(b, AuthBinding::AppleSub { subject, .. } if subject == &event.subject)
                    });
                }
                guard.revoke_all_user_sessions(uid);
            }
            AppleRevocationEventType::EmailDisabled | AppleRevocationEventType::EmailEnabled => {
                if let Some(account) = guard.users.get_mut(&uid) {
                    for binding in &mut account.auth_providers {
                        if let AuthBinding::AppleSub {
                            subject,
                            is_private_relay,
                            ..
                        } = binding
                        {
                            if subject == &event.subject {
                                *is_private_relay =
                                    matches!(event.event_type, AppleRevocationEventType::EmailDisabled);
                            }
                        }
                    }
                }
            }
        }

        Ok(Some(uid))
    }

    /// Rotates a refresh token for a fresh `(access_token, refresh_token)` pair, detecting replay
    /// reuse and revoking the compromised session family if reuse occurs.
    pub fn refresh_session(&self, refresh_token: &str) -> Result<TokenPair, AuthError> {
        let now = self.clock.now();
        let hash = sha256(refresh_token.as_bytes());
        let mut guard = self.lock_state()?;

        let rec = guard
            .refresh_tokens
            .get(&hash)
            .cloned()
            .ok_or(AuthError::InvalidRefreshToken)?;

        if rec.used || rec.revoked || guard.revoked_sessions.contains(&rec.session_id) {
            guard.revoke_session(&rec.session_id);
            return Err(AuthError::RefreshTokenReused);
        }

        if now >= rec.expires_at {
            return Err(AuthError::InvalidRefreshToken);
        }

        guard.ensure_not_suspended(rec.user_id)?;
        let account = guard
            .users
            .get(&rec.user_id)
            .cloned()
            .ok_or(AuthError::UserNotFound(rec.user_id))?;

        if let Some(entry) = guard.refresh_tokens.get_mut(&hash) {
            entry.used = true;
        }

        guard.issue_tokens_for_session(
            rec.user_id,
            account.age_verified_18_plus,
            rec.session_id,
            &self.config.jwt,
            now,
        )
    }

    /// Revokes a specific session ID (logout).
    pub fn revoke_session(&self, session_id: &str) -> Result<(), AuthError> {
        let mut guard = self.lock_state()?;
        guard.revoke_session(session_id);
        Ok(())
    }

    /// Records explicit 18+ age confirmation for `user_id`, unlocking `GameplayScope` on
    /// subsequent token refreshes / sessions.
    pub fn confirm_age_18_plus(&self, user_id: UserId) -> Result<UserAccount, AuthError> {
        let now = self.clock.now();
        let mut guard = self.lock_state()?;
        guard.ensure_not_suspended(user_id)?;
        let account = guard
            .users
            .get_mut(&user_id)
            .ok_or(AuthError::UserNotFound(user_id))?;

        if !account.age_verified_18_plus {
            account.age_verified_18_plus = true;
            account.age_verified_at = Some(now);
        }
        Ok(account.clone())
    }

    /// Updates a user's display name after validating uniqueness, reserved words, profanity,
    /// and 30-day rename cooldown (waived once when `free_rename_available` is set).
    pub fn update_display_name(
        &self,
        user_id: UserId,
        new_display_name: &str,
    ) -> Result<UserAccount, AuthError> {
        let now = self.clock.now();
        let mut guard = self.lock_state()?;
        let seed = user_id.as_u64() ^ now.as_secs();
        let prev_name = guard
            .users
            .get(&user_id)
            .ok_or(AuthError::UserNotFound(user_id))?
            .display_name
            .clone();
        if new_display_name.chars().any(char::is_control) {
            return Err(AuthError::InvalidDisplayName(
                "Display name contains invalid control characters.".to_owned(),
            ));
        }
        let Some(clean) = normalize_player_name(new_display_name) else {
            return Err(AuthError::InvalidDisplayName(format!(
                "Display name must be {MIN_PLAYER_NAME_LEN} to {MAX_PLAYER_NAME_LEN} letters or numbers."
            )));
        };
        let char_len = clean.chars().count();
        if !(MIN_PLAYER_NAME_LEN..=MAX_PLAYER_NAME_LEN).contains(&char_len) {
            return Err(AuthError::InvalidDisplayName(format!(
                "Display name must be {MIN_PLAYER_NAME_LEN} to {MAX_PLAYER_NAME_LEN} letters or numbers."
            )));
        }
        let clean = guard
            .moderation_filter
            .sanitize_or_reject(&clean, ModerationContext::DisplayName)?;
        if is_reserved_player_name(&clean) {
            let suggestions = guard.available_suggestions(user_id, "Player", seed);
            return Err(AuthError::DisplayNameReserved {
                reason: "That player name is reserved.".to_owned(),
                suggestions,
            });
        }
        let prev_key = canonical_player_name_key(&prev_name);
        let next_key = canonical_player_name_key(&clean);
        if next_key != prev_key {
            let free = guard.free_rename_available.contains(&user_id);
            if !free {
                if let Some(last) = guard.last_display_name_change_at.get(&user_id) {
                    let allowed = last.as_secs().saturating_add(DISPLAY_NAME_RENAME_COOLDOWN_SECS);
                    if now.as_secs() < allowed {
                        return Err(AuthError::DisplayNameCooldown {
                            retry_after_secs: allowed - now.as_secs(),
                            next_allowed_at_secs: allowed,
                        });
                    }
                }
            }
            if guard.is_display_name_key_taken(user_id, &next_key) {
                let suggestions = guard.available_suggestions(user_id, &clean, seed);
                return Err(AuthError::DisplayNameTaken { suggestions });
            }
            guard.free_rename_available.remove(&user_id);
            guard.last_display_name_change_at.insert(user_id, now);
        }
        let account = guard
            .users
            .get_mut(&user_id)
            .ok_or(AuthError::UserNotFound(user_id))?;
        account.display_name = clean;
        Ok(account.clone())
    }

    /// Fetches a user account snapshot by `user_id`.
    pub fn get_account(&self, user_id: UserId) -> Result<UserAccount, AuthError> {
        let guard = self.lock_state()?;
        guard
            .users
            .get(&user_id)
            .cloned()
            .ok_or(AuthError::UserNotFound(user_id))
    }

    /// Globally suspends `user_id` and revokes all of their active sessions.
    pub fn suspend_user(
        &self,
        user_id: UserId,
        reason: impl Into<String>,
    ) -> Result<(), AuthError> {
        let mut guard = self.lock_state()?;
        if !guard.users.contains_key(&user_id) {
            return Err(AuthError::UserNotFound(user_id));
        }
        guard.suspensions.insert(user_id, reason.into());
        guard.revoke_all_user_sessions(user_id);
        Ok(())
    }

    /// Lifts a global suspension for `user_id`.
    pub fn unsuspend_user(&self, user_id: UserId) -> Result<(), AuthError> {
        let mut guard = self.lock_state()?;
        if !guard.users.contains_key(&user_id) {
            return Err(AuthError::UserNotFound(user_id));
        }
        guard.suspensions.remove(&user_id);
        Ok(())
    }

    /// Creates a deferred deep-link intent token for `/c/XXXXXXXX` or `/t/XXXXXX`.
    pub fn create_deferred_deep_link(
        &self,
        raw_url_or_path: &str,
    ) -> Result<DeferredDeepLinkIntent, AuthError> {
        let now = self.clock.now();
        let mut guard = self.lock_state()?;
        guard
            .deep_links
            .create_intent(raw_url_or_path, now, self.config.deep_link_ttl_secs)
    }

    /// Resolves and consumes a deferred deep-link intent token for an authenticated `user_id`.
    pub fn resolve_deferred_deep_link(
        &self,
        intent_token: &str,
        user_id: UserId,
    ) -> Result<DeepLinkTarget, AuthError> {
        let now = self.clock.now();
        let mut guard = self.lock_state()?;
        if !guard.users.contains_key(&user_id) {
            return Err(AuthError::UserNotFound(user_id));
        }
        guard.ensure_not_suspended(user_id)?;
        guard.deep_links.resolve_intent(intent_token, user_id, now)
    }

    /// Unregisters `(user_id, table_id)` ONLY if the current binding still matches `conn_id`,
    /// preventing a stale socket disconnect from clearing a newer takeover device.
    pub fn unregister_active_table_device(
        &self,
        user_id: UserId,
        table_id: TableId,
        conn_id: ConnId,
    ) -> Result<bool, AuthError> {
        let mut guard = self.lock_state()?;
        if let Some(current) = guard.active_table_devices.get(&(user_id, table_id)) {
            if current.conn_id == conn_id {
                guard.active_table_devices.remove(&(user_id, table_id));
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Returns the currently bound [`ActiveTableDevice`] for `(user_id, table_id)`, if any.
    pub fn get_active_table_device(
        &self,
        user_id: UserId,
        table_id: TableId,
    ) -> Result<Option<ActiveTableDevice>, AuthError> {
        let guard = self.lock_state()?;
        Ok(guard.active_table_devices.get(&(user_id, table_id)).copied())
    }

    /// Validates UGC text against [`ModerationFilter`] in the given [`ModerationContext`].
    pub fn moderate_ugc(
        &self,
        text: &str,
        context: ModerationContext,
    ) -> Result<String, AuthError> {
        let guard = self.lock_state()?;
        guard.moderation_filter.sanitize_or_reject(text, context)
    }

    /// Blocks `target_user_id` for `user_id` (updates `UserAccount.blocked_user_ids`).
    pub fn block_user(&self, user_id: UserId, target_user_id: UserId) -> Result<(), AuthError> {
        if user_id == target_user_id {
            return Err(AuthError::InvalidModerationAction(
                "cannot block yourself".to_owned(),
            ));
        }
        let mut guard = self.lock_state()?;
        if !guard.users.contains_key(&target_user_id) {
            return Err(AuthError::UserNotFound(target_user_id));
        }
        let account = guard
            .users
            .get_mut(&user_id)
            .ok_or(AuthError::UserNotFound(user_id))?;
        if !account.blocked_user_ids.contains(&target_user_id) {
            account.blocked_user_ids.push(target_user_id);
        }
        Ok(())
    }

    /// Unblocks `target_user_id` for `user_id`.
    pub fn unblock_user(&self, user_id: UserId, target_user_id: UserId) -> Result<(), AuthError> {
        let mut guard = self.lock_state()?;
        let account = guard
            .users
            .get_mut(&user_id)
            .ok_or(AuthError::UserNotFound(user_id))?;
        account.blocked_user_ids.retain(|id| *id != target_user_id);
        Ok(())
    }

    /// Mutes `target_user_id` chat/reactions for `user_id`.
    pub fn mute_user(&self, user_id: UserId, target_user_id: UserId) -> Result<(), AuthError> {
        let mut guard = self.lock_state()?;
        if !guard.users.contains_key(&user_id) {
            return Err(AuthError::UserNotFound(user_id));
        }
        if !guard.users.contains_key(&target_user_id) {
            return Err(AuthError::UserNotFound(target_user_id));
        }
        guard.moderation_store.mute(user_id, target_user_id)
    }

    /// Unmutes `target_user_id` for `user_id`.
    pub fn unmute_user(&self, user_id: UserId, target_user_id: UserId) -> Result<(), AuthError> {
        let mut guard = self.lock_state()?;
        if !guard.users.contains_key(&user_id) {
            return Err(AuthError::UserNotFound(user_id));
        }
        guard.moderation_store.unmute(user_id, target_user_id);
        Ok(())
    }

    /// Returns `true` if `viewer_id` has muted or blocked `sender_id`.
    pub fn should_hide_ugc(
        &self,
        viewer_id: UserId,
        sender_id: UserId,
    ) -> Result<bool, AuthError> {
        let guard = self.lock_state()?;
        let blocked = guard
            .users
            .get(&viewer_id)
            .is_some_and(|u| u.blocked_user_ids.contains(&sender_id));
        Ok(blocked || guard.moderation_store.is_muted(viewer_id, sender_id))
    }

    /// Submits a player abuse report.
    pub fn report_abuse(&self, req: ReportAbuseRequest) -> Result<AbuseReport, AuthError> {
        let now = self.clock.now();
        let mut guard = self.lock_state()?;
        if !guard.users.contains_key(&req.reporter_id) {
            return Err(AuthError::UserNotFound(req.reporter_id));
        }
        if !guard.users.contains_key(&req.target_user_id) {
            return Err(AuthError::UserNotFound(req.target_user_id));
        }
        guard.moderation_store.file_report(req, now)
    }

    /// Lists abuse reports filed against `target_user_id`.
    pub fn list_abuse_reports_against(
        &self,
        target_user_id: UserId,
    ) -> Result<Vec<AbuseReport>, AuthError> {
        let guard = self.lock_state()?;
        Ok(guard.moderation_store.reports_against(target_user_id))
    }

    /// Records active play-time heartbeat and returns non-blocking reminder status.
    pub fn record_play_heartbeat(
        &self,
        user_id: UserId,
    ) -> Result<PlayTimeReminderStatus, AuthError> {
        let now = self.clock.now();
        let mut guard = self.lock_state()?;
        if !guard.users.contains_key(&user_id) {
            return Err(AuthError::UserNotFound(user_id));
        }
        Ok(guard.play_tracker.record_heartbeat(user_id, now))
    }

    /// Acknowledges an active play-time break reminder for `user_id`.
    pub fn acknowledge_play_reminder(&self, user_id: UserId) -> Result<(), AuthError> {
        let mut guard = self.lock_state()?;
        guard.play_tracker.acknowledge_reminder(user_id);
        Ok(())
    }

    /// Ends the continuous play-time tracking session for `user_id`.
    pub fn end_play_session(&self, user_id: UserId) -> Result<(), AuthError> {
        let mut guard = self.lock_state()?;
        guard.play_tracker.end_session(user_id);
        Ok(())
    }

    /// Submits a Tier-1 Grievance Redressal ticket with statutory SLA deadlines.
    pub fn submit_grievance(
        &self,
        req: SubmitGrievanceRequest,
    ) -> Result<GrievanceTicket, AuthError> {
        let now = self.clock.now();
        let mut guard = self.lock_state()?;
        if !guard.users.contains_key(&req.user_id) {
            return Err(AuthError::UserNotFound(req.user_id));
        }
        guard.grievances.submit(req, now)
    }

    /// Acknowledges a submitted grievance ticket.
    pub fn acknowledge_grievance(
        &self,
        ticket_id: &GrievanceTicketId,
    ) -> Result<GrievanceTicket, AuthError> {
        let now = self.clock.now();
        let mut guard = self.lock_state()?;
        guard.grievances.acknowledge(ticket_id, now)
    }

    /// Resolves a grievance ticket with officer resolution notes.
    pub fn resolve_grievance(
        &self,
        ticket_id: &GrievanceTicketId,
        resolution_notes: &str,
    ) -> Result<GrievanceTicket, AuthError> {
        let now = self.clock.now();
        let mut guard = self.lock_state()?;
        guard
            .grievances
            .resolve(ticket_id, resolution_notes, now)
    }

    /// Retrieves a grievance ticket by ID.
    pub fn get_grievance(
        &self,
        ticket_id: &GrievanceTicketId,
    ) -> Result<GrievanceTicket, AuthError> {
        let guard = self.lock_state()?;
        guard
            .grievances
            .get(ticket_id)
            .ok_or_else(|| AuthError::GrievanceNotFound(ticket_id.0.clone()))
    }

    /// Lists all grievance tickets submitted by `user_id`.
    pub fn list_user_grievances(&self, user_id: UserId) -> Result<Vec<GrievanceTicket>, AuthError> {
        let guard = self.lock_state()?;
        Ok(guard.grievances.list_for_user(user_id))
    }

    /// Returns the published Tier-1 Grievance Officer contact details.
    pub fn grievance_officer_contact(&self) -> Result<GrievanceOfficerContact, AuthError> {
        let guard = self.lock_state()?;
        Ok(guard.grievances.officer_contact().clone())
    }

    fn lock_state(&self) -> Result<std::sync::MutexGuard<'_, AuthState>, AuthError> {
        self.state
            .lock()
            .map_err(|_| AuthError::Unauthenticated("auth state lock poisoned".to_owned()))
    }
}

impl<S, O> AuthPort for InMemoryAuthService<S, O>
where
    S: SmsProviderPort,
    O: OidcVerifierPort,
{
    fn verify_jwt<'a>(&'a self, token: &'a str) -> BoxFuture<'a, Result<AuthClaims, AuthError>> {
        Box::pin(async move {
            let claims = verify_jwt(
                token,
                &self.config.jwt.secret,
                &self.config.jwt.issuer,
                self.clock.as_ref(),
            )?;

            let guard = self.lock_state()?;
            if guard.revoked_sessions.contains(&claims.session_id) {
                return Err(AuthError::InvalidToken("session has been revoked".to_owned()));
            }
            if !guard.users.contains_key(&claims.sub) {
                return Err(AuthError::UserNotFound(claims.sub));
            }
            guard.ensure_not_suspended(claims.sub)?;
            Ok(claims)
        })
    }

    fn require_gameplay_eligible<'a>(
        &'a self,
        user_id: UserId,
    ) -> BoxFuture<'a, Result<(), AuthError>> {
        Box::pin(async move {
            let guard = self.lock_state()?;
            let account = guard
                .users
                .get(&user_id)
                .ok_or(AuthError::UserNotFound(user_id))?;
            guard.ensure_not_suspended(user_id)?;
            if !account.age_verified_18_plus {
                return Err(AuthError::AgeVerificationRequired);
            }
            Ok(())
        })
    }

    fn get_display_name<'a>(&'a self, user_id: UserId) -> BoxFuture<'a, Option<String>> {
        Box::pin(async move {
            let guard = self.lock_state().ok()?;
            guard
                .users
                .get(&user_id)
                .map(|u| u.display_name.clone())
                .filter(|n| !n.trim().is_empty())
        })
    }

    fn get_user_profile_meta<'a>(
        &'a self,
        user_id: UserId,
    ) -> BoxFuture<'a, Result<UserProfileMeta, AuthError>> {
        Box::pin(async move {
            let now = self.clock.now();
            let guard = self.lock_state()?;
            guard.profile_meta_for(user_id, now)
        })
    }

    fn check_display_name_availability<'a>(
        &'a self,
        user_id: UserId,
        candidate: &'a str,
    ) -> BoxFuture<'a, Result<DisplayNameCheckResult, AuthError>> {
        Box::pin(async move {
            let now = self.clock.now();
            let seed = user_id.as_u64() ^ now.as_secs();
            let guard = self.lock_state()?;
            if candidate.chars().any(char::is_control) {
                return Ok(DisplayNameCheckResult {
                    available: false,
                    normalized: String::new(),
                    reason: Some("Display name contains invalid control characters.".to_owned()),
                    suggestions: guard.available_suggestions(user_id, "Player", seed),
                });
            }
            let Some(normalized) = normalize_player_name(candidate) else {
                return Ok(DisplayNameCheckResult {
                    available: false,
                    normalized: String::new(),
                    reason: Some(format!(
                        "Display name must be {MIN_PLAYER_NAME_LEN} to {MAX_PLAYER_NAME_LEN} letters or numbers."
                    )),
                    suggestions: guard.available_suggestions(user_id, "Player", seed),
                });
            };
            if normalized.chars().count() < MIN_PLAYER_NAME_LEN {
                return Ok(DisplayNameCheckResult {
                    available: false,
                    normalized,
                    reason: Some(format!(
                        "Display name must be at least {MIN_PLAYER_NAME_LEN} characters."
                    )),
                    suggestions: guard.available_suggestions(user_id, "Player", seed),
                });
            }
            if guard.moderation_filter.contains_profanity(&normalized) {
                return Ok(DisplayNameCheckResult {
                    available: false,
                    normalized,
                    reason: Some("Display name contains disallowed words.".to_owned()),
                    suggestions: guard.available_suggestions(user_id, "Player", seed),
                });
            }
            if is_reserved_player_name(&normalized) {
                return Ok(DisplayNameCheckResult {
                    available: false,
                    normalized,
                    reason: Some("That player name is reserved.".to_owned()),
                    suggestions: guard.available_suggestions(user_id, "Player", seed),
                });
            }
            let key = canonical_player_name_key(&normalized);
            if guard.is_display_name_key_taken(user_id, &key) {
                let suggestions = guard.available_suggestions(user_id, &normalized, seed);
                return Ok(DisplayNameCheckResult {
                    available: false,
                    normalized,
                    reason: Some("That player name is already taken.".to_owned()),
                    suggestions,
                });
            }
            Ok(DisplayNameCheckResult {
                available: true,
                normalized,
                reason: None,
                suggestions: Vec::new(),
            })
        })
    }

    fn update_user_display_name<'a>(
        &'a self,
        user_id: UserId,
        new_display_name: &'a str,
    ) -> BoxFuture<'a, Result<UserProfileMeta, AuthError>> {
        Box::pin(async move {
            self.update_display_name(user_id, new_display_name)?;
            let now = self.clock.now();
            let guard = self.lock_state()?;
            guard.profile_meta_for(user_id, now)
        })
    }

    fn register_active_table_device<'a>(
        &'a self,
        user_id: UserId,
        table_id: TableId,
        conn_id: ConnId,
    ) -> BoxFuture<'a, Result<Option<ConnId>, AuthError>> {
        Box::pin(async move {
            let now = self.clock.now();
            let mut guard = self.lock_state()?;
            let account = guard
                .users
                .get(&user_id)
                .ok_or(AuthError::UserNotFound(user_id))?;
            guard.ensure_not_suspended(user_id)?;
            if !account.age_verified_18_plus {
                return Err(AuthError::AgeVerificationRequired);
            }

            let key = (user_id, table_id);
            if let Some(existing) = guard.active_table_devices.get(&key).copied() {
                if existing.conn_id == conn_id {
                    return Ok(None);
                }
                guard.active_table_devices.insert(
                    key,
                    ActiveTableDevice {
                        conn_id,
                        registered_at: now,
                    },
                );
                return Ok(Some(existing.conn_id));
            }

            guard.active_table_devices.insert(
                key,
                ActiveTableDevice {
                    conn_id,
                    registered_at: now,
                },
            );
            Ok(None)
        })
    }
}
