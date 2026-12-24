//! PostgreSQL implementation of [`poker_auth::AuthPort`] and account/compliance persistence.

use std::collections::HashMap;
use std::sync::Mutex;

use poker_auth::crypto::{generate_opaque_token, hex_encode, hmac_sha256, sha256};
use poker_auth::{
    candidate_name_suggestions, canonical_player_name_key, is_reserved_player_name,
    normalize_player_name, sanitize_signup_display_name, sign_jwt, verify_jwt,
    AppleRevocationEvent, AppleRevocationEventType, AuthClaims, AuthError, AuthPort, BoxFuture,
    Clock, ConnId, DisplayNameCheckResult, JwtConfig, ModerationFilter, SystemClock, TableId,
    Timestamp, TokenPair, UserId, UserProfileMeta, DISPLAY_NAME_RENAME_COOLDOWN_SECS,
    MAX_PLAYER_NAME_LEN, MIN_PLAYER_NAME_LEN,
};
use sqlx::{PgPool, Row};

/// Result of rotating a refresh token via [`PgAuthRepo::refresh_session`].
#[derive(Debug, Clone)]
pub struct PgRefreshOutcome {
    /// Authenticated user ID.
    pub user_id: UserId,
    /// Fresh access JWT + rotated refresh token pair.
    pub tokens: TokenPair,
    /// Current user display name.
    pub display_name: String,
    /// Current 18+ age verification flag.
    pub age_verified_18_plus: bool,
    /// Optional preset avatar ID.
    pub avatar_id: Option<String>,
    /// Auth provider name stored on the session (if known).
    pub provider: Option<String>,
}

/// User profile snapshot including suspension state for authentication handlers.
#[derive(Debug, Clone)]
pub struct PgSocialUserProfile {
    /// Public display name.
    pub display_name: String,
    /// Mandatory 18+ age verification flag.
    pub age_verified_18_plus: bool,
    /// Optional preset avatar identifier.
    pub avatar_id: Option<String>,
    /// Whether the account is globally suspended.
    pub globally_suspended: bool,
    /// Whether this account's identity matches a previously deleted identity tombstone (SEC-08).
    pub identity_tombstoned: bool,
}

/// PostgreSQL-backed authentication & 18+ gameplay eligibility repository.
pub struct PgAuthRepo {
    pool: PgPool,
    jwt: JwtConfig,
    /// Dedicated HMAC-SHA256 key for irreversible deleted-identity tombstones (SEC-08).
    tombstone_hmac_key: [u8; 32],
    /// Optional local fallback cache for active table devices when Redis is not mounted.
    local_devices: Mutex<HashMap<(UserId, TableId), ConnId>>,
}

impl PgAuthRepo {
    /// Construct a new [`PgAuthRepo`] backed by `pool` and `jwt`.
    ///
    /// By default derives a domain-separated tombstone HMAC subkey from `jwt.secret`.
    /// Production deployments may override it with `POKER_TOMBSTONE_HMAC_KEY` via
    /// [`Self::with_tombstone_hmac_key`].
    pub fn new(pool: PgPool, jwt: JwtConfig) -> Self {
        let tombstone_hmac_key = hmac_sha256(&jwt.secret, b"poker-tombstone-hmac-v1");
        Self {
            pool,
            jwt,
            tombstone_hmac_key,
            local_devices: Mutex::new(HashMap::new()),
        }
    }

    /// Override the HMAC-SHA256 key used for deleted-identity tombstones (SEC-08).
    pub fn with_tombstone_hmac_key(mut self, key: [u8; 32]) -> Self {
        self.tombstone_hmac_key = key;
        self
    }

    /// Derive a 256-bit tombstone HMAC key from an env-supplied secret string (64-char hex
    /// decoded directly; otherwise domain-separated HMAC-SHA256).
    pub fn derive_tombstone_key(secret: &str) -> [u8; 32] {
        let trimmed = secret.trim();
        if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            let mut out = [0u8; 32];
            let mut ok = true;
            for (i, slot) in out.iter_mut().enumerate() {
                match u8::from_str_radix(&trimmed[i * 2..i * 2 + 2], 16) {
                    Ok(b) => *slot = b,
                    Err(_) => {
                        ok = false;
                        break;
                    }
                }
            }
            if ok {
                return out;
            }
        }
        hmac_sha256(b"poker-tombstone-hmac-v1", trimmed.as_bytes())
    }

    fn identity_hmac_hex(&self, provider: &str, subject: &str) -> String {
        let canonical = format!(
            "{}:{}",
            provider.trim().to_ascii_lowercase(),
            subject.trim()
        );
        hex_encode(&hmac_sha256(&self.tombstone_hmac_key, canonical.as_bytes()))
    }

    /// Returns `true` if `user_id` is flagged as matching a previously deleted identity tombstone.
    pub async fn is_identity_tombstoned(&self, user_id: UserId) -> Result<bool, AuthError> {
        let flagged: Option<bool> =
            sqlx::query_scalar("SELECT identity_tombstoned FROM users WHERE user_id = $1")
                .bind(user_id.0 as i64)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| {
                    AuthError::InvalidComplianceInput(format!("pg check identity tombstone: {e}"))
                })?;
        Ok(flagged.unwrap_or(false))
    }

    /// Create or load an authenticated user by `(provider, subject)` inside a transaction.
    pub async fn upsert_user_binding(
        &self,
        provider: &str,
        subject: &str,
        display_name: &str,
        dlt_entity_id: Option<&str>,
        dlt_template_id: Option<&str>,
        now_secs: Timestamp,
    ) -> Result<(UserId, bool), AuthError> {
        self.upsert_binding_internal(
            provider,
            subject,
            display_name,
            dlt_entity_id,
            dlt_template_id,
            None,
            false,
            false,
            now_secs,
        )
        .await
    }

    /// Create or load a social-auth user by `(provider, subject)` with optional verified email
    /// and Apple private-relay metadata, serialized via a PostgreSQL advisory transaction lock.
    ///
    /// When `provider` is a social provider (`google`, `apple`, `facebook`), `email_verified` is
    /// `true`, and `is_private_relay` is `false`, a new `(provider, subject)` automatically links
    /// to an existing social user who already has a verified, non-relay binding with the same
    /// case-insensitive email address.
    #[allow(clippy::too_many_arguments)]
    pub async fn upsert_social_binding(
        &self,
        provider: &str,
        subject: &str,
        display_name: &str,
        email: Option<&str>,
        email_verified: bool,
        is_private_relay: bool,
        now_secs: Timestamp,
    ) -> Result<(UserId, bool), AuthError> {
        self.upsert_binding_internal(
            provider,
            subject,
            display_name,
            None,
            None,
            email,
            email_verified,
            is_private_relay,
            now_secs,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn upsert_binding_internal(
        &self,
        provider: &str,
        subject: &str,
        display_name: &str,
        dlt_entity_id: Option<&str>,
        dlt_template_id: Option<&str>,
        email: Option<&str>,
        email_verified: bool,
        is_private_relay: bool,
        now_secs: Timestamp,
    ) -> Result<(UserId, bool), AuthError> {
        let normalized_email: Option<String> = email
            .map(str::trim)
            .filter(|e| !e.is_empty())
            .map(|e| e.to_ascii_lowercase());
        let effective_email_verified = email_verified && normalized_email.is_some();

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| AuthError::InvalidComplianceInput(format!("pg begin: {e}")))?;

        let existing = sqlx::query(
            "SELECT user_id FROM auth_bindings WHERE provider = $1 AND provider_subject = $2",
        )
        .bind(provider)
        .bind(subject)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| AuthError::InvalidComplianceInput(format!("pg select binding: {e}")))?;

        if let Some(row) = existing {
            let uid: i64 = row
                .try_get("user_id")
                .map_err(|e| AuthError::InvalidComplianceInput(format!("pg get user_id: {e}")))?;
            if normalized_email.is_some() || effective_email_verified || is_private_relay {
                sqlx::query(
                    "UPDATE auth_bindings
                     SET email = COALESCE($3, email),
                         email_verified = CASE WHEN $4 THEN TRUE ELSE email_verified END,
                         is_private_relay = CASE WHEN $5 THEN TRUE ELSE is_private_relay END
                     WHERE provider = $1 AND provider_subject = $2",
                )
                .bind(provider)
                .bind(subject)
                .bind(normalized_email.as_deref())
                .bind(effective_email_verified)
                .bind(is_private_relay)
                .execute(&mut *tx)
                .await
                .map_err(|e| {
                    AuthError::InvalidComplianceInput(format!("pg update binding meta: {e}"))
                })?;
            }
            tx.commit()
                .await
                .map_err(|e| AuthError::InvalidComplianceInput(format!("pg commit: {e}")))?;
            return Ok((UserId(uid as u64), false));
        }

        sqlx::query("SELECT pg_advisory_xact_lock(hashtext('poker_auth_user_alloc'))")
            .execute(&mut *tx)
            .await
            .map_err(|e| AuthError::InvalidComplianceInput(format!("pg advisory lock: {e}")))?;

        let existing_locked = sqlx::query(
            "SELECT user_id FROM auth_bindings WHERE provider = $1 AND provider_subject = $2",
        )
        .bind(provider)
        .bind(subject)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| AuthError::InvalidComplianceInput(format!("pg select binding locked: {e}")))?;

        if let Some(row) = existing_locked {
            let uid: i64 = row
                .try_get("user_id")
                .map_err(|e| AuthError::InvalidComplianceInput(format!("pg get user_id: {e}")))?;
            tx.commit()
                .await
                .map_err(|e| AuthError::InvalidComplianceInput(format!("pg commit: {e}")))?;
            return Ok((UserId(uid as u64), false));
        }

        // Auto-link across social providers only for providers that cryptographically attest
        // verified email (SEC-06: never auto-link Facebook).
        let identity_hmac = self.identity_hmac_hex(provider, subject);
        let is_tombstoned: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM deleted_identity_tombstones WHERE identity_hmac = $1)",
        )
        .bind(&identity_hmac)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| {
            AuthError::InvalidComplianceInput(format!("pg check tombstone table: {e}"))
        })?;

        let is_verified_email_provider = matches!(provider, "google" | "apple");
        if is_verified_email_provider && effective_email_verified && !is_private_relay {
            if let Some(ref norm_email) = normalized_email {
                let matched_by_email = sqlx::query(
                    "SELECT user_id
                     FROM auth_bindings
                     WHERE LOWER(BTRIM(email)) = $1
                       AND email_verified = TRUE
                       AND is_private_relay = FALSE
                       AND provider IN ('google', 'apple')
                     ORDER BY user_id ASC
                     LIMIT 1",
                )
                .bind(norm_email)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| {
                    AuthError::InvalidComplianceInput(format!("pg select binding by email: {e}"))
                })?;

                if let Some(row) = matched_by_email {
                    let existing_uid: i64 = row.try_get("user_id").map_err(|e| {
                        AuthError::InvalidComplianceInput(format!("pg get matched user_id: {e}"))
                    })?;

                    sqlx::query(
                        "INSERT INTO auth_bindings (user_id, provider, provider_subject, dlt_entity_id, dlt_template_id, email, email_verified, is_private_relay, created_at_secs)
                         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
                    )
                    .bind(existing_uid)
                    .bind(provider)
                    .bind(subject)
                    .bind(dlt_entity_id)
                    .bind(dlt_template_id)
                    .bind(norm_email.as_str())
                    .bind(true)
                    .bind(false)
                    .bind(now_secs.as_secs() as i64)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| {
                        AuthError::InvalidComplianceInput(format!("pg insert linked binding: {e}"))
                    })?;

                    if is_tombstoned {
                        sqlx::query(
                            "UPDATE users SET identity_tombstoned = TRUE WHERE user_id = $1",
                        )
                        .bind(existing_uid)
                        .execute(&mut *tx)
                        .await
                        .map_err(|e| {
                            AuthError::InvalidComplianceInput(format!(
                                "pg mark linked user tombstoned: {e}"
                            ))
                        })?;
                    }

                    tx.commit().await.map_err(|e| {
                        AuthError::InvalidComplianceInput(format!("pg commit: {e}"))
                    })?;
                    return Ok((UserId(existing_uid as u64), false));
                }
            }
        }

        sqlx::query("SELECT pg_advisory_xact_lock(1112231244)")
            .execute(&mut *tx)
            .await
            .map_err(|e| AuthError::InvalidComplianceInput(format!("pg lock signup: {e}")))?;

        let next_row = sqlx::query("SELECT COALESCE(MAX(user_id), 0) + 1 AS next_id FROM users")
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| AuthError::InvalidComplianceInput(format!("pg next user_id: {e}")))?;
        let new_uid: i64 = next_row
            .try_get("next_id")
            .map_err(|e| AuthError::InvalidComplianceInput(format!("pg get next_id: {e}")))?;
        let sanitized_signup = sanitize_signup_display_name(
            display_name,
            (new_uid as u64) ^ now_secs.as_secs(),
        );
        let unique_display_name: String =
            sqlx::query_scalar("SELECT resolve_unique_display_name($1, $2)")
                .bind(new_uid)
                .bind(&sanitized_signup)
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| {
                    AuthError::InvalidComplianceInput(format!("pg resolve unique display_name: {e}"))
                })?;

        sqlx::query(
            "INSERT INTO users (user_id, display_name, age_verified_18_plus, globally_suspended, identity_tombstoned, free_rename_available, created_at_secs)
             VALUES ($1, $2, FALSE, FALSE, $4, TRUE, $3)",
        )
        .bind(new_uid)
        .bind(&unique_display_name)
        .bind(now_secs.as_secs() as i64)
        .bind(is_tombstoned)
        .execute(&mut *tx)
        .await
        .map_err(|e| AuthError::InvalidComplianceInput(format!("pg insert user: {e}")))?;

        sqlx::query(
            "INSERT INTO auth_bindings (user_id, provider, provider_subject, dlt_entity_id, dlt_template_id, email, email_verified, is_private_relay, created_at_secs)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(new_uid)
        .bind(provider)
        .bind(subject)
        .bind(dlt_entity_id)
        .bind(dlt_template_id)
        .bind(normalized_email.as_deref())
        .bind(effective_email_verified)
        .bind(is_private_relay)
        .bind(now_secs.as_secs() as i64)
        .execute(&mut *tx)
        .await
        .map_err(|e| AuthError::InvalidComplianceInput(format!("pg insert binding: {e}")))?;

        tx.commit()
            .await
            .map_err(|e| AuthError::InvalidComplianceInput(format!("pg commit: {e}")))?;
        Ok((UserId(new_uid as u64), true))
    }

    /// Mark a user as having passed the mandatory 18+ age verification gate.
    pub async fn confirm_age_18_plus(
        &self,
        user_id: UserId,
        now_secs: Timestamp,
    ) -> Result<(), AuthError> {
        let res = sqlx::query(
            "UPDATE users SET age_verified_18_plus = TRUE, age_verified_at_secs = $2
             WHERE user_id = $1",
        )
        .bind(user_id.0 as i64)
        .bind(now_secs.as_secs() as i64)
        .execute(&self.pool)
        .await
        .map_err(|e| AuthError::InvalidComplianceInput(format!("pg age verify: {e}")))?;

        if res.rows_affected() == 0 {
            return Err(AuthError::UserNotFound(user_id));
        }
        Ok(())
    }

    /// Submit a Tier-1 Grievance ticket into PostgreSQL.
    #[allow(clippy::too_many_arguments)]
    pub async fn submit_grievance(
        &self,
        user_id: UserId,
        category: &str,
        subject: &str,
        description: &str,
        now_secs: Timestamp,
        ack_deadline_secs: Timestamp,
        resolve_deadline_secs: Timestamp,
    ) -> Result<u64, AuthError> {
        let row = sqlx::query(
            "INSERT INTO grievance_tickets
             (user_id, category, subject, description, status, ack_deadline_secs, resolve_deadline_secs, created_at_secs)
             VALUES ($1, $2, $3, $4, 'Submitted', $5, $6, $7)
             RETURNING ticket_id",
        )
        .bind(user_id.0 as i64)
        .bind(category)
        .bind(subject)
        .bind(description)
        .bind(ack_deadline_secs.as_secs() as i64)
        .bind(resolve_deadline_secs.as_secs() as i64)
        .bind(now_secs.as_secs() as i64)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| AuthError::InvalidComplianceInput(format!("pg submit grievance: {e}")))?;

        let id: i64 = row
            .try_get("ticket_id")
            .map_err(|e| AuthError::InvalidComplianceInput(format!("pg ticket_id: {e}")))?;
        Ok(id as u64)
    }

    /// Fetch `(display_name, age_verified_18_plus)` for an existing user.
    pub async fn get_user_profile(&self, user_id: UserId) -> Result<(String, bool), AuthError> {
        let row =
            sqlx::query("SELECT display_name, age_verified_18_plus FROM users WHERE user_id = $1")
                .bind(user_id.0 as i64)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| AuthError::InvalidComplianceInput(format!("pg get profile: {e}")))?;

        let Some(row) = row else {
            return Err(AuthError::UserNotFound(user_id));
        };
        let name: String = row
            .try_get("display_name")
            .map_err(|e| AuthError::InvalidComplianceInput(format!("pg display_name: {e}")))?;
        let age_ok: bool = row
            .try_get("age_verified_18_plus")
            .map_err(|e| AuthError::InvalidComplianceInput(format!("pg age col: {e}")))?;
        Ok((name, age_ok))
    }

    /// Fetch `(display_name, age_verified_18_plus, avatar_id)` for an existing user.
    pub async fn get_user_profile_with_avatar(
        &self,
        user_id: UserId,
    ) -> Result<(String, bool, Option<String>), AuthError> {
        let row = sqlx::query(
            "SELECT display_name, age_verified_18_plus, avatar_id FROM users WHERE user_id = $1",
        )
        .bind(user_id.0 as i64)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| AuthError::InvalidComplianceInput(format!("pg get profile: {e}")))?;

        let Some(row) = row else {
            return Err(AuthError::UserNotFound(user_id));
        };
        let name: String = row
            .try_get("display_name")
            .map_err(|e| AuthError::InvalidComplianceInput(format!("pg display_name: {e}")))?;
        let age_ok: bool = row
            .try_get("age_verified_18_plus")
            .map_err(|e| AuthError::InvalidComplianceInput(format!("pg age col: {e}")))?;
        let avatar_id: Option<String> = row
            .try_get("avatar_id")
            .map_err(|e| AuthError::InvalidComplianceInput(format!("pg avatar_id col: {e}")))?;
        Ok((name, age_ok, avatar_id))
    }

    /// Update the preset `avatar_id` for an existing user (`None` clears back to initials).
    pub async fn update_user_avatar(
        &self,
        user_id: UserId,
        avatar_id: Option<&str>,
    ) -> Result<(), AuthError> {
        let res = sqlx::query("UPDATE users SET avatar_id = $2 WHERE user_id = $1")
            .bind(user_id.0 as i64)
            .bind(avatar_id)
            .execute(&self.pool)
            .await
            .map_err(|e| AuthError::InvalidComplianceInput(format!("pg update avatar: {e}")))?;
        if res.rows_affected() == 0 {
            return Err(AuthError::UserNotFound(user_id));
        }
        Ok(())
    }

    /// Fetch profile metadata including rename cooldown status for an existing user.
    pub async fn get_user_profile_meta_pg(
        &self,
        user_id: UserId,
    ) -> Result<UserProfileMeta, AuthError> {
        let now_secs = SystemClock.now().as_secs();
        let row = sqlx::query(
            "SELECT display_name, age_verified_18_plus, avatar_id, last_display_name_change_at_secs, free_rename_available
             FROM users WHERE user_id = $1",
        )
        .bind(user_id.0 as i64)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| AuthError::InvalidComplianceInput(format!("pg get profile meta: {e}")))?;

        let Some(row) = row else {
            return Err(AuthError::UserNotFound(user_id));
        };
        let display_name: String = row
            .try_get("display_name")
            .map_err(|e| AuthError::InvalidComplianceInput(format!("pg display_name: {e}")))?;
        let age_verified_18_plus: bool = row
            .try_get("age_verified_18_plus")
            .map_err(|e| AuthError::InvalidComplianceInput(format!("pg age col: {e}")))?;
        let avatar_id: Option<String> = row
            .try_get("avatar_id")
            .map_err(|e| AuthError::InvalidComplianceInput(format!("pg avatar_id col: {e}")))?;
        let last_change: Option<i64> = row
            .try_get("last_display_name_change_at_secs")
            .map_err(|e| AuthError::InvalidComplianceInput(format!("pg last_change col: {e}")))?;
        let free_rename_available: bool = row
            .try_get("free_rename_available")
            .map_err(|e| AuthError::InvalidComplianceInput(format!("pg free_rename col: {e}")))?;

        let (rename_cooldown_remaining_secs, next_rename_available_at_secs) =
            if free_rename_available {
                (0, None)
            } else if let Some(last) = last_change.filter(|&v| v > 0) {
                let allowed = (last as u64).saturating_add(DISPLAY_NAME_RENAME_COOLDOWN_SECS);
                if now_secs < allowed {
                    (allowed - now_secs, Some(allowed))
                } else {
                    (0, None)
                }
            } else {
                (0, None)
            };

        Ok(UserProfileMeta {
            display_name,
            age_verified_18_plus,
            avatar_id,
            free_rename_available,
            rename_cooldown_remaining_secs,
            next_rename_available_at_secs,
        })
    }

    async fn available_name_suggestions_pg(
        &self,
        user_id: UserId,
        base: &str,
        seed: u64,
    ) -> Result<Vec<String>, AuthError> {
        let mod_filter = ModerationFilter::new();
        let mut candidates = Vec::new();
        let mut keys = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for cand in candidate_name_suggestions(base, seed) {
            let key = canonical_player_name_key(&cand);
            if key.is_empty()
                || is_reserved_player_name(&cand)
                || mod_filter.contains_profanity(&cand)
                || !seen.insert(key.clone())
            {
                continue;
            }
            candidates.push(cand);
            keys.push(key);
        }
        if keys.is_empty() {
            return Ok(Vec::new());
        }
        let taken_keys: Vec<String> = sqlx::query_scalar(
            "SELECT canonical_name_key(display_name)
             FROM users
             WHERE user_id <> $1
               AND canonical_name_key(display_name) <> ''
               AND canonical_name_key(display_name) <> 'deleteduser'
               AND canonical_name_key(display_name) = ANY($2)
             UNION
             SELECT canonical_name_key(club_nickname)
             FROM club_memberships
             WHERE user_id <> $1
               AND status IN ('Active', 'Pending')
               AND canonical_name_key(club_nickname) <> ''
               AND canonical_name_key(club_nickname) <> 'deleteduser'
               AND canonical_name_key(club_nickname) = ANY($2)",
        )
        .bind(user_id.0 as i64)
        .bind(&keys)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| AuthError::InvalidComplianceInput(format!("pg check suggestions: {e}")))?;
        let taken_set: std::collections::HashSet<String> = taken_keys.into_iter().collect();

        let mut out = Vec::with_capacity(3);
        for (cand, key) in candidates.into_iter().zip(keys.into_iter()) {
            if !taken_set.contains(&key) {
                out.push(cand);
                if out.len() == 3 {
                    break;
                }
            }
        }
        Ok(out)
    }

    /// Check whether `raw_candidate` is valid, not reserved, and globally available.
    pub async fn check_display_name_availability_pg(
        &self,
        user_id: UserId,
        raw_candidate: &str,
    ) -> Result<DisplayNameCheckResult, AuthError> {
        let seed = user_id.0 ^ SystemClock.now().as_secs();
        if raw_candidate.chars().any(char::is_control) {
            return Ok(DisplayNameCheckResult {
                available: false,
                normalized: String::new(),
                reason: Some("Display name contains invalid control characters.".to_owned()),
                suggestions: self
                    .available_name_suggestions_pg(user_id, "Player", seed)
                    .await?,
            });
        }
        let Some(normalized) = normalize_player_name(raw_candidate) else {
            return Ok(DisplayNameCheckResult {
                available: false,
                normalized: String::new(),
                reason: Some(format!(
                    "Display name must be {MIN_PLAYER_NAME_LEN} to {MAX_PLAYER_NAME_LEN} letters or numbers."
                )),
                suggestions: self
                    .available_name_suggestions_pg(user_id, "Player", seed)
                    .await?,
            });
        };
        if normalized.chars().count() < MIN_PLAYER_NAME_LEN {
            return Ok(DisplayNameCheckResult {
                available: false,
                normalized,
                reason: Some(format!(
                    "Display name must be at least {MIN_PLAYER_NAME_LEN} characters."
                )),
                suggestions: self
                    .available_name_suggestions_pg(user_id, "Player", seed)
                    .await?,
            });
        }
        if ModerationFilter::new().contains_profanity(&normalized) {
            return Ok(DisplayNameCheckResult {
                available: false,
                normalized,
                reason: Some("Display name contains disallowed words.".to_owned()),
                suggestions: self
                    .available_name_suggestions_pg(user_id, "Player", seed)
                    .await?,
            });
        }
        if is_reserved_player_name(&normalized) {
            return Ok(DisplayNameCheckResult {
                available: false,
                normalized,
                reason: Some("That player name is reserved.".to_owned()),
                suggestions: self
                    .available_name_suggestions_pg(user_id, "Player", seed)
                    .await?,
            });
        }
        let key = canonical_player_name_key(&normalized);
        let taken: bool = sqlx::query_scalar(
            "SELECT (
                EXISTS(
                    SELECT 1 FROM users
                    WHERE user_id <> $1
                      AND canonical_name_key(display_name) <> ''
                      AND canonical_name_key(display_name) <> 'deleteduser'
                      AND canonical_name_key(display_name) = $2
                )
                OR EXISTS(
                    SELECT 1 FROM club_memberships
                    WHERE user_id <> $1
                      AND status IN ('Active', 'Pending')
                      AND canonical_name_key(club_nickname) <> ''
                      AND canonical_name_key(club_nickname) <> 'deleteduser'
                      AND canonical_name_key(club_nickname) = $2
                )
            )",
        )
        .bind(user_id.0 as i64)
        .bind(&key)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| AuthError::InvalidComplianceInput(format!("pg check name taken: {e}")))?;

        if taken {
            let suggestions = self
                .available_name_suggestions_pg(user_id, &normalized, seed)
                .await?;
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
    }

    /// Update a user's `display_name` and/or preset `avatar_id`, enforcing global canonical
    /// uniqueness, reserved-name guards, and the 30-day rename cooldown (waived once when
    /// `free_rename_available` is set). Returns full [`UserProfileMeta`].
    pub async fn update_user_profile(
        &self,
        user_id: UserId,
        display_name: Option<&str>,
        update_avatar: bool,
        avatar_id: Option<&str>,
    ) -> Result<UserProfileMeta, AuthError> {
        let now_secs = SystemClock.now().as_secs();
        let seed = user_id.0 ^ now_secs;

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| AuthError::InvalidComplianceInput(format!("pg begin profile: {e}")))?;

        sqlx::query("SELECT pg_advisory_xact_lock(1112231244)")
            .execute(&mut *tx)
            .await
            .map_err(|e| AuthError::InvalidComplianceInput(format!("pg lock profile: {e}")))?;

        let row = sqlx::query(
            "SELECT display_name, age_verified_18_plus, avatar_id, last_display_name_change_at_secs, free_rename_available
             FROM users WHERE user_id = $1 FOR UPDATE",
        )
        .bind(user_id.0 as i64)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| AuthError::InvalidComplianceInput(format!("pg select profile: {e}")))?;

        let Some(row) = row else {
            return Err(AuthError::UserNotFound(user_id));
        };
        let prev_name: String = row
            .try_get("display_name")
            .map_err(|e| AuthError::InvalidComplianceInput(format!("pg display_name: {e}")))?;
        let age_verified_18_plus: bool = row
            .try_get("age_verified_18_plus")
            .map_err(|e| AuthError::InvalidComplianceInput(format!("pg age col: {e}")))?;
        let prev_avatar: Option<String> = row
            .try_get("avatar_id")
            .map_err(|e| AuthError::InvalidComplianceInput(format!("pg avatar_id col: {e}")))?;
        let mut last_change: Option<i64> = row
            .try_get("last_display_name_change_at_secs")
            .map_err(|e| AuthError::InvalidComplianceInput(format!("pg last_change col: {e}")))?;
        let mut free_rename_available: bool = row
            .try_get("free_rename_available")
            .map_err(|e| AuthError::InvalidComplianceInput(format!("pg free_rename col: {e}")))?;

        let next_avatar = if update_avatar {
            avatar_id.map(str::to_owned)
        } else {
            prev_avatar
        };

        let next_name = match display_name {
            None => prev_name,
            Some(candidate) => {
                if candidate.chars().any(char::is_control) {
                    return Err(AuthError::InvalidDisplayName(
                        "Display name contains invalid control characters.".to_owned(),
                    ));
                }
                let Some(clean) = normalize_player_name(candidate) else {
                    return Err(AuthError::InvalidDisplayName(format!(
                        "Display name must be {MIN_PLAYER_NAME_LEN} to {MAX_PLAYER_NAME_LEN} letters or numbers."
                    )));
                };
                if !(MIN_PLAYER_NAME_LEN..=MAX_PLAYER_NAME_LEN).contains(&clean.chars().count()) {
                    return Err(AuthError::InvalidDisplayName(format!(
                        "Display name must be {MIN_PLAYER_NAME_LEN} to {MAX_PLAYER_NAME_LEN} letters or numbers."
                    )));
                }
                if ModerationFilter::new().contains_profanity(&clean) {
                    return Err(AuthError::ModerationRejected {
                        reason: "Display name contains disallowed words.".to_owned(),
                    });
                }
                if is_reserved_player_name(&clean) {
                    drop(tx);
                    let suggestions = self
                        .available_name_suggestions_pg(user_id, "Player", seed)
                        .await?;
                    return Err(AuthError::DisplayNameReserved {
                        reason: "That player name is reserved.".to_owned(),
                        suggestions,
                    });
                }

                let prev_key = canonical_player_name_key(&prev_name);
                let next_key = canonical_player_name_key(&clean);
                if next_key != prev_key {
                    if !free_rename_available {
                        if let Some(last) = last_change.filter(|&v| v > 0) {
                            let allowed =
                                (last as u64).saturating_add(DISPLAY_NAME_RENAME_COOLDOWN_SECS);
                            if now_secs < allowed {
                                return Err(AuthError::DisplayNameCooldown {
                                    retry_after_secs: allowed - now_secs,
                                    next_allowed_at_secs: allowed,
                                });
                            }
                        }
                    }

                    let taken: bool = sqlx::query_scalar(
                        "SELECT (
                            EXISTS(
                                SELECT 1 FROM users
                                WHERE user_id <> $1
                                  AND canonical_name_key(display_name) <> ''
                                  AND canonical_name_key(display_name) <> 'deleteduser'
                                  AND canonical_name_key(display_name) = $2
                            )
                            OR EXISTS(
                                SELECT 1 FROM club_memberships
                                WHERE user_id <> $1
                                  AND status IN ('Active', 'Pending')
                                  AND canonical_name_key(club_nickname) <> ''
                                  AND canonical_name_key(club_nickname) <> 'deleteduser'
                                  AND canonical_name_key(club_nickname) = $2
                            )
                        )",
                    )
                    .bind(user_id.0 as i64)
                    .bind(&next_key)
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(|e| {
                        AuthError::InvalidComplianceInput(format!("pg check unique name: {e}"))
                    })?;
                    if taken {
                        drop(tx);
                        let suggestions = self
                            .available_name_suggestions_pg(user_id, &clean, seed)
                            .await?;
                        return Err(AuthError::DisplayNameTaken { suggestions });
                    }

                    last_change = Some(now_secs as i64);
                    free_rename_available = false;
                }
                clean
            }
        };

        let update_res = sqlx::query(
            "UPDATE users
             SET display_name = $2,
                 avatar_id = $3,
                 last_display_name_change_at_secs = $4,
                 free_rename_available = $5
             WHERE user_id = $1",
        )
        .bind(user_id.0 as i64)
        .bind(&next_name)
        .bind(next_avatar.as_deref())
        .bind(last_change)
        .bind(free_rename_available)
        .execute(&mut *tx)
        .await;

        if let Err(e) = update_res {
            if let sqlx::Error::Database(db_err) = &e {
                if db_err.code().as_deref() == Some("23505") {
                    drop(tx);
                    let suggestions = self
                        .available_name_suggestions_pg(user_id, &next_name, seed)
                        .await?;
                    return Err(AuthError::DisplayNameTaken { suggestions });
                }
            }
            return Err(AuthError::InvalidComplianceInput(format!(
                "pg update profile: {e}"
            )));
        }

        tx.commit()
            .await
            .map_err(|e| AuthError::InvalidComplianceInput(format!("pg commit profile: {e}")))?;

        // Note: `trg_users_propagate_display_name` (migration 0035) propagates `display_name`
        // into unlocked `club_memberships.club_nickname` rows via `resolve_unique_club_nickname`.

        let (rename_cooldown_remaining_secs, next_rename_available_at_secs) =
            if free_rename_available {
                (0, None)
            } else if let Some(last) = last_change.filter(|&v| v > 0) {
                let allowed = (last as u64).saturating_add(DISPLAY_NAME_RENAME_COOLDOWN_SECS);
                if now_secs < allowed {
                    (allowed - now_secs, Some(allowed))
                } else {
                    (0, None)
                }
            } else {
                (0, None)
            };

        Ok(UserProfileMeta {
            display_name: next_name,
            age_verified_18_plus,
            avatar_id: next_avatar,
            free_rename_available,
            rename_cooldown_remaining_secs,
            next_rename_available_at_secs,
        })
    }

    /// Load all non-empty `(user_id, avatar_id)` mappings for startup cache hydration.
    pub async fn list_user_avatars(&self) -> Result<HashMap<UserId, String>, AuthError> {
        let rows = sqlx::query(
            "SELECT user_id, avatar_id FROM users WHERE avatar_id IS NOT NULL AND avatar_id <> ''",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| AuthError::InvalidComplianceInput(format!("pg list avatars: {e}")))?;
        let mut out = HashMap::with_capacity(rows.len());
        for row in rows {
            let uid: i64 = row
                .try_get("user_id")
                .map_err(|e| AuthError::InvalidComplianceInput(format!("pg user_id: {e}")))?;
            let avatar: String = row
                .try_get("avatar_id")
                .map_err(|e| AuthError::InvalidComplianceInput(format!("pg avatar_id: {e}")))?;
            if uid > 0 && !avatar.is_empty() {
                out.insert(UserId(uid as u64), avatar);
            }
        }
        Ok(out)
    }

    /// Mark a user as globally suspended or unsuspended.
    ///
    /// When `suspended == true`, atomically revokes all active refresh tokens and inserts all
    /// known session IDs into `revoked_sessions` so existing access JWTs fail immediately.
    pub async fn set_user_suspended(
        &self,
        user_id: UserId,
        suspended: bool,
    ) -> Result<(), AuthError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| AuthError::InvalidComplianceInput(format!("pg begin suspend: {e}")))?;

        let res = sqlx::query("UPDATE users SET globally_suspended = $2 WHERE user_id = $1")
            .bind(user_id.0 as i64)
            .bind(suspended)
            .execute(&mut *tx)
            .await
            .map_err(|e| AuthError::InvalidComplianceInput(format!("pg suspend user: {e}")))?;
        if res.rows_affected() == 0 {
            return Err(AuthError::UserNotFound(user_id));
        }

        if suspended {
            let now_i64 = SystemClock.now().as_secs() as i64;
            Self::revoke_all_user_sessions_tx(
                &mut tx,
                user_id.0 as i64,
                now_i64,
                "account_suspended",
            )
            .await?;
        }

        tx.commit()
            .await
            .map_err(|e| AuthError::InvalidComplianceInput(format!("pg commit suspend: {e}")))?;
        Ok(())
    }

    /// Fetch `(display_name, age_verified_18_plus, avatar_id, globally_suspended, identity_tombstoned)` for an existing user.
    pub async fn get_user_auth_profile(
        &self,
        user_id: UserId,
    ) -> Result<PgSocialUserProfile, AuthError> {
        let row = sqlx::query(
            "SELECT display_name, age_verified_18_plus, avatar_id, globally_suspended, identity_tombstoned
             FROM users WHERE user_id = $1",
        )
        .bind(user_id.0 as i64)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| AuthError::InvalidComplianceInput(format!("pg get auth profile: {e}")))?;

        let Some(row) = row else {
            return Err(AuthError::UserNotFound(user_id));
        };
        let display_name: String = row
            .try_get("display_name")
            .map_err(|e| AuthError::InvalidComplianceInput(format!("pg display_name: {e}")))?;
        let age_verified_18_plus: bool = row
            .try_get("age_verified_18_plus")
            .map_err(|e| AuthError::InvalidComplianceInput(format!("pg age col: {e}")))?;
        let avatar_id: Option<String> = row
            .try_get("avatar_id")
            .map_err(|e| AuthError::InvalidComplianceInput(format!("pg avatar_id col: {e}")))?;
        let globally_suspended: bool = row
            .try_get("globally_suspended")
            .map_err(|e| AuthError::InvalidComplianceInput(format!("pg suspended col: {e}")))?;
        let identity_tombstoned: bool = row.try_get("identity_tombstoned").unwrap_or(false);

        Ok(PgSocialUserProfile {
            display_name,
            age_verified_18_plus,
            avatar_id,
            globally_suspended,
            identity_tombstoned,
        })
    }

    /// Issue a short-lived HS256 access JWT and persist a rotating refresh token session in PostgreSQL.
    pub async fn issue_session_tokens(
        &self,
        user_id: UserId,
        age_verified_18_plus: bool,
        provider: &str,
        now_secs: Timestamp,
    ) -> Result<TokenPair, AuthError> {
        let session_id = format!("sess_{}", generate_opaque_token(16));
        let jti = format!("jti_{}", generate_opaque_token(12));
        let claims = AuthClaims::for_user(
            user_id,
            &self.jwt.issuer,
            now_secs,
            self.jwt.access_ttl_secs,
            jti,
            &session_id,
            age_verified_18_plus,
        );
        let access_token = sign_jwt(&claims, &self.jwt.secret)?;
        let refresh_token = format!("rt_{}", generate_opaque_token(24));
        let refresh_hash = sha256(refresh_token.as_bytes());
        let refresh_expires_at = now_secs.saturating_add_secs(self.jwt.refresh_ttl_secs);

        sqlx::query(
            "INSERT INTO refresh_tokens
             (token_hash, user_id, session_id, expires_at_secs, revoked, used, provider, created_at_secs)
             VALUES ($1, $2, $3, $4, FALSE, FALSE, $5, $6)",
        )
        .bind(refresh_hash.as_slice())
        .bind(user_id.0 as i64)
        .bind(&session_id)
        .bind(refresh_expires_at.as_secs() as i64)
        .bind(provider)
        .bind(now_secs.as_secs() as i64)
        .execute(&self.pool)
        .await
        .map_err(|e| AuthError::InvalidComplianceInput(format!("pg insert refresh token: {e}")))?;

        Ok(TokenPair {
            access_token,
            expires_at: claims.exp,
            refresh_token,
            refresh_expires_at,
            session_id,
        })
    }

    /// Atomically rotate a refresh token, detecting replay reuse and revoking compromised session families.
    pub async fn refresh_session(
        &self,
        refresh_token: &str,
        now_secs: Timestamp,
    ) -> Result<PgRefreshOutcome, AuthError> {
        const REFRESH_ROTATION_GRACE_SECS: i64 = 30;
        let trimmed = refresh_token.trim();
        if trimmed.is_empty() {
            return Err(AuthError::InvalidRefreshToken);
        }
        let token_hash = sha256(trimmed.as_bytes());
        let now_i64 = now_secs.as_secs() as i64;

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| AuthError::InvalidComplianceInput(format!("pg begin refresh: {e}")))?;

        let row = sqlx::query(
            "SELECT rt.user_id, rt.session_id, rt.expires_at_secs, rt.used, rt.used_at_secs, rt.revoked,
                    rt.replaced_by_hash, rt.provider,
                    EXISTS(SELECT 1 FROM revoked_sessions rs WHERE rs.session_id = rt.session_id) AS session_revoked
             FROM refresh_tokens rt
             WHERE rt.token_hash = $1
             FOR UPDATE",
        )
        .bind(token_hash.as_slice())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| AuthError::InvalidComplianceInput(format!("pg select refresh: {e}")))?;

        let Some(row) = row else {
            return Err(AuthError::InvalidRefreshToken);
        };

        let uid_i64: i64 = row
            .try_get("user_id")
            .map_err(|e| AuthError::InvalidComplianceInput(format!("pg rt user_id: {e}")))?;
        let user_id = UserId(uid_i64 as u64);
        let session_id: String = row
            .try_get("session_id")
            .map_err(|e| AuthError::InvalidComplianceInput(format!("pg rt session_id: {e}")))?;
        let expires_at_secs: i64 = row
            .try_get("expires_at_secs")
            .map_err(|e| AuthError::InvalidComplianceInput(format!("pg rt exp: {e}")))?;
        let used: bool = row
            .try_get("used")
            .map_err(|e| AuthError::InvalidComplianceInput(format!("pg rt used: {e}")))?;
        let used_at_secs: Option<i64> = row
            .try_get("used_at_secs")
            .map_err(|e| AuthError::InvalidComplianceInput(format!("pg rt used_at: {e}")))?;
        let revoked: bool = row
            .try_get("revoked")
            .map_err(|e| AuthError::InvalidComplianceInput(format!("pg rt revoked: {e}")))?;
        let replaced_by_hash: Option<Vec<u8>> = row
            .try_get("replaced_by_hash")
            .map_err(|e| AuthError::InvalidComplianceInput(format!("pg rt replaced: {e}")))?;
        let provider: Option<String> = row
            .try_get("provider")
            .map_err(|e| AuthError::InvalidComplianceInput(format!("pg rt provider: {e}")))?;
        let session_revoked: bool = row
            .try_get("session_revoked")
            .map_err(|e| AuthError::InvalidComplianceInput(format!("pg rt sess_rev: {e}")))?;

        // Allow a short idempotency grace window if the previous refresh response was lost in
        // transit (e.g. mobile network drop / timeout) and the child token has not been used yet.
        let mut active_token_hash = token_hash.to_vec();
        if used || revoked || replaced_by_hash.is_some() || session_revoked {
            let mut allow_grace_retry = false;
            if used && !revoked && !session_revoked {
                if let (Some(used_at), Some(child_hash)) = (used_at_secs, replaced_by_hash.as_ref())
                {
                    if now_i64 <= used_at.saturating_add(REFRESH_ROTATION_GRACE_SECS) {
                        let child_row = sqlx::query(
                            "SELECT used, revoked
                             FROM refresh_tokens
                             WHERE token_hash = $1
                             FOR UPDATE",
                        )
                        .bind(child_hash.as_slice())
                        .fetch_optional(&mut *tx)
                        .await
                        .map_err(|e| {
                            AuthError::InvalidComplianceInput(format!("pg select child rt: {e}"))
                        })?;

                        if let Some(child_row) = child_row {
                            let child_used: bool = child_row.try_get("used").map_err(|e| {
                                AuthError::InvalidComplianceInput(format!("pg child rt used: {e}"))
                            })?;
                            let child_revoked: bool =
                                child_row.try_get("revoked").map_err(|e| {
                                    AuthError::InvalidComplianceInput(format!(
                                        "pg child rt revoked: {e}"
                                    ))
                                })?;
                            if !child_used && !child_revoked {
                                allow_grace_retry = true;
                                active_token_hash = child_hash.clone();
                            }
                        }
                    }
                }
            }

            if !allow_grace_retry {
                sqlx::query(
                    "UPDATE refresh_tokens
                     SET revoked = TRUE, revoked_at_secs = COALESCE(revoked_at_secs, $2)
                     WHERE session_id = $1",
                )
                .bind(&session_id)
                .bind(now_i64)
                .execute(&mut *tx)
                .await
                .map_err(|e| AuthError::InvalidComplianceInput(format!("pg revoke family: {e}")))?;

                sqlx::query(
                    "INSERT INTO revoked_sessions (session_id, user_id, revoked_at_secs, reason)
                     VALUES ($1, $2, $3, 'refresh_token_reuse')
                     ON CONFLICT (session_id) DO NOTHING",
                )
                .bind(&session_id)
                .bind(uid_i64)
                .bind(now_i64)
                .execute(&mut *tx)
                .await
                .map_err(|e| {
                    AuthError::InvalidComplianceInput(format!("pg insert revoked_sid: {e}"))
                })?;

                tx.commit().await.map_err(|e| {
                    AuthError::InvalidComplianceInput(format!("pg commit reuse: {e}"))
                })?;
                return Err(AuthError::RefreshTokenReused);
            }
        }

        if now_i64 >= expires_at_secs {
            return Err(AuthError::InvalidRefreshToken);
        }

        let user_row = sqlx::query(
            "SELECT display_name, age_verified_18_plus, avatar_id, globally_suspended
             FROM users WHERE user_id = $1",
        )
        .bind(uid_i64)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| AuthError::InvalidComplianceInput(format!("pg refresh user: {e}")))?;

        let Some(user_row) = user_row else {
            return Err(AuthError::UserNotFound(user_id));
        };
        let display_name: String = user_row
            .try_get("display_name")
            .map_err(|e| AuthError::InvalidComplianceInput(format!("pg display_name: {e}")))?;
        let age_verified_18_plus: bool = user_row
            .try_get("age_verified_18_plus")
            .map_err(|e| AuthError::InvalidComplianceInput(format!("pg age col: {e}")))?;
        let avatar_id: Option<String> = user_row
            .try_get("avatar_id")
            .map_err(|e| AuthError::InvalidComplianceInput(format!("pg avatar_id: {e}")))?;
        let globally_suspended: bool = user_row
            .try_get("globally_suspended")
            .map_err(|e| AuthError::InvalidComplianceInput(format!("pg suspended: {e}")))?;

        if globally_suspended {
            Self::revoke_all_user_sessions_tx(&mut tx, uid_i64, now_i64, "account_suspended")
                .await?;
            tx.commit().await.map_err(|e| {
                AuthError::InvalidComplianceInput(format!("pg commit suspended: {e}"))
            })?;
            return Err(AuthError::AccountSuspended {
                reason: "account globally suspended".to_owned(),
            });
        }

        let jti = format!("jti_{}", generate_opaque_token(12));
        let claims = AuthClaims::for_user(
            user_id,
            &self.jwt.issuer,
            now_secs,
            self.jwt.access_ttl_secs,
            jti,
            &session_id,
            age_verified_18_plus,
        );
        let access_token = sign_jwt(&claims, &self.jwt.secret)?;
        let new_refresh_token = format!("rt_{}", generate_opaque_token(24));
        let new_hash = sha256(new_refresh_token.as_bytes());
        let refresh_expires_at = now_secs.saturating_add_secs(self.jwt.refresh_ttl_secs);

        sqlx::query(
            "UPDATE refresh_tokens
             SET used = TRUE, used_at_secs = $2, replaced_by_hash = $3
             WHERE token_hash = $1",
        )
        .bind(active_token_hash.as_slice())
        .bind(now_i64)
        .bind(new_hash.as_slice())
        .execute(&mut *tx)
        .await
        .map_err(|e| AuthError::InvalidComplianceInput(format!("pg mark rt used: {e}")))?;

        if active_token_hash.as_slice() != token_hash.as_slice() {
            sqlx::query(
                "UPDATE refresh_tokens
                 SET replaced_by_hash = $2
                 WHERE token_hash = $1",
            )
            .bind(token_hash.as_slice())
            .bind(new_hash.as_slice())
            .execute(&mut *tx)
            .await
            .map_err(|e| AuthError::InvalidComplianceInput(format!("pg update parent rt: {e}")))?;
        }

        sqlx::query(
            "INSERT INTO refresh_tokens
             (token_hash, user_id, session_id, expires_at_secs, revoked, used, provider, created_at_secs)
             VALUES ($1, $2, $3, $4, FALSE, FALSE, $5, $6)",
        )
        .bind(new_hash.as_slice())
        .bind(uid_i64)
        .bind(&session_id)
        .bind(refresh_expires_at.as_secs() as i64)
        .bind(provider.as_deref())
        .bind(now_i64)
        .execute(&mut *tx)
        .await
        .map_err(|e| AuthError::InvalidComplianceInput(format!("pg insert new rt: {e}")))?;

        tx.commit()
            .await
            .map_err(|e| AuthError::InvalidComplianceInput(format!("pg commit refresh: {e}")))?;

        Ok(PgRefreshOutcome {
            user_id,
            tokens: TokenPair {
                access_token,
                expires_at: claims.exp,
                refresh_token: new_refresh_token,
                refresh_expires_at,
                session_id,
            },
            display_name,
            age_verified_18_plus,
            avatar_id,
            provider,
        })
    }

    /// Revokes either a single session (via `refresh_token` and/or `bearer_claims`) or all sessions
    /// for the authenticated user (`all_sessions = true`), returning the count of newly revoked sessions.
    pub async fn logout_session(
        &self,
        bearer_claims: Option<&AuthClaims>,
        refresh_token: Option<&str>,
        all_sessions: bool,
        now_secs: Timestamp,
    ) -> Result<u64, AuthError> {
        let now_i64 = now_secs.as_secs() as i64;
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| AuthError::InvalidComplianceInput(format!("pg begin logout: {e}")))?;

        if all_sessions {
            let claims = bearer_claims.ok_or_else(|| {
                AuthError::Unauthenticated(
                    "all_sessions logout requires valid Bearer token".to_owned(),
                )
            })?;
            let uid_i64 = claims.sub.0 as i64;
            let mut revoked_count =
                Self::revoke_all_user_sessions_tx(&mut tx, uid_i64, now_i64, "logout_all").await?;
            let extra = sqlx::query(
                "INSERT INTO revoked_sessions (session_id, user_id, revoked_at_secs, reason)
                 VALUES ($1, $2, $3, 'logout_all')
                 ON CONFLICT (session_id) DO NOTHING",
            )
            .bind(&claims.session_id)
            .bind(uid_i64)
            .bind(now_i64)
            .execute(&mut *tx)
            .await
            .map_err(|e| AuthError::InvalidComplianceInput(format!("pg revoke claim sid: {e}")))?
            .rows_affected();
            revoked_count += extra;

            tx.commit()
                .await
                .map_err(|e| AuthError::InvalidComplianceInput(format!("pg commit logout: {e}")))?;
            return Ok(revoked_count);
        }

        let mut revoked_count = 0u64;
        let trimmed_rt = refresh_token.map(str::trim).filter(|s| !s.is_empty());

        if let Some(rt) = trimmed_rt {
            let token_hash = sha256(rt.as_bytes());
            let row =
                sqlx::query("SELECT user_id, session_id FROM refresh_tokens WHERE token_hash = $1")
                    .bind(token_hash.as_slice())
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(|e| {
                        AuthError::InvalidComplianceInput(format!("pg logout rt lookup: {e}"))
                    })?;

            let Some(row) = row else {
                return Err(AuthError::InvalidRefreshToken);
            };
            let rt_uid: i64 = row
                .try_get("user_id")
                .map_err(|e| AuthError::InvalidComplianceInput(format!("pg rt uid: {e}")))?;
            let rt_sid: String = row
                .try_get("session_id")
                .map_err(|e| AuthError::InvalidComplianceInput(format!("pg rt sid: {e}")))?;

            if let Some(claims) = bearer_claims {
                if rt_uid as u64 != claims.sub.0 {
                    return Err(AuthError::Unauthenticated(
                        "refresh_token does not belong to Bearer user".to_owned(),
                    ));
                }
            }

            revoked_count +=
                Self::revoke_single_session_tx(&mut tx, &rt_sid, rt_uid, now_i64, "logout").await?;

            if let Some(claims) = bearer_claims {
                if claims.session_id != rt_sid {
                    revoked_count += Self::revoke_single_session_tx(
                        &mut tx,
                        &claims.session_id,
                        claims.sub.0 as i64,
                        now_i64,
                        "logout",
                    )
                    .await?;
                }
            }
        } else if let Some(claims) = bearer_claims {
            revoked_count += Self::revoke_single_session_tx(
                &mut tx,
                &claims.session_id,
                claims.sub.0 as i64,
                now_i64,
                "logout",
            )
            .await?;
        } else {
            return Err(AuthError::Unauthenticated(
                "logout requires Bearer token or refresh_token".to_owned(),
            ));
        }

        tx.commit()
            .await
            .map_err(|e| AuthError::InvalidComplianceInput(format!("pg commit logout: {e}")))?;
        Ok(revoked_count)
    }

    /// Processes an Apple Server-to-Server revocation/deletion/email-relay notification event.
    pub async fn handle_apple_revocation(
        &self,
        event: &AppleRevocationEvent,
        now_secs: Timestamp,
    ) -> Result<Option<UserId>, AuthError> {
        let now_i64 = now_secs.as_secs() as i64;
        let mut tx =
            self.pool.begin().await.map_err(|e| {
                AuthError::InvalidComplianceInput(format!("pg begin apple rev: {e}"))
            })?;

        let row = sqlx::query(
            "SELECT user_id FROM auth_bindings WHERE provider = 'apple' AND provider_subject = $1",
        )
        .bind(&event.subject)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| AuthError::InvalidComplianceInput(format!("pg select apple sub: {e}")))?;

        let Some(row) = row else {
            tx.commit().await.map_err(|e| {
                AuthError::InvalidComplianceInput(format!("pg commit apple rev: {e}"))
            })?;
            return Ok(None);
        };

        let uid_i64: i64 = row
            .try_get("user_id")
            .map_err(|e| AuthError::InvalidComplianceInput(format!("pg apple uid: {e}")))?;

        match event.event_type {
            AppleRevocationEventType::ConsentRevoked | AppleRevocationEventType::AccountDelete => {
                sqlx::query(
                    "DELETE FROM auth_bindings WHERE provider = 'apple' AND provider_subject = $1",
                )
                .bind(&event.subject)
                .execute(&mut *tx)
                .await
                .map_err(|e| {
                    AuthError::InvalidComplianceInput(format!("pg delete apple binding: {e}"))
                })?;

                Self::revoke_all_user_sessions_tx(&mut tx, uid_i64, now_i64, "apple_revocation")
                    .await?;
            }
            AppleRevocationEventType::EmailDisabled | AppleRevocationEventType::EmailEnabled => {
                let is_relay = matches!(event.event_type, AppleRevocationEventType::EmailDisabled);
                sqlx::query(
                    "UPDATE auth_bindings SET is_private_relay = $2
                     WHERE provider = 'apple' AND provider_subject = $1",
                )
                .bind(&event.subject)
                .bind(is_relay)
                .execute(&mut *tx)
                .await
                .map_err(|e| {
                    AuthError::InvalidComplianceInput(format!("pg update apple relay: {e}"))
                })?;
            }
        }

        tx.commit()
            .await
            .map_err(|e| AuthError::InvalidComplianceInput(format!("pg commit apple rev: {e}")))?;
        Ok(Some(UserId(uid_i64 as u64)))
    }

    /// Permanently deletes/anonymizes a user's personal data, unlinks all social/phone auth
    /// bindings, removes push tokens and notifications, and revokes every active session.
    /// Historical poker hand/ledger foreign-key references remain intact via the anonymized
    /// suspended `users` row.
    pub async fn delete_user_account(
        &self,
        user_id: UserId,
        current_session_id: Option<&str>,
        now_secs: Timestamp,
    ) -> Result<u64, AuthError> {
        let uid_i64 = user_id.0 as i64;
        let now_i64 = now_secs.as_secs() as i64;
        let mut tx =
            self.pool.begin().await.map_err(|e| {
                AuthError::InvalidComplianceInput(format!("pg begin delete user: {e}"))
            })?;

        let exists: Option<i64> =
            sqlx::query_scalar("SELECT user_id FROM users WHERE user_id = $1 FOR UPDATE")
                .bind(uid_i64)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| AuthError::InvalidComplianceInput(format!("pg lock user: {e}")))?;

        if exists.is_none() {
            return Err(AuthError::UserNotFound(user_id));
        }

        let mut revoked_count =
            Self::revoke_all_user_sessions_tx(&mut tx, uid_i64, now_i64, "account_deleted").await?;

        if let Some(sid) = current_session_id.map(str::trim).filter(|s| !s.is_empty()) {
            let inserted = sqlx::query(
                "INSERT INTO revoked_sessions (session_id, user_id, revoked_at_secs, reason)
                 VALUES ($1, $2, $3, 'account_deleted')
                 ON CONFLICT (session_id) DO NOTHING",
            )
            .bind(sid)
            .bind(uid_i64)
            .bind(now_i64)
            .execute(&mut *tx)
            .await
            .map_err(|e| AuthError::InvalidComplianceInput(format!("pg revoke current sid: {e}")))?
            .rows_affected();
            revoked_count += inserted;
        }

        sqlx::query("DELETE FROM refresh_tokens WHERE user_id = $1")
            .bind(uid_i64)
            .execute(&mut *tx)
            .await
            .map_err(|e| AuthError::InvalidComplianceInput(format!("pg delete rts: {e}")))?;

        // SEC-08: Record irreversible keyed HMAC tombstones before deleting auth_bindings
        // so delete-and-recreate cannot farm starter credits, promos, or free trials.
        let binding_rows = sqlx::query(
            "SELECT provider, provider_subject FROM auth_bindings WHERE user_id = $1",
        )
        .bind(uid_i64)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| {
            AuthError::InvalidComplianceInput(format!("pg select bindings for tombstone: {e}"))
        })?;
        for row in binding_rows {
            let prov: String = row.try_get("provider").map_err(|e| {
                AuthError::InvalidComplianceInput(format!("pg tombstone provider col: {e}"))
            })?;
            let subj: String = row.try_get("provider_subject").map_err(|e| {
                AuthError::InvalidComplianceInput(format!("pg tombstone subject col: {e}"))
            })?;
            let h = self.identity_hmac_hex(&prov, &subj);
            sqlx::query(
                "INSERT INTO deleted_identity_tombstones (identity_hmac)
                 VALUES ($1)
                 ON CONFLICT (identity_hmac) DO NOTHING",
            )
            .bind(h)
            .execute(&mut *tx)
            .await
            .map_err(|e| {
                AuthError::InvalidComplianceInput(format!("pg insert identity tombstone: {e}"))
            })?;
        }

        sqlx::query("DELETE FROM auth_bindings WHERE user_id = $1")
            .bind(uid_i64)
            .execute(&mut *tx)
            .await
            .map_err(|e| AuthError::InvalidComplianceInput(format!("pg delete bindings: {e}")))?;

        sqlx::query("DELETE FROM user_blocks WHERE blocker_user_id = $1 OR blocked_user_id = $1")
            .bind(uid_i64)
            .execute(&mut *tx)
            .await
            .map_err(|e| AuthError::InvalidComplianceInput(format!("pg delete blocks: {e}")))?;

        // Clean up notification tables if present (always present after 0015_notifications.sql).
        sqlx::query("DELETE FROM user_device_tokens WHERE user_id = $1")
            .bind(uid_i64)
            .execute(&mut *tx)
            .await
            .map_err(|e| {
                AuthError::InvalidComplianceInput(format!("pg delete push tokens: {e}"))
            })?;

        sqlx::query("DELETE FROM user_notifications WHERE user_id = $1")
            .bind(uid_i64)
            .execute(&mut *tx)
            .await
            .map_err(|e| {
                AuthError::InvalidComplianceInput(format!("pg delete notifications: {e}"))
            })?;

        sqlx::query("DELETE FROM user_notification_prefs WHERE user_id = $1")
            .bind(uid_i64)
            .execute(&mut *tx)
            .await
            .map_err(|e| {
                AuthError::InvalidComplianceInput(format!("pg delete notif prefs: {e}"))
            })?;

        // SEC-25: Complete GDPR/CCPA & store-compliance PII erasure across related tables.
        sqlx::query(
            "UPDATE club_memberships
             SET club_nickname = 'Deleted User',
                 admin_alias_note = NULL
             WHERE user_id = $1",
        )
        .bind(uid_i64)
        .execute(&mut *tx)
        .await
        .map_err(|e| AuthError::InvalidComplianceInput(format!("pg scrub club memberships: {e}")))?;

        sqlx::query(
            "DELETE FROM player_notes WHERE owner_user_id = $1 OR target_user_id = $1",
        )
        .bind(uid_i64)
        .execute(&mut *tx)
        .await
        .map_err(|e| AuthError::InvalidComplianceInput(format!("pg delete player notes: {e}")))?;

        sqlx::query("DELETE FROM player_stat_buckets WHERE user_id = $1")
            .bind(uid_i64)
            .execute(&mut *tx)
            .await
            .map_err(|e| {
                AuthError::InvalidComplianceInput(format!("pg delete player stat buckets: {e}"))
            })?;

        sqlx::query("DELETE FROM h2h_stat_buckets WHERE hero_user_id = $1 OR villain_user_id = $1")
            .bind(uid_i64)
            .execute(&mut *tx)
            .await
            .map_err(|e| {
                AuthError::InvalidComplianceInput(format!("pg delete h2h stat buckets: {e}"))
            })?;

        sqlx::query("DELETE FROM player_showdown_samples WHERE user_id = $1")
            .bind(uid_i64)
            .execute(&mut *tx)
            .await
            .map_err(|e| {
                AuthError::InvalidComplianceInput(format!("pg delete showdown samples: {e}"))
            })?;

        sqlx::query("DELETE FROM stats_entitlements WHERE user_id = $1")
            .bind(uid_i64)
            .execute(&mut *tx)
            .await
            .map_err(|e| {
                AuthError::InvalidComplianceInput(format!("pg delete stats entitlements: {e}"))
            })?;

        sqlx::query("DELETE FROM hand_bookmarks WHERE user_id = $1")
            .bind(uid_i64)
            .execute(&mut *tx)
            .await
            .map_err(|e| {
                AuthError::InvalidComplianceInput(format!("pg delete hand bookmarks: {e}"))
            })?;

        sqlx::query(
            "UPDATE grievance_tickets
             SET subject = 'Deleted User Request',
                 description = '[deleted]'
             WHERE user_id = $1",
        )
        .bind(uid_i64)
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            AuthError::InvalidComplianceInput(format!("pg scrub grievance tickets: {e}"))
        })?;

        sqlx::query(
            "UPDATE abuse_reports
             SET details = '[deleted]'
             WHERE reporter_user_id = $1 OR target_user_id = $1",
        )
        .bind(uid_i64)
        .execute(&mut *tx)
        .await
        .map_err(|e| AuthError::InvalidComplianceInput(format!("pg scrub abuse reports: {e}")))?;

        sqlx::query(
            "UPDATE table_ledger_sessions
             SET display_name = 'Deleted User'
             WHERE user_id = $1",
        )
        .bind(uid_i64)
        .execute(&mut *tx)
        .await
        .map_err(|e| AuthError::InvalidComplianceInput(format!("pg scrub ledger names: {e}")))?;

        sqlx::query(
            "UPDATE tournament_entries
             SET display_name = 'Deleted User'
             WHERE user_id = $1",
        )
        .bind(uid_i64)
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            AuthError::InvalidComplianceInput(format!("pg scrub tournament entry names: {e}"))
        })?;

        sqlx::query(
            "UPDATE users
             SET display_name = 'Deleted User',
                 avatar_id = NULL,
                 globally_suspended = TRUE,
                 identity_tombstoned = TRUE
             WHERE user_id = $1",
        )
        .bind(uid_i64)
        .execute(&mut *tx)
        .await
        .map_err(|e| AuthError::InvalidComplianceInput(format!("pg deactivate user: {e}")))?;

        tx.commit().await.map_err(|e| {
            AuthError::InvalidComplianceInput(format!("pg commit delete user: {e}"))
        })?;
        Ok(revoked_count)
    }

    /// Persist a user block (`blocker_user_id` blocks `blocked_user_id`).
    pub async fn block_user(
        &self,
        blocker_user_id: UserId,
        blocked_user_id: UserId,
        now_secs: Timestamp,
    ) -> Result<(), AuthError> {
        if blocker_user_id == blocked_user_id {
            return Err(AuthError::InvalidModerationAction(
                "cannot block yourself".to_owned(),
            ));
        }
        sqlx::query(
            "INSERT INTO user_blocks (blocker_user_id, blocked_user_id, created_at_secs)
             VALUES ($1, $2, $3)
             ON CONFLICT (blocker_user_id, blocked_user_id) DO NOTHING",
        )
        .bind(blocker_user_id.0 as i64)
        .bind(blocked_user_id.0 as i64)
        .bind(now_secs.as_secs() as i64)
        .execute(&self.pool)
        .await
        .map_err(|e| AuthError::InvalidComplianceInput(format!("pg block user: {e}")))?;
        Ok(())
    }

    /// Remove an existing user block.
    pub async fn unblock_user(
        &self,
        blocker_user_id: UserId,
        blocked_user_id: UserId,
    ) -> Result<(), AuthError> {
        sqlx::query(
            "DELETE FROM user_blocks
             WHERE blocker_user_id = $1 AND blocked_user_id = $2",
        )
        .bind(blocker_user_id.0 as i64)
        .bind(blocked_user_id.0 as i64)
        .execute(&self.pool)
        .await
        .map_err(|e| AuthError::InvalidComplianceInput(format!("pg unblock user: {e}")))?;
        Ok(())
    }

    /// List all user IDs blocked by `blocker_user_id`.
    pub async fn list_blocked_users(&self, blocker_user_id: UserId) -> Result<Vec<u64>, AuthError> {
        let rows: Vec<i64> = sqlx::query_scalar(
            "SELECT blocked_user_id FROM user_blocks
             WHERE blocker_user_id = $1
             ORDER BY created_at_secs DESC",
        )
        .bind(blocker_user_id.0 as i64)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| AuthError::InvalidComplianceInput(format!("pg list blocks: {e}")))?;
        Ok(rows
            .into_iter()
            .filter_map(|id| u64::try_from(id).ok())
            .collect())
    }

    /// Record a UGC/player abuse report in `abuse_reports` and return its `report_id`.
    pub async fn submit_abuse_report(
        &self,
        reporter_user_id: UserId,
        target_user_id: UserId,
        table_id: Option<u64>,
        category: &str,
        details: &str,
        now_secs: Timestamp,
    ) -> Result<i64, AuthError> {
        if reporter_user_id == target_user_id {
            return Err(AuthError::InvalidModerationAction(
                "cannot report yourself".to_owned(),
            ));
        }
        let report_id: i64 = sqlx::query_scalar(
            "INSERT INTO abuse_reports (reporter_user_id, target_user_id, table_id, category, details, status, created_at_secs)
             VALUES ($1, $2, $3, $4, $5, 'Open', $6)
             RETURNING report_id",
        )
        .bind(reporter_user_id.0 as i64)
        .bind(target_user_id.0 as i64)
        .bind(table_id.map(|t| t as i64))
        .bind(category)
        .bind(details)
        .bind(now_secs.as_secs() as i64)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| AuthError::InvalidComplianceInput(format!("pg insert abuse report: {e}")))?;
        Ok(report_id)
    }

    async fn revoke_single_session_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        session_id: &str,
        user_id: i64,
        now_i64: i64,
        reason: &str,
    ) -> Result<u64, AuthError> {
        sqlx::query(
            "UPDATE refresh_tokens
             SET revoked = TRUE, revoked_at_secs = COALESCE(revoked_at_secs, $2)
             WHERE session_id = $1",
        )
        .bind(session_id)
        .bind(now_i64)
        .execute(&mut **tx)
        .await
        .map_err(|e| AuthError::InvalidComplianceInput(format!("pg revoke single rt: {e}")))?;

        let inserted = sqlx::query(
            "INSERT INTO revoked_sessions (session_id, user_id, revoked_at_secs, reason)
             VALUES ($1, $2, $3, $4)
             ON CONFLICT (session_id) DO NOTHING",
        )
        .bind(session_id)
        .bind(user_id)
        .bind(now_i64)
        .bind(reason)
        .execute(&mut **tx)
        .await
        .map_err(|e| AuthError::InvalidComplianceInput(format!("pg insert revoked_sid: {e}")))?
        .rows_affected();

        Ok(inserted)
    }

    async fn revoke_all_user_sessions_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        user_id: i64,
        now_i64: i64,
        reason: &str,
    ) -> Result<u64, AuthError> {
        let sids: Vec<String> =
            sqlx::query_scalar("SELECT DISTINCT session_id FROM refresh_tokens WHERE user_id = $1")
                .bind(user_id)
                .fetch_all(&mut **tx)
                .await
                .map_err(|e| {
                    AuthError::InvalidComplianceInput(format!("pg list user sids: {e}"))
                })?;

        sqlx::query(
            "UPDATE refresh_tokens
             SET revoked = TRUE, revoked_at_secs = COALESCE(revoked_at_secs, $2)
             WHERE user_id = $1",
        )
        .bind(user_id)
        .bind(now_i64)
        .execute(&mut **tx)
        .await
        .map_err(|e| AuthError::InvalidComplianceInput(format!("pg revoke user rts: {e}")))?;

        let mut inserted_total = 0u64;
        for sid in sids {
            let inserted = sqlx::query(
                "INSERT INTO revoked_sessions (session_id, user_id, revoked_at_secs, reason)
                 VALUES ($1, $2, $3, $4)
                 ON CONFLICT (session_id) DO NOTHING",
            )
            .bind(sid)
            .bind(user_id)
            .bind(now_i64)
            .bind(reason)
            .execute(&mut **tx)
            .await
            .map_err(|e| AuthError::InvalidComplianceInput(format!("pg insert revoked_sid: {e}")))?
            .rows_affected();
            inserted_total += inserted;
        }
        Ok(inserted_total)
    }

    /// Sign a fresh HS256 access JWT for `user_id` using this repository's [`JwtConfig`].
    pub fn issue_access_token(
        &self,
        user_id: UserId,
        age_verified_18_plus: bool,
    ) -> Result<String, AuthError> {
        let now = SystemClock.now();
        let ttl_secs = self.jwt.access_ttl_secs.max(7 * 24 * 3600);
        let jti = format!("jti-{}-{}", user_id.0, now.as_secs());
        let sid = format!("sid-{}-{}", user_id.0, now.as_secs());
        let claims = AuthClaims::for_user(
            user_id,
            &self.jwt.issuer,
            now,
            ttl_secs,
            jti,
            sid,
            age_verified_18_plus,
        );
        sign_jwt(&claims, &self.jwt.secret)
    }

    /// Access underlying pool for readiness checks.
    pub const fn pool(&self) -> &PgPool {
        &self.pool
    }
}

impl AuthPort for PgAuthRepo {
    fn verify_jwt<'a>(&'a self, token: &'a str) -> BoxFuture<'a, Result<AuthClaims, AuthError>> {
        Box::pin(async move {
            let claims = verify_jwt(token, &self.jwt.secret, &self.jwt.issuer, &SystemClock)?;
            if claims.sub.0 == 0 {
                return Err(AuthError::Unauthenticated(
                    "anonymous user_id 0 is prohibited".to_owned(),
                ));
            }
            let is_revoked: Option<i32> =
                sqlx::query_scalar("SELECT 1 FROM revoked_sessions WHERE session_id = $1 LIMIT 1")
                    .bind(&claims.session_id)
                    .fetch_optional(&self.pool)
                    .await
                    .map_err(|e| {
                        AuthError::InvalidComplianceInput(format!("pg revoked check: {e}"))
                    })?;
            if is_revoked.is_some() {
                return Err(AuthError::InvalidToken("session revoked".to_owned()));
            }
            let globally_suspended: Option<bool> =
                sqlx::query_scalar("SELECT globally_suspended FROM users WHERE user_id = $1")
                    .bind(claims.sub.0 as i64)
                    .fetch_optional(&self.pool)
                    .await
                    .map_err(|e| {
                        AuthError::InvalidComplianceInput(format!("pg suspended check: {e}"))
                    })?;
            if globally_suspended == Some(true) {
                return Err(AuthError::AccountSuspended {
                    reason: "account globally suspended".to_owned(),
                });
            }
            Ok(claims)
        })
    }

    fn require_gameplay_eligible<'a>(
        &'a self,
        user_id: UserId,
    ) -> BoxFuture<'a, Result<(), AuthError>> {
        Box::pin(async move {
            let row = sqlx::query(
                "SELECT age_verified_18_plus, globally_suspended FROM users WHERE user_id = $1",
            )
            .bind(user_id.0 as i64)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| AuthError::InvalidComplianceInput(format!("pg eligibility check: {e}")))?;

            let Some(row) = row else {
                return Err(AuthError::UserNotFound(user_id));
            };
            let age_ok: bool = row
                .try_get("age_verified_18_plus")
                .map_err(|e| AuthError::InvalidComplianceInput(format!("pg age col: {e}")))?;
            let suspended: bool = row
                .try_get("globally_suspended")
                .map_err(|e| AuthError::InvalidComplianceInput(format!("pg suspended col: {e}")))?;

            if suspended {
                return Err(AuthError::AccountSuspended {
                    reason: "account globally suspended".to_owned(),
                });
            }
            if !age_ok {
                return Err(AuthError::AgeVerificationRequired);
            }
            Ok(())
        })
    }

    fn register_active_table_device<'a>(
        &'a self,
        user_id: UserId,
        table_id: TableId,
        conn_id: ConnId,
    ) -> BoxFuture<'a, Result<Option<ConnId>, AuthError>> {
        Box::pin(async move {
            self.require_gameplay_eligible(user_id).await?;
            let mut guard = self.local_devices.lock().map_err(|_| {
                AuthError::InvalidComplianceInput("device registry lock poisoned".to_owned())
            })?;
            Ok(guard.insert((user_id, table_id), conn_id))
        })
    }

    fn get_display_name<'a>(&'a self, user_id: UserId) -> BoxFuture<'a, Option<String>> {
        Box::pin(async move {
            let name: Option<String> =
                sqlx::query_scalar("SELECT display_name FROM users WHERE user_id = $1")
                    .bind(user_id.0 as i64)
                    .fetch_optional(&self.pool)
                    .await
                    .ok()
                    .flatten();
            name.filter(|n| !n.trim().is_empty())
        })
    }

    fn get_user_profile_meta<'a>(
        &'a self,
        user_id: UserId,
    ) -> BoxFuture<'a, Result<UserProfileMeta, AuthError>> {
        Box::pin(async move { self.get_user_profile_meta_pg(user_id).await })
    }

    fn check_display_name_availability<'a>(
        &'a self,
        user_id: UserId,
        candidate: &'a str,
    ) -> BoxFuture<'a, Result<DisplayNameCheckResult, AuthError>> {
        Box::pin(async move {
            self.check_display_name_availability_pg(user_id, candidate)
                .await
        })
    }

    fn update_user_display_name<'a>(
        &'a self,
        user_id: UserId,
        new_display_name: &'a str,
    ) -> BoxFuture<'a, Result<UserProfileMeta, AuthError>> {
        Box::pin(async move {
            self.update_user_profile(user_id, Some(new_display_name), false, None)
                .await
        })
    }
}
