//! PostgreSQL implementation of [`poker_auth::AuthPort`] and account/compliance persistence.

use std::collections::HashMap;
use std::sync::Mutex;

use poker_auth::{
    sign_jwt, verify_jwt, AuthClaims, AuthError, AuthPort, BoxFuture, Clock, ConnId, JwtConfig,
    SystemClock, TableId, Timestamp, UserId,
};
use sqlx::{PgPool, Row};

/// PostgreSQL-backed authentication & 18+ gameplay eligibility repository.
pub struct PgAuthRepo {
    pool: PgPool,
    jwt: JwtConfig,
    /// Optional local fallback cache for active table devices when Redis is not mounted.
    local_devices: Mutex<HashMap<(UserId, TableId), ConnId>>,
}

impl PgAuthRepo {
    /// Construct a new [`PgAuthRepo`] backed by `pool` and `jwt`.
    pub fn new(pool: PgPool, jwt: JwtConfig) -> Self {
        Self {
            pool,
            jwt,
            local_devices: Mutex::new(HashMap::new()),
        }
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
            tx.commit()
                .await
                .map_err(|e| AuthError::InvalidComplianceInput(format!("pg commit: {e}")))?;
            return Ok((UserId(uid as u64), false));
        }

        let next_row = sqlx::query("SELECT COALESCE(MAX(user_id), 0) + 1 AS next_id FROM users")
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| AuthError::InvalidComplianceInput(format!("pg next user_id: {e}")))?;
        let new_uid: i64 = next_row
            .try_get("next_id")
            .map_err(|e| AuthError::InvalidComplianceInput(format!("pg get next_id: {e}")))?;

        sqlx::query(
            "INSERT INTO users (user_id, display_name, age_verified_18_plus, globally_suspended, created_at_secs)
             VALUES ($1, $2, FALSE, FALSE, $3)",
        )
        .bind(new_uid)
        .bind(display_name)
        .bind(now_secs.as_secs() as i64)
        .execute(&mut *tx)
        .await
        .map_err(|e| AuthError::InvalidComplianceInput(format!("pg insert user: {e}")))?;

        sqlx::query(
            "INSERT INTO auth_bindings (user_id, provider, provider_subject, dlt_entity_id, dlt_template_id, created_at_secs)
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(new_uid)
        .bind(provider)
        .bind(subject)
        .bind(dlt_entity_id)
        .bind(dlt_template_id)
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
        let row = sqlx::query(
            "SELECT display_name, age_verified_18_plus FROM users WHERE user_id = $1",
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
}
