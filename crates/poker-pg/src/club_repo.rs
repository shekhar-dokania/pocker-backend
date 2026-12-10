//! PostgreSQL implementation of [`poker_clubs::ClubPort`].

use std::sync::Arc;

use poker_auth::{AuthPort, BoxFuture, ClubId, Timestamp, UserId};
use poker_clubs::{
    check_floor_permission, ClubError, ClubGuardrails, ClubLaunchPermit, ClubMemberProfile,
    ClubMembership, ClubPort, ClubRole, FloorPermission, ManagerPermissions, MembershipStatus,
};
use poker_core::TableConfig;
use sqlx::{PgPool, Row};

use crate::codec::{ClubGuardrailsDto, ManagerPermissionsDto};

/// PostgreSQL-backed private Club governance and RBAC repository.
pub struct PgClubRepo {
    pool: PgPool,
    auth: Arc<dyn AuthPort>,
    max_concurrent_tables: i64,
}

impl PgClubRepo {
    /// Create a new [`PgClubRepo`] with default soft limit (`5` concurrent tables per club).
    pub fn new(pool: PgPool, auth: Arc<dyn AuthPort>) -> Self {
        Self {
            pool,
            auth,
            max_concurrent_tables: 5,
        }
    }

    /// Create a new invite-only Club with `owner_id` as `Owner`.
    pub async fn create_club(
        &self,
        club_id: ClubId,
        owner_id: UserId,
        name: &str,
        owner_nickname: &str,
        now_secs: Timestamp,
    ) -> Result<(), ClubError> {
        let guardrails = ClubGuardrails::default();
        let guardrails_val = serde_json::to_value(ClubGuardrailsDto::from(&guardrails))
            .map_err(|e| ClubError::InvalidOperation(format!("serialize guardrails: {e}")))?;

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| ClubError::InvalidOperation(format!("pg begin: {e}")))?;

        sqlx::query(
            "INSERT INTO clubs (club_id, name, owner_id, nickname_lock_enabled, guardrails_json, created_at_secs)
             VALUES ($1, $2, $3, FALSE, $4, $5)",
        )
        .bind(club_id.0 as i64)
        .bind(name)
        .bind(owner_id.0 as i64)
        .bind(guardrails_val)
        .bind(now_secs.as_secs() as i64)
        .execute(&mut *tx)
        .await
        .map_err(|e| ClubError::InvalidOperation(format!("pg insert club: {e}")))?;

        sqlx::query(
            "INSERT INTO club_memberships
             (club_id, user_id, role, club_nickname, nickname_locked, status, joined_at_secs)
             VALUES ($1, $2, 'Owner', $3, FALSE, 'Active', $4)",
        )
        .bind(club_id.0 as i64)
        .bind(owner_id.0 as i64)
        .bind(owner_nickname)
        .bind(now_secs.as_secs() as i64)
        .execute(&mut *tx)
        .await
        .map_err(|e| ClubError::InvalidOperation(format!("pg insert owner membership: {e}")))?;

        tx.commit()
            .await
            .map_err(|e| ClubError::InvalidOperation(format!("pg commit: {e}")))?;
        Ok(())
    }

    async fn fetch_membership(
        &self,
        club_id: ClubId,
        user_id: UserId,
    ) -> Result<(ClubMembership, Option<ManagerPermissions>), ClubError> {
        let row = sqlx::query(
            "SELECT role, club_nickname, nickname_locked, admin_alias_note, status, manager_perms_json, joined_at_secs
             FROM club_memberships WHERE club_id = $1 AND user_id = $2",
        )
        .bind(club_id.0 as i64)
        .bind(user_id.0 as i64)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| ClubError::InvalidOperation(format!("pg fetch membership: {e}")))?;

        let Some(row) = row else {
            return Err(ClubError::NotAMember(user_id));
        };

        let role_str: String = row
            .try_get("role")
            .map_err(|e| ClubError::InvalidOperation(format!("role col: {e}")))?;
        let status_str: String = row
            .try_get("status")
            .map_err(|e| ClubError::InvalidOperation(format!("status col: {e}")))?;
        let club_nickname: String = row
            .try_get("club_nickname")
            .map_err(|e| ClubError::InvalidOperation(format!("nick col: {e}")))?;
        let nickname_locked: bool = row
            .try_get("nickname_locked")
            .map_err(|e| ClubError::InvalidOperation(format!("locked col: {e}")))?;
        let admin_alias_note: Option<String> = row
            .try_get("admin_alias_note")
            .map_err(|e| ClubError::InvalidOperation(format!("alias col: {e}")))?;
        let joined_at: i64 = row
            .try_get("joined_at_secs")
            .map_err(|e| ClubError::InvalidOperation(format!("joined col: {e}")))?;
        let perms_val: Option<serde_json::Value> = row
            .try_get("manager_perms_json")
            .map_err(|e| ClubError::InvalidOperation(format!("perms col: {e}")))?;

        let role = match role_str.as_str() {
            "Owner" => ClubRole::Owner,
            "Manager" => ClubRole::Manager,
            _ => ClubRole::Member,
        };
        let status = match status_str.as_str() {
            "Active" => MembershipStatus::Active,
            "Banned" => MembershipStatus::Banned,
            _ => MembershipStatus::Pending,
        };
        let perms = match perms_val {
            Some(v) => Some(
                serde_json::from_value::<ManagerPermissionsDto>(v)
                    .map_err(|e| ClubError::InvalidOperation(format!("parse manager perms: {e}")))?
                    .into(),
            ),
            None => None,
        };

        Ok((
            ClubMembership {
                club_id,
                user_id,
                role,
                club_nickname,
                nickname_locked,
                admin_alias_note,
                status,
                joined_at: Timestamp::from_secs(joined_at as u64),
            },
            perms,
        ))
    }
}

impl ClubPort for PgClubRepo {
    fn authorize_table_launch<'a>(
        &'a self,
        club_id: ClubId,
        actor: UserId,
        template_or_cfg: &'a TableConfig,
    ) -> BoxFuture<'a, Result<ClubLaunchPermit, ClubError>> {
        Box::pin(async move {
            self.auth
                .require_gameplay_eligible(actor)
                .await
                .map_err(ClubError::Auth)?;

            let club_row =
                sqlx::query("SELECT owner_id, guardrails_json FROM clubs WHERE club_id = $1")
                    .bind(club_id.0 as i64)
                    .fetch_optional(&self.pool)
                    .await
                    .map_err(|e| ClubError::InvalidOperation(format!("pg fetch club: {e}")))?
                    .ok_or(ClubError::ClubNotFound(club_id))?;

            let owner_id = UserId(
                club_row
                    .try_get::<i64, _>("owner_id")
                    .map_err(|e| ClubError::InvalidOperation(format!("owner_id col: {e}")))?
                    as u64,
            );
            let guardrails_val: serde_json::Value = club_row
                .try_get("guardrails_json")
                .map_err(|e| ClubError::InvalidOperation(format!("guardrails col: {e}")))?;
            let guardrails: ClubGuardrails =
                serde_json::from_value::<ClubGuardrailsDto>(guardrails_val)
                    .map_err(|e| ClubError::InvalidOperation(format!("decode guardrails: {e}")))?
                    .into();

            let (membership, perms) = self.fetch_membership(club_id, actor).await?;
            check_floor_permission(
                &membership,
                perms.as_ref(),
                FloorPermission::LaunchOrCloseTable,
            )?;

            guardrails.validate_table_config(template_or_cfg)?;

            let active_count: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM billing_tables
                 WHERE club_id = $1 AND status IN ('PendingFirstHand', 'Active')",
            )
            .bind(club_id.0.to_string())
            .fetch_one(&self.pool)
            .await
            .unwrap_or(0);

            if active_count >= self.max_concurrent_tables {
                return Err(ClubError::ConcurrentTableLimitReached {
                    limit: self.max_concurrent_tables as usize,
                });
            }

            Ok(ClubLaunchPermit {
                club_id,
                launched_by: actor,
                funding_owner_id: owner_id,
                manager_daily_credit_cap: if membership.role == ClubRole::Manager {
                    perms.as_ref().and_then(|p| p.daily_credit_spend_cap)
                } else {
                    None
                },
                manager_per_table_credit_cap: if membership.role == ClubRole::Manager {
                    perms.as_ref().and_then(|p| p.per_table_credit_cap)
                } else {
                    None
                },
                validated_config: template_or_cfg.clone(),
            })
        })
    }

    fn verify_table_join_eligible<'a>(
        &'a self,
        club_id: ClubId,
        user_id: UserId,
    ) -> BoxFuture<'a, Result<ClubMemberProfile, ClubError>> {
        Box::pin(async move {
            self.auth
                .require_gameplay_eligible(user_id)
                .await
                .map_err(ClubError::Auth)?;
            let (membership, _) = self.fetch_membership(club_id, user_id).await?;
            if membership.status == MembershipStatus::Banned {
                return Err(ClubError::MemberBanned(user_id));
            }
            if membership.status != MembershipStatus::Active {
                return Err(ClubError::NotAMember(user_id));
            }
            Ok(membership.to_profile(false))
        })
    }

    fn authorize_floor_action<'a>(
        &'a self,
        club_id: ClubId,
        actor: UserId,
        action: FloorPermission,
    ) -> BoxFuture<'a, Result<(), ClubError>> {
        Box::pin(async move {
            let (membership, perms) = self.fetch_membership(club_id, actor).await?;
            check_floor_permission(&membership, perms.as_ref(), action)
        })
    }
}
