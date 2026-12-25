//! PostgreSQL implementation of [`poker_clubs::ClubPort`].

use std::collections::HashMap;
use std::sync::Arc;

use poker_auth::{AuthPort, BoxFuture, Clock, ClubId, SystemClock, Timestamp, UserId};
use poker_clubs::{
    check_floor_permission, generate_club_code, normalize_club_code, ClubError, ClubGuardrails,
    ClubLaunchPermit, ClubMemberProfile, ClubMembership, ClubPort, ClubRole, FloorPermission,
    ManagerPermissions, MembershipStatus,
};
use poker_core::TableConfig;
use sqlx::{PgPool, Row};

use crate::codec::{ClubGuardrailsDto, ManagerPermissionsDto};

/// Summary of a club membership returned by [`PgClubRepo::list_user_clubs`] and join flows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserClubSummary {
    /// Club identifier.
    pub club_id: ClubId,
    /// Club display name.
    pub name: String,
    /// Club owner's user ID.
    pub owner_id: UserId,
    /// User's role in the club (`"Owner"`, `"Manager"`, or `"Member"`).
    pub role: String,
    /// User's club nickname.
    pub nickname: String,
    /// Membership status (`"Active"` or `"Pending"`).
    pub status: String,
    /// Whether any active member (not just Owner/Managers) may host tables in this club.
    pub allow_members_to_host: bool,
    /// Whether all active members may view the Club Ledger & table breakdowns.
    pub show_ledger_to_all: bool,
}

/// Club-level settings editable by the club Owner and readable by active members.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClubSettingsView {
    /// Club identifier.
    pub club_id: ClubId,
    /// Display name of the club.
    pub name: String,
    /// Whether any active member may host tables (using their own credits).
    pub allow_members_to_host: bool,
    /// Whether all active members may view the Club Ledger & table breakdowns.
    pub show_ledger_to_all: bool,
    /// Whether all active members may view the Club Members roster.
    pub show_members_to_all: bool,
    /// Whether join requests are automatically approved as Active members.
    pub auto_approve_join_requests: bool,
    /// Whether UTG / Mississippi straddles are permitted at club tables.
    pub allow_straddles: bool,
    /// Whether Run It Twice is permitted at club tables.
    pub allow_run_it_twice: bool,
    /// Whether Rabbit Hunting is permitted at club tables.
    pub allow_rabbit_hunt: bool,
    /// Whether Bomb Pots are permitted at club tables.
    pub allow_bomb_pots: bool,
    /// Default Club Pool rate in basis points (`0..=1000`, `0` = off).
    pub default_club_pool_bps: u16,
    /// Default Club Pool cap per hand in virtual play chips.
    pub default_club_pool_cap_chips: u64,
    /// Default Club Pool no-flop-no-drop setting.
    pub default_club_pool_no_flop_no_drop: bool,
    /// Whether opponent HUD & opponent scouting stats are permitted in this club.
    pub allow_opponent_hud: bool,
}

/// Patch payload for [`PgClubRepo::update_club_settings`].
#[derive(Debug, Clone, Default)]
pub struct UpdateClubSettingsPatch {
    /// Optional updated display name (1..=64 trimmed characters).
    pub name: Option<String>,
    /// Optional update for allowing any active member to host tables.
    pub allow_members_to_host: Option<bool>,
    /// Optional update for showing the club ledger to all active members.
    pub show_ledger_to_all: Option<bool>,
    /// Optional update for showing the club members roster to all active members.
    pub show_members_to_all: Option<bool>,
    /// Optional update for auto-approving join requests.
    pub auto_approve_join_requests: Option<bool>,
    /// Optional update for allowing straddles at club tables.
    pub allow_straddles: Option<bool>,
    /// Optional update for allowing Run It Twice at club tables.
    pub allow_run_it_twice: Option<bool>,
    /// Optional update for allowing Rabbit Hunting at club tables.
    pub allow_rabbit_hunt: Option<bool>,
    /// Optional update for allowing Bomb Pots at club tables.
    pub allow_bomb_pots: Option<bool>,
    /// Optional update for default Club Pool rate in basis points (`0..=1000`).
    pub default_club_pool_bps: Option<u16>,
    /// Optional update for default Club Pool cap per hand in virtual play chips.
    pub default_club_pool_cap_chips: Option<u64>,
    /// Optional update for default Club Pool no-flop-no-drop setting.
    pub default_club_pool_no_flop_no_drop: Option<bool>,
    /// Optional update for permitting opponent HUD & scouting stats in this club.
    pub allow_opponent_hud: Option<bool>,
}

/// Member or pending applicant entry returned by [`PgClubRepo::list_club_members`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClubMemberEntry {
    /// Member user ID.
    pub user_id: UserId,
    /// Club nickname.
    pub nickname: String,
    /// Role (`"Owner"`, `"Manager"`, or `"Member"`).
    pub role: String,
    /// Status (`"Active"` or `"Pending"`).
    pub status: String,
    /// Unix timestamp in seconds when the member joined or requested to join.
    pub joined_at_secs: u64,
    /// Whether this member's club nickname is locked against self-changes.
    pub nickname_locked: bool,
}

/// Result returned after updating a member's club-level nickname.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdatedClubNickname {
    /// Club identifier.
    pub club_id: ClubId,
    /// Target member user ID.
    pub user_id: UserId,
    /// Persisted canonical club nickname.
    pub nickname: String,
    /// Whether the member's club nickname is locked against self-changes.
    pub nickname_locked: bool,
}

/// Typed error returned by [`PgClubRepo::update_club_nickname`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateClubNicknameError {
    /// Nickname failed length, control-char, or moderation checks.
    InvalidNickname(String),
    /// Nickname matched a reserved staff/brand/system name.
    NicknameReserved {
        /// Human-readable rejection reason.
        reason: String,
        /// Available alternative suggestions.
        suggestions: Vec<String>,
    },
    /// Nickname collides canonically within the club or with another user's global display name.
    NicknameTaken {
        /// Available alternative suggestions.
        suggestions: Vec<String>,
    },
    /// Member tried to self-rename while club nickname lock is enabled.
    NicknameLocked,
    /// Underlying RBAC, membership, or database error.
    Club(ClubError),
}

/// Active invite link / 8-character club code summary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClubInviteSummary {
    /// Invite record identifier.
    pub invite_id: u64,
    /// Target club identifier.
    pub club_id: ClubId,
    /// 8-character uppercase invite code.
    pub club_code: String,
    /// Number of redemptions recorded.
    pub uses_count: u32,
    /// Whether revoked.
    pub revoked: bool,
    /// Creation timestamp in seconds.
    pub created_at_secs: u64,
}

/// Public preview metadata for an invite code landing page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClubInvitePreview {
    /// Target club identifier.
    pub club_id: ClubId,
    /// Club display name.
    pub club_name: String,
    /// Normalized 8-character invite code.
    pub club_code: String,
}

/// Public club recruitment summary used to enrich guest tournament lobby & landing pages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClubPublicRecruitmentInfo {
    /// Club identifier.
    pub club_id: u64,
    /// Club display name.
    pub club_name: String,
    /// Count of active club members (social proof).
    pub active_member_count: u32,
    /// Whether join requests are automatically approved.
    pub auto_approve_join_requests: bool,
    /// Viewer's membership status: `"active" | "pending" | "banned" | "none"`.
    pub viewer_status: String,
}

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

    /// Create a new invite-only Club with `owner_id` as `Owner` and an initial Active ledger period.
    pub async fn create_club(
        &self,
        club_id: ClubId,
        owner_id: UserId,
        name: &str,
        owner_nickname: &str,
        now_secs: Timestamp,
        initial_settings: Option<UpdateClubSettingsPatch>,
    ) -> Result<(), ClubError> {
        if club_id.0 == 0 || club_id.0 > i64::MAX as u64 {
            return Err(ClubError::InvalidOperation(
                "club_id must be between 1 and i64::MAX".to_owned(),
            ));
        }
        let trimmed_name = name.trim();
        if trimmed_name.is_empty() || trimmed_name.len() > 64 {
            return Err(ClubError::InvalidOperation(
                "club name must be 1..=64 characters".to_owned(),
            ));
        }
        if owner_nickname.chars().any(char::is_control) {
            return Err(ClubError::InvalidOperation(
                "owner_nickname contains invalid control characters".to_owned(),
            ));
        }
        let trimmed_nick = poker_auth::normalize_player_name(owner_nickname).ok_or_else(|| {
            ClubError::InvalidOperation(format!(
                "owner_nickname must be {}..={} letters or numbers",
                poker_auth::MIN_PLAYER_NAME_LEN,
                poker_auth::MAX_PLAYER_NAME_LEN
            ))
        })?;
        if !(poker_auth::MIN_PLAYER_NAME_LEN..=poker_auth::MAX_PLAYER_NAME_LEN)
            .contains(&trimmed_nick.chars().count())
        {
            return Err(ClubError::InvalidOperation(format!(
                "owner_nickname must be {}..={} letters or numbers",
                poker_auth::MIN_PLAYER_NAME_LEN,
                poker_auth::MAX_PLAYER_NAME_LEN
            )));
        }
        // Reserved/colliding nicknames fall back cleanly inside `resolve_unique_club_nickname`.

        let mut guardrails = ClubGuardrails::default();
        if let Some(patch) = initial_settings {
            apply_settings_patch(&mut guardrails, &patch);
        }
        let guardrails_val = serde_json::to_value(ClubGuardrailsDto::from(&guardrails))
            .map_err(|e| ClubError::InvalidOperation(format!("serialize guardrails: {e}")))?;

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| ClubError::InvalidOperation(format!("pg begin: {e}")))?;

        // Serialize global display_name and club_nickname checks across concurrent writes.
        sqlx::query("SELECT pg_advisory_xact_lock(1112231244)")
            .execute(&mut *tx)
            .await
            .map_err(|e| ClubError::InvalidOperation(format!("pg lock create club: {e}")))?;

        let resolved_owner_nick: String =
            sqlx::query_scalar("SELECT resolve_unique_club_nickname($1, $2, $3)")
                .bind(club_id.0 as i64)
                .bind(owner_id.0 as i64)
                .bind(&trimmed_nick)
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| {
                    ClubError::InvalidOperation(format!("pg resolve owner nickname: {e}"))
                })?;

        sqlx::query(
            "INSERT INTO clubs (club_id, name, owner_id, nickname_lock_enabled, guardrails_json, created_at_secs)
             VALUES ($1, $2, $3, FALSE, $4, $5)",
        )
        .bind(club_id.0 as i64)
        .bind(trimmed_name)
        .bind(owner_id.0 as i64)
        .bind(guardrails_val)
        .bind(now_secs.as_secs() as i64)
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            if let sqlx::Error::Database(db_err) = &e {
                if db_err.code().as_deref() == Some("23505") {
                    return ClubError::InvalidOperation(format!(
                        "conflict: club_id {} already exists",
                        club_id.0
                    ));
                }
            }
            ClubError::InvalidOperation(format!("pg insert club: {e}"))
        })?;

        sqlx::query(
            "INSERT INTO club_memberships
             (club_id, user_id, role, club_nickname, nickname_locked, status, joined_at_secs)
             VALUES ($1, $2, 'Owner', $3, FALSE, 'Active', $4)",
        )
        .bind(club_id.0 as i64)
        .bind(owner_id.0 as i64)
        .bind(&resolved_owner_nick)
        .bind(now_secs.as_secs() as i64)
        .execute(&mut *tx)
        .await
        .map_err(|e| ClubError::InvalidOperation(format!("pg insert owner membership: {e}")))?;

        let opened_at_ms = (now_secs.as_secs() as i64).saturating_mul(1_000);
        sqlx::query(
            "INSERT INTO ledger_periods (period_id, club_id, status, opened_at_ms)
             VALUES (1, $1, 'Active', $2)
             ON CONFLICT DO NOTHING",
        )
        .bind(club_id.0 as i64)
        .bind(opened_at_ms)
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            ClubError::InvalidOperation(format!("pg insert initial ledger period: {e}"))
        })?;

        tx.commit()
            .await
            .map_err(|e| ClubError::InvalidOperation(format!("pg commit: {e}")))?;
        Ok(())
    }

    /// List all clubs where `user_id` holds an `Active` or `Pending` membership.
    pub async fn list_user_clubs(
        &self,
        user_id: UserId,
    ) -> Result<Vec<UserClubSummary>, ClubError> {
        let rows = sqlx::query(
            "SELECT c.club_id, c.name, c.owner_id, c.guardrails_json, m.role,
                    COALESCE(NULLIF(TRIM(u.display_name), ''), m.club_nickname) AS club_nickname,
                    m.status
             FROM club_memberships m
             INNER JOIN clubs c ON c.club_id = m.club_id
             LEFT JOIN users u ON u.user_id = m.user_id
             WHERE m.user_id = $1 AND m.status IN ('Active', 'Pending')
             ORDER BY CASE WHEN m.status = 'Active' THEN 0 ELSE 1 END, c.club_id ASC",
        )
        .bind(user_id.0 as i64)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| ClubError::InvalidOperation(format!("pg list user clubs: {e}")))?;

        let mut clubs = Vec::with_capacity(rows.len());
        for row in rows {
            let cid = row
                .try_get::<i64, _>("club_id")
                .map_err(|e| ClubError::InvalidOperation(format!("club_id col: {e}")))?
                as u64;
            let name: String = row
                .try_get("name")
                .map_err(|e| ClubError::InvalidOperation(format!("name col: {e}")))?;
            let owner_id = row
                .try_get::<i64, _>("owner_id")
                .map_err(|e| ClubError::InvalidOperation(format!("owner_id col: {e}")))?
                as u64;
            let role: String = row
                .try_get("role")
                .map_err(|e| ClubError::InvalidOperation(format!("role col: {e}")))?;
            let nickname: String = row
                .try_get("club_nickname")
                .map_err(|e| ClubError::InvalidOperation(format!("club_nickname col: {e}")))?;
            let status: String = row
                .try_get("status")
                .map_err(|e| ClubError::InvalidOperation(format!("status col: {e}")))?;
            let guardrails: ClubGuardrails = row
                .try_get::<serde_json::Value, _>("guardrails_json")
                .ok()
                .and_then(|v| serde_json::from_value::<ClubGuardrailsDto>(v).ok())
                .map(Into::into)
                .unwrap_or_default();
            clubs.push(UserClubSummary {
                club_id: ClubId(cid),
                name,
                owner_id: UserId(owner_id),
                role,
                nickname,
                status,
                allow_members_to_host: guardrails.allow_members_to_host,
                show_ledger_to_all: guardrails.show_ledger_to_all,
            });
        }
        Ok(clubs)
    }

    /// Request to join an existing club by `club_id`.
    ///
    /// Creates a `Pending` membership awaiting Owner/Manager approval (preserving existing `Active`
    /// memberships and rejecting `Banned` users).
    pub async fn join_club(
        &self,
        club_id: ClubId,
        user_id: UserId,
        nickname: Option<&str>,
        now_secs: Timestamp,
    ) -> Result<UserClubSummary, ClubError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| ClubError::InvalidOperation(format!("pg begin: {e}")))?;

        let summary = Self::join_club_tx(&mut tx, club_id, user_id, nickname, now_secs).await?;

        tx.commit()
            .await
            .map_err(|e| ClubError::InvalidOperation(format!("pg commit: {e}")))?;

        Ok(summary)
    }

    async fn join_club_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        club_id: ClubId,
        user_id: UserId,
        nickname: Option<&str>,
        now_secs: Timestamp,
    ) -> Result<UserClubSummary, ClubError> {
        if club_id.0 == 0 || club_id.0 > i64::MAX as u64 {
            return Err(ClubError::ClubNotFound(club_id));
        }

        let requested_nick = match nickname {
            Some(raw) => {
                let t = raw.trim();
                if t.is_empty() {
                    None
                } else {
                    Some(poker_auth::normalize_player_name(t).ok_or_else(|| {
                        ClubError::InvalidOperation(
                            "nickname must contain letters or numbers".to_owned(),
                        )
                    })?)
                }
            }
            None => None,
        };

        let club_row =
            sqlx::query("SELECT name, owner_id, guardrails_json FROM clubs WHERE club_id = $1 FOR UPDATE")
                .bind(club_id.0 as i64)
                .fetch_optional(&mut **tx)
                .await
                .map_err(|e| ClubError::InvalidOperation(format!("pg fetch club: {e}")))?
                .ok_or(ClubError::ClubNotFound(club_id))?;

        let club_name: String = club_row
            .try_get("name")
            .map_err(|e| ClubError::InvalidOperation(format!("name col: {e}")))?;
        let owner_id = UserId(
            club_row
                .try_get::<i64, _>("owner_id")
                .map_err(|e| ClubError::InvalidOperation(format!("owner_id col: {e}")))?
                as u64,
        );
        let guardrails: ClubGuardrails = club_row
            .try_get::<serde_json::Value, _>("guardrails_json")
            .ok()
            .and_then(|v| serde_json::from_value::<ClubGuardrailsDto>(v).ok())
            .map(Into::into)
            .unwrap_or_default();

        let existing = sqlx::query(
            "SELECT role, club_nickname, status
             FROM club_memberships
             WHERE club_id = $1 AND user_id = $2
             FOR UPDATE",
        )
        .bind(club_id.0 as i64)
        .bind(user_id.0 as i64)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|e| ClubError::InvalidOperation(format!("pg fetch membership: {e}")))?;

        if let Some(row) = existing {
            let role: String = row
                .try_get("role")
                .map_err(|e| ClubError::InvalidOperation(format!("role col: {e}")))?;
            let existing_nick: String = row
                .try_get("club_nickname")
                .map_err(|e| ClubError::InvalidOperation(format!("nick col: {e}")))?;
            let status: String = row
                .try_get("status")
                .map_err(|e| ClubError::InvalidOperation(format!("status col: {e}")))?;

            if status == "Banned" {
                return Err(ClubError::MemberBanned(user_id));
            }
            if status == "Active" {
                return Ok(UserClubSummary {
                    club_id,
                    name: club_name,
                    owner_id,
                    role,
                    nickname: existing_nick,
                    status: "Active".to_owned(),
                    allow_members_to_host: guardrails.allow_members_to_host,
                    show_ledger_to_all: guardrails.show_ledger_to_all,
                });
            }

            let candidate_nick = requested_nick.unwrap_or(existing_nick);
            let resolved_nick: String =
                sqlx::query_scalar("SELECT resolve_unique_club_nickname($1, $2, $3)")
                    .bind(club_id.0 as i64)
                    .bind(user_id.0 as i64)
                    .bind(&candidate_nick)
                    .fetch_one(&mut **tx)
                    .await
                    .map_err(|e| {
                        ClubError::InvalidOperation(format!("pg resolve unique nickname: {e}"))
                    })?;
            let next_status = if guardrails.auto_approve_join_requests {
                "Active"
            } else {
                "Pending"
            };
            sqlx::query(
                "UPDATE club_memberships
                 SET club_nickname = $3, status = $4
                 WHERE club_id = $1 AND user_id = $2",
            )
            .bind(club_id.0 as i64)
            .bind(user_id.0 as i64)
            .bind(&resolved_nick)
            .bind(next_status)
            .execute(&mut **tx)
            .await
            .map_err(|e| {
                ClubError::InvalidOperation(format!("pg update pending membership: {e}"))
            })?;

            return Ok(UserClubSummary {
                club_id,
                name: club_name,
                owner_id,
                role,
                nickname: resolved_nick,
                status: next_status.to_owned(),
                allow_members_to_host: guardrails.allow_members_to_host,
                show_ledger_to_all: guardrails.show_ledger_to_all,
            });
        }

        let candidate_nick = match requested_nick {
            Some(n) => n,
            None => {
                let db_name: Option<String> =
                    sqlx::query_scalar("SELECT display_name FROM users WHERE user_id = $1")
                        .bind(user_id.0 as i64)
                        .fetch_optional(&mut **tx)
                        .await
                        .map_err(|e| {
                            ClubError::InvalidOperation(format!("pg fetch user display_name: {e}"))
                        })?;
                db_name
                    .as_deref()
                    .and_then(poker_auth::normalize_player_name)
                    .unwrap_or_else(|| {
                        poker_auth::random_poker_alias(user_id.0 ^ now_secs.as_secs())
                    })
            }
        };
        let resolved_nick: String =
            sqlx::query_scalar("SELECT resolve_unique_club_nickname($1, $2, $3)")
                .bind(club_id.0 as i64)
                .bind(user_id.0 as i64)
                .bind(&candidate_nick)
                .fetch_one(&mut **tx)
                .await
                .map_err(|e| {
                    ClubError::InvalidOperation(format!("pg resolve unique nickname: {e}"))
                })?;

        let initial_status = if guardrails.auto_approve_join_requests {
            "Active"
        } else {
            "Pending"
        };
        sqlx::query(
            "INSERT INTO club_memberships
             (club_id, user_id, role, club_nickname, nickname_locked, status, joined_at_secs)
             VALUES ($1, $2, 'Member', $3, FALSE, $5, $4)",
        )
        .bind(club_id.0 as i64)
        .bind(user_id.0 as i64)
        .bind(&resolved_nick)
        .bind(now_secs.as_secs() as i64)
        .bind(initial_status)
        .execute(&mut **tx)
        .await
        .map_err(|e| ClubError::InvalidOperation(format!("pg insert membership: {e}")))?;

        Ok(UserClubSummary {
            club_id,
            name: club_name,
            owner_id,
            role: "Member".to_owned(),
            nickname: resolved_nick,
            status: initial_status.to_owned(),
            allow_members_to_host: guardrails.allow_members_to_host,
            show_ledger_to_all: guardrails.show_ledger_to_all,
        })
    }

    /// Ensure a user responding `"in"` or `"maybe"` to a shareable scheduled game link has a
    /// club membership row respecting `guardrails.auto_approve_join_requests`.
    ///
    /// Returns `(summary, newly_joined_active, newly_queued_pending)`.
    /// Banned members are always rejected with [`ClubError::MemberBanned`].
    pub async fn ensure_member_for_schedule(
        &self,
        club_id: ClubId,
        user_id: UserId,
        requested_nick: Option<&str>,
        now_secs: Timestamp,
    ) -> Result<(UserClubSummary, bool, bool), ClubError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| ClubError::InvalidOperation(format!("pg begin: {e}")))?;

        let club_row =
            sqlx::query("SELECT name, owner_id, guardrails_json FROM clubs WHERE club_id = $1 FOR UPDATE")
                .bind(club_id.0 as i64)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| ClubError::InvalidOperation(format!("pg fetch club: {e}")))?
                .ok_or(ClubError::ClubNotFound(club_id))?;
        let club_name: String = club_row
            .try_get("name")
            .map_err(|e| ClubError::InvalidOperation(format!("name col: {e}")))?;
        let owner_id = UserId(
            club_row
                .try_get::<i64, _>("owner_id")
                .map_err(|e| ClubError::InvalidOperation(format!("owner_id col: {e}")))?
                as u64,
        );
        let guardrails: ClubGuardrails = club_row
            .try_get::<serde_json::Value, _>("guardrails_json")
            .ok()
            .and_then(|v| serde_json::from_value::<ClubGuardrailsDto>(v).ok())
            .map(Into::into)
            .unwrap_or_default();

        let existing = sqlx::query(
            "SELECT role, club_nickname, status
             FROM club_memberships
             WHERE club_id = $1 AND user_id = $2
             FOR UPDATE",
        )
        .bind(club_id.0 as i64)
        .bind(user_id.0 as i64)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| ClubError::InvalidOperation(format!("pg fetch membership: {e}")))?;

        if let Some(row) = existing {
            let role: String = row
                .try_get("role")
                .map_err(|e| ClubError::InvalidOperation(format!("role col: {e}")))?;
            let existing_nick: String = row
                .try_get("club_nickname")
                .map_err(|e| ClubError::InvalidOperation(format!("nick col: {e}")))?;
            let status: String = row
                .try_get("status")
                .map_err(|e| ClubError::InvalidOperation(format!("status col: {e}")))?;
            if status == "Banned" {
                return Err(ClubError::MemberBanned(user_id));
            }
            if status == "Active" {
                tx.commit()
                    .await
                    .map_err(|e| ClubError::InvalidOperation(format!("pg commit: {e}")))?;
                return Ok((
                    UserClubSummary {
                        club_id,
                        name: club_name,
                        owner_id,
                        role,
                        nickname: existing_nick,
                        status: "Active".to_owned(),
                        allow_members_to_host: guardrails.allow_members_to_host,
                        show_ledger_to_all: guardrails.show_ledger_to_all,
                    },
                    false,
                    false,
                ));
            }
            if guardrails.auto_approve_join_requests {
                sqlx::query(
                    "UPDATE club_memberships SET status = 'Active' WHERE club_id = $1 AND user_id = $2",
                )
                .bind(club_id.0 as i64)
                .bind(user_id.0 as i64)
                .execute(&mut *tx)
                .await
                .map_err(|e| ClubError::InvalidOperation(format!("pg promote member: {e}")))?;
                tx.commit()
                    .await
                    .map_err(|e| ClubError::InvalidOperation(format!("pg commit: {e}")))?;
                return Ok((
                    UserClubSummary {
                        club_id,
                        name: club_name,
                        owner_id,
                        role,
                        nickname: existing_nick,
                        status: "Active".to_owned(),
                        allow_members_to_host: guardrails.allow_members_to_host,
                        show_ledger_to_all: guardrails.show_ledger_to_all,
                    },
                    true,
                    false,
                ));
            }
            tx.commit()
                .await
                .map_err(|e| ClubError::InvalidOperation(format!("pg commit: {e}")))?;
            return Ok((
                UserClubSummary {
                    club_id,
                    name: club_name,
                    owner_id,
                    role,
                    nickname: existing_nick,
                    status: "Pending".to_owned(),
                    allow_members_to_host: guardrails.allow_members_to_host,
                    show_ledger_to_all: guardrails.show_ledger_to_all,
                },
                false,
                false,
            ));
        }

        let cleaned_req = requested_nick
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let candidate_nick = match cleaned_req {
            Some(n) => n,
            None => {
                let db_name: Option<String> =
                    sqlx::query_scalar("SELECT display_name FROM users WHERE user_id = $1")
                        .bind(user_id.0 as i64)
                        .fetch_optional(&mut *tx)
                        .await
                        .map_err(|e| {
                            ClubError::InvalidOperation(format!("pg fetch user display_name: {e}"))
                        })?;
                db_name
                    .as_deref()
                    .and_then(poker_auth::normalize_player_name)
                    .unwrap_or_else(|| {
                        poker_auth::random_poker_alias(user_id.0 ^ now_secs.as_secs())
                    })
            }
        };
        let resolved_nick: String =
            sqlx::query_scalar("SELECT resolve_unique_club_nickname($1, $2, $3)")
                .bind(club_id.0 as i64)
                .bind(user_id.0 as i64)
                .bind(&candidate_nick)
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| {
                    ClubError::InvalidOperation(format!("pg resolve unique nickname: {e}"))
                })?;

        let (initial_status, newly_active, newly_pending) =
            if guardrails.auto_approve_join_requests {
                ("Active", true, false)
            } else {
                ("Pending", false, true)
            };
        sqlx::query(
            "INSERT INTO club_memberships
             (club_id, user_id, role, club_nickname, nickname_locked, status, joined_at_secs)
             VALUES ($1, $2, 'Member', $3, FALSE, $5, $4)",
        )
        .bind(club_id.0 as i64)
        .bind(user_id.0 as i64)
        .bind(&resolved_nick)
        .bind(now_secs.as_secs() as i64)
        .bind(initial_status)
        .execute(&mut *tx)
        .await
        .map_err(|e| ClubError::InvalidOperation(format!("pg insert schedule member: {e}")))?;

        tx.commit()
            .await
            .map_err(|e| ClubError::InvalidOperation(format!("pg commit: {e}")))?;

        Ok((
            UserClubSummary {
                club_id,
                name: club_name,
                owner_id,
                role: "Member".to_owned(),
                nickname: resolved_nick,
                status: initial_status.to_owned(),
                allow_members_to_host: guardrails.allow_members_to_host,
                show_ledger_to_all: guardrails.show_ledger_to_all,
            },
            newly_active,
            newly_pending,
        ))
    }

    /// Leave a club voluntarily (any non-owner member or manager).
    pub async fn leave_club(&self, club_id: ClubId, user_id: UserId) -> Result<(), ClubError> {
        let (membership, _) = self.fetch_membership(club_id, user_id).await?;
        if membership.role == ClubRole::Owner {
            return Err(ClubError::InvalidOperation(
                "club owners cannot leave their own club; delete the club instead".to_owned(),
            ));
        }
        sqlx::query("DELETE FROM club_memberships WHERE club_id = $1 AND user_id = $2")
            .bind(club_id.0 as i64)
            .bind(user_id.0 as i64)
            .execute(&self.pool)
            .await
            .map_err(|e| ClubError::InvalidOperation(format!("pg leave club: {e}")))?;
        Ok(())
    }

    /// Fetch club-level settings (readable by any active member).
    pub async fn get_club_settings(
        &self,
        club_id: ClubId,
        actor_id: UserId,
    ) -> Result<ClubSettingsView, ClubError> {
        let (membership, _) = self.fetch_membership(club_id, actor_id).await?;
        if membership.status != MembershipStatus::Active {
            return Err(ClubError::Unauthorized(
                "only active club members can view club settings".to_owned(),
            ));
        }
        let row = sqlx::query("SELECT name, guardrails_json FROM clubs WHERE club_id = $1")
            .bind(club_id.0 as i64)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| ClubError::InvalidOperation(format!("pg fetch club settings: {e}")))?
            .ok_or(ClubError::ClubNotFound(club_id))?;
        let club_name: String = row
            .try_get("name")
            .map_err(|e| ClubError::InvalidOperation(format!("name col: {e}")))?;
        let guardrails_val: serde_json::Value = row
            .try_get("guardrails_json")
            .map_err(|e| ClubError::InvalidOperation(format!("guardrails col: {e}")))?;
        let guardrails: ClubGuardrails =
            serde_json::from_value::<ClubGuardrailsDto>(guardrails_val)
                .map_err(|e| ClubError::InvalidOperation(format!("decode guardrails: {e}")))?
                .into();
        Ok(ClubSettingsView {
            club_id,
            name: club_name,
            allow_members_to_host: guardrails.allow_members_to_host,
            show_ledger_to_all: guardrails.show_ledger_to_all,
            show_members_to_all: guardrails.show_members_to_all,
            auto_approve_join_requests: guardrails.auto_approve_join_requests,
            allow_straddles: guardrails.allow_straddles,
            allow_run_it_twice: guardrails.allow_run_it_twice,
            allow_rabbit_hunt: guardrails.allow_rabbit_hunt,
            allow_bomb_pots: guardrails.allow_bomb_pots,
            default_club_pool_bps: guardrails.default_club_pool_bps,
            default_club_pool_cap_chips: guardrails.default_club_pool_cap_chips,
            default_club_pool_no_flop_no_drop: guardrails.default_club_pool_no_flop_no_drop,
            allow_opponent_hud: guardrails.allow_opponent_hud,
        })
    }

    /// Update club-level settings (Owner only).
    pub async fn update_club_settings(
        &self,
        club_id: ClubId,
        actor_id: UserId,
        patch: UpdateClubSettingsPatch,
    ) -> Result<ClubSettingsView, ClubError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| ClubError::InvalidOperation(format!("pg begin: {e}")))?;
        let row = sqlx::query(
            "SELECT owner_id, name, guardrails_json FROM clubs WHERE club_id = $1 FOR UPDATE",
        )
        .bind(club_id.0 as i64)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| ClubError::InvalidOperation(format!("pg fetch club: {e}")))?
        .ok_or(ClubError::ClubNotFound(club_id))?;
        let owner_id = UserId(
            row.try_get::<i64, _>("owner_id")
                .map_err(|e| ClubError::InvalidOperation(format!("owner_id col: {e}")))?
                as u64,
        );
        if owner_id != actor_id {
            return Err(ClubError::Unauthorized(
                "only the club owner can update club settings".to_owned(),
            ));
        }
        let current_name: String = row
            .try_get("name")
            .map_err(|e| ClubError::InvalidOperation(format!("name col: {e}")))?;
        let next_name = match patch.name.as_deref() {
            Some(raw) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() || trimmed.len() > 64 {
                    return Err(ClubError::InvalidOperation(
                        "club name must be 1..=64 characters".to_owned(),
                    ));
                }
                trimmed.to_owned()
            }
            None => current_name,
        };
        let guardrails_val: serde_json::Value = row
            .try_get("guardrails_json")
            .map_err(|e| ClubError::InvalidOperation(format!("guardrails col: {e}")))?;
        let mut guardrails: ClubGuardrails =
            serde_json::from_value::<ClubGuardrailsDto>(guardrails_val)
                .map_err(|e| ClubError::InvalidOperation(format!("decode guardrails: {e}")))?
                .into();

        apply_settings_patch(&mut guardrails, &patch);
        guardrails.validate_self()?;

        let updated_val = serde_json::to_value(ClubGuardrailsDto::from(&guardrails))
            .map_err(|e| ClubError::InvalidOperation(format!("serialize guardrails: {e}")))?;
        sqlx::query("UPDATE clubs SET name = $2, guardrails_json = $3 WHERE club_id = $1")
            .bind(club_id.0 as i64)
            .bind(&next_name)
            .bind(updated_val)
            .execute(&mut *tx)
            .await
            .map_err(|e| ClubError::InvalidOperation(format!("pg update club settings: {e}")))?;
        tx.commit()
            .await
            .map_err(|e| ClubError::InvalidOperation(format!("pg commit: {e}")))?;

        Ok(ClubSettingsView {
            club_id,
            name: next_name,
            allow_members_to_host: guardrails.allow_members_to_host,
            show_ledger_to_all: guardrails.show_ledger_to_all,
            show_members_to_all: guardrails.show_members_to_all,
            auto_approve_join_requests: guardrails.auto_approve_join_requests,
            allow_straddles: guardrails.allow_straddles,
            allow_run_it_twice: guardrails.allow_run_it_twice,
            allow_rabbit_hunt: guardrails.allow_rabbit_hunt,
            allow_bomb_pots: guardrails.allow_bomb_pots,
            default_club_pool_bps: guardrails.default_club_pool_bps,
            default_club_pool_cap_chips: guardrails.default_club_pool_cap_chips,
            default_club_pool_no_flop_no_drop: guardrails.default_club_pool_no_flop_no_drop,
            allow_opponent_hud: guardrails.allow_opponent_hud,
        })
    }

    /// Return `true` iff `actor_id` is an Active `Owner` or `Manager` of `club_id`.
    pub async fn is_club_owner_or_manager(&self, club_id: ClubId, actor_id: UserId) -> bool {
        match self.fetch_membership(club_id, actor_id).await {
            Ok((membership, _)) => {
                membership.status == MembershipStatus::Active
                    && matches!(membership.role, ClubRole::Owner | ClubRole::Manager)
            }
            Err(_) => false,
        }
    }

    /// Return `true` iff `actor_id` is an Active member (`Owner`, `Manager`, or `Member`) of `club_id`.
    pub async fn is_active_member(&self, club_id: ClubId, actor_id: UserId) -> bool {
        match self.fetch_membership(club_id, actor_id).await {
            Ok((membership, _)) => membership.status == MembershipStatus::Active,
            Err(_) => false,
        }
    }

    /// Check whether `actor_id` is authorized to view the full Club Ledger
    /// (Owner/Manager with `ViewFullLedger`, OR any Active member when `show_ledger_to_all` is enabled).
    pub async fn authorize_view_club_ledger(
        &self,
        club_id: ClubId,
        actor_id: UserId,
    ) -> Result<(), ClubError> {
        let (membership, perms) = self.fetch_membership(club_id, actor_id).await?;
        if membership.status != MembershipStatus::Active {
            return Err(ClubError::Unauthorized(
                "only active club members can view the club ledger".to_owned(),
            ));
        }
        if check_floor_permission(&membership, perms.as_ref(), FloorPermission::ViewFullLedger)
            .is_ok()
        {
            return Ok(());
        }
        let guardrails_val: serde_json::Value =
            sqlx::query_scalar("SELECT guardrails_json FROM clubs WHERE club_id = $1")
                .bind(club_id.0 as i64)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| ClubError::InvalidOperation(format!("pg fetch club settings: {e}")))?
                .ok_or(ClubError::ClubNotFound(club_id))?;
        let guardrails: ClubGuardrails =
            serde_json::from_value::<ClubGuardrailsDto>(guardrails_val)
                .map_err(|e| ClubError::InvalidOperation(format!("decode guardrails: {e}")))?
                .into();
        if guardrails.show_ledger_to_all {
            Ok(())
        } else {
            Err(ClubError::Unauthorized(
                "club ledger is restricted to the owner and managers".to_owned(),
            ))
        }
    }

    /// Permanently delete a club (Owner only). Cascades memberships, invites, templates, and ledger rows.
    pub async fn delete_club(&self, club_id: ClubId, actor_id: UserId) -> Result<(), ClubError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| ClubError::InvalidOperation(format!("pg begin: {e}")))?;

        let row = sqlx::query("SELECT owner_id FROM clubs WHERE club_id = $1 FOR UPDATE")
            .bind(club_id.0 as i64)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| ClubError::InvalidOperation(format!("pg fetch club: {e}")))?
            .ok_or(ClubError::ClubNotFound(club_id))?;

        let owner_id = UserId(
            row.try_get::<i64, _>("owner_id")
                .map_err(|e| ClubError::InvalidOperation(format!("owner_id col: {e}")))?
                as u64,
        );
        if owner_id != actor_id {
            return Err(ClubError::Unauthorized(
                "only the club owner can delete a club".to_owned(),
            ));
        }

        sqlx::query("DELETE FROM clubs WHERE club_id = $1")
            .bind(club_id.0 as i64)
            .execute(&mut *tx)
            .await
            .map_err(|e| ClubError::InvalidOperation(format!("pg delete club: {e}")))?;

        tx.commit()
            .await
            .map_err(|e| ClubError::InvalidOperation(format!("pg commit: {e}")))?;
        Ok(())
    }

    /// Reuse an active `ApprovalQueue` invite code for `club_id` or generate a new 8-char code.
    pub async fn create_or_get_active_invite(
        &self,
        club_id: ClubId,
        actor_id: UserId,
        now_secs: Timestamp,
    ) -> Result<ClubInviteSummary, ClubError> {
        let (membership, perms) = self.fetch_membership(club_id, actor_id).await?;
        check_floor_permission(&membership, perms.as_ref(), FloorPermission::ManageMembers)?;

        if let Some(row) = sqlx::query(
            "SELECT invite_id, club_code, uses_count, revoked, created_at_secs
             FROM club_invites
             WHERE club_id = $1 AND revoked = FALSE AND approval_mode = 'ApprovalQueue'
             ORDER BY invite_id DESC
             LIMIT 1",
        )
        .bind(club_id.0 as i64)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| ClubError::InvalidOperation(format!("pg fetch invite: {e}")))?
        {
            return Ok(ClubInviteSummary {
                invite_id: row
                    .try_get::<i64, _>("invite_id")
                    .map_err(|e| ClubError::InvalidOperation(format!("invite_id col: {e}")))?
                    as u64,
                club_id,
                club_code: row
                    .try_get("club_code")
                    .map_err(|e| ClubError::InvalidOperation(format!("club_code col: {e}")))?,
                uses_count: row
                    .try_get::<i32, _>("uses_count")
                    .map_err(|e| ClubError::InvalidOperation(format!("uses_count col: {e}")))?
                    as u32,
                revoked: row
                    .try_get("revoked")
                    .map_err(|e| ClubError::InvalidOperation(format!("revoked col: {e}")))?,
                created_at_secs: row
                    .try_get::<i64, _>("created_at_secs")
                    .map_err(|e| ClubError::InvalidOperation(format!("created_at col: {e}")))?
                    as u64,
            });
        }

        for _ in 0..5 {
            let code = generate_club_code();
            let inserted = sqlx::query(
                "INSERT INTO club_invites
                 (club_id, club_code, approval_mode, uses_count, revoked, created_by_user_id, created_at_secs)
                 VALUES ($1, $2, 'ApprovalQueue', 0, FALSE, $3, $4)
                 RETURNING invite_id",
            )
            .bind(club_id.0 as i64)
            .bind(&code)
            .bind(actor_id.0 as i64)
            .bind(now_secs.as_secs() as i64)
            .fetch_one(&self.pool)
            .await;

            match inserted {
                Ok(row) => {
                    let invite_id = row
                        .try_get::<i64, _>("invite_id")
                        .map_err(|e| ClubError::InvalidOperation(format!("invite_id col: {e}")))?
                        as u64;
                    return Ok(ClubInviteSummary {
                        invite_id,
                        club_id,
                        club_code: code,
                        uses_count: 0,
                        revoked: false,
                        created_at_secs: now_secs.as_secs(),
                    });
                }
                Err(sqlx::Error::Database(db_err)) if db_err.code().as_deref() == Some("23505") => {
                    continue;
                }
                Err(e) => {
                    return Err(ClubError::InvalidOperation(format!(
                        "pg insert invite: {e}"
                    )));
                }
            }
        }
        Err(ClubError::InvalidOperation(
            "failed to allocate unique club invite code".to_owned(),
        ))
    }

    /// Public preview lookup for an 8-character club invite code.
    pub async fn get_invite_preview(&self, raw_code: &str) -> Result<ClubInvitePreview, ClubError> {
        let code = normalize_club_code(raw_code)?;
        let row = sqlx::query(
            "SELECT i.club_id, c.name, i.club_code
             FROM club_invites i
             INNER JOIN clubs c ON c.club_id = i.club_id
             WHERE i.club_code = $1 AND i.revoked = FALSE",
        )
        .bind(&code)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| ClubError::InvalidOperation(format!("pg fetch invite preview: {e}")))?
        .ok_or(ClubError::InviteNotFound)?;

        Ok(ClubInvitePreview {
            club_id: ClubId(
                row.try_get::<i64, _>("club_id")
                    .map_err(|e| ClubError::InvalidOperation(format!("club_id col: {e}")))?
                    as u64,
            ),
            club_name: row
                .try_get("name")
                .map_err(|e| ClubError::InvalidOperation(format!("name col: {e}")))?,
            club_code: row
                .try_get("club_code")
                .map_err(|e| ClubError::InvalidOperation(format!("club_code col: {e}")))?,
        })
    }

    /// Submit a `Pending` join request using an 8-character invite code.
    pub async fn request_join_by_code(
        &self,
        raw_code: &str,
        user_id: UserId,
        nickname: Option<&str>,
        now_secs: Timestamp,
    ) -> Result<UserClubSummary, ClubError> {
        let code = normalize_club_code(raw_code)?;
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| ClubError::InvalidOperation(format!("pg begin: {e}")))?;

        let row = sqlx::query(
            "SELECT invite_id, club_id, expires_at_secs, max_uses, uses_count
             FROM club_invites
             WHERE club_code = $1 AND revoked = FALSE
             FOR UPDATE",
        )
        .bind(&code)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| ClubError::InvalidOperation(format!("pg fetch invite: {e}")))?
        .ok_or(ClubError::InviteNotFound)?;

        let invite_id: i64 = row
            .try_get("invite_id")
            .map_err(|e| ClubError::InvalidOperation(format!("invite_id col: {e}")))?;
        let club_id = ClubId(
            row.try_get::<i64, _>("club_id")
                .map_err(|e| ClubError::InvalidOperation(format!("club_id col: {e}")))?
                as u64,
        );
        let expires_at: Option<i64> = row
            .try_get("expires_at_secs")
            .map_err(|e| ClubError::InvalidOperation(format!("expires col: {e}")))?;
        if let Some(exp) = expires_at {
            if now_secs.as_secs() as i64 > exp {
                return Err(ClubError::InviteExpired);
            }
        }
        let max_uses: Option<i32> = row
            .try_get("max_uses")
            .map_err(|e| ClubError::InvalidOperation(format!("max_uses col: {e}")))?;
        let uses_count: i32 = row
            .try_get("uses_count")
            .map_err(|e| ClubError::InvalidOperation(format!("uses_count col: {e}")))?;
        if let Some(max) = max_uses {
            if uses_count >= max {
                return Err(ClubError::InviteExhausted);
            }
        }

        let summary = Self::join_club_tx(&mut tx, club_id, user_id, nickname, now_secs).await?;

        sqlx::query("UPDATE club_invites SET uses_count = uses_count + 1 WHERE invite_id = $1")
            .bind(invite_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| ClubError::InvalidOperation(format!("pg increment invite uses: {e}")))?;

        tx.commit()
            .await
            .map_err(|e| ClubError::InvalidOperation(format!("pg commit: {e}")))?;

        Ok(summary)
    }

    /// List `Active` members (and `Pending` join requests for Owner/Manager) for `club_id`.
    ///
    /// Accessible to Owner/Manager with `ManageMembers`, or any Active member when `show_members_to_all` is enabled
    /// (regular members only see `Active` members, not `Pending` join requests).
    pub async fn list_club_members(
        &self,
        club_id: ClubId,
        actor_id: UserId,
    ) -> Result<Vec<ClubMemberEntry>, ClubError> {
        let (membership, perms) = self.fetch_membership(club_id, actor_id).await?;
        if membership.status != MembershipStatus::Active {
            return Err(ClubError::Unauthorized(
                "only active club members can view club members".to_owned(),
            ));
        }
        let can_manage =
            check_floor_permission(&membership, perms.as_ref(), FloorPermission::ManageMembers)
                .is_ok();
        if !can_manage {
            let guardrails_val: serde_json::Value =
                sqlx::query_scalar("SELECT guardrails_json FROM clubs WHERE club_id = $1")
                    .bind(club_id.0 as i64)
                    .fetch_optional(&self.pool)
                    .await
                    .map_err(|e| {
                        ClubError::InvalidOperation(format!("pg fetch club settings: {e}"))
                    })?
                    .ok_or(ClubError::ClubNotFound(club_id))?;
            let guardrails: ClubGuardrails =
                serde_json::from_value::<ClubGuardrailsDto>(guardrails_val)
                    .map_err(|e| ClubError::InvalidOperation(format!("decode guardrails: {e}")))?
                    .into();
            if !guardrails.show_members_to_all {
                return Err(ClubError::Unauthorized(
                    "only club managers or owners can view the member roster".to_owned(),
                ));
            }
        }

        let sql = if can_manage {
            "SELECT m.user_id,
                    COALESCE(NULLIF(TRIM(u.display_name), ''), m.club_nickname) AS club_nickname,
                    m.role, m.status, m.joined_at_secs, FALSE AS nickname_locked
             FROM club_memberships m
             LEFT JOIN users u ON u.user_id = m.user_id
             WHERE m.club_id = $1 AND m.status IN ('Active', 'Pending')
             ORDER BY
               CASE m.status WHEN 'Pending' THEN 0 ELSE 1 END,
               CASE m.role WHEN 'Owner' THEN 0 WHEN 'Manager' THEN 1 ELSE 2 END,
               m.joined_at_secs ASC"
        } else {
            "SELECT m.user_id,
                    COALESCE(NULLIF(TRIM(u.display_name), ''), m.club_nickname) AS club_nickname,
                    m.role, m.status, m.joined_at_secs, FALSE AS nickname_locked
             FROM club_memberships m
             LEFT JOIN users u ON u.user_id = m.user_id
             WHERE m.club_id = $1 AND m.status = 'Active'
             ORDER BY
               CASE m.role WHEN 'Owner' THEN 0 WHEN 'Manager' THEN 1 ELSE 2 END,
               m.joined_at_secs ASC"
        };

        let rows = sqlx::query(sql)
            .bind(club_id.0 as i64)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| ClubError::InvalidOperation(format!("pg list club members: {e}")))?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(ClubMemberEntry {
                user_id: UserId(
                    row.try_get::<i64, _>("user_id")
                        .map_err(|e| ClubError::InvalidOperation(format!("user_id col: {e}")))?
                        as u64,
                ),
                nickname: row
                    .try_get("club_nickname")
                    .map_err(|e| ClubError::InvalidOperation(format!("nick col: {e}")))?,
                role: row
                    .try_get("role")
                    .map_err(|e| ClubError::InvalidOperation(format!("role col: {e}")))?,
                status: row
                    .try_get("status")
                    .map_err(|e| ClubError::InvalidOperation(format!("status col: {e}")))?,
                joined_at_secs: row
                    .try_get::<i64, _>("joined_at_secs")
                    .map_err(|e| ClubError::InvalidOperation(format!("joined col: {e}")))?
                    as u64,
                nickname_locked: row
                    .try_get("nickname_locked")
                    .map_err(|e| ClubError::InvalidOperation(format!("locked col: {e}")))?,
            });
        }
        Ok(out)
    }

    /// Generate up to 3 available club nickname suggestions that do not collide with any
    /// active/pending member in `club_id` or any other user's global `users.display_name`.
    pub async fn available_club_nickname_suggestions(
        &self,
        club_id: ClubId,
        target_user_id: UserId,
        base: &str,
        seed: u64,
    ) -> Result<Vec<String>, ClubError> {
        let mod_filter = poker_auth::ModerationFilter::new();
        let mut candidates = Vec::new();
        let mut keys = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for cand in poker_auth::candidate_name_suggestions(base, seed) {
            let key = poker_auth::canonical_player_name_key(&cand);
            if key.is_empty()
                || poker_auth::is_reserved_player_name(&cand)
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
            "SELECT canonical_name_key(club_nickname)
             FROM club_memberships
             WHERE club_id = $1
               AND user_id <> $2
               AND status IN ('Active', 'Pending')
               AND canonical_name_key(club_nickname) <> ''
               AND canonical_name_key(club_nickname) <> 'deleteduser'
               AND canonical_name_key(club_nickname) = ANY($3)
             UNION
             SELECT canonical_name_key(display_name)
             FROM users
             WHERE user_id <> $2
               AND canonical_name_key(display_name) <> ''
               AND canonical_name_key(display_name) <> 'deleteduser'
               AND canonical_name_key(display_name) = ANY($3)",
        )
        .bind(club_id.0 as i64)
        .bind(target_user_id.0 as i64)
        .bind(&keys)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| ClubError::InvalidOperation(format!("pg check club nick suggestions: {e}")))?;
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

    /// Fetch `(club_nickname, role, status, nickname_locked)` for a member without failing on Pending.
    pub async fn get_member_nickname_info(
        &self,
        club_id: ClubId,
        user_id: UserId,
    ) -> Result<(String, ClubRole, MembershipStatus, bool), ClubError> {
        let (m, _) = self.fetch_membership(club_id, user_id).await?;
        Ok((m.club_nickname, m.role, m.status, m.nickname_locked))
    }

    /// Update `target_user_id`'s club-level nickname in `club_id`, enforcing RBAC,
    /// nickname lock, reserved-name guards, and cross-table canonical uniqueness against
    /// both `club_memberships.club_nickname` (in `club_id`) and other users' global
    /// `users.display_name`.
    pub async fn update_club_nickname(
        &self,
        club_id: ClubId,
        actor_id: UserId,
        target_user_id: UserId,
        new_nickname: &str,
    ) -> Result<UpdatedClubNickname, UpdateClubNicknameError> {
        let seed = target_user_id.0 ^ SystemClock.now().as_secs();
        if new_nickname.chars().any(char::is_control) {
            return Err(UpdateClubNicknameError::InvalidNickname(
                "Club nickname contains invalid control characters.".to_owned(),
            ));
        }
        let Some(clean) = poker_auth::normalize_player_name(new_nickname) else {
            return Err(UpdateClubNicknameError::InvalidNickname(format!(
                "Club nickname must be {} to {} letters or numbers.",
                poker_auth::MIN_PLAYER_NAME_LEN,
                poker_auth::MAX_PLAYER_NAME_LEN
            )));
        };
        if !(poker_auth::MIN_PLAYER_NAME_LEN..=poker_auth::MAX_PLAYER_NAME_LEN)
            .contains(&clean.chars().count())
        {
            return Err(UpdateClubNicknameError::InvalidNickname(format!(
                "Club nickname must be {} to {} letters or numbers.",
                poker_auth::MIN_PLAYER_NAME_LEN,
                poker_auth::MAX_PLAYER_NAME_LEN
            )));
        }
        if poker_auth::ModerationFilter::new().contains_profanity(&clean) {
            return Err(UpdateClubNicknameError::InvalidNickname(
                "Club nickname contains disallowed words.".to_owned(),
            ));
        }
        if poker_auth::is_reserved_player_name(&clean) {
            let suggestions = self
                .available_club_nickname_suggestions(club_id, target_user_id, "Player", seed)
                .await
                .map_err(UpdateClubNicknameError::Club)?;
            return Err(UpdateClubNicknameError::NicknameReserved {
                reason: "That nickname is reserved and cannot be used.".to_owned(),
                suggestions,
            });
        }

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| UpdateClubNicknameError::Club(ClubError::InvalidOperation(format!("pg begin club nick: {e}"))))?;

        // Share advisory lock with `auth_repo::update_user_profile` & `create_club`.
        sqlx::query("SELECT pg_advisory_xact_lock(1112231244)")
            .execute(&mut *tx)
            .await
            .map_err(|e| UpdateClubNicknameError::Club(ClubError::InvalidOperation(format!("pg lock club nick: {e}"))))?;

        let target_row = sqlx::query(
            "SELECT role, club_nickname, nickname_locked, status
             FROM club_memberships
             WHERE club_id = $1 AND user_id = $2
             FOR UPDATE",
        )
        .bind(club_id.0 as i64)
        .bind(target_user_id.0 as i64)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| UpdateClubNicknameError::Club(ClubError::InvalidOperation(format!("pg select target member: {e}"))))?;

        let Some(target_row) = target_row else {
            return Err(UpdateClubNicknameError::Club(ClubError::NotAMember(
                target_user_id,
            )));
        };

        let target_role_str: String = target_row
            .try_get("role")
            .map_err(|e| UpdateClubNicknameError::Club(ClubError::InvalidOperation(format!("role col: {e}"))))?;
        let prev_nickname: String = target_row
            .try_get("club_nickname")
            .map_err(|e| UpdateClubNicknameError::Club(ClubError::InvalidOperation(format!("nick col: {e}"))))?;
        let target_locked: bool = target_row
            .try_get("nickname_locked")
            .map_err(|e| UpdateClubNicknameError::Club(ClubError::InvalidOperation(format!("locked col: {e}"))))?;
        let target_status_str: String = target_row
            .try_get("status")
            .map_err(|e| UpdateClubNicknameError::Club(ClubError::InvalidOperation(format!("status col: {e}"))))?;

        if actor_id == target_user_id {
            match target_status_str.as_str() {
                "Banned" => {
                    return Err(UpdateClubNicknameError::Club(ClubError::MemberBanned(
                        actor_id,
                    )));
                }
                "Active" => {}
                _ => {
                    return Err(UpdateClubNicknameError::Club(ClubError::MembershipPending(
                        actor_id,
                    )));
                }
            }
            if target_locked && target_role_str == "Member" {
                return Err(UpdateClubNicknameError::NicknameLocked);
            }
        } else {
            let actor_row = sqlx::query(
                "SELECT role, status, manager_perms_json, club_nickname, nickname_locked, admin_alias_note, joined_at_secs
                 FROM club_memberships
                 WHERE club_id = $1 AND user_id = $2",
            )
            .bind(club_id.0 as i64)
            .bind(actor_id.0 as i64)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| UpdateClubNicknameError::Club(ClubError::InvalidOperation(format!("pg select actor member: {e}"))))?;

            let Some(actor_row) = actor_row else {
                return Err(UpdateClubNicknameError::Club(ClubError::NotAMember(
                    actor_id,
                )));
            };
            let actor_role_str: String = actor_row
                .try_get("role")
                .map_err(|e| UpdateClubNicknameError::Club(ClubError::InvalidOperation(format!("actor role col: {e}"))))?;
            let actor_status_str: String = actor_row
                .try_get("status")
                .map_err(|e| UpdateClubNicknameError::Club(ClubError::InvalidOperation(format!("actor status col: {e}"))))?;
            let perms_val: Option<serde_json::Value> = actor_row
                .try_get("manager_perms_json")
                .map_err(|e| UpdateClubNicknameError::Club(ClubError::InvalidOperation(format!("actor perms col: {e}"))))?;
            let actor_role = match actor_role_str.as_str() {
                "Owner" => ClubRole::Owner,
                "Manager" => ClubRole::Manager,
                _ => ClubRole::Member,
            };
            let actor_status = match actor_status_str.as_str() {
                "Active" => MembershipStatus::Active,
                "Banned" => MembershipStatus::Banned,
                _ => MembershipStatus::Pending,
            };
            let perms = match perms_val {
                Some(v) => Some(
                    serde_json::from_value::<ManagerPermissionsDto>(v)
                        .map_err(|e| {
                            UpdateClubNicknameError::Club(ClubError::InvalidOperation(format!(
                                "parse actor manager perms: {e}"
                            )))
                        })?
                        .into(),
                ),
                None => None,
            };
            let actor_membership = ClubMembership {
                club_id,
                user_id: actor_id,
                role: actor_role,
                club_nickname: actor_row.try_get("club_nickname").unwrap_or_default(),
                nickname_locked: actor_row.try_get("nickname_locked").unwrap_or(false),
                admin_alias_note: actor_row.try_get("admin_alias_note").ok().flatten(),
                status: actor_status,
                joined_at: Timestamp::from_secs(
                    actor_row.try_get::<i64, _>("joined_at_secs").unwrap_or(0) as u64,
                ),
            };
            check_floor_permission(
                &actor_membership,
                perms.as_ref(),
                FloorPermission::ManageMembers,
            )
            .map_err(UpdateClubNicknameError::Club)?;

            if !matches!(target_status_str.as_str(), "Active" | "Pending") {
                return Err(UpdateClubNicknameError::Club(ClubError::NotAMember(
                    target_user_id,
                )));
            }
            if actor_role == ClubRole::Manager && target_role_str != "Member" {
                return Err(UpdateClubNicknameError::Club(ClubError::Unauthorized(
                    "managers can only rename regular club members".to_owned(),
                )));
            }
        }

        let prev_key = poker_auth::canonical_player_name_key(&prev_nickname);
        let next_key = poker_auth::canonical_player_name_key(&clean);
        if next_key != prev_key {
            let taken: bool = sqlx::query_scalar(
                "SELECT (
                    EXISTS (
                        SELECT 1 FROM club_memberships
                        WHERE club_id = $1
                          AND user_id <> $2
                          AND status IN ('Active', 'Pending')
                          AND canonical_name_key(club_nickname) <> ''
                          AND canonical_name_key(club_nickname) <> 'deleteduser'
                          AND canonical_name_key(club_nickname) = $3
                    )
                    OR EXISTS (
                        SELECT 1 FROM users
                        WHERE user_id <> $2
                          AND canonical_name_key(display_name) <> ''
                          AND canonical_name_key(display_name) <> 'deleteduser'
                          AND canonical_name_key(display_name) = $3
                    )
                )",
            )
            .bind(club_id.0 as i64)
            .bind(target_user_id.0 as i64)
            .bind(&next_key)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| UpdateClubNicknameError::Club(ClubError::InvalidOperation(format!("pg check club nick unique: {e}"))))?;

            if taken {
                drop(tx);
                let suggestions = self
                    .available_club_nickname_suggestions(club_id, target_user_id, &clean, seed)
                    .await
                    .map_err(UpdateClubNicknameError::Club)?;
                return Err(UpdateClubNicknameError::NicknameTaken { suggestions });
            }
        }

        let update_res = sqlx::query(
            "UPDATE club_memberships
             SET club_nickname = $3
             WHERE club_id = $1 AND user_id = $2",
        )
        .bind(club_id.0 as i64)
        .bind(target_user_id.0 as i64)
        .bind(&clean)
        .execute(&mut *tx)
        .await;

        if let Err(e) = update_res {
            if let sqlx::Error::Database(db_err) = &e {
                if db_err.code().as_deref() == Some("23505") {
                    drop(tx);
                    let suggestions = self
                        .available_club_nickname_suggestions(club_id, target_user_id, &clean, seed)
                        .await
                        .map_err(UpdateClubNicknameError::Club)?;
                    return Err(UpdateClubNicknameError::NicknameTaken { suggestions });
                }
            }
            return Err(UpdateClubNicknameError::Club(ClubError::InvalidOperation(
                format!("pg update club nickname: {e}"),
            )));
        }

        tx.commit().await.map_err(|e| {
            UpdateClubNicknameError::Club(ClubError::InvalidOperation(format!(
                "pg commit club nick: {e}"
            )))
        })?;

        Ok(UpdatedClubNickname {
            club_id,
            user_id: target_user_id,
            nickname: clean,
            nickname_locked: target_locked,
        })
    }

    /// Approve (`Pending` -> `Active`) or reject (delete `Pending` row) a club join request.
    pub async fn decide_join_request(
        &self,
        club_id: ClubId,
        actor_id: UserId,
        target_user_id: UserId,
        approve: bool,
    ) -> Result<(), ClubError> {
        let (membership, perms) = self.fetch_membership(club_id, actor_id).await?;
        check_floor_permission(&membership, perms.as_ref(), FloorPermission::ManageMembers)?;

        let affected = if approve {
            sqlx::query(
                "UPDATE club_memberships
                 SET status = 'Active'
                 WHERE club_id = $1 AND user_id = $2 AND status = 'Pending'",
            )
            .bind(club_id.0 as i64)
            .bind(target_user_id.0 as i64)
            .execute(&self.pool)
            .await
            .map_err(|e| ClubError::InvalidOperation(format!("pg approve request: {e}")))?
            .rows_affected()
        } else {
            sqlx::query(
                "DELETE FROM club_memberships
                 WHERE club_id = $1 AND user_id = $2 AND status = 'Pending'",
            )
            .bind(club_id.0 as i64)
            .bind(target_user_id.0 as i64)
            .execute(&self.pool)
            .await
            .map_err(|e| ClubError::InvalidOperation(format!("pg reject request: {e}")))?
            .rows_affected()
        };

        if affected == 0 {
            return Err(ClubError::NotAMember(target_user_id));
        }
        Ok(())
    }

    /// Remove an active member from `club_id` (Owner or Manager with role hierarchy enforcement).
    pub async fn remove_member(
        &self,
        club_id: ClubId,
        actor_id: UserId,
        target_user_id: UserId,
    ) -> Result<(), ClubError> {
        if actor_id == target_user_id {
            return Err(ClubError::InvalidOperation(
                "cannot remove yourself from the club".to_owned(),
            ));
        }
        let (actor_m, actor_perms) = self.fetch_membership(club_id, actor_id).await?;
        check_floor_permission(
            &actor_m,
            actor_perms.as_ref(),
            FloorPermission::ManageMembers,
        )?;

        let (target_m, _) = self.fetch_membership(club_id, target_user_id).await?;
        if target_m.role == ClubRole::Owner {
            return Err(ClubError::Unauthorized(
                "cannot remove the club owner".to_owned(),
            ));
        }
        if actor_m.role == ClubRole::Manager && target_m.role != ClubRole::Member {
            return Err(ClubError::Unauthorized(
                "managers can only remove regular members".to_owned(),
            ));
        }

        sqlx::query("DELETE FROM club_memberships WHERE club_id = $1 AND user_id = $2")
            .bind(club_id.0 as i64)
            .bind(target_user_id.0 as i64)
            .execute(&self.pool)
            .await
            .map_err(|e| ClubError::InvalidOperation(format!("pg remove member: {e}")))?;
        Ok(())
    }

    /// Appoint an `Active` Club member as a `Manager` (Owner only) with full Manager permissions.
    pub async fn appoint_manager(
        &self,
        club_id: ClubId,
        actor_id: UserId,
        target_user_id: UserId,
    ) -> Result<(), ClubError> {
        if actor_id == target_user_id {
            return Err(ClubError::InvalidOperation(
                "owner already holds full permissions".to_owned(),
            ));
        }
        let (actor_m, actor_perms) = self.fetch_membership(club_id, actor_id).await?;
        check_floor_permission(
            &actor_m,
            actor_perms.as_ref(),
            FloorPermission::AppointOrRevokeManagers,
        )?;

        let (target_m, _) = self.fetch_membership(club_id, target_user_id).await?;
        if target_m.role == ClubRole::Owner {
            return Err(ClubError::InvalidOperation(
                "cannot change the role of the club owner".to_owned(),
            ));
        }
        if target_m.status != MembershipStatus::Active {
            return Err(ClubError::InvalidOperation(
                "only active club members can be appointed manager".to_owned(),
            ));
        }

        let perms = ManagerPermissions {
            can_manage_members: true,
            can_view_full_ledger: true,
            daily_credit_spend_cap: None,
            per_table_credit_cap: None,
        };
        let perms_json = serde_json::to_value(ManagerPermissionsDto::from(&perms))
            .map_err(|e| ClubError::InvalidOperation(format!("serialize manager perms: {e}")))?;

        sqlx::query(
            "UPDATE club_memberships
             SET role = 'Manager', manager_perms_json = $1
             WHERE club_id = $2 AND user_id = $3 AND status = 'Active' AND role != 'Owner'",
        )
        .bind(perms_json)
        .bind(club_id.0 as i64)
        .bind(target_user_id.0 as i64)
        .execute(&self.pool)
        .await
        .map_err(|e| ClubError::InvalidOperation(format!("pg appoint manager: {e}")))?;
        Ok(())
    }

    /// Demote a Club `Manager` back to regular `Member` (Owner only, keeps club membership).
    pub async fn revoke_manager(
        &self,
        club_id: ClubId,
        actor_id: UserId,
        target_user_id: UserId,
    ) -> Result<(), ClubError> {
        let (actor_m, actor_perms) = self.fetch_membership(club_id, actor_id).await?;
        check_floor_permission(
            &actor_m,
            actor_perms.as_ref(),
            FloorPermission::AppointOrRevokeManagers,
        )?;

        let (target_m, _) = self.fetch_membership(club_id, target_user_id).await?;
        if target_m.role == ClubRole::Owner {
            return Err(ClubError::InvalidOperation(
                "cannot revoke role from the club owner".to_owned(),
            ));
        }
        if target_m.role != ClubRole::Manager {
            return Err(ClubError::InvalidOperation(
                "member is not a manager".to_owned(),
            ));
        }

        sqlx::query(
            "UPDATE club_memberships
             SET role = 'Member', manager_perms_json = NULL
             WHERE club_id = $1 AND user_id = $2 AND role = 'Manager'",
        )
        .bind(club_id.0 as i64)
        .bind(target_user_id.0 as i64)
        .execute(&self.pool)
        .await
        .map_err(|e| ClubError::InvalidOperation(format!("pg revoke manager: {e}")))?;
        Ok(())
    }

    /// Fetch the display name for `club_id`, if present.
    pub async fn get_club_name(&self, club_id: ClubId) -> Result<Option<String>, ClubError> {
        let name: Option<String> = sqlx::query_scalar("SELECT name FROM clubs WHERE club_id = $1")
            .bind(club_id.0 as i64)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| ClubError::InvalidOperation(format!("pg get club name: {e}")))?;
        Ok(name)
    }

    /// Batch-fetch display names for `club_ids`.
    pub async fn get_club_names_by_ids(
        &self,
        club_ids: &[ClubId],
    ) -> Result<HashMap<ClubId, String>, ClubError> {
        if club_ids.is_empty() {
            return Ok(HashMap::new());
        }
        let ids: Vec<i64> = club_ids.iter().map(|c| c.0 as i64).collect();
        let rows = sqlx::query("SELECT club_id, name FROM clubs WHERE club_id = ANY($1::BIGINT[])")
            .bind(&ids)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| ClubError::InvalidOperation(format!("pg get_club_names_by_ids: {e}")))?;
        let mut out = HashMap::with_capacity(rows.len());
        for row in rows {
            let cid = row
                .try_get::<i64, _>("club_id")
                .map_err(|e| ClubError::InvalidOperation(format!("pg club_id: {e}")))?;
            let name = row
                .try_get::<String, _>("name")
                .map_err(|e| ClubError::InvalidOperation(format!("pg club name: {e}")))?;
            let trimmed = name.trim();
            if !trimmed.is_empty() {
                out.insert(ClubId(cid as u64), trimmed.to_owned());
            }
        }
        Ok(out)
    }

    /// List user IDs of all `Active` members of `club_id`.
    pub async fn list_active_member_ids(&self, club_id: ClubId) -> Result<Vec<UserId>, ClubError> {
        let rows: Vec<i64> = sqlx::query_scalar(
            "SELECT user_id FROM club_memberships WHERE club_id = $1 AND status = 'Active'",
        )
        .bind(club_id.0 as i64)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| ClubError::InvalidOperation(format!("pg list active member ids: {e}")))?;
        Ok(rows.into_iter().map(|id| UserId(id as u64)).collect())
    }

    /// List user IDs of the `Owner` and active `Manager`s of `club_id`.
    pub async fn list_club_admin_ids(&self, club_id: ClubId) -> Result<Vec<UserId>, ClubError> {
        let rows: Vec<i64> = sqlx::query_scalar(
            "SELECT user_id FROM club_memberships
             WHERE club_id = $1 AND status = 'Active' AND role IN ('Owner', 'Manager')",
        )
        .bind(club_id.0 as i64)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| ClubError::InvalidOperation(format!("pg list club admin ids: {e}")))?;
        Ok(rows.into_iter().map(|id| UserId(id as u64)).collect())
    }

    /// Fetch public recruitment metadata (club name, active member count, auto-approve flag,
    /// and optional viewer membership status) in minimal queries.
    pub async fn get_club_recruitment_info(
        &self,
        club_id: ClubId,
        viewer_id: Option<UserId>,
    ) -> Result<Option<ClubPublicRecruitmentInfo>, ClubError> {
        let row = sqlx::query(
            "SELECT c.name,
                    c.guardrails_json,
                    (SELECT COUNT(*)::bigint FROM club_memberships m
                     WHERE m.club_id = c.club_id AND m.status = 'Active') AS active_count
             FROM clubs c
             WHERE c.club_id = $1",
        )
        .bind(club_id.0 as i64)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| ClubError::InvalidOperation(format!("pg recruitment info: {e}")))?;
        let Some(row) = row else {
            return Ok(None);
        };
        let club_name: String = row.get("name");
        let guardrails_val: serde_json::Value = row.get("guardrails_json");
        let guardrails: ClubGuardrailsDto =
            serde_json::from_value(guardrails_val).unwrap_or_else(|_| {
                ClubGuardrailsDto::from(&ClubGuardrails::default())
            });
        let active_count: i64 = row.get("active_count");
        let viewer_status = if let Some(uid) = viewer_id {
            let status_opt: Option<String> = sqlx::query_scalar(
                "SELECT status FROM club_memberships WHERE club_id = $1 AND user_id = $2",
            )
            .bind(club_id.0 as i64)
            .bind(uid.0 as i64)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| ClubError::InvalidOperation(format!("pg viewer status: {e}")))?;
            match status_opt.as_deref() {
                Some("Active") => "active".to_owned(),
                Some("Pending") => "pending".to_owned(),
                Some("Banned") => "banned".to_owned(),
                _ => "none".to_owned(),
            }
        } else {
            "none".to_owned()
        };
        Ok(Some(ClubPublicRecruitmentInfo {
            club_id: club_id.0,
            club_name,
            active_member_count: active_count.max(0) as u32,
            auto_approve_join_requests: guardrails.auto_approve_join_requests,
            viewer_status,
        }))
    }

    /// Batch-fetch normalized membership statuses (`"active" | "pending" | "banned" | "none"`)
    /// for a list of `user_ids` in `club_id`.
    pub async fn list_membership_statuses_for_users(
        &self,
        club_id: ClubId,
        user_ids: &[u64],
    ) -> Result<std::collections::HashMap<u64, String>, ClubError> {
        let mut out = std::collections::HashMap::with_capacity(user_ids.len());
        if user_ids.is_empty() {
            return Ok(out);
        }
        let ids_i64: Vec<i64> = user_ids.iter().map(|&id| id as i64).collect();
        let rows = sqlx::query(
            "SELECT user_id, status FROM club_memberships
             WHERE club_id = $1 AND user_id = ANY($2)",
        )
        .bind(club_id.0 as i64)
        .bind(&ids_i64)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| ClubError::InvalidOperation(format!("pg batch membership statuses: {e}")))?;
        for &uid in user_ids {
            out.insert(uid, "none".to_owned());
        }
        for row in rows {
            let uid = row.get::<i64, _>("user_id").max(0) as u64;
            let status: String = row.get("status");
            let norm = match status.as_str() {
                "Active" => "active",
                "Pending" => "pending",
                "Banned" => "banned",
                _ => "none",
            };
            out.insert(uid, norm.to_owned());
        }
        Ok(out)
    }

    async fn fetch_membership(
        &self,
        club_id: ClubId,
        user_id: UserId,
    ) -> Result<(ClubMembership, Option<ManagerPermissions>), ClubError> {
        let row = sqlx::query(
            "SELECT m.role,
                    COALESCE(NULLIF(TRIM(u.display_name), ''), m.club_nickname) AS club_nickname,
                    FALSE AS nickname_locked,
                    m.admin_alias_note, m.status, m.manager_perms_json, m.joined_at_secs
             FROM club_memberships m
             LEFT JOIN users u ON u.user_id = m.user_id
             WHERE m.club_id = $1 AND m.user_id = $2",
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
            let member_hosting_allowed = membership.status == MembershipStatus::Active
                && membership.role == ClubRole::Member
                && guardrails.allow_members_to_host;
            if !member_hosting_allowed {
                check_floor_permission(
                    &membership,
                    perms.as_ref(),
                    FloorPermission::LaunchOrCloseTable,
                )?;
            }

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

            let mut validated_config = template_or_cfg.clone();
            if member_hosting_allowed {
                validated_config.club_pool_bps = guardrails.default_club_pool_bps;
                validated_config.club_pool_cap_chips = guardrails.default_club_pool_cap_chips;
                validated_config.club_pool_no_flop_no_drop =
                    guardrails.default_club_pool_no_flop_no_drop;
            }
            Ok(ClubLaunchPermit {
                club_id,
                launched_by: actor,
                funding_owner_id: if member_hosting_allowed {
                    actor
                } else {
                    owner_id
                },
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
                validated_config,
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

    fn is_opponent_hud_allowed<'a>(&'a self, club_id: ClubId) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            let Ok(Some(guardrails_val)) = sqlx::query_scalar::<_, serde_json::Value>(
                "SELECT guardrails_json FROM clubs WHERE club_id = $1",
            )
            .bind(club_id.0 as i64)
            .fetch_optional(&self.pool)
            .await
            else {
                return true;
            };
            serde_json::from_value::<ClubGuardrailsDto>(guardrails_val)
                .map(|dto| dto.allow_opponent_hud)
                .unwrap_or(true)
        })
    }

    fn club_recruitment_snapshot<'a>(
        &'a self,
        club_id: ClubId,
        viewer_id: Option<UserId>,
    ) -> BoxFuture<'a, Result<Option<poker_clubs::ClubRecruitmentSnapshot>, ClubError>> {
        Box::pin(async move {
            let Some(info) = self.get_club_recruitment_info(club_id, viewer_id).await? else {
                return Ok(None);
            };
            let viewer_status = match info.viewer_status.as_str() {
                "active" => "Active",
                "pending" => "Pending",
                "banned" => "Banned",
                _ => "none",
            }
            .to_owned();
            Ok(Some(poker_clubs::ClubRecruitmentSnapshot {
                club_name: info.club_name,
                active_member_count: info.active_member_count,
                auto_approve_join_requests: info.auto_approve_join_requests,
                viewer_status,
            }))
        })
    }

    fn ensure_member_for_schedule_invite<'a>(
        &'a self,
        club_id: ClubId,
        user_id: UserId,
        requested_nick: Option<&'a str>,
    ) -> BoxFuture<'a, Result<poker_clubs::ScheduleMemberJoinOutcome, ClubError>> {
        Box::pin(async move {
            let (summary, newly_active, newly_pending) = self
                .ensure_member_for_schedule(
                    club_id,
                    user_id,
                    requested_nick,
                    SystemClock.now(),
                )
                .await?;
            Ok(poker_clubs::ScheduleMemberJoinOutcome {
                club_name: summary.name,
                membership_status: summary.status,
                nickname: summary.nickname,
                newly_active,
                newly_pending,
            })
        })
    }
}

fn apply_settings_patch(guardrails: &mut ClubGuardrails, patch: &UpdateClubSettingsPatch) {
    if let Some(v) = patch.allow_members_to_host {
        guardrails.allow_members_to_host = v;
    }
    if let Some(v) = patch.show_ledger_to_all {
        guardrails.show_ledger_to_all = v;
    }
    if let Some(v) = patch.show_members_to_all {
        guardrails.show_members_to_all = v;
    }
    if let Some(v) = patch.auto_approve_join_requests {
        guardrails.auto_approve_join_requests = v;
    }
    if let Some(v) = patch.allow_straddles {
        guardrails.allow_straddles = v;
    }
    if let Some(v) = patch.allow_run_it_twice {
        guardrails.allow_run_it_twice = v;
    }
    if let Some(v) = patch.allow_rabbit_hunt {
        guardrails.allow_rabbit_hunt = v;
    }
    if let Some(v) = patch.allow_bomb_pots {
        guardrails.allow_bomb_pots = v;
    }
    if let Some(v) = patch.default_club_pool_bps {
        guardrails.default_club_pool_bps = v;
    }
    if let Some(v) = patch.default_club_pool_cap_chips {
        guardrails.default_club_pool_cap_chips = v;
    }
    if let Some(v) = patch.default_club_pool_no_flop_no_drop {
        guardrails.default_club_pool_no_flop_no_drop = v;
    }
    if let Some(v) = patch.allow_opponent_hud {
        guardrails.allow_opponent_hud = v;
    }
}
