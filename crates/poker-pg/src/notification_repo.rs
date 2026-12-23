//! PostgreSQL persistence for user notifications, notification preferences, and push device tokens.

use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Row};

/// Duration (24 hours) after which ephemeral FYI notifications stop counting toward the unread badge.
pub const EPHEMERAL_FYI_BADGE_TTL_SECS: i64 = 86_400;

/// Event kinds classified as ephemeral FYI notifications for badge expiry.
pub const EPHEMERAL_FYI_KINDS: &[&str] = &[
    "CLUB_TABLE_STARTED",
    "TABLE_RESUMED",
    "TABLE_RECOVERED",
    "TOURNAMENT_STARTING_SOON",
    "TOURNAMENT_TABLE_MOVED",
    "TOURNAMENT_ANNOUNCEMENT",
];

/// Return `true` when `kind` represents an actionable request or alert requiring follow-up.
#[must_use]
pub fn is_action_required_kind(kind: &str) -> bool {
    matches!(
        kind,
        "CLUB_JOIN_REQUEST"
            | "TOURNAMENT_ENTRY_REQUEST"
            | "TABLE_BUYIN_REQUEST"
            | "LOW_HOSTING_CREDITS"
    )
}

/// Return `true` when `kind` is an ephemeral informational alert that expires from the unread badge after 24h.
#[must_use]
pub fn is_ephemeral_fyi_kind(kind: &str) -> bool {
    matches!(
        kind,
        "CLUB_TABLE_STARTED"
            | "TABLE_RESUMED"
            | "TABLE_RECOVERED"
            | "TOURNAMENT_STARTING_SOON"
            | "TOURNAMENT_TABLE_MOVED"
            | "TOURNAMENT_ANNOUNCEMENT"
    )
}

fn current_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

/// Stored user notification entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationRecord {
    /// Server-assigned notification ID.
    pub notification_id: i64,
    /// Recipient user ID.
    pub user_id: u64,
    /// Event kind (e.g. `CLUB_TABLE_STARTED`, `CLUB_JOIN_REQUEST`).
    pub kind: String,
    /// Associated club ID, if applicable.
    pub club_id: Option<u64>,
    /// Associated table ID, if applicable.
    pub table_id: Option<u64>,
    /// Short notification title.
    pub title: String,
    /// Descriptive notification body text.
    pub body: String,
    /// Additional JSON metadata payload.
    pub payload_json: serde_json::Value,
    /// Whether the recipient has read this notification.
    pub is_read: bool,
    /// Whether this notification represents an action item for the recipient.
    pub action_required: bool,
    /// Unix timestamp in seconds when the notification auto-resolved, if applicable.
    pub resolved_at_secs: Option<i64>,
    /// Short resolution status label (e.g. `"Approved"`, `"Rejected"`, `"Started"`, `"Ended"`).
    pub resolution_label: Option<String>,
    /// Unix timestamp in seconds when created.
    pub created_at_secs: i64,
}

/// Input payload for inserting a notification row.
#[derive(Debug, Clone)]
pub struct NewNotification {
    /// Recipient user ID.
    pub user_id: u64,
    /// Event kind string.
    pub kind: String,
    /// Associated club ID.
    pub club_id: Option<u64>,
    /// Associated table ID.
    pub table_id: Option<u64>,
    /// Title text.
    pub title: String,
    /// Body text.
    pub body: String,
    /// JSON metadata payload.
    pub payload_json: serde_json::Value,
    /// Creation timestamp in Unix seconds.
    pub created_at_secs: i64,
}

/// Per-user notification preferences and muted clubs list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationPreferences {
    /// Notify when a new table launches in any joined club.
    pub club_table_started: bool,
    /// Notify Owners/Managers when a player requests to join their club.
    pub club_join_requests: bool,
    /// Notify on join request decisions, Manager promotions/revocations, or removals.
    pub membership_updates: bool,
    /// Notify when a club ledger settlement cycle closes.
    pub ledger_updates: bool,
    /// Notify on table removals or owner low-hosting-credit alerts.
    pub table_alerts: bool,
    /// Club IDs muted by this user.
    pub muted_club_ids: Vec<u64>,
}

impl Default for NotificationPreferences {
    fn default() -> Self {
        Self {
            club_table_started: true,
            club_join_requests: true,
            membership_updates: true,
            ledger_updates: true,
            table_alerts: true,
            muted_club_ids: Vec::new(),
        }
    }
}

/// Registered mobile push device token (`android` FCM or `ios` APNs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceTokenRecord {
    /// Owning user ID.
    pub user_id: u64,
    /// Platform (`"android"` or `"ios"`).
    pub platform: String,
    /// Device registration token / APNs hex token.
    pub token: String,
    /// APNs environment (`"sandbox"` or `"production"`).
    pub apns_environment: String,
}

/// PostgreSQL repository backing `user_notifications`, `user_notification_prefs`, and `user_device_tokens`.
pub struct PgNotificationRepo {
    pool: PgPool,
}

impl PgNotificationRepo {
    /// Create a new [`PgNotificationRepo`].
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Insert a notification row and return the persisted [`NotificationRecord`].
    pub async fn insert_notification(
        &self,
        n: &NewNotification,
    ) -> Result<NotificationRecord, String> {
        let action_required = is_action_required_kind(&n.kind);
        let row = sqlx::query(
            "INSERT INTO user_notifications
                (user_id, kind, club_id, table_id, title, body, payload_json, is_read, action_required, created_at_secs)
             VALUES ($1, $2, $3, $4, $5, $6, $7, FALSE, $8, $9)
             RETURNING notification_id, is_read, action_required, resolved_at_secs, resolution_label",
        )
        .bind(n.user_id as i64)
        .bind(&n.kind)
        .bind(n.club_id.map(|id| id as i64))
        .bind(n.table_id.map(|id| id as i64))
        .bind(&n.title)
        .bind(&n.body)
        .bind(&n.payload_json)
        .bind(action_required)
        .bind(n.created_at_secs)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| format!("pg insert notification: {e}"))?;

        let notification_id: i64 = row
            .try_get("notification_id")
            .map_err(|e| format!("notification_id col: {e}"))?;
        let is_read: bool = row
            .try_get("is_read")
            .map_err(|e| format!("is_read col: {e}"))?;
        let stored_action_required: bool = row
            .try_get("action_required")
            .map_err(|e| format!("action_required col: {e}"))?;
        let resolved_at_secs: Option<i64> = row
            .try_get("resolved_at_secs")
            .map_err(|e| format!("resolved_at_secs col: {e}"))?;
        let resolution_label: Option<String> = row
            .try_get("resolution_label")
            .map_err(|e| format!("resolution_label col: {e}"))?;

        Ok(NotificationRecord {
            notification_id,
            user_id: n.user_id,
            kind: n.kind.clone(),
            club_id: n.club_id,
            table_id: n.table_id,
            title: n.title.clone(),
            body: n.body.clone(),
            payload_json: n.payload_json.clone(),
            is_read,
            action_required: stored_action_required,
            resolved_at_secs,
            resolution_label,
            created_at_secs: n.created_at_secs,
        })
    }

    /// Return `(unread_count, action_required_count)` for `user_id`.
    ///
    /// Ephemeral FYI rows older than [`EPHEMERAL_FYI_BADGE_TTL_SECS`] are excluded from
    /// `unread_count` while remaining visible in inbox listings.
    pub async fn badge_counts(&self, user_id: u64) -> Result<(u64, u64), String> {
        let ephemeral_cutoff = current_unix_secs().saturating_sub(EPHEMERAL_FYI_BADGE_TTL_SECS);
        let row = sqlx::query(
            "SELECT
                COUNT(*) FILTER (
                    WHERE resolved_at_secs IS NULL
                      AND (NOT (kind = ANY($2)) OR created_at_secs >= $3)
                ) AS unread_count,
                COUNT(*) FILTER (
                    WHERE resolved_at_secs IS NULL
                      AND action_required = TRUE
                ) AS action_required_count
             FROM user_notifications
             WHERE user_id = $1 AND is_read = FALSE",
        )
        .bind(user_id as i64)
        .bind(EPHEMERAL_FYI_KINDS)
        .bind(ephemeral_cutoff)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| format!("pg count notification badges: {e}"))?;

        let unread: i64 = row
            .try_get("unread_count")
            .map_err(|e| format!("unread_count col: {e}"))?;
        let action_required: i64 = row
            .try_get("action_required_count")
            .map_err(|e| format!("action_required_count col: {e}"))?;
        Ok((unread.max(0) as u64, action_required.max(0) as u64))
    }

    /// Fetch the most recent notifications for `user_id` along with `(unread_count, action_required_count)`.
    pub async fn list_notifications_with_counts(
        &self,
        user_id: u64,
        limit: i64,
    ) -> Result<(Vec<NotificationRecord>, u64, u64), String> {
        let clamped_limit = limit.clamp(1, 100);
        let rows = sqlx::query(
            "SELECT notification_id, user_id, kind, club_id, table_id, title, body,
                    payload_json, is_read, action_required, resolved_at_secs, resolution_label,
                    created_at_secs
             FROM user_notifications
             WHERE user_id = $1
             ORDER BY created_at_secs DESC, notification_id DESC
             LIMIT $2",
        )
        .bind(user_id as i64)
        .bind(clamped_limit)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| format!("pg list notifications: {e}"))?;

        let (unread_count, action_required_count) = self.badge_counts(user_id).await?;

        let mut items = Vec::with_capacity(rows.len());
        for row in rows {
            let notification_id: i64 = row
                .try_get("notification_id")
                .map_err(|e| format!("notification_id col: {e}"))?;
            let uid: i64 = row
                .try_get("user_id")
                .map_err(|e| format!("user_id col: {e}"))?;
            let kind: String = row.try_get("kind").map_err(|e| format!("kind col: {e}"))?;
            let club_id: Option<i64> = row
                .try_get("club_id")
                .map_err(|e| format!("club_id col: {e}"))?;
            let table_id: Option<i64> = row
                .try_get("table_id")
                .map_err(|e| format!("table_id col: {e}"))?;
            let title: String = row
                .try_get("title")
                .map_err(|e| format!("title col: {e}"))?;
            let body: String = row.try_get("body").map_err(|e| format!("body col: {e}"))?;
            let payload_json: serde_json::Value = row
                .try_get("payload_json")
                .map_err(|e| format!("payload_json col: {e}"))?;
            let is_read: bool = row
                .try_get("is_read")
                .map_err(|e| format!("is_read col: {e}"))?;
            let action_required: bool = row
                .try_get("action_required")
                .map_err(|e| format!("action_required col: {e}"))?;
            let resolved_at_secs: Option<i64> = row
                .try_get("resolved_at_secs")
                .map_err(|e| format!("resolved_at_secs col: {e}"))?;
            let resolution_label: Option<String> = row
                .try_get("resolution_label")
                .map_err(|e| format!("resolution_label col: {e}"))?;
            let created_at_secs: i64 = row
                .try_get("created_at_secs")
                .map_err(|e| format!("created_at_secs col: {e}"))?;
            items.push(NotificationRecord {
                notification_id,
                user_id: uid as u64,
                kind,
                club_id: club_id.map(|v| v as u64),
                table_id: table_id.map(|v| v as u64),
                title,
                body,
                payload_json,
                is_read,
                action_required,
                resolved_at_secs,
                resolution_label,
                created_at_secs,
            });
        }
        Ok((items, unread_count, action_required_count))
    }

    /// Fetch the most recent notifications for `user_id` along with the unread count.
    pub async fn list_notifications(
        &self,
        user_id: u64,
        limit: i64,
    ) -> Result<(Vec<NotificationRecord>, u64), String> {
        let (items, unread_count, _) = self.list_notifications_with_counts(user_id, limit).await?;
        Ok((items, unread_count))
    }

    /// Mark notifications read (`all = true` or explicit IDs) and return remaining unread count.
    pub async fn mark_read(
        &self,
        user_id: u64,
        ids: Option<&[i64]>,
        all: bool,
    ) -> Result<u64, String> {
        if all {
            sqlx::query(
                "UPDATE user_notifications SET is_read = TRUE WHERE user_id = $1 AND is_read = FALSE",
            )
            .bind(user_id as i64)
            .execute(&self.pool)
            .await
            .map_err(|e| format!("pg mark all read: {e}"))?;
        } else if let Some(id_list) = ids.filter(|l| !l.is_empty()) {
            sqlx::query(
                "UPDATE user_notifications
                 SET is_read = TRUE
                 WHERE user_id = $1 AND notification_id = ANY($2)",
            )
            .bind(user_id as i64)
            .bind(id_list)
            .execute(&self.pool)
            .await
            .map_err(|e| format!("pg mark ids read: {e}"))?;
        }

        self.badge_counts(user_id).await.map(|(u, _)| u)
    }

    /// Mark all unread non-action-required notifications read for `user_id`.
    pub async fn mark_fyi_read(&self, user_id: u64) -> Result<u64, String> {
        sqlx::query(
            "UPDATE user_notifications
             SET is_read = TRUE
             WHERE user_id = $1 AND is_read = FALSE AND action_required = FALSE",
        )
        .bind(user_id as i64)
        .execute(&self.pool)
        .await
        .map_err(|e| format!("pg mark fyi read: {e}"))?;
        self.badge_counts(user_id).await.map(|(u, _)| u)
    }

    /// Mark unread non-action-required notifications matching the supplied context read for `user_id`.
    pub async fn mark_context_read(
        &self,
        user_id: u64,
        club_id: Option<u64>,
        table_id: Option<u64>,
        tournament_id: Option<i64>,
    ) -> Result<u64, String> {
        if club_id.is_some() || table_id.is_some() || tournament_id.is_some() {
            sqlx::query(
                "UPDATE user_notifications
                 SET is_read = TRUE
                 WHERE user_id = $1
                   AND is_read = FALSE
                   AND action_required = FALSE
                   AND ($2::bigint IS NULL OR club_id = $2)
                   AND ($3::bigint IS NULL OR table_id = $3)
                   AND ($4::text IS NULL OR payload_json->>'tournament_id' = $4)",
            )
            .bind(user_id as i64)
            .bind(club_id.map(|id| id as i64))
            .bind(table_id.map(|id| id as i64))
            .bind(tournament_id.map(|id| id.to_string()))
            .execute(&self.pool)
            .await
            .map_err(|e| format!("pg mark context read: {e}"))?;
        }
        self.badge_counts(user_id).await.map(|(u, _)| u)
    }

    /// Resolve matching unread club notifications across all recipients.
    pub async fn resolve_by_club_kind(
        &self,
        club_id: u64,
        kinds: &[&str],
        applicant_user_id: Option<u64>,
        resolution_label: &str,
        now_secs: i64,
    ) -> Result<u64, String> {
        if kinds.is_empty() {
            return Ok(0);
        }
        let res = sqlx::query(
            "UPDATE user_notifications
             SET is_read = TRUE,
                 resolved_at_secs = $4,
                 resolution_label = $3
             WHERE club_id = $1
               AND kind = ANY($2)
               AND is_read = FALSE
               AND resolved_at_secs IS NULL
               AND (
                   $5::text IS NULL
                   OR payload_json->>'applicant_user_id' = $5
                   OR payload_json->>'requester_user_id' = $5
                   OR payload_json->>'user_id' = $5
               )",
        )
        .bind(club_id as i64)
        .bind(kinds)
        .bind(resolution_label)
        .bind(now_secs)
        .bind(applicant_user_id.map(|id| id.to_string()))
        .execute(&self.pool)
        .await
        .map_err(|e| format!("pg resolve notifications by club: {e}"))?;
        Ok(res.rows_affected())
    }

    /// Resolve matching unread tournament notifications (optionally filtered by recipient or applicant).
    pub async fn resolve_by_tournament(
        &self,
        tournament_id: i64,
        kinds: &[&str],
        user_id_filter: Option<u64>,
        applicant_user_id: Option<u64>,
        resolution_label: &str,
        now_secs: i64,
    ) -> Result<u64, String> {
        if kinds.is_empty() {
            return Ok(0);
        }
        let res = sqlx::query(
            "UPDATE user_notifications
             SET is_read = TRUE,
                 resolved_at_secs = $4,
                 resolution_label = $3
             WHERE payload_json->>'tournament_id' = $1
               AND kind = ANY($2)
               AND is_read = FALSE
               AND resolved_at_secs IS NULL
               AND ($5::bigint IS NULL OR user_id = $5)
               AND (
                   $6::text IS NULL
                   OR payload_json->>'applicant_user_id' = $6
                   OR payload_json->>'requester_user_id' = $6
                   OR payload_json->>'user_id' = $6
               )",
        )
        .bind(tournament_id.to_string())
        .bind(kinds)
        .bind(resolution_label)
        .bind(now_secs)
        .bind(user_id_filter.map(|id| id as i64))
        .bind(applicant_user_id.map(|id| id.to_string()))
        .execute(&self.pool)
        .await
        .map_err(|e| format!("pg resolve notifications by tournament: {e}"))?;
        Ok(res.rows_affected())
    }

    /// Resolve matching unread table notifications (optionally filtered to one recipient).
    pub async fn resolve_by_table(
        &self,
        table_id: u64,
        kinds: &[&str],
        user_id_filter: Option<u64>,
        resolution_label: &str,
        now_secs: i64,
    ) -> Result<u64, String> {
        if kinds.is_empty() {
            return Ok(0);
        }
        let res = sqlx::query(
            "UPDATE user_notifications
             SET is_read = TRUE,
                 resolved_at_secs = $4,
                 resolution_label = $3
             WHERE table_id = $1
               AND kind = ANY($2)
               AND is_read = FALSE
               AND resolved_at_secs IS NULL
               AND ($5::bigint IS NULL OR user_id = $5)",
        )
        .bind(table_id as i64)
        .bind(kinds)
        .bind(resolution_label)
        .bind(now_secs)
        .bind(user_id_filter.map(|id| id as i64))
        .execute(&self.pool)
        .await
        .map_err(|e| format!("pg resolve notifications by table: {e}"))?;
        Ok(res.rows_affected())
    }

    /// Resolve matching unread notifications of the given kinds for a single user.
    pub async fn resolve_for_user_kind(
        &self,
        user_id: u64,
        kinds: &[&str],
        resolution_label: &str,
        now_secs: i64,
    ) -> Result<u64, String> {
        if kinds.is_empty() {
            return Ok(0);
        }
        let res = sqlx::query(
            "UPDATE user_notifications
             SET is_read = TRUE,
                 resolved_at_secs = $4,
                 resolution_label = $3
             WHERE user_id = $1
               AND kind = ANY($2)
               AND is_read = FALSE
               AND resolved_at_secs IS NULL",
        )
        .bind(user_id as i64)
        .bind(kinds)
        .bind(resolution_label)
        .bind(now_secs)
        .execute(&self.pool)
        .await
        .map_err(|e| format!("pg resolve notifications for user: {e}"))?;
        Ok(res.rows_affected())
    }

    /// Retrieve notification preferences for `user_id` (defaults all enabled).
    pub async fn get_preferences(&self, user_id: u64) -> Result<NotificationPreferences, String> {
        let row = sqlx::query(
            "SELECT club_table_started, club_join_requests, membership_updates,
                    ledger_updates, table_alerts, muted_club_ids
             FROM user_notification_prefs
             WHERE user_id = $1",
        )
        .bind(user_id as i64)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| format!("pg get notification prefs: {e}"))?;

        let Some(row) = row else {
            return Ok(NotificationPreferences::default());
        };

        let muted_val: serde_json::Value = row
            .try_get("muted_club_ids")
            .map_err(|e| format!("muted_club_ids col: {e}"))?;
        let muted_club_ids: Vec<u64> = serde_json::from_value(muted_val).unwrap_or_default();

        Ok(NotificationPreferences {
            club_table_started: row
                .try_get("club_table_started")
                .map_err(|e| format!("club_table_started col: {e}"))?,
            club_join_requests: row
                .try_get("club_join_requests")
                .map_err(|e| format!("club_join_requests col: {e}"))?,
            membership_updates: row
                .try_get("membership_updates")
                .map_err(|e| format!("membership_updates col: {e}"))?,
            ledger_updates: row
                .try_get("ledger_updates")
                .map_err(|e| format!("ledger_updates col: {e}"))?,
            table_alerts: row
                .try_get("table_alerts")
                .map_err(|e| format!("table_alerts col: {e}"))?,
            muted_club_ids,
        })
    }

    /// Upsert notification preferences for `user_id`.
    pub async fn save_preferences(
        &self,
        user_id: u64,
        prefs: &NotificationPreferences,
        now_secs: i64,
    ) -> Result<NotificationPreferences, String> {
        let mut deduped_muted = prefs.muted_club_ids.clone();
        deduped_muted.sort_unstable();
        deduped_muted.dedup();
        let muted_json =
            serde_json::to_value(&deduped_muted).map_err(|e| format!("muted json: {e}"))?;

        sqlx::query(
            "INSERT INTO user_notification_prefs
                (user_id, club_table_started, club_join_requests, membership_updates,
                 ledger_updates, table_alerts, muted_club_ids, updated_at_secs)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
             ON CONFLICT (user_id) DO UPDATE SET
                club_table_started = EXCLUDED.club_table_started,
                club_join_requests = EXCLUDED.club_join_requests,
                membership_updates = EXCLUDED.membership_updates,
                ledger_updates = EXCLUDED.ledger_updates,
                table_alerts = EXCLUDED.table_alerts,
                muted_club_ids = EXCLUDED.muted_club_ids,
                updated_at_secs = EXCLUDED.updated_at_secs",
        )
        .bind(user_id as i64)
        .bind(prefs.club_table_started)
        .bind(prefs.club_join_requests)
        .bind(prefs.membership_updates)
        .bind(prefs.ledger_updates)
        .bind(prefs.table_alerts)
        .bind(muted_json)
        .bind(now_secs)
        .execute(&self.pool)
        .await
        .map_err(|e| format!("pg save notification prefs: {e}"))?;

        Ok(NotificationPreferences {
            muted_club_ids: deduped_muted,
            ..prefs.clone()
        })
    }

    /// Register or reassign a mobile push token (`android` or `ios`) to `user_id`.
    pub async fn upsert_device_token(
        &self,
        user_id: u64,
        platform: &str,
        token: &str,
        apns_env: &str,
        now_secs: i64,
    ) -> Result<(), String> {
        sqlx::query(
            "INSERT INTO user_device_tokens (user_id, platform, token, apns_environment, updated_at_secs)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (token) DO UPDATE SET
                user_id = EXCLUDED.user_id,
                platform = EXCLUDED.platform,
                apns_environment = EXCLUDED.apns_environment,
                updated_at_secs = EXCLUDED.updated_at_secs",
        )
        .bind(user_id as i64)
        .bind(platform)
        .bind(token)
        .bind(apns_env)
        .bind(now_secs)
        .execute(&self.pool)
        .await
        .map_err(|e| format!("pg upsert device token: {e}"))?;
        Ok(())
    }

    /// Delete a specific push token owned by `user_id` (e.g. on logout).
    pub async fn delete_user_device_token(&self, user_id: u64, token: &str) -> Result<(), String> {
        sqlx::query("DELETE FROM user_device_tokens WHERE user_id = $1 AND token = $2")
            .bind(user_id as i64)
            .bind(token)
            .execute(&self.pool)
            .await
            .map_err(|e| format!("pg delete user device token: {e}"))?;
        Ok(())
    }

    /// Delete a push token globally (e.g. when APNs/FCM reports `Unregistered`).
    pub async fn delete_device_token(&self, token: &str) -> Result<(), String> {
        sqlx::query("DELETE FROM user_device_tokens WHERE token = $1")
            .bind(token)
            .execute(&self.pool)
            .await
            .map_err(|e| format!("pg delete device token: {e}"))?;
        Ok(())
    }

    /// List all push device tokens currently registered for `user_id`.
    pub async fn list_device_tokens(&self, user_id: u64) -> Result<Vec<DeviceTokenRecord>, String> {
        let rows = sqlx::query(
            "SELECT user_id, platform, token, apns_environment
             FROM user_device_tokens
             WHERE user_id = $1",
        )
        .bind(user_id as i64)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| format!("pg list device tokens: {e}"))?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let uid: i64 = row
                .try_get("user_id")
                .map_err(|e| format!("user_id col: {e}"))?;
            let platform: String = row
                .try_get("platform")
                .map_err(|e| format!("platform col: {e}"))?;
            let token: String = row
                .try_get("token")
                .map_err(|e| format!("token col: {e}"))?;
            let apns_environment: String = row
                .try_get("apns_environment")
                .map_err(|e| format!("apns_environment col: {e}"))?;
            out.push(DeviceTokenRecord {
                user_id: uid as u64,
                platform,
                token,
                apns_environment,
            });
        }
        Ok(out)
    }
}
