//! PostgreSQL persistence for user notifications, notification preferences, and push device tokens.

use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Row};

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
        let row = sqlx::query(
            "INSERT INTO user_notifications
                (user_id, kind, club_id, table_id, title, body, payload_json, is_read, created_at_secs)
             VALUES ($1, $2, $3, $4, $5, $6, $7, FALSE, $8)
             RETURNING notification_id, is_read",
        )
        .bind(n.user_id as i64)
        .bind(&n.kind)
        .bind(n.club_id.map(|id| id as i64))
        .bind(n.table_id.map(|id| id as i64))
        .bind(&n.title)
        .bind(&n.body)
        .bind(&n.payload_json)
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
            created_at_secs: n.created_at_secs,
        })
    }

    /// Fetch the most recent notifications for `user_id` along with the unread count.
    pub async fn list_notifications(
        &self,
        user_id: u64,
        limit: i64,
    ) -> Result<(Vec<NotificationRecord>, u64), String> {
        let clamped_limit = limit.clamp(1, 100);
        let rows = sqlx::query(
            "SELECT notification_id, user_id, kind, club_id, table_id, title, body, payload_json, is_read, created_at_secs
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

        let unread: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM user_notifications WHERE user_id = $1 AND is_read = FALSE",
        )
        .bind(user_id as i64)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| format!("pg count unread notifications: {e}"))?;

        let mut items = Vec::with_capacity(rows.len());
        for row in rows {
            let notification_id: i64 = row
                .try_get("notification_id")
                .map_err(|e| format!("notification_id col: {e}"))?;
            let uid: i64 = row
                .try_get("user_id")
                .map_err(|e| format!("user_id col: {e}"))?;
            let kind: String = row
                .try_get("kind")
                .map_err(|e| format!("kind col: {e}"))?;
            let club_id: Option<i64> = row
                .try_get("club_id")
                .map_err(|e| format!("club_id col: {e}"))?;
            let table_id: Option<i64> = row
                .try_get("table_id")
                .map_err(|e| format!("table_id col: {e}"))?;
            let title: String = row
                .try_get("title")
                .map_err(|e| format!("title col: {e}"))?;
            let body: String = row
                .try_get("body")
                .map_err(|e| format!("body col: {e}"))?;
            let payload_json: serde_json::Value = row
                .try_get("payload_json")
                .map_err(|e| format!("payload_json col: {e}"))?;
            let is_read: bool = row
                .try_get("is_read")
                .map_err(|e| format!("is_read col: {e}"))?;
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
                created_at_secs,
            });
        }
        Ok((items, unread.max(0) as u64))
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

        let unread: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM user_notifications WHERE user_id = $1 AND is_read = FALSE",
        )
        .bind(user_id as i64)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| format!("pg unread count: {e}"))?;
        Ok(unread.max(0) as u64)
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
    pub async fn delete_user_device_token(
        &self,
        user_id: u64,
        token: &str,
    ) -> Result<(), String> {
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
