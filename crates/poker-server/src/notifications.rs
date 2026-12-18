//! In-app notification inbox, preferences, and async APNs/FCM push fanout.

use std::collections::{BTreeSet, HashMap};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use poker_infra::{NoopPushDispatcher, PushDispatcher, PushMessage, PushOutcome, PushTarget};
use poker_pg::{
    DeviceTokenRecord, NewNotification, NotificationPreferences, NotificationRecord,
    PgNotificationRepo,
};

use crate::executor::now_secs;

/// Persistent or in-memory store backing user notifications, preferences, and push tokens.
pub trait NotificationStore: Send + Sync {
    /// Insert one notification record for a user.
    fn insert_notification<'a>(
        &'a self,
        n: NewNotification,
    ) -> Pin<Box<dyn Future<Output = Result<NotificationRecord, String>> + Send + 'a>>;

    /// Fetch most recent notifications and unread count for `user_id`.
    fn list_notifications<'a>(
        &'a self,
        user_id: u64,
        limit: i64,
    ) -> Pin<Box<dyn Future<Output = Result<(Vec<NotificationRecord>, u64), String>> + Send + 'a>>;

    /// Mark explicit IDs or all notifications read, returning updated unread count.
    fn mark_read<'a>(
        &'a self,
        user_id: u64,
        ids: Vec<i64>,
        all: bool,
    ) -> Pin<Box<dyn Future<Output = Result<u64, String>> + Send + 'a>>;

    /// Fetch notification preferences for `user_id`.
    fn get_preferences<'a>(
        &'a self,
        user_id: u64,
    ) -> Pin<Box<dyn Future<Output = Result<NotificationPreferences, String>> + Send + 'a>>;

    /// Save notification preferences for `user_id`.
    fn save_preferences<'a>(
        &'a self,
        user_id: u64,
        prefs: NotificationPreferences,
        now_secs: i64,
    ) -> Pin<Box<dyn Future<Output = Result<NotificationPreferences, String>> + Send + 'a>>;

    /// Register or update a mobile push token for `user_id`.
    fn upsert_device_token<'a>(
        &'a self,
        user_id: u64,
        platform: String,
        token: String,
        apns_env: String,
        now_secs: i64,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>>;

    /// Unregister a push token for `user_id`.
    fn delete_user_device_token<'a>(
        &'a self,
        user_id: u64,
        token: String,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>>;

    /// Globally prune an invalid/unregistered push token.
    fn delete_device_token<'a>(
        &'a self,
        token: String,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>>;

    /// List device push tokens registered for `user_id`.
    fn list_device_tokens<'a>(
        &'a self,
        user_id: u64,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<DeviceTokenRecord>, String>> + Send + 'a>>;
}

/// PostgreSQL adapter over [`PgNotificationRepo`].
pub struct PgNotificationStore {
    repo: Arc<PgNotificationRepo>,
}

impl PgNotificationStore {
    /// Wrap a [`PgNotificationRepo`] as a [`NotificationStore`].
    #[must_use]
    pub fn new(repo: Arc<PgNotificationRepo>) -> Self {
        Self { repo }
    }
}

impl NotificationStore for PgNotificationStore {
    fn insert_notification<'a>(
        &'a self,
        n: NewNotification,
    ) -> Pin<Box<dyn Future<Output = Result<NotificationRecord, String>> + Send + 'a>> {
        Box::pin(async move { self.repo.insert_notification(&n).await })
    }

    fn list_notifications<'a>(
        &'a self,
        user_id: u64,
        limit: i64,
    ) -> Pin<Box<dyn Future<Output = Result<(Vec<NotificationRecord>, u64), String>> + Send + 'a>>
    {
        Box::pin(async move { self.repo.list_notifications(user_id, limit).await })
    }

    fn mark_read<'a>(
        &'a self,
        user_id: u64,
        ids: Vec<i64>,
        all: bool,
    ) -> Pin<Box<dyn Future<Output = Result<u64, String>> + Send + 'a>> {
        Box::pin(async move { self.repo.mark_read(user_id, Some(&ids), all).await })
    }

    fn get_preferences<'a>(
        &'a self,
        user_id: u64,
    ) -> Pin<Box<dyn Future<Output = Result<NotificationPreferences, String>> + Send + 'a>> {
        Box::pin(async move { self.repo.get_preferences(user_id).await })
    }

    fn save_preferences<'a>(
        &'a self,
        user_id: u64,
        prefs: NotificationPreferences,
        now_secs: i64,
    ) -> Pin<Box<dyn Future<Output = Result<NotificationPreferences, String>> + Send + 'a>> {
        Box::pin(async move { self.repo.save_preferences(user_id, &prefs, now_secs).await })
    }

    fn upsert_device_token<'a>(
        &'a self,
        user_id: u64,
        platform: String,
        token: String,
        apns_env: String,
        now_secs: i64,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            self.repo
                .upsert_device_token(user_id, &platform, &token, &apns_env, now_secs)
                .await
        })
    }

    fn delete_user_device_token<'a>(
        &'a self,
        user_id: u64,
        token: String,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move { self.repo.delete_user_device_token(user_id, &token).await })
    }

    fn delete_device_token<'a>(
        &'a self,
        token: String,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move { self.repo.delete_device_token(&token).await })
    }

    fn list_device_tokens<'a>(
        &'a self,
        user_id: u64,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<DeviceTokenRecord>, String>> + Send + 'a>> {
        Box::pin(async move { self.repo.list_device_tokens(user_id).await })
    }
}

#[derive(Default)]
struct InMemoryNotificationState {
    next_id: i64,
    by_user: HashMap<u64, Vec<NotificationRecord>>,
    prefs: HashMap<u64, NotificationPreferences>,
    tokens: HashMap<String, DeviceTokenRecord>,
}

/// Thread-safe in-memory [`NotificationStore`] used in unit tests and non-Postgres smoke runs.
#[derive(Default)]
pub struct InMemoryNotificationStore {
    inner: Mutex<InMemoryNotificationState>,
}

impl NotificationStore for InMemoryNotificationStore {
    fn insert_notification<'a>(
        &'a self,
        n: NewNotification,
    ) -> Pin<Box<dyn Future<Output = Result<NotificationRecord, String>> + Send + 'a>> {
        Box::pin(async move {
            let mut g = self
                .inner
                .lock()
                .map_err(|_| "in-memory notification mutex poisoned".to_owned())?;
            g.next_id += 1;
            let rec = NotificationRecord {
                notification_id: g.next_id,
                user_id: n.user_id,
                kind: n.kind,
                club_id: n.club_id,
                table_id: n.table_id,
                title: n.title,
                body: n.body,
                payload_json: n.payload_json,
                is_read: false,
                created_at_secs: n.created_at_secs,
            };
            g.by_user.entry(n.user_id).or_default().push(rec.clone());
            Ok(rec)
        })
    }

    fn list_notifications<'a>(
        &'a self,
        user_id: u64,
        limit: i64,
    ) -> Pin<Box<dyn Future<Output = Result<(Vec<NotificationRecord>, u64), String>> + Send + 'a>>
    {
        Box::pin(async move {
            let g = self
                .inner
                .lock()
                .map_err(|_| "in-memory notification mutex poisoned".to_owned())?;
            let list = g.by_user.get(&user_id).cloned().unwrap_or_default();
            let unread = list.iter().filter(|n| !n.is_read).count() as u64;
            let take_n = limit.clamp(1, 100) as usize;
            let recent: Vec<NotificationRecord> = list.into_iter().rev().take(take_n).collect();
            Ok((recent, unread))
        })
    }

    fn mark_read<'a>(
        &'a self,
        user_id: u64,
        ids: Vec<i64>,
        all: bool,
    ) -> Pin<Box<dyn Future<Output = Result<u64, String>> + Send + 'a>> {
        Box::pin(async move {
            let mut g = self
                .inner
                .lock()
                .map_err(|_| "in-memory notification mutex poisoned".to_owned())?;
            let list = g.by_user.entry(user_id).or_default();
            for item in list.iter_mut() {
                if all || ids.contains(&item.notification_id) {
                    item.is_read = true;
                }
            }
            let unread = list.iter().filter(|n| !n.is_read).count() as u64;
            Ok(unread)
        })
    }

    fn get_preferences<'a>(
        &'a self,
        user_id: u64,
    ) -> Pin<Box<dyn Future<Output = Result<NotificationPreferences, String>> + Send + 'a>> {
        Box::pin(async move {
            let g = self
                .inner
                .lock()
                .map_err(|_| "in-memory notification mutex poisoned".to_owned())?;
            Ok(g.prefs.get(&user_id).cloned().unwrap_or_default())
        })
    }

    fn save_preferences<'a>(
        &'a self,
        user_id: u64,
        prefs: NotificationPreferences,
        _now_secs: i64,
    ) -> Pin<Box<dyn Future<Output = Result<NotificationPreferences, String>> + Send + 'a>> {
        Box::pin(async move {
            let mut normalized = prefs;
            normalized.muted_club_ids.sort_unstable();
            normalized.muted_club_ids.dedup();
            let mut g = self
                .inner
                .lock()
                .map_err(|_| "in-memory notification mutex poisoned".to_owned())?;
            g.prefs.insert(user_id, normalized.clone());
            Ok(normalized)
        })
    }

    fn upsert_device_token<'a>(
        &'a self,
        user_id: u64,
        platform: String,
        token: String,
        apns_env: String,
        _now_secs: i64,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            let mut g = self
                .inner
                .lock()
                .map_err(|_| "in-memory notification mutex poisoned".to_owned())?;
            g.tokens.insert(
                token.clone(),
                DeviceTokenRecord {
                    user_id,
                    platform,
                    token,
                    apns_environment: apns_env,
                },
            );
            Ok(())
        })
    }

    fn delete_user_device_token<'a>(
        &'a self,
        user_id: u64,
        token: String,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            let mut g = self
                .inner
                .lock()
                .map_err(|_| "in-memory notification mutex poisoned".to_owned())?;
            if g.tokens.get(&token).is_some_and(|t| t.user_id == user_id) {
                g.tokens.remove(&token);
            }
            Ok(())
        })
    }

    fn delete_device_token<'a>(
        &'a self,
        token: String,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            let mut g = self
                .inner
                .lock()
                .map_err(|_| "in-memory notification mutex poisoned".to_owned())?;
            g.tokens.remove(&token);
            Ok(())
        })
    }

    fn list_device_tokens<'a>(
        &'a self,
        user_id: u64,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<DeviceTokenRecord>, String>> + Send + 'a>> {
        Box::pin(async move {
            let g = self
                .inner
                .lock()
                .map_err(|_| "in-memory notification mutex poisoned".to_owned())?;
            let list = g
                .tokens
                .values()
                .filter(|t| t.user_id == user_id)
                .cloned()
                .collect();
            Ok(list)
        })
    }
}

/// Central notification orchestrator coordinating DB persistence, user preferences, and push.
#[derive(Clone)]
pub struct NotificationHub {
    store: Arc<dyn NotificationStore>,
    push: Arc<dyn PushDispatcher>,
}

impl NotificationHub {
    /// Construct a [`NotificationHub`] from store and push dispatcher implementations.
    #[must_use]
    pub fn new(store: Arc<dyn NotificationStore>, push: Arc<dyn PushDispatcher>) -> Self {
        Self { store, push }
    }

    /// Construct an in-memory [`NotificationHub`] with no-op push dispatch for tests.
    #[must_use]
    pub fn in_memory() -> Self {
        Self::new(
            Arc::new(InMemoryNotificationStore::default()),
            Arc::new(NoopPushDispatcher),
        )
    }

    /// Borrow underlying store.
    #[must_use]
    pub fn store(&self) -> &Arc<dyn NotificationStore> {
        &self.store
    }

    /// Persist notifications and asynchronously dispatch native push alerts for eligible recipients.
    #[allow(clippy::too_many_arguments)]
    pub async fn notify_users(
        &self,
        recipient_ids: Vec<u64>,
        kind: &str,
        club_id: Option<u64>,
        table_id: Option<u64>,
        title: String,
        body: String,
        payload_json: serde_json::Value,
    ) {
        let unique: BTreeSet<u64> = recipient_ids.into_iter().filter(|&id| id > 0).collect();
        if unique.is_empty() {
            return;
        }
        let created_at_secs = now_secs() as i64;
        let channel_id = channel_id_for_kind(kind).to_owned();

        for uid in unique {
            let prefs = match self.store.get_preferences(uid).await {
                Ok(p) => p,
                Err(e) => {
                    tracing::warn!(user_id = uid, error = %e, "failed to load notification prefs");
                    NotificationPreferences::default()
                }
            };
            if !should_deliver_notification(&prefs, kind, club_id) {
                continue;
            }

            let new_row = NewNotification {
                user_id: uid,
                kind: kind.to_owned(),
                club_id,
                table_id,
                title: title.clone(),
                body: body.clone(),
                payload_json: payload_json.clone(),
                created_at_secs,
            };
            if let Err(e) = self.store.insert_notification(new_row).await {
                tracing::warn!(user_id = uid, kind, error = %e, "failed to persist notification");
                continue;
            }

            let tokens = self
                .store
                .list_device_tokens(uid)
                .await
                .unwrap_or_default();
            if tokens.is_empty() {
                continue;
            }
            let unread = self
                .store
                .list_notifications(uid, 1)
                .await
                .map(|(_, c)| c)
                .unwrap_or(1);

            let push_msg = PushMessage {
                title: title.clone(),
                body: body.clone(),
                kind: kind.to_owned(),
                club_id,
                table_id,
                badge: Some(unread),
                channel_id: channel_id.clone(),
            };
            let store = Arc::clone(&self.store);
            let push = Arc::clone(&self.push);
            tokio::spawn(async move {
                for rec in tokens {
                    let target = PushTarget {
                        platform: rec.platform,
                        token: rec.token.clone(),
                        apns_environment: rec.apns_environment,
                    };
                    match push.send(&target, &push_msg).await {
                        PushOutcome::Unregistered => {
                            tracing::warn!(
                                user_id = uid,
                                platform = %target.platform,
                                apns_env = %target.apns_environment,
                                "push token unregistered/rejected; pruning token"
                            );
                            let _ = store.delete_device_token(rec.token).await;
                        }
                        PushOutcome::Failed(err) => {
                            tracing::warn!(
                                user_id = uid,
                                platform = %target.platform,
                                apns_env = %target.apns_environment,
                                error = %err,
                                "push send failed"
                            );
                        }
                        PushOutcome::Sent => {
                            tracing::info!(
                                user_id = uid,
                                platform = %target.platform,
                                kind = %push_msg.kind,
                                "push notification sent"
                            );
                        }
                        PushOutcome::SkippedNotConfigured => {
                            tracing::warn!(
                                user_id = uid,
                                platform = %target.platform,
                                "push skipped: credentials not configured"
                            );
                        }
                    }
                }
            });
        }
    }
}

/// Evaluate whether `kind` / `club_id` should be delivered under `prefs`.
#[must_use]
pub fn should_deliver_notification(
    prefs: &NotificationPreferences,
    kind: &str,
    club_id: Option<u64>,
) -> bool {
    let bypass_club_mute = matches!(kind, "LOW_HOSTING_CREDITS" | "CLUB_MEMBER_REMOVED");
    if !bypass_club_mute {
        if let Some(cid) = club_id {
            if prefs.muted_club_ids.contains(&cid) {
                return false;
            }
        }
    }
    match kind {
        "CLUB_TABLE_STARTED" => prefs.club_table_started,
        "TABLE_RESUMED" => {
            if club_id.is_some() {
                prefs.club_table_started
            } else {
                prefs.table_alerts
            }
        }
        "CLUB_JOIN_REQUEST" => prefs.club_join_requests,
        "CLUB_JOIN_DECISION" | "CLUB_ROLE_CHANGED" | "CLUB_MEMBER_REMOVED" => {
            prefs.membership_updates
        }
        "CLUB_LEDGER_CLOSED" => prefs.ledger_updates,
        "TABLE_PLAYER_KICKED"
        | "LOW_HOSTING_CREDITS"
        | "TABLE_BUYIN_REQUEST"
        | "TABLE_BUYIN_DECISION"
        | "TABLE_RECOVERED" => prefs.table_alerts,
        _ => true,
    }
}

/// Android notification channel ID mapped from notification event kind.
#[must_use]
pub fn channel_id_for_kind(kind: &str) -> &'static str {
    match kind {
        "CLUB_TABLE_STARTED" | "TABLE_RESUMED" | "TABLE_RECOVERED" => "club_games",
        "CLUB_JOIN_REQUEST"
        | "CLUB_JOIN_DECISION"
        | "TABLE_BUYIN_REQUEST"
        | "TABLE_BUYIN_DECISION" => "club_requests",
        _ => "club_updates",
    }
}
