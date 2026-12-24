//! In-app notification inbox, preferences, and async APNs/FCM push fanout.

use std::collections::{BTreeSet, HashMap};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use poker_infra::{NoopPushDispatcher, PushDispatcher, PushMessage, PushOutcome, PushTarget};
pub use poker_pg::{
    is_action_required_kind, is_ephemeral_fyi_kind, EPHEMERAL_FYI_BADGE_TTL_SECS,
    EPHEMERAL_FYI_KINDS,
};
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

    /// Fetch most recent notifications and `(unread_count, action_required_count)` for `user_id`.
    #[allow(clippy::type_complexity)]
    fn list_notifications_with_counts<'a>(
        &'a self,
        user_id: u64,
        limit: i64,
    ) -> Pin<
        Box<dyn Future<Output = Result<(Vec<NotificationRecord>, u64, u64), String>> + Send + 'a>,
    >;

    /// Return `(unread_count, action_required_count)` for `user_id`.
    #[allow(clippy::type_complexity)]
    fn badge_counts<'a>(
        &'a self,
        user_id: u64,
    ) -> Pin<Box<dyn Future<Output = Result<(u64, u64), String>> + Send + 'a>>;

    /// Fetch most recent notifications and unread count for `user_id`.
    #[allow(clippy::type_complexity)]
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

    /// Mark all unread non-action-required notifications read for `user_id`.
    fn mark_fyi_read<'a>(
        &'a self,
        user_id: u64,
    ) -> Pin<Box<dyn Future<Output = Result<u64, String>> + Send + 'a>>;

    /// Mark unread non-action-required notifications matching the provided context read for `user_id`.
    fn mark_context_read<'a>(
        &'a self,
        user_id: u64,
        club_id: Option<u64>,
        table_id: Option<u64>,
        tournament_id: Option<i64>,
    ) -> Pin<Box<dyn Future<Output = Result<u64, String>> + Send + 'a>>;

    /// Resolve matching unread club notifications across all recipients.
    fn resolve_by_club_kind<'a>(
        &'a self,
        club_id: u64,
        kinds: Vec<String>,
        applicant_user_id: Option<u64>,
        resolution_label: String,
        now_secs: i64,
    ) -> Pin<Box<dyn Future<Output = Result<u64, String>> + Send + 'a>>;

    /// Resolve matching unread tournament notifications across matching recipients.
    fn resolve_by_tournament<'a>(
        &'a self,
        tournament_id: i64,
        kinds: Vec<String>,
        user_id_filter: Option<u64>,
        applicant_user_id: Option<u64>,
        resolution_label: String,
        now_secs: i64,
    ) -> Pin<Box<dyn Future<Output = Result<u64, String>> + Send + 'a>>;

    /// Resolve matching unread table notifications across matching recipients.
    fn resolve_by_table<'a>(
        &'a self,
        table_id: u64,
        kinds: Vec<String>,
        user_id_filter: Option<u64>,
        resolution_label: String,
        now_secs: i64,
    ) -> Pin<Box<dyn Future<Output = Result<u64, String>> + Send + 'a>>;

    /// Resolve matching unread notifications of the given kinds for a single user.
    fn resolve_for_user_kind<'a>(
        &'a self,
        user_id: u64,
        kinds: Vec<String>,
        resolution_label: String,
        now_secs: i64,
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

    fn list_notifications_with_counts<'a>(
        &'a self,
        user_id: u64,
        limit: i64,
    ) -> Pin<
        Box<dyn Future<Output = Result<(Vec<NotificationRecord>, u64, u64), String>> + Send + 'a>,
    > {
        Box::pin(async move { self.repo.list_notifications_with_counts(user_id, limit).await })
    }

    fn badge_counts<'a>(
        &'a self,
        user_id: u64,
    ) -> Pin<Box<dyn Future<Output = Result<(u64, u64), String>> + Send + 'a>> {
        Box::pin(async move { self.repo.badge_counts(user_id).await })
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

    fn mark_fyi_read<'a>(
        &'a self,
        user_id: u64,
    ) -> Pin<Box<dyn Future<Output = Result<u64, String>> + Send + 'a>> {
        Box::pin(async move { self.repo.mark_fyi_read(user_id).await })
    }

    fn mark_context_read<'a>(
        &'a self,
        user_id: u64,
        club_id: Option<u64>,
        table_id: Option<u64>,
        tournament_id: Option<i64>,
    ) -> Pin<Box<dyn Future<Output = Result<u64, String>> + Send + 'a>> {
        Box::pin(async move {
            self.repo
                .mark_context_read(user_id, club_id, table_id, tournament_id)
                .await
        })
    }

    fn resolve_by_club_kind<'a>(
        &'a self,
        club_id: u64,
        kinds: Vec<String>,
        applicant_user_id: Option<u64>,
        resolution_label: String,
        now_secs: i64,
    ) -> Pin<Box<dyn Future<Output = Result<u64, String>> + Send + 'a>> {
        Box::pin(async move {
            let refs: Vec<&str> = kinds.iter().map(String::as_str).collect();
            self.repo
                .resolve_by_club_kind(club_id, &refs, applicant_user_id, &resolution_label, now_secs)
                .await
        })
    }

    fn resolve_by_tournament<'a>(
        &'a self,
        tournament_id: i64,
        kinds: Vec<String>,
        user_id_filter: Option<u64>,
        applicant_user_id: Option<u64>,
        resolution_label: String,
        now_secs: i64,
    ) -> Pin<Box<dyn Future<Output = Result<u64, String>> + Send + 'a>> {
        Box::pin(async move {
            let refs: Vec<&str> = kinds.iter().map(String::as_str).collect();
            self.repo
                .resolve_by_tournament(
                    tournament_id,
                    &refs,
                    user_id_filter,
                    applicant_user_id,
                    &resolution_label,
                    now_secs,
                )
                .await
        })
    }

    fn resolve_by_table<'a>(
        &'a self,
        table_id: u64,
        kinds: Vec<String>,
        user_id_filter: Option<u64>,
        resolution_label: String,
        now_secs: i64,
    ) -> Pin<Box<dyn Future<Output = Result<u64, String>> + Send + 'a>> {
        Box::pin(async move {
            let refs: Vec<&str> = kinds.iter().map(String::as_str).collect();
            self.repo
                .resolve_by_table(table_id, &refs, user_id_filter, &resolution_label, now_secs)
                .await
        })
    }

    fn resolve_for_user_kind<'a>(
        &'a self,
        user_id: u64,
        kinds: Vec<String>,
        resolution_label: String,
        now_secs: i64,
    ) -> Pin<Box<dyn Future<Output = Result<u64, String>> + Send + 'a>> {
        Box::pin(async move {
            let refs: Vec<&str> = kinds.iter().map(String::as_str).collect();
            self.repo
                .resolve_for_user_kind(user_id, &refs, &resolution_label, now_secs)
                .await
        })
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

fn compute_badge_counts(list: &[NotificationRecord], ref_now_secs: i64) -> (u64, u64) {
    let ephemeral_cutoff = ref_now_secs.saturating_sub(EPHEMERAL_FYI_BADGE_TTL_SECS);
    let mut unread = 0u64;
    let mut action_required = 0u64;
    for item in list {
        if item.is_read || item.resolved_at_secs.is_some() {
            continue;
        }
        if !is_ephemeral_fyi_kind(&item.kind) || item.created_at_secs >= ephemeral_cutoff {
            unread += 1;
        }
        if item.action_required {
            action_required += 1;
        }
    }
    (unread, action_required)
}

fn payload_user_matches(payload: &serde_json::Value, target: u64) -> bool {
    for key in ["applicant_user_id", "requester_user_id", "user_id"] {
        if let Some(val) = payload.get(key) {
            if val.as_u64() == Some(target)
                || val.as_i64() == Some(target as i64)
                || val.as_str().and_then(|s| s.parse::<u64>().ok()) == Some(target)
            {
                return true;
            }
        }
    }
    false
}

fn payload_tournament_id(payload: &serde_json::Value) -> Option<i64> {
    let val = payload.get("tournament_id")?;
    val.as_i64()
        .or_else(|| val.as_u64().and_then(|u| i64::try_from(u).ok()))
        .or_else(|| val.as_str().and_then(|s| s.parse::<i64>().ok()))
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
            let action_required = is_action_required_kind(&n.kind);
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
                action_required,
                resolved_at_secs: None,
                resolution_label: None,
                created_at_secs: n.created_at_secs,
            };
            g.by_user.entry(n.user_id).or_default().push(rec.clone());
            Ok(rec)
        })
    }

    fn list_notifications_with_counts<'a>(
        &'a self,
        user_id: u64,
        limit: i64,
    ) -> Pin<
        Box<dyn Future<Output = Result<(Vec<NotificationRecord>, u64, u64), String>> + Send + 'a>,
    > {
        Box::pin(async move {
            let g = self
                .inner
                .lock()
                .map_err(|_| "in-memory notification mutex poisoned".to_owned())?;
            let list = g.by_user.get(&user_id).cloned().unwrap_or_default();
            let (unread, action_required) = compute_badge_counts(&list, now_secs() as i64);
            let take_n = limit.clamp(1, 100) as usize;
            let recent: Vec<NotificationRecord> = list.into_iter().rev().take(take_n).collect();
            Ok((recent, unread, action_required))
        })
    }

    fn badge_counts<'a>(
        &'a self,
        user_id: u64,
    ) -> Pin<Box<dyn Future<Output = Result<(u64, u64), String>> + Send + 'a>> {
        Box::pin(async move {
            let g = self
                .inner
                .lock()
                .map_err(|_| "in-memory notification mutex poisoned".to_owned())?;
            let counts = g
                .by_user
                .get(&user_id)
                .map(|list| compute_badge_counts(list, now_secs() as i64))
                .unwrap_or((0, 0));
            Ok(counts)
        })
    }

    fn list_notifications<'a>(
        &'a self,
        user_id: u64,
        limit: i64,
    ) -> Pin<Box<dyn Future<Output = Result<(Vec<NotificationRecord>, u64), String>> + Send + 'a>>
    {
        Box::pin(async move {
            let (recent, unread, _) = self.list_notifications_with_counts(user_id, limit).await?;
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
            let (unread, _) = compute_badge_counts(list, now_secs() as i64);
            Ok(unread)
        })
    }

    fn mark_fyi_read<'a>(
        &'a self,
        user_id: u64,
    ) -> Pin<Box<dyn Future<Output = Result<u64, String>> + Send + 'a>> {
        Box::pin(async move {
            let mut g = self
                .inner
                .lock()
                .map_err(|_| "in-memory notification mutex poisoned".to_owned())?;
            let list = g.by_user.entry(user_id).or_default();
            for item in list.iter_mut() {
                if !item.is_read && !item.action_required {
                    item.is_read = true;
                }
            }
            let (unread, _) = compute_badge_counts(list, now_secs() as i64);
            Ok(unread)
        })
    }

    fn mark_context_read<'a>(
        &'a self,
        user_id: u64,
        club_id: Option<u64>,
        table_id: Option<u64>,
        tournament_id: Option<i64>,
    ) -> Pin<Box<dyn Future<Output = Result<u64, String>> + Send + 'a>> {
        Box::pin(async move {
            let mut g = self
                .inner
                .lock()
                .map_err(|_| "in-memory notification mutex poisoned".to_owned())?;
            let list = g.by_user.entry(user_id).or_default();
            if club_id.is_some() || table_id.is_some() || tournament_id.is_some() {
                for item in list.iter_mut() {
                    if !item.is_read
                        && !item.action_required
                        && club_id.is_none_or(|cid| item.club_id == Some(cid))
                        && table_id.is_none_or(|tid| item.table_id == Some(tid))
                        && tournament_id
                            .is_none_or(|id| payload_tournament_id(&item.payload_json) == Some(id))
                    {
                        item.is_read = true;
                    }
                }
            }
            let (unread, _) = compute_badge_counts(list, now_secs() as i64);
            Ok(unread)
        })
    }

    fn resolve_by_club_kind<'a>(
        &'a self,
        club_id: u64,
        kinds: Vec<String>,
        applicant_user_id: Option<u64>,
        resolution_label: String,
        now_secs: i64,
    ) -> Pin<Box<dyn Future<Output = Result<u64, String>> + Send + 'a>> {
        Box::pin(async move {
            if kinds.is_empty() {
                return Ok(0);
            }
            let mut g = self
                .inner
                .lock()
                .map_err(|_| "in-memory notification mutex poisoned".to_owned())?;
            let mut updated = 0u64;
            for list in g.by_user.values_mut() {
                for item in list.iter_mut() {
                    if !item.is_read
                        && item.resolved_at_secs.is_none()
                        && item.club_id == Some(club_id)
                        && kinds.iter().any(|k| k == &item.kind)
                        && applicant_user_id
                            .is_none_or(|uid| payload_user_matches(&item.payload_json, uid))
                    {
                        item.is_read = true;
                        item.resolved_at_secs = Some(now_secs);
                        item.resolution_label = Some(resolution_label.clone());
                        updated += 1;
                    }
                }
            }
            Ok(updated)
        })
    }

    fn resolve_by_tournament<'a>(
        &'a self,
        tournament_id: i64,
        kinds: Vec<String>,
        user_id_filter: Option<u64>,
        applicant_user_id: Option<u64>,
        resolution_label: String,
        now_secs: i64,
    ) -> Pin<Box<dyn Future<Output = Result<u64, String>> + Send + 'a>> {
        Box::pin(async move {
            if kinds.is_empty() {
                return Ok(0);
            }
            let mut g = self
                .inner
                .lock()
                .map_err(|_| "in-memory notification mutex poisoned".to_owned())?;
            let mut updated = 0u64;
            for (&uid, list) in g.by_user.iter_mut() {
                if user_id_filter.is_some_and(|filter| filter != uid) {
                    continue;
                }
                for item in list.iter_mut() {
                    if !item.is_read
                        && item.resolved_at_secs.is_none()
                        && payload_tournament_id(&item.payload_json) == Some(tournament_id)
                        && kinds.iter().any(|k| k == &item.kind)
                        && applicant_user_id
                            .is_none_or(|aid| payload_user_matches(&item.payload_json, aid))
                    {
                        item.is_read = true;
                        item.resolved_at_secs = Some(now_secs);
                        item.resolution_label = Some(resolution_label.clone());
                        updated += 1;
                    }
                }
            }
            Ok(updated)
        })
    }

    fn resolve_by_table<'a>(
        &'a self,
        table_id: u64,
        kinds: Vec<String>,
        user_id_filter: Option<u64>,
        resolution_label: String,
        now_secs: i64,
    ) -> Pin<Box<dyn Future<Output = Result<u64, String>> + Send + 'a>> {
        Box::pin(async move {
            if kinds.is_empty() {
                return Ok(0);
            }
            let mut g = self
                .inner
                .lock()
                .map_err(|_| "in-memory notification mutex poisoned".to_owned())?;
            let mut updated = 0u64;
            for (&uid, list) in g.by_user.iter_mut() {
                if user_id_filter.is_some_and(|filter| filter != uid) {
                    continue;
                }
                for item in list.iter_mut() {
                    if !item.is_read
                        && item.resolved_at_secs.is_none()
                        && item.table_id == Some(table_id)
                        && kinds.iter().any(|k| k == &item.kind)
                    {
                        item.is_read = true;
                        item.resolved_at_secs = Some(now_secs);
                        item.resolution_label = Some(resolution_label.clone());
                        updated += 1;
                    }
                }
            }
            Ok(updated)
        })
    }

    fn resolve_for_user_kind<'a>(
        &'a self,
        user_id: u64,
        kinds: Vec<String>,
        resolution_label: String,
        now_secs: i64,
    ) -> Pin<Box<dyn Future<Output = Result<u64, String>> + Send + 'a>> {
        Box::pin(async move {
            if kinds.is_empty() {
                return Ok(0);
            }
            let mut g = self
                .inner
                .lock()
                .map_err(|_| "in-memory notification mutex poisoned".to_owned())?;
            let mut updated = 0u64;
            if let Some(list) = g.by_user.get_mut(&user_id) {
                for item in list.iter_mut() {
                    if !item.is_read
                        && item.resolved_at_secs.is_none()
                        && kinds.iter().any(|k| k == &item.kind)
                    {
                        item.is_read = true;
                        item.resolved_at_secs = Some(now_secs);
                        item.resolution_label = Some(resolution_label.clone());
                        updated += 1;
                    }
                }
            }
            Ok(updated)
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

/// Maximum concurrent outbound push dispatch tasks across a [`NotificationHub`].
const MAX_CONCURRENT_PUSH_FANOUT: usize = 16;

/// Central notification orchestrator coordinating DB persistence, user preferences, and push.
#[derive(Clone)]
pub struct NotificationHub {
    store: Arc<dyn NotificationStore>,
    push: Arc<dyn PushDispatcher>,
    push_semaphore: Arc<tokio::sync::Semaphore>,
}

impl NotificationHub {
    /// Construct a [`NotificationHub`] from store and push dispatcher implementations.
    #[must_use]
    pub fn new(store: Arc<dyn NotificationStore>, push: Arc<dyn PushDispatcher>) -> Self {
        Self {
            store,
            push,
            push_semaphore: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_PUSH_FANOUT)),
        }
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

    /// Mark all unread non-action-required notifications read for `user_id`.
    pub async fn mark_fyi_read(&self, user_id: u64) -> Result<u64, String> {
        self.store.mark_fyi_read(user_id).await
    }

    /// Mark unread non-action-required notifications matching the provided context read for `user_id`.
    pub async fn mark_context_read(
        &self,
        user_id: u64,
        club_id: Option<u64>,
        table_id: Option<u64>,
        tournament_id: Option<i64>,
    ) -> Result<u64, String> {
        self.store
            .mark_context_read(user_id, club_id, table_id, tournament_id)
            .await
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
        self.store
            .resolve_by_club_kind(
                club_id,
                kinds.iter().map(|s| (*s).to_owned()).collect(),
                applicant_user_id,
                resolution_label.to_owned(),
                now_secs,
            )
            .await
    }

    /// Resolve matching unread tournament notifications across matching recipients.
    pub async fn resolve_by_tournament(
        &self,
        tournament_id: i64,
        kinds: &[&str],
        user_id_filter: Option<u64>,
        applicant_user_id: Option<u64>,
        resolution_label: &str,
        now_secs: i64,
    ) -> Result<u64, String> {
        self.store
            .resolve_by_tournament(
                tournament_id,
                kinds.iter().map(|s| (*s).to_owned()).collect(),
                user_id_filter,
                applicant_user_id,
                resolution_label.to_owned(),
                now_secs,
            )
            .await
    }

    /// Resolve matching unread table notifications across matching recipients.
    pub async fn resolve_by_table(
        &self,
        table_id: u64,
        kinds: &[&str],
        user_id_filter: Option<u64>,
        resolution_label: &str,
        now_secs: i64,
    ) -> Result<u64, String> {
        self.store
            .resolve_by_table(
                table_id,
                kinds.iter().map(|s| (*s).to_owned()).collect(),
                user_id_filter,
                resolution_label.to_owned(),
                now_secs,
            )
            .await
    }

    /// Resolve matching unread notifications of the given kinds for a single user.
    pub async fn resolve_for_user_kind(
        &self,
        user_id: u64,
        kinds: &[&str],
        resolution_label: &str,
        now_secs: i64,
    ) -> Result<u64, String> {
        self.store
            .resolve_for_user_kind(
                user_id,
                kinds.iter().map(|s| (*s).to_owned()).collect(),
                resolution_label.to_owned(),
                now_secs,
            )
            .await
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
        let mut pending_pushes: Vec<(u64, Vec<DeviceTokenRecord>, PushMessage)> = Vec::new();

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
            let record = match self.store.insert_notification(new_row).await {
                Ok(r) => r,
                Err(e) => {
                    tracing::warn!(user_id = uid, kind, error = %e, "failed to persist notification");
                    continue;
                }
            };

            let tokens = self.store.list_device_tokens(uid).await.unwrap_or_default();
            if tokens.is_empty() {
                continue;
            }
            let unread = self
                .store
                .badge_counts(uid)
                .await
                .map(|(c, _)| c)
                .unwrap_or(1);

            let tournament_id = payload_json
                .get("tournament_id")
                .and_then(|v| v.as_u64())
                .filter(|&id| id > 0);
            let push_msg = PushMessage {
                notification_id: Some(record.notification_id),
                title: title.clone(),
                body: body.clone(),
                kind: kind.to_owned(),
                club_id,
                table_id,
                tournament_id,
                badge: Some(unread),
                channel_id: channel_id.clone(),
            };
            pending_pushes.push((uid, tokens, push_msg));
        }

        if !pending_pushes.is_empty() {
            let store = Arc::clone(&self.store);
            let push = Arc::clone(&self.push);
            let semaphore = Arc::clone(&self.push_semaphore);
            tokio::spawn(async move {
                for (uid, tokens, push_msg) in pending_pushes {
                    let Ok(permit) = Arc::clone(&semaphore).acquire_owned().await else {
                        break;
                    };
                    let store = Arc::clone(&store);
                    let push = Arc::clone(&push);
                    tokio::spawn(async move {
                        let _permit = permit;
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
    let bypass_club_mute = matches!(
        kind,
        "LOW_HOSTING_CREDITS"
            | "CLUB_MEMBER_REMOVED"
            | "TOURNAMENT_ENTRY_REMOVED"
            | "TOURNAMENT_CANCELLED"
    );
    if !bypass_club_mute {
        if let Some(cid) = club_id {
            if prefs.muted_club_ids.contains(&cid) {
                return false;
            }
        }
    }
    match kind {
        "CLUB_TABLE_STARTED"
        | "TOURNAMENT_CREATED"
        | "CLUB_GAME_SCHEDULED"
        | "CLUB_GAME_REMINDER" => prefs.club_table_started,
        "TABLE_RESUMED" => {
            if club_id.is_some() {
                prefs.club_table_started
            } else {
                prefs.table_alerts
            }
        }
        "CLUB_JOIN_REQUEST" | "TOURNAMENT_ENTRY_REQUEST" => prefs.club_join_requests,
        "CLUB_JOIN_DECISION" | "CLUB_ROLE_CHANGED" | "CLUB_MEMBER_REMOVED" => {
            prefs.membership_updates
        }
        "CLUB_LEDGER_CLOSED" => prefs.ledger_updates,
        "TABLE_PLAYER_KICKED"
        | "LOW_HOSTING_CREDITS"
        | "TABLE_BUYIN_REQUEST"
        | "TABLE_BUYIN_DECISION"
        | "TABLE_RECOVERED"
        | "TOURNAMENT_STARTED"
        | "TOURNAMENT_STARTING_SOON"
        | "TOURNAMENT_RESUMED"
        | "TOURNAMENT_TABLE_MOVED"
        | "TOURNAMENT_FINAL_TABLE"
        | "TOURNAMENT_FINISHED"
        | "TOURNAMENT_CANCELLED"
        | "TOURNAMENT_ANNOUNCEMENT"
        | "TOURNAMENT_ENTRY_APPROVED"
        | "TOURNAMENT_ENTRY_REJECTED"
        | "TOURNAMENT_ENTRY_REMOVED" => prefs.table_alerts,
        _ => true,
    }
}

/// Android notification channel ID mapped from notification event kind.
#[must_use]
pub fn channel_id_for_kind(kind: &str) -> &'static str {
    match kind {
        "CLUB_TABLE_STARTED"
        | "CLUB_GAME_SCHEDULED"
        | "CLUB_GAME_REMINDER"
        | "TABLE_RESUMED"
        | "TABLE_RECOVERED"
        | "TOURNAMENT_CREATED"
        | "TOURNAMENT_STARTED"
        | "TOURNAMENT_STARTING_SOON"
        | "TOURNAMENT_RESUMED"
        | "TOURNAMENT_FINAL_TABLE"
        | "TOURNAMENT_TABLE_MOVED"
        | "TOURNAMENT_FINISHED"
        | "TOURNAMENT_CANCELLED"
        | "TOURNAMENT_ANNOUNCEMENT"
        | "TOURNAMENT_ENTRY_REMOVED" => "club_games",
        "CLUB_JOIN_REQUEST"
        | "CLUB_JOIN_DECISION"
        | "TABLE_BUYIN_REQUEST"
        | "TABLE_BUYIN_DECISION"
        | "TOURNAMENT_ENTRY_REQUEST"
        | "TOURNAMENT_ENTRY_APPROVED"
        | "TOURNAMENT_ENTRY_REJECTED" => "club_requests",
        _ => "club_updates",
    }
}
