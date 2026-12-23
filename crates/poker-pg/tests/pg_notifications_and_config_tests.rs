//! PostgreSQL integration tests for `PgNotificationRepo` and `PgRemoteConfigRepo`.
//!
//! Covers:
//! - `action_required` classification stored in Postgres
//! - 24h ephemeral FYI unread badge TTL exclusion while retaining inbox visibility
//! - `mark_context_read` clearing only matching non-action-required items
//! - `resolve_by_tournament` resolving matching action items with label and timestamp
//! - `PgRemoteConfigRepo` upsert/get/version increment

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use poker_pg::{
    connect_and_migrate, NewNotification, PgNotificationRepo, PgPoolConfig, PgRemoteConfigRepo,
    EPHEMERAL_FYI_BADGE_TTL_SECS,
};
use serde_json::json;
use sqlx::PgPool;

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn unique_u64() -> u64 {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    ((millis % 1_000_000_000_000) * 1_000) + (seq % 1_000) + 200_000
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

async fn setup_pool() -> Option<PgPool> {
    let database_url = match std::env::var("DATABASE_URL") {
        Ok(url) if !url.trim().is_empty() => url,
        _ => {
            if std::env::var("CI").is_ok() {
                panic!(
                    "DATABASE_URL must be set when CI is set (poker-pg pg_notifications_and_config_tests cannot skip in CI)"
                );
            }
            eprintln!("skipping poker-pg pg_notifications_and_config_tests: DATABASE_URL is not set");
            return None;
        }
    };
    Some(
        connect_and_migrate(&PgPoolConfig::new(database_url))
            .await
            .expect("connect_and_migrate"),
    )
}

#[tokio::test]
async fn notifications_action_required_ephemeral_ttl_resolve_and_context_read() {
    let Some(pool) = setup_pool().await else {
        return;
    };
    let repo = PgNotificationRepo::new(pool);

    let uid = unique_u64();
    let applicant = unique_u64();
    let club_id = unique_u64();
    let table_id = unique_u64();
    let tourney_id = unique_u64() as i64;
    let now = now_secs();
    let expired_ts = now - EPHEMERAL_FYI_BADGE_TTL_SECS - 60;

    // 1. Club join request (action_required = true).
    let join_req = repo
        .insert_notification(&NewNotification {
            user_id: uid,
            kind: "CLUB_JOIN_REQUEST".to_owned(),
            club_id: Some(club_id),
            table_id: None,
            title: "Join Request".to_owned(),
            body: "Player requested to join".to_owned(),
            payload_json: json!({ "applicant_user_id": applicant }),
            created_at_secs: now,
        })
        .await
        .expect("insert join req");
    assert!(join_req.action_required);
    assert!(!join_req.is_read);

    // 2. Tournament entry request (action_required = true).
    let tourney_req = repo
        .insert_notification(&NewNotification {
            user_id: uid,
            kind: "TOURNAMENT_ENTRY_REQUEST".to_owned(),
            club_id: Some(club_id),
            table_id: None,
            title: "Entry Request".to_owned(),
            body: "Player requested tournament entry".to_owned(),
            payload_json: json!({
                "tournament_id": tourney_id,
                "applicant_user_id": applicant,
            }),
            created_at_secs: now,
        })
        .await
        .expect("insert tourney entry req");
    assert!(tourney_req.action_required);

    // 3. Fresh ephemeral FYI (counts in unread badge).
    let fresh_fyi = repo
        .insert_notification(&NewNotification {
            user_id: uid,
            kind: "CLUB_TABLE_STARTED".to_owned(),
            club_id: Some(club_id),
            table_id: Some(table_id),
            title: "Table Started".to_owned(),
            body: "New cash game open".to_owned(),
            payload_json: json!({}),
            created_at_secs: now,
        })
        .await
        .expect("insert fresh fyi");
    assert!(!fresh_fyi.action_required);

    // 4. Expired (>24h) ephemeral FYI (excluded from unread badge, kept in inbox list).
    let expired_fyi = repo
        .insert_notification(&NewNotification {
            user_id: uid,
            kind: "CLUB_TABLE_STARTED".to_owned(),
            club_id: Some(club_id),
            table_id: Some(table_id),
            title: "Old Table Started".to_owned(),
            body: "Yesterday's table".to_owned(),
            payload_json: json!({}),
            created_at_secs: expired_ts,
        })
        .await
        .expect("insert expired fyi");
    assert!(!expired_fyi.action_required);

    // 5. Old non-ephemeral FYI (still counts in unread badge past 24h).
    let old_ledger = repo
        .insert_notification(&NewNotification {
            user_id: uid,
            kind: "CLUB_LEDGER_CLOSED".to_owned(),
            club_id: Some(club_id),
            table_id: None,
            title: "Ledger Closed".to_owned(),
            body: "Weekly settlement complete".to_owned(),
            payload_json: json!({}),
            created_at_secs: expired_ts,
        })
        .await
        .expect("insert old ledger fyi");
    assert!(!old_ledger.action_required);

    // 6. Tournament announcement FYI (non-action-required, cleared by mark_context_read).
    let announcement = repo
        .insert_notification(&NewNotification {
            user_id: uid,
            kind: "TOURNAMENT_ANNOUNCEMENT".to_owned(),
            club_id: Some(club_id),
            table_id: None,
            title: "Late Reg Closing".to_owned(),
            body: "5 minutes left".to_owned(),
            payload_json: json!({ "tournament_id": tourney_id }),
            created_at_secs: now,
        })
        .await
        .expect("insert announcement");
    assert!(!announcement.action_required);

    // Inbox contains all 6 rows; unread_count excludes only expired ephemeral FYI (= 5).
    let (items, unread, action_required) = repo
        .list_notifications_with_counts(uid, 20)
        .await
        .expect("list_notifications_with_counts");
    assert_eq!(items.len(), 6);
    assert_eq!(unread, 5);
    assert_eq!(action_required, 2);

    // mark_context_read(tournament_id) clears only the non-action-required tournament FYI.
    let unread_after_ctx = repo
        .mark_context_read(uid, None, None, Some(tourney_id))
        .await
        .expect("mark_context_read");
    assert_eq!(unread_after_ctx, 4);
    let (_, action_after_ctx) = repo.badge_counts(uid).await.expect("badge_counts after ctx");
    assert_eq!(action_after_ctx, 2);

    // resolve_by_tournament resolves the matching TOURNAMENT_ENTRY_REQUEST once.
    let resolved_count = repo
        .resolve_by_tournament(
            tourney_id,
            &["TOURNAMENT_ENTRY_REQUEST"],
            Some(uid),
            Some(applicant),
            "Approved",
            now + 5,
        )
        .await
        .expect("resolve_by_tournament");
    assert_eq!(resolved_count, 1);

    // Idempotent second resolve affects 0 rows.
    let resolved_again = repo
        .resolve_by_tournament(
            tourney_id,
            &["TOURNAMENT_ENTRY_REQUEST"],
            Some(uid),
            Some(applicant),
            "Approved",
            now + 10,
        )
        .await
        .expect("resolve_by_tournament second");
    assert_eq!(resolved_again, 0);

    let (items_after, unread_after, action_after) = repo
        .list_notifications_with_counts(uid, 20)
        .await
        .expect("list_notifications_with_counts after resolve");
    assert_eq!(unread_after, 3);
    assert_eq!(action_after, 1);

    let resolved_item = items_after
        .iter()
        .find(|n| n.notification_id == tourney_req.notification_id)
        .expect("resolved notification still in inbox");
    assert!(resolved_item.is_read);
    assert_eq!(resolved_item.resolved_at_secs, Some(now + 5));
    assert_eq!(resolved_item.resolution_label.as_deref(), Some("Approved"));

    let still_unread_join = items_after
        .iter()
        .find(|n| n.notification_id == join_req.notification_id)
        .expect("join req present");
    assert!(!still_unread_join.is_read);
    assert_eq!(still_unread_join.resolved_at_secs, None);
}

#[tokio::test]
async fn remote_config_upsert_get_and_version_increment() {
    let Some(pool) = setup_pool().await else {
        return;
    };
    let repo = PgRemoteConfigRepo::new(pool);

    let key = format!("pg-test-cfg-{}", unique_u64());
    let now = now_secs();

    assert_eq!(repo.get_patch(&key).await.expect("initial get_patch"), None);

    let patch_v1 = json!({
        "stats_trial_days": 7,
        "enabled": true
    });
    let v1 = repo
        .upsert_patch(&key, patch_v1.clone(), Some("admin-test"), now)
        .await
        .expect("upsert v1");
    assert_eq!(v1, 1);
    assert_eq!(
        repo.get_patch(&key).await.expect("get v1"),
        Some((1, patch_v1))
    );

    let patch_v2 = json!({
        "stats_trial_days": 14,
        "enabled": false,
        "banner": "maintenance"
    });
    let v2 = repo
        .upsert_patch(&key, patch_v2.clone(), Some("ops-test"), now + 30)
        .await
        .expect("upsert v2");
    assert_eq!(v2, 2);
    assert_eq!(
        repo.get_patch(&key).await.expect("get v2"),
        Some((2, patch_v2))
    );
}
