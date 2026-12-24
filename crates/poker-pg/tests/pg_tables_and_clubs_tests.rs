//! PostgreSQL integration tests for `PgTableRepo` and `PgClubRepo`.
//!
//! Covers:
//! - `PgTableRepo` `bomb_pot_rule` (`Manual` and `EveryNHands`) round-trip persistence across load
//! - `PgClubRepo::request_join_by_code` and `PgClubRepo::decide_join_request` (approve & reject)

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use poker_auth::{ClubId as AuthClubId, JwtConfig, Timestamp};
use poker_billing::TableTier;
use poker_clubs::ClubError;
use poker_core::{BombPotRule, ClubId, TableConfig, TableId, UserId, Variant};
use poker_pg::{
    connect_and_migrate, PersistedTableRecord, PgAuthRepo, PgClubRepo, PgPoolConfig, PgTableRepo,
    UpdateClubSettingsPatch,
};
use sqlx::PgPool;

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn unique_u64() -> u64 {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    ((millis % 1_000_000_000_000) * 1_000) + (seq % 1_000) + 300_000
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

async fn setup_pool() -> Option<PgPool> {
    let database_url = match std::env::var("DATABASE_URL") {
        Ok(url) if !url.trim().is_empty() => url,
        _ => {
            if std::env::var("CI").is_ok() {
                panic!(
                    "DATABASE_URL must be set when CI is set (poker-pg pg_tables_and_clubs_tests cannot skip in CI)"
                );
            }
            eprintln!("skipping poker-pg pg_tables_and_clubs_tests: DATABASE_URL is not set");
            return None;
        }
    };
    Some(
        connect_and_migrate(&PgPoolConfig::new(database_url))
            .await
            .expect("connect_and_migrate"),
    )
}

fn sample_auth_repo(pool: PgPool) -> Arc<PgAuthRepo> {
    let jwt = JwtConfig {
        issuer: "poker-pg-tables-clubs-test".to_owned(),
        secret: b"pg-tables-clubs-test-secret-32b!!".to_vec(),
        access_ttl_secs: 900,
        refresh_ttl_secs: 3600,
    };
    Arc::new(PgAuthRepo::new(pool, jwt))
}

fn table_record_with_bomb_pot(
    table_id: u64,
    club_id: u64,
    owner_id: u64,
    rule: Option<BombPotRule>,
    created_at_ms: u64,
) -> PersistedTableRecord {
    PersistedTableRecord {
        table_id: TableId(table_id),
        table_name: format!("BombPot-{table_id}"),
        club_id: Some(ClubId(club_id)),
        owner_id: UserId(owner_id),
        launched_by: UserId(owner_id),
        tier: TableTier::Standard,
        region: "iad".to_owned(),
        room_code: None,
        config: TableConfig {
            variant: Variant::Nlh,
            max_seats: 6,
            small_blind: 10,
            big_blind: 20,
            ante: 0,
            big_blind_ante: false,
            min_buyin: 400,
            max_buyin: 2_000,
            action_clock_ms: Some(15_000),
            timebank_initial_ms: 20_000,
            timebank_max_chips: 3,
            timebank_replenish_hands: 10,
            disconnect_grace_ms: 30_000,
            allow_utg_straddle: true,
            allow_mississippi_straddle: false,
            allow_run_it_twice: true,
            bomb_pot_rule: rule,
            allow_rabbit_hunt: true,
            require_buyin_approval: false,
            club_pool_bps: 0,
            club_pool_cap_chips: 0,
            club_pool_no_flop_no_drop: true,
            tournament_mode: false,
        },
        created_at_ms,
        status: "Active".to_owned(),
        terminated_at_ms: None,
        pending_terminate: false,
        pending_chip_requests_json: serde_json::Value::Array(Vec::new()),
        next_chip_request_id: 1,
        is_quick_seat: false,
        club_pool_collected: 0,
        co_host_user_ids_json: serde_json::Value::Array(Vec::new()),
    }
}

#[tokio::test]
async fn table_bomb_pot_rule_round_trips_across_load() {
    let Some(pool) = setup_pool().await else {
        return;
    };
    let auth = sample_auth_repo(pool.clone());
    let clubs = PgClubRepo::new(pool.clone(), auth.clone());
    let tables = PgTableRepo::new(pool);

    let now = now_secs();
    let now_ms = now * 1_000;
    let (owner_uid, _) = auth
        .upsert_social_binding(
            "google",
            &format!("pgtbl-owner-{}", unique_u64()),
            "TableOwner",
            None,
            false,
            false,
            Timestamp::from_secs(now),
        )
        .await
        .expect("create owner");

    let club_id = AuthClubId(unique_u64());
    clubs
        .create_club(
            club_id,
            owner_uid,
            "Bomb Pot Club",
            "Owner",
            Timestamp::from_secs(now),
            None,
        )
        .await
        .expect("create club");

    let manual_rule = BombPotRule::Manual {
        ante: 50,
        double_board: true,
    };
    let every_n_rule = BombPotRule::EveryNHands {
        n: 5,
        ante: 100,
        double_board: false,
    };

    let t_manual = unique_u64();
    let t_every_n = unique_u64();
    tables
        .save_table(&table_record_with_bomb_pot(
            t_manual,
            club_id.0,
            owner_uid.0,
            Some(manual_rule),
            now_ms,
        ))
        .await
        .expect("save manual bomb pot table");
    tables
        .save_table(&table_record_with_bomb_pot(
            t_every_n,
            club_id.0,
            owner_uid.0,
            Some(every_n_rule),
            now_ms + 1,
        ))
        .await
        .expect("save every-n bomb pot table");

    let loaded_manual = tables
        .get_table_record(TableId(t_manual))
        .await
        .expect("load manual table")
        .expect("manual table exists");
    assert_eq!(loaded_manual.config.bomb_pot_rule, Some(manual_rule));

    let loaded_every_n = tables
        .get_table_record(TableId(t_every_n))
        .await
        .expect("load every-n table")
        .expect("every-n table exists");
    assert_eq!(loaded_every_n.config.bomb_pot_rule, Some(every_n_rule));

    let active = tables.list_tables().await.expect("list_tables");
    assert_eq!(
        active
            .iter()
            .find(|r| r.table_id == TableId(t_manual))
            .expect("manual in list_tables")
            .config
            .bomb_pot_rule,
        Some(manual_rule)
    );
    assert_eq!(
        active
            .iter()
            .find(|r| r.table_id == TableId(t_every_n))
            .expect("every-n in list_tables")
            .config
            .bomb_pot_rule,
        Some(every_n_rule)
    );
}

#[tokio::test]
async fn club_request_join_by_code_and_decide_join_request() {
    let Some(pool) = setup_pool().await else {
        return;
    };
    let auth = sample_auth_repo(pool.clone());
    let clubs = PgClubRepo::new(pool, auth.clone());

    let now = now_secs();
    let ts = Timestamp::from_secs(now);
    let (owner_uid, _) = auth
        .upsert_social_binding(
            "google",
            &format!("pgclub-owner-{}", unique_u64()),
            "ClubOwner",
            None,
            false,
            false,
            ts,
        )
        .await
        .expect("create owner");
    let (applicant_approve, _) = auth
        .upsert_social_binding(
            "google",
            &format!("pgclub-app1-{}", unique_u64()),
            "ApplicantOne",
            None,
            false,
            false,
            ts,
        )
        .await
        .expect("create applicant1");
    let (applicant_reject, _) = auth
        .upsert_social_binding(
            "google",
            &format!("pgclub-app2-{}", unique_u64()),
            "ApplicantTwo",
            None,
            false,
            false,
            ts,
        )
        .await
        .expect("create applicant2");

    let club_id = AuthClubId(unique_u64());
    clubs
        .create_club(
            club_id,
            owner_uid,
            "Approval Queue Club",
            "OwnerNick",
            ts,
            Some(UpdateClubSettingsPatch {
                auto_approve_join_requests: Some(false),
                ..UpdateClubSettingsPatch::default()
            }),
        )
        .await
        .expect("create club");

    let invite = clubs
        .create_or_get_active_invite(club_id, owner_uid, ts)
        .await
        .expect("create invite");
    assert_eq!(invite.club_code.len(), 8);

    let preview = clubs
        .get_invite_preview(&invite.club_code.to_ascii_lowercase())
        .await
        .expect("get_invite_preview");
    assert_eq!(preview.club_id, club_id);
    assert_eq!(preview.club_code, invite.club_code);

    // Join requests via code start Pending (handles lowercase & surrounding whitespace).
    let padded_code = format!(" {} ", invite.club_code.to_ascii_lowercase());
    let join1 = clubs
        .request_join_by_code(&padded_code, applicant_approve, Some("Alice"), ts)
        .await
        .expect("request_join_by_code applicant1");
    assert_eq!(join1.status, "Pending");
    assert_eq!(join1.role, "Member");
    assert_eq!(join1.nickname, "Alice");

    let join2 = clubs
        .request_join_by_code(&invite.club_code, applicant_reject, Some("Bob"), ts)
        .await
        .expect("request_join_by_code applicant2");
    assert_eq!(join2.status, "Pending");

    let members_before = clubs
        .list_club_members(club_id, owner_uid)
        .await
        .expect("list_club_members before");
    assert_eq!(members_before.len(), 3);

    // Pending member cannot decide join requests.
    let err_pending = clubs
        .decide_join_request(club_id, applicant_approve, applicant_reject, true)
        .await
        .expect_err("pending member cannot approve");
    assert!(matches!(err_pending, ClubError::MembershipPending(uid) if uid == applicant_approve));

    // Owner approves applicant1.
    clubs
        .decide_join_request(club_id, owner_uid, applicant_approve, true)
        .await
        .expect("approve applicant1");
    // Regular active member also cannot decide join requests.
    let err_unauth = clubs
        .decide_join_request(club_id, applicant_approve, applicant_reject, true)
        .await
        .expect_err("regular member cannot approve");
    assert!(matches!(err_unauth, ClubError::Unauthorized(_)));
    let active_ids = clubs
        .list_active_member_ids(club_id)
        .await
        .expect("list_active_member_ids");
    assert!(active_ids.contains(&owner_uid));
    assert!(active_ids.contains(&applicant_approve));
    assert!(!active_ids.contains(&applicant_reject));

    // Owner rejects applicant2 (removes pending row).
    clubs
        .decide_join_request(club_id, owner_uid, applicant_reject, false)
        .await
        .expect("reject applicant2");
    let members_after = clubs
        .list_club_members(club_id, owner_uid)
        .await
        .expect("list_club_members after");
    assert_eq!(members_after.len(), 2);
    assert!(members_after.iter().all(|m| m.user_id != applicant_reject));

    // Deciding an already-removed request returns NotAMember.
    let err_missing = clubs
        .decide_join_request(club_id, owner_uid, applicant_reject, true)
        .await
        .expect_err("second decide should fail");
    assert!(matches!(err_missing, ClubError::NotAMember(uid) if uid == applicant_reject));
}
