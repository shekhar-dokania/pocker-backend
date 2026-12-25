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

#[tokio::test]
async fn schedule_timezone_validation_formatting_and_dst_safe_weekly_rollover() {
    let Some(pool) = setup_pool().await else {
        return;
    };
    let sched_repo = poker_pg::PgClubScheduleRepo::new(pool.clone());

    // 1. IANA timezone canonicalization and rejection of invalid names.
    let canon = poker_pg::validate_iana_timezone(&pool, "america/los_angeles")
        .await
        .expect("valid IANA tz");
    assert_eq!(canon, "America/Los_Angeles");
    assert!(poker_pg::validate_iana_timezone(&pool, "Mars/Olympus")
        .await
        .is_err());

    // 2. DST-accurate instant formatting (PST in Dec vs PDT in July).
    // 2026-12-26T05:00:00Z == 2026-12-25 9:00 PM PST
    let winter_ms: i64 = 1_798_261_200_000;
    let winter_fmt = poker_pg::format_timestamp_in_tz(&pool, winter_ms, "America/Los_Angeles")
        .await
        .expect("format winter");
    assert!(winter_fmt.contains("9:00 PM PST"), "got: {winter_fmt}");

    // 2026-07-04T04:00:00Z == 2026-07-03 9:00 PM PDT
    let summer_ms: i64 = 1_783_137_600_000;
    let summer_fmt = poker_pg::format_timestamp_in_tz(&pool, summer_ms, "America/Los_Angeles")
        .await
        .expect("format summer");
    assert!(summer_fmt.contains("9:00 PM PDT"), "got: {summer_fmt}");

    // 3. DST spring-forward weekly rollover keeps wall-clock 9:00 PM in America/Los_Angeles:
    // US DST spring-forward 2026 is Sunday March 8, 2026.
    // Friday March 6, 2026 9:00 PM PST == 2026-03-07T05:00:00Z (1772859600000 ms).
    // Next Friday March 13, 2026 9:00 PM PDT == 2026-03-14T04:00:00Z (1773460800000 ms) — 167 hours later!
    let auth = std::sync::Arc::new(poker_pg::PgAuthRepo::new(
        pool.clone(),
        poker_auth::JwtConfig {
            issuer: "pg-tz-test".to_owned(),
            secret: b"pg-tz-test-secret-key-32-bytes!!!!".to_vec(),
            access_ttl_secs: 900,
            refresh_ttl_secs: 3600,
        },
    ));
    let clubs = poker_pg::PgClubRepo::new(pool.clone(), auth.clone());
    let (owner_uid, _) = auth
        .upsert_user_binding(
            "google",
            &format!("tz-owner-{}", unique_u64()),
            "TzHost",
            None,
            None,
            Timestamp::from_secs(1_772_850_000),
        )
        .await
        .unwrap();
    let club_id = AuthClubId(unique_u64());
    clubs
        .create_club(
            club_id,
            owner_uid,
            "DST Test Club",
            "TzHost",
            Timestamp::from_secs(1_772_850_000),
            None,
        )
        .await
        .unwrap();

    let mar6_pst_ms: i64 = sqlx::query_scalar(
        "SELECT (EXTRACT(EPOCH FROM TIMESTAMP '2026-03-07 05:00:00+00') * 1000)::bigint",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let expected_mar13_pdt_ms: i64 = sqlx::query_scalar(
        "SELECT (EXTRACT(EPOCH FROM TIMESTAMP '2026-03-14 04:00:00+00') * 1000)::bigint",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let code = format!("TZ{}", unique_u64() % 1_000_000);
    let created = sched_repo
        .create_schedule(
            &poker_pg::CreateClubScheduleParams {
                club_id: club_id.0 as i64,
                created_by: owner_uid.0 as i64,
                title: "Friday PT Home Game".to_owned(),
                variant: "NLH".to_owned(),
                small_blind: 10,
                big_blind: 20,
                max_seats: 9,
                scheduled_start_ms: mar6_pst_ms,
                recurrence: "weekly".to_owned(),
                timezone: "America/Los_Angeles".to_owned(),
                created_at_ms: mar6_pst_ms - 86_400_000,
                invite_code: code.clone(),
            },
            20,
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(created.timezone, "America/Los_Angeles");

    // Advance clock 3 hours past Mar 6 9:00 PM PST -> should roll over to Mar 13 9:00 PM PDT (NOT 10:00 PM PDT!).
    let rolled = sched_repo
        .rollover_expired_weekly(mar6_pst_ms + 3 * 3_600_000, 2 * 3_600_000, 7 * 86_400_000)
        .await
        .unwrap();
    assert_eq!(rolled, 1);

    let after = sched_repo
        .get_active_view(created.id, club_id.0 as i64, owner_uid.0 as i64, true)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        after.scheduled_start_ms, expected_mar13_pdt_ms,
        "weekly rollover must preserve 9:00 PM PDT across spring-forward DST"
    );

    // 4. Editing a schedule updates fields, preserves invite_code + RSVPs, and resets reminder_sent_for_ms on time change.
    sched_repo
        .upsert_rsvp(created.id, club_id.0 as i64, owner_uid.0 as i64, "in", mar6_pst_ms, true)
        .await
        .unwrap()
        .unwrap();
    assert!(sched_repo
        .mark_reminder_sent(created.id, expected_mar13_pdt_ms)
        .await
        .unwrap());
    let rescheduled_ms = expected_mar13_pdt_ms + 3_600_000;
    let updated = sched_repo
        .update_schedule(
            &poker_pg::UpdateClubScheduleParams {
                schedule_id: created.id,
                club_id: club_id.0 as i64,
                title: "Friday Late PT Game".to_owned(),
                variant: "PLO4".to_owned(),
                small_blind: 25,
                big_blind: 50,
                max_seats: 6,
                scheduled_start_ms: rescheduled_ms,
                recurrence: "once".to_owned(),
                timezone: "America/New_York".to_owned(),
            },
            owner_uid.0 as i64,
            true,
        )
        .await
        .unwrap()
        .expect("updated schedule");
    assert_eq!(updated.previous_start_ms, expected_mar13_pdt_ms);
    assert_eq!(updated.previous_timezone, "America/Los_Angeles");
    assert_eq!(updated.view.title, "Friday Late PT Game");
    assert_eq!(updated.view.variant, "PLO4");
    assert_eq!(updated.view.small_blind, 25);
    assert_eq!(updated.view.big_blind, 50);
    assert_eq!(updated.view.max_seats, 6);
    assert_eq!(updated.view.scheduled_start_ms, rescheduled_ms);
    assert_eq!(updated.view.recurrence, "once");
    assert_eq!(updated.view.timezone, "America/New_York");
    assert_eq!(updated.view.invite_code, code);
    assert_eq!(updated.view.in_count, 1);
    let reminder_after: Option<i64> =
        sqlx::query_scalar("SELECT reminder_sent_for_ms FROM club_game_schedules WHERE id = $1")
            .bind(created.id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(reminder_after, None);
}

#[tokio::test]
async fn plo5_table_config_roundtrip_and_guardrail_migration_backfill() {
    let Some(pool) = setup_pool().await else {
        return;
    };
    let auth = sample_auth_repo(pool.clone());
    let clubs = PgClubRepo::new(pool.clone(), auth.clone());
    let tables = PgTableRepo::new(pool.clone());

    let now = now_secs();
    let now_ms = now * 1_000;
    let (owner_uid, _) = auth
        .upsert_social_binding(
            "google",
            &format!("pgplo5-owner-{}", unique_u64()),
            "Plo5Owner",
            None,
            false,
            false,
            Timestamp::from_secs(now),
        )
        .await
        .expect("create owner");

    let club_plo4 = AuthClubId(unique_u64());
    clubs
        .create_club(
            club_plo4,
            owner_uid,
            "PLO4 Club",
            "Owner",
            Timestamp::from_secs(now),
            None,
        )
        .await
        .expect("create club_plo4");

    let club_nlh_only = AuthClubId(unique_u64());
    clubs
        .create_club(
            club_nlh_only,
            owner_uid,
            "NLH Only Club",
            "Owner",
            Timestamp::from_secs(now),
            None,
        )
        .await
        .expect("create club_nlh_only");

    // Simulate legacy guardrails before migration 0042.
    sqlx::query(
        "UPDATE clubs SET guardrails_json = jsonb_set(guardrails_json, '{allowed_variants}', '[\"Nlh\",\"Plo4\",\"Roe\"]'::jsonb) WHERE club_id = $1",
    )
    .bind(club_plo4.0 as i64)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE clubs SET guardrails_json = jsonb_set(guardrails_json, '{allowed_variants}', '[\"Nlh\"]'::jsonb) WHERE club_id = $1",
    )
    .bind(club_nlh_only.0 as i64)
    .execute(&pool)
    .await
    .unwrap();

    // Execute migration 0042 SQL twice (idempotent check).
    let sql = include_str!("../../../migrations/0042_club_guardrails_plo5.sql");
    sqlx::raw_sql(sql).execute(&pool).await.unwrap();
    sqlx::raw_sql(sql).execute(&pool).await.unwrap();

    let plo4_variants: serde_json::Value =
        sqlx::query_scalar("SELECT guardrails_json->'allowed_variants' FROM clubs WHERE club_id = $1")
            .bind(club_plo4.0 as i64)
            .fetch_one(&pool)
            .await
            .unwrap();
    let plo4_arr = plo4_variants.as_array().unwrap();
    assert_eq!(
        plo4_arr
            .iter()
            .filter(|v| v.as_str() == Some("Plo5"))
            .count(),
        1
    );

    let nlh_variants: serde_json::Value =
        sqlx::query_scalar("SELECT guardrails_json->'allowed_variants' FROM clubs WHERE club_id = $1")
            .bind(club_nlh_only.0 as i64)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(nlh_variants, serde_json::json!(["Nlh"]));

    // Round-trip a PLO5 table record through PgTableRepo.
    let mut rec = table_record_with_bomb_pot(unique_u64(), club_plo4.0, owner_uid.0, None, now_ms);
    rec.config.variant = Variant::Plo5;
    tables.save_table(&rec).await.expect("save plo5 table");
    let loaded = tables
        .get_table_record(rec.table_id)
        .await
        .expect("get plo5 table")
        .expect("find inserted plo5 table");
    assert_eq!(loaded.config.variant, Variant::Plo5);
}
