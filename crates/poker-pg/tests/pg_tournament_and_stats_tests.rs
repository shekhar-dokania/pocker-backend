//! PostgreSQL integration tests for `PgTournamentRepo` and `PgStatsRepo`.
//!
//! Covers:
//! - `PgTournamentRepo::save_full_state` preserving `invite_code` and `allow_guest_link`
//! - `PgTournamentRepo::list_entries_for_tournaments` and `list_tables_for_tournaments`
//! - `PgStatsRepo::ingest_hand_record` batched `UNNEST` idempotency and additive `ON CONFLICT` updates
//! - Free vs Pro stats queries & entitlements (`get_entitlement`, `activate_trial`, `redeem_credit_pass`)
//! - `PgStatsRepo::upsert_note`, `get_note`, and `list_notes_for_targets`

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use poker_auth::{ClubId as AuthClubId, JwtConfig, Timestamp};
use poker_core::{
    Card, ClubId, CompletedHandRecord, HandCategory, HandId, HandParticipantRecord,
    HandTimelineEntry, Street, TableId, TimelineEventKind, UserId, Variant,
};
use poker_pg::{
    connect_and_migrate, PersistedTournament, PersistedTournamentEntry, PersistedTournamentTable,
    PgAuthRepo, PgClubRepo, PgPoolConfig, PgStatsRepo, PgTournamentRepo, StatsRepoError,
};
use poker_tournaments::{
    BlindLevel, BlindSpeed, BountyMode, PayoutScheme, TournamentConfig, TournamentEntryMode,
    TournamentStartMode,
};
use sqlx::PgPool;

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn unique_u64() -> u64 {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    // Keep safely positive inside signed BIGINT (i64::MAX).
    ((millis % 1_000_000_000_000) * 1_000) + (seq % 1_000) + 100_000
}

fn unique_invite_code() -> String {
    const ALPHABET: &[u8; 32] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
    let mut seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64
        ^ TEST_SEQ.fetch_add(1, Ordering::Relaxed).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    let mut out = String::with_capacity(8);
    for _ in 0..8 {
        out.push(char::from(ALPHABET[(seed & 31) as usize]));
        seed = seed.rotate_right(5) ^ 0x517C_C1B7_2722_0A95;
    }
    out
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn card(s: &str) -> Card {
    s.parse::<Card>().expect("valid card")
}

async fn setup_pool() -> Option<PgPool> {
    let database_url = match std::env::var("DATABASE_URL") {
        Ok(url) if !url.trim().is_empty() => url,
        _ => {
            if std::env::var("CI").is_ok() {
                panic!(
                    "DATABASE_URL must be set when CI is set (poker-pg pg_tournament_and_stats_tests cannot skip in CI)"
                );
            }
            eprintln!("skipping poker-pg pg_tournament_and_stats_tests: DATABASE_URL is not set");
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
        issuer: "poker-pg-tourney-stats-test".to_owned(),
        secret: b"pg-tourney-stats-test-secret-32b!".to_vec(),
        access_ttl_secs: 900,
        refresh_ttl_secs: 3600,
    };
    Arc::new(PgAuthRepo::new(pool, jwt))
}

fn sample_tournament_config(allow_guest_link: bool) -> TournamentConfig {
    let levels = vec![BlindLevel {
        level: 1,
        small_blind: 25,
        big_blind: 50,
        ante: 0,
        big_blind_ante: false,
        duration_secs: 600,
        is_break: false,
    }];
    TournamentConfig {
        variant: Variant::Nlh,
        table_size: 9,
        min_players: 2,
        max_players: 18,
        starting_stack: 10_000,
        buyin_chips: 1_000,
        start_mode: TournamentStartMode::Sng,
        scheduled_start_ms: None,
        entry_mode: TournamentEntryMode::Freezeout,
        max_reentries: 0,
        late_reg_levels: 0,
        rebuy_levels: 0,
        rebuy_chips: 0,
        addon_chips: 0,
        addon_cost_chips: 0,
        bounty_mode: BountyMode::None,
        bounty_chips: 0,
        blind_speed: BlindSpeed::Regular,
        blind_levels: levels,
        payout_scheme: PayoutScheme::WinnerTakeAll,
        action_clock_ms: 15_000,
        timebank_initial_ms: 30_000,
        timebank_max_chips: 3,
        require_approval: false,
        club_pool_entry_bps: 0,
        allow_guest_link,
        timezone: None,
    }
}

fn sample_completed_hand(
    hand_id: u64,
    table_id: u64,
    club_id: u64,
    u1: u64,
    u2: u64,
    u3: u64,
) -> CompletedHandRecord {
    CompletedHandRecord {
        hand_id: HandId(hand_id),
        timestamp_ms: 1_750_000_000_000 + hand_id,
        table_id: TableId(table_id),
        club_id: Some(ClubId(club_id)),
        variant: Variant::Nlh,
        small_blind: 10,
        big_blind: 20,
        ante: 0,
        big_blind_ante: false,
        straddle: None,
        is_bomb_pot: false,
        is_double_board: false,
        is_run_it_twice: false,
        dealer_seat: 0,
        board_a: vec![card("As"), card("Kd"), card("7c"), card("2h"), card("3s")],
        board_b: None,
        participants: vec![
            HandParticipantRecord {
                seat: 0,
                player_id: UserId(u1),
                display_name: "Hero".to_owned(),
                starting_stack: 2_000,
                ending_stack: 2_250,
                net_delta: 250,
                dealt_hole_cards: vec![card("Ah"), card("Qh")],
                revealed_mask: 0b11,
            },
            HandParticipantRecord {
                seat: 1,
                player_id: UserId(u2),
                display_name: "Villain".to_owned(),
                starting_stack: 500,
                ending_stack: 250,
                net_delta: -250,
                dealt_hole_cards: vec![card("9c"), card("8c")],
                revealed_mask: 0b00,
            },
            HandParticipantRecord {
                seat: 2,
                player_id: UserId(u3),
                display_name: "BBPlayer".to_owned(),
                starting_stack: 4_000,
                ending_stack: 4_000,
                net_delta: 0,
                dealt_hole_cards: vec![card("2d"), card("7d")],
                revealed_mask: 0b11,
            },
        ],
        timeline: vec![
            HandTimelineEntry {
                street: Street::Preflop,
                kind: TimelineEventKind::PostBlind {
                    seat: 1,
                    amount: 10,
                    is_small_blind: true,
                },
            },
            HandTimelineEntry {
                street: Street::Preflop,
                kind: TimelineEventKind::PostBlind {
                    seat: 2,
                    amount: 20,
                    is_small_blind: false,
                },
            },
            HandTimelineEntry {
                street: Street::Preflop,
                kind: TimelineEventKind::RaiseTo { seat: 0, amount: 60 },
            },
            HandTimelineEntry {
                street: Street::Preflop,
                kind: TimelineEventKind::Call { seat: 1, amount: 50 },
            },
            HandTimelineEntry {
                street: Street::Preflop,
                kind: TimelineEventKind::Fold { seat: 2 },
            },
            HandTimelineEntry {
                street: Street::Flop,
                kind: TimelineEventKind::BoardDealt {
                    board_index: 0,
                    cards: vec![card("As"), card("Kd"), card("7c")],
                },
            },
            HandTimelineEntry {
                street: Street::Flop,
                kind: TimelineEventKind::Check { seat: 1 },
            },
            HandTimelineEntry {
                street: Street::Flop,
                kind: TimelineEventKind::Bet { seat: 0, amount: 65 },
            },
            HandTimelineEntry {
                street: Street::Flop,
                kind: TimelineEventKind::Call { seat: 1, amount: 65 },
            },
            HandTimelineEntry {
                street: Street::Turn,
                kind: TimelineEventKind::BoardDealt {
                    board_index: 0,
                    cards: vec![card("2h")],
                },
            },
            HandTimelineEntry {
                street: Street::Turn,
                kind: TimelineEventKind::Check { seat: 1 },
            },
            HandTimelineEntry {
                street: Street::Turn,
                kind: TimelineEventKind::Bet {
                    seat: 0,
                    amount: 125,
                },
            },
            HandTimelineEntry {
                street: Street::Turn,
                kind: TimelineEventKind::Call {
                    seat: 1,
                    amount: 125,
                },
            },
            HandTimelineEntry {
                street: Street::River,
                kind: TimelineEventKind::BoardDealt {
                    board_index: 0,
                    cards: vec![card("3s")],
                },
            },
            HandTimelineEntry {
                street: Street::River,
                kind: TimelineEventKind::Check { seat: 1 },
            },
            HandTimelineEntry {
                street: Street::River,
                kind: TimelineEventKind::Check { seat: 0 },
            },
            HandTimelineEntry {
                street: Street::River,
                kind: TimelineEventKind::ShowdownEval {
                    board_index: 0,
                    seat: 0,
                    category: HandCategory::OnePair,
                    best_five: [
                        card("As"),
                        card("Ah"),
                        card("Kd"),
                        card("Qh"),
                        card("7c"),
                    ],
                },
            },
            HandTimelineEntry {
                street: Street::River,
                kind: TimelineEventKind::ShowdownEval {
                    board_index: 0,
                    seat: 1,
                    category: HandCategory::HighCard,
                    best_five: [
                        card("As"),
                        card("Kd"),
                        card("9c"),
                        card("8c"),
                        card("7c"),
                    ],
                },
            },
            HandTimelineEntry {
                street: Street::River,
                kind: TimelineEventKind::PotAward {
                    pot_index: 0,
                    board_index: 0,
                    seat: 0,
                    amount: 520,
                },
            },
        ],
        fairness_hash: None,
        fairness_runout: Vec::new(),
        fairness_salt: None,
        seed_proof: None,
    }
}

#[tokio::test]
async fn tournament_save_full_state_preserves_invite_and_batch_lists() {
    let Some(pool) = setup_pool().await else {
        return;
    };
    let auth = sample_auth_repo(pool.clone());
    let clubs = PgClubRepo::new(pool.clone(), auth.clone());
    let repo = PgTournamentRepo::new(pool.clone());

    let now = now_secs();
    let now_ms = now * 1_000;
    let sub = format!("pgt-owner-{}", unique_u64());
    let (owner_uid, _) = auth
        .upsert_social_binding(
            "google",
            &sub,
            "TourneyOwner",
            None,
            false,
            false,
            Timestamp::from_secs(now),
        )
        .await
        .expect("create owner user");

    let club_id = AuthClubId(unique_u64());
    clubs
        .create_club(
            club_id,
            owner_uid,
            "PG Tourney Club",
            "OwnerNick",
            Timestamp::from_secs(now),
            None,
        )
        .await
        .expect("create club");

    let code1 = unique_invite_code();
    let code2 = unique_invite_code();
    let cfg1 = sample_tournament_config(true);
    let cfg2 = sample_tournament_config(false);

    let mut t1 = PersistedTournament {
        id: 0,
        club_id: club_id.0,
        creator_user_id: owner_uid.0,
        name: "Sunday Deepstack".to_owned(),
        status: "registering".to_owned(),
        invite_code: code1.clone(),
        allow_guest_link: true,
        blind_levels: cfg1.blind_levels.clone(),
        config: cfg1,
        payouts: Vec::new(),
        current_level_idx: 0,
        level_remaining_ms: 600_000,
        late_reg_closed: false,
        prize_pool_chips: 0,
        club_pool_chips: 0,
        total_entries: 0,
        total_rebuys: 0,
        total_addons: 0,
        created_at_ms: now_ms,
        started_at_ms: None,
        ended_at_ms: None,
        updated_at_ms: now_ms,
    };
    let t1_id = repo.create_tournament(&t1).await.expect("create t1");
    t1.id = t1_id;

    let mut t2 = PersistedTournament {
        id: 0,
        club_id: club_id.0,
        creator_user_id: owner_uid.0,
        name: "Members Only SNG".to_owned(),
        status: "registering".to_owned(),
        invite_code: code2.clone(),
        allow_guest_link: false,
        blind_levels: cfg2.blind_levels.clone(),
        config: cfg2,
        payouts: Vec::new(),
        current_level_idx: 0,
        level_remaining_ms: 600_000,
        late_reg_closed: false,
        prize_pool_chips: 0,
        club_pool_chips: 0,
        total_entries: 0,
        total_rebuys: 0,
        total_addons: 0,
        created_at_ms: now_ms + 1,
        started_at_ms: None,
        ended_at_ms: None,
        updated_at_ms: now_ms + 1,
    };
    let t2_id = repo.create_tournament(&t2).await.expect("create t2");
    t2.id = t2_id;

    let tbl1_id = unique_u64();
    let tbl2_id = unique_u64();
    let p1 = unique_u64();
    let p2 = unique_u64();
    let p3 = unique_u64();

    // Update t1 through save_full_state and ensure invite_code + allow_guest_link persist unchanged.
    t1.status = "running".to_owned();
    t1.prize_pool_chips = 2_000;
    t1.total_entries = 2;
    t1.payouts = vec![2_000];
    t1.started_at_ms = Some(now_ms + 5_000);
    t1.updated_at_ms = now_ms + 5_000;

    let entries1 = vec![
        PersistedTournamentEntry {
            id: 0,
            tournament_id: t1_id,
            user_id: p1,
            display_name: "Alice".to_owned(),
            status: "seated".to_owned(),
            entry_count: 1,
            rebuy_count: 0,
            addon_taken: false,
            table_id: Some(tbl1_id),
            seat_idx: Some(0),
            stack_chips: 10_000,
            current_bounty_chips: 0,
            bounties_won_chips: 0,
            knockouts: 0,
            finish_rank: None,
            payout_chips: 0,
            eliminated_by: Vec::new(),
            eliminated_at_ms: None,
            created_at_ms: now_ms,
            updated_at_ms: now_ms + 5_000,
        },
        PersistedTournamentEntry {
            id: 0,
            tournament_id: t1_id,
            user_id: p2,
            display_name: "Bob".to_owned(),
            status: "seated".to_owned(),
            entry_count: 1,
            rebuy_count: 0,
            addon_taken: false,
            table_id: Some(tbl1_id),
            seat_idx: Some(1),
            stack_chips: 10_000,
            current_bounty_chips: 0,
            bounties_won_chips: 0,
            knockouts: 0,
            finish_rank: None,
            payout_chips: 0,
            eliminated_by: Vec::new(),
            eliminated_at_ms: None,
            created_at_ms: now_ms,
            updated_at_ms: now_ms + 5_000,
        },
    ];
    let tables1 = vec![PersistedTournamentTable {
        tournament_id: t1_id,
        table_id: tbl1_id,
        table_number: 1,
        is_final_table: true,
        status: "active".to_owned(),
        created_at_ms: now_ms + 5_000,
        broken_at_ms: None,
    }];
    repo.save_full_state(&t1, &entries1, &tables1)
        .await
        .expect("save_full_state t1");

    let entries2 = vec![PersistedTournamentEntry {
        id: 0,
        tournament_id: t2_id,
        user_id: p3,
        display_name: "Carol".to_owned(),
        status: "registered".to_owned(),
        entry_count: 1,
        rebuy_count: 0,
        addon_taken: false,
        table_id: None,
        seat_idx: None,
        stack_chips: 10_000,
        current_bounty_chips: 0,
        bounties_won_chips: 0,
        knockouts: 0,
        finish_rank: None,
        payout_chips: 0,
        eliminated_by: Vec::new(),
        eliminated_at_ms: None,
        created_at_ms: now_ms + 1,
        updated_at_ms: now_ms + 1,
    }];
    let tables2 = vec![PersistedTournamentTable {
        tournament_id: t2_id,
        table_id: tbl2_id,
        table_number: 1,
        is_final_table: true,
        status: "active".to_owned(),
        created_at_ms: now_ms + 2,
        broken_at_ms: None,
    }];
    repo.save_full_state(&t2, &entries2, &tables2)
        .await
        .expect("save_full_state t2");

    let loaded1 = repo
        .get_tournament(t1_id)
        .await
        .expect("get_tournament t1")
        .expect("t1 exists");
    assert_eq!(loaded1.invite_code, code1);
    assert!(loaded1.allow_guest_link);
    assert_eq!(loaded1.status, "running");
    assert_eq!(loaded1.prize_pool_chips, 2_000);

    let loaded2_by_code = repo
        .get_tournament_by_invite_code(&code2.to_ascii_lowercase())
        .await
        .expect("get_tournament_by_invite_code")
        .expect("t2 exists");
    assert_eq!(loaded2_by_code.id, t2_id);
    assert_eq!(loaded2_by_code.invite_code, code2);
    assert!(!loaded2_by_code.allow_guest_link);

    assert!(repo
        .list_entries_for_tournaments(&[])
        .await
        .unwrap()
        .is_empty());
    assert!(repo
        .list_tables_for_tournaments(&[])
        .await
        .unwrap()
        .is_empty());

    let batch_entries = repo
        .list_entries_for_tournaments(&[t1_id, t2_id])
        .await
        .expect("list_entries_for_tournaments");
    assert_eq!(batch_entries.len(), 3);
    assert_eq!(
        batch_entries
            .iter()
            .filter(|e| e.tournament_id == t1_id)
            .count(),
        2
    );
    assert_eq!(
        batch_entries
            .iter()
            .filter(|e| e.tournament_id == t2_id)
            .count(),
        1
    );

    let batch_tables = repo
        .list_tables_for_tournaments(&[t1_id, t2_id])
        .await
        .expect("list_tables_for_tournaments");
    assert_eq!(batch_tables.len(), 2);
    assert_eq!(batch_tables[0].table_id, tbl1_id);
    assert_eq!(batch_tables[1].table_id, tbl2_id);
}

#[tokio::test]
async fn stats_batched_unnest_ingest_idempotency_free_vs_pro_note_and_pass() {
    let Some(pool) = setup_pool().await else {
        return;
    };
    let stats = PgStatsRepo::new(pool.clone());

    let club_id = unique_u64();
    let table_id = unique_u64();
    let u1 = unique_u64();
    let u2 = unique_u64();
    let u3 = unique_u64();
    let hand1 = unique_u64();
    let hand2 = unique_u64();
    let now = now_secs();

    let rec1 = sample_completed_hand(hand1, table_id, club_id, u1, u2, u3);
    let rec2 = sample_completed_hand(hand2, table_id, club_id, u1, u2, u3);

    // First batched UNNEST ingest persists all player & H2H buckets.
    assert!(stats
        .ingest_hand_record(&rec1, "cash")
        .await
        .expect("first ingest succeeds"));
    // Duplicate hand_id is strictly idempotent and must not double-count.
    assert!(!stats
        .ingest_hand_record(&rec1, "cash")
        .await
        .expect("duplicate ingest returns false"));

    let club_buckets_after_1 = stats
        .get_player_buckets("club", club_id as i64, u1, Some("Nlh"), Some("cash"))
        .await
        .expect("get_player_buckets after hand 1");
    assert_eq!(club_buckets_after_1.len(), 3); // ("all","all"), (pos,"all"), ("all",stack)
    let all_bucket_1 = club_buckets_after_1
        .iter()
        .find(|b| b.position_bucket == "all" && b.stack_bucket == "all")
        .expect("all/all bucket exists");
    assert_eq!(all_bucket_1.counters.hands_dealt, 1);
    assert_eq!(all_bucket_1.counters.vpip_cnt, 1);
    assert_eq!(all_bucket_1.counters.pfr_cnt, 1);
    assert_eq!(all_bucket_1.counters.cbet_flop_cnt, 1);

    // Second distinct hand exercises ON CONFLICT DO UPDATE on both UNNEST queries.
    assert!(stats
        .ingest_hand_record(&rec2, "cash")
        .await
        .expect("second ingest succeeds"));

    let club_buckets_after_2 = stats
        .get_player_buckets("club", club_id as i64, u1, Some("Nlh"), Some("cash"))
        .await
        .expect("get_player_buckets after hand 2");
    let all_bucket_2 = club_buckets_after_2
        .iter()
        .find(|b| b.position_bucket == "all" && b.stack_bucket == "all")
        .expect("all/all bucket exists");
    assert_eq!(all_bucket_2.counters.hands_dealt, 2);
    assert_eq!(all_bucket_2.counters.vpip_cnt, 2);
    assert_eq!(all_bucket_2.counters.pfr_cnt, 2);
    assert_eq!(all_bucket_2.counters.cbet_flop_cnt, 2);
    assert_eq!(all_bucket_2.counters.bet_size_med_cnt, 4); // 2 med bets per hand

    // Global self scope also updated additively.
    let global_buckets = stats
        .get_player_buckets("global_self", 0, u1, Some("Nlh"), Some("cash"))
        .await
        .expect("global_self buckets");
    let global_all = global_buckets
        .iter()
        .find(|b| b.position_bucket == "all" && b.stack_bucket == "all")
        .expect("global all/all bucket");
    assert_eq!(global_all.counters.hands_dealt, 2);

    // Free-tier HUD lookup returns aggregated all/all counters for seated players.
    let hud_map = stats
        .get_table_hud_players(club_id, &[u1, u2, u3], Some("Nlh"), Some("cash"))
        .await
        .expect("get_table_hud_players");
    assert_eq!(hud_map.get(&u1).unwrap().hands_dealt, 2);
    assert_eq!(hud_map.get(&u2).unwrap().hands_dealt, 2);
    assert_eq!(hud_map.get(&u3).unwrap().hands_dealt, 2);

    // Pro-tier H2H & revealed showdown sample queries.
    let h2h = stats
        .get_h2h("club", club_id as i64, u1, u2, Some("Nlh"))
        .await
        .expect("get_h2h");
    assert_eq!(h2h.hands_together, 2);
    assert_eq!(h2h.hero_net_chips, 500);
    assert_eq!(h2h.biggest_pot_won, 250);
    assert_eq!(h2h.biggest_pot_lost, 0);

    let showdowns_u1 = stats
        .list_showdowns(u1, Some(club_id), Some("Nlh"), 30)
        .await
        .expect("list_showdowns u1");
    assert_eq!(showdowns_u1.len(), 2);
    // Villain's hidden cards (revealed_mask = 0b00) must never leak into showdown samples.
    let showdowns_u2 = stats
        .list_showdowns(u2, Some(club_id), Some("Nlh"), 30)
        .await
        .expect("list_showdowns u2");
    assert!(showdowns_u2.is_empty());

    // Note upsert / get / batch list.
    assert!(stats
        .get_note(u1, u2)
        .await
        .expect("initial get_note")
        .is_none());
    let note1 = stats
        .upsert_note(u1, u2, "red", "Calls down light", now * 1_000)
        .await
        .expect("upsert_note insert");
    assert_eq!(note1.color_tag, "red");
    assert_eq!(note1.note_text, "Calls down light");

    let note2 = stats
        .upsert_note(u1, u2, "purple", "Check-raises flop draws", now * 1_000 + 500)
        .await
        .expect("upsert_note update");
    assert_eq!(note2.color_tag, "purple");
    assert_eq!(note2.note_text, "Check-raises flop draws");

    let notes_map = stats
        .list_notes_for_targets(u1, &[u2, u3])
        .await
        .expect("list_notes_for_targets");
    assert_eq!(notes_map.len(), 1);
    assert_eq!(notes_map.get(&u2).unwrap().note_text, "Check-raises flop draws");

    // Free vs Pro entitlement lifecycle: Free -> one-time Trial -> Credit Pass (idempotent).
    let ent_free = stats.get_entitlement(u1).await.expect("get_entitlement free");
    assert_eq!(ent_free.tier, "free");
    assert!(!ent_free.trial_used);
    assert_eq!(ent_free.pass_expires_at_secs, None);

    let (ent_trial, activated) = stats
        .activate_trial(u1, 7, now)
        .await
        .expect("activate_trial first");
    assert!(activated);
    assert_eq!(ent_trial.tier, "trial");
    assert!(ent_trial.trial_used);
    let expected_trial_end = now + 7 * 86_400;
    assert_eq!(ent_trial.pass_expires_at_secs, Some(expected_trial_end));

    // Re-calling activate_trial must not extend or reactivate.
    let (ent_trial_again, activated_again) = stats
        .activate_trial(u1, 7, now + 500)
        .await
        .expect("activate_trial second");
    assert!(!activated_again);
    assert_eq!(ent_trial_again.pass_expires_at_secs, Some(expected_trial_end));

    // Seed wallet and redeem a 7-day credit pass.
    sqlx::query(
        "INSERT INTO credit_wallets (owner_id, balance_centi, starter_granted, delinquent, updated_at_secs)
         VALUES ($1, 5000, FALSE, FALSE, $2)
         ON CONFLICT (owner_id) DO UPDATE SET balance_centi = 5000",
    )
    .bind(u1.to_string())
    .bind(now as i64)
    .execute(&pool)
    .await
    .expect("seed credit wallet");

    let idem_key = format!("stats-pass-{u1}-{}", unique_u64());
    let redeemed = stats
        .redeem_credit_pass(u1, "7d", 1_500, 7 * 86_400, &idem_key, now)
        .await
        .expect("redeem_credit_pass");
    assert!(!redeemed.idempotent_replay);
    assert_eq!(redeemed.charged_centi, 1_500);
    assert_eq!(redeemed.balance_after_centi, 3_500);
    assert_eq!(redeemed.entitlement.tier, "credit_pass");
    assert_eq!(
        redeemed.entitlement.pass_expires_at_secs,
        Some(expected_trial_end + 7 * 86_400)
    );

    // Idempotent replay charges 0 and leaves balance/expiry unchanged.
    let replay = stats
        .redeem_credit_pass(u1, "7d", 1_500, 7 * 86_400, &idem_key, now + 10)
        .await
        .expect("redeem_credit_pass replay");
    assert!(replay.idempotent_replay);
    assert_eq!(replay.charged_centi, 0);
    assert_eq!(replay.balance_after_centi, 3_500);
    assert_eq!(
        replay.entitlement.pass_expires_at_secs,
        redeemed.entitlement.pass_expires_at_secs
    );

    // Exceeding balance returns InsufficientCredits without mutating wallet.
    let err = stats
        .redeem_credit_pass(u1, "30d", 9_999, 30 * 86_400, &format!("{idem_key}-big"), now + 20)
        .await
        .expect_err("insufficient credits expected");
    assert_eq!(
        err,
        StatsRepoError::InsufficientCredits {
            available_centi: 3_500,
            required_centi: 9_999,
        }
    );
}
