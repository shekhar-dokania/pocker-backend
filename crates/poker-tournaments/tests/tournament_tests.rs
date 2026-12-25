//! Comprehensive unit tests for `poker-tournaments`.

use std::collections::HashSet;

use poker_core::{TableId, UserId, Variant};
use poker_tournaments::{
    generate_blind_schedule, initial_seat_draw, is_final_table, plan_balance_moves,
    plan_table_break, resolve_knockout_bounty, compute_payouts, BalanceMove, BlindSpeed,
    BountyMode, PayoutScheme, TournamentConfig, TournamentEntryMode, TournamentStartMode,
    TournamentTableState,
};

fn base_config() -> TournamentConfig {
    TournamentConfig {
        variant: Variant::Nlh,
        table_size: 9,
        min_players: 2,
        max_players: 90,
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
        blind_levels: generate_blind_schedule(BlindSpeed::Regular, 10_000),
        payout_scheme: PayoutScheme::Top3,
        action_clock_ms: 15_000,
        timebank_initial_ms: 30_000,
        timebank_max_chips: 3,
        require_approval: false,
        club_pool_entry_bps: 0,
        allow_guest_link: true,
        timezone: None,
    }
}

fn players(count: usize) -> Vec<UserId> {
    (1..=(count as u64)).map(UserId).collect()
}

fn apply_moves(tables: &mut Vec<TournamentTableState>, moves: &[BalanceMove]) {
    for mv in moves {
        let src_idx = tables
            .iter()
            .position(|t| t.table_id == mv.from_table_id)
            .expect("source table exists");
        let removed = tables[src_idx]
            .seats
            .remove(&mv.from_seat)
            .expect("source seat occupied");
        assert_eq!(removed, mv.user_id, "moved player matches seat occupant");

        let dst_idx = tables
            .iter()
            .position(|t| t.table_id == mv.to_table_id)
            .expect("destination table exists");
        assert!(
            !tables[dst_idx].seats.contains_key(&mv.to_seat),
            "destination seat must be empty"
        );
        tables[dst_idx].seats.insert(mv.to_seat, mv.user_id);
    }
    tables.retain(|t| t.seated_count() > 0);
}

fn assert_all_players_unique(tables: &[TournamentTableState], expected_count: usize) {
    let mut seen = HashSet::new();
    for t in tables {
        assert!(t.seated_count() <= usize::from(t.table_size));
        for (&seat, &uid) in &t.seats {
            assert!(seat < t.table_size);
            assert!(seen.insert(uid), "duplicate player {uid} across tables");
        }
    }
    assert_eq!(seen.len(), expected_count);
}

fn assert_balanced(tables: &[TournamentTableState]) {
    if tables.len() <= 1 {
        return;
    }
    let min = tables.iter().map(TournamentTableState::seated_count).min().unwrap();
    let max = tables.iter().map(TournamentTableState::seated_count).max().unwrap();
    assert!(
        max - min <= 1,
        "tables must be balanced within 1 player, got min={min} max={max}"
    );
}

fn simulate_collapse_to_winner(num_players: usize, table_size: u8, seed: u64) {
    let roster = players(num_players);
    let mut tables = initial_seat_draw(&roster, table_size, seed);
    let expected_tables = num_players.div_ceil(usize::from(table_size));
    assert_eq!(tables.len(), expected_tables);
    assert_all_players_unique(&tables, num_players);
    assert_balanced(&tables);

    let mut remaining = num_players;
    let mut last_moved: Vec<UserId> = Vec::new();
    let mut step = 0usize;
    let mut saw_final = expected_tables == 1;

    while remaining > 1 {
        // Bust one player from the table with the fewest seated players (deterministically stresses breaks & balancing).
        let bust_table_idx = if step.is_multiple_of(2) {
            tables
                .iter()
                .enumerate()
                .min_by_key(|(_, t)| (t.seated_count(), t.table_number))
                .unwrap()
                .0
        } else {
            tables
                .iter()
                .enumerate()
                .max_by_key(|(_, t)| (t.seated_count(), t.table_number))
                .unwrap()
                .0
        };
        let (&bust_seat, _) = tables[bust_table_idx].seats.iter().next().unwrap();
        tables[bust_table_idx].seats.remove(&bust_seat);
        tables.retain(|t| t.seated_count() > 0);
        remaining -= 1;
        step += 1;

        assert_all_players_unique(&tables, remaining);

        // First check table break, then balance remaining tables.
        if let Some(break_moves) = plan_table_break(&tables, table_size, &last_moved) {
            let broken_table_id = break_moves[0].from_table_id;
            let expected_broken_count = tables
                .iter()
                .find(|t| t.table_id == broken_table_id)
                .unwrap()
                .seated_count();
            assert_eq!(break_moves.len(), expected_broken_count);
            last_moved = break_moves.iter().map(|m| m.user_id).collect();
            apply_moves(&mut tables, &break_moves);
            assert_all_players_unique(&tables, remaining);
        }

        let balance_moves = plan_balance_moves(&tables, &last_moved);
        if !balance_moves.is_empty() {
            last_moved = balance_moves.iter().map(|m| m.user_id).collect();
            apply_moves(&mut tables, &balance_moves);
        }

        assert_all_players_unique(&tables, remaining);
        assert_balanced(&tables);

        if is_final_table(&tables) {
            saw_final = true;
            assert_eq!(tables.len(), 1);
        }
    }

    assert!(saw_final, "tournament must reach final table before finishing");
    assert_eq!(tables.len(), 1);
    assert_eq!(tables[0].seated_count(), 1);
}

#[test]
fn hu_2_player_collapse() {
    simulate_collapse_to_winner(2, 2, 101);
}

#[test]
fn sng_9_player_collapse() {
    simulate_collapse_to_winner(9, 9, 202);
}

#[test]
fn mtt_18_player_2_table_collapse() {
    simulate_collapse_to_winner(18, 9, 303);
}

#[test]
fn mtt_27_player_3_table_full_collapse_to_winner() {
    simulate_collapse_to_winner(27, 9, 404);
}

#[test]
fn table_break_picks_smallest_then_highest_table_number() {
    let mut t1 = TournamentTableState {
        table_id: TableId(1),
        table_number: 1,
        table_size: 9,
        seats: (0..9).map(|s| (s, UserId(100 + u64::from(s)))).collect(),
        current_bb_seat: Some(0),
        hand_in_progress: false,
    };
    let t2 = TournamentTableState {
        table_id: TableId(2),
        table_number: 2,
        table_size: 9,
        seats: (0..4).map(|s| (s, UserId(200 + u64::from(s)))).collect(),
        current_bb_seat: Some(0),
        hand_in_progress: false,
    };
    let t3 = TournamentTableState {
        table_id: TableId(3),
        table_number: 3,
        table_size: 9,
        seats: (0..4).map(|s| (s, UserId(300 + u64::from(s)))).collect(),
        current_bb_seat: Some(0),
        hand_in_progress: false,
    };
    // Total = 17 <= (3 - 1) * 9 = 18. Both t2 and t3 have 4 players; highest table_number (t3) breaks.
    let moves = plan_table_break(&[t1.clone(), t2.clone(), t3.clone()], 9, &[])
        .expect("should break table 3");
    assert_eq!(moves.len(), 4);
    assert!(moves.iter().all(|m| m.from_table_id == TableId(3)));
    assert!(moves.iter().all(|m| m.to_table_id == TableId(2)));

    // Also test non-tie smallest table selection.
    t1.seats.remove(&8);
    let mut t2_small = t2;
    t2_small.seats.remove(&3); // 3 players on t2, 4 on t3, 8 on t1 -> total 15 <= 18
    let moves2 = plan_table_break(&[t1, t2_small, t3], 9, &[]).expect("should break table 2");
    assert_eq!(moves2.len(), 3);
    assert!(moves2.iter().all(|m| m.from_table_id == TableId(2)));
}

#[test]
fn balance_moves_prefer_next_bb_and_avoid_recently_moved() {
    let t1 = TournamentTableState {
        table_id: TableId(1),
        table_number: 1,
        table_size: 6,
        seats: (0..5).map(|s| (s, UserId(u64::from(s) + 1))).collect(),
        current_bb_seat: Some(1), // next BB clockwise is seat 2 (UserId(3))
        hand_in_progress: false,
    };
    let t2 = TournamentTableState {
        table_id: TableId(2),
        table_number: 2,
        table_size: 6,
        seats: [(0, UserId(10)), (1, UserId(11)), (2, UserId(12))]
            .into_iter()
            .collect(),
        current_bb_seat: Some(2), // next open seat clockwise is seat 3
        hand_in_progress: false,
    };

    // Without avoid list -> moves next BB seat 2 (UserId(3)) to seat 3 on table 2.
    let moves = plan_balance_moves(&[t1.clone(), t2.clone()], &[]);
    assert_eq!(moves.len(), 1);
    assert_eq!(moves[0].user_id, UserId(3));
    assert_eq!(moves[0].from_seat, 2);
    assert_eq!(moves[0].to_seat, 3);

    // With UserId(3) recently moved -> skips seat 2 and moves seat 3 (UserId(4)).
    let moves_avoid = plan_balance_moves(&[t1, t2], &[UserId(3)]);
    assert_eq!(moves_avoid.len(), 1);
    assert_eq!(moves_avoid[0].user_id, UserId(4));
    assert_eq!(moves_avoid[0].from_seat, 3);
    assert_eq!(moves_avoid[0].to_seat, 3);
}

#[test]
fn payout_rounding_conservation_across_all_schemes() {
    let pools = [1u64, 2, 3, 7, 100, 999, 10_000, 123_457, 1_000_003];
    let schemes = [
        PayoutScheme::WinnerTakeAll,
        PayoutScheme::Top2,
        PayoutScheme::Top3,
        PayoutScheme::Top15Pct,
        PayoutScheme::Top20Pct,
        PayoutScheme::Custom(vec![4_500, 2_500, 1_500, 1_000, 500]),
    ];

    for &pool in &pools {
        for &entries in &[1usize, 2, 3, 6, 9, 18, 27, 90] {
            for scheme in &schemes {
                let payouts = compute_payouts(pool, entries, scheme);
                assert!(!payouts.is_empty());
                assert!(payouts.len() <= entries);
                assert_eq!(
                    payouts.iter().sum::<u64>(),
                    pool,
                    "sum mismatch for pool={pool} entries={entries} scheme={scheme:?}"
                );
                // First place always >= second place (since remainder goes to 1st place).
                if payouts.len() >= 2 {
                    assert!(payouts[0] >= payouts[1]);
                }
            }
        }
    }

    assert!(compute_payouts(0, 10, &PayoutScheme::Top3).is_empty());
    assert!(compute_payouts(10_000, 0, &PayoutScheme::Top3).is_empty());
}

#[test]
fn bounty_and_pko_single_and_split_pot_conservation() {
    // None mode -> zeros.
    let none = resolve_knockout_bounty(BountyMode::None, 1_000, 2);
    assert_eq!(none.locked_awards, vec![0, 0]);
    assert_eq!(none.added_head_bounties, vec![0, 0]);

    // Fixed single knockout.
    let fixed_single = resolve_knockout_bounty(BountyMode::Fixed, 500, 1);
    assert_eq!(fixed_single.locked_awards, vec![500]);
    assert_eq!(fixed_single.added_head_bounties, vec![0]);

    // Fixed odd 3-way split pot.
    let fixed_split = resolve_knockout_bounty(BountyMode::Fixed, 1_001, 3);
    assert_eq!(fixed_split.locked_awards, vec![334, 334, 333]);
    assert_eq!(fixed_split.added_head_bounties, vec![0, 0, 0]);
    assert_eq!(fixed_split.locked_awards.iter().sum::<u64>(), 1_001);

    // PKO single knockout (even and odd).
    let pko_even = resolve_knockout_bounty(BountyMode::Progressive, 1_000, 1);
    assert_eq!(pko_even.locked_awards, vec![500]);
    assert_eq!(pko_even.added_head_bounties, vec![500]);

    let pko_odd = resolve_knockout_bounty(BountyMode::Progressive, 1_001, 1);
    assert_eq!(pko_odd.locked_awards, vec![501]);
    assert_eq!(pko_odd.added_head_bounties, vec![500]);
    assert_eq!(
        pko_odd.locked_awards[0] + pko_odd.added_head_bounties[0],
        1_001
    );

    // PKO 3-way split pot with odd bounty.
    let pko_split = resolve_knockout_bounty(BountyMode::Progressive, 1_003, 3);
    // locked_total = 502 -> [168, 167, 167], head_total = 501 -> [167, 167, 167].
    assert_eq!(pko_split.locked_awards, vec![168, 167, 167]);
    assert_eq!(pko_split.added_head_bounties, vec![167, 167, 167]);
    assert_eq!(
        pko_split.locked_awards.iter().sum::<u64>()
            + pko_split.added_head_bounties.iter().sum::<u64>(),
        1_003
    );
}

#[test]
fn blind_schedule_presets_are_valid_and_escalate_with_breaks() {
    for speed in [
        BlindSpeed::Deepstack,
        BlindSpeed::Regular,
        BlindSpeed::Turbo,
        BlindSpeed::Hyper,
        BlindSpeed::Custom,
    ] {
        for stack in [1_500u64, 5_000, 10_000, 20_000, 50_000] {
            let levels = generate_blind_schedule(speed, stack);
            assert!(levels.len() >= 15);
            assert!(levels.iter().any(|l| l.is_break && l.duration_secs == 300));
            let mut prev_bb = 0u64;
            for l in levels.iter().filter(|l| !l.is_break) {
                assert!(l.big_blind > prev_bb);
                assert!(l.small_blind <= l.big_blind);
                assert!(l.duration_secs > 0);
                prev_bb = l.big_blind;
            }
            let mut cfg = base_config();
            cfg.starting_stack = stack;
            cfg.blind_speed = speed;
            cfg.blind_levels = levels;
            assert!(cfg.validate(90, 10).is_ok());
        }
    }
}

#[test]
fn config_validation_and_serde_roundtrip() {
    let valid = base_config();
    assert!(valid.validate(90, 10).is_ok());
    let json = serde_json::to_string(&valid).expect("serialize config");
    let roundtrip: TournamentConfig = serde_json::from_str(&json).expect("deserialize config");
    assert_eq!(roundtrip, valid);

    // Table sizes 2/6/8/9 allowed; 5 rejected.
    for size in [2u8, 6, 8, 9] {
        let mut cfg = base_config();
        cfg.table_size = size;
        cfg.max_players = u16::from(size) * 2;
        assert!(cfg.validate(90, 10).is_ok());
    }
    let mut bad = base_config();
    bad.table_size = 5;
    assert!(bad.validate(90, 10).is_err());

    // Server player/table limits enforced.
    let mut too_many = base_config();
    too_many.max_players = 91;
    assert!(too_many.validate(90, 10).is_err());

    let mut too_many_tables = base_config();
    too_many_tables.table_size = 2;
    too_many_tables.max_players = 22; // 11 tables > 10
    assert!(too_many_tables.validate(90, 10).is_err());

    // Scheduled requires timestamp.
    let mut sched = base_config();
    sched.start_mode = TournamentStartMode::Scheduled;
    assert!(sched.validate(90, 10).is_err());
    sched.scheduled_start_ms = Some(1_760_000_000_000);
    assert!(sched.validate(90, 10).is_ok());

    // Entry modes.
    let mut freeze_bad = base_config();
    freeze_bad.max_reentries = 1;
    assert!(freeze_bad.validate(90, 10).is_err());

    let mut reentry = base_config();
    reentry.entry_mode = TournamentEntryMode::Reentry;
    assert!(reentry.validate(90, 10).is_err());
    reentry.max_reentries = 2;
    assert!(reentry.validate(90, 10).is_ok());

    let mut rebuy = base_config();
    rebuy.entry_mode = TournamentEntryMode::RebuyAddon;
    assert!(rebuy.validate(90, 10).is_err());
    rebuy.rebuy_levels = 4;
    rebuy.rebuy_chips = 10_000;
    rebuy.addon_chips = 15_000;
    rebuy.addon_cost_chips = 1_000;
    assert!(rebuy.validate(90, 10).is_ok());

    // Bounty modes.
    let mut bounty_bad = base_config();
    bounty_bad.bounty_chips = 200;
    assert!(bounty_bad.validate(90, 10).is_err());
    bounty_bad.bounty_mode = BountyMode::Progressive;
    assert!(bounty_bad.validate(90, 10).is_ok());
    bounty_bad.bounty_chips = 0;
    assert!(bounty_bad.validate(90, 10).is_err());

    // Custom payout bps sum check.
    let mut custom_bad = base_config();
    custom_bad.payout_scheme = PayoutScheme::Custom(vec![6_000, 3_000]);
    assert!(custom_bad.validate(90, 10).is_err());
    custom_bad.payout_scheme = PayoutScheme::Custom(vec![6_000, 4_000]);
    assert!(custom_bad.validate(90, 10).is_ok());

    // Club pool entry bps ceiling.
    let mut pool_bad = base_config();
    pool_bad.club_pool_entry_bps = 1_001;
    assert!(pool_bad.validate(90, 10).is_err());
    pool_bad.club_pool_entry_bps = 1_000;
    assert!(pool_bad.validate(90, 10).is_ok());

    // Variants Nlh / Plo4 / Plo5 accepted; Roe rejected for tournaments.
    for variant in [Variant::Nlh, Variant::Plo4, Variant::Plo5] {
        let mut cfg = base_config();
        cfg.variant = variant;
        assert!(cfg.validate(90, 10).is_ok());
        let json = serde_json::to_string(&cfg).expect("serialize tournament config");
        let roundtrip: TournamentConfig =
            serde_json::from_str(&json).expect("deserialize tournament config");
        assert_eq!(roundtrip.variant, variant);
    }
    let mut roe_cfg = base_config();
    roe_cfg.variant = Variant::Roe;
    assert!(roe_cfg.validate(90, 10).is_err());
}
