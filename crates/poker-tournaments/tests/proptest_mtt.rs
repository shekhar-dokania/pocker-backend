//! Property-based invariant suite for `poker-tournaments` (`proptest`, dev-dependency only).
//!
//! Simulates randomized 2–36-player MTT/SNG lifecycles with simultaneous multi-way busts,
//! re-entries, table breaks/balancing, payouts, and Fixed/PKO bounties.

use std::collections::{BTreeMap, BTreeSet};

use poker_core::{TableId, UserId};
use poker_tournaments::{
    compute_payouts, initial_seat_draw, is_final_table, plan_balance_moves, plan_table_break,
    resolve_knockout_bounty, BountyMode, PayoutScheme, TournamentTableState,
};
use proptest::prelude::*;

struct SimPlayer {
    stack: u64,
    head_bounty: u64,
    alive: bool,
    finish_rank: Option<u32>,
    elim_order: u64,
    reentries_used: u8,
}

fn apply_moves(tables: &mut [TournamentTableState], moves: &[poker_tournaments::BalanceMove]) {
    for mv in moves {
        let from_idx = tables
            .iter()
            .position(|t| t.table_id == mv.from_table_id)
            .expect("from table exists");
        let to_idx = tables
            .iter()
            .position(|t| t.table_id == mv.to_table_id)
            .expect("to table exists");
        let uid = tables[from_idx]
            .seats
            .remove(&mv.from_seat)
            .expect("source seat occupied");
        assert_eq!(uid, mv.user_id, "move user_id mismatch");
        assert!(
            tables[to_idx].seats.insert(mv.to_seat, uid).is_none(),
            "destination seat already occupied"
        );
    }
}

fn assert_table_invariants(
    tables: &[TournamentTableState],
    expected_alive: &BTreeSet<UserId>,
    require_balanced: bool,
    ctx: &str,
) {
    let mut seen = BTreeSet::new();
    for t in tables {
        assert!(
            t.seated_count() <= usize::from(t.table_size),
            "table {} overflowed ({ctx})",
            t.table_id.0
        );
        for (&seat, &uid) in &t.seats {
            assert!(seat < t.table_size, "seat index out of range ({ctx})");
            assert!(
                seen.insert(uid),
                "duplicate player {} across tables ({ctx})",
                uid.0
            );
        }
    }
    assert_eq!(
        &seen, expected_alive,
        "dropped or phantom player detected ({ctx})"
    );
    if require_balanced && tables.len() > 1 {
        let min_c = tables.iter().map(TournamentTableState::seated_count).min().unwrap();
        let max_c = tables.iter().map(TournamentTableState::seated_count).max().unwrap();
        assert!(
            max_c.saturating_sub(min_c) <= 1,
            "table size spread > 1: min={min_c}, max={max_c} ({ctx})"
        );
    }
}

fn settle_tables(tables: &mut Vec<TournamentTableState>, table_size: u8, last_moved: &mut Vec<UserId>) {
    // Drop completely empty tables while preserving >= 1 if any players remain.
    tables.retain(|t| t.seated_count() > 0);
    while tables.len() > 1 {
        if let Some(moves) = plan_table_break(tables, table_size, last_moved) {
            let broken_id = moves[0].from_table_id;
            apply_moves(tables, &moves);
            *last_moved = moves.iter().map(|m| m.user_id).collect();
            tables.retain(|t| t.table_id != broken_id);
        } else {
            break;
        }
    }
    if tables.len() > 1 {
        let moves = plan_balance_moves(tables, last_moved);
        if !moves.is_empty() {
            apply_moves(tables, &moves);
            *last_moved = moves.iter().map(|m| m.user_id).collect();
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn randomized_mtt_lifecycle_conserves_players_chips_bounties_and_ranks(
        initial_players in 2usize..=36,
        table_size_idx in 0usize..=2,
        bounty_mode_idx in 0usize..=2,
        payout_scheme_idx in 0usize..=4,
        starting_stack in prop::sample::select(vec![1_000u64, 5_000, 10_000]),
        buyin_bounty in prop::sample::select(vec![100u64, 250, 501]),
        seed in any::<u64>(),
        step_bytes in prop::collection::vec(any::<u8>(), 20..80),
    ) {
        let table_size = [6u8, 8, 9][table_size_idx];
        let bounty_mode = [BountyMode::None, BountyMode::Fixed, BountyMode::Progressive][bounty_mode_idx];
        let payout_scheme = match payout_scheme_idx {
            0 => PayoutScheme::WinnerTakeAll,
            1 => PayoutScheme::Top2,
            2 => PayoutScheme::Top3,
            3 => PayoutScheme::Top15Pct,
            _ => PayoutScheme::Top20Pct,
        };
        let initial_bounty = if bounty_mode == BountyMode::None { 0 } else { buyin_bounty };

        let player_ids: Vec<UserId> = (1..=initial_players as u64).map(UserId).collect();
        let mut tables = initial_seat_draw(&player_ids, table_size, seed);
        let mut players: BTreeMap<UserId, SimPlayer> = player_ids
            .iter()
            .map(|&uid| {
                (
                    uid,
                    SimPlayer {
                        stack: starting_stack,
                        head_bounty: initial_bounty,
                        alive: true,
                        finish_rank: None,
                        elim_order: 0,
                        reentries_used: 0,
                    },
                )
            })
            .collect();

        let mut total_entries = initial_players as u64;
        let mut total_bounty_pool = initial_bounty.saturating_mul(total_entries);
        let mut total_locked_bounties = 0u64;
        let mut last_moved: Vec<UserId> = Vec::new();
        let mut next_elim_order = 1u64;

        let alive_set = |ps: &BTreeMap<UserId, SimPlayer>| -> BTreeSet<UserId> {
            ps.iter().filter(|(_, p)| p.alive).map(|(&u, _)| u).collect()
        };

        assert_table_invariants(&tables, &alive_set(&players), true, "initial seat draw");

        let mut next_table_num = (tables.len() as u32) + 1;
        let mut next_table_id = (tables.len() as u64) + 1;

        for (step, &b) in step_bytes.iter().enumerate() {
            let alive_now: Vec<UserId> = alive_set(&players).into_iter().collect();
            if alive_now.len() <= 1 {
                break;
            }

            // Simultaneous multi-way busts of 1..=min(3, alive-1) players.
            let max_busts = 3.min(alive_now.len() - 1);
            let bust_count = 1 + (usize::from(b) % max_busts);
            let mut victims = Vec::with_capacity(bust_count);
            for k in 0..bust_count {
                let pick = (usize::from(b) + k * 7 + step * 3) % alive_now.len();
                let uid = alive_now[pick];
                if !victims.contains(&uid) {
                    victims.push(uid);
                }
            }
            let survivors: Vec<UserId> = alive_now
                .into_iter()
                .filter(|u| !victims.contains(u))
                .collect();
            let killer_count = (1 + (usize::from(b >> 3) % 3)).min(survivors.len());
            let killers: Vec<UserId> = (0..killer_count)
                .map(|k| survivors[(usize::from(b) + k * 5) % survivors.len()])
                .collect();

            // Transfer busted stacks evenly to killers to maintain exact chip conservation.
            let mut busted_chips = 0u64;
            for &vid in &victims {
                let vp = players.get_mut(&vid).unwrap();
                busted_chips = busted_chips.saturating_add(vp.stack);
                let vbounty = vp.head_bounty;
                vp.stack = 0;
                vp.head_bounty = 0;
                vp.alive = false;
                vp.elim_order = next_elim_order;
                next_elim_order += 1;

                // Remove from seated table.
                for t in &mut tables {
                    let seat_opt = t.seats.iter().find(|(_, &u)| u == vid).map(|(&s, _)| s);
                    if let Some(seat) = seat_opt {
                        t.seats.remove(&seat);
                    }
                }

                // Resolve bounty (Fixed or PKO) across killers.
                let res = resolve_knockout_bounty(bounty_mode, vbounty, killers.len());
                for (i, &kid) in killers.iter().enumerate() {
                    total_locked_bounties = total_locked_bounties.saturating_add(res.locked_awards[i]);
                    players.get_mut(&kid).unwrap().head_bounty = players
                        .get(&kid)
                        .unwrap()
                        .head_bounty
                        .saturating_add(res.added_head_bounties[i]);
                }
            }

            let per_killer = busted_chips / (killers.len() as u64);
            let rem = (busted_chips % (killers.len() as u64)) as usize;
            for (i, &kid) in killers.iter().enumerate() {
                players.get_mut(&kid).unwrap().stack = players
                    .get(&kid)
                    .unwrap()
                    .stack
                    .saturating_add(per_killer + u64::from(i < rem));
            }

            // Occasionally re-enter one busted player during early steps.
            if step < 8 && (b & 0x20) != 0 {
                let candidate = victims[0];
                let vp = players.get_mut(&candidate).unwrap();
                if vp.reentries_used < 1 {
                    vp.alive = true;
                    vp.stack = starting_stack;
                    vp.head_bounty = initial_bounty;
                    vp.reentries_used += 1;
                    vp.elim_order = 0;
                    total_entries += 1;
                    total_bounty_pool = total_bounty_pool.saturating_add(initial_bounty);

                    if let Some(dest) = tables
                        .iter_mut()
                        .filter(|t| t.seated_count() < usize::from(t.table_size))
                        .min_by_key(|t| (t.seated_count(), t.table_number))
                    {
                        let seat = dest.open_seats()[0];
                        dest.seats.insert(seat, candidate);
                    } else {
                        let mut seats = BTreeMap::new();
                        seats.insert(0u8, candidate);
                        tables.push(TournamentTableState {
                            table_id: TableId(next_table_id),
                            table_number: next_table_num,
                            table_size,
                            seats,
                            current_bb_seat: None,
                            hand_in_progress: false,
                        });
                        next_table_id += 1;
                        next_table_num += 1;
                    }
                }
            }

            settle_tables(&mut tables, table_size, &mut last_moved);

            let alive = alive_set(&players);
            assert_table_invariants(&tables, &alive, true, &format!("step {step}"));

            // Exact chip conservation.
            let alive_chips: u64 = players.values().filter(|p| p.alive).map(|p| p.stack).sum();
            assert_eq!(
                alive_chips,
                total_entries * starting_stack,
                "chip conservation failed at step {step}"
            );

            // Exact bounty conservation.
            let live_bounties: u64 = players
                .values()
                .filter(|p| p.alive)
                .map(|p| p.head_bounty)
                .sum();
            assert_eq!(
                total_locked_bounties + live_bounties,
                total_bounty_pool,
                "bounty conservation failed at step {step}"
            );
        }

        // Complete any remaining eliminations down to 1 winner.
        while alive_set(&players).len() > 1 {
            let alive_now: Vec<UserId> = alive_set(&players).into_iter().collect();
            let vid = alive_now[0];
            let kid = alive_now[1];
            let (v_stack, v_bounty) = {
                let vp = players.get_mut(&vid).unwrap();
                let s = vp.stack;
                let bt = vp.head_bounty;
                vp.stack = 0;
                vp.head_bounty = 0;
                vp.alive = false;
                vp.elim_order = next_elim_order;
                next_elim_order += 1;
                (s, bt)
            };
            for t in &mut tables {
                let seat_opt = t.seats.iter().find(|(_, &u)| u == vid).map(|(&s, _)| s);
                if let Some(seat) = seat_opt {
                    t.seats.remove(&seat);
                }
            }
            let kp = players.get_mut(&kid).unwrap();
            kp.stack = kp.stack.saturating_add(v_stack);
            let res = resolve_knockout_bounty(bounty_mode, v_bounty, 1);
            total_locked_bounties = total_locked_bounties.saturating_add(res.locked_awards[0]);
            kp.head_bounty = kp.head_bounty.saturating_add(res.added_head_bounties[0]);
            settle_tables(&mut tables, table_size, &mut last_moved);
        }

        assert!(is_final_table(&tables), "must collapse to a single final table");
        assert_eq!(alive_set(&players).len(), 1);

        // Winner retains final head bounty.
        let winner_id = *alive_set(&players).iter().next().unwrap();
        let winner = players.get_mut(&winner_id).unwrap();
        winner.finish_rank = Some(1);
        total_locked_bounties = total_locked_bounties.saturating_add(winner.head_bounty);
        winner.head_bounty = 0;
        assert_eq!(winner.stack, total_entries * starting_stack);
        assert_eq!(total_locked_bounties, total_bounty_pool);

        // Assign final ranks 2..=N by reverse elimination order.
        let mut busted: Vec<(u64, UserId)> = players
            .iter()
            .filter(|(_, p)| !p.alive)
            .map(|(&u, p)| (p.elim_order, u))
            .collect();
        busted.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
        for (idx, (_, uid)) in busted.into_iter().enumerate() {
            players.get_mut(&uid).unwrap().finish_rank = Some((idx as u32) + 2);
        }

        let mut ranks: Vec<u32> = players.values().map(|p| p.finish_rank.unwrap()).collect();
        ranks.sort_unstable();
        let expected_ranks: Vec<u32> = (1..=initial_players as u32).collect();
        assert_eq!(ranks, expected_ranks, "final ranks must be exact 1..=N");

        // Payout sum conservation.
        let prize_pool = total_entries.saturating_mul(1_000).saturating_add(seed % 997);
        let payouts = compute_payouts(prize_pool, total_entries as usize, &payout_scheme);
        assert_eq!(payouts.iter().sum::<u64>(), prize_pool);
    }
}
