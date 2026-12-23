//! Property-based invariant suite for `poker-history::stats` (`proptest`, dev-dependency only).
//!
//! Feeds randomized completed NLH/PLO4 hands (including optional post-hand Rabbit Hunt peeks)
//! into `extract_hand_stats` and asserts percentage bounds, opportunity monotonicity,
//! red-line + blue-line net conservation, and zero unrevealed/rabbit-hunt card leakage.

use std::collections::{HashMap, HashSet};

use poker_core::{
    apply, BetAction, ClubId, CompletedHandRecord, EngineCommand, EngineEvent, GrantId,
    TableConfig, TableId, TablePhase, TableState, TimelineEventKind, UserId, Variant,
};
use poker_history::{compute_derived_metrics, extract_hand_stats, PlayerStatCounters};
use proptest::prelude::*;

fn seed_from_u64(n: u64, hand_idx: u64) -> [u8; 32] {
    let mut s = [0u8; 32];
    s[..8].copy_from_slice(&n.to_le_bytes());
    s[8..16].copy_from_slice(&hand_idx.to_le_bytes());
    s[16..24].copy_from_slice(&(n ^ hand_idx ^ 0x517C_C1B7_2722_0A95).to_le_bytes());
    s
}

fn assert_counter_bounds(uid: u64, c: &PlayerStatCounters) {
    assert!(c.vpip_cnt <= c.hands_dealt, "u{uid}: vpip > hands");
    assert!(c.pfr_cnt <= c.vpip_cnt, "u{uid}: pfr > vpip");
    assert!(c.threebet_cnt <= c.threebet_opp, "u{uid}: 3bet > opp");
    assert!(c.fold_to_3bet_cnt <= c.fold_to_3bet_opp, "u{uid}: fold_3bet > opp");
    assert!(c.fourbet_cnt <= c.fourbet_opp, "u{uid}: 4bet > opp");
    assert!(c.limp_cnt <= c.limp_opp, "u{uid}: limp > opp");
    assert!(c.limp_fold_cnt <= c.limp_cnt, "u{uid}: limp_fold > limp");
    assert!(c.ats_cnt <= c.ats_opp, "u{uid}: ats > opp");
    assert!(
        c.fold_bb_vs_steal_cnt <= c.fold_bb_vs_steal_opp,
        "u{uid}: fold_bb_vs_steal > opp"
    );
    assert!(c.squeeze_cnt <= c.squeeze_opp, "u{uid}: squeeze > opp");
    assert!(c.saw_flop_cnt <= c.hands_dealt, "u{uid}: saw_flop > hands");
    assert!(c.cbet_flop_cnt <= c.cbet_flop_opp, "u{uid}: cbet_flop > opp");
    assert!(
        c.fold_cbet_flop_cnt <= c.fold_cbet_flop_opp,
        "u{uid}: fold_cbet_flop > opp"
    );
    assert!(c.xr_flop_cnt <= c.xr_flop_opp, "u{uid}: xr_flop > opp");
    assert!(c.turn_barrel_cnt <= c.turn_barrel_opp, "u{uid}: turn_barrel > opp");
    assert!(
        c.fold_turn_barrel_cnt <= c.fold_turn_barrel_opp,
        "u{uid}: fold_turn_barrel > opp"
    );
    assert!(c.river_bet_cnt <= c.river_bet_opp, "u{uid}: river_bet > opp");
    assert!(
        c.fold_river_bet_cnt <= c.fold_river_bet_opp,
        "u{uid}: fold_river_bet > opp"
    );
    assert!(c.donk_flop_cnt <= c.donk_flop_opp, "u{uid}: donk_flop > opp");
    assert!(c.wtsd_cnt <= c.saw_flop_cnt, "u{uid}: wtsd > saw_flop");
    assert!(c.wsd_cnt <= c.wtsd_cnt, "u{uid}: wsd > wtsd");
    assert!(c.wwsf_cnt <= c.saw_flop_cnt, "u{uid}: wwsf > saw_flop");
    assert!(
        c.river_showdown_bluffs <= c.river_showdown_total,
        "u{uid}: bluffs > total"
    );
    assert!(c.rit_accepted_cnt <= c.rit_offered_cnt, "u{uid}: rit_acc > offered");

    // Red line (non-showdown) + blue line (showdown) == total net BB * 100.
    assert_eq!(
        c.showdown_bb_won_x100 + c.non_showdown_bb_won_x100,
        c.total_bb_won_x100,
        "u{uid}: showdown ({}) + non_showdown ({}) != total ({})",
        c.showdown_bb_won_x100,
        c.non_showdown_bb_won_x100,
        c.total_bb_won_x100
    );

    let d = compute_derived_metrics(c);
    assert!((0.0..=100.0).contains(&d.vpip), "u{uid}: vpip out of range: {}", d.vpip);
    assert!((0.0..=100.0).contains(&d.pfr), "u{uid}: pfr out of range: {}", d.pfr);
    assert!(d.pfr <= d.vpip + 1e-9, "u{uid}: pfr ({}) > vpip ({})", d.pfr, d.vpip);
    assert!(
        ((d.showdown_bb_per_100 + d.non_showdown_bb_per_100) - d.bb_per_100).abs() <= 0.11,
        "u{uid}: red ({}) + blue ({}) != total ({})",
        d.non_showdown_bb_per_100,
        d.showdown_bb_per_100,
        d.bb_per_100
    );
}

fn assert_no_hidden_card_leakage(rec: &CompletedHandRecord, format: &str) {
    let extracted = extract_hand_stats(rec, format);
    let rabbit_cards: HashSet<String> = rec
        .timeline
        .iter()
        .filter_map(|ev| match &ev.kind {
            TimelineEventKind::RabbitHuntPeek { cards, .. } => Some(cards),
            _ => None,
        })
        .flatten()
        .map(ToString::to_string)
        .collect();

    for sample in &extracted.showdown_samples {
        let p = rec
            .participants
            .iter()
            .find(|p| p.player_id.0 == sample.user_id)
            .expect("sample player must be a participant");
        let allowed_mask = (1u8 << p.dealt_hole_cards.len()) - 1;
        let revealed_cards: Vec<String> = p
            .dealt_hole_cards
            .iter()
            .enumerate()
            .filter(|(idx, _)| (p.revealed_mask & allowed_mask & (1u8 << idx)) != 0)
            .map(|(_, c)| c.to_string())
            .collect();
        assert_eq!(
            sample.hole_cards, revealed_cards,
            "showdown sample leaked unrevealed card for u{} (mask={:#b})",
            sample.user_id, p.revealed_mask
        );
        for bc in &sample.board_cards {
            assert!(
                !rabbit_cards.contains(bc),
                "RabbitHuntPeek card {bc} leaked into showdown sample board_cards"
            );
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn stats_extractor_preserves_bounds_lines_and_confidentiality(
        num_seats in 2u8..=6,
        is_plo4 in any::<bool>(),
        num_hands in 1usize..=16,
        is_tournament in any::<bool>(),
        inject_rabbit_hunt in any::<bool>(),
        seed in any::<u64>(),
        action_bytes in prop::collection::vec(any::<u8>(), 24..160),
    ) {
        let variant = if is_plo4 { Variant::Plo4 } else { Variant::Nlh };
        let format = if is_tournament { "tournament" } else { "cash" };
        let cfg = TableConfig {
            variant,
            max_seats: num_seats,
            small_blind: 10,
            big_blind: 20,
            ante: 0,
            big_blind_ante: false,
            min_buyin: 200,
            max_buyin: 5_000,
            action_clock_ms: Some(15_000),
            timebank_initial_ms: 15_000,
            timebank_max_chips: 2,
            timebank_replenish_hands: 10,
            disconnect_grace_ms: 20_000,
            allow_utg_straddle: false,
            allow_mississippi_straddle: false,
            allow_run_it_twice: false,
            bomb_pot_rule: None,
            allow_rabbit_hunt: true,
            require_buyin_approval: false,
            club_pool_bps: 0,
            club_pool_cap_chips: 0,
            club_pool_no_flop_no_drop: true,
            tournament_mode: false,
        };
        let mut table = TableState::new(TableId(77), Some(ClubId(5)), cfg).expect("valid config");
        for seat in 0..num_seats {
            apply(
                &mut table,
                EngineCommand::SeatPlayer {
                    player_id: UserId(u64::from(seat) + 1),
                    display_name: format!("P{seat}"),
                    seat,
                    buyin: 2_000,
                    now_ms: 1_000,
                },
            )
            .expect("seat");
        }

        let mut agg: HashMap<u64, PlayerStatCounters> = HashMap::new();
        let mut grant_id = 1u64;
        let mut cursor = 0usize;

        for hand_idx in 0..num_hands {
            let ts = 10_000 + (hand_idx as u64) * 30_000;
            for seat in 0..usize::from(num_seats) {
                let topup = table.seats[seat].as_ref().and_then(|s| {
                    if s.stack < 1_000 {
                        Some((s.player_id, 2_000 - s.stack))
                    } else {
                        None
                    }
                });
                if let Some((player_id, amount)) = topup {
                    let _ = apply(
                        &mut table,
                        EngineCommand::ApplyStackGrant {
                            player_id,
                            amount,
                            grant_id: GrantId(grant_id),
                            source: poker_core::StackGrantSource::External,
                            now_ms: ts,
                        },
                    );
                    grant_id += 1;
                }
            }

            let start_evs = apply(
                &mut table,
                EngineCommand::StartHand {
                    rng_seed: seed_from_u64(seed, hand_idx as u64),
                    force_bomb_pot: false,
                    now_ms: ts,
                },
            )
            .expect("start hand");
            let mut completed = start_evs.into_iter().find_map(|e| match e {
                EngineEvent::HandCompleted(r) => Some(r),
                _ => None,
            });

            let mut step = 0u64;
            while completed.is_none() && table.phase == TablePhase::Betting && step < 120 {
                step += 1;
                let byte = action_bytes[cursor % action_bytes.len()];
                cursor += 1;

                let (actor_seat, turn_token, current_bet, min_raise) = {
                    let h = table.hand.as_ref().unwrap();
                    (
                        h.acting_seat.expect("actor"),
                        h.turn_token,
                        h.current_bet,
                        h.min_raise_increment,
                    )
                };
                let (pid, street_bet, stack) = {
                    let s = table.seats[actor_seat as usize].as_ref().unwrap();
                    (s.player_id, s.street_bet, s.stack)
                };
                let to_call = current_bet.saturating_sub(street_bet);
                let action = if to_call == 0 {
                    match byte % 4 {
                        0 => BetAction::Check,
                        1 if stack > 0 => BetAction::Bet(40.min(stack)),
                        2 if stack > 0 => BetAction::Bet(80.min(stack)),
                        _ => BetAction::Check,
                    }
                } else {
                    match byte % 5 {
                        0 => BetAction::Fold,
                        1 | 2 => BetAction::Call,
                        _ => {
                            let raise_to = current_bet.saturating_add(min_raise.max(20));
                            if raise_to <= street_bet.saturating_add(stack) {
                                BetAction::RaiseTo(raise_to)
                            } else {
                                BetAction::Call
                            }
                        }
                    }
                };

                let evs = apply(
                    &mut table,
                    EngineCommand::PlayerAction {
                        player_id: pid,
                        turn_token,
                        action,
                        now_ms: ts + step * 200,
                    },
                )
                .unwrap_or_else(|_| {
                    let fallback = if to_call == 0 {
                        BetAction::Check
                    } else {
                        BetAction::Call
                    };
                    apply(
                        &mut table,
                        EngineCommand::PlayerAction {
                            player_id: pid,
                            turn_token,
                            action: fallback,
                            now_ms: ts + step * 200,
                        },
                    )
                    .expect("fallback")
                });
                if let Some(rec) = evs.into_iter().find_map(|e| match e {
                    EngineEvent::HandCompleted(r) => Some(r),
                    _ => None,
                }) {
                    completed = Some(rec);
                }
            }

            let mut rec = completed.expect("hand completed");
            if inject_rabbit_hunt {
                if let Ok(evs) = apply(
                    &mut table,
                    EngineCommand::RequestRabbitHunt {
                        player_id: UserId(1),
                        now_ms: ts + 25_000,
                    },
                ) {
                    if let Some(updated) = evs.into_iter().find_map(|e| match e {
                        EngineEvent::HandCompleted(r) => Some(r),
                        _ => None,
                    }) {
                        rec = updated;
                    }
                }
            }

            assert_no_hidden_card_leakage(&rec, format);
            let extracted = extract_hand_stats(&rec, format);
            for delta in extracted.player_deltas {
                if delta.scope_kind == "global_self" {
                    agg.entry(delta.user_id)
                        .or_default()
                        .merge_from(&delta.counters);
                }
            }
        }

        for (uid, counters) in &agg {
            assert_counter_bounds(*uid, counters);
        }
    }
}
