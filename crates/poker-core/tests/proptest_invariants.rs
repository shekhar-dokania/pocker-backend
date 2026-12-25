//! Property-based invariant suite for `poker-core` (`proptest`, dev-dependency only).
//!
//! Covers randomized NLH, PLO4, and PLO5 hands across 2–9 seats, `club_pool_bps` 0–500
//! (with cap and no-flop-no-drop checks), and `tournament_mode` on/off.

use std::collections::HashSet;

use poker_core::{
    apply, project_view, BetAction, ClubId, CompletedHandRecord, EngineCommand, EngineEvent,
    ProjectedHoleCards, TableConfig, TableId, TablePhase, TableState, UserId, Variant,
};
use proptest::prelude::*;

fn seed_from_u64(n: u64, hand_idx: u64) -> [u8; 32] {
    let mut s = [0u8; 32];
    s[..8].copy_from_slice(&n.to_le_bytes());
    s[8..16].copy_from_slice(&hand_idx.to_le_bytes());
    s[16..24].copy_from_slice(&(n ^ hand_idx ^ 0xA5A5_5A5A_DEAD_BEEF).to_le_bytes());
    s
}

fn assert_chip_conservation(state: &TableState, ctx: &str) {
    let seat_chips: u64 = state
        .seats
        .iter()
        .flatten()
        .map(|s| {
            s.stack
                .checked_add(s.pending_topup)
                .and_then(|v| v.checked_add(s.street_bet))
                .expect("seat chip overflow")
        })
        .sum();
    let (pot_chips, dead_pot) = match &state.hand {
        Some(h) => (
            h.pots.iter().map(|p| p.amount).sum::<u64>(),
            h.dead_pot,
        ),
        None => (0, 0),
    };
    let lhs = seat_chips
        .saturating_add(pot_chips)
        .saturating_add(dead_pot)
        .saturating_add(state.club_pool_collected)
        .saturating_add(state.total_out);
    assert_eq!(
        lhs, state.total_in,
        "chip conservation violated ({ctx}): seats={seat_chips}, pots={pot_chips}, dead={dead_pot}, pool={}, out={}, in={}",
        state.club_pool_collected, state.total_out, state.total_in
    );
}

fn assert_no_hole_card_leakage(
    state: &TableState,
    variant: Variant,
    completed: Option<&CompletedHandRecord>,
    ctx: &str,
) {
    let expected_cards = match variant {
        Variant::Plo5 => 5usize,
        Variant::Plo4 => 4usize,
        Variant::Nlh | Variant::Roe => 2usize,
    };

    let mut viewers: Vec<Option<UserId>> = state
        .seats
        .iter()
        .flatten()
        .map(|s| Some(s.player_id))
        .collect();
    viewers.push(None); // Spectator view

    let mut all_dealt = HashSet::new();
    for viewer in viewers {
        let view = project_view(state, viewer);
        for sv in view.seats.iter().flatten() {
            match &sv.hole_cards {
                ProjectedHoleCards::NotDealt => {}
                ProjectedHoleCards::Cards(cards) => {
                    if Some(sv.player_id) == viewer {
                        assert_eq!(
                            cards.len(),
                            expected_cards,
                            "viewer saw wrong card count ({ctx})"
                        );
                        for c in cards {
                            let card = c.expect("viewer must see own hole cards");
                            if state.phase != TablePhase::BetweenHands {
                                // Only track uniqueness across distinct seated players once.
                                all_dealt.insert((sv.player_id, card));
                            }
                        }
                    } else if matches!(
                        state.phase,
                        TablePhase::Betting | TablePhase::AwaitingRitConsent
                    ) {
                        assert!(
                            cards.iter().all(Option::is_none),
                            "hole card leaked during active hand to viewer={viewer:?} from seat={} ({ctx})",
                            sv.seat
                        );
                    } else if let Some(rec) = completed {
                        if let Some(p) = rec
                            .participants
                            .iter()
                            .find(|p| p.player_id == sv.player_id)
                        {
                            for (idx, c_opt) in cards.iter().enumerate() {
                                if let Some(card) = c_opt {
                                    assert!(
                                        idx < 8 && (p.revealed_mask & (1u8 << idx)) != 0,
                                        "unrevealed card index {idx} leaked post-hand to viewer={viewer:?} from player={} (mask={:#b}) ({ctx})",
                                        sv.player_id,
                                        p.revealed_mask
                                    );
                                    assert_eq!(
                                        *card, p.dealt_hole_cards[idx],
                                        "revealed card mismatch ({ctx})"
                                    );
                                }
                            }
                        } else {
                            assert!(cards.iter().all(Option::is_none));
                        }
                    } else {
                        assert!(cards.iter().all(Option::is_none));
                    }
                }
            }
        }
    }

    // Check zero duplicate hole cards across active seats during active hand.
    if !all_dealt.is_empty() {
        let mut seen_cards = HashSet::new();
        for (_uid, card) in all_dealt {
            assert!(
                seen_cards.insert(card),
                "duplicate hole card {card:?} dealt ({ctx})"
            );
        }
    }
}

fn pick_action(state: &TableState, actor_seat: u8, byte: u8) -> BetAction {
    let h = state.hand.as_ref().expect("active hand");
    let seat = state.seats[actor_seat as usize].as_ref().expect("seat");
    let to_call = h.current_bet.saturating_sub(seat.street_bet);
    let stack = seat.stack;
    let max_total = seat.street_bet.saturating_add(stack);

    if to_call == 0 {
        match byte % 10 {
            0..=4 => BetAction::Check,
            5..=7 => {
                if stack == 0 {
                    BetAction::Check
                } else {
                    let raw = h.min_raise_increment.max(state.config.big_blind);
                    BetAction::Bet(raw.min(stack))
                }
            }
            8 => {
                let raw = state
                    .config
                    .big_blind
                    .saturating_mul(2 + u64::from(byte % 4));
                if raw == 0 || stack == 0 {
                    BetAction::Check
                } else {
                    BetAction::Bet(raw.min(stack))
                }
            }
            _ => {
                if stack == 0 {
                    BetAction::Check
                } else {
                    BetAction::Bet(stack)
                }
            }
        }
    } else {
        match byte % 10 {
            0..=2 => BetAction::Fold,
            3..=6 => BetAction::Call,
            7..=8 => {
                let raise_to = h
                    .current_bet
                    .saturating_add(h.min_raise_increment.max(state.config.big_blind));
                if raise_to <= max_total && raise_to > h.current_bet {
                    BetAction::RaiseTo(raise_to)
                } else {
                    BetAction::Call
                }
            }
            _ => {
                if max_total > h.current_bet {
                    BetAction::RaiseTo(max_total)
                } else {
                    BetAction::Call
                }
            }
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(96))]

    #[test]
    fn random_hands_preserve_chips_pool_and_redaction(
        variant_idx in 0u8..=2,
        num_seats in 2u8..=9,
        club_pool_bps in 0u16..=500,
        raw_cap in 1u64..=300,
        no_flop_no_drop in any::<bool>(),
        tournament_mode in any::<bool>(),
        seed in any::<u64>(),
        action_bytes in prop::collection::vec(any::<u8>(), 24..180),
    ) {
        let variant = match variant_idx {
            0 => Variant::Nlh,
            1 => Variant::Plo4,
            _ => Variant::Plo5,
        };
        let cap = if club_pool_bps == 0 { 0 } else { raw_cap };
        let cfg = TableConfig {
            variant,
            max_seats: num_seats,
            small_blind: 10,
            big_blind: 20,
            ante: if tournament_mode && seed % 2 == 0 { 5 } else { 0 },
            big_blind_ante: false,
            min_buyin: 100,
            max_buyin: 5_000,
            action_clock_ms: Some(15_000),
            timebank_initial_ms: 15_000,
            timebank_max_chips: 2,
            timebank_replenish_hands: 10,
            disconnect_grace_ms: 20_000,
            allow_utg_straddle: false,
            allow_mississippi_straddle: false,
            allow_run_it_twice: !tournament_mode,
            bomb_pot_rule: None,
            allow_rabbit_hunt: true,
            require_buyin_approval: false,
            club_pool_bps,
            club_pool_cap_chips: cap,
            club_pool_no_flop_no_drop: no_flop_no_drop,
            tournament_mode,
        };

        let mut table = TableState::new(TableId(42), Some(ClubId(1)), cfg).expect("valid config");
        for seat in 0..num_seats {
            // Vary stack sizes to exercise side pots and short-stack all-ins.
            let buyin = 200 + ((seed.wrapping_add(u64::from(seat) * 197)) % 1_800);
            apply(
                &mut table,
                EngineCommand::SeatPlayer {
                    player_id: UserId(u64::from(seat) + 1),
                    display_name: format!("P{seat}"),
                    seat,
                    buyin,
                    now_ms: 1_000,
                },
            )
            .expect("seat player");
        }
        assert_chip_conservation(&table, "after seating");

        let mut cursor = 0usize;
        for hand_idx in 0u64..4 {
            let active_count = table
                .seats
                .iter()
                .flatten()
                .filter(|s| s.stack > 0)
                .count();
            if active_count < 2 {
                break;
            }
            let pool_before = table.club_pool_collected;
            let ts = 10_000 + hand_idx * 60_000;
            let start_evs = apply(
                &mut table,
                EngineCommand::StartHand {
                    rng_seed: seed_from_u64(seed, hand_idx),
                    force_bomb_pot: false,
                    now_ms: ts,
                },
            )
            .expect("start hand");

            let mut completed: Option<CompletedHandRecord> = start_evs.into_iter().find_map(|e| {
                match e {
                    EngineEvent::HandCompleted(r) => Some(r),
                    _ => None,
                }
            });

            assert_chip_conservation(&table, "after StartHand");
            assert_no_hole_card_leakage(&table, variant, completed.as_ref(), "after StartHand");

            let mut step = 0u64;
            while completed.is_none()
                && matches!(
                    table.phase,
                    TablePhase::Betting | TablePhase::AwaitingRitConsent
                )
                && step < 200
            {
                step += 1;
                let byte = action_bytes[cursor % action_bytes.len()];
                cursor += 1;

                let evs = match table.phase {
                    TablePhase::AwaitingRitConsent => {
                        let contenders = table
                            .hand
                            .as_ref()
                            .and_then(|h| h.rit_offer.as_ref())
                            .map(|o| o.contenders.clone())
                            .unwrap_or_default();
                        let mut out = Vec::new();
                        for seat_idx in contenders {
                            if table.phase != TablePhase::AwaitingRitConsent {
                                break;
                            }
                            let pid = table.seats[seat_idx as usize].as_ref().unwrap().player_id;
                            let accept = (byte.wrapping_add(seat_idx)) % 2 == 0;
                            if let Ok(mut e) = apply(
                                &mut table,
                                EngineCommand::RespondRunItTwice {
                                    player_id: pid,
                                    accept,
                                    now_ms: ts + step * 100,
                                },
                            ) {
                                out.append(&mut e);
                            }
                        }
                        out
                    }
                    TablePhase::Betting => {
                        let (actor_seat, turn_token) = {
                            let h = table.hand.as_ref().unwrap();
                            (h.acting_seat.expect("acting seat"), h.turn_token)
                        };
                        let pid = table.seats[actor_seat as usize].as_ref().unwrap().player_id;
                        let candidate = pick_action(&table, actor_seat, byte);
                        let res = apply(
                            &mut table,
                            EngineCommand::PlayerAction {
                                player_id: pid,
                                turn_token,
                                action: candidate,
                                now_ms: ts + step * 100,
                            },
                        );
                        match res {
                            Ok(e) => e,
                            Err(_) => {
                                // PLO4 pot-limit rejections must leave state untouched and allow safe fallback.
                                assert_chip_conservation(&table, "after rejected action");
                                let h = table.hand.as_ref().unwrap();
                                let to_call = h
                                    .current_bet
                                    .saturating_sub(table.seats[actor_seat as usize].as_ref().unwrap().street_bet);
                                let fallback = if to_call == 0 {
                                    BetAction::Check
                                } else if byte % 3 == 0 {
                                    BetAction::Fold
                                } else {
                                    BetAction::Call
                                };
                                apply(
                                    &mut table,
                                    EngineCommand::PlayerAction {
                                        player_id: pid,
                                        turn_token,
                                        action: fallback,
                                        now_ms: ts + step * 100,
                                    },
                                )
                                .expect("fallback legal action")
                            }
                        }
                    }
                    _ => Vec::new(),
                };

                if let Some(rec) = evs.into_iter().find_map(|e| match e {
                    EngineEvent::HandCompleted(r) => Some(r),
                    _ => None,
                }) {
                    completed = Some(rec);
                }

                assert_chip_conservation(&table, &format!("hand={hand_idx} step={step}"));
                assert_no_hole_card_leakage(
                    &table,
                    variant,
                    completed.as_ref(),
                    &format!("hand={hand_idx} step={step}"),
                );
            }

            let rec = completed.expect("hand must terminate cleanly");
            let pool_delta = table.club_pool_collected - pool_before;
            if club_pool_bps == 0 {
                assert_eq!(pool_delta, 0, "pool must be 0 when bps == 0");
            } else {
                assert!(
                    pool_delta <= cap,
                    "pool delta {pool_delta} exceeded cap {cap}"
                );
                if no_flop_no_drop && rec.board_a.is_empty() {
                    assert_eq!(
                        pool_delta, 0,
                        "no-flop-no-drop violated on preflop termination"
                    );
                }
            }
            if tournament_mode {
                for seat in table.seats.iter().flatten() {
                    assert!(
                        seat.stack > 0,
                        "busted seat must be vacated in tournament_mode"
                    );
                }
            }
        }
    }
}
