//! Side-pot construction, uncalled bet return, hand evaluation, and odd-chip distribution.

use poker_eval::{eval_nlh_7, eval_plo4, eval_plo5, Card, EvaluatedHand};

use crate::state::{HandState, SeatState};
use crate::types::{
    EngineEvent, HandTimelineEntry, Pot, PotAwardDetail, ShowdownEvalDetail, Street, TableConfig,
    TimelineEventKind, UserId, Variant,
};

/// `(eligible_seats, winner_player_ids)` for a single settled pot slice.
pub type PotWinners = (Vec<u8>, Vec<UserId>);

/// Compute virtual play-chip Club Pool deduction for a completed hand after uncalled bets are returned.
/// Rounds down to the nearest table `chip_unit` so deductions never leave single-chip odd remainders.
pub fn compute_club_pool_deduction(config: &TableConfig, total_pot: u64, saw_flop: bool) -> u64 {
    if config.club_pool_bps == 0
        || total_pot == 0
        || (config.club_pool_no_flop_no_drop && !saw_flop)
    {
        return 0;
    }
    let raw = ((total_pot as u128 * config.club_pool_bps as u128) / 10_000u128) as u64;
    let capped = raw.min(config.club_pool_cap_chips).min(total_pot);
    let unit = config.chip_unit().max(1);
    (capped / unit) * unit
}

fn deduct_club_pool_from_pots(pots: &mut [Pot], mut remaining: u64) -> u64 {
    let mut deducted = 0u64;
    for pot in pots.iter_mut() {
        if remaining == 0 {
            break;
        }
        let take = pot.amount.min(remaining);
        pot.amount = pot.amount.saturating_sub(take);
        remaining = remaining.saturating_sub(take);
        deducted = deducted.saturating_add(take);
    }
    deducted
}

/// Return any uncalled excess bet above the second-highest commitment across all seats.
///
/// Returns an `UncalledBetReturned` event if excess chips were returned.
pub fn return_uncalled_bet(seats: &mut [Option<SeatState>]) -> Option<EngineEvent> {
    let mut top_seat: Option<u8> = None;
    let mut max_comm = 0u64;
    let mut second_comm = 0u64;

    for (idx, slot) in seats.iter().enumerate() {
        let Some(s) = slot else { continue };
        if !s.in_hand || s.total_committed == 0 {
            continue;
        }
        if s.total_committed > max_comm {
            second_comm = max_comm;
            max_comm = s.total_committed;
            top_seat = Some(idx as u8);
        } else if s.total_committed > second_comm {
            second_comm = s.total_committed;
        }
    }

    let excess = max_comm.saturating_sub(second_comm);
    if excess == 0 {
        return None;
    }

    let seat_idx = top_seat?;
    if let Some(s) = seats[seat_idx as usize].as_mut() {
        if !s.folded {
            s.total_committed = s.total_committed.saturating_sub(excess);
            s.stack = s.stack.saturating_add(excess);
            // If they had been marked all-in on an uncalled push, they now have chips again.
            if s.stack > 0 {
                s.all_in = false;
            }
            return Some(EngineEvent::UncalledBetReturned {
                seat: seat_idx,
                player_id: s.player_id,
                amount: excess,
            });
        }
    }
    None
}

/// Rebuild main and side pots from every participant's committed chips from completed streets/antes
/// (`total_committed - street_bet`) plus `dead_pot`.
pub fn rebuild_pots(seats: &[Option<SeatState>], dead_pot: u64) -> Vec<Pot> {
    let committed = |s: &SeatState| s.total_committed.saturating_sub(s.street_bet);
    let mut levels: Vec<u64> = seats
        .iter()
        .flatten()
        .filter(|s| s.in_hand && committed(s) > 0)
        .map(committed)
        .collect();
    levels.sort_unstable();
    levels.dedup();

    let mut pots: Vec<Pot> = Vec::new();
    let mut prev = 0u64;

    for level in levels {
        let band = level - prev;
        let mut count = 0u64;
        let mut eligible = Vec::new();

        for (idx, slot) in seats.iter().enumerate() {
            let Some(s) = slot else { continue };
            if s.in_hand && committed(s) >= level {
                count += 1;
                if !s.folded {
                    eligible.push(idx as u8);
                }
            }
        }

        let amount = u64::try_from(u128::from(band) * u128::from(count)).unwrap_or(u64::MAX);
        if amount > 0 {
            if eligible.is_empty() {
                if let Some(last) = pots.last_mut() {
                    last.amount = last.amount.saturating_add(amount);
                } else {
                    let fallback: Vec<u8> = seats
                        .iter()
                        .enumerate()
                        .filter_map(|(idx, slot)| {
                            slot.as_ref()
                                .filter(|s| s.in_hand && !s.folded)
                                .map(|_| idx as u8)
                        })
                        .collect();
                    pots.push(Pot {
                        amount,
                        eligible_seats: fallback,
                    });
                }
            } else if let Some(last) = pots.last_mut() {
                if last.eligible_seats == eligible {
                    last.amount = last.amount.saturating_add(amount);
                } else {
                    pots.push(Pot {
                        amount,
                        eligible_seats: eligible,
                    });
                }
            } else {
                pots.push(Pot {
                    amount,
                    eligible_seats: eligible,
                });
            }
        }
        prev = level;
    }

    if dead_pot > 0 {
        if let Some(main_pot) = pots.first_mut() {
            main_pot.amount = main_pot.amount.saturating_add(dead_pot);
        } else {
            let eligible: Vec<u8> = seats
                .iter()
                .enumerate()
                .filter_map(|(idx, slot)| {
                    slot.as_ref()
                        .filter(|s| s.in_hand && !s.folded)
                        .map(|_| idx as u8)
                })
                .collect();
            pots.push(Pot {
                amount: dead_pot,
                eligible_seats: eligible,
            });
        }
    }

    pots
}

/// Evaluate a player's best hand against a 5-card board (`NLH`, `PLO4`, or `PLO5`).
pub fn evaluate_seat_hand(
    variant: Variant,
    hole_cards: &[Card],
    board: &[Card],
) -> Option<EvaluatedHand> {
    match variant {
        Variant::Nlh => {
            if hole_cards.len() != 2 {
                return None;
            }
            eval_nlh_7([hole_cards[0], hole_cards[1]], board).ok()
        }
        Variant::Plo4 => {
            if hole_cards.len() != 4 || board.len() != 5 {
                return None;
            }
            eval_plo4(
                [hole_cards[0], hole_cards[1], hole_cards[2], hole_cards[3]],
                [board[0], board[1], board[2], board[3], board[4]],
            )
            .ok()
        }
        Variant::Plo5 => {
            if hole_cards.len() != 5 || board.len() != 5 {
                return None;
            }
            eval_plo5(
                [
                    hole_cards[0],
                    hole_cards[1],
                    hole_cards[2],
                    hole_cards[3],
                    hole_cards[4],
                ],
                [board[0], board[1], board[2], board[3], board[4]],
            )
            .ok()
        }
        Variant::Roe => None,
    }
}

/// Order `winners` clockwise starting strictly after `dealer_seat` (button gets odd chip last)
/// and distribute `amount` evenly, awarding any remainder `amount % k` one chip at a time.
pub fn distribute_amount_clockwise(
    amount: u64,
    winners: &[u8],
    dealer_seat: u8,
    max_seats: u8,
) -> Vec<(u8, u64)> {
    distribute_amount_clockwise_by_unit(amount, winners, dealer_seat, max_seats, 1)
}

/// Order `winners` clockwise starting strictly after `dealer_seat` and distribute `amount`
/// in clean `chip_unit` increments, awarding odd `chip_unit` remainders clockwise and preserving
/// any legacy sub-unit remainder (`amount % chip_unit`) on the first clockwise winner.
pub fn distribute_amount_clockwise_by_unit(
    amount: u64,
    winners: &[u8],
    dealer_seat: u8,
    max_seats: u8,
    chip_unit: u64,
) -> Vec<(u8, u64)> {
    if winners.is_empty() || amount == 0 {
        return Vec::new();
    }
    let mut ordered = winners.to_vec();
    ordered.sort_by_key(|&seat| {
        // Distance strictly clockwise from dealer_seat: 1..=max_seats
        let dist = if seat > dealer_seat {
            seat - dealer_seat
        } else {
            max_seats - dealer_seat + seat
        };
        if dist == 0 {
            max_seats
        } else {
            dist
        }
    });

    let u = chip_unit.max(1);
    let whole_units = amount / u;
    let sub_rem = amount % u;
    let k = ordered.len() as u64;
    let base_units = whole_units / k;
    let odd_units = (whole_units % k) as usize;

    ordered
        .into_iter()
        .enumerate()
        .filter_map(|(i, seat)| {
            let share = base_units.saturating_mul(u)
                + if i < odd_units { u } else { 0 }
                + if i == 0 { sub_rem } else { 0 };
            if share > 0 {
                Some((seat, share))
            } else {
                None
            }
        })
        .collect()
}

/// Award all pots uncontested to the single non-folded survivor (no showdown).
/// Returns `(pool_deducted, pot_winners)` where each `pot_winners` entry records
/// `(eligible_seats, winner_player_ids)` for each settled pot.
pub fn settle_uncontested(
    config: &TableConfig,
    seats: &mut [Option<SeatState>],
    hand: &mut HandState,
    winner_seat: u8,
    events: &mut Vec<EngineEvent>,
) -> (u64, Vec<PotWinners>) {
    if let Some(ev) = return_uncalled_bet(seats) {
        events.push(ev);
    }

    hand.pots = rebuild_pots(seats, hand.dead_pot);
    hand.dead_pot = 0;

    let saw_flop = !hand.board_a.is_empty();
    let total_pot: u64 = u64::try_from(
        hand.pots
            .iter()
            .map(|p| u128::from(p.amount))
            .sum::<u128>(),
    )
    .unwrap_or(u64::MAX);
    let pool_fee = compute_club_pool_deduction(config, total_pot, saw_flop);
    let pool_deducted = deduct_club_pool_from_pots(&mut hand.pots, pool_fee);

    let winner_id = seats[winner_seat as usize]
        .as_ref()
        .map(|s| s.player_id)
        .unwrap_or(UserId(0));

    let mut awards = Vec::new();
    let mut pot_winners = Vec::new();
    for (pot_idx, pot) in hand.pots.iter().enumerate() {
        if pot.amount == 0 {
            continue;
        }
        if let Some(s) = seats[winner_seat as usize].as_mut() {
            s.stack = s.stack.saturating_add(pot.amount);
        }
        pot_winners.push((pot.eligible_seats.clone(), vec![winner_id]));
        awards.push(PotAwardDetail {
            pot_index: pot_idx,
            board_index: 0,
            seat: winner_seat,
            player_id: winner_id,
            amount: pot.amount,
        });
        hand.timeline.push(HandTimelineEntry {
            street: hand.street,
            kind: TimelineEventKind::PotAward {
                pot_index: pot_idx,
                board_index: 0,
                seat: winner_seat,
                amount: pot.amount,
            },
        });
    }
    hand.pots.clear();

    if !awards.is_empty() {
        events.push(EngineEvent::PotsAwarded { awards });
    }
    (pool_deducted, pot_winners)
}

/// Evaluate showdown across 1 or 2 boards (`board_a`, optional `board_b`), update `revealed_mask`
/// according to showdown reveal/muck rules, and distribute all pots with odd-chip splits.
/// Returns `(pool_deducted, pot_winners)` where each `pot_winners` entry records
/// `(eligible_seats, winner_player_ids)` for each settled pot.
pub fn settle_showdown(
    config: &TableConfig,
    variant: Variant,
    max_seats: u8,
    seats: &mut [Option<SeatState>],
    hand: &mut HandState,
    all_in_runout: bool,
    events: &mut Vec<EngineEvent>,
) -> (u64, Vec<PotWinners>) {
    if let Some(ev) = return_uncalled_bet(seats) {
        events.push(ev);
    }
    hand.pots = rebuild_pots(seats, hand.dead_pot);
    hand.dead_pot = 0;

    let saw_flop = !hand.board_a.is_empty();
    let total_pot: u64 = u64::try_from(
        hand.pots
            .iter()
            .map(|p| u128::from(p.amount))
            .sum::<u128>(),
    )
    .unwrap_or(u64::MAX);
    let pool_fee = compute_club_pool_deduction(config, total_pot, saw_flop);
    let pool_deducted = deduct_club_pool_from_pots(&mut hand.pots, pool_fee);

    let contenders: Vec<u8> = seats
        .iter()
        .enumerate()
        .filter_map(|(idx, slot)| {
            slot.as_ref()
                .filter(|s| s.in_hand && !s.folded)
                .map(|_| idx as u8)
        })
        .collect();

    let mut boards: Vec<(u8, &[Card])> = vec![(0, &hand.board_a)];
    if let Some(b2) = &hand.board_b {
        boards.push((1, b2));
    }

    // Evaluate all contenders on each board.
    let mut board_evals: Vec<(u8, Vec<(u8, EvaluatedHand)>)> = Vec::with_capacity(boards.len());
    for (board_idx, board_cards) in &boards {
        let mut evals = Vec::with_capacity(contenders.len());
        for &seat in &contenders {
            if let Some(s) = &seats[seat as usize] {
                if let Some(eval) = evaluate_seat_hand(variant, &s.hole_cards, board_cards) {
                    evals.push((seat, eval));
                }
            }
        }
        board_evals.push((*board_idx, evals));
    }

    // Award each pot across 1 or 2 boards.
    let mut awards = Vec::new();
    let mut pot_winners = Vec::new();
    let mut won_any_pot_seats: Vec<u8> = Vec::new();
    let split_two_boards = boards.len() == 2;
    let chip_unit = config.chip_unit().max(1);

    for (pot_idx, pot) in hand.pots.iter().enumerate() {
        if pot.amount == 0 || pot.eligible_seats.is_empty() {
            continue;
        }
        let mut winners_for_pot: Vec<UserId> = Vec::new();
        if split_two_boards {
            // Split in clean table chip_unit increments; odd chip_unit + any legacy sub-unit remainder go to Board A.
            let whole_units = pot.amount / chip_unit;
            let half_b = (whole_units / 2).saturating_mul(chip_unit);
            let half_a = pot.amount.saturating_sub(half_b);
            let halves = [(0u8, half_a), (1u8, half_b)];

            for (board_idx, half_amt) in halves {
                if half_amt == 0 {
                    continue;
                }
                let evals = &board_evals[board_idx as usize].1;
                let winners = best_seats_for_pot(&pot.eligible_seats, evals);
                let payouts = distribute_amount_clockwise_by_unit(
                    half_amt,
                    &winners,
                    hand.dealer_seat,
                    max_seats,
                    chip_unit,
                );
                for (seat, amt) in payouts {
                    if let Some(s) = seats[seat as usize].as_mut() {
                        s.stack = s.stack.saturating_add(amt);
                        let player_id = s.player_id;
                        winners_for_pot.push(player_id);
                        if !won_any_pot_seats.contains(&seat) {
                            won_any_pot_seats.push(seat);
                        }
                        awards.push(PotAwardDetail {
                            pot_index: pot_idx,
                            board_index: board_idx,
                            seat,
                            player_id,
                            amount: amt,
                        });
                        hand.timeline.push(HandTimelineEntry {
                            street: Street::River,
                            kind: TimelineEventKind::PotAward {
                                pot_index: pot_idx,
                                board_index: board_idx,
                                seat,
                                amount: amt,
                            },
                        });
                    }
                }
            }
        } else {
            let evals = &board_evals[0].1;
            let winners = best_seats_for_pot(&pot.eligible_seats, evals);
            let payouts = distribute_amount_clockwise_by_unit(
                pot.amount,
                &winners,
                hand.dealer_seat,
                max_seats,
                chip_unit,
            );
            for (seat, amt) in payouts {
                if let Some(s) = seats[seat as usize].as_mut() {
                    s.stack = s.stack.saturating_add(amt);
                    let player_id = s.player_id;
                    winners_for_pot.push(player_id);
                    if !won_any_pot_seats.contains(&seat) {
                        won_any_pot_seats.push(seat);
                    }
                    awards.push(PotAwardDetail {
                        pot_index: pot_idx,
                        board_index: 0,
                        seat,
                        player_id,
                        amount: amt,
                    });
                    hand.timeline.push(HandTimelineEntry {
                        street: Street::River,
                        kind: TimelineEventKind::PotAward {
                            pot_index: pot_idx,
                            board_index: 0,
                            seat,
                            amount: amt,
                        },
                    });
                }
            }
        }
        winners_for_pot.sort_unstable();
        winners_for_pot.dedup();
        pot_winners.push((pot.eligible_seats.clone(), winners_for_pot));
    }

    // Determine which seats reveal their hole cards vs muck at showdown:
    // - On an all-in runout (or RIT), all contenders reveal.
    // - On a normal River showdown: first-to-show (last aggressor or first clockwise from dealer)
    //   reveals, plus any contender who won/split any pot or is all-in.
    //   Non-all-in losers who act behind a better already-shown hand muck automatically
    //   (keeping revealed_mask = 0 unless they voluntarily call ShowCards later).
    let first_to_show = find_first_to_show(seats, hand, &contenders, max_seats);
    for &seat in &contenders {
        if let Some(s) = seats[seat as usize].as_mut() {
            let must_show = all_in_runout
                || s.all_in
                || Some(seat) == first_to_show
                || won_any_pot_seats.contains(&seat);
            if must_show {
                let full_mask = if s.hole_cards.len() >= 8 {
                    0xFF
                } else {
                    (1u8 << s.hole_cards.len()) - 1
                };
                s.revealed_mask |= full_mask;
            }
        }
    }

    let mut eval_details = Vec::new();
    for (board_idx, evals) in &board_evals {
        for (seat, eval) in evals {
            if let Some(s) = &seats[*seat as usize] {
                if s.revealed_mask != 0 {
                    eval_details.push(ShowdownEvalDetail {
                        board_index: *board_idx,
                        seat: *seat,
                        player_id: s.player_id,
                        category: eval.category,
                        best_five: eval.best_five,
                    });
                    hand.timeline.push(HandTimelineEntry {
                        street: Street::River,
                        kind: TimelineEventKind::ShowdownEval {
                            board_index: *board_idx,
                            seat: *seat,
                            category: eval.category,
                            best_five: eval.best_five,
                        },
                    });
                }
            }
        }
    }

    hand.pots.clear();

    if !eval_details.is_empty() {
        events.push(EngineEvent::ShowdownEvaluated {
            evaluations: eval_details,
        });
    }
    if !awards.is_empty() {
        events.push(EngineEvent::PotsAwarded { awards });
    }
    (pool_deducted, pot_winners)
}

fn best_seats_for_pot(eligible: &[u8], evals: &[(u8, EvaluatedHand)]) -> Vec<u8> {
    let mut best_rank = None;
    let mut winners = Vec::new();
    for &(seat, eval) in evals {
        if !eligible.contains(&seat) {
            continue;
        }
        match best_rank {
            None => {
                best_rank = Some(eval.rank);
                winners.push(seat);
            }
            Some(r) if eval.rank > r => {
                best_rank = Some(eval.rank);
                winners.clear();
                winners.push(seat);
            }
            Some(r) if eval.rank == r => {
                winners.push(seat);
            }
            _ => {}
        }
    }
    winners
}

fn find_first_to_show(
    seats: &[Option<SeatState>],
    hand: &HandState,
    contenders: &[u8],
    max_seats: u8,
) -> Option<u8> {
    if let Some(agg) = hand.last_aggressor_seat {
        if contenders.contains(&agg)
            && seats[agg as usize]
                .as_ref()
                .is_some_and(|s| s.in_hand && !s.folded)
        {
            return Some(agg);
        }
    }
    for offset in 1..=max_seats {
        let idx = (hand.dealer_seat + offset) % max_seats;
        if contenders.contains(&idx) {
            return Some(idx);
        }
    }
    contenders.first().copied()
}

#[cfg(test)]
mod club_pool_tests {
    use super::*;
    use crate::engine::apply;
    use crate::state::TableState;
    use crate::types::{BetAction, EngineCommand, TableId};

    fn pool_cfg(bps: u16, cap: u64, no_flop_no_drop: bool) -> TableConfig {
        TableConfig {
            variant: Variant::Nlh,
            max_seats: 6,
            small_blind: 10,
            big_blind: 20,
            ante: 0,
            big_blind_ante: false,
            min_buyin: 400,
            max_buyin: 2_000,
            action_clock_ms: Some(15_000),
            timebank_initial_ms: 0,
            timebank_max_chips: 0,
            timebank_replenish_hands: 0,
            disconnect_grace_ms: 15_000,
            allow_utg_straddle: false,
            allow_mississippi_straddle: false,
            allow_run_it_twice: true,
            bomb_pot_rule: None,
            allow_rabbit_hunt: false,
            require_buyin_approval: false,
            club_pool_bps: bps,
            club_pool_cap_chips: cap,
            club_pool_no_flop_no_drop: no_flop_no_drop,
            tournament_mode: false,
        }
    }

    #[test]
    fn compute_club_pool_deduction_respects_zero_flop_and_cap() {
        assert_eq!(compute_club_pool_deduction(&pool_cfg(0, 0, true), 1000, true), 0);
        // No flop, no drop enabled -> 0 pre-flop, 50 post-flop
        assert_eq!(compute_club_pool_deduction(&pool_cfg(500, 60, true), 1000, false), 0);
        assert_eq!(compute_club_pool_deduction(&pool_cfg(500, 60, true), 1000, true), 50);
        // Cap enforced
        assert_eq!(compute_club_pool_deduction(&pool_cfg(500, 60, true), 2000, true), 60);
        // No flop, no drop disabled -> deducts pre-flop
        assert_eq!(compute_club_pool_deduction(&pool_cfg(500, 60, false), 400, false), 20);
        // Validation rejects invalid bps / missing cap
        assert!(pool_cfg(1001, 60, true).validate().is_err());
        assert!(pool_cfg(500, 0, true).validate().is_err());
    }

    #[test]
    fn club_pool_post_flop_showdown_and_conservation_invariant() {
        let mut state = TableState::new(TableId(1), None, pool_cfg(500, 60, true)).unwrap();
        let p1 = UserId(1);
        let p2 = UserId(2);
        apply(&mut state, EngineCommand::SeatPlayer { player_id: p1, display_name: "A".into(), seat: 0, buyin: 1000, now_ms: 1 }).unwrap();
        apply(&mut state, EngineCommand::SeatPlayer { player_id: p2, display_name: "B".into(), seat: 1, buyin: 1000, now_ms: 1 }).unwrap();

        // Hand 1: pre-flop fold -> 0 Club Pool with no_flop_no_drop = true
        apply(&mut state, EngineCommand::StartHand { rng_seed: [1u8; 32], force_bomb_pot: false, now_ms: 10 }).unwrap();
        let h = state.hand.as_ref().unwrap();
        let act_pid = state.seats[h.acting_seat.unwrap() as usize].as_ref().unwrap().player_id;
        let tok = h.turn_token;
        apply(&mut state, EngineCommand::PlayerAction { player_id: act_pid, turn_token: tok, action: BetAction::Fold, now_ms: 20 }).unwrap();
        assert_eq!(state.club_pool_collected, 0);
        assert!(state.is_chip_conserved());

        // Hand 2: call pre-flop, check down to showdown (pot = 40 -> 5% = 2 -> rounds down to 0 on 10/20 unit=10)
        apply(&mut state, EngineCommand::StartHand { rng_seed: [2u8; 32], force_bomb_pot: false, now_ms: 100 }).unwrap();
        let mut step = 0u64;
        while state.hand.is_some() {
            let h = state.hand.as_ref().unwrap();
            let seat = h.acting_seat.unwrap();
            let pid = state.seats[seat as usize].as_ref().unwrap().player_id;
            let tok = h.turn_token;
            let action = if h.current_bet > state.seats[seat as usize].as_ref().unwrap().street_bet {
                BetAction::Call
            } else {
                BetAction::Check
            };
            apply(&mut state, EngineCommand::PlayerAction { player_id: pid, turn_token: tok, action, now_ms: 110 + step }).unwrap();
            step += 1;
        }
        assert_eq!(state.club_pool_collected, 0);
        assert_eq!(state.total_chips_on_table() + state.club_pool_collected, 2000);
        assert!(state.is_chip_conserved());

        // Hand 3: raise to 100, call -> contested pot = 200 -> 5% = 10 (exact 10/20 chip_unit)
        apply(&mut state, EngineCommand::StartHand { rng_seed: [4u8; 32], force_bomb_pot: false, now_ms: 200 }).unwrap();
        let mut step3 = 0u64;
        while state.hand.is_some() {
            let h = state.hand.as_ref().unwrap();
            let seat = h.acting_seat.unwrap();
            let pid = state.seats[seat as usize].as_ref().unwrap().player_id;
            let tok = h.turn_token;
            let action = if step3 == 0 {
                BetAction::RaiseTo(100)
            } else if h.current_bet > state.seats[seat as usize].as_ref().unwrap().street_bet {
                BetAction::Call
            } else {
                BetAction::Check
            };
            apply(&mut state, EngineCommand::PlayerAction { player_id: pid, turn_token: tok, action, now_ms: 210 + step3 }).unwrap();
            step3 += 1;
        }
        assert_eq!(state.club_pool_collected, 10);
        assert_eq!(state.total_chips_on_table() + state.club_pool_collected, 2000);
        assert!(state.is_chip_conserved());
    }

    #[test]
    fn uncalled_bet_never_charged_club_pool() {
        let mut state = TableState::new(TableId(2), None, pool_cfg(1000, 500, false)).unwrap();
        apply(&mut state, EngineCommand::SeatPlayer { player_id: UserId(1), display_name: "A".into(), seat: 0, buyin: 1000, now_ms: 1 }).unwrap();
        apply(&mut state, EngineCommand::SeatPlayer { player_id: UserId(2), display_name: "B".into(), seat: 1, buyin: 1000, now_ms: 1 }).unwrap();
        apply(&mut state, EngineCommand::StartHand { rng_seed: [3u8; 32], force_bomb_pot: false, now_ms: 10 }).unwrap();

        // First actor raises huge (all-in), second folds -> uncalled returned, contested pot = 40 -> 10% = 4 -> 0 on unit=10
        let h = state.hand.as_ref().unwrap();
        let seat1 = h.acting_seat.unwrap();
        let p1 = state.seats[seat1 as usize].as_ref().unwrap().player_id;
        let tok1 = h.turn_token;
        apply(&mut state, EngineCommand::PlayerAction { player_id: p1, turn_token: tok1, action: BetAction::RaiseTo(500), now_ms: 20 }).unwrap();

        let h2 = state.hand.as_ref().unwrap();
        let seat2 = h2.acting_seat.unwrap();
        let p2 = state.seats[seat2 as usize].as_ref().unwrap().player_id;
        let tok2 = h2.turn_token;
        apply(&mut state, EngineCommand::PlayerAction { player_id: p2, turn_token: tok2, action: BetAction::Fold, now_ms: 30 }).unwrap();

        assert_eq!(state.club_pool_collected, 0);
        assert!(state.is_chip_conserved());

        // Second hand: raise to 100, call, bet 400, fold -> contested pot = 200 -> 10% = 20 (never charged on uncalled 400)
        apply(&mut state, EngineCommand::StartHand { rng_seed: [5u8; 32], force_bomb_pot: false, now_ms: 100 }).unwrap();
        for (i, action) in [BetAction::RaiseTo(100), BetAction::Call, BetAction::Bet(400), BetAction::Fold].into_iter().enumerate() {
            let (pid, tok) = {
                let h = state.hand.as_ref().unwrap();
                let s = h.acting_seat.unwrap();
                (state.seats[s as usize].as_ref().unwrap().player_id, h.turn_token)
            };
            apply(&mut state, EngineCommand::PlayerAction { player_id: pid, turn_token: tok, action, now_ms: 110 + (i as u64) * 10 }).unwrap();
        }

        assert_eq!(state.club_pool_collected, 20);
        assert!(state.is_chip_conserved());
    }

    #[test]
    fn chip_unit_and_split_pot_rounding_keep_clean_denominations() {
        let mut cfg = pool_cfg(500, 60, true);
        assert_eq!(cfg.chip_unit(), 10); // 10/20
        cfg.small_blind = 5;
        cfg.big_blind = 10;
        assert_eq!(cfg.chip_unit(), 5);
        cfg.small_blind = 25;
        cfg.big_blind = 50;
        assert_eq!(cfg.chip_unit(), 25);
        cfg.small_blind = 1;
        cfg.big_blind = 2;
        assert_eq!(cfg.chip_unit(), 1);
        cfg.small_blind = 10;
        cfg.big_blind = 20;
        cfg.ante = 5;
        assert_eq!(cfg.chip_unit(), 5);

        // 30 split 2-way on 10/20 -> 20 / 10 (clockwise after dealer_seat 0)
        assert_eq!(distribute_amount_clockwise_by_unit(30, &[0, 1], 0, 6, 10), vec![(1, 20), (0, 10)]);
        // 100 split 3-way on 10/20 -> 40 / 30 / 30
        assert_eq!(distribute_amount_clockwise_by_unit(100, &[0, 2, 4], 0, 6, 10), vec![(2, 40), (4, 30), (0, 30)]);
        // Legacy sub-unit remainder stays conserved on first clockwise winner
        assert_eq!(distribute_amount_clockwise_by_unit(103, &[0, 2, 4], 0, 6, 10), vec![(2, 43), (4, 30), (0, 30)]);

        // RIT halving on 150 with chip_unit = 10 -> 80 / 70
        let whole_units = 150u64 / 10;
        let half_b = (whole_units / 2) * 10;
        let half_a = 150u64 - half_b;
        assert_eq!((half_a, half_b), (80, 70));
    }
}
