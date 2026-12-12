//! Side-pot construction, uncalled bet return, hand evaluation, and odd-chip distribution.

use poker_eval::{eval_nlh_7, eval_plo4, Card, EvaluatedHand};

use crate::state::{HandState, SeatState};
use crate::types::{
    EngineEvent, HandTimelineEntry, Pot, PotAwardDetail, ShowdownEvalDetail, Street,
    TimelineEventKind, UserId, Variant,
};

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
            s.total_committed -= excess;
            s.stack += excess;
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

        let amount = band * count;
        if amount > 0 {
            if eligible.is_empty() {
                if let Some(last) = pots.last_mut() {
                    last.amount += amount;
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
                    last.amount += amount;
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
            main_pot.amount += dead_pot;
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

/// Evaluate a player's best hand against a 5-card board (`NLH` or `PLO4`).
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

    let k = ordered.len() as u64;
    let base = amount / k;
    let rem = (amount % k) as usize;

    ordered
        .into_iter()
        .enumerate()
        .filter_map(|(i, seat)| {
            let share = base + u64::from(i < rem);
            if share > 0 {
                Some((seat, share))
            } else {
                None
            }
        })
        .collect()
}

/// Award all pots uncontested to the single non-folded survivor (no showdown).
pub fn settle_uncontested(
    seats: &mut [Option<SeatState>],
    hand: &mut HandState,
    winner_seat: u8,
    events: &mut Vec<EngineEvent>,
) {
    if let Some(ev) = return_uncalled_bet(seats) {
        events.push(ev);
    }

    hand.pots = rebuild_pots(seats, hand.dead_pot);
    hand.dead_pot = 0;

    let winner_id = seats[winner_seat as usize]
        .as_ref()
        .map(|s| s.player_id)
        .unwrap_or(UserId(0));

    let mut awards = Vec::new();
    for (pot_idx, pot) in hand.pots.iter().enumerate() {
        if pot.amount == 0 {
            continue;
        }
        if let Some(s) = seats[winner_seat as usize].as_mut() {
            s.stack += pot.amount;
        }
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
}

/// Evaluate showdown across 1 or 2 boards (`board_a`, optional `board_b`), update `revealed_mask`
/// according to showdown reveal/muck rules, and distribute all pots with odd-chip splits.
pub fn settle_showdown(
    variant: Variant,
    max_seats: u8,
    seats: &mut [Option<SeatState>],
    hand: &mut HandState,
    all_in_runout: bool,
    events: &mut Vec<EngineEvent>,
) {
    if let Some(ev) = return_uncalled_bet(seats) {
        events.push(ev);
    }
    hand.pots = rebuild_pots(seats, hand.dead_pot);
    hand.dead_pot = 0;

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
    let mut won_any_pot_seats: Vec<u8> = Vec::new();
    let split_two_boards = boards.len() == 2;

    for (pot_idx, pot) in hand.pots.iter().enumerate() {
        if pot.amount == 0 || pot.eligible_seats.is_empty() {
            continue;
        }
        if split_two_boards {
            // Odd chip from halving the pot goes to Board A (index 0).
            let half_a = (pot.amount / 2) + (pot.amount % 2);
            let half_b = pot.amount / 2;
            let halves = [(0u8, half_a), (1u8, half_b)];

            for (board_idx, half_amt) in halves {
                if half_amt == 0 {
                    continue;
                }
                let evals = &board_evals[board_idx as usize].1;
                let winners = best_seats_for_pot(&pot.eligible_seats, evals);
                let payouts =
                    distribute_amount_clockwise(half_amt, &winners, hand.dealer_seat, max_seats);
                for (seat, amt) in payouts {
                    if let Some(s) = seats[seat as usize].as_mut() {
                        s.stack += amt;
                        let player_id = s.player_id;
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
            let payouts =
                distribute_amount_clockwise(pot.amount, &winners, hand.dealer_seat, max_seats);
            for (seat, amt) in payouts {
                if let Some(s) = seats[seat as usize].as_mut() {
                    s.stack += amt;
                    let player_id = s.player_id;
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
