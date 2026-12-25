//! Strict per-viewer confidentiality projection, share anonymization, and text summary rendering.

use std::fmt::Write as _;

use poker_core::{
    BetAction, Card, CompletedHandRecord, HandCategory, HandTimelineEntry, StraddleKind, Street,
    TimelineEventKind, UserId, Variant,
};

use crate::types::{RedactedHandReplay, RedactedParticipant};

/// Projects an authoritative [`CompletedHandRecord`] for a specific `viewer` (`None` for
/// anonymous public inspection), strictly enforcing card confidentiality with zero Admin backdoor.
///
/// Rules:
/// - For participant `p`, if `viewer == Some(p.player_id)`, all `p.dealt_hole_cards` are included
///   even if `p` folded preflop or mucked at showdown.
/// - For all other participants, only cards whose bit is set in `p.revealed_mask` (via Showdown
///   or `Show One / Show Both`) are included; every other card becomes `None` (`??`).
#[must_use]
pub fn project_hand(
    record: &CompletedHandRecord,
    viewer: Option<UserId>,
) -> RedactedHandReplay {
    project_hand_with_number(record, viewer, record.hand_id.0)
}

/// Projects a [`CompletedHandRecord`] while overriding the displayed per-table `hand_number`.
#[must_use]
pub fn project_hand_with_number(
    record: &CompletedHandRecord,
    viewer: Option<UserId>,
    hand_number: u64,
) -> RedactedHandReplay {
    let participants: Vec<RedactedParticipant> = record
        .participants
        .iter()
        .map(|p| {
            let is_self = viewer == Some(p.player_id);
            let hole_cards = p
                .dealt_hole_cards
                .iter()
                .enumerate()
                .map(|(idx, &card)| {
                    let revealed = idx < 8 && (p.revealed_mask & (1u8 << idx)) != 0;
                    if is_self || revealed {
                        Some(card)
                    } else {
                        None
                    }
                })
                .collect();

            RedactedParticipant {
                seat: p.seat,
                user_id: Some(p.player_id),
                display_name: p.display_name.clone(),
                starting_stack: p.starting_stack,
                ending_stack: p.ending_stack,
                net_delta: p.net_delta,
                hole_cards,
                revealed_mask: p.revealed_mask,
            }
        })
        .collect();

    let total_pot = compute_total_pot(&record.timeline);
    let (rabbit_hunt_cards, rabbit_hunt_not_dealt) = extract_rabbit_hunt(&record.timeline);

    let mut replay = RedactedHandReplay {
        hand_id: record.hand_id,
        hand_number,
        timestamp_ms: record.timestamp_ms,
        table_id: record.table_id,
        club_id: record.club_id,
        variant: record.variant,
        small_blind: record.small_blind,
        big_blind: record.big_blind,
        ante: record.ante,
        big_blind_ante: record.big_blind_ante,
        straddle: record.straddle,
        is_bomb_pot: record.is_bomb_pot,
        is_double_board: record.is_double_board,
        is_run_it_twice: record.is_run_it_twice,
        dealer_seat: record.dealer_seat,
        board_a: record.board_a.clone(),
        board_b: record.board_b.clone(),
        total_pot,
        rabbit_hunt_cards,
        rabbit_hunt_not_dealt,
        participants,
        timeline: record.timeline.clone(),
        text_summary: String::new(),
        anonymized: false,
        fairness_hash: record.fairness_hash.clone(),
        fairness_runout: record.fairness_runout.clone(),
        fairness_salt: record.fairness_salt.clone(),
        seed_proof: record.seed_proof.clone(),
    };

    replay.text_summary = render_text_summary(&replay);
    replay
}

/// Applies sharer-controlled name anonymization to an already-redacted [`RedactedHandReplay`],
/// replacing nicknames with `Hero` (for `sharer`) or `Seat N`, stripping `user_id`s, and
/// regenerating `text_summary`.
#[must_use]
pub fn anonymize_replay(mut replay: RedactedHandReplay, sharer: UserId) -> RedactedHandReplay {
    for p in &mut replay.participants {
        if p.user_id == Some(sharer) {
            p.display_name = "Hero".to_owned();
        } else {
            p.display_name = format!("Seat {}", u16::from(p.seat) + 1);
        }
        p.user_id = None;
    }
    replay.anonymized = true;
    replay.text_summary = render_text_summary(&replay);
    replay
}

/// Renders a scannable street-by-street text breakdown solely from a redacted [`RedactedHandReplay`].
#[must_use]
pub fn render_text_summary(replay: &RedactedHandReplay) -> String {
    let mut out = String::new();
    let variant_str = match replay.variant {
        Variant::Nlh => "NLH",
        Variant::Plo4 => "PLO4",
        Variant::Plo5 => "PLO5",
        Variant::Roe => "ROE",
    };

    let mut flags = Vec::new();
    if let Some((seat, kind)) = replay.straddle {
        let label = match kind {
            StraddleKind::Utg => "UTG Straddle",
            StraddleKind::Mississippi => "Mississippi Straddle",
        };
        flags.push(format!("{label} Seat {}", u16::from(seat) + 1));
    }
    if replay.is_bomb_pot {
        flags.push("Bomb Pot".to_owned());
    }
    if replay.is_double_board {
        flags.push("Double Board".to_owned());
    }
    if replay.is_run_it_twice {
        flags.push("Run It Twice".to_owned());
    }

    let _ = writeln!(
        out,
        "Hand #{} | {} {}/{} (Ante {}{}) | Dealer Seat {}{}",
        replay.display_hand_number(),
        variant_str,
        replay.small_blind,
        replay.big_blind,
        replay.ante,
        if replay.big_blind_ante { " BBA" } else { "" },
        u16::from(replay.dealer_seat) + 1,
        if flags.is_empty() {
            String::new()
        } else {
            format!(" | [{}]", flags.join(", "))
        }
    );

    let _ = writeln!(out, "*** HOLE CARDS ***");
    for p in &replay.participants {
        let cards_str = format_redacted_cards(&p.hole_cards);
        let _ = writeln!(
            out,
            "Seat {}: {} ({} chips) [{}]",
            u16::from(p.seat) + 1,
            p.display_name,
            p.starting_stack,
            cards_str
        );
    }

    let mut current_street: Option<Street> = None;
    let mut in_showdown = false;
    let mut saw_rabbit_hunt = false;

    for entry in &replay.timeline {
        match &entry.kind {
            TimelineEventKind::ShowdownEval { .. } => {
                if !in_showdown {
                    let _ = writeln!(out, "*** SHOWDOWN ***");
                    in_showdown = true;
                }
            }
            TimelineEventKind::RabbitHuntPeek { .. } => {
                if !saw_rabbit_hunt {
                    let _ = writeln!(out, "*** RABBIT HUNT (NOT DEALT) ***");
                    saw_rabbit_hunt = true;
                }
            }
            _ => {
                if current_street != Some(entry.street) {
                    current_street = Some(entry.street);
                    let header = match entry.street {
                        Street::Preflop => "*** PREFLOP ***",
                        Street::Flop => "*** FLOP ***",
                        Street::Turn => "*** TURN ***",
                        Street::River => "*** RIVER ***",
                    };
                    let _ = writeln!(out, "{header}");
                }
            }
        }
        format_timeline_line(&mut out, replay, entry);
    }

    let _ = writeln!(out, "*** SUMMARY ***");
    let _ = writeln!(
        out,
        "Total Pot: {} | Board A: [{}]{}",
        replay.total_pot,
        format_cards(&replay.board_a),
        replay
            .board_b
            .as_ref()
            .map(|b| format!(" | Board B: [{}]", format_cards(b)))
            .unwrap_or_default()
    );

    for p in &replay.participants {
        let delta_str = if p.net_delta > 0 {
            format!("+{}", p.net_delta)
        } else {
            format!("{}", p.net_delta)
        };
        let _ = writeln!(
            out,
            "Seat {}: {} -> ending {} ({delta_str})",
            u16::from(p.seat) + 1,
            p.display_name,
            p.ending_stack
        );
    }

    out
}

fn participant_name(replay: &RedactedHandReplay, seat: u8) -> String {
    replay
        .participants
        .iter()
        .find(|p| p.seat == seat)
        .map(|p| p.display_name.clone())
        .unwrap_or_else(|| format!("Seat {}", u16::from(seat) + 1))
}

fn format_timeline_line(
    out: &mut String,
    replay: &RedactedHandReplay,
    entry: &HandTimelineEntry,
) {
    match &entry.kind {
        TimelineEventKind::PostBlind {
            seat,
            amount,
            is_small_blind,
        } => {
            let role = if *is_small_blind { "small blind" } else { "big blind" };
            let _ = writeln!(out, "{}: posts {role} {amount}", participant_name(replay, *seat));
        }
        TimelineEventKind::PostAnte {
            seat,
            amount,
            is_big_blind_ante,
        } => {
            let kind = if *is_big_blind_ante { "big blind ante" } else { "ante" };
            let _ = writeln!(out, "{}: posts {kind} {amount}", participant_name(replay, *seat));
        }
        TimelineEventKind::Straddle { seat, kind, amount } => {
            let label = match kind {
                StraddleKind::Utg => "UTG straddle",
                StraddleKind::Mississippi => "Mississippi straddle",
            };
            let _ = writeln!(out, "{}: posts {label} {amount}", participant_name(replay, *seat));
        }
        TimelineEventKind::BombPotAnte { seat, amount } => {
            let _ = writeln!(out, "{}: posts bomb pot ante {amount}", participant_name(replay, *seat));
        }
        TimelineEventKind::Check { seat } => {
            let _ = writeln!(out, "{}: checks", participant_name(replay, *seat));
        }
        TimelineEventKind::Bet { seat, amount } => {
            let _ = writeln!(out, "{}: bets {amount}", participant_name(replay, *seat));
        }
        TimelineEventKind::Call { seat, amount } => {
            let _ = writeln!(out, "{}: calls {amount}", participant_name(replay, *seat));
        }
        TimelineEventKind::RaiseTo { seat, amount } => {
            let _ = writeln!(out, "{}: raises to {amount}", participant_name(replay, *seat));
        }
        TimelineEventKind::Fold { seat } => {
            let _ = writeln!(out, "{}: folds", participant_name(replay, *seat));
        }
        TimelineEventKind::DisconnectAutoAction { seat, action } => {
            let act = match action {
                BetAction::Check => "checks",
                BetAction::Fold => "folds",
                BetAction::Call => "calls",
                BetAction::Bet(a) => {
                    let _ = writeln!(out, "{} (timeout auto): bets {a}", participant_name(replay, *seat));
                    return;
                }
                BetAction::RaiseTo(a) => {
                    let _ = writeln!(
                        out,
                        "{} (timeout auto): raises to {a}",
                        participant_name(replay, *seat)
                    );
                    return;
                }
            };
            let _ = writeln!(out, "{} (timeout auto): {act}", participant_name(replay, *seat));
        }
        TimelineEventKind::SidePotFormed {
            pot_index,
            amount,
            eligible_seats,
        } => {
            let seats: Vec<String> = eligible_seats
                .iter()
                .map(|&s| format!("Seat {}", u16::from(s) + 1))
                .collect();
            let _ = writeln!(
                out,
                "Pot #{pot_index} ({amount} chips) eligible: [{}]",
                seats.join(", ")
            );
        }
        TimelineEventKind::RitConsent {
            accepted,
            contenders,
        } => {
            let _ = writeln!(
                out,
                "Run It Twice {} ({} contenders)",
                if *accepted { "accepted" } else { "declined" },
                contenders.len()
            );
        }
        TimelineEventKind::BoardDealt { board_index, cards } => {
            let label = if *board_index == 0 { "Board A" } else { "Board B" };
            let _ = writeln!(out, "{label} dealt: [{}]", format_cards(cards));
        }
        TimelineEventKind::ShowdownEval {
            board_index,
            seat,
            category,
            best_five,
        } => {
            let label = if *board_index == 0 { "Board A" } else { "Board B" };
            let _ = writeln!(
                out,
                "{} ({label}): {} [{}]",
                participant_name(replay, *seat),
                category_name(*category),
                format_cards(best_five)
            );
        }
        TimelineEventKind::PotAward {
            pot_index,
            board_index,
            seat,
            amount,
        } => {
            let label = if *board_index == 0 { "Board A" } else { "Board B" };
            let _ = writeln!(
                out,
                "{} collects {amount} from Pot #{pot_index} ({label})",
                participant_name(replay, *seat)
            );
        }
        TimelineEventKind::RabbitHuntPeek { cards, not_dealt } => {
            let tag = if *not_dealt { "Not Dealt" } else { "Dealt" };
            let _ = writeln!(out, "Rabbit Hunt ({tag}): [{}]", format_cards(cards));
        }
    }
}

fn category_name(cat: HandCategory) -> &'static str {
    match cat {
        HandCategory::HighCard => "High Card",
        HandCategory::OnePair => "One Pair",
        HandCategory::TwoPair => "Two Pair",
        HandCategory::ThreeOfAKind => "Three of a Kind",
        HandCategory::Straight => "Straight",
        HandCategory::Flush => "Flush",
        HandCategory::FullHouse => "Full House",
        HandCategory::FourOfAKind => "Four of a Kind",
        HandCategory::StraightFlush => "Straight Flush",
    }
}

fn format_cards(cards: &[Card]) -> String {
    cards
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(" ")
}

fn format_redacted_cards(cards: &[Option<Card>]) -> String {
    cards
        .iter()
        .map(|opt| match opt {
            Some(c) => c.to_string(),
            None => "??".to_owned(),
        })
        .collect::<Vec<_>>()
        .join(" ")
}

pub(crate) fn compute_total_pot(timeline: &[HandTimelineEntry]) -> u64 {
    let mut sum = 0u64;
    for entry in timeline {
        if let TimelineEventKind::PotAward { amount, .. } = entry.kind {
            sum = sum.saturating_add(amount);
        }
    }
    sum
}

pub(crate) fn has_showdown(timeline: &[HandTimelineEntry]) -> bool {
    timeline
        .iter()
        .any(|e| matches!(e.kind, TimelineEventKind::ShowdownEval { .. }))
}

/// Extracts compact winner names and winning hand description for hand history list cards.
pub fn summarize_hand_outcome(replay: &RedactedHandReplay) -> (Vec<String>, String) {
    let mut winner_seats: Vec<u8> = Vec::new();
    let mut showdown_cats: Vec<(u8, poker_core::HandCategory)> = Vec::new();

    for entry in &replay.timeline {
        match &entry.kind {
            TimelineEventKind::PotAward { seat, .. } => {
                if !winner_seats.contains(seat) {
                    winner_seats.push(*seat);
                }
            }
            TimelineEventKind::ShowdownEval { seat, category, .. } => {
                showdown_cats.push((*seat, *category));
            }
            _ => {}
        }
    }

    let winner_names: Vec<String> = if !winner_seats.is_empty() {
        winner_seats
            .iter()
            .filter_map(|ws| {
                replay
                    .participants
                    .iter()
                    .find(|p| p.seat == *ws)
                    .map(|p| p.display_name.clone())
            })
            .collect()
    } else {
        replay
            .participants
            .iter()
            .filter(|p| p.net_delta > 0)
            .map(|p| p.display_name.clone())
            .collect()
    };

    let revealed_count = replay
        .participants
        .iter()
        .filter(|p| p.hole_cards.iter().any(|c| c.is_some()))
        .count();

    let had_showdown = !showdown_cats.is_empty()
        || (replay.board_a.len() >= 5 && revealed_count >= 2);

    let winning_hand = if had_showdown {
        winner_seats
            .iter()
            .find_map(|ws| {
                showdown_cats
                    .iter()
                    .find(|(s, _)| s == ws)
                    .map(|(_, c)| format_category_label(*c).to_owned())
            })
            .unwrap_or_else(|| "Showdown".to_owned())
    } else {
        "Won without showdown".to_owned()
    };

    (winner_names, winning_hand)
}

fn format_category_label(cat: poker_core::HandCategory) -> &'static str {
    match cat {
        poker_core::HandCategory::HighCard => "High Card",
        poker_core::HandCategory::OnePair => "One Pair",
        poker_core::HandCategory::TwoPair => "Two Pair",
        poker_core::HandCategory::ThreeOfAKind => "Three of a Kind",
        poker_core::HandCategory::Straight => "Straight",
        poker_core::HandCategory::Flush => "Flush",
        poker_core::HandCategory::FullHouse => "Full House",
        poker_core::HandCategory::FourOfAKind => "Four of a Kind",
        poker_core::HandCategory::StraightFlush => "Straight Flush",
    }
}

pub(crate) fn extract_rabbit_hunt(timeline: &[HandTimelineEntry]) -> (Vec<Card>, bool) {
    let mut cards = Vec::new();
    let mut any = false;
    for entry in timeline {
        if let TimelineEventKind::RabbitHuntPeek {
            cards: peeked,
            not_dealt,
        } = &entry.kind
        {
            any = true;
            if *not_dealt {
                cards.extend_from_slice(peeked);
            }
        }
    }
    (cards, any)
}
