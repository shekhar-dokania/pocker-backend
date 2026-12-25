//! Live ASCII table renderer for `poker-sim play` and headless diagnostics.

use std::fmt::Write as _;

use poker_eval::{Card, Suit};
use poker_proto::{GameVariant, SeatStatus, SignalQuality, Street, TableSnapshot};

/// Formats a compact card byte (`0..52`) into a human-readable symbol like `"A♠"` or `"T♦"`.
pub fn format_card_byte(raw: u8) -> String {
    match Card::from_u8(raw) {
        Ok(card) => {
            let suit_sym = match card.suit() {
                Suit::Clubs => '♣',
                Suit::Diamonds => '♦',
                Suit::Hearts => '♥',
                Suit::Spades => '♠',
            };
            format!("{}{}", card.rank().as_char(), suit_sym)
        }
        Err(_) => "??".to_owned(),
    }
}

/// Formats a slice of card bytes (`0..52`) separated by spaces (returns `"--"` if empty).
pub fn format_card_list(cards: &[u8]) -> String {
    if cards.is_empty() {
        return "--".to_owned();
    }
    cards
        .iter()
        .map(|&b| format_card_byte(b))
        .collect::<Vec<_>>()
        .join(" ")
}

fn format_variant(variant: GameVariant) -> &'static str {
    match variant {
        GameVariant::Nlh => "NLH",
        GameVariant::Plo4 => "PLO4",
        GameVariant::Plo5 => "PLO5",
    }
}

fn format_street(street: Street) -> &'static str {
    match street {
        Street::Waiting => "WAITING",
        Street::Preflop => "PREFLOP",
        Street::Flop => "FLOP",
        Street::Turn => "TURN",
        Street::River => "RIVER",
        Street::Showdown => "SHOWDOWN",
        Street::RitConsent => "RIT_CONSENT",
    }
}

fn format_signal(signal: SignalQuality) -> &'static str {
    match signal {
        SignalQuality::Good => "GOOD",
        SignalQuality::Fair => "FAIR",
        SignalQuality::Poor => "POOR",
    }
}

fn format_seat_status(status: SeatStatus) -> &'static str {
    match status {
        SeatStatus::Empty => "EMPTY",
        SeatStatus::Active => "ACTIVE",
        SeatStatus::Folded => "FOLDED",
        SeatStatus::AllIn => "ALL-IN",
        SeatStatus::SittingOut => "SITOUT",
        SeatStatus::Disconnected => "DISC",
    }
}

/// Renders a live ASCII table view from a redacted [`TableSnapshot`].
pub fn render_ascii_table(
    snapshot: &TableSnapshot,
    viewer_seat: Option<u32>,
    last_hand_summary: Option<&str>,
) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "================================================================================"
    );
    let _ = write!(
        out,
        " TABLE: {} ({}) | {} {}-max | Blinds: {}/{}",
        snapshot.table_name,
        snapshot.table_id,
        format_variant(snapshot.variant),
        snapshot.max_seats,
        snapshot.small_blind,
        snapshot.big_blind,
    );
    if snapshot.ante > 0 {
        let _ = write!(out, " (Ante {})", snapshot.ante);
    }
    if snapshot.is_paused {
        let _ = write!(out, " [PAUSED]");
    }
    if snapshot.is_double_board {
        let _ = write!(out, " [DOUBLE-BOARD]");
    }
    let _ = writeln!(out);

    let _ = writeln!(
        out,
        " HAND #{} | STREET: {} | BET: {} | MIN-RAISE: {}",
        snapshot.hand_id,
        format_street(snapshot.street),
        snapshot.current_bet,
        snapshot.min_raise_to,
    );

    let _ = writeln!(out, " BOARD A: [ {} ]", format_card_list(&snapshot.board_a));
    if snapshot.is_double_board || !snapshot.board_b.is_empty() {
        let _ = writeln!(out, " BOARD B: [ {} ]", format_card_list(&snapshot.board_b));
    }

    if snapshot.pots.is_empty() {
        let _ = writeln!(out, " POTS   : 0");
    } else {
        let pot_strs: Vec<String> = snapshot
            .pots
            .iter()
            .enumerate()
            .map(|(i, p)| {
                let label = if i == 0 {
                    "Main".to_owned()
                } else {
                    format!("Side{i}")
                };
                format!("{label}: {} (seats {:?})", p.amount, p.eligible_seats)
            })
            .collect();
        let _ = writeln!(out, " POTS   : {}", pot_strs.join(" | "));
    }

    if let Some(acting) = snapshot.acting_seat {
        let timer_kind = if snapshot.is_disconnect_grace {
            "GRACE"
        } else {
            "CLOCK"
        };
        let _ = writeln!(
            out,
            " TURN   : Seat {} | {}: {:.1}s | Token: {}",
            acting,
            timer_kind,
            snapshot.turn_remaining_ms as f64 / 1000.0,
            snapshot.turn_token
        );
    }
    if snapshot.rit_offered {
        let _ = writeln!(
            out,
            " RIT    : Run-It-Twice offer open ({:.1}s remaining)",
            snapshot.rit_remaining_ms as f64 / 1000.0
        );
    }
    if snapshot.rabbit_hunt_available {
        let _ = writeln!(out, " RABBIT : Rabbit Hunt available (`rabbit`)");
    }

    let _ = writeln!(
        out,
        "--------------------------------------------------------------------------------"
    );
    let _ = writeln!(
        out,
        " {:<4} {:<14} {:>8} {:>7} {:<8} {:<5} {:<16}",
        "SEAT", "PLAYER", "STACK", "BET", "STATUS", "SIG", "CARDS"
    );

    for seat in &snapshot.seats {
        if seat.status == SeatStatus::Empty {
            continue;
        }
        let btn = if seat.seat == snapshot.dealer_seat {
            "D"
        } else {
            " "
        };
        let act = if snapshot.acting_seat == Some(seat.seat) {
            "*"
        } else {
            " "
        };
        let you = if viewer_seat == Some(seat.seat) {
            " (YOU)"
        } else {
            ""
        };
        let mut name = format!("{}{}", seat.display_name, you);
        if name.len() > 14 {
            name.truncate(14);
        }

        let cards_str = if !seat.hole_cards.is_empty() {
            format!("[{}]", format_card_list(&seat.hole_cards))
        } else if seat.hole_card_count > 0 {
            let backs = vec!["??"; seat.hole_card_count as usize].join(" ");
            format!("[{backs}]")
        } else {
            "--".to_owned()
        };

        let _ = writeln!(
            out,
            " {act}{btn}{:<2} {:<14} {:>8} {:>7} {:<8} {:<5} {:<16}",
            seat.seat,
            name,
            seat.stack,
            seat.street_bet,
            format_seat_status(seat.status),
            format_signal(seat.signal),
            cards_str
        );
    }

    if !snapshot.waitlist_user_ids.is_empty() {
        let _ = writeln!(out, " WAITLIST: {:?}", snapshot.waitlist_user_ids);
    }

    if let Some(summary) = last_hand_summary {
        let _ = writeln!(
            out,
            "--------------------------------------------------------------------------------"
        );
        let _ = writeln!(out, " LAST HAND: {summary}");
    }
    let _ = writeln!(
        out,
        "================================================================================"
    );
    out
}
