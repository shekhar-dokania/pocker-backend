//! Automated NLH & PLO4 bots and client-side delta/snapshot state mirror.

use poker_core::{BetAction, ShowMask as CoreShowMask, TableState, Variant};
use poker_eval::{plo_max_street_bet, ChaCha20Rng};
use poker_proto::{
    ActionAck, ActionKind, GameVariant, PlayerAction, PotView, SeatStatus, SeatView, ServerEnvelope,
    ServerPayload, SessionNotice, SessionNoticeKind, Street, TableDelta, TableDeltaKind,
    TableSnapshot,
};

use crate::renderer::format_card_list;

/// Client-side table state mirror hydrated from [`TableSnapshot`] and incremental [`TableDelta`]s.
#[derive(Clone, Debug, Default)]
pub struct ClientTableMirror {
    /// Authenticated viewer's user ID.
    pub viewer_user_id: u64,
    /// Viewer's seat index (if seated).
    pub viewer_seat: Option<u32>,
    /// Latest reconstructed [`TableSnapshot`].
    pub snapshot: Option<TableSnapshot>,
    /// Highest `server_seq` applied by this client (used for `JoinOrResume`).
    pub last_seen_server_seq: u64,
    /// Human-readable summary of the most recent completed hand.
    pub last_hand_summary: Option<String>,
    /// Action acknowledgements received from the server.
    pub acks: Vec<ActionAck>,
    /// Session notices received from the server.
    pub notices: Vec<SessionNotice>,
    /// Cards revealed via Rabbit Hunt (`not_dealt == true`).
    pub rabbit_hunt_cards: Vec<u8>,
    /// Received table chat / reaction lines.
    pub chat_log: Vec<String>,
    /// `true` if displaced by [`SessionNoticeKind::TakenOverByNewDevice`].
    pub taken_over: bool,
    /// `true` if server sent [`SessionNoticeKind::NeedsSnapshotResync`].
    pub needs_snapshot_resync: bool,
}

impl ClientTableMirror {
    /// Creates a new [`ClientTableMirror`] for `viewer_user_id`.
    pub fn new(viewer_user_id: u64) -> Self {
        Self {
            viewer_user_id,
            ..Self::default()
        }
    }

    /// Applies an incoming [`ServerEnvelope`] to the local client mirror.
    pub fn apply_server_envelope(&mut self, env: &ServerEnvelope) {
        if env.server_seq > self.last_seen_server_seq {
            self.last_seen_server_seq = env.server_seq;
        }
        let Some(ref payload) = env.payload else {
            return;
        };
        match payload {
            ServerPayload::Snapshot(snap) => {
                self.viewer_seat = snap
                    .seats
                    .iter()
                    .find(|s| s.user_id == self.viewer_user_id && s.status != SeatStatus::Empty)
                    .map(|s| s.seat);
                self.snapshot = Some(snap.clone());
                self.needs_snapshot_resync = false;
            }
            ServerPayload::Delta(delta) => self.apply_delta(delta),
            ServerPayload::ActionAck(ack) => self.acks.push(*ack),
            ServerPayload::Pong(_) => {}
            ServerPayload::SignalUpdate(update) => {
                if let Some(snap) = self.snapshot.as_mut() {
                    for entry in &update.entries {
                        if let Some(seat) = snap.seats.iter_mut().find(|s| s.seat == entry.seat) {
                            seat.signal = entry.quality;
                        }
                    }
                }
            }
            ServerPayload::Notice(notice) => {
                self.notices.push(notice.clone());
                if let Some(ref kind) = notice.notice {
                    match kind {
                        SessionNoticeKind::TakenOverByNewDevice(_) => {
                            self.taken_over = true;
                        }
                        SessionNoticeKind::NeedsSnapshotResync(_) => {
                            self.needs_snapshot_resync = true;
                        }
                        SessionNoticeKind::TablePaused(_) => {
                            if let Some(snap) = self.snapshot.as_mut() {
                                snap.is_paused = true;
                            }
                        }
                        SessionNoticeKind::LowCreditsWarning(_)
                        | SessionNoticeKind::Moderation(_) => {}
                    }
                }
            }
            ServerPayload::SeedCeremony(_) => {}
        }
    }

    fn apply_delta(&mut self, delta: &TableDelta) {
        let Some(ref kind) = delta.kind else {
            return;
        };
        let Some(snap) = self.snapshot.as_mut() else {
            return;
        };
        if delta.hand_id != 0 {
            snap.hand_id = delta.hand_id;
        }

        match kind {
            TableDeltaKind::ActionApplied(act) => {
                if let Some(seat) = snap.seats.iter_mut().find(|s| s.seat == act.seat) {
                    let prev_stack = seat.stack;
                    seat.stack = act.new_stack;
                    let added = prev_stack.saturating_sub(act.new_stack);
                    seat.street_bet = seat.street_bet.saturating_add(added);
                    if seat.street_bet > snap.current_bet {
                        snap.current_bet = seat.street_bet;
                    }
                    seat.status = match act.action_kind {
                        ActionKind::Fold => SeatStatus::Folded,
                        ActionKind::AllIn => SeatStatus::AllIn,
                        _ if act.new_stack == 0 => SeatStatus::AllIn,
                        _ => SeatStatus::Active,
                    };
                }
                if let Some(first_pot) = snap.pots.first_mut() {
                    first_pot.amount = act.pot_total;
                } else {
                    snap.pots.push(PotView {
                        amount: act.pot_total,
                        eligible_seats: Vec::new(),
                    });
                }
                snap.acting_seat = act.next_actor_seat;
                snap.turn_remaining_ms = act.turn_remaining_ms;
            }
            TableDeltaKind::Deal(deal) => {
                snap.street = deal.street;
                snap.dealer_seat = deal.dealer_seat;
                snap.acting_seat = deal.next_actor_seat;
                snap.turn_remaining_ms = deal.turn_remaining_ms;
                snap.turn_token = deal.turn_token;
                snap.is_double_board = deal.is_double_board;

                if deal.street == Street::Preflop {
                    snap.board_a.clear();
                    snap.board_b.clear();
                    snap.current_bet = snap.big_blind;
                    snap.min_raise_to = snap.big_blind.saturating_mul(2);
                    for seat in &mut snap.seats {
                        seat.street_bet = 0;
                        if seat.status == SeatStatus::Folded || seat.status == SeatStatus::AllIn {
                            seat.status = SeatStatus::Active;
                        }
                    }
                    if !deal.viewer_hole_cards.is_empty() {
                        if let Some(vs) = self.viewer_seat {
                            if let Some(seat) = snap.seats.iter_mut().find(|s| s.seat == vs) {
                                seat.hole_cards = deal.viewer_hole_cards.clone();
                                seat.hole_card_count = deal.viewer_hole_cards.len() as u32;
                            }
                        }
                    }
                } else {
                    snap.current_bet = 0;
                    snap.min_raise_to = snap.big_blind;
                    for seat in &mut snap.seats {
                        seat.street_bet = 0;
                    }
                    snap.board_a.extend_from_slice(&deal.board_a_cards);
                    snap.board_b.extend_from_slice(&deal.board_b_cards);
                }
                if let Some(first_pot) = snap.pots.first_mut() {
                    first_pot.amount = deal.pot_total;
                } else {
                    snap.pots.push(PotView {
                        amount: deal.pot_total,
                        eligible_seats: Vec::new(),
                    });
                }
            }
            TableDeltaKind::RitOffer(rit) => {
                snap.rit_offered = !rit.is_resolved;
                snap.rit_remaining_ms = if rit.is_resolved { 0 } else { rit.timeout_ms };
                if !rit.is_resolved {
                    snap.street = Street::RitConsent;
                } else if rit.accepted {
                    snap.is_double_board = true;
                }
            }
            TableDeltaKind::DoubleBoardAward(award_ev) => {
                snap.street = Street::Showdown;
                snap.acting_seat = None;
                snap.rit_offered = false;
                for revealed in &award_ev.revealed_hands {
                    if let Some(seat) = snap.seats.iter_mut().find(|s| s.seat == revealed.seat) {
                        seat.hole_cards = revealed.cards.clone();
                        seat.hole_card_count = revealed.cards.len() as u32;
                    }
                }
                let summary = award_ev
                    .awards
                    .iter()
                    .map(|a| {
                        format!(
                            "B{}P{}: seats {:?} won {} ({})",
                            a.board_index,
                            a.pot_index,
                            a.winner_seats,
                            a.amount_each,
                            a.hand_description
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(" | ");
                if !summary.is_empty() {
                    self.last_hand_summary = Some(summary);
                }
            }
            TableDeltaKind::RabbitHunt(rh) => {
                self.rabbit_hunt_cards = rh.cards.clone();
                let desc = format!(
                    "RabbitHunt(not_dealt={}): [{}]",
                    rh.not_dealt,
                    format_card_list(&rh.cards)
                );
                self.last_hand_summary = Some(desc);
            }
            TableDeltaKind::Chat(chat) => {
                let text = match &chat.content {
                    Some(poker_proto::ChatContent::Text(s)) => s.clone(),
                    Some(poker_proto::ChatContent::PresetReactionId(id)) => {
                        format!("<reaction #{id}>")
                    }
                    None => String::new(),
                };
                self.chat_log.push(format!("{}: {text}", chat.sender_name));
            }
        }
    }
}

/// Deterministic automated poker bot supporting NLH, PLO4, PLO5, straddles, bomb pots, RIT, Show/Muck, and Rabbit Hunt.
#[derive(Debug, Clone)]
pub struct PokerBot {
    /// Bot's user ID.
    pub user_id: u64,
    rng: ChaCha20Rng,
}

impl PokerBot {
    /// Creates a new deterministic [`PokerBot`] from `user_id` and `seed`.
    pub fn new(user_id: u64, seed: [u8; 32]) -> Self {
        Self {
            user_id,
            rng: ChaCha20Rng::from_seed(seed),
        }
    }

    /// Chooses a legal wire [`PlayerAction`] from a redacted [`TableSnapshot`] for `my_seat`.
    pub fn decide_wire_action(
        &mut self,
        snapshot: &TableSnapshot,
        my_seat: u32,
    ) -> Option<PlayerAction> {
        if snapshot.acting_seat != Some(my_seat) || snapshot.is_paused {
            return None;
        }
        let seat: &SeatView = snapshot.seats.iter().find(|s| s.seat == my_seat)?;
        if seat.status == SeatStatus::Folded || seat.status == SeatStatus::AllIn {
            return None;
        }

        let to_call = snapshot.current_bet.saturating_sub(seat.street_bet);
        let has_opponent_with_chips = snapshot.seats.iter().any(|s| {
            s.seat != my_seat && s.status == SeatStatus::Active && s.stack > 0
        });
        let roll = self.rng.next_u32() % 100;
        let pot_total: u64 = snapshot.pots.iter().map(|p| p.amount).sum::<u64>()
            + snapshot.seats.iter().map(|s| s.street_bet).sum::<u64>();

        let (action_kind, amount) = if to_call == 0 {
            if seat.stack == 0 || !has_opponent_with_chips || roll < 70 {
                (ActionKind::Check, 0)
            } else if snapshot.current_bet == 0 {
                let max_allowed = match snapshot.variant {
                    GameVariant::Nlh => seat.stack,
                    GameVariant::Plo4 | GameVariant::Plo5 => {
                        plo_max_street_bet(0, seat.street_bet, pot_total).min(seat.stack)
                    }
                };
                let min_bet = snapshot.big_blind.max(1).min(max_allowed);
                if min_bet == 0 {
                    (ActionKind::Check, 0)
                } else {
                    let bet_amt = min_bet.max((pot_total / 2).min(max_allowed)).min(max_allowed);
                    (ActionKind::Bet, bet_amt)
                }
            } else {
                // Big blind or straddle option: current_bet > 0, so opening aggression must use RaiseTo.
                let max_stack_target = seat.street_bet.saturating_add(seat.stack);
                let max_allowed = match snapshot.variant {
                    GameVariant::Nlh => max_stack_target,
                    GameVariant::Plo4 | GameVariant::Plo5 => plo_max_street_bet(
                        snapshot.current_bet,
                        seat.street_bet,
                        pot_total,
                    )
                    .min(max_stack_target),
                };
                let target = snapshot
                    .min_raise_to
                    .max(snapshot.current_bet.saturating_add(snapshot.big_blind))
                    .min(max_allowed);
                if target > snapshot.current_bet && target <= max_allowed {
                    (ActionKind::RaiseTo, target)
                } else {
                    (ActionKind::Check, 0)
                }
            }
        } else if roll < 20 {
            (ActionKind::Fold, 0)
        } else if roll < 85 || !has_opponent_with_chips || seat.stack <= to_call {
            (ActionKind::Call, to_call.min(seat.stack))
        } else {
            let max_stack_target = seat.street_bet.saturating_add(seat.stack);
            let max_allowed = match snapshot.variant {
                GameVariant::Nlh => max_stack_target,
                GameVariant::Plo4 | GameVariant::Plo5 => plo_max_street_bet(
                    snapshot.current_bet,
                    seat.street_bet,
                    pot_total,
                )
                .min(max_stack_target),
            };
            let target = snapshot
                .min_raise_to
                .max(snapshot.current_bet.saturating_add(snapshot.big_blind))
                .min(max_allowed);
            if target > snapshot.current_bet && target <= max_allowed {
                (ActionKind::RaiseTo, target)
            } else {
                (ActionKind::Call, to_call.min(seat.stack))
            }
        };

        Some(PlayerAction {
            hand_id: snapshot.hand_id,
            turn_token: snapshot.turn_token,
            action_kind,
            amount,
        })
    }

    /// Chooses a guaranteed-legal [`BetAction`] directly against `poker_core::TableState`.
    pub fn decide_core_action(&mut self, state: &TableState, seat_idx: u8) -> Option<BetAction> {
        let hand = state.hand.as_ref()?;
        if hand.acting_seat != Some(seat_idx) {
            return None;
        }
        let seat = state.seats.get(seat_idx as usize)?.as_ref()?;
        if seat.folded || seat.all_in {
            return None;
        }

        let to_call = hand.current_bet.saturating_sub(seat.street_bet);
        let has_opponent_with_chips = state.seats.iter().enumerate().any(|(idx, slot)| {
            idx != seat_idx as usize
                && slot
                    .as_ref()
                    .is_some_and(|s| s.in_hand && !s.folded && !s.all_in && s.stack > 0)
        });
        let pot_total_with_street: u64 = hand.pots.iter().map(|p| p.amount).sum::<u64>()
            + hand.dead_pot
            + state
                .seats
                .iter()
                .flatten()
                .map(|s| s.street_bet)
                .sum::<u64>();

        let roll = self.rng.next_u32() % 100;
        if to_call == 0 {
            if seat.stack == 0 || !has_opponent_with_chips || roll < 65 {
                return Some(BetAction::Check);
            }
            if hand.current_bet == 0 {
                let max_allowed = match state.active_variant() {
                    Variant::Nlh | Variant::Roe => seat.stack,
                    Variant::Plo4 | Variant::Plo5 => {
                        plo_max_street_bet(0, seat.street_bet, pot_total_with_street)
                            .min(seat.stack)
                    }
                };
                if max_allowed == 0 {
                    return Some(BetAction::Check);
                }
                let min_bet = state.config.big_blind.min(max_allowed);
                let chosen = match roll % 3 {
                    0 => min_bet,
                    1 => (pot_total_with_street / 2).clamp(min_bet, max_allowed),
                    _ => max_allowed.min(min_bet.saturating_mul(3)),
                };
                Some(BetAction::Bet(chosen))
            } else {
                // Big blind / straddle option: current_bet > 0, so must RaiseTo (unless betting capped).
                if seat.acted_on_full_raise {
                    return Some(BetAction::Check);
                }
                let max_stack_target = seat.street_bet.saturating_add(seat.stack);
                let max_allowed = match state.active_variant() {
                    Variant::Nlh | Variant::Roe => max_stack_target,
                    Variant::Plo4 | Variant::Plo5 => plo_max_street_bet(
                        hand.current_bet,
                        seat.street_bet,
                        pot_total_with_street,
                    )
                    .min(max_stack_target),
                };
                if max_allowed <= hand.current_bet {
                    return Some(BetAction::Check);
                }
                let min_raise_to = hand
                    .current_bet
                    .saturating_add(hand.min_raise_increment)
                    .min(max_allowed);
                let target = if roll > 95 {
                    max_allowed
                } else {
                    min_raise_to
                };
                if target > hand.current_bet && target <= max_allowed {
                    Some(BetAction::RaiseTo(target))
                } else {
                    Some(BetAction::Check)
                }
            }
        } else if roll < 18 {
            Some(BetAction::Fold)
        } else if roll < 82
            || !has_opponent_with_chips
            || seat.acted_on_full_raise
            || seat.stack <= to_call
        {
            Some(BetAction::Call)
        } else {
            let max_stack_target = seat.street_bet.saturating_add(seat.stack);
            let max_allowed = match state.active_variant() {
                Variant::Nlh | Variant::Roe => max_stack_target,
                Variant::Plo4 | Variant::Plo5 => plo_max_street_bet(
                    hand.current_bet,
                    seat.street_bet,
                    pot_total_with_street,
                )
                .min(max_stack_target),
            };
            if max_allowed <= hand.current_bet {
                return Some(BetAction::Call);
            }
            let min_raise_to = hand
                .current_bet
                .saturating_add(hand.min_raise_increment)
                .min(max_allowed);
            let target = if roll > 95 {
                max_allowed
            } else {
                min_raise_to
            };
            if target > hand.current_bet && target <= max_allowed {
                Some(BetAction::RaiseTo(target))
            } else {
                Some(BetAction::Call)
            }
        }
    }

    /// Decides whether to accept a Run-It-Twice offer (`accept_bias_pct` in `0..=100`).
    pub fn decide_rit(&mut self, accept_bias_pct: u32) -> bool {
        (self.rng.next_u32() % 100) < accept_bias_pct
    }

    /// Chooses a post-hand Show/Muck mask when eligible.
    pub fn decide_show_mask(&mut self, variant: GameVariant) -> CoreShowMask {
        match self.rng.next_u32() % 4 {
            0 => CoreShowMask::None,
            1 => CoreShowMask::First,
            2 => match variant {
                GameVariant::Nlh => CoreShowMask::Second,
                GameVariant::Plo4 | GameVariant::Plo5 => CoreShowMask::Custom(0b0011),
            },
            _ => CoreShowMask::Both,
        }
    }
}
