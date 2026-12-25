//! Pure deterministic finite state machine (`apply`) for `poker-core`.

use poker_eval::{plo_max_street_bet, Card, Deck};

use crate::pots::{
    rebuild_pots, return_uncalled_bet, settle_showdown, settle_uncontested, PotWinners,
};
use crate::state::{
    HandState, LastHandContext, QueuedBombPot, RatholeRecord, RitOfferState, SeatState, TableState,
    TurnTimerState, WaitlistEntry,
};
use crate::types::{
    BetAction, BombPotRule, CompletedHandRecord, EngineCommand, EngineError, EngineEvent,
    HandId, HandParticipantRecord, HandTimelineEntry, PendingBlinds, PreAction, ShowMask,
    StackGrantSource, StraddleKind, Street, TableConfig, TablePhase, TimelineEventKind, UserId,
    Variant, CASH_SITOUT_AUTO_STANDUP_MS, CONSECUTIVE_TIMEOUTS_FOR_SITOUT,
    DISCONNECT_GRACE_WINDOW_MS, MAX_CHIPS, MAX_DISCONNECT_GRACES_PER_WINDOW,
    MAX_TIMEBANK_CHIPS_PER_TURN, OFFLINE_AUTO_SITOUT_MS, OFFLINE_HANDS_FOR_SITOUT,
    RECONNECT_ACTION_WINDOW_MS,
};

/// Apply a single [`EngineCommand`] to [`TableState`] deterministically, returning emitted [`EngineEvent`]s.
pub fn apply(state: &mut TableState, cmd: EngineCommand) -> Result<Vec<EngineEvent>, EngineError> {
    let mut events = Vec::new();
    match cmd {
        EngineCommand::SeatPlayer {
            player_id,
            display_name,
            seat,
            buyin,
            now_ms,
        } => {
            expire_waitlist_offers(state, now_ms, &mut events);
            seat_player(state, player_id, display_name, seat, buyin, false, now_ms, &mut events)?;
        }
        EngineCommand::StandUp { player_id, now_ms } => {
            if state.config.tournament_mode {
                return Err(EngineError::InvalidAction(
                    "stand up is disabled in tournament mode",
                ));
            }
            expire_waitlist_offers(state, now_ms, &mut events);
            stand_up(state, player_id, now_ms, &mut events)?;
        }
        EngineCommand::SetSitOut {
            player_id,
            sitting_out,
            now_ms,
        } => {
            let seat_idx = find_player_seat(state, player_id)
                .ok_or(EngineError::PlayerNotSeated(player_id))?;
            let eligible_before = state
                .seats
                .iter()
                .flatten()
                .filter(|s| {
                    !s.leaving_after_hand
                        && s.stack > 0
                        && (state.config.tournament_mode || (s.connected && !s.sitting_out))
                })
                .count();
            if let Some(s) = state.seats[seat_idx as usize].as_mut() {
                if !sitting_out && s.leaving_after_hand {
                    return Err(EngineError::InvalidAction(
                        "cannot sit back in while leaving after hand",
                    ));
                }
                s.sitting_out = sitting_out;
                if sitting_out {
                    s.sitting_out_since_ms = s.sitting_out_since_ms.or(Some(now_ms));
                } else {
                    s.sitting_out_since_ms = None;
                    s.consecutive_timeouts = 0;
                    s.offline_hands_missed = 0;
                }
                events.push(EngineEvent::SitOutChanged {
                    player_id,
                    seat: seat_idx,
                    sitting_out,
                });
            }
            if !sitting_out && state.hand.is_none() {
                if eligible_before < 2 {
                    // Table was idle between hands with stale showdown/last_hand on the felt;
                    // wipe it so sitting back in starts on a clean table instead of re-showing old cards.
                    clear_finished_hand_felt(state);
                } else if let Some(s) = state.seats[seat_idx as usize].as_mut() {
                    clear_seat_hand_state(s);
                }
            }
        }
        EngineCommand::SetStraddle {
            player_id,
            enabled,
            now_ms: _,
        } => {
            if state.config.tournament_mode {
                return Err(EngineError::InvalidAction(
                    "straddles are disabled in tournament mode",
                ));
            }
            let seat_idx = find_player_seat(state, player_id)
                .ok_or(EngineError::PlayerNotSeated(player_id))?;
            if let Some(s) = state.seats[seat_idx as usize].as_mut() {
                s.straddle_enabled = enabled;
            }
        }
        EngineCommand::QueueBombPot {
            ante,
            double_board,
            now_ms: _,
        } => {
            let (default_ante, default_db) = match state.config.bomb_pot_rule {
                Some(BombPotRule::Manual { ante, double_board })
                | Some(BombPotRule::EveryNHands {
                    ante, double_board, ..
                }) => (ante, double_board),
                None => (state.config.big_blind, false),
            };
            let resolved_ante = ante.unwrap_or(default_ante);
            if resolved_ante > MAX_CHIPS {
                return Err(EngineError::InvalidAmount("bomb pot ante exceeds MAX_CHIPS"));
            }
            let resolved_db = double_board.unwrap_or(default_db);
            state.queued_bomb_pot = Some(QueuedBombPot {
                ante: resolved_ante,
                double_board: resolved_db,
            });
            events.push(EngineEvent::BombPotQueued {
                ante: resolved_ante,
                double_board: resolved_db,
            });
        }
        EngineCommand::JoinWaitlist {
            player_id,
            display_name,
            now_ms,
        } => {
            if state.config.tournament_mode {
                return Err(EngineError::InvalidAction(
                    "waitlist is disabled in tournament mode",
                ));
            }
            expire_waitlist_offers(state, now_ms, &mut events);
            if find_player_seat(state, player_id).is_some() {
                return Err(EngineError::PlayerAlreadySeated(player_id));
            }
            if state.waitlist.iter().any(|w| w.player_id == player_id) {
                return Err(EngineError::AlreadyOnWaitlist(player_id));
            }
            let position = state.waitlist.len();
            state.waitlist.push_back(WaitlistEntry {
                player_id,
                display_name,
                joined_at_ms: now_ms,
                offered_at_ms: None,
                claim_deadline_ms: None,
            });
            events.push(EngineEvent::WaitlistJoined {
                player_id,
                position,
            });
            offer_waitlist_seats(state, now_ms, &mut events);
        }
        EngineCommand::ClaimWaitlistSeat {
            player_id,
            seat,
            buyin,
            now_ms,
        } => {
            if state.config.tournament_mode {
                return Err(EngineError::InvalidAction(
                    "waitlist is disabled in tournament mode",
                ));
            }
            expire_waitlist_offers(state, now_ms, &mut events);
            let pos = state
                .waitlist
                .iter()
                .position(|w| w.player_id == player_id && w.claim_deadline_ms.is_some())
                .ok_or(EngineError::WaitlistOfferNotFound(player_id))?;
            let display_name = state.waitlist[pos].display_name.clone();
            seat_player(state, player_id, display_name, seat, buyin, true, now_ms, &mut events)?;
            state.waitlist.remove(pos);
            offer_waitlist_seats(state, now_ms, &mut events);
        }
        EngineCommand::ApplyStackGrant {
            player_id,
            amount,
            grant_id,
            source,
            now_ms: _,
        } => {
            if amount == 0 {
                return Err(EngineError::InvalidAmount("grant amount must be > 0"));
            }
            if state.config.tournament_mode && source != StackGrantSource::TournamentInternal {
                return Err(EngineError::InvalidAction(
                    "external stack grants are forbidden in tournament mode",
                ));
            }
            if state.applied_grants.contains(&grant_id) {
                return Ok(events);
            }
            let seat_idx = find_player_seat(state, player_id)
                .ok_or(EngineError::PlayerNotSeated(player_id))?;
            let seat = state.seats[seat_idx as usize]
                .as_mut()
                .ok_or(EngineError::SeatEmpty(seat_idx))?;

            let current_total = seat
                .stack
                .checked_add(seat.pending_topup)
                .ok_or(EngineError::InvalidAmount("stack overflow"))?;
            let next_total = current_total
                .checked_add(amount)
                .ok_or(EngineError::InvalidAmount("stack overflow"))?;
            if !state.config.tournament_mode
                && state.config.max_buyin > 0
                && next_total > state.config.max_buyin
            {
                return Err(EngineError::InvalidAmount(
                    "top-up exceeds table max buy-in",
                ));
            }

            let pending = state.hand.is_some() && seat.in_hand;
            if pending {
                seat.pending_topup = seat
                    .pending_topup
                    .checked_add(amount)
                    .ok_or(EngineError::InvalidAmount("stack overflow"))?;
            } else {
                seat.stack = seat
                    .stack
                    .checked_add(amount)
                    .ok_or(EngineError::InvalidAmount("stack overflow"))?;
            }
            seat.session_chips_in = seat
                .session_chips_in
                .checked_add(amount)
                .ok_or(EngineError::InvalidAmount("session_chips_in overflow"))?;
            state.total_in = state
                .total_in
                .checked_add(amount)
                .ok_or(EngineError::InvalidAmount("total_in overflow"))?;
            state.applied_grants.insert(grant_id);
            events.push(EngineEvent::StackGrantApplied {
                player_id,
                seat: seat_idx,
                amount,
                grant_id,
                pending,
            });
        }
        EngineCommand::AdjustStack {
            seat,
            delta,
            reason,
            now_ms: _,
        } => {
            if state.hand.is_some() {
                return Err(EngineError::HandInProgress);
            }
            if (seat as usize) >= state.seats.len() {
                return Err(EngineError::InvalidSeat(seat));
            }
            let s = state.seats[seat as usize]
                .as_mut()
                .ok_or(EngineError::SeatEmpty(seat))?;
            if delta >= 0 {
                let inc = delta as u64;
                s.stack = s
                    .stack
                    .checked_add(inc)
                    .ok_or(EngineError::InvalidAmount("stack overflow"))?;
                s.session_chips_in = s
                    .session_chips_in
                    .checked_add(inc)
                    .ok_or(EngineError::InvalidAmount("session_chips_in overflow"))?;
                state.total_in = state
                    .total_in
                    .checked_add(inc)
                    .ok_or(EngineError::InvalidAmount("total_in overflow"))?;
            } else {
                let dec = delta.unsigned_abs();
                if s.stack < dec {
                    return Err(EngineError::InvalidAmount(
                        "negative adjustment exceeds seat stack",
                    ));
                }
                s.stack -= dec;
                s.session_chips_out_offset = s
                    .session_chips_out_offset
                    .checked_add(dec)
                    .ok_or(EngineError::InvalidAmount("session_chips_out_offset overflow"))?;
                state.total_out = state
                    .total_out
                    .checked_add(dec)
                    .ok_or(EngineError::InvalidAmount("total_out overflow"))?;
            }
            let new_stack = s.stack;
            let player_id = s.player_id;
            events.push(EngineEvent::StackAdjusted {
                seat,
                player_id,
                delta,
                new_stack,
                reason,
            });
        }
        EngineCommand::StartHand {
            rng_seed,
            force_bomb_pot,
            now_ms,
        } => {
            start_hand(state, rng_seed, force_bomb_pot, now_ms, &mut events)?;
        }
        EngineCommand::PlayerAction {
            player_id,
            turn_token,
            action,
            now_ms,
        } => {
            player_action(state, player_id, turn_token, action, now_ms, false, &mut events)?;
        }
        EngineCommand::SetPreAction {
            player_id,
            pre_action,
            now_ms: _,
        } => {
            let seat_idx = find_player_seat(state, player_id)
                .ok_or(EngineError::PlayerNotSeated(player_id))?;
            if pre_action == PreAction::None {
                let seat = state.seats[seat_idx as usize]
                    .as_mut()
                    .ok_or(EngineError::SeatEmpty(seat_idx))?;
                seat.pre_action = None;
            } else {
                {
                    let seat = state.seats[seat_idx as usize]
                        .as_ref()
                        .ok_or(EngineError::SeatEmpty(seat_idx))?;
                    let hand = state.hand.as_ref().ok_or(EngineError::NoActiveHand)?;
                    if state.phase != TablePhase::Betting {
                        return Err(EngineError::InvalidAction(
                            "pre-action only allowed during betting",
                        ));
                    }
                    if hand.acting_seat == Some(seat_idx) {
                        return Err(EngineError::InvalidAction(
                            "cannot set pre-action on your own turn",
                        ));
                    }
                    if !seat.in_hand || seat.folded || seat.all_in {
                        return Err(EngineError::InvalidAction("player is not active in hand"));
                    }
                    match pre_action {
                        PreAction::Check if seat.street_bet < hand.current_bet => {
                            return Err(EngineError::InvalidAction(
                                "cannot pre-check when facing a bet",
                            ));
                        }
                        PreAction::Call { expected_bet }
                            if hand.current_bet <= seat.street_bet
                                || expected_bet < hand.current_bet =>
                        {
                            return Err(EngineError::InvalidAction(
                                "pre-call expected_bet mismatch",
                            ));
                        }
                        _ => {}
                    }
                }
                let seat = state.seats[seat_idx as usize]
                    .as_mut()
                    .ok_or(EngineError::SeatEmpty(seat_idx))?;
                seat.pre_action = Some(pre_action);
                seat.consecutive_timeouts = 0;
            }
        }
        EngineCommand::RespondRunItTwice {
            player_id,
            accept,
            now_ms,
        } => {
            respond_rit(state, player_id, accept, now_ms, &mut events)?;
            reset_consecutive_timeouts(state, player_id);
        }
        EngineCommand::ShowCards {
            player_id,
            mask,
            now_ms: _,
        } => {
            show_cards(state, player_id, mask, &mut events)?;
            reset_consecutive_timeouts(state, player_id);
        }
        EngineCommand::RequestRabbitHunt {
            player_id,
            now_ms: _,
        } => {
            request_rabbit_hunt(state, player_id, &mut events)?;
            reset_consecutive_timeouts(state, player_id);
        }
        EngineCommand::SetConnectionState {
            player_id,
            connected,
            now_ms,
        } => {
            set_connection_state(state, player_id, connected, now_ms, &mut events)?;
        }
        EngineCommand::PauseTable { reason, now_ms } => {
            pause_table(state, reason, now_ms, &mut events);
        }
        EngineCommand::ResumeTable { now_ms } => {
            resume_table(state, now_ms, &mut events);
        }
        EngineCommand::UpdateRules {
            next_config,
            now_ms: _,
        } => {
            update_rules(state, next_config, &mut events)?;
        }
        EngineCommand::Tick { now_ms } => {
            tick(state, now_ms, &mut events)?;
        }
        EngineCommand::ManagerKick {
            player_id,
            expected_seat,
            now_ms,
        } => {
            manager_kick(state, player_id, expected_seat, now_ms, &mut events)?;
        }
        EngineCommand::ActivateTimebank {
            player_id,
            hand_id,
            turn_token,
            now_ms,
        } => {
            activate_timebank(state, player_id, hand_id, turn_token, now_ms, &mut events)?;
        }
        EngineCommand::ClearFinishedHand { now_ms: _ } => {
            if state.hand.is_none()
                && (state.phase == TablePhase::BetweenHands || state.last_hand.is_some())
            {
                clear_finished_hand_felt(state);
                events.push(EngineEvent::FinishedHandCleared);
            }
        }
        EngineCommand::UpdateBlinds {
            small_blind,
            big_blind,
            ante,
            big_blind_ante,
            now_ms: _,
        } => {
            update_blinds(
                state,
                PendingBlinds {
                    small_blind,
                    big_blind,
                    ante,
                    big_blind_ante,
                },
                &mut events,
            )?;
        }
        EngineCommand::SetPauseAfterHand { paused, now_ms: _ } => {
            state.pause_after_hand = paused;
        }
    }
    Ok(events)
}

fn reset_consecutive_timeouts(state: &mut TableState, player_id: UserId) {
    if let Some(seat_idx) = find_player_seat(state, player_id) {
        if let Some(s) = state.seats[seat_idx as usize].as_mut() {
            s.consecutive_timeouts = 0;
        }
    }
}

fn find_player_seat(state: &TableState, player_id: UserId) -> Option<u8> {
    state.seats.iter().enumerate().find_map(|(idx, slot)| {
        slot.as_ref()
            .filter(|s| s.player_id == player_id)
            .map(|_| idx as u8)
    })
}

fn open_seat_count(state: &TableState) -> usize {
    state.seats.iter().filter(|s| s.is_none()).count()
}

fn expire_waitlist_offers(state: &mut TableState, now_ms: u64, events: &mut Vec<EngineEvent>) {
    let mut expired_indices = Vec::new();
    for (idx, entry) in state.waitlist.iter().enumerate() {
        if let Some(dl) = entry.claim_deadline_ms {
            if now_ms >= dl {
                expired_indices.push(idx);
            }
        }
    }
    for idx in expired_indices.into_iter().rev() {
        if let Some(removed) = state.waitlist.remove(idx) {
            events.push(EngineEvent::WaitlistOfferExpired {
                player_id: removed.player_id,
            });
        }
    }
    if !state.waitlist.is_empty() {
        offer_waitlist_seats(state, now_ms, events);
    }
}

fn offer_waitlist_seats(state: &mut TableState, now_ms: u64, events: &mut Vec<EngineEvent>) {
    let open = open_seat_count(state);
    let mut active_offers = state
        .waitlist
        .iter()
        .filter(|w| w.claim_deadline_ms.is_some())
        .count();

    if open <= active_offers {
        return;
    }

    let timeout = state.waitlist_claim_timeout_ms;
    for entry in &mut state.waitlist {
        if active_offers >= open {
            break;
        }
        if entry.claim_deadline_ms.is_none() {
            let deadline = now_ms.saturating_add(timeout);
            entry.offered_at_ms = Some(now_ms);
            entry.claim_deadline_ms = Some(deadline);
            active_offers += 1;
            events.push(EngineEvent::WaitlistSeatOffered {
                player_id: entry.player_id,
                deadline_ms: deadline,
            });
        }
    }
}

const MAX_SAVED_TIMEBANKS: usize = 512;
const MAX_DISCONNECT_GRACE_TRACKED_USERS: usize = 128;

fn try_consume_disconnect_grace(
    state: &mut TableState,
    player_id: UserId,
    now_ms: u64,
) -> Option<u64> {
    if state.config.disconnect_grace_ms == 0 {
        return None;
    }

    // Prune expired entries for this player first.
    if let Some(entries) = state.disconnect_grace_history.get_mut(&player_id) {
        entries.retain(|&ts| now_ms.saturating_sub(ts) < DISCONNECT_GRACE_WINDOW_MS);
        if entries.len() >= MAX_DISCONNECT_GRACES_PER_WINDOW {
            return None;
        }
    }

    // Keep tracked user map bounded deterministically.
    if !state.disconnect_grace_history.contains_key(&player_id)
        && state.disconnect_grace_history.len() >= MAX_DISCONNECT_GRACE_TRACKED_USERS
    {
        state.disconnect_grace_history.retain(|_, entries| {
            entries.retain(|&ts| now_ms.saturating_sub(ts) < DISCONNECT_GRACE_WINDOW_MS);
            !entries.is_empty()
        });
        if state.disconnect_grace_history.len() >= MAX_DISCONNECT_GRACE_TRACKED_USERS {
            if let Some(&first_key) = state.disconnect_grace_history.keys().next() {
                state.disconnect_grace_history.remove(&first_key);
            }
        }
    }

    state
        .disconnect_grace_history
        .entry(player_id)
        .or_default()
        .push(now_ms);
    Some(state.config.disconnect_grace_ms)
}

fn save_player_timebank(
    state: &mut TableState,
    player_id: UserId,
    timebank_chips: u8,
    timebank_ms: u64,
) {
    if state.saved_timebanks.len() >= MAX_SAVED_TIMEBANKS
        && !state.saved_timebanks.contains_key(&player_id)
    {
        if let Some(&first_key) = state.saved_timebanks.keys().next() {
            state.saved_timebanks.remove(&first_key);
        }
    }
    state
        .saved_timebanks
        .insert(player_id, (timebank_chips, timebank_ms));
}

fn record_rathole_exit(state: &mut TableState, player_id: UserId, cashout: u64, now_ms: u64) {
    state
        .rathole_records
        .retain(|_, rec| rec.expires_at_ms > now_ms);
    if state.rathole_cooldown_ms == 0 || cashout <= state.config.min_buyin {
        return;
    }
    let expires_at_ms = now_ms.saturating_add(state.rathole_cooldown_ms);
    let required_min_buyin = state
        .rathole_records
        .get(&player_id)
        .filter(|rec| rec.expires_at_ms > now_ms)
        .map_or(cashout, |rec| rec.required_min_buyin.max(cashout));
    state.rathole_records.insert(
        player_id,
        RatholeRecord {
            required_min_buyin,
            expires_at_ms,
        },
    );
}

#[allow(clippy::too_many_arguments)]
fn seat_player(
    state: &mut TableState,
    player_id: UserId,
    display_name: String,
    seat: u8,
    buyin: u64,
    from_waitlist: bool,
    now_ms: u64,
    events: &mut Vec<EngineEvent>,
) -> Result<(), EngineError> {
    if (seat as usize) >= state.seats.len() {
        return Err(EngineError::InvalidSeat(seat));
    }
    if find_player_seat(state, player_id).is_some() {
        return Err(EngineError::PlayerAlreadySeated(player_id));
    }
    if state.seats[seat as usize].is_some() {
        return Err(EngineError::SeatOccupied(seat));
    }
    state
        .rathole_records
        .retain(|_, rec| rec.expires_at_ms > now_ms);
    let active_rathole = state.rathole_records.get(&player_id).copied();
    let effective_min = active_rathole.map_or(state.config.min_buyin, |rec| {
        state.config.min_buyin.max(rec.required_min_buyin)
    });
    let effective_max = active_rathole.map_or(state.config.max_buyin, |rec| {
        state.config.max_buyin.max(rec.required_min_buyin)
    });
    if let Some(rec) = active_rathole {
        if buyin < effective_min {
            let remaining_ms = rec.expires_at_ms.saturating_sub(now_ms);
            let remaining_secs = remaining_ms.div_ceil(1_000).max(1);
            return Err(EngineError::RatholeCooldown {
                required_min_buyin: effective_min,
                remaining_secs,
            });
        }
    }
    if buyin < effective_min || buyin > effective_max {
        return Err(EngineError::InvalidBuyin {
            buyin,
            min: effective_min,
            max: effective_max,
        });
    }
    if !from_waitlist && !state.waitlist.is_empty() {
        return Err(EngineError::WaitlistPriority);
    }

    state.rathole_records.remove(&player_id);

    let (tb_chips, timebank_ms) = if state.config.timebank_initial_ms > 0 {
        if !state.config.tournament_mode {
            if let Some((saved_chips, _saved_ms)) = state.saved_timebanks.remove(&player_id) {
                let c = saved_chips.min(state.config.timebank_max_chips);
                (c, u64::from(c).saturating_mul(state.config.timebank_initial_ms))
            } else {
                let c = state.config.timebank_max_chips;
                (c, u64::from(c).saturating_mul(state.config.timebank_initial_ms))
            }
        } else {
            let c = state.config.timebank_max_chips;
            (c, u64::from(c).saturating_mul(state.config.timebank_initial_ms))
        }
    } else {
        (0, 0)
    };

    state.seats[seat as usize] = Some(SeatState {
        player_id,
        display_name,
        stack: buyin,
        pending_topup: 0,
        street_bet: 0,
        total_committed: 0,
        sitting_out: false,
        leaving_after_hand: false,
        straddle_enabled: false,
        connected: true,
        timebank_ms,
        timebank_chips: tb_chips,
        in_hand: false,
        hand_starting_stack: 0,
        folded: false,
        all_in: false,
        acted_this_round: false,
        acted_on_full_raise: false,
        hole_cards: Vec::new(),
        revealed_mask: 0,
        pre_action: None,
        consecutive_timeouts: 0,
        offline_hands_missed: 0,
        disconnected_since_ms: None,
        sitting_out_since_ms: None,
        session_chips_in: buyin,
        session_chips_out_offset: 0,
        session_hands_played: 0,
    });
    state.total_in = state
        .total_in
        .checked_add(buyin)
        .ok_or(EngineError::InvalidAmount("total_in overflow"))?;
    events.push(EngineEvent::PlayerSeated {
        player_id,
        seat,
        buyin,
    });
    Ok(())
}

fn stand_up(
    state: &mut TableState,
    player_id: UserId,
    now_ms: u64,
    events: &mut Vec<EngineEvent>,
) -> Result<(), EngineError> {
    let seat_idx =
        find_player_seat(state, player_id).ok_or(EngineError::PlayerNotSeated(player_id))?;
    let in_active_hand = state.hand.is_some()
        && state.seats[seat_idx as usize]
            .as_ref()
            .is_some_and(|s| s.in_hand);

    if in_active_hand {
        if let Some(s) = state.seats[seat_idx as usize].as_mut() {
            s.leaving_after_hand = true;
        }
        events.push(EngineEvent::StandUpDeferred {
            player_id,
            seat: seat_idx,
        });
        return Ok(());
    }

    if let Some(removed) = state.seats[seat_idx as usize].take() {
        let cashout = removed
            .stack
            .checked_add(removed.pending_topup)
            .ok_or(EngineError::InvalidAmount("cashout overflow"))?;
        state.total_out = state
            .total_out
            .checked_add(cashout)
            .ok_or(EngineError::InvalidAmount("total_out overflow"))?;
        let session_net = i64::try_from(
            u128::from(cashout).saturating_add(u128::from(removed.session_chips_out_offset)) as i128
                - i128::from(removed.session_chips_in),
        )
        .unwrap_or(if cashout >= removed.session_chips_in {
            i64::MAX
        } else {
            i64::MIN
        });
        if !state.config.tournament_mode {
            save_player_timebank(state, player_id, removed.timebank_chips, removed.timebank_ms);
        }
        let cumulative_net = {
            let entry = state.table_player_net.entry(player_id).or_insert(0);
            *entry = entry.saturating_add(session_net);
            *entry
        };
        if !state.config.tournament_mode && cumulative_net > 0 {
            record_rathole_exit(state, player_id, cashout, now_ms);
        }
        events.push(EngineEvent::PlayerStoodUp {
            player_id,
            seat: seat_idx,
            cashout,
            session_chips_in: removed.session_chips_in,
            session_chips_out_offset: removed.session_chips_out_offset,
            hands_played: removed.session_hands_played,
        });
        offer_waitlist_seats(state, now_ms, events);
    }
    Ok(())
}

fn manager_kick(
    state: &mut TableState,
    player_id: UserId,
    expected_seat: Option<u8>,
    now_ms: u64,
    events: &mut Vec<EngineEvent>,
) -> Result<(), EngineError> {
    let seat_idx =
        find_player_seat(state, player_id).ok_or(EngineError::PlayerNotSeated(player_id))?;
    if let Some(exp) = expected_seat {
        if exp != seat_idx {
            return Err(EngineError::InvalidAction("kick seat mismatch"));
        }
    }

    let in_active_hand = state.hand.is_some()
        && state.seats[seat_idx as usize]
            .as_ref()
            .is_some_and(|s| s.in_hand);

    if !in_active_hand {
        return stand_up(state, player_id, now_ms, events);
    }

    let (is_acting, turn_token, needs_fold) = {
        let s = state.seats[seat_idx as usize]
            .as_mut()
            .ok_or(EngineError::SeatEmpty(seat_idx))?;
        if !s.sitting_out {
            s.sitting_out = true;
            s.sitting_out_since_ms = s.sitting_out_since_ms.or(Some(now_ms));
            events.push(EngineEvent::SitOutChanged {
                player_id,
                seat: seat_idx,
                sitting_out: true,
            });
        }
        if !s.leaving_after_hand {
            s.leaving_after_hand = true;
            events.push(EngineEvent::StandUpDeferred {
                player_id,
                seat: seat_idx,
            });
        }
        s.pre_action = None;

        let acting_tok = state
            .hand
            .as_ref()
            .filter(|h| h.acting_seat == Some(seat_idx))
            .map(|h| h.turn_token);
        (
            acting_tok.is_some(),
            acting_tok.unwrap_or(0),
            !s.folded && !s.all_in,
        )
    };

    if state.phase == TablePhase::AwaitingRitConsent {
        let is_pending_rit = state
            .hand
            .as_ref()
            .and_then(|h| h.rit_offer.as_ref())
            .is_some_and(|r| {
                r.responses
                    .iter()
                    .any(|(s, resp)| *s == seat_idx && resp.is_none())
            });
        if is_pending_rit && !state.paused {
            respond_rit(state, player_id, false, now_ms, events)?;
        }
    } else if state.phase == TablePhase::Betting && is_acting && needs_fold && !state.paused {
        player_action(
            state,
            player_id,
            turn_token,
            BetAction::Fold,
            now_ms,
            true,
            events,
        )?;
    }

    Ok(())
}

fn activate_timebank(
    state: &mut TableState,
    player_id: UserId,
    hand_id: u64,
    turn_token: u64,
    now_ms: u64,
    events: &mut Vec<EngineEvent>,
) -> Result<(), EngineError> {
    if state.paused {
        return Err(EngineError::TablePaused);
    }
    if state.phase != TablePhase::Betting {
        return Err(EngineError::StaleTurn);
    }
    if state.config.action_clock_ms.is_none() {
        return Err(EngineError::InvalidAction("action clock disabled"));
    }

    let hand = state.hand.as_mut().ok_or(EngineError::NoActiveHand)?;
    if hand_id != 0 && hand.hand_id.0 != hand_id {
        return Err(EngineError::StaleTurn);
    }
    let seat_idx = hand.acting_seat.ok_or(EngineError::StaleTurn)?;
    if hand.turn_token != turn_token {
        return Err(EngineError::StaleTurn);
    }
    let seat = state.seats[seat_idx as usize]
        .as_ref()
        .ok_or(EngineError::SeatEmpty(seat_idx))?;
    if seat.player_id != player_id {
        return Err(EngineError::StaleTurn);
    }
    if hand.timers.grace_deadline_ms.is_some() {
        return Err(EngineError::InvalidAction("disconnect grace active"));
    }
    if seat.timebank_chips == 0 || state.config.timebank_initial_ms == 0 {
        return Err(EngineError::InvalidAction("no timebank remaining"));
    }
    if hand.timers.timebank_chips_used_this_turn >= MAX_TIMEBANK_CHIPS_PER_TURN {
        return Err(EngineError::InvalidAction(
            "maximum timebank chips per turn reached",
        ));
    }
    let old_adl = hand
        .timers
        .action_deadline_ms
        .ok_or(EngineError::InvalidAction("action clock disabled"))?;
    if now_ms >= old_adl {
        return Err(EngineError::StaleTurn);
    }
    let new_dl = old_adl.saturating_add(state.config.timebank_initial_ms);

    let seat_mut = state.seats[seat_idx as usize]
        .as_mut()
        .ok_or(EngineError::SeatEmpty(seat_idx))?;
    seat_mut.timebank_chips = seat_mut.timebank_chips.saturating_sub(1);
    seat_mut.timebank_ms =
        u64::from(seat_mut.timebank_chips).saturating_mul(state.config.timebank_initial_ms);

    hand.timers.using_timebank = true;
    hand.timers.timebank_started_at_ms = Some(now_ms);
    hand.timers.saved_regular_before_timebank_ms = None;
    hand.timers.action_deadline_ms = Some(new_dl);
    hand.timers.timebank_chips_used_this_turn =
        hand.timers.timebank_chips_used_this_turn.saturating_add(1);

    events.push(EngineEvent::TimebankActivated {
        seat: seat_idx,
        player_id,
        deadline_ms: new_dl,
    });
    Ok(())
}

fn start_hand(
    state: &mut TableState,
    rng_seed: [u8; 32],
    force_bomb_pot: bool,
    now_ms: u64,
    events: &mut Vec<EngineEvent>,
) -> Result<(), EngineError> {
    if state.paused || state.pause_after_hand {
        return Err(EngineError::TablePaused);
    }
    if state.hand.is_some() {
        return Err(EngineError::HandInProgress);
    }

    // Flush leaving seats, pending topups, pending rule updates, and pending blind updates at hand boundary.
    flush_between_hands(state, now_ms, events);

    let max_seats = state.config.max_seats;
    let eligible: Vec<u8> = state
        .seats
        .iter()
        .enumerate()
        .filter_map(|(idx, slot)| {
            slot.as_ref()
                .filter(|s| {
                    !s.leaving_after_hand
                        && s.stack > 0
                        && (state.config.tournament_mode || (s.connected && !s.sitting_out))
                })
                .map(|_| idx as u8)
        })
        .collect();

    if eligible.len() < 2 {
        return Err(EngineError::NotEnoughPlayers);
    }

    // Skip disconnected players for the first missed deal; auto-sit-out once they miss
    // `OFFLINE_HANDS_FOR_SITOUT` consecutive deals while offline.
    for (idx, slot) in state.seats.iter_mut().enumerate() {
        if let Some(s) = slot.as_mut() {
            if !s.connected && !s.sitting_out {
                s.offline_hands_missed = s.offline_hands_missed.saturating_add(1);
                if s.offline_hands_missed >= OFFLINE_HANDS_FOR_SITOUT {
                    s.sitting_out = true;
                    s.sitting_out_since_ms = s.sitting_out_since_ms.or(Some(now_ms));
                    events.push(EngineEvent::SitOutChanged {
                        player_id: s.player_id,
                        seat: idx as u8,
                        sitting_out: true,
                    });
                }
            } else if s.connected {
                s.offline_hands_missed = 0;
            }
        }
    }

    state.hand_counter += 1;
    let hand_id = HandId(state.hand_counter);
    state.last_hand = None;

    // Replenish timebanks on cadence (+1 discrete chip up to timebank_max_chips).
    if state.config.timebank_replenish_hands > 0
        && state
            .hand_counter
            .is_multiple_of(state.config.timebank_replenish_hands as u64)
        && state.config.timebank_initial_ms > 0
    {
        for s in state.seats.iter_mut().flatten() {
            if s.timebank_chips < state.config.timebank_max_chips {
                s.timebank_chips += 1;
            }
            s.timebank_ms = u64::from(s.timebank_chips) * state.config.timebank_initial_ms;
        }
    }

    // Advance dealer button clockwise and rotate ROE variant once per full orbit.
    let prev_dealer = state.dealer_seat;
    let dealer_seat = match prev_dealer {
        None => eligible[0],
        Some(prev) => next_in_list_after(prev, &eligible, max_seats),
    };
    state.dealer_seat = Some(dealer_seat);

    if state.config.variant == Variant::Roe {
        if let (Some(anchor), Some(prev)) = (state.roe_orbit_anchor_seat, prev_dealer) {
            if cw_dist(prev, dealer_seat, max_seats) >= cw_dist(prev, anchor, max_seats) {
                state.roe_current_variant = match state.roe_current_variant {
                    Variant::Nlh => Variant::Plo4,
                    Variant::Plo4 | Variant::Plo5 | Variant::Roe => Variant::Nlh,
                };
                state.roe_orbit_anchor_seat = Some(dealer_seat);
            }
        } else if state.roe_orbit_anchor_seat.is_none() {
            state.roe_orbit_anchor_seat = Some(dealer_seat);
        }
    }

    // Order participants clockwise starting left of dealer.
    let participants = clockwise_from(dealer_seat, &eligible, max_seats);

    // Determine bomb pot mode. Bomb pots always play as Double-Board PLO4.
    let bomb_pot = if let Some(q) = state.queued_bomb_pot.take() {
        Some(QueuedBombPot {
            ante: q.ante,
            double_board: true,
        })
    } else if force_bomb_pot {
        let ante = match state.config.bomb_pot_rule {
            Some(BombPotRule::Manual { ante, .. })
            | Some(BombPotRule::EveryNHands { ante, .. }) => ante,
            None => state.config.big_blind,
        };
        Some(QueuedBombPot {
            ante,
            double_board: true,
        })
    } else if let Some(BombPotRule::EveryNHands { n, ante, .. }) = state.config.bomb_pot_rule {
        if state.hand_counter.is_multiple_of(n as u64) {
            Some(QueuedBombPot {
                ante,
                double_board: true,
            })
        } else {
            None
        }
    } else {
        None
    };

    let mut deck = Deck::new_shuffled(rng_seed);

    // Reset participant state and deal hole cards.
    for s in state.seats.iter_mut().flatten() {
        s.in_hand = false;
        s.hand_starting_stack = 0;
        s.street_bet = 0;
        s.total_committed = 0;
        s.folded = false;
        s.all_in = false;
        s.acted_this_round = false;
        s.acted_on_full_raise = false;
        s.hole_cards.clear();
        s.revealed_mask = 0;
        s.pre_action = None;
    }

    let active_var = if bomb_pot.is_some() {
        Variant::Plo4
    } else {
        state.active_variant()
    };
    state.hand_starting_stacks.clear();
    for &seat_idx in &participants {
        if let Some(s) = state.seats[seat_idx as usize].as_mut() {
            s.in_hand = true;
            s.hand_starting_stack = s.stack;
            state.hand_starting_stacks.insert(s.player_id, s.stack);
            s.session_hands_played = s.session_hands_played.saturating_add(1);
            match active_var {
                Variant::Nlh | Variant::Roe => {
                    let cards = deck
                        .deal::<2>()
                        .ok_or(EngineError::InvalidAction("deck exhausted"))?;
                    s.hole_cards.extend_from_slice(&cards);
                }
                Variant::Plo4 => {
                    let cards = deck
                        .deal::<4>()
                        .ok_or(EngineError::InvalidAction("deck exhausted"))?;
                    s.hole_cards.extend_from_slice(&cards);
                }
                Variant::Plo5 => {
                    let cards = deck
                        .deal::<5>()
                        .ok_or(EngineError::InvalidAction("deck exhausted"))?;
                    s.hole_cards.extend_from_slice(&cards);
                }
            }
        }
    }

    let fairness_runout = poker_eval::extract_fairness_runout(deck.remaining());
    let fairness_salt = poker_eval::derive_fairness_salt(rng_seed);

    let is_bomb_pot = bomb_pot.is_some();
    let is_double_board = bomb_pot.is_some_and(|b| b.double_board);

    let mut timeline = Vec::new();

    if let Some(bp) = bomb_pot {
        events.push(EngineEvent::HandStarted {
            hand_id,
            dealer_seat,
            sb_seat: None,
            bb_seat: None,
            straddle: None,
            is_bomb_pot: true,
            is_double_board: bp.double_board,
            participants: participants.clone(),
        });

        for &seat_idx in &participants {
            if let Some(s) = state.seats[seat_idx as usize].as_mut() {
                let posted = bp.ante.min(s.stack);
                s.stack -= posted;
                s.total_committed += posted;
                if s.stack == 0 {
                    s.all_in = true;
                }
                events.push(EngineEvent::ForcedBetPosted {
                    seat: seat_idx,
                    player_id: s.player_id,
                    amount: posted,
                    kind: "bomb_ante",
                });
                timeline.push(HandTimelineEntry {
                    street: Street::Preflop,
                    kind: TimelineEventKind::BombPotAnte {
                        seat: seat_idx,
                        amount: posted,
                    },
                });
            }
        }

        // Deal flop directly (skipping preflop betting).
        let flop_a = deck
            .deal::<3>()
            .ok_or(EngineError::InvalidAction("deck exhausted"))?
            .to_vec();
        events.push(EngineEvent::BoardDealt {
            board_index: 0,
            street: Street::Flop,
            cards: flop_a.clone(),
        });
        timeline.push(HandTimelineEntry {
            street: Street::Flop,
            kind: TimelineEventKind::BoardDealt {
                board_index: 0,
                cards: flop_a.clone(),
            },
        });

        let board_b = if bp.double_board {
            let flop_b = deck
                .deal::<3>()
                .ok_or(EngineError::InvalidAction("deck exhausted"))?
                .to_vec();
            events.push(EngineEvent::BoardDealt {
                board_index: 1,
                street: Street::Flop,
                cards: flop_b.clone(),
            });
            timeline.push(HandTimelineEntry {
                street: Street::Flop,
                kind: TimelineEventKind::BoardDealt {
                    board_index: 1,
                    cards: flop_b.clone(),
                },
            });
            Some(flop_b)
        } else {
            None
        };

        let pots = rebuild_pots(&state.seats, 0);
        for (pot_idx, pot) in pots.iter().enumerate() {
            timeline.push(HandTimelineEntry {
                street: Street::Flop,
                kind: TimelineEventKind::SidePotFormed {
                    pot_index: pot_idx,
                    amount: pot.amount,
                    eligible_seats: pot.eligible_seats.clone(),
                },
            });
        }

        state.phase = TablePhase::Betting;
        state.hand = Some(HandState {
            hand_id,
            started_at_ms: now_ms,
            deck,
            street: Street::Flop,
            dealer_seat,
            sb_seat: None,
            bb_seat: None,
            straddle: None,
            is_bomb_pot: true,
            is_double_board: bp.double_board,
            is_run_it_twice: false,
            acting_seat: None,
            turn_token: 0,
            processed_actions: Vec::new(),
            last_aggressor_seat: None,
            current_bet: 0,
            min_raise_increment: state.config.big_blind,
            board_a: flop_a,
            board_b,
            pots,
            dead_pot: 0,
            rit_offer: None,
            timers: TurnTimerState::default(),
            grace_remaining_by_seat: std::collections::BTreeMap::new(),
            last_grace_ended_at_by_seat: std::collections::BTreeMap::new(),
            timeline,
            fairness_hash: None,
            fairness_runout: fairness_runout.clone(),
            fairness_salt: fairness_salt.clone(),
        });

        if players_with_chips(&state.seats) <= 1 {
            finish_betting_round(state, now_ms, events);
        } else {
            let first = first_postflop_actor(&state.seats, dealer_seat, max_seats);
            start_turn_for_seat(state, first, now_ms, events);
        }
        return Ok(());
    }

    // Normal NLH / PLO4 hand: determine SB, BB, optional straddle.
    let (sb_seat, bb_seat) = if participants.len() == 2 {
        // Heads-Up: dealer is SB, other seat is BB.
        (dealer_seat, next_in_list_after(dealer_seat, &participants, max_seats))
    } else {
        let sb = next_in_list_after(dealer_seat, &participants, max_seats);
        let bb = next_in_list_after(sb, &participants, max_seats);
        (sb, bb)
    };

    let straddle: Option<(u8, StraddleKind)> = if !state.config.tournament_mode
        && participants.len() >= 3
    {
        let straddle_amt = state.config.big_blind.saturating_mul(2);
        let mississippi_ok = state.config.allow_mississippi_straddle
            && state.seats[dealer_seat as usize]
                .as_ref()
                .is_some_and(|s| s.straddle_enabled && s.stack >= straddle_amt);
        if mississippi_ok {
            Some((dealer_seat, StraddleKind::Mississippi))
        } else if state.config.allow_utg_straddle {
            let utg = next_in_list_after(bb_seat, &participants, max_seats);
            let utg_ok = state.seats[utg as usize]
                .as_ref()
                .is_some_and(|s| s.straddle_enabled && s.stack >= straddle_amt);
            if utg_ok {
                Some((utg, StraddleKind::Utg))
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };

    events.push(EngineEvent::HandStarted {
        hand_id,
        dealer_seat,
        sb_seat: Some(sb_seat),
        bb_seat: Some(bb_seat),
        straddle,
        is_bomb_pot,
        is_double_board,
        participants: participants.clone(),
    });

    // Regular antes (when not Big Blind Ante).
    if state.config.ante > 0 && !state.config.big_blind_ante {
        for &seat_idx in &participants {
            if let Some(s) = state.seats[seat_idx as usize].as_mut() {
                let posted = state.config.ante.min(s.stack);
                s.stack -= posted;
                s.total_committed += posted;
                if s.stack == 0 {
                    s.all_in = true;
                }
                events.push(EngineEvent::ForcedBetPosted {
                    seat: seat_idx,
                    player_id: s.player_id,
                    amount: posted,
                    kind: "ante",
                });
                timeline.push(HandTimelineEntry {
                    street: Street::Preflop,
                    kind: TimelineEventKind::PostAnte {
                        seat: seat_idx,
                        amount: posted,
                        is_big_blind_ante: false,
                    },
                });
            }
        }
    }

    // Small Blind
    let mut sb_posted = 0u64;
    if state.config.small_blind > 0 {
        if let Some(s) = state.seats[sb_seat as usize].as_mut() {
            sb_posted = state.config.small_blind.min(s.stack);
            s.stack -= sb_posted;
            s.street_bet += sb_posted;
            s.total_committed += sb_posted;
            if s.stack == 0 {
                s.all_in = true;
            }
            events.push(EngineEvent::ForcedBetPosted {
                seat: sb_seat,
                player_id: s.player_id,
                amount: sb_posted,
                kind: "sb",
            });
            timeline.push(HandTimelineEntry {
                street: Street::Preflop,
                kind: TimelineEventKind::PostBlind {
                    seat: sb_seat,
                    amount: sb_posted,
                    is_small_blind: true,
                },
            });
        }
    }

    // Big Blind
    let mut bb_posted = 0u64;
    if let Some(s) = state.seats[bb_seat as usize].as_mut() {
        bb_posted = state.config.big_blind.min(s.stack);
        s.stack -= bb_posted;
        s.street_bet += bb_posted;
        s.total_committed += bb_posted;
        if s.stack == 0 {
            s.all_in = true;
        }
        events.push(EngineEvent::ForcedBetPosted {
            seat: bb_seat,
            player_id: s.player_id,
            amount: bb_posted,
            kind: "bb",
        });
        timeline.push(HandTimelineEntry {
            street: Street::Preflop,
            kind: TimelineEventKind::PostBlind {
                seat: bb_seat,
                amount: bb_posted,
                is_small_blind: false,
            },
        });
    }

    // Big Blind Ante (dead money)
    let mut dead_pot = 0u64;
    if state.config.ante > 0 && state.config.big_blind_ante {
        if let Some(s) = state.seats[bb_seat as usize].as_mut() {
            let bba = state.config.ante.min(s.stack);
            if bba > 0 {
                s.stack -= bba;
                dead_pot += bba;
                if s.stack == 0 {
                    s.all_in = true;
                }
                events.push(EngineEvent::ForcedBetPosted {
                    seat: bb_seat,
                    player_id: s.player_id,
                    amount: bba,
                    kind: "bba",
                });
                timeline.push(HandTimelineEntry {
                    street: Street::Preflop,
                    kind: TimelineEventKind::PostAnte {
                        seat: bb_seat,
                        amount: bba,
                        is_big_blind_ante: true,
                    },
                });
            }
        }
    }

    // Straddle (UTG or Mississippi)
    let (current_bet, min_raise_increment) = if let Some((s_seat, s_kind)) = straddle {
        let straddle_amt = state.config.big_blind.saturating_mul(2);
        if let Some(s) = state.seats[s_seat as usize].as_mut() {
            s.stack -= straddle_amt;
            s.street_bet += straddle_amt;
            s.total_committed += straddle_amt;
            if s.stack == 0 {
                s.all_in = true;
            }
            events.push(EngineEvent::ForcedBetPosted {
                seat: s_seat,
                player_id: s.player_id,
                amount: straddle_amt,
                kind: "straddle",
            });
            timeline.push(HandTimelineEntry {
                street: Street::Preflop,
                kind: TimelineEventKind::Straddle {
                    seat: s_seat,
                    kind: s_kind,
                    amount: straddle_amt,
                },
            });
        }
        (straddle_amt, straddle_amt)
    } else {
        (sb_posted.max(bb_posted), state.config.big_blind)
    };

    let initial_pots = rebuild_pots(&state.seats, dead_pot);

    state.phase = TablePhase::Betting;
    state.hand = Some(HandState {
        hand_id,
        started_at_ms: now_ms,
        deck,
        street: Street::Preflop,
        dealer_seat,
        sb_seat: Some(sb_seat),
        bb_seat: Some(bb_seat),
        straddle,
        is_bomb_pot: false,
        is_double_board: false,
        is_run_it_twice: false,
        acting_seat: None,
        turn_token: 0,
        processed_actions: Vec::new(),
        last_aggressor_seat: None,
        current_bet,
        min_raise_increment,
        board_a: Vec::new(),
        board_b: None,
        pots: initial_pots,
        dead_pot,
        rit_offer: None,
        timers: TurnTimerState::default(),
        grace_remaining_by_seat: std::collections::BTreeMap::new(),
        last_grace_ended_at_by_seat: std::collections::BTreeMap::new(),
        timeline,
        fairness_hash: None,
        fairness_runout,
        fairness_salt,
    });

    if betting_round_done(&state.seats, current_bet) {
        finish_betting_round(state, now_ms, events);
    } else {
        let first = find_first_preflop_actor(state);
        start_turn_for_seat(state, first, now_ms, events);
    }

    Ok(())
}

fn flush_between_hands(state: &mut TableState, now_ms: u64, events: &mut Vec<EngineEvent>) {
    let max_seats = state.seats.len();
    let mut stood_up = false;
    for seat_idx in 0..max_seats {
        let should_remove = state.seats[seat_idx]
            .as_ref()
            .is_some_and(|s| s.leaving_after_hand);
        if should_remove {
            if let Some(removed) = state.seats[seat_idx].take() {
                let cashout = removed.stack.saturating_add(removed.pending_topup);
                state.total_out = state.total_out.saturating_add(cashout);
                let session_net = i64::try_from(
                    u128::from(cashout)
                        .saturating_add(u128::from(removed.session_chips_out_offset))
                        as i128
                        - i128::from(removed.session_chips_in),
                )
                .unwrap_or(if cashout >= removed.session_chips_in {
                    i64::MAX
                } else {
                    i64::MIN
                });
                if !state.config.tournament_mode {
                    save_player_timebank(
                        state,
                        removed.player_id,
                        removed.timebank_chips,
                        removed.timebank_ms,
                    );
                }
                let cumulative_net = {
                    let entry = state.table_player_net.entry(removed.player_id).or_insert(0);
                    *entry = entry.saturating_add(session_net);
                    *entry
                };
                if !state.config.tournament_mode && cumulative_net > 0 {
                    record_rathole_exit(state, removed.player_id, cashout, now_ms);
                }
                events.push(EngineEvent::PlayerStoodUp {
                    player_id: removed.player_id,
                    seat: seat_idx as u8,
                    cashout,
                    session_chips_in: removed.session_chips_in,
                    session_chips_out_offset: removed.session_chips_out_offset,
                    hands_played: removed.session_hands_played,
                });
                stood_up = true;
            }
        } else if let Some(s) = state.seats[seat_idx].as_mut() {
            if s.pending_topup > 0 {
                if let Some(new_stack) = s.stack.checked_add(s.pending_topup) {
                    s.stack = new_stack;
                    s.pending_topup = 0;
                }
            }
        }
    }
    if stood_up {
        offer_waitlist_seats(state, now_ms, events);
    }
    if let Some(next_cfg) = state.pending_config.take() {
        apply_new_config(state, next_cfg, events);
    }
    if let Some(blinds) = state.pending_blinds.take() {
        apply_new_blinds(state, blinds, events);
    }
}

fn update_blinds(
    state: &mut TableState,
    blinds: PendingBlinds,
    events: &mut Vec<EngineEvent>,
) -> Result<(), EngineError> {
    if blinds.big_blind == 0 {
        return Err(EngineError::InvalidConfig("big_blind must be > 0"));
    }
    if blinds.small_blind > blinds.big_blind {
        return Err(EngineError::InvalidConfig(
            "small_blind must be <= big_blind",
        ));
    }
    if state.hand.is_some() {
        state.pending_blinds = Some(blinds);
    } else {
        apply_new_blinds(state, blinds, events);
    }
    Ok(())
}

fn apply_new_blinds(
    state: &mut TableState,
    blinds: PendingBlinds,
    events: &mut Vec<EngineEvent>,
) {
    state.config.small_blind = blinds.small_blind;
    state.config.big_blind = blinds.big_blind;
    state.config.ante = blinds.ante;
    state.config.big_blind_ante = blinds.big_blind_ante;
    events.push(EngineEvent::RulesUpdated {
        config: state.config.clone(),
    });
}

fn apply_new_config(state: &mut TableState, next_cfg: TableConfig, events: &mut Vec<EngineEvent>) {
    let new_len = next_cfg.max_seats as usize;
    if new_len > state.seats.len() {
        state.seats.resize_with(new_len, || None);
    } else if new_len < state.seats.len() {
        state.seats.truncate(new_len);
    }
    if next_cfg.variant == Variant::Roe {
        if state.config.variant != Variant::Roe {
            state.roe_current_variant = Variant::Nlh;
            state.roe_orbit_anchor_seat = None;
        }
    } else {
        state.roe_current_variant = next_cfg.variant;
        state.roe_orbit_anchor_seat = None;
    }
    state.config = next_cfg.clone();
    events.push(EngineEvent::RulesUpdated { config: next_cfg });
}

fn cw_dist(from: u8, to: u8, max: u8) -> u8 {
    let d = (to + max - from) % max;
    if d == 0 {
        max
    } else {
        d
    }
}

fn next_in_list_after(from_seat: u8, list: &[u8], max_seats: u8) -> u8 {
    for offset in 1..=max_seats {
        let cand = (from_seat + offset) % max_seats;
        if list.contains(&cand) {
            return cand;
        }
    }
    list[0]
}

fn clockwise_from(dealer_seat: u8, list: &[u8], max_seats: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(list.len());
    for offset in 1..=max_seats {
        let cand = (dealer_seat + offset) % max_seats;
        if list.contains(&cand) {
            out.push(cand);
        }
    }
    out
}

fn players_with_chips(seats: &[Option<SeatState>]) -> usize {
    seats
        .iter()
        .flatten()
        .filter(|s| s.in_hand && !s.folded && !s.all_in && s.stack > 0)
        .count()
}

fn non_folded_count(seats: &[Option<SeatState>]) -> usize {
    seats
        .iter()
        .flatten()
        .filter(|s| s.in_hand && !s.folded)
        .count()
}

fn first_non_folded_seat(seats: &[Option<SeatState>]) -> Option<u8> {
    seats.iter().enumerate().find_map(|(idx, slot)| {
        slot.as_ref()
            .filter(|s| s.in_hand && !s.folded)
            .map(|_| idx as u8)
    })
}

fn seat_needs_action(seat: &SeatState, current_bet: u64) -> bool {
    seat.in_hand
        && !seat.folded
        && !seat.all_in
        && (!seat.acted_this_round || seat.street_bet < current_bet)
}

fn betting_round_done(seats: &[Option<SeatState>], current_bet: u64) -> bool {
    if non_folded_count(seats) <= 1 {
        return true;
    }
    if players_with_chips(seats) <= 1 {
        let any_facing_call = seats
            .iter()
            .flatten()
            .any(|s| s.in_hand && !s.folded && !s.all_in && s.street_bet < current_bet);
        if !any_facing_call {
            return true;
        }
    }
    let any_needs_action = seats
        .iter()
        .flatten()
        .any(|s| seat_needs_action(s, current_bet));
    !any_needs_action
}

fn first_postflop_actor(seats: &[Option<SeatState>], dealer_seat: u8, max_seats: u8) -> Option<u8> {
    for offset in 1..=max_seats {
        let idx = (dealer_seat + offset) % max_seats;
        if let Some(s) = &seats[idx as usize] {
            if s.in_hand && !s.folded && !s.all_in {
                return Some(idx);
            }
        }
    }
    None
}

fn find_first_preflop_actor(state: &TableState) -> Option<u8> {
    let hand = state.hand.as_ref()?;
    let max_seats = state.config.max_seats;
    let participants: Vec<u8> = state
        .seats
        .iter()
        .enumerate()
        .filter_map(|(idx, s)| s.as_ref().filter(|s| s.in_hand).map(|_| idx as u8))
        .collect();

    if let Some((s_seat, s_kind)) = hand.straddle {
        match s_kind {
            StraddleKind::Utg => {
                return find_next_actor_clockwise(
                    &state.seats,
                    s_seat,
                    hand.current_bet,
                    max_seats,
                    None,
                );
            }
            StraddleKind::Mississippi => {
                let bb = hand.bb_seat?;
                // Start left of BB skipping BTN so BTN acts last.
                if let Some(actor) = find_next_actor_clockwise(
                    &state.seats,
                    bb,
                    hand.current_bet,
                    max_seats,
                    Some(s_seat),
                ) {
                    return Some(actor);
                }
                return find_next_actor_clockwise(
                    &state.seats,
                    bb,
                    hand.current_bet,
                    max_seats,
                    None,
                );
            }
        }
    }

    if participants.len() == 2 {
        // Heads-up: SB (dealer) acts first preflop if not all-in.
        let sb = hand.sb_seat?;
        if state.seats[sb as usize]
            .as_ref()
            .is_some_and(|s| seat_needs_action(s, hand.current_bet))
        {
            return Some(sb);
        }
        let bb = hand.bb_seat?;
        return state.seats[bb as usize]
            .as_ref()
            .filter(|s| seat_needs_action(s, hand.current_bet))
            .map(|_| bb);
    }

    let bb = hand.bb_seat?;
    find_next_actor_clockwise(&state.seats, bb, hand.current_bet, max_seats, None)
}

fn find_next_actor_clockwise(
    seats: &[Option<SeatState>],
    from_seat: u8,
    current_bet: u64,
    max_seats: u8,
    skip_seat: Option<u8>,
) -> Option<u8> {
    for offset in 1..=max_seats {
        let idx = (from_seat + offset) % max_seats;
        if Some(idx) == skip_seat {
            continue;
        }
        if let Some(s) = &seats[idx as usize] {
            if seat_needs_action(s, current_bet) {
                return Some(idx);
            }
        }
    }
    None
}

fn find_next_actor_for_hand(state: &TableState, from_seat: u8) -> Option<u8> {
    let hand = state.hand.as_ref()?;
    let max_seats = state.config.max_seats;

    // Mississippi straddle preflop: defer button straddler until everyone else has acted,
    // provided nobody has voluntarily raised above the straddle yet.
    if hand.street == Street::Preflop && hand.last_aggressor_seat.is_none() {
        if let Some((btn_seat, StraddleKind::Mississippi)) = hand.straddle {
            if let Some(other) = find_next_actor_clockwise(
                &state.seats,
                from_seat,
                hand.current_bet,
                max_seats,
                Some(btn_seat),
            ) {
                return Some(other);
            }
            if state.seats[btn_seat as usize]
                .as_ref()
                .is_some_and(|s| seat_needs_action(s, hand.current_bet))
            {
                return Some(btn_seat);
            }
            return None;
        }
    }

    find_next_actor_clockwise(&state.seats, from_seat, hand.current_bet, max_seats, None)
}

fn start_turn_for_seat(
    state: &mut TableState,
    seat_opt: Option<u8>,
    now_ms: u64,
    events: &mut Vec<EngineEvent>,
) {
    let mut current_seat_opt = seat_opt;
    while let Some(seat_idx) = current_seat_opt {
        let turn_token = state.next_turn_token;
        state.next_turn_token += 1;

        let (
            player_id,
            connected,
            pre_action,
            street_bet,
            current_bet,
            leaving_after_hand,
            sitting_out,
        ) = {
            let hand = match state.hand.as_mut() {
                Some(h) => h,
                None => return,
            };
            hand.acting_seat = Some(seat_idx);
            hand.turn_token = turn_token;
            let s = match state.seats[seat_idx as usize].as_ref() {
                Some(s) => s,
                None => return,
            };
            (
                s.player_id,
                s.connected,
                s.pre_action,
                s.street_bet,
                hand.current_bet,
                s.leaving_after_hand,
                s.sitting_out,
            )
        };

        // Kicked / sitting-out-and-leaving players auto-fold immediately without stalling.
        if leaving_after_hand && sitting_out {
            if let Some(s) = state.seats[seat_idx as usize].as_mut() {
                s.pre_action = None;
            }
            let _ = player_action(
                state,
                player_id,
                turn_token,
                BetAction::Fold,
                now_ms,
                true,
                events,
            );
            return;
        }

        // In tournaments, players who are already sitting out auto-check (if free) or auto-fold
        // immediately without stalling the action clock while still posting blinds/antes.
        if state.config.tournament_mode && sitting_out {
            if let Some(s) = state.seats[seat_idx as usize].as_mut() {
                s.pre_action = None;
            }
            let auto_act = if street_bet == current_bet {
                BetAction::Check
            } else {
                BetAction::Fold
            };
            let _ = player_action(
                state,
                player_id,
                turn_token,
                auto_act,
                now_ms,
                true,
                events,
            );
            return;
        }

        // Check if player has an actionable pre-action queued.
        if let Some(pa) = pre_action {
            let resolved = resolve_pre_action(pa, street_bet, current_bet);
            if let Some(s) = state.seats[seat_idx as usize].as_mut() {
                s.pre_action = None;
            }
            if let Some(act) = resolved {
                if player_action(state, player_id, turn_token, act, now_ms, true, events).is_ok() {
                    return;
                }
            } else {
                events.push(EngineEvent::PreActionCleared {
                    seat: seat_idx,
                    player_id,
                });
            }
        }

        // Configure timers for this turn.
        // Normal action clock always runs first on clocked tables even if disconnected;
        // disconnect grace only activates when the action clock expires while still offline
        // (or immediately on unclocked tables when eligible).
        let mut timers = TurnTimerState::default();
        let deadline_ms = if let Some(clock_ms) = state.config.action_clock_ms {
            let dl = now_ms.saturating_add(clock_ms);
            timers.action_deadline_ms = Some(dl);
            Some(dl)
        } else if !connected {
            if let Some(grace_ms) = try_consume_disconnect_grace(state, player_id, now_ms) {
                let grace = now_ms.saturating_add(grace_ms);
                timers.grace_deadline_ms = Some(grace);
                timers.grace_started_at_ms = Some(now_ms);
                timers.grace_used_this_turn = true;
                events.push(EngineEvent::DisconnectGraceStarted {
                    seat: seat_idx,
                    player_id,
                    deadline_ms: grace,
                });
                Some(grace)
            } else {
                None
            }
        } else {
            None
        };

        if let Some(hand) = state.hand.as_mut() {
            hand.timers = timers;
        }

        events.push(EngineEvent::TurnStarted {
            seat: seat_idx,
            player_id,
            turn_token,
            deadline_ms,
        });
        current_seat_opt = None;
    }
}

fn resolve_pre_action(pa: PreAction, street_bet: u64, current_bet: u64) -> Option<BetAction> {
    let to_call = current_bet.saturating_sub(street_bet);
    match pa {
        PreAction::None => None,
        PreAction::CheckOrFold => {
            if to_call == 0 {
                Some(BetAction::Check)
            } else {
                Some(BetAction::Fold)
            }
        }
        PreAction::Check => {
            if to_call == 0 {
                Some(BetAction::Check)
            } else {
                None
            }
        }
        PreAction::Call { expected_bet } => {
            if current_bet <= expected_bet && to_call > 0 {
                Some(BetAction::Call)
            } else if current_bet <= expected_bet && to_call == 0 {
                Some(BetAction::Check)
            } else {
                None
            }
        }
        PreAction::CallAny => Some(if to_call == 0 {
            BetAction::Check
        } else {
            BetAction::Call
        }),
        PreAction::Fold => Some(BetAction::Fold),
    }
}

fn player_action(
    state: &mut TableState,
    player_id: UserId,
    turn_token: u64,
    action: BetAction,
    now_ms: u64,
    is_auto: bool,
    events: &mut Vec<EngineEvent>,
) -> Result<(), EngineError> {
    if state.paused {
        return Err(EngineError::TablePaused);
    }
    if state.phase != TablePhase::Betting {
        return Err(EngineError::StaleTurn);
    }
    let seat_idx = {
        let hand = state.hand.as_ref().ok_or(EngineError::NoActiveHand)?;
        if hand
            .processed_actions
            .iter()
            .any(|&(tok, pid, act)| tok == turn_token && pid == player_id && act == action)
        {
            events.push(EngineEvent::ActionDeduplicated {
                player_id,
                turn_token,
            });
            return Ok(());
        }
        let acting = hand.acting_seat.ok_or(EngineError::StaleTurn)?;
        if hand.turn_token != turn_token {
            return Err(EngineError::StaleTurn);
        }
        let s = state.seats[acting as usize]
            .as_ref()
            .ok_or(EngineError::SeatEmpty(acting))?;
        if s.player_id != player_id {
            return Err(EngineError::StaleTurn);
        }
        acting
    };

    // Compute total pot including street bets for PLO4 pot-limit calculation.
    // Note: `hand.pots` already incorporates `hand.dead_pot` via `rebuild_pots`.
    let total_pot_with_street = {
        let hand = state.hand.as_ref().ok_or(EngineError::NoActiveHand)?;
        let pots_sum: u128 = hand.pots.iter().map(|p| u128::from(p.amount)).sum();
        let street_sum: u128 = state
            .seats
            .iter()
            .flatten()
            .map(|s| u128::from(s.street_bet))
            .sum();
        u64::try_from(pots_sum.saturating_add(street_sum)).unwrap_or(u64::MAX)
    };

    let variant = state.active_variant();
    let big_blind = state.config.big_blind;
    let other_players_with_chips = state
        .seats
        .iter()
        .enumerate()
        .filter(|(idx, slot)| {
            *idx != seat_idx as usize
                && slot
                    .as_ref()
                    .is_some_and(|s| s.in_hand && !s.folded && !s.all_in && s.stack > 0)
        })
        .count();

    // Validate and apply action.
    let (
        chips_committed,
        new_street_bet,
        is_all_in,
        reopened_full_raise,
        escalated_bet,
        timeline_kind,
    ) = {
        let hand = state.hand.as_mut().ok_or(EngineError::NoActiveHand)?;
        let seat = state.seats[seat_idx as usize]
            .as_mut()
            .ok_or(EngineError::SeatEmpty(seat_idx))?;

        let current_bet = hand.current_bet;
        let min_inc = hand.min_raise_increment;

        let outcome = match action {
            BetAction::Fold => {
                seat.folded = true;
                seat.acted_this_round = true;
                seat.acted_on_full_raise = true;
                let kind = if is_auto {
                    TimelineEventKind::DisconnectAutoAction {
                        seat: seat_idx,
                        action: BetAction::Fold,
                    }
                } else {
                    TimelineEventKind::Fold { seat: seat_idx }
                };
                (0u64, seat.street_bet, seat.all_in, false, false, kind)
            }
            BetAction::Check => {
                if seat.street_bet != current_bet {
                    return Err(EngineError::InvalidAction(
                        "cannot check when facing a bet",
                    ));
                }
                seat.acted_this_round = true;
                seat.acted_on_full_raise = true;
                let kind = if is_auto {
                    TimelineEventKind::DisconnectAutoAction {
                        seat: seat_idx,
                        action: BetAction::Check,
                    }
                } else {
                    TimelineEventKind::Check { seat: seat_idx }
                };
                (0u64, seat.street_bet, seat.all_in, false, false, kind)
            }
            BetAction::Call => {
                if seat.street_bet >= current_bet {
                    return Err(EngineError::InvalidAction("nothing to call"));
                }
                let needed = current_bet - seat.street_bet;
                let paid = needed.min(seat.stack);
                seat.stack -= paid;
                seat.street_bet += paid;
                seat.total_committed += paid;
                if seat.stack == 0 {
                    seat.all_in = true;
                }
                seat.acted_this_round = true;
                seat.acted_on_full_raise = true;
                let kind = TimelineEventKind::Call {
                    seat: seat_idx,
                    amount: paid,
                };
                (paid, seat.street_bet, seat.all_in, false, false, kind)
            }
            BetAction::Bet(amount) => {
                if current_bet > 0 {
                    return Err(EngineError::InvalidAction(
                        "cannot bet when current_bet > 0 (use RaiseTo)",
                    ));
                }
                if other_players_with_chips == 0 {
                    return Err(EngineError::InvalidAction(
                        "cannot bet or raise when all opponents are all-in",
                    ));
                }
                if amount == 0 || amount > seat.stack {
                    return Err(EngineError::InvalidAction("bet amount out of bounds"));
                }
                let max_allowed = match variant {
                    Variant::Nlh | Variant::Roe => seat.stack,
                    Variant::Plo4 | Variant::Plo5 => {
                        plo_max_street_bet(0, seat.street_bet, total_pot_with_street).min(seat.stack)
                    }
                };
                if amount > max_allowed {
                    return Err(EngineError::InvalidAction("bet exceeds pot limit"));
                }
                let min_bet = big_blind.min(max_allowed);
                if amount < seat.stack && amount < min_bet {
                    return Err(EngineError::InvalidAction("bet below minimum"));
                }

                seat.stack -= amount;
                seat.street_bet += amount;
                seat.total_committed += amount;
                if seat.stack == 0 {
                    seat.all_in = true;
                }
                seat.acted_this_round = true;
                seat.acted_on_full_raise = true;

                let is_full_bet = amount >= big_blind;
                hand.current_bet = seat.street_bet;
                if is_full_bet {
                    hand.min_raise_increment = amount;
                    hand.last_aggressor_seat = Some(seat_idx);
                }

                (
                    amount,
                    seat.street_bet,
                    seat.all_in,
                    is_full_bet,
                    true,
                    TimelineEventKind::Bet {
                        seat: seat_idx,
                        amount,
                    },
                )
            }
            BetAction::RaiseTo(target) => {
                if current_bet == 0 {
                    return Err(EngineError::InvalidAction(
                        "cannot raise when current_bet == 0 (use Bet)",
                    ));
                }
                if other_players_with_chips == 0 {
                    return Err(EngineError::InvalidAction(
                        "cannot bet or raise when all opponents are all-in",
                    ));
                }
                if seat.acted_on_full_raise {
                    return Err(EngineError::InvalidAction(
                        "betting not reopened by short all-in",
                    ));
                }
                let max_stack_target = seat.street_bet.saturating_add(seat.stack);
                if target <= current_bet || target > max_stack_target {
                    return Err(EngineError::InvalidAction(
                        "raise target outside valid range",
                    ));
                }
                let max_allowed = match variant {
                    Variant::Nlh | Variant::Roe => max_stack_target,
                    Variant::Plo4 | Variant::Plo5 => {
                        plo_max_street_bet(current_bet, seat.street_bet, total_pot_with_street)
                            .min(max_stack_target)
                    }
                };
                if target > max_allowed {
                    return Err(EngineError::InvalidAction("raise exceeds pot limit"));
                }
                let min_raise_to = current_bet.saturating_add(min_inc).min(max_allowed);
                let is_all_in_push = target == max_stack_target;
                if !is_all_in_push && target < min_raise_to {
                    return Err(EngineError::InvalidAction("raise below minimum"));
                }

                let delta = target - seat.street_bet;
                let increment = target - current_bet;
                seat.stack -= delta;
                seat.street_bet = target;
                seat.total_committed += delta;
                if seat.stack == 0 {
                    seat.all_in = true;
                }
                seat.acted_this_round = true;
                seat.acted_on_full_raise = true;

                let is_full_raise = increment >= min_inc;
                hand.current_bet = target;
                if is_full_raise {
                    hand.min_raise_increment = increment;
                    hand.last_aggressor_seat = Some(seat_idx);
                }

                (
                    delta,
                    target,
                    seat.all_in,
                    is_full_raise,
                    true,
                    TimelineEventKind::RaiseTo {
                        seat: seat_idx,
                        amount: target,
                    },
                )
            }
        };
        if !is_auto {
            seat.consecutive_timeouts = 0;
        }
        outcome
    };

    if let Some(hand) = state.hand.as_mut() {
        hand.processed_actions.push((turn_token, player_id, action));
        hand.timers = TurnTimerState::default();
        hand.acting_seat = None;
        hand.timeline.push(HandTimelineEntry {
            street: hand.street,
            kind: timeline_kind,
        });
    }

    if reopened_full_raise {
        for (idx, slot) in state.seats.iter_mut().enumerate() {
            if idx as u8 != seat_idx {
                if let Some(s) = slot.as_mut() {
                    if s.in_hand && !s.folded && !s.all_in {
                        s.acted_on_full_raise = false;
                    }
                }
            }
        }
    }

    if escalated_bet {
        let cur_bet = state.hand.as_ref().map(|h| h.current_bet).unwrap_or(0);
        for (idx, slot) in state.seats.iter_mut().enumerate() {
            if idx as u8 != seat_idx {
                if let Some(s) = slot.as_mut() {
                    let should_clear = match s.pre_action {
                        Some(PreAction::Check) => true,
                        Some(PreAction::Call { expected_bet }) => cur_bet > expected_bet,
                        _ => false,
                    };
                    if should_clear {
                        s.pre_action = None;
                        events.push(EngineEvent::PreActionCleared {
                            seat: idx as u8,
                            player_id: s.player_id,
                        });
                    }
                }
            }
        }
    }

    events.push(EngineEvent::ActionApplied {
        seat: seat_idx,
        player_id,
        action,
        chips_committed,
        street_bet: new_street_bet,
        is_all_in,
        is_auto,
    });

    let cur_bet = state.hand.as_ref().map(|h| h.current_bet).unwrap_or(0);
    if betting_round_done(&state.seats, cur_bet) {
        finish_betting_round(state, now_ms, events);
    } else {
        let next_actor = find_next_actor_for_hand(state, seat_idx);
        if let Some(next_seat) = next_actor {
            start_turn_for_seat(state, Some(next_seat), now_ms, events);
        } else {
            finish_betting_round(state, now_ms, events);
        }
    }

    Ok(())
}

fn finish_betting_round(state: &mut TableState, now_ms: u64, events: &mut Vec<EngineEvent>) {
    // Clear street-level betting state and any queued pre-actions before advancing.
    {
        let Some(hand) = state.hand.as_mut() else {
            return;
        };
        for (idx, slot) in state.seats.iter_mut().enumerate() {
            if let Some(s) = slot.as_mut() {
                s.street_bet = 0;
                s.acted_this_round = false;
                s.acted_on_full_raise = false;
                if s.pre_action.take().is_some() {
                    events.push(EngineEvent::PreActionCleared {
                        seat: idx as u8,
                        player_id: s.player_id,
                    });
                }
            }
        }
        hand.current_bet = 0;
        hand.min_raise_increment = state.config.big_blind;
        hand.acting_seat = None;
        hand.timers = TurnTimerState::default();
    }
    finish_betting_round_inner(state, now_ms, events);
}

fn finish_betting_round_inner(
    state: &mut TableState,
    now_ms: u64,
    events: &mut Vec<EngineEvent>,
) {
    // Check if only 1 non-folded player remains -> uncontested win!
    if non_folded_count(&state.seats) <= 1 {
        if let Some(winner_seat) = first_non_folded_seat(&state.seats) {
            let mut hand = match state.hand.take() {
                Some(h) => h,
                None => return,
            };
            let ended_early_no_showdown = hand.street != Street::River;
            let (pool_deducted, pot_winners) =
                settle_uncontested(&state.config, &mut state.seats, &mut hand, winner_seat, events);
            state.club_pool_collected = state.club_pool_collected.saturating_add(pool_deducted);
            complete_hand(
                state,
                hand,
                ended_early_no_showdown,
                &pot_winners,
                now_ms,
                events,
            );
        }
        return;
    }

    // Return uncalled bet if any and rebuild pots for display/tracking.
    if let Some(ev) = return_uncalled_bet(&mut state.seats) {
        events.push(ev);
    }

    let (street, board_len, is_double_board, dealer_seat) = {
        let Some(hand) = state.hand.as_mut() else {
            return;
        };
        hand.pots = rebuild_pots(&state.seats, hand.dead_pot);
        for (idx, pot) in hand.pots.iter().enumerate() {
            hand.timeline.push(HandTimelineEntry {
                street: hand.street,
                kind: TimelineEventKind::SidePotFormed {
                    pot_index: idx,
                    amount: pot.amount,
                    eligible_seats: pot.eligible_seats.clone(),
                },
            });
        }
        (
            hand.street,
            hand.board_a.len(),
            hand.is_double_board,
            hand.dealer_seat,
        )
    };

    // If on River, go straight to Showdown.
    if street == Street::River {
        let mut hand = match state.hand.take() {
            Some(h) => h,
            None => return,
        };
        let all_in_runout = players_with_chips(&state.seats) <= 1;
        let hand_variant = if hand.is_bomb_pot {
            Variant::Plo4
        } else {
            state.active_variant()
        };
        let (pool_deducted, pot_winners) = settle_showdown(
            &state.config,
            hand_variant,
            state.config.max_seats,
            &mut state.seats,
            &mut hand,
            all_in_runout,
            events,
        );
        state.club_pool_collected = state.club_pool_collected.saturating_add(pool_deducted);
        complete_hand(state, hand, false, &pot_winners, now_ms, events);
        return;
    }

    // Check if <= 1 non-folded player still has chips to bet (all-in runout).
    if players_with_chips(&state.seats) <= 1 {
        let cards_needed = 5usize.saturating_sub(board_len);
        let can_rit = !state.config.tournament_mode
            && state.config.allow_run_it_twice
            && !is_double_board
            && cards_needed > 0
            && state
                .hand
                .as_ref()
                .is_some_and(|h| h.deck.remaining_len() >= cards_needed * 2);

        if can_rit {
            let contenders: Vec<u8> = state
                .seats
                .iter()
                .enumerate()
                .filter_map(|(idx, slot)| {
                    slot.as_ref()
                        .filter(|s| s.in_hand && !s.folded)
                        .map(|_| idx as u8)
                })
                .collect();
            let deadline_ms = now_ms.saturating_add(state.rit_offer_timeout_ms);
            let responses = contenders.iter().map(|&s| (s, None)).collect();
            if let Some(hand) = state.hand.as_mut() {
                hand.rit_offer = Some(RitOfferState {
                    contenders: contenders.clone(),
                    responses,
                    deadline_ms,
                    paused_remaining_ms: None,
                });
            }
            state.phase = TablePhase::AwaitingRitConsent;
            events.push(EngineEvent::RitOffered {
                contenders,
                deadline_ms,
            });
            return;
        }

        // Otherwise run out remaining streets once and go to Showdown.
        run_out_and_settle(state, false, now_ms, events);
        return;
    }

    // Deal the next street and start betting!
    let next_street = match street {
        Street::Preflop => Street::Flop,
        Street::Flop => Street::Turn,
        Street::Turn => Street::River,
        Street::River => Street::River,
    };

    {
        let Some(hand) = state.hand.as_mut() else {
            return;
        };
        hand.street = next_street;
        hand.last_aggressor_seat = None;
        deal_street_cards(hand, next_street, events);
    }

    let first = first_postflop_actor(&state.seats, dealer_seat, state.config.max_seats);
    start_turn_for_seat(state, first, now_ms, events);
}

fn deal_street_cards(hand: &mut HandState, street: Street, events: &mut Vec<EngineEvent>) {
    let num_cards = if street == Street::Flop { 3 } else { 1 };
    let mut cards_a = Vec::with_capacity(num_cards);
    for _ in 0..num_cards {
        if let Some(c) = hand.deck.deal_one() {
            cards_a.push(c);
        }
    }
    hand.board_a.extend_from_slice(&cards_a);
    events.push(EngineEvent::BoardDealt {
        board_index: 0,
        street,
        cards: cards_a.clone(),
    });
    hand.timeline.push(HandTimelineEntry {
        street,
        kind: TimelineEventKind::BoardDealt {
            board_index: 0,
            cards: cards_a,
        },
    });

    if let Some(b2) = hand.board_b.as_mut() {
        let mut cards_b = Vec::with_capacity(num_cards);
        for _ in 0..num_cards {
            if let Some(c) = hand.deck.deal_one() {
                cards_b.push(c);
            }
        }
        b2.extend_from_slice(&cards_b);
        events.push(EngineEvent::BoardDealt {
            board_index: 1,
            street,
            cards: cards_b.clone(),
        });
        hand.timeline.push(HandTimelineEntry {
            street,
            kind: TimelineEventKind::BoardDealt {
                board_index: 1,
                cards: cards_b,
            },
        });
    }
}

fn respond_rit(
    state: &mut TableState,
    player_id: UserId,
    accept: bool,
    now_ms: u64,
    events: &mut Vec<EngineEvent>,
) -> Result<(), EngineError> {
    if state.config.tournament_mode {
        return Err(EngineError::InvalidAction(
            "run it twice is disabled in tournament mode",
        ));
    }
    if state.paused {
        return Err(EngineError::TablePaused);
    }
    if state.phase != TablePhase::AwaitingRitConsent {
        return Err(EngineError::NotAwaitingRit);
    }
    let seat_idx =
        find_player_seat(state, player_id).ok_or(EngineError::NotRitContender(player_id))?;

    let (all_accepted, declined, contenders) = {
        let hand = state.hand.as_mut().ok_or(EngineError::NoActiveHand)?;
        let rit = hand.rit_offer.as_mut().ok_or(EngineError::NotAwaitingRit)?;
        let entry = rit
            .responses
            .iter_mut()
            .find(|(s, _)| *s == seat_idx)
            .ok_or(EngineError::NotRitContender(player_id))?;
        entry.1 = Some(accept);
        let all_acc = rit.responses.iter().all(|(_, resp)| *resp == Some(true));
        let dec = !accept;
        (all_acc, dec, rit.contenders.clone())
    };

    events.push(EngineEvent::RitResponded {
        seat: seat_idx,
        player_id,
        accept,
    });

    if declined {
        if let Some(hand) = state.hand.as_mut() {
            hand.rit_offer = None;
            hand.timeline.push(HandTimelineEntry {
                street: hand.street,
                kind: TimelineEventKind::RitConsent {
                    accepted: false,
                    contenders,
                },
            });
        }
        events.push(EngineEvent::RitResolved { accepted: false });
        run_out_and_settle(state, false, now_ms, events);
    } else if all_accepted {
        if let Some(hand) = state.hand.as_mut() {
            hand.rit_offer = None;
            hand.is_run_it_twice = true;
            hand.timeline.push(HandTimelineEntry {
                street: hand.street,
                kind: TimelineEventKind::RitConsent {
                    accepted: true,
                    contenders,
                },
            });
        }
        events.push(EngineEvent::RitResolved { accepted: true });
        run_out_and_settle(state, true, now_ms, events);
    }

    Ok(())
}

fn run_out_and_settle(
    state: &mut TableState,
    run_it_twice: bool,
    now_ms: u64,
    events: &mut Vec<EngineEvent>,
) {
    let mut hand = match state.hand.take() {
        Some(h) => h,
        None => return,
    };

    let starting_board_len = hand.board_a.len();
    let base_prefix = hand.board_a.clone();

    // Run 1 (Board A) deals remaining streets up to 5 cards.
    let streets_to_deal: &[Street] = match starting_board_len {
        0 => &[Street::Flop, Street::Turn, Street::River],
        3 => &[Street::Turn, Street::River],
        4 => &[Street::River],
        _ => &[],
    };

    for &st in streets_to_deal {
        hand.street = st;
        deal_street_cards(&mut hand, st, events);
    }

    if run_it_twice {
        // Run 2 (Board B) shares the already-dealt prefix before the RIT point and deals fresh runout cards.
        let mut board_2 = base_prefix;
        for &st in streets_to_deal {
            let num = if st == Street::Flop { 3 } else { 1 };
            let mut newly_dealt = Vec::with_capacity(num);
            for _ in 0..num {
                if let Some(c) = hand.deck.deal_one() {
                    newly_dealt.push(c);
                }
            }
            board_2.extend_from_slice(&newly_dealt);
            events.push(EngineEvent::BoardDealt {
                board_index: 1,
                street: st,
                cards: newly_dealt.clone(),
            });
            hand.timeline.push(HandTimelineEntry {
                street: st,
                kind: TimelineEventKind::BoardDealt {
                    board_index: 1,
                    cards: newly_dealt,
                },
            });
        }
        hand.board_b = Some(board_2);
    }

    let hand_variant = if hand.is_bomb_pot {
        Variant::Plo4
    } else {
        state.active_variant()
    };
    let (pool_deducted, pot_winners) = settle_showdown(
        &state.config,
        hand_variant,
        state.config.max_seats,
        &mut state.seats,
        &mut hand,
        true,
        events,
    );
    state.club_pool_collected = state.club_pool_collected.saturating_add(pool_deducted);
    complete_hand(state, hand, false, &pot_winners, now_ms, events);
}

fn complete_hand(
    state: &mut TableState,
    hand: HandState,
    ended_early_no_showdown: bool,
    pot_winners: &[PotWinners],
    now_ms: u64,
    events: &mut Vec<EngineEvent>,
) {
    let hand_id_u64 = hand.hand_id.0;
    let participants: Vec<HandParticipantRecord> = state
        .seats
        .iter()
        .enumerate()
        .filter_map(|(idx, slot)| {
            let s = slot.as_ref()?;
            if !s.in_hand {
                return None;
            }
            let net_delta = i64::try_from(i128::from(s.stack) - i128::from(s.hand_starting_stack))
                .unwrap_or(if s.stack >= s.hand_starting_stack {
                    i64::MAX
                } else {
                    i64::MIN
                });
            Some(HandParticipantRecord {
                seat: idx as u8,
                player_id: s.player_id,
                display_name: s.display_name.clone(),
                starting_stack: s.hand_starting_stack,
                ending_stack: s.stack,
                net_delta,
                dealt_hole_cards: s.hole_cards.clone(),
                revealed_mask: s.revealed_mask,
            })
        })
        .collect();

    let record = CompletedHandRecord {
        hand_id: hand.hand_id,
        timestamp_ms: now_ms,
        table_id: state.table_id,
        club_id: state.club_id,
        variant: state.active_variant(),
        small_blind: state.config.small_blind,
        big_blind: state.config.big_blind,
        ante: state.config.ante,
        big_blind_ante: state.config.big_blind_ante,
        straddle: hand.straddle,
        is_bomb_pot: hand.is_bomb_pot,
        is_double_board: hand.is_double_board,
        is_run_it_twice: hand.is_run_it_twice,
        dealer_seat: hand.dealer_seat,
        board_a: hand.board_a,
        board_b: hand.board_b,
        participants,
        timeline: hand.timeline,
        fairness_hash: hand.fairness_hash,
        fairness_runout: hand.fairness_runout,
        fairness_salt: Some(hand.fairness_salt),
        seed_proof: None,
    };

    state.phase = TablePhase::BetweenHands;
    state.last_hand = Some(LastHandContext {
        record: record.clone(),
        deck: hand.deck,
        ended_early_no_showdown,
        rabbit_hunt_cards: None,
    });

    events.push(EngineEvent::HandCompleted(record));

    if state.config.tournament_mode {
        emit_tournament_eliminations(state, hand_id_u64, pot_winners, events);
    }

    // Flush leaving seats, pending topups, pending rule updates, and pending blind updates immediately at hand end.
    flush_between_hands(state, now_ms, events);
}

fn emit_tournament_eliminations(
    state: &mut TableState,
    hand_id: u64,
    pot_winners: &[PotWinners],
    events: &mut Vec<EngineEvent>,
) {
    let mut busted: Vec<(u8, UserId, u64)> = Vec::new();
    for (idx, slot) in state.seats.iter().enumerate() {
        if let Some(s) = slot.as_ref() {
            if s.in_hand && s.stack == 0 && s.pending_topup == 0 {
                let starting_stack = state
                    .hand_starting_stacks
                    .get(&s.player_id)
                    .copied()
                    .unwrap_or(s.hand_starting_stack);
                busted.push((idx as u8, s.player_id, starting_stack));
            }
        }
    }
    if busted.is_empty() {
        return;
    }

    // TDA tie-break ordering: ascending starting_stack (smallest starting stack is eliminated
    // first -> lower elim_seq; largest starting stack finishes higher -> higher elim_seq;
    // deterministic secondary tie-break by seat index ascending).
    busted.sort_by(|a, b| a.2.cmp(&b.2).then_with(|| a.0.cmp(&b.0)));

    for (seat_idx, player_id, starting_stack) in busted {
        let mut eliminated_by: Vec<UserId> = Vec::new();
        for (eligible_seats, winners) in pot_winners {
            if eligible_seats.contains(&seat_idx) {
                for &winner_id in winners {
                    if winner_id != player_id {
                        eliminated_by.push(winner_id);
                    }
                }
            }
        }
        if eliminated_by.is_empty() {
            for (_, winners) in pot_winners {
                for &winner_id in winners {
                    if winner_id != player_id {
                        eliminated_by.push(winner_id);
                    }
                }
            }
        }
        eliminated_by.sort_unstable();
        eliminated_by.dedup();

        if let Some(removed) = state.seats[seat_idx as usize].take() {
            let cashout = removed.stack.saturating_add(removed.pending_topup);
            state.total_out = state.total_out.saturating_add(cashout);
            let session_net = i64::try_from(
                u128::from(cashout)
                    .saturating_add(u128::from(removed.session_chips_out_offset))
                    as i128
                    - i128::from(removed.session_chips_in),
            )
            .unwrap_or(if cashout >= removed.session_chips_in {
                i64::MAX
            } else {
                i64::MIN
            });
            let entry = state.table_player_net.entry(player_id).or_insert(0);
            *entry = entry.saturating_add(session_net);
        }

        events.push(EngineEvent::PlayerEliminated {
            player_id,
            seat: seat_idx,
            eliminated_by,
            starting_stack,
            hand_id,
        });
    }
}

fn show_cards(
    state: &mut TableState,
    player_id: UserId,
    mask: ShowMask,
    events: &mut Vec<EngineEvent>,
) -> Result<(), EngineError> {
    if state.hand.is_some() {
        return Err(EngineError::ShowCardsUnavailable);
    }
    let last = state
        .last_hand
        .as_mut()
        .ok_or(EngineError::ShowCardsUnavailable)?;
    let part = last
        .record
        .participants
        .iter_mut()
        .find(|p| p.player_id == player_id)
        .ok_or(EngineError::ShowCardsUnavailable)?;

    let bits = mask.to_bits(part.dealt_hole_cards.len());
    // Cards already shown at showdown or previously cannot be un-shown; ShowMask::None leaves as-is.
    part.revealed_mask |= bits;
    let final_mask = part.revealed_mask;
    let seat_idx = part.seat;

    if let Some(s) = state.seats[seat_idx as usize].as_mut() {
        if s.player_id == player_id && s.in_hand {
            s.revealed_mask = final_mask;
        }
    }

    let revealed_cards: Vec<Option<Card>> = part
        .dealt_hole_cards
        .iter()
        .enumerate()
        .map(|(i, &c)| {
            if (final_mask & (1u8 << i)) != 0 {
                Some(c)
            } else {
                None
            }
        })
        .collect();

    events.push(EngineEvent::CardsShown {
        player_id,
        seat: seat_idx,
        mask: final_mask,
        revealed_cards,
    });
    Ok(())
}

fn request_rabbit_hunt(
    state: &mut TableState,
    player_id: UserId,
    events: &mut Vec<EngineEvent>,
) -> Result<(), EngineError> {
    if !state.config.allow_rabbit_hunt {
        return Err(EngineError::RabbitHuntUnavailable(
            "rabbit hunt disabled on table",
        ));
    }
    if state.hand.is_some() {
        return Err(EngineError::RabbitHuntUnavailable("hand still in progress"));
    }
    let is_seated_or_participant = find_player_seat(state, player_id).is_some()
        || state
            .last_hand
            .as_ref()
            .is_some_and(|l| l.record.participants.iter().any(|p| p.player_id == player_id));
    if !is_seated_or_participant {
        return Err(EngineError::PlayerNotSeated(player_id));
    }

    let last = state
        .last_hand
        .as_mut()
        .ok_or(EngineError::RabbitHuntUnavailable("no completed hand"))?;
    if !last.ended_early_no_showdown {
        return Err(EngineError::RabbitHuntUnavailable(
            "hand reached river or showdown",
        ));
    }
    if last.rabbit_hunt_cards.is_some() {
        return Err(EngineError::RabbitHuntUnavailable(
            "rabbit hunt already revealed",
        ));
    }

    let board_len = last.record.board_a.len();
    let count = match board_len {
        0 => 5, // Preflop ended -> reveal Flop, Turn, and River
        3 => 2, // Flop ended -> reveal Turn and River
        4 => 1, // Turn ended -> reveal River
        _ => {
            return Err(EngineError::RabbitHuntUnavailable(
                "board already complete",
            ))
        }
    };

    let mut cards = Vec::with_capacity(count);
    for _ in 0..count {
        if let Some(c) = last.deck.deal_one() {
            cards.push(c);
        }
    }
    last.rabbit_hunt_cards = Some(cards.clone());
    last.record.timeline.push(HandTimelineEntry {
        street: Street::River,
        kind: TimelineEventKind::RabbitHuntPeek {
            cards: cards.clone(),
            not_dealt: true,
        },
    });

    events.push(EngineEvent::RabbitHuntRevealed {
        cards,
        not_dealt: true,
    });
    Ok(())
}

fn set_connection_state(
    state: &mut TableState,
    player_id: UserId,
    connected: bool,
    now_ms: u64,
    events: &mut Vec<EngineEvent>,
) -> Result<(), EngineError> {
    let seat_idx =
        find_player_seat(state, player_id).ok_or(EngineError::PlayerNotSeated(player_id))?;
    {
        let seat = state.seats[seat_idx as usize]
            .as_mut()
            .ok_or(EngineError::SeatEmpty(seat_idx))?;

        if seat.connected == connected {
            return Ok(());
        }
        seat.connected = connected;
        if connected {
            seat.offline_hands_missed = 0;
            seat.disconnected_since_ms = None;
        } else {
            seat.disconnected_since_ms = Some(now_ms);
        }
    }

    if state.phase == TablePhase::Betting {
        let is_acting_seat = state
            .hand
            .as_ref()
            .is_some_and(|h| h.acting_seat == Some(seat_idx));
        if is_acting_seat {
            if !connected {
                // On clocked tables, never pause the normal action clock on disconnect;
                // grace activates only after the normal action clock expires while still offline.
                let enter_unclocked_grace = state.config.action_clock_ms.is_none()
                    && state.hand.as_ref().is_some_and(|h| {
                        h.timers.action_deadline_ms.is_none()
                            && h.timers.saved_action_remaining_ms.is_none()
                            && h.timers.grace_deadline_ms.is_none()
                            && h.timers.saved_grace_remaining_ms.is_none()
                            && !h.timers.grace_used_this_turn
                    });
                if enter_unclocked_grace {
                    if let Some(grace_ms) = try_consume_disconnect_grace(state, player_id, now_ms) {
                        if let Some(hand) = state.hand.as_mut() {
                            hand.timers.grace_used_this_turn = true;
                            hand.grace_remaining_by_seat.insert(seat_idx, grace_ms);
                            if state.paused {
                                hand.timers.saved_grace_remaining_ms = Some(grace_ms);
                                hand.timers.grace_started_at_ms = None;
                            } else {
                                let grace_dl = now_ms.saturating_add(grace_ms);
                                hand.timers.grace_deadline_ms = Some(grace_dl);
                                hand.timers.grace_started_at_ms = Some(now_ms);
                                events.push(EngineEvent::DisconnectGraceStarted {
                                    seat: seat_idx,
                                    player_id,
                                    deadline_ms: grace_dl,
                                });
                            }
                        }
                    }
                }
            } else if let Some(hand) = state.hand.as_mut() {
                // Cancel active/saved grace timer on reconnect and grant a bounded decision window
                // on clocked tables without ever extending past remaining grace time.
                let had_active = hand.timers.grace_deadline_ms.take();
                let had_saved = hand.timers.saved_grace_remaining_ms.take();
                let _started_at = hand.timers.grace_started_at_ms.take();
                if had_active.is_some() || had_saved.is_some() {
                    let rem_grace = had_active
                        .map(|dl| dl.saturating_sub(now_ms))
                        .or(had_saved)
                        .unwrap_or(0);
                    hand.grace_remaining_by_seat.insert(seat_idx, rem_grace);
                    hand.last_grace_ended_at_by_seat.insert(seat_idx, now_ms);
                    events.push(EngineEvent::DisconnectGraceCancelled {
                        seat: seat_idx,
                        player_id,
                    });
                    if let Some(clock_ms) = state.config.action_clock_ms {
                        let resume_ms = rem_grace.min(clock_ms.min(RECONNECT_ACTION_WINDOW_MS));
                        if state.paused {
                            hand.timers.saved_action_remaining_ms = Some(resume_ms);
                        } else {
                            hand.timers.action_deadline_ms = Some(now_ms.saturating_add(resume_ms));
                        }
                    }
                }
            }
        }
    }

    Ok(())
}

fn pause_table(
    state: &mut TableState,
    reason: String,
    now_ms: u64,
    events: &mut Vec<EngineEvent>,
) {
    if state.paused {
        return;
    }
    state.paused = true;
    state.pause_reason = Some(reason.clone());
    state.paused_at_ms = Some(now_ms);

    if let Some(hand) = state.hand.as_mut() {
        if let Some(dl) = hand.timers.action_deadline_ms.take() {
            hand.timers.saved_action_remaining_ms = Some(dl.saturating_sub(now_ms));
            hand.timers.timebank_started_at_ms = None;
            hand.timers.saved_regular_before_timebank_ms = None;
        }
        if let Some(dl) = hand.timers.grace_deadline_ms.take() {
            let rem = dl.saturating_sub(now_ms);
            hand.timers.saved_grace_remaining_ms = Some(rem);
            hand.timers.grace_started_at_ms = None;
            if let Some(seat_idx) = hand.acting_seat {
                hand.grace_remaining_by_seat.insert(seat_idx, rem);
            }
        }
        if let Some(rit) = hand.rit_offer.as_mut() {
            rit.paused_remaining_ms = Some(rit.deadline_ms.saturating_sub(now_ms));
        }
    }

    events.push(EngineEvent::TablePaused { reason });
}

fn resume_table(state: &mut TableState, now_ms: u64, events: &mut Vec<EngineEvent>) {
    if !state.paused {
        return;
    }
    state.paused = false;
    state.pause_reason = None;
    if let Some(paused_at) = state.paused_at_ms.take() {
        for s in state.seats.iter_mut().flatten() {
            if let Some(ts) = s.disconnected_since_ms.as_mut() {
                let effective_start = paused_at.max(*ts);
                *ts = ts.saturating_add(now_ms.saturating_sub(effective_start));
            }
            if let Some(ts) = s.sitting_out_since_ms.as_mut() {
                let effective_start = paused_at.max(*ts);
                *ts = ts.saturating_add(now_ms.saturating_sub(effective_start));
            }
        }
    }

    if let Some(hand) = state.hand.as_mut() {
        if let Some(rem) = hand.timers.saved_grace_remaining_ms.take() {
            hand.timers.grace_deadline_ms = Some(now_ms.saturating_add(rem));
            hand.timers.grace_started_at_ms = Some(now_ms);
        } else if let Some(rem) = hand.timers.saved_action_remaining_ms.take() {
            hand.timers.action_deadline_ms = Some(now_ms.saturating_add(rem));
            if hand.timers.using_timebank {
                hand.timers.timebank_started_at_ms = Some(now_ms);
            }
        }
        if let Some(rit) = hand.rit_offer.as_mut() {
            if let Some(rem) = rit.paused_remaining_ms.take() {
                rit.deadline_ms = now_ms.saturating_add(rem);
            }
        }
    } else {
        // Clean felt on resume of an inactive table (preserve mid-hand pause/resume above).
        clear_finished_hand_felt(state);
    }

    events.push(EngineEvent::TableResumed);

    if state.phase == TablePhase::Betting {
        let kicked_actor = state.hand.as_ref().and_then(|h| {
            let seat_idx = h.acting_seat?;
            let s = state.seats[seat_idx as usize].as_ref()?;
            if s.leaving_after_hand && s.sitting_out && !s.folded && !s.all_in {
                Some((s.player_id, h.turn_token))
            } else {
                None
            }
        });
        if let Some((pid, tok)) = kicked_actor {
            let _ = player_action(state, pid, tok, BetAction::Fold, now_ms, true, events);
        }
    } else if state.phase == TablePhase::AwaitingRitConsent {
        let kicked_rit: Vec<UserId> = state
            .hand
            .as_ref()
            .and_then(|h| h.rit_offer.as_ref())
            .map(|r| {
                r.responses
                    .iter()
                    .filter(|(_, resp)| resp.is_none())
                    .filter_map(|(seat_idx, _)| {
                        state.seats[*seat_idx as usize]
                            .as_ref()
                            .filter(|s| s.leaving_after_hand && s.sitting_out)
                            .map(|s| s.player_id)
                    })
                    .collect()
            })
            .unwrap_or_default();
        for pid in kicked_rit {
            if state.phase != TablePhase::AwaitingRitConsent {
                break;
            }
            let _ = respond_rit(state, pid, false, now_ms, events);
        }
    }
}

fn update_rules(
    state: &mut TableState,
    next_config: TableConfig,
    events: &mut Vec<EngineEvent>,
) -> Result<(), EngineError> {
    next_config.validate()?;
    // Ensure shrinking max_seats wouldn't truncate occupied seats.
    let highest_occupied = state
        .seats
        .iter()
        .enumerate()
        .filter_map(|(i, s)| s.as_ref().map(|_| i as u8))
        .max();
    if let Some(max_occ) = highest_occupied {
        if next_config.max_seats <= max_occ {
            return Err(EngineError::InvalidConfig(
                "cannot shrink max_seats below occupied seat index",
            ));
        }
    }

    if state.hand.is_some() {
        state.pending_config = Some(next_config);
    } else {
        apply_new_config(state, next_config, events);
    }
    Ok(())
}

fn tick(state: &mut TableState, now_ms: u64, events: &mut Vec<EngineEvent>) -> Result<(), EngineError> {
    expire_waitlist_offers(state, now_ms, events);

    if state.paused {
        return Ok(());
    }

    if state.phase == TablePhase::AwaitingRitConsent {
        let expired = state
            .hand
            .as_ref()
            .and_then(|h| h.rit_offer.as_ref())
            .is_some_and(|r| now_ms >= r.deadline_ms);
        if expired {
            let contenders = state
                .hand
                .as_mut()
                .and_then(|h| h.rit_offer.take())
                .map(|r| r.contenders)
                .unwrap_or_default();
            if let Some(hand) = state.hand.as_mut() {
                hand.timeline.push(HandTimelineEntry {
                    street: hand.street,
                    kind: TimelineEventKind::RitConsent {
                        accepted: false,
                        contenders,
                    },
                });
            }
            events.push(EngineEvent::RitResolved { accepted: false });
            run_out_and_settle(state, false, now_ms, events);
        }
    } else if state.phase == TablePhase::Betting {
        // Determine if grace timer or action clock/timebank expired.
        let (acting_seat, turn_token, grace_dl, action_dl) = match state.hand.as_ref() {
            Some(h) => (
                h.acting_seat,
                h.turn_token,
                h.timers.grace_deadline_ms,
                h.timers.action_deadline_ms,
            ),
            None => (None, 0, None, None),
        };
        if let Some(seat_idx) = acting_seat {
            if let Some(gdl) = grace_dl {
                if now_ms >= gdl {
                    execute_auto_check_or_fold(state, seat_idx, turn_token, true, now_ms, events)?;
                }
            } else if let Some(adl) = action_dl {
                if now_ms >= adl {
                    let (player_id, acting_connected, grace_used) = match (
                        state.seats[seat_idx as usize].as_ref(),
                        state.hand.as_ref(),
                    ) {
                        (Some(s), Some(h)) => {
                            (s.player_id, s.connected, h.timers.grace_used_this_turn)
                        }
                        _ => {
                            process_offline_sitout_and_standup(state, now_ms, events)?;
                            return Ok(());
                        }
                    };
                    let mut entered_grace = false;
                    if !acting_connected && !grace_used {
                        if let Some(grace_ms) =
                            try_consume_disconnect_grace(state, player_id, now_ms)
                        {
                            if let Some(hand) = state.hand.as_mut() {
                                let grace_dl = now_ms.saturating_add(grace_ms);
                                hand.timers.action_deadline_ms = None;
                                hand.timers.saved_action_remaining_ms = None;
                                hand.timers.using_timebank = false;
                                hand.timers.timebank_started_at_ms = None;
                                hand.timers.saved_regular_before_timebank_ms = None;
                                hand.timers.grace_deadline_ms = Some(grace_dl);
                                hand.timers.grace_started_at_ms = Some(now_ms);
                                hand.timers.grace_used_this_turn = true;
                                hand.grace_remaining_by_seat.insert(seat_idx, grace_ms);
                                events.push(EngineEvent::DisconnectGraceStarted {
                                    seat: seat_idx,
                                    player_id,
                                    deadline_ms: grace_dl,
                                });
                                entered_grace = true;
                            }
                        }
                    }
                    if !entered_grace {
                        execute_auto_check_or_fold(
                            state,
                            seat_idx,
                            turn_token,
                            !acting_connected,
                            now_ms,
                            events,
                        )?;
                    }
                }
            }
        }
    }

    process_offline_sitout_and_standup(state, now_ms, events)?;
    Ok(())
}

fn process_offline_sitout_and_standup(
    state: &mut TableState,
    now_ms: u64,
    events: &mut Vec<EngineEvent>,
) -> Result<(), EngineError> {
    if state.paused {
        return Ok(());
    }

    let acting_seat = if state.phase == TablePhase::Betting {
        state.hand.as_ref().and_then(|h| h.acting_seat)
    } else {
        None
    };

    // 1. Wall-clock offline auto-sit-out (2 min unpaused, skipping the active turn's actor).
    for (idx, slot) in state.seats.iter_mut().enumerate() {
        if acting_seat == Some(idx as u8) {
            continue;
        }
        if let Some(s) = slot.as_mut() {
            if !s.connected
                && !s.sitting_out
                && s.disconnected_since_ms
                    .is_some_and(|since| now_ms.saturating_sub(since) >= OFFLINE_AUTO_SITOUT_MS)
            {
                s.sitting_out = true;
                s.sitting_out_since_ms = s.sitting_out_since_ms.or(Some(now_ms));
                events.push(EngineEvent::SitOutChanged {
                    player_id: s.player_id,
                    seat: idx as u8,
                    sitting_out: true,
                });
            }
        }
    }

    // 2. Cash-only auto-stand-up after 15 min sitting out when not in an active hand.
    if !state.config.tournament_mode {
        let has_active_hand = state.hand.is_some();
        let to_stand_up: Vec<UserId> = state
            .seats
            .iter()
            .flatten()
            .filter(|s| {
                s.sitting_out
                    && !(has_active_hand && s.in_hand)
                    && s.sitting_out_since_ms
                        .is_some_and(|since| now_ms.saturating_sub(since) >= CASH_SITOUT_AUTO_STANDUP_MS)
            })
            .map(|s| s.player_id)
            .collect();
        for pid in to_stand_up {
            stand_up(state, pid, now_ms, events)?;
        }
    }

    Ok(())
}

fn clear_seat_hand_state(s: &mut SeatState) {
    s.in_hand = false;
    s.folded = false;
    s.all_in = false;
    s.street_bet = 0;
    s.total_committed = 0;
    s.hole_cards.clear();
    s.revealed_mask = 0;
    s.pre_action = None;
}

fn clear_finished_hand_felt(state: &mut TableState) {
    state.last_hand = None;
    state.hand_starting_stacks.clear();
    state.phase = TablePhase::WaitingForHand;
    for s in state.seats.iter_mut().flatten() {
        clear_seat_hand_state(s);
    }
}

fn execute_auto_check_or_fold(
    state: &mut TableState,
    seat_idx: u8,
    turn_token: u64,
    is_disconnect_grace: bool,
    now_ms: u64,
    events: &mut Vec<EngineEvent>,
) -> Result<(), EngineError> {
    let (player_id, can_check) = {
        let hand = state.hand.as_ref().ok_or(EngineError::NoActiveHand)?;
        let s = state.seats[seat_idx as usize]
            .as_ref()
            .ok_or(EngineError::SeatEmpty(seat_idx))?;
        (s.player_id, s.street_bet == hand.current_bet)
    };
    let act = if can_check {
        BetAction::Check
    } else {
        BetAction::Fold
    };
    player_action(state, player_id, turn_token, act, now_ms, true, events)?;
    if let Some(s) = state.seats[seat_idx as usize].as_mut() {
        if is_disconnect_grace {
            s.consecutive_timeouts = CONSECUTIVE_TIMEOUTS_FOR_SITOUT;
            if !s.sitting_out {
                s.sitting_out = true;
                s.sitting_out_since_ms = s.sitting_out_since_ms.or(Some(now_ms));
                events.push(EngineEvent::SitOutChanged {
                    player_id: s.player_id,
                    seat: seat_idx,
                    sitting_out: true,
                });
            }
        } else {
            s.consecutive_timeouts = s.consecutive_timeouts.saturating_add(1);
            if s.consecutive_timeouts >= CONSECUTIVE_TIMEOUTS_FOR_SITOUT && !s.sitting_out {
                s.sitting_out = true;
                s.sitting_out_since_ms = s.sitting_out_since_ms.or(Some(now_ms));
                events.push(EngineEvent::SitOutChanged {
                    player_id: s.player_id,
                    seat: seat_idx,
                    sitting_out: true,
                });
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod rathole_tests {
    use super::*;
    use crate::types::{GrantId, TableId, DEFAULT_RATHOLE_COOLDOWN_MS};

    fn test_config() -> TableConfig {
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
            allow_run_it_twice: false,
            bomb_pot_rule: None,
            allow_rabbit_hunt: false,
            require_buyin_approval: false,
            club_pool_bps: 0,
            club_pool_cap_chips: 0,
            club_pool_no_flop_no_drop: true,
            tournament_mode: false,
        }
    }

    #[test]
    fn rathole_blocks_winning_player_smaller_rebuy_and_allows_losing_or_breakeven() {
        let mut state = TableState::new(TableId(1), None, test_config()).expect("table");
        assert_eq!(state.rathole_cooldown_ms, 60 * 60 * 1_000);
        let p1 = UserId(10);
        let p2 = UserId(11);
        apply(
            &mut state,
            EngineCommand::SeatPlayer {
                player_id: p1,
                display_name: "Alice".into(),
                seat: 0,
                buyin: 2_000,
                now_ms: 1_000,
            },
        )
        .expect("seat p1");
        apply(
            &mut state,
            EngineCommand::SeatPlayer {
                player_id: p2,
                display_name: "Bob".into(),
                seat: 1,
                buyin: 1_500,
                now_ms: 1_001,
            },
        )
        .expect("seat p2");
        apply(
            &mut state,
            EngineCommand::StartHand {
                rng_seed: [3u8; 32],
                force_bomb_pot: false,
                now_ms: 2_000,
            },
        )
        .expect("start hand");
        let acting_seat = state.hand.as_ref().unwrap().acting_seat.unwrap();
        let loser_uid = state.seats[acting_seat as usize].as_ref().unwrap().player_id;
        let winner_uid = if loser_uid == p1 { p2 } else { p1 };
        let winner_seat = if winner_uid == p1 { 0 } else { 1 };
        let turn_token = state.hand.as_ref().unwrap().turn_token;
        apply(
            &mut state,
            EngineCommand::PlayerAction {
                player_id: loser_uid,
                turn_token,
                action: BetAction::Fold,
                now_ms: 2_500,
            },
        )
        .expect("fold");

        let winner_stack = state.seats[winner_seat].as_ref().unwrap().stack;
        apply(
            &mut state,
            EngineCommand::StandUp {
                player_id: loser_uid,
                now_ms: 10_000,
            },
        )
        .expect("loser stand");
        apply(
            &mut state,
            EngineCommand::StandUp {
                player_id: winner_uid,
                now_ms: 10_000,
            },
        )
        .expect("winner stand");

        // Losing player has NO rathole cooldown even though exiting stack > min_buyin.
        assert!(!state.rathole_records.contains_key(&loser_uid));
        apply(
            &mut state,
            EngineCommand::SeatPlayer {
                player_id: loser_uid,
                display_name: "Loser".into(),
                seat: 1,
                buyin: 400,
                now_ms: 11_000,
            },
        )
        .expect("losing player can rebuy for min_buyin immediately");

        // Winning player trying to sit back with less than exiting stack within 60m is rejected.
        let err = apply(
            &mut state,
            EngineCommand::SeatPlayer {
                player_id: winner_uid,
                display_name: "Winner".into(),
                seat: 0,
                buyin: winner_stack - 10,
                now_ms: 10_000 + 5 * 60 * 1_000,
            },
        )
        .expect_err("must reject winning player rathole");
        assert!(matches!(
            err,
            EngineError::RatholeCooldown {
                required_min_buyin,
                ..
            } if required_min_buyin == winner_stack
        ));

        // Sitting back with full exiting stack succeeds (even if > max_buyin) and clears cooldown.
        apply(
            &mut state,
            EngineCommand::SeatPlayer {
                player_id: winner_uid,
                display_name: "Winner".into(),
                seat: 0,
                buyin: winner_stack,
                now_ms: 10_000 + 6 * 60 * 1_000,
            },
        )
        .expect("full stack rebuy succeeds");
        assert!(!state.rathole_records.contains_key(&winner_uid));
    }

    #[test]
    fn rathole_expires_after_60_minutes_and_skips_breakeven_exit() {
        let mut state = TableState::new(TableId(2), None, test_config()).expect("table");
        let p1 = UserId(11);
        let p2 = UserId(12);
        apply(
            &mut state,
            EngineCommand::SeatPlayer {
                player_id: p1,
                display_name: "Bob".into(),
                seat: 0,
                buyin: 1_200,
                now_ms: 1_000,
            },
        )
        .expect("seat");
        apply(
            &mut state,
            EngineCommand::StandUp {
                player_id: p1,
                now_ms: 2_000,
            },
        )
        .expect("stand breakeven");
        assert!(!state.rathole_records.contains_key(&p1));

        apply(
            &mut state,
            EngineCommand::SeatPlayer {
                player_id: p1,
                display_name: "Bob".into(),
                seat: 0,
                buyin: 1_200,
                now_ms: 3_000,
            },
        )
        .expect("re-seat p1");
        apply(
            &mut state,
            EngineCommand::SeatPlayer {
                player_id: p2,
                display_name: "Carol".into(),
                seat: 1,
                buyin: 1_200,
                now_ms: 3_001,
            },
        )
        .expect("seat p2");
        apply(
            &mut state,
            EngineCommand::StartHand {
                rng_seed: [4u8; 32],
                force_bomb_pot: false,
                now_ms: 4_000,
            },
        )
        .expect("start hand");
        let acting_seat = state.hand.as_ref().unwrap().acting_seat.unwrap();
        let loser_uid = state.seats[acting_seat as usize].as_ref().unwrap().player_id;
        let winner_uid = if loser_uid == p1 { p2 } else { p1 };
        let turn_token = state.hand.as_ref().unwrap().turn_token;
        apply(
            &mut state,
            EngineCommand::PlayerAction {
                player_id: loser_uid,
                turn_token,
                action: BetAction::Fold,
                now_ms: 4_500,
            },
        )
        .expect("fold");
        apply(
            &mut state,
            EngineCommand::StandUp {
                player_id: winner_uid,
                now_ms: 10_000,
            },
        )
        .expect("winner stand");
        assert!(state.rathole_records.contains_key(&winner_uid));

        apply(
            &mut state,
            EngineCommand::SeatPlayer {
                player_id: winner_uid,
                display_name: "Winner".into(),
                seat: 2,
                buyin: 400,
                now_ms: 10_000 + DEFAULT_RATHOLE_COOLDOWN_MS,
            },
        )
        .expect("rebuy after cooldown");
        assert!(!state.rathole_records.contains_key(&winner_uid));
    }

    #[test]
    fn ledger_session_conservation_across_topups_adjustments_and_standup() {
        let mut state = TableState::new(TableId(3), None, test_config()).expect("table");
        let p1 = UserId(21);
        let p2 = UserId(22);

        apply(
            &mut state,
            EngineCommand::SeatPlayer {
                player_id: p1,
                display_name: "Alice".into(),
                seat: 0,
                buyin: 1_000,
                now_ms: 1_000,
            },
        )
        .expect("seat p1");
        apply(
            &mut state,
            EngineCommand::SeatPlayer {
                player_id: p2,
                display_name: "Bob".into(),
                seat: 1,
                buyin: 1_000,
                now_ms: 1_001,
            },
        )
        .expect("seat p2");

        // Deal a hand and let acting player fold so chips transfer between seats.
        apply(
            &mut state,
            EngineCommand::StartHand {
                rng_seed: [7u8; 32],
                force_bomb_pot: false,
                now_ms: 2_000,
            },
        )
        .expect("start hand");

        // Queue a mid-hand pending_topup for p1.
        apply(
            &mut state,
            EngineCommand::ApplyStackGrant {
                player_id: p1,
                amount: 500,
                grant_id: GrantId(1),
                source: StackGrantSource::External,
                now_ms: 2_100,
            },
        )
        .expect("pending topup");

        // Fold the acting seat to finish the hand.
        let acting_seat = state.hand.as_ref().unwrap().acting_seat.unwrap();
        let acting_uid = state.seats[acting_seat as usize].as_ref().unwrap().player_id;
        let turn_token = state.hand.as_ref().unwrap().turn_token;
        apply(
            &mut state,
            EngineCommand::PlayerAction {
                player_id: acting_uid,
                turn_token,
                action: BetAction::Fold,
                now_ms: 2_500,
            },
        )
        .expect("fold");
        assert!(state.hand.is_none());

        // Apply a positive floor adjustment to p1 (+300) and a negative adjustment to p2 (-200).
        apply(
            &mut state,
            EngineCommand::AdjustStack {
                seat: 0,
                delta: 300,
                reason: "host credit".into(),
                now_ms: 2_600,
            },
        )
        .expect("adjust +300");
        apply(
            &mut state,
            EngineCommand::AdjustStack {
                seat: 1,
                delta: -200,
                reason: "host debit".into(),
                now_ms: 2_700,
            },
        )
        .expect("adjust -200");

        // p2 stands up; collect closed session from PlayerStoodUp.
        let evs = apply(
            &mut state,
            EngineCommand::StandUp {
                player_id: p2,
                now_ms: 3_000,
            },
        )
        .expect("p2 stand");
        let (p2_in, p2_out, p2_hands) = evs
            .iter()
            .find_map(|e| match e {
                EngineEvent::PlayerStoodUp {
                    player_id,
                    cashout,
                    session_chips_in,
                    session_chips_out_offset,
                    hands_played,
                    ..
                } if *player_id == p2 => {
                    Some((*session_chips_in, *cashout + *session_chips_out_offset, *hands_played))
                }
                _ => None,
            })
            .expect("PlayerStoodUp for p2");

        let p1_seat = state.seats[0].as_ref().expect("p1 seated");
        let total_buy_in = p1_seat.session_chips_in + p2_in;
        let total_out = p1_seat.ledger_chips_out() + p2_out;

        assert_eq!(p1_seat.session_hands_played, 1);
        assert_eq!(p2_hands, 1);
        assert_eq!(p1_seat.session_chips_in, 1_800);
        assert_eq!(p2_in, 1_000);
        assert_eq!(total_buy_in, total_out, "Total Buy-In must equal Total Out");
        assert!(state.is_chip_conserved());
    }
}

#[cfg(test)]
mod tournament_tests {
    use super::*;
    use crate::types::{GrantId, PendingBlinds, TableId};

    fn tourney_config(variant: Variant) -> TableConfig {
        TableConfig {
            variant,
            max_seats: 9,
            small_blind: 25,
            big_blind: 50,
            ante: 50,
            big_blind_ante: true,
            min_buyin: 100,
            max_buyin: 100_000,
            action_clock_ms: Some(15_000),
            timebank_initial_ms: 0,
            timebank_max_chips: 0,
            timebank_replenish_hands: 0,
            disconnect_grace_ms: 10_000,
            allow_utg_straddle: true,
            allow_mississippi_straddle: true,
            allow_run_it_twice: true,
            bomb_pot_rule: None,
            allow_rabbit_hunt: false,
            require_buyin_approval: false,
            club_pool_bps: 0,
            club_pool_cap_chips: 0,
            club_pool_no_flop_no_drop: true,
            tournament_mode: true,
        }
    }

    fn seat(state: &mut TableState, uid: u64, seat_idx: u8, stack: u64) {
        apply(
            state,
            EngineCommand::SeatPlayer {
                player_id: UserId(uid),
                display_name: format!("P{uid}"),
                seat: seat_idx,
                buyin: stack,
                now_ms: 1_000,
            },
        )
        .expect("seat player");
    }

    #[test]
    fn tournament_mode_valid_for_all_variants() {
        for variant in [Variant::Nlh, Variant::Plo4, Variant::Plo5, Variant::Roe] {
            let cfg = tourney_config(variant);
            assert!(cfg.validate().is_ok());
            let state = TableState::new(TableId(10), None, cfg).expect("valid tourney table");
            assert!(state.config.tournament_mode);
        }
    }

    #[test]
    fn tournament_staged_blind_escalation() {
        let mut state =
            TableState::new(TableId(1), None, tourney_config(Variant::Nlh)).expect("table");
        seat(&mut state, 1, 0, 5_000);
        seat(&mut state, 2, 1, 5_000);

        // Validation guards.
        assert!(matches!(
            apply(
                &mut state,
                EngineCommand::UpdateBlinds {
                    small_blind: 50,
                    big_blind: 0,
                    ante: 0,
                    big_blind_ante: false,
                    now_ms: 1_100,
                },
            ),
            Err(EngineError::InvalidConfig(_))
        ));
        assert!(matches!(
            apply(
                &mut state,
                EngineCommand::UpdateBlinds {
                    small_blind: 200,
                    big_blind: 100,
                    ante: 0,
                    big_blind_ante: false,
                    now_ms: 1_100,
                },
            ),
            Err(EngineError::InvalidConfig(_))
        ));

        // Between hands: applies immediately and emits RulesUpdated.
        let evs = apply(
            &mut state,
            EngineCommand::UpdateBlinds {
                small_blind: 50,
                big_blind: 100,
                ante: 100,
                big_blind_ante: true,
                now_ms: 1_200,
            },
        )
        .expect("update blinds between hands");
        assert_eq!(state.config.small_blind, 50);
        assert_eq!(state.config.big_blind, 100);
        assert_eq!(state.config.ante, 100);
        assert!(state.config.big_blind_ante);
        assert_eq!(state.pending_blinds, None);
        assert!(evs
            .iter()
            .any(|e| matches!(e, EngineEvent::RulesUpdated { config } if config.big_blind == 100)));

        // Mid-hand: staged in pending_blinds until hand completes.
        apply(
            &mut state,
            EngineCommand::StartHand {
                rng_seed: [1u8; 32],
                force_bomb_pot: false,
                now_ms: 2_000,
            },
        )
        .expect("start hand");
        let staged_evs = apply(
            &mut state,
            EngineCommand::UpdateBlinds {
                small_blind: 100,
                big_blind: 200,
                ante: 200,
                big_blind_ante: true,
                now_ms: 2_100,
            },
        )
        .expect("stage blinds mid-hand");
        assert!(staged_evs.is_empty());
        assert_eq!(state.config.big_blind, 100);
        assert_eq!(
            state.pending_blinds,
            Some(PendingBlinds {
                small_blind: 100,
                big_blind: 200,
                ante: 200,
                big_blind_ante: true,
            })
        );

        // Completing the hand flushes pending_blinds and emits RulesUpdated.
        let h = state.hand.as_ref().unwrap();
        let actor = h.acting_seat.unwrap();
        let pid = state.seats[actor as usize].as_ref().unwrap().player_id;
        let tok = h.turn_token;
        let end_evs = apply(
            &mut state,
            EngineCommand::PlayerAction {
                player_id: pid,
                turn_token: tok,
                action: BetAction::Fold,
                now_ms: 2_200,
            },
        )
        .expect("fold");
        assert_eq!(state.pending_blinds, None);
        assert_eq!(state.config.small_blind, 100);
        assert_eq!(state.config.big_blind, 200);
        assert_eq!(state.config.ante, 200);
        assert!(end_evs
            .iter()
            .any(|e| matches!(e, EngineEvent::RulesUpdated { config } if config.big_blind == 200)));
    }

    #[test]
    fn tournament_pause_after_hand_blocks_start_until_cleared() {
        let mut state =
            TableState::new(TableId(2), None, tourney_config(Variant::Nlh)).expect("table");
        seat(&mut state, 1, 0, 5_000);
        seat(&mut state, 2, 1, 5_000);

        apply(
            &mut state,
            EngineCommand::StartHand {
                rng_seed: [2u8; 32],
                force_bomb_pot: false,
                now_ms: 2_000,
            },
        )
        .expect("start hand 1");
        apply(
            &mut state,
            EngineCommand::SetPauseAfterHand {
                paused: true,
                now_ms: 2_050,
            },
        )
        .expect("pause after hand");
        assert!(state.pause_after_hand);

        // Current hand still finishes normally.
        let h = state.hand.as_ref().unwrap();
        let actor = h.acting_seat.unwrap();
        let pid = state.seats[actor as usize].as_ref().unwrap().player_id;
        let tok = h.turn_token;
        apply(
            &mut state,
            EngineCommand::PlayerAction {
                player_id: pid,
                turn_token: tok,
                action: BetAction::Fold,
                now_ms: 2_100,
            },
        )
        .expect("finish hand 1");

        // Next hand is blocked while pause_after_hand == true.
        assert!(matches!(
            apply(
                &mut state,
                EngineCommand::StartHand {
                    rng_seed: [3u8; 32],
                    force_bomb_pot: false,
                    now_ms: 2_200,
                },
            ),
            Err(EngineError::TablePaused)
        ));

        // Clearing pause_after_hand unblocks StartHand.
        apply(
            &mut state,
            EngineCommand::SetPauseAfterHand {
                paused: false,
                now_ms: 2_300,
            },
        )
        .expect("clear pause after hand");
        assert!(!state.pause_after_hand);
        apply(
            &mut state,
            EngineCommand::StartHand {
                rng_seed: [4u8; 32],
                force_bomb_pot: false,
                now_ms: 2_400,
            },
        )
        .expect("start hand 2");
        assert!(state.hand.is_some());
    }

    #[test]
    fn tournament_sitting_out_posts_blinds_and_auto_checks_or_folds_on_timeout() {
        let mut state =
            TableState::new(TableId(3), None, tourney_config(Variant::Nlh)).expect("table");
        seat(&mut state, 1, 0, 5_000);
        seat(&mut state, 2, 1, 5_000);
        seat(&mut state, 3, 2, 5_000);

        // Sit out player 3 (BB) before hand starts.
        apply(
            &mut state,
            EngineCommand::SetSitOut {
                player_id: UserId(3),
                sitting_out: true,
                now_ms: 1_500,
            },
        )
        .expect("sit out p3");

        let start_evs = apply(
            &mut state,
            EngineCommand::StartHand {
                rng_seed: [5u8; 32],
                force_bomb_pot: false,
                now_ms: 2_000,
            },
        )
        .expect("start hand with sitting out seat");

        // All 3 seats are dealt in; dealer=0, SB=1, BB=2 (UserId(3)).
        let bb_posted = start_evs.iter().any(|e| {
            matches!(
                e,
                EngineEvent::ForcedBetPosted {
                    player_id: UserId(3),
                    kind: "bb",
                    amount: 50,
                    ..
                }
            )
        });
        let bba_posted = start_evs.iter().any(|e| {
            matches!(
                e,
                EngineEvent::ForcedBetPosted {
                    player_id: UserId(3),
                    kind: "bba",
                    amount: 50,
                    ..
                }
            )
        });
        assert!(bb_posted, "sitting-out BB must still post BB");
        assert!(bba_posted, "sitting-out BB must still post BBA");

        // UTG/BTN (UserId(1)) calls, SB (UserId(2)) calls -> sitting-out BB (UserId(3)) immediately auto-checks!
        let mut last_evs = Vec::new();
        for (expected_pid, action, t) in [
            (UserId(1), BetAction::Call, 2_100),
            (UserId(2), BetAction::Call, 2_200),
        ] {
            let h = state.hand.as_ref().unwrap();
            let seat_idx = h.acting_seat.unwrap();
            assert_eq!(state.seats[seat_idx as usize].as_ref().unwrap().player_id, expected_pid);
            let tok = h.turn_token;
            last_evs = apply(
                &mut state,
                EngineCommand::PlayerAction {
                    player_id: expected_pid,
                    turn_token: tok,
                    action,
                    now_ms: t,
                },
            )
            .expect("call");
        }
        assert!(last_evs.iter().any(|e| matches!(
            e,
            EngineEvent::ActionApplied {
                player_id: UserId(3),
                action: BetAction::Check,
                is_auto: true,
                ..
            }
        )));
        assert_eq!(state.hand.as_ref().unwrap().street, Street::Flop);

        // On Flop, first postflop actor is SB (UserId(2)). Seat 1 bets 100 -> sitting-out BB (UserId(3)) immediately auto-folds!
        let h_flop = state.hand.as_ref().unwrap();
        let sb_seat = h_flop.acting_seat.unwrap();
        let sb_pid = state.seats[sb_seat as usize].as_ref().unwrap().player_id;
        let sb_tok = h_flop.turn_token;
        let fold_evs = apply(
            &mut state,
            EngineCommand::PlayerAction {
                player_id: sb_pid,
                turn_token: sb_tok,
                action: BetAction::Bet(100),
                now_ms: 2_300,
            },
        )
        .expect("sb bet");
        assert!(fold_evs.iter().any(|e| matches!(
            e,
            EngineEvent::ActionApplied {
                player_id: UserId(3),
                action: BetAction::Fold,
                is_auto: true,
                ..
            }
        )));
        assert!(state.is_chip_conserved());
    }

    #[test]
    fn tournament_rejects_standup_straddle_waitlist_rit_and_allows_grants_adjust() {
        let mut state =
            TableState::new(TableId(4), None, tourney_config(Variant::Nlh)).expect("table");
        seat(&mut state, 1, 0, 1_000);
        seat(&mut state, 2, 1, 1_000);
        seat(&mut state, 3, 2, 1_000);

        // StandUp, SetStraddle, JoinWaitlist, ClaimWaitlistSeat rejected.
        assert!(matches!(
            apply(
                &mut state,
                EngineCommand::StandUp {
                    player_id: UserId(1),
                    now_ms: 1_100,
                },
            ),
            Err(EngineError::InvalidAction(_))
        ));
        assert!(matches!(
            apply(
                &mut state,
                EngineCommand::SetStraddle {
                    player_id: UserId(1),
                    enabled: true,
                    now_ms: 1_100,
                },
            ),
            Err(EngineError::InvalidAction(_))
        ));
        assert!(matches!(
            apply(
                &mut state,
                EngineCommand::JoinWaitlist {
                    player_id: UserId(4),
                    display_name: "P4".into(),
                    now_ms: 1_100,
                },
            ),
            Err(EngineError::InvalidAction(_))
        ));
        assert!(matches!(
            apply(
                &mut state,
                EngineCommand::ClaimWaitlistSeat {
                    player_id: UserId(4),
                    seat: 3,
                    buyin: 1_000,
                    now_ms: 1_100,
                },
            ),
            Err(EngineError::InvalidAction(_))
        ));
        assert!(matches!(
            apply(
                &mut state,
                EngineCommand::RespondRunItTwice {
                    player_id: UserId(1),
                    accept: true,
                    now_ms: 1_100,
                },
            ),
            Err(EngineError::InvalidAction(_))
        ));

        // External ApplyStackGrant is rejected in tournament mode (SEC-01);
        // only TournamentInternal grants (and director AdjustStack) remain allowed.
        assert!(matches!(
            apply(
                &mut state,
                EngineCommand::ApplyStackGrant {
                    player_id: UserId(1),
                    amount: 500,
                    grant_id: GrantId(900),
                    source: StackGrantSource::External,
                    now_ms: 1_199,
                },
            ),
            Err(EngineError::InvalidAction(_))
        ));
        apply(
            &mut state,
            EngineCommand::ApplyStackGrant {
                player_id: UserId(1),
                amount: 500,
                grant_id: GrantId(901),
                source: StackGrantSource::TournamentInternal,
                now_ms: 1_200,
            },
        )
        .expect("grant allowed");
        apply(
            &mut state,
            EngineCommand::AdjustStack {
                seat: 1,
                delta: 200,
                reason: "director correction".into(),
                now_ms: 1_250,
            },
        )
        .expect("adjust allowed");
        assert_eq!(state.seats[0].as_ref().unwrap().stack, 1_500);
        assert_eq!(state.seats[1].as_ref().unwrap().stack, 1_200);
        assert!(state.is_chip_conserved());

        // Even with allow_run_it_twice & straddles enabled in config, neither occurs in tournament mode.
        let start_evs = apply(
            &mut state,
            EngineCommand::StartHand {
                rng_seed: [6u8; 32],
                force_bomb_pot: false,
                now_ms: 2_000,
            },
        )
        .expect("start hand");
        assert!(!start_evs
            .iter()
            .any(|e| matches!(e, EngineEvent::ForcedBetPosted { kind: "straddle", .. })));

        // All-in preflop runout never offers RIT.
        let mut saw_rit_offer = false;
        let mut ts = 2_100u64;
        while state.hand.is_some() {
            let h = state.hand.as_ref().unwrap();
            let seat_idx = h.acting_seat.unwrap();
            let s = state.seats[seat_idx as usize].as_ref().unwrap();
            let pid = s.player_id;
            let tok = h.turn_token;
            let target = s.street_bet + s.stack;
            let action = if h.current_bet >= target {
                BetAction::Call
            } else {
                BetAction::RaiseTo(target)
            };
            let evs = apply(
                &mut state,
                EngineCommand::PlayerAction {
                    player_id: pid,
                    turn_token: tok,
                    action,
                    now_ms: ts,
                },
            )
            .expect("all-in action");
            if evs.iter().any(|e| matches!(e, EngineEvent::RitOffered { .. })) {
                saw_rit_offer = true;
            }
            ts += 50;
        }
        assert!(!saw_rit_offer, "RIT must never be offered in tournament mode");
        assert!(state.is_chip_conserved());
    }

    #[test]
    fn tournament_single_elimination_via_showdown_and_uncontested() {
        // Showdown single elimination.
        let mut state =
            TableState::new(TableId(5), None, tourney_config(Variant::Nlh)).expect("table");
        seat(&mut state, 1, 0, 1_000);
        seat(&mut state, 2, 1, 500);

        apply(
            &mut state,
            EngineCommand::StartHand {
                rng_seed: [7u8; 32],
                force_bomb_pot: false,
                now_ms: 2_000,
            },
        )
        .expect("start");
        let mut all_evs = Vec::new();
        let mut ts = 2_100u64;
        while state.hand.is_some() {
            let h = state.hand.as_ref().unwrap();
            let seat_idx = h.acting_seat.unwrap();
            let s = state.seats[seat_idx as usize].as_ref().unwrap();
            let pid = s.player_id;
            let tok = h.turn_token;
            let target = s.street_bet + s.stack;
            let action = if h.current_bet == 0 || h.current_bet < target {
                BetAction::RaiseTo(target)
            } else {
                BetAction::Call
            };
            let evs = apply(
                &mut state,
                EngineCommand::PlayerAction {
                    player_id: pid,
                    turn_token: tok,
                    action,
                    now_ms: ts,
                },
            )
            .expect("all-in");
            all_evs.extend(evs);
            ts += 50;
        }
        let elim: Vec<_> = all_evs
            .iter()
            .filter_map(|e| match e {
                EngineEvent::PlayerEliminated {
                    player_id,
                    seat,
                    eliminated_by,
                    starting_stack,
                    hand_id,
                } => Some((*player_id, *seat, eliminated_by.clone(), *starting_stack, *hand_id)),
                _ => None,
            })
            .collect();
        // Verify P1 covered P2: if P2 busted, exactly 1 elimination emitted and seat vacated.
        assert!(state.is_chip_conserved());
        if !elim.is_empty() {
            assert_eq!(elim.len(), 1);
            let (victim, v_seat, killers, start_stack, hand_id) = &elim[0];
            assert_eq!(*victim, UserId(2));
            assert_eq!(*v_seat, 1);
            assert_eq!(*killers, vec![UserId(1)]);
            assert_eq!(*start_stack, 500);
            assert_eq!(*hand_id, 1);
            assert!(state.seats[1].is_none());
        } else {
            // If P2 doubled up on seed 7, verify both stayed seated with conserved chips (BBA dead money goes to winner).
            assert!(state.seats[0].as_ref().unwrap().stack > 0);
            assert!(state.seats[1].as_ref().unwrap().stack > 500);
            assert_eq!(
                state.seats[0].as_ref().unwrap().stack + state.seats[1].as_ref().unwrap().stack,
                1_500
            );
        }

        // Guarantee single elimination via loop of seeds.
        let mut verified_showdown_bust = false;
        for seed_byte in 1u8..64 {
            let mut st =
                TableState::new(TableId(50), None, tourney_config(Variant::Nlh)).expect("table");
            seat(&mut st, 1, 0, 1_000);
            seat(&mut st, 2, 1, 500);
            apply(
                &mut st,
                EngineCommand::StartHand {
                    rng_seed: [seed_byte; 32],
                    force_bomb_pot: false,
                    now_ms: 2_000,
                },
            )
            .unwrap();
            let mut evs = Vec::new();
            while st.hand.is_some() {
                let h = st.hand.as_ref().unwrap();
                let seat_idx = h.acting_seat.unwrap();
                let s = st.seats[seat_idx as usize].as_ref().unwrap();
                let pid = s.player_id;
                let tok = h.turn_token;
                let target = s.street_bet + s.stack;
                let action = if h.current_bet >= target {
                    BetAction::Call
                } else {
                    BetAction::RaiseTo(target)
                };
                evs.extend(
                    apply(
                        &mut st,
                        EngineCommand::PlayerAction {
                            player_id: pid,
                            turn_token: tok,
                            action,
                            now_ms: 2_100,
                        },
                    )
                    .unwrap(),
                );
            }
            if let Some(EngineEvent::PlayerEliminated {
                player_id,
                seat,
                eliminated_by,
                starting_stack,
                hand_id,
            }) = evs
                .iter()
                .find(|e| matches!(e, EngineEvent::PlayerEliminated { .. }))
            {
                assert_eq!(*player_id, UserId(2));
                assert_eq!(*seat, 1);
                assert_eq!(*eliminated_by, vec![UserId(1)]);
                assert_eq!(*starting_stack, 500);
                assert_eq!(*hand_id, 1);
                assert!(st.seats[1].is_none());
                assert!(st.is_chip_conserved());
                verified_showdown_bust = true;
                break;
            }
        }
        assert!(verified_showdown_bust, "must observe showdown elimination");

        // Uncontested path elimination helper check.
        let mut unc_state =
            TableState::new(TableId(51), None, tourney_config(Variant::Nlh)).expect("table");
        seat(&mut unc_state, 10, 0, 1_000);
        seat(&mut unc_state, 20, 1, 500);
        apply(
            &mut unc_state,
            EngineCommand::StartHand {
                rng_seed: [9u8; 32],
                force_bomb_pot: false,
                now_ms: 2_000,
            },
        )
        .unwrap();
        // Force seat 1 stack to 0 as if eliminated on uncontested settlement.
        let mut hand = unc_state.hand.take().unwrap();
        unc_state.seats[1].as_mut().unwrap().stack = 0;
        unc_state.seats[1].as_mut().unwrap().folded = true;
        let mut unc_evs = Vec::new();
        let (_, pot_winners) = settle_uncontested(
            &unc_state.config,
            &mut unc_state.seats,
            &mut hand,
            0,
            &mut unc_evs,
        );
        complete_hand(&mut unc_state, hand, true, &pot_winners, 2_100, &mut unc_evs);
        assert!(unc_evs.iter().any(|e| matches!(
            e,
            EngineEvent::PlayerEliminated {
                player_id: UserId(20),
                seat: 1,
                eliminated_by,
                starting_stack: 500,
                hand_id: 1,
            } if eliminated_by == &vec![UserId(10)]
        )));
        assert!(unc_state.seats[1].is_none());
    }

    #[test]
    fn tournament_simultaneous_multi_bust_orders_descending_starting_stack() {
        let mut observed = false;
        for seed_byte in 1u8..255 {
            let mut state =
                TableState::new(TableId(6), None, tourney_config(Variant::Nlh)).expect("table");
            seat(&mut state, 1, 0, 2_000); // big stack winner
            seat(&mut state, 2, 1, 300); // smallest starting stack
            seat(&mut state, 3, 2, 600); // larger busted starting stack

            apply(
                &mut state,
                EngineCommand::StartHand {
                    rng_seed: [seed_byte; 32],
                    force_bomb_pot: false,
                    now_ms: 2_000,
                },
            )
            .unwrap();

            let mut evs = Vec::new();
            let mut ts = 2_100u64;
            while state.hand.is_some() {
                let h = state.hand.as_ref().unwrap();
                let seat_idx = h.acting_seat.unwrap();
                let s = state.seats[seat_idx as usize].as_ref().unwrap();
                let pid = s.player_id;
                let tok = h.turn_token;
                let target = s.street_bet + s.stack;
                let action = if h.current_bet >= target {
                    BetAction::Call
                } else {
                    BetAction::RaiseTo(target)
                };
                evs.extend(
                    apply(
                        &mut state,
                        EngineCommand::PlayerAction {
                            player_id: pid,
                            turn_token: tok,
                            action,
                            now_ms: ts,
                        },
                    )
                    .unwrap(),
                );
                ts += 50;
            }

            let elims: Vec<_> = evs
                .iter()
                .filter_map(|e| match e {
                    EngineEvent::PlayerEliminated {
                        player_id,
                        seat,
                        eliminated_by,
                        starting_stack,
                        hand_id,
                    } => Some((*player_id, *seat, eliminated_by.clone(), *starting_stack, *hand_id)),
                    _ => None,
                })
                .collect();

            if elims.len() == 2 {
                // Ascending starting_stack order (TDA rules, SEC-10): smallest stack eliminated
                // first -> UserId(2) (300) before UserId(3) (600).
                assert_eq!(elims[0].0, UserId(2));
                assert_eq!(elims[0].1, 1);
                assert_eq!(elims[0].2, vec![UserId(1)]);
                assert_eq!(elims[0].3, 300);
                assert_eq!(elims[0].4, 1);

                assert_eq!(elims[1].0, UserId(3));
                assert_eq!(elims[1].1, 2);
                assert_eq!(elims[1].2, vec![UserId(1)]);
                assert_eq!(elims[1].3, 600);
                assert_eq!(elims[1].4, 1);

                assert!(state.seats[1].is_none());
                assert!(state.seats[2].is_none());
                assert_eq!(state.seats[0].as_ref().unwrap().stack, 2_900);
                assert!(state.is_chip_conserved());
                observed = true;
                break;
            }
        }
        assert!(observed, "expected at least one seed where big stack busts both short stacks");
    }

    #[test]
    fn cash_apply_stack_grant_enforces_max_buyin_atomically_and_prevents_overflow() {
        let mut cfg = tourney_config(Variant::Nlh);
        cfg.tournament_mode = false;
        cfg.max_buyin = 2_000;
        let mut state = TableState::new(TableId(77), None, cfg).expect("state");
        apply(
            &mut state,
            EngineCommand::SeatPlayer {
                player_id: UserId(1),
                display_name: "A".into(),
                seat: 0,
                buyin: 1_000,
                now_ms: 1_000,
            },
        )
        .expect("seat 1");
        apply(
            &mut state,
            EngineCommand::SeatPlayer {
                player_id: UserId(2),
                display_name: "B".into(),
                seat: 1,
                buyin: 1_000,
                now_ms: 1_010,
            },
        )
        .expect("seat 2");
        apply(
            &mut state,
            EngineCommand::StartHand {
                rng_seed: [9u8; 32],
                force_bomb_pot: false,
                now_ms: 1_020,
            },
        )
        .expect("start hand");

        // Grant up to remaining room (stack after blind + pending_topup <= max_buyin).
        let stack_now = state.seats[0].as_ref().unwrap().stack;
        let allowed = 2_000 - stack_now;
        apply(
            &mut state,
            EngineCommand::ApplyStackGrant {
                player_id: UserId(1),
                amount: allowed,
                grant_id: GrantId(5001),
                source: StackGrantSource::External,
                now_ms: 1_030,
            },
        )
        .expect("grant within max_buyin");

        // Second parallel grant exceeding max_buyin is atomically rejected.
        assert!(matches!(
            apply(
                &mut state,
                EngineCommand::ApplyStackGrant {
                    player_id: UserId(1),
                    amount: 1,
                    grant_id: GrantId(5002),
                    source: StackGrantSource::External,
                    now_ms: 1_031,
                },
            ),
            Err(EngineError::InvalidAmount(_))
        ));

        // Overflow grant is rejected without panic.
        assert!(matches!(
            apply(
                &mut state,
                EngineCommand::ApplyStackGrant {
                    player_id: UserId(1),
                    amount: u64::MAX,
                    grant_id: GrantId(5003),
                    source: StackGrantSource::External,
                    now_ms: 1_032,
                },
            ),
            Err(EngineError::InvalidAmount(_))
        ));

        // Fold to flush pending_topup using checked_add.
        let actor = state.hand.as_ref().unwrap().acting_seat.unwrap();
        let pid = state.seats[actor as usize].as_ref().unwrap().player_id;
        let tok = state.hand.as_ref().unwrap().turn_token;
        apply(
            &mut state,
            EngineCommand::PlayerAction {
                player_id: pid,
                turn_token: tok,
                action: BetAction::Fold,
                now_ms: 1_040,
            },
        )
        .expect("fold");
        assert_eq!(state.seats[0].as_ref().unwrap().pending_topup, 0);
        assert!(state.seats[0].as_ref().unwrap().stack <= 2_000);
        assert!(state.is_chip_conserved());
    }
}
