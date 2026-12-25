//! Internal and public table state structures, conservation checks, and redacted view projection.

use std::collections::{BTreeMap, HashSet, VecDeque};

use poker_eval::{Card, Deck};

use crate::types::{
    BetAction, ClubId, CompletedHandRecord, GrantId, HandId, HandTimelineEntry, PendingBlinds,
    PlayerView, Pot, PreAction, ProjectedHoleCards, SeatView, StraddleKind, Street, TableConfig,
    TableId, TablePhase, UserId, Variant, DEFAULT_RATHOLE_COOLDOWN_MS, DEFAULT_RIT_OFFER_MS,
    DEFAULT_WAITLIST_CLAIM_MS,
};

/// State of an individual occupied seat at the table.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SeatState {
    /// Occupying player ID.
    pub player_id: UserId,
    /// Display name snapshot.
    pub display_name: String,
    /// Available live chip stack.
    pub stack: u64,
    /// Mid-hand top-up chips queued for flush at the next hand boundary.
    pub pending_topup: u64,
    /// Chips committed by this seat on the current betting street.
    pub street_bet: u64,
    /// Total live chips committed by this seat across all streets of the current hand (excludes BBA dead money).
    pub total_committed: u64,
    /// Whether this player is sitting out.
    pub sitting_out: bool,
    /// Whether this player will be removed from the seat once the active hand finishes.
    pub leaving_after_hand: bool,
    /// Whether the player opted to straddle when eligible.
    pub straddle_enabled: bool,
    /// Current connection status for disconnect grace handling.
    pub connected: bool,
    /// Remaining personal timebank reserve in milliseconds.
    pub timebank_ms: u64,
    /// Remaining discrete personal timebank chips.
    pub timebank_chips: u8,
    /// Whether this seat was dealt into the current/most recent hand.
    pub in_hand: bool,
    /// Stack at the beginning of the current/most recent hand.
    pub hand_starting_stack: u64,
    /// Whether this seat has folded in the current hand.
    pub folded: bool,
    /// Whether this seat is all-in (`stack == 0` while `in_hand && !folded`).
    pub all_in: bool,
    /// Whether this seat has acted in the current betting round.
    pub acted_this_round: bool,
    /// Whether this seat has already acted facing the latest full bet/raise level.
    pub acted_on_full_raise: bool,
    /// Dealt hole cards for the current/most recent hand (never exposed in `PlayerView` unless allowed).
    pub hole_cards: Vec<Card>,
    /// Bitmask of hole cards publicly revealed at showdown or via `ShowCards`.
    pub revealed_mask: u8,
    /// Queued pre-action for the upcoming turn.
    pub pre_action: Option<PreAction>,
    /// Consecutive regular action-clock timeouts without a manual player action.
    pub consecutive_timeouts: u8,
    /// Consecutive dealt hands skipped because the player was disconnected.
    pub offline_hands_missed: u8,
    /// Timestamp (`ms`) when this seat transitioned to `connected = false` (unpaused elapsed time).
    pub disconnected_since_ms: Option<u64>,
    /// Timestamp (`ms`) when this seat transitioned to `sitting_out = true` (unpaused elapsed time).
    pub sitting_out_since_ms: Option<u64>,
    /// Total chips brought into this sit-down session (initial buy-in + top-ups + positive floor adjustments).
    pub session_chips_in: u64,
    /// Cumulative chips removed mid-session via negative floor adjustments (already counted in `TableState::total_out`).
    pub session_chips_out_offset: u64,
    /// Total hands dealt to this player during the current sit-down session.
    pub session_hands_played: u32,
}

impl SeatState {
    /// Total chips accounted out for this seat's current session (`stack + pending_topup + session_chips_out_offset`).
    pub fn ledger_chips_out(&self) -> u64 {
        self.stack
            .saturating_add(self.pending_topup)
            .saturating_add(self.session_chips_out_offset)
    }
}

/// Waitlist queue entry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WaitlistEntry {
    /// Waiting player ID.
    pub player_id: UserId,
    /// Display name snapshot.
    pub display_name: String,
    /// Timestamp when the player joined the waitlist.
    pub joined_at_ms: u64,
    /// Timestamp when an open seat was offered (`None` while waiting in queue).
    pub offered_at_ms: Option<u64>,
    /// Claim expiration timestamp (`None` while waiting in queue).
    pub claim_deadline_ms: Option<u64>,
}

/// Active Run It Twice mutual-consent tracking state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RitOfferState {
    /// Seat indices required to consent (`all non-folded contenders`).
    pub contenders: Vec<u8>,
    /// Recorded response per contender (`None` = pending, `Some(true)` = accept, `Some(false)` = decline).
    pub responses: Vec<(u8, Option<bool>)>,
    /// Deadline timestamp in milliseconds.
    pub deadline_ms: u64,
    /// Remaining duration saved if table is paused during the RIT offer.
    pub paused_remaining_ms: Option<u64>,
}

/// Active turn timer tracking for `ActionClock`, `Timebank`, and `DisconnectGraceTimer`.
#[derive(Clone, Debug, Eq, PartialEq, Default)]
pub struct TurnTimerState {
    /// Active deadline for `ActionClock` or `Timebank` (if running).
    pub action_deadline_ms: Option<u64>,
    /// Remaining action clock/timebank ms saved while paused or disconnected.
    pub saved_action_remaining_ms: Option<u64>,
    /// Whether the acting player is currently consuming their `timebank_ms`.
    pub using_timebank: bool,
    /// Timestamp when the current timebank window started (used to deduct elapsed ms on action).
    pub timebank_started_at_ms: Option<u64>,
    /// Remaining regular action clock ms before timebank begins (preserved across pause/disconnect after early manual activation).
    pub saved_regular_before_timebank_ms: Option<u64>,
    /// Active deadline for `DisconnectGraceTimer` (if acting player is disconnected).
    pub grace_deadline_ms: Option<u64>,
    /// Remaining grace ms saved while table is paused.
    pub saved_grace_remaining_ms: Option<u64>,
    /// Timestamp when the currently running disconnect grace window started.
    pub grace_started_at_ms: Option<u64>,
    /// Discrete timebank chips activated during the current turn (capped per turn).
    pub timebank_chips_used_this_turn: u8,
    /// Whether disconnect grace has already been triggered during the current turn.
    pub grace_used_this_turn: bool,
}

/// Active hand state (present during `Betting` and `AwaitingRitConsent`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HandState {
    /// Hand identifier.
    pub hand_id: HandId,
    /// Hand start timestamp in milliseconds.
    pub started_at_ms: u64,
    /// Deterministic shuffled deck for this hand (never included in `PlayerView`).
    pub deck: Deck,
    /// Current betting street.
    pub street: Street,
    /// Dealer button seat index.
    pub dealer_seat: u8,
    /// Small blind seat (if posted).
    pub sb_seat: Option<u8>,
    /// Big blind seat (if posted).
    pub bb_seat: Option<u8>,
    /// Straddle seat and kind (if posted).
    pub straddle: Option<(u8, StraddleKind)>,
    /// Whether this hand is a bomb pot.
    pub is_bomb_pot: bool,
    /// Whether this hand uses two simultaneous boards (Double-Board Bomb Pot).
    pub is_double_board: bool,
    /// Whether Run It Twice was mutually accepted.
    pub is_run_it_twice: bool,
    /// Active seat index whose turn it is (`None` during RIT consent).
    pub acting_seat: Option<u8>,
    /// Active turn token for idempotent `PlayerAction`.
    pub turn_token: u64,
    /// Previously processed `(turn_token, player_id, action)` in this hand for deduplication.
    pub processed_actions: Vec<(u64, UserId, BetAction)>,
    /// Last aggressive bet/raise seat on the current street (for River showdown reveal order).
    pub last_aggressor_seat: Option<u8>,
    /// Current highest street bet.
    pub current_bet: u64,
    /// Minimum raise increment on the current street.
    pub min_raise_increment: u64,
    /// Primary community board (`board_a`).
    pub board_a: Vec<Card>,
    /// Secondary community board (`board_b` for Double-Board Bomb Pot or RIT Run 2).
    pub board_b: Option<Vec<Card>>,
    /// Built main and side pots (updated at street completion).
    pub pots: Vec<Pot>,
    /// Dead money (e.g. Big Blind Ante) waiting to be merged into main pot.
    pub dead_pot: u64,
    /// Active RIT consent state when in `AwaitingRitConsent`.
    pub rit_offer: Option<RitOfferState>,
    /// Turn timer state for the active turn.
    pub timers: TurnTimerState,
    /// Cumulative remaining disconnect grace budget (ms) per seat for this hand.
    pub grace_remaining_by_seat: BTreeMap<u8, u64>,
    /// Timestamp when the last disconnect grace window ended per seat (for reconnect cooldown).
    pub last_grace_ended_at_by_seat: BTreeMap<u8, u64>,
    /// Ordered timeline of hand events for `CompletedHandRecord`.
    pub timeline: Vec<HandTimelineEntry>,
    /// Live SHA-256 commitment hash over upcoming community cards + secret salt
    /// (populated by the server using `ring::digest::SHA256`).
    pub fairness_hash: Option<String>,
    /// Committed top undealt cards (<= 10) revealed only in `CompletedHandRecord`.
    pub fairness_runout: Vec<Card>,
    /// Secret 256-bit salt (64 hex chars) revealed only after hand completion.
    pub fairness_salt: String,
}

impl HandState {
    /// Returns the canonical `v1` runout commitment preimage for this active hand.
    #[must_use]
    pub fn fairness_preimage(&self) -> String {
        poker_eval::format_fairness_preimage(&self.fairness_runout, &self.fairness_salt)
    }
}

/// Queued manual bomb pot parameters for the next hand.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct QueuedBombPot {
    /// Bomb pot ante per active seat.
    pub ante: u64,
    /// Whether to deal two independent boards.
    pub double_board: bool,
}

/// Post-hand metadata retained until the next `StartHand` for `ShowCards` and `RabbitHunt`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LastHandContext {
    /// Completed hand record.
    pub record: CompletedHandRecord,
    /// Remaining deck snapshot (only used if Rabbit Hunt is legal and requested).
    pub deck: Deck,
    /// Whether the hand ended before the River without showdown (`RabbitHunt` eligible).
    pub ended_early_no_showdown: bool,
    /// Whether Rabbit Hunt has already been revealed for this hand.
    pub rabbit_hunt_cards: Option<Vec<Card>>,
}

/// Active anti-rathole ("going south") cooldown record for a player who stood up with chips.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct RatholeRecord {
    /// Minimum buy-in required if the player returns before `expires_at_ms` (full exiting stack).
    pub required_min_buyin: u64,
    /// Cooldown expiration timestamp in milliseconds.
    pub expires_at_ms: u64,
}

/// Complete deterministic state of a poker table FSM.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TableState {
    /// Table identifier.
    pub table_id: TableId,
    /// Optional club identifier.
    pub club_id: Option<ClubId>,
    /// Active table configuration.
    pub config: TableConfig,
    /// Current concrete variant (`Nlh` or `Plo4`) when `config.variant == Variant::Roe`.
    pub roe_current_variant: Variant,
    /// Dealer seat index that anchored the current ROE orbit.
    pub roe_orbit_anchor_seat: Option<u8>,
    /// Pending rules update deferred until the next hand boundary.
    pub pending_config: Option<TableConfig>,
    /// Staged blind/ante level update applied before the next hand deals.
    pub pending_blinds: Option<PendingBlinds>,
    /// When `true`, blocks `StartHand` / auto-deal between hands until cleared.
    pub pause_after_hand: bool,
    /// Starting stack of each participant at the beginning of the current/most recent hand.
    pub hand_starting_stacks: BTreeMap<UserId, u64>,
    /// Current lifecycle phase.
    pub phase: TablePhase,
    /// Whether the table is paused.
    pub paused: bool,
    /// Optional pause reason.
    pub pause_reason: Option<String>,
    /// Seat slots (`len == config.max_seats`).
    pub seats: Vec<Option<SeatState>>,
    /// Ordered waitlist queue.
    pub waitlist: VecDeque<WaitlistEntry>,
    /// Most recent dealer button seat index.
    pub dealer_seat: Option<u8>,
    /// Monotonic hand sequence counter (`1`-based for first hand).
    pub hand_counter: u64,
    /// Monotonic turn token counter across hands.
    pub next_turn_token: u64,
    /// Active hand state (when `phase == Betting || phase == AwaitingRitConsent`).
    pub hand: Option<HandState>,
    /// Queued manual bomb pot for the next hand.
    pub queued_bomb_pot: Option<QueuedBombPot>,
    /// Post-hand state supporting `ShowCards`, `RequestRabbitHunt`, and `HandRecord` retrieval.
    pub last_hand: Option<LastHandContext>,
    /// Applied `GrantId` set for idempotent `ApplyStackGrant`.
    pub applied_grants: HashSet<GrantId>,
    /// Total chips added to the table (buy-ins + grants + positive adjustments).
    pub total_in: u64,
    /// Total chips removed from the table (stand-ups + negative adjustments).
    pub total_out: u64,
    /// Configurable RIT offer timeout in milliseconds (defaults to `DEFAULT_RIT_OFFER_MS`).
    pub rit_offer_timeout_ms: u64,
    /// Configurable waitlist claim timeout in milliseconds (defaults to `DEFAULT_WAITLIST_CLAIM_MS`).
    pub waitlist_claim_timeout_ms: u64,
    /// Configurable anti-rathole cooldown duration in milliseconds (defaults to `DEFAULT_RATHOLE_COOLDOWN_MS`, 60m).
    pub rathole_cooldown_ms: u64,
    /// Active anti-rathole records keyed by `UserId` (`BTreeMap` for deterministic iteration).
    pub rathole_records: BTreeMap<UserId, RatholeRecord>,
    /// Cumulative realized net profit/loss (`chips_out - chips_in`) per player across closed sessions at this table.
    pub table_player_net: BTreeMap<UserId, i64>,
    /// Cumulative virtual play chips collected into the Club Pool across completed hands at this table.
    /// Kept strictly server-side (never exposed in `PlayerView`); returned only to Owners/Managers via ledger APIs.
    pub club_pool_collected: u64,
    /// Persisted `(timebank_chips, timebank_ms)` for players who stood up, preventing stand-up/re-sit refills.
    pub saved_timebanks: BTreeMap<UserId, (u8, u64)>,
    /// Timestamp (`ms`) when the table was paused (used to exclude paused duration from offline/sit-out timers).
    pub paused_at_ms: Option<u64>,
    /// Timestamps (`ms`) when each player consumed disconnect grace within the rolling window.
    pub disconnect_grace_history: BTreeMap<UserId, Vec<u64>>,
}

impl TableState {
    /// Create a new table state after validating `config`.
    pub fn new(
        table_id: TableId,
        club_id: Option<ClubId>,
        config: TableConfig,
    ) -> Result<Self, crate::types::EngineError> {
        config.validate()?;
        let max_seats = config.max_seats as usize;
        let roe_current_variant = if config.variant.is_roe() {
            Variant::Nlh
        } else {
            config.variant
        };
        Ok(Self {
            table_id,
            club_id,
            config,
            roe_current_variant,
            roe_orbit_anchor_seat: None,
            pending_config: None,
            pending_blinds: None,
            pause_after_hand: false,
            hand_starting_stacks: BTreeMap::new(),
            phase: TablePhase::WaitingForHand,
            paused: false,
            pause_reason: None,
            seats: vec![None; max_seats],
            waitlist: VecDeque::new(),
            dealer_seat: None,
            hand_counter: 0,
            next_turn_token: 1,
            hand: None,
            queued_bomb_pot: None,
            last_hand: None,
            applied_grants: HashSet::new(),
            total_in: 0,
            total_out: 0,
            rit_offer_timeout_ms: DEFAULT_RIT_OFFER_MS,
            waitlist_claim_timeout_ms: DEFAULT_WAITLIST_CLAIM_MS,
            rathole_cooldown_ms: DEFAULT_RATHOLE_COOLDOWN_MS,
            rathole_records: BTreeMap::new(),
            table_player_net: BTreeMap::new(),
            club_pool_collected: 0,
            saved_timebanks: BTreeMap::new(),
            paused_at_ms: None,
            disconnect_grace_history: BTreeMap::new(),
        })
    }

    /// Return the active concrete gameplay variant (`Nlh`, `Plo4`, or `Plo5`).
    /// Bomb pots always play as PLO4.
    #[inline]
    pub const fn active_variant(&self) -> Variant {
        if let Some(hand) = &self.hand {
            if hand.is_bomb_pot {
                return Variant::Plo4;
            }
        }
        if self.config.variant.is_roe() {
            self.roe_current_variant
        } else {
            self.config.variant
        }
    }

    /// Return the most recently completed hand record, if any.
    pub fn last_hand_record(&self) -> Option<&CompletedHandRecord> {
        self.last_hand.as_ref().map(|ctx| &ctx.record)
    }

    /// Earliest timestamp (`ms`) at which `EngineCommand::Tick` can mutate state, or `None` if no timer is armed.
    #[must_use]
    pub fn next_tick_deadline_ms(&self) -> Option<u64> {
        let mut earliest = self
            .waitlist
            .iter()
            .filter_map(|w| w.claim_deadline_ms)
            .min();

        if !self.paused {
            let acting_seat = if self.phase == TablePhase::Betting {
                self.hand.as_ref().and_then(|h| h.acting_seat)
            } else {
                None
            };
            let hand_dl = match self.phase {
                TablePhase::AwaitingRitConsent => self
                    .hand
                    .as_ref()
                    .and_then(|h| h.rit_offer.as_ref())
                    .map(|r| r.deadline_ms),
                TablePhase::Betting => self.hand.as_ref().and_then(|h| {
                    h.acting_seat?;
                    h.timers.grace_deadline_ms.or(h.timers.action_deadline_ms)
                }),
                _ => None,
            };
            if let Some(dl) = hand_dl {
                earliest = Some(earliest.map_or(dl, |cur| cur.min(dl)));
            }

            let has_active_hand = self.hand.is_some();
            for (idx, seat_opt) in self.seats.iter().enumerate() {
                let Some(s) = seat_opt.as_ref() else {
                    continue;
                };
                if !s.connected && !s.sitting_out && acting_seat != Some(idx as u8) {
                    if let Some(since) = s.disconnected_since_ms {
                        let dl = since.saturating_add(crate::types::OFFLINE_AUTO_SITOUT_MS);
                        earliest = Some(earliest.map_or(dl, |cur| cur.min(dl)));
                    }
                }
                if !self.config.tournament_mode && s.sitting_out && !(has_active_hand && s.in_hand)
                {
                    if let Some(since) = s.sitting_out_since_ms {
                        let dl = since.saturating_add(crate::types::CASH_SITOUT_AUTO_STANDUP_MS);
                        earliest = Some(earliest.map_or(dl, |cur| cur.min(dl)));
                    }
                }
            }
        }
        earliest
    }

    /// Return the canonical `v1` runout preimage for the currently active hand, if any.
    pub fn active_fairness_preimage(&self) -> Option<String> {
        self.hand.as_ref().map(HandState::fairness_preimage)
    }

    /// Store the server-computed SHA-256 runout commitment hash on the active hand.
    pub fn set_active_fairness_hash(&mut self, hash: String) {
        if let Some(hand) = self.hand.as_mut() {
            hand.fairness_hash = Some(hash);
        }
    }

    /// Backfill `fairness_hash` and `seed_proof` on `last_hand.record` after hand completion.
    pub fn enrich_last_hand_fairness(
        &mut self,
        fairness_hash: Option<String>,
        seed_proof: Option<crate::types::HandSeedProof>,
    ) {
        if let Some(last) = self.last_hand.as_mut() {
            if let Some(hash) = fairness_hash {
                last.record.fairness_hash = Some(hash);
            }
            if let Some(proof) = seed_proof {
                last.record.seed_proof = Some(proof);
            }
        }
    }

    /// Shift active deadlines forward by `downtime_ms` (used by `poker-wal` failover rehydration).
    pub fn shift_deadlines(&mut self, downtime_ms: u64) {
        if let Some(hand) = self.hand.as_mut() {
            if let Some(d) = hand.timers.action_deadline_ms.as_mut() {
                *d = d.saturating_add(downtime_ms);
            }
            if let Some(d) = hand.timers.grace_deadline_ms.as_mut() {
                *d = d.saturating_add(downtime_ms);
            }
            if let Some(t) = hand.timers.timebank_started_at_ms.as_mut() {
                *t = t.saturating_add(downtime_ms);
            }
            if let Some(rit) = hand.rit_offer.as_mut() {
                rit.deadline_ms = rit.deadline_ms.saturating_add(downtime_ms);
            }
        }
        for entry in &mut self.waitlist {
            if let Some(d) = entry.claim_deadline_ms.as_mut() {
                *d = d.saturating_add(downtime_ms);
            }
        }
        if let Some(p) = self.paused_at_ms.as_mut() {
            *p = p.saturating_add(downtime_ms);
        }
        for s in self.seats.iter_mut().flatten() {
            if let Some(d) = s.disconnected_since_ms.as_mut() {
                *d = d.saturating_add(downtime_ms);
            }
            if let Some(d) = s.sitting_out_since_ms.as_mut() {
                *d = d.saturating_add(downtime_ms);
            }
        }
    }

    /// Compute the sum of all chips currently held on the table (`stacks + pending_topups + pots + street_bets`).
    pub fn total_chips_on_table(&self) -> u64 {
        let seat_chips: u128 = self
            .seats
            .iter()
            .flatten()
            .map(|s| u128::from(s.stack) + u128::from(s.pending_topup) + u128::from(s.street_bet))
            .sum();
        let pot_chips: u128 = self
            .hand
            .as_ref()
            .map(|h| h.pots.iter().map(|p| u128::from(p.amount)).sum::<u128>())
            .unwrap_or(0);
        u64::try_from(seat_chips.saturating_add(pot_chips)).unwrap_or(u64::MAX)
    }

    /// Check the fundamental chip conservation invariant (`on_table + club_pool_collected == total_in - total_out`).
    pub fn is_chip_conserved(&self) -> bool {
        let seat_chips: u128 = self
            .seats
            .iter()
            .flatten()
            .map(|s| u128::from(s.stack) + u128::from(s.pending_topup) + u128::from(s.street_bet))
            .sum();
        let pot_chips: u128 = self
            .hand
            .as_ref()
            .map(|h| h.pots.iter().map(|p| u128::from(p.amount)).sum::<u128>())
            .unwrap_or(0);
        self.total_in >= self.total_out
            && seat_chips
                .saturating_add(pot_chips)
                .saturating_add(u128::from(self.club_pool_collected))
                == u128::from(self.total_in - self.total_out)
    }

    /// Project a strictly redacted [`PlayerView`] for `viewer` (no deck, no unrevealed opponent hole cards).
    pub fn project_view(&self, viewer: Option<UserId>) -> PlayerView {
        project_view(self, viewer)
    }
}

/// Project a strictly redacted [`PlayerView`] from [`TableState`].
///
/// Guarantees:
/// - `viewer == Some(seat.player_id)` sees all of their own dealt hole cards and queued pre-action.
/// - Any other viewer (including `None` spectators or club admins/owners) sees only cards marked
///   visible in `seat.revealed_mask` (from Showdown or voluntary `ShowCards`), with all hidden
///   cards returned as `None`.
/// - The undealt deck is never included anywhere in [`PlayerView`].
pub fn project_view(state: &TableState, viewer: Option<UserId>) -> PlayerView {
    let seats = state
        .seats
        .iter()
        .enumerate()
        .map(|(idx, slot)| {
            slot.as_ref().map(|s| {
                let is_owner = viewer == Some(s.player_id);
                let hole_cards = if !s.in_hand || s.hole_cards.is_empty() {
                    ProjectedHoleCards::NotDealt
                } else {
                    let cards = s
                        .hole_cards
                        .iter()
                        .enumerate()
                        .map(|(card_idx, &card)| {
                            let is_revealed = (s.revealed_mask & (1u8 << card_idx)) != 0;
                            if is_owner || is_revealed {
                                Some(card)
                            } else {
                                None
                            }
                        })
                        .collect();
                    ProjectedHoleCards::Cards(cards)
                };

                SeatView {
                    seat: idx as u8,
                    player_id: s.player_id,
                    display_name: s.display_name.clone(),
                    stack: s.stack,
                    pending_topup: s.pending_topup,
                    street_bet: s.street_bet,
                    sitting_out: s.sitting_out,
                    leaving_after_hand: s.leaving_after_hand,
                    connected: s.connected,
                    in_hand: s.in_hand,
                    folded: s.folded,
                    all_in: s.all_in,
                    timebank_ms: s.timebank_ms,
                    timebank_chips: s.timebank_chips,
                    pre_action: if is_owner { s.pre_action } else { None },
                    hole_cards,
                }
            })
        })
        .collect();

    let (
        current_hand_id,
        street,
        dealer_seat,
        acting_seat,
        turn_token,
        current_bet,
        min_raise_increment,
        board_a,
        board_b,
        pots,
        dead_pot,
        action_deadline_ms,
        using_timebank,
        grace_deadline_ms,
        rit_deadline_ms,
        rit_responses,
    ) = if let Some(h) = &state.hand {
        let (rit_dl, rit_resp) = if let Some(rit) = &h.rit_offer {
            (Some(rit.deadline_ms), rit.responses.clone())
        } else {
            (None, Vec::new())
        };
        (
            Some(h.hand_id),
            Some(h.street),
            Some(h.dealer_seat),
            h.acting_seat,
            h.acting_seat.map(|_| h.turn_token),
            h.current_bet,
            h.min_raise_increment,
            h.board_a.clone(),
            h.board_b.clone(),
            h.pots.clone(),
            0,
            h.timers.action_deadline_ms,
            h.timers.using_timebank,
            h.timers.grace_deadline_ms,
            rit_dl,
            rit_resp,
        )
    } else if let Some(last) = &state.last_hand {
        (
            Some(last.record.hand_id),
            None,
            Some(last.record.dealer_seat),
            None,
            None,
            0,
            0,
            last.record.board_a.clone(),
            last.record.board_b.clone(),
            Vec::new(),
            0,
            None,
            false,
            None,
            None,
            Vec::new(),
        )
    } else {
        (
            None,
            None,
            state.dealer_seat,
            None,
            None,
            0,
            0,
            Vec::new(),
            None,
            Vec::new(),
            0,
            None,
            false,
            None,
            None,
            Vec::new(),
        )
    };

    PlayerView {
        table_id: state.table_id,
        club_id: state.club_id,
        viewer,
        config: state.config.clone(),
        active_variant: state.active_variant(),
        phase: state.phase,
        paused: state.paused,
        pause_reason: state.pause_reason.clone(),
        current_hand_id,
        street,
        dealer_seat,
        acting_seat,
        turn_token,
        current_bet,
        min_raise_increment,
        board_a,
        board_b,
        pots,
        dead_pot,
        action_deadline_ms,
        using_timebank,
        is_timebank_active: using_timebank,
        grace_deadline_ms,
        rit_deadline_ms,
        rit_responses,
        rabbit_hunt_cards: state
            .last_hand
            .as_ref()
            .and_then(|ctx| ctx.rabbit_hunt_cards.clone()),
        waitlist: state.waitlist.iter().map(|w| w.player_id).collect(),
        seats,
        fairness_hash: state.hand.as_ref().and_then(|h| h.fairness_hash.clone()),
        viewer_rathole_min_buyin: viewer
            .and_then(|uid| state.rathole_records.get(&uid))
            .map(|rec| rec.required_min_buyin),
        viewer_rathole_expires_at_ms: viewer
            .and_then(|uid| state.rathole_records.get(&uid))
            .map(|rec| rec.expires_at_ms),
    }
}
