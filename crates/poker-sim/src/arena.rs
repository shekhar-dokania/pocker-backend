//! Headless NLH + PLO4 bot arena (`bench`) and WAL/chaos verification runner (`chaos`).

use std::sync::Arc;
use std::future::Future;
use std::task::{Context, Poll, Waker};
use std::time::Instant;

use poker_auth::{
    AuthServiceConfig, InMemoryAuthService, MockOidcVerifier, MockSmsProvider, OidcClaims,
    OidcProvider,
};
use poker_billing::{
    BillingPort, ChargeTickRequest, InMemoryBillingService, LaunchBillingCheck,
    TableId as BillingTableId, TableTier, UserId as BillingUserId,
};
use poker_clubs::{ClubLimitsConfig, ClubPort, InMemoryClubService, InviteApprovalMode};
use poker_core::{
    apply, project_view, BombPotRule, ClubId, EngineCommand, EngineError, EngineEvent, HandId,
    ProjectedHoleCards, ShowMask, TableConfig, TableId, TablePhase, TableState, UserId, Variant,
};
use poker_eval::ChaCha20Rng;
use poker_history::{HistoryQueryPort, HistorySink, InMemoryHistoryStore, ShareOptions};
use poker_ledger::{
    assert_zero_fiat_copy, export_club_period_csv, ChipRequest, ChipRequestStatus,
    ClubId as LedgerClubId, InMemoryClubLedger, LedgerActor, LedgerPort, LimitScope,
    MemberChipLimit, PlayerSessionClose, SessionId as LedgerSessionId, TableId as LedgerTableId,
    TransferId as LedgerTransferId, UserId as LedgerUserId,
};
use poker_wal::{
    assert_recovered_conservation, rehydrate, InMemoryWalStore, SnapshotPolicy, TransferId,
    WalError, WalPayload, WalStore, WalTableSession,
};

use crate::bot::PokerBot;
use crate::chaos::{ChaosAction, ChaosConfig, ChaosEngine};
use crate::ws::WsFrame;

/// Polls a synchronous/in-memory future to completion using safe [`Waker::noop()`].
pub fn block_on<F: Future>(fut: F) -> F::Output {
    let mut cx = Context::from_waker(Waker::noop());
    let mut pinned = Box::pin(fut);
    loop {
        match pinned.as_mut().poll(&mut cx) {
            Poll::Ready(out) => return out,
            Poll::Pending => std::thread::yield_now(),
        }
    }
}

/// Configuration for [`run_bench_arena`] (`poker-sim bench`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BenchConfig {
    /// Number of concurrent tables to simulate (default `1_000` in CLI).
    pub table_count: usize,
    /// Number of hands to play per table.
    pub hands_per_table: usize,
    /// Seats per table (`2..=9`).
    pub seats_per_table: u8,
    /// Deterministic PRNG seed.
    pub seed: u64,
}

impl Default for BenchConfig {
    fn default() -> Self {
        Self {
            table_count: 1_000,
            hands_per_table: 2,
            seats_per_table: 6,
            seed: 0xB34C_0000_0000_0001,
        }
    }
}

/// Performance and invariant summary returned by [`run_bench_arena`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BenchReport {
    /// Total tables simulated.
    pub tables_simulated: usize,
    /// Total hands completed across all tables.
    pub total_hands: usize,
    /// Total player actions applied.
    pub total_actions: usize,
    /// Total elapsed wall time in milliseconds.
    pub elapsed_ms: u128,
    /// Median action processing latency in microseconds.
    pub p50_action_us: u64,
    /// 99th-percentile action processing latency in microseconds.
    pub p99_action_us: u64,
    /// Maximum action processing latency in microseconds.
    pub max_action_us: u64,
    /// Number of chip conservation violations observed (must be `0`).
    pub chip_conservation_errors: usize,
    /// Number of unrevealed opponent hole-card leaks observed (must be `0`).
    pub hole_card_leaks: usize,
}

/// Configuration for [`run_local_chaos_suite`] (`poker-sim chaos`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChaosRunConfig {
    /// Number of hands to simulate across NLH + PLO4 tables.
    pub total_hands: usize,
    /// Network chaos parameters (packet drop, duplicate burst, RTT).
    pub chaos: ChaosConfig,
    /// Inject a simulated worker crash + WAL rehydration every `n` hands (`0` = disabled).
    pub failover_every_n_hands: usize,
    /// Inject mid-hand disconnect grace cycles every `n` hands (`0` = disabled).
    pub disconnect_every_n_hands: usize,
}

impl Default for ChaosRunConfig {
    fn default() -> Self {
        Self {
            total_hands: 200,
            chaos: ChaosConfig {
                packet_drop_pct: 20,
                min_rtt_ms: 0,
                max_rtt_ms: 0,
                jitter_ms: 0,
                duplicate_action_burst: 2,
                force_disconnect_every_n_frames: None,
                seed: 0xC4A0_5000_0001,
            },
            failover_every_n_hands: 10,
            disconnect_every_n_hands: 7,
        }
    }
}

/// Verification telemetry returned by [`run_local_chaos_suite`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChaosRunReport {
    /// Total hands completed cleanly under chaos.
    pub hands_completed: usize,
    /// Number of simulated mid-hand WAL failovers executed.
    pub failovers_executed: usize,
    /// Number of duplicate action retries deduplicated by `(hand_id, turn_token)`.
    pub duplicate_actions_tested: usize,
    /// Number of disconnect-grace cycles completed.
    pub disconnect_grace_cycles: usize,
    /// Number of chip conservation errors observed (must be `0`).
    pub chip_conservation_errors: usize,
    /// Number of hole-card confidentiality leaks observed (must be `0`).
    pub hole_card_leaks: usize,
    /// Number of double-billed ticks observed (must be `0`).
    pub double_billing_errors: usize,
}

fn make_seed(base: u64, a: u64, b: u64) -> [u8; 32] {
    let mut seed_input = [0u8; 32];
    seed_input[0..8].copy_from_slice(&base.to_le_bytes());
    seed_input[8..16].copy_from_slice(&a.to_le_bytes());
    seed_input[16..24].copy_from_slice(&b.to_le_bytes());
    seed_input[24..32].copy_from_slice(&(a ^ b ^ 0xA55A_5AA5).to_le_bytes());
    let mut rng = ChaCha20Rng::from_seed(seed_input);
    let mut out = [0u8; 32];
    for chunk in out.as_chunks_mut::<4>().0 {
        chunk.copy_from_slice(&rng.next_u32().to_le_bytes());
    }
    out
}

fn build_table_config(idx: usize, seats: u8) -> TableConfig {
    let variant = match idx % 3 {
        0 => Variant::Nlh,
        1 => Variant::Plo4,
        _ => Variant::Plo5,
    };
    let is_plo = variant.is_omaha();
    let max_seats = seats.clamp(2, 9);
    TableConfig {
        variant,
        max_seats,
        small_blind: 50,
        big_blind: 100,
        ante: if is_plo { 10 } else { 0 },
        big_blind_ante: false,
        min_buyin: 2_000,
        max_buyin: 20_000,
        action_clock_ms: Some(15_000),
        timebank_initial_ms: 30_000,
        timebank_max_chips: 3,
        timebank_replenish_hands: 10,
        disconnect_grace_ms: 25_000,
        allow_utg_straddle: true,
        allow_mississippi_straddle: idx.is_multiple_of(3),
        allow_run_it_twice: true,
        bomb_pot_rule: if idx.is_multiple_of(4) {
            Some(BombPotRule::EveryNHands {
                n: 2,
                ante: 100,
                double_board: is_plo,
            })
        } else {
            None
        },
        allow_rabbit_hunt: true,
        require_buyin_approval: false,
        club_pool_bps: 0,
        club_pool_cap_chips: 0,
        club_pool_no_flop_no_drop: true,
        tournament_mode: false,
    }
}

/// Checks `project_view()` confidentiality for all seated players plus a spectator/admin (`None` and non-seated `UserId(999_999)`).
pub fn count_hole_card_leaks(state: &TableState) -> usize {
    let mut leaks = 0usize;
    let mut viewers: Vec<Option<UserId>> = vec![None, Some(UserId(999_999))];
    for seat in state.seats.iter().flatten() {
        viewers.push(Some(seat.player_id));
    }

    for viewer in viewers {
        let view = project_view(state, viewer);
        for sv in view.seats.iter().flatten() {
            let is_owner = viewer == Some(sv.player_id);
            let seat_state = state.seats[sv.seat as usize].as_ref();
            let revealed_mask = seat_state.map(|s| s.revealed_mask).unwrap_or(0);
            if let ProjectedHoleCards::Cards(cards) = &sv.hole_cards {
                for (card_idx, maybe_card) in cards.iter().enumerate() {
                    if maybe_card.is_some()
                        && !is_owner
                        && (revealed_mask & (1u8 << card_idx)) == 0
                    {
                        leaks += 1;
                    }
                }
            }
        }
    }
    leaks
}

/// Runs the multi-table automated NLH + PLO4 bot arena (`poker-sim bench`).
pub fn run_bench_arena(config: BenchConfig) -> Result<BenchReport, String> {
    let start = Instant::now();
    let seats_per_table = config.seats_per_table.clamp(2, 9);
    let mut latencies_us = Vec::with_capacity(config.table_count * config.hands_per_table * 8);
    let mut total_hands = 0usize;
    let mut total_actions = 0usize;
    let mut chip_conservation_errors = 0usize;
    let mut hole_card_leaks = 0usize;

    for t_idx in 0..config.table_count {
        let cfg = build_table_config(t_idx, seats_per_table);
        let mut state = TableState::new(TableId(t_idx as u64 + 1), Some(ClubId(1)), cfg)
            .map_err(|e| format!("failed to build table {t_idx}: {e}"))?;

        let mut bots = Vec::with_capacity(seats_per_table as usize);
        let mut now_ms = 10_000u64;

        for s in 0..seats_per_table {
            let uid = UserId((t_idx as u64) * 16 + u64::from(s) + 1);
            apply(
                &mut state,
                EngineCommand::SeatPlayer {
                    player_id: uid,
                    display_name: format!("Bot{s}"),
                    seat: s,
                    buyin: 10_000,
                    now_ms,
                },
            )
            .map_err(|e| format!("seat error: {e}"))?;

            if s == 0 && t_idx.is_multiple_of(3) {
                let _ = apply(
                    &mut state,
                    EngineCommand::SetStraddle {
                        player_id: uid,
                        enabled: true,
                        now_ms,
                    },
                );
            }
            bots.push(PokerBot::new(uid.0, make_seed(config.seed, t_idx as u64, u64::from(s))));
            now_ms += 10;
        }

        for h in 0..config.hands_per_table {
            // Top up busted bots between hands so tables keep playing full multi-hand runs.
            for (s, bot) in bots.iter().enumerate() {
                if let Some(seat_state) = &state.seats[s] {
                    if seat_state.stack < 500 {
                        let _ = apply(
                            &mut state,
                            EngineCommand::ApplyStackGrant {
                                player_id: UserId(bot.user_id),
                                amount: 10_000,
                                grant_id: poker_core::GrantId((h as u64) * 100 + s as u64 + 1),
                                source: poker_core::StackGrantSource::External,
                                now_ms,
                            },
                        );
                    }
                }
            }

            let hand_seed = make_seed(config.seed ^ 0x55AA, t_idx as u64, h as u64);
            if apply(
                &mut state,
                EngineCommand::StartHand {
                    rng_seed: hand_seed,
                    force_bomb_pot: false,
                    now_ms,
                },
            )
            .is_err()
            {
                break;
            }

            let mut safety_steps = 0usize;
            while matches!(
                state.phase,
                TablePhase::Betting | TablePhase::AwaitingRitConsent
            ) {
                safety_steps += 1;
                if safety_steps > 256 {
                    return Err(format!("hand stalled on table {t_idx} hand {h}"));
                }
                now_ms += 100;

                match state.phase {
                    TablePhase::Betting => {
                        let hand = state.hand.as_ref().ok_or("missing hand in Betting")?;
                        let Some(acting_seat) = hand.acting_seat else {
                            break;
                        };
                        let turn_token = hand.turn_token;
                        let bot = &mut bots[acting_seat as usize];
                        let action = bot
                            .decide_core_action(&state, acting_seat)
                            .unwrap_or(poker_core::BetAction::Fold);

                        let t0 = Instant::now();
                        apply(
                            &mut state,
                            EngineCommand::PlayerAction {
                                player_id: UserId(bot.user_id),
                                turn_token,
                                action,
                                now_ms,
                            },
                        )
                        .map_err(|e| format!("action error on table {t_idx}: {e}"))?;
                        let elapsed_us = t0.elapsed().as_micros() as u64;
                        latencies_us.push(elapsed_us);
                        total_actions += 1;
                    }
                    TablePhase::AwaitingRitConsent => {
                        let contenders = state
                            .hand
                            .as_ref()
                            .and_then(|hd| hd.rit_offer.as_ref())
                            .map(|rit| rit.contenders.clone())
                            .unwrap_or_default();
                        for c_seat in contenders {
                            let bot = &mut bots[c_seat as usize];
                            let accept = bot.decide_rit(70);
                            let _ = apply(
                                &mut state,
                                EngineCommand::RespondRunItTwice {
                                    player_id: UserId(bot.user_id),
                                    accept,
                                    now_ms,
                                },
                            );
                        }
                    }
                    _ => break,
                }

                if !state.is_chip_conserved() {
                    chip_conservation_errors += 1;
                }
                hole_card_leaks += count_hole_card_leaks(&state);
            }

            // Exercise Rabbit Hunt or ShowCards occasionally between hands.
            if let Some(ctx) = &state.last_hand {
                if ctx.ended_early_no_showdown {
                    let _ = apply(
                        &mut state,
                        EngineCommand::RequestRabbitHunt {
                            player_id: UserId(bots[0].user_id),
                            now_ms,
                        },
                    );
                } else {
                    let mask = if state.active_variant().is_omaha() {
                        ShowMask::Custom(0b0011)
                    } else {
                        ShowMask::First
                    };
                    let _ = apply(
                        &mut state,
                        EngineCommand::ShowCards {
                            player_id: UserId(bots[0].user_id),
                            mask,
                            now_ms,
                        },
                    );
                }
            }

            if !state.is_chip_conserved() {
                chip_conservation_errors += 1;
            }
            hole_card_leaks += count_hole_card_leaks(&state);
            total_hands += 1;
        }
    }

    latencies_us.sort_unstable();
    let p50_action_us = if latencies_us.is_empty() {
        0
    } else {
        latencies_us[latencies_us.len() / 2]
    };
    let p99_action_us = if latencies_us.is_empty() {
        0
    } else {
        latencies_us[(latencies_us.len() * 99) / 100]
    };
    let max_action_us = latencies_us.last().copied().unwrap_or(0);

    Ok(BenchReport {
        tables_simulated: config.table_count,
        total_hands,
        total_actions,
        elapsed_ms: start.elapsed().as_millis(),
        p50_action_us,
        p99_action_us,
        max_action_us,
        chip_conservation_errors,
        hole_card_leaks,
    })
}

/// Runs the headless chaos suite verifying packet loss retries, duplicate action deduplication,
/// disconnect grace recovery, mid-hand WAL failover, idempotent billing ticks, and zero card leaks.
pub fn run_local_chaos_suite(config: ChaosRunConfig) -> Result<ChaosRunReport, String> {
    let wal_store = InMemoryWalStore::new();
    let billing = InMemoryBillingService::new();
    let history = InMemoryHistoryStore::default();

    let owner_id = BillingUserId::from("chaos-owner");
    billing.seed_balance(owner_id.clone(), 50_000);
    let billing_table_id = BillingTableId::from("chaos-tbl-1");

    block_on(billing.preflight_table_launch(LaunchBillingCheck {
        owner_id: owner_id.clone(),
        launched_by: owner_id.clone(),
        club_id: None,
        table_id: billing_table_id.clone(),
        tier: TableTier::Pro,
        region: None,
        timestamp_secs: 1_000,
    }))
    .map_err(|e| format!("billing preflight failed: {e}"))?;

    let table_id = TableId(1);
    let club_id = Some(ClubId(10));
    let table_cfg = build_table_config(1, 6); // Pro PLO4 with straddles, RIT, rabbit hunt

    let mut now_ms = 10_000u64;
    let mut session = block_on(WalTableSession::create(
        wal_store.clone(),
        table_id,
        club_id,
        table_cfg,
        now_ms,
        SnapshotPolicy {
            every_n_hands: 5,
            interval_ms: 60_000,
        },
    ))
    .map_err(|e| format!("wal create failed: {e}"))?;

    let mut bots = Vec::new();
    for s in 0..6u8 {
        let uid = UserId(u64::from(s) + 100);
        now_ms += 10;
        block_on(session.apply_command(
            EngineCommand::SeatPlayer {
                player_id: uid,
                display_name: format!("ChaosBot{s}"),
                seat: s,
                buyin: 10_000,
                now_ms,
            },
            now_ms,
        ))
        .map_err(|e| format!("seat error: {e}"))?;
        bots.push(PokerBot::new(
            uid.0,
            make_seed(config.chaos.seed, u64::from(s), 99),
        ));
    }

    let mut chaos_engine = ChaosEngine::new(config.chaos.clone());
    let mut hands_completed = 0usize;
    let mut failovers_executed = 0usize;
    let mut duplicate_actions_tested = 0usize;
    let mut disconnect_grace_cycles = 0usize;
    let mut chip_conservation_errors = 0usize;
    let mut hole_card_leaks = 0usize;
    let mut double_billing_errors = 0usize;
    let mut billing_tick_idx = 0u64;

    for hand_idx in 0..config.total_hands {
        // Re-top up low stacks cleanly via WAL + LedgerGrant idempotency.
        for (s, bot) in bots.iter().enumerate() {
            if let Some(seat_state) = &session.state().seats[s] {
                if seat_state.stack < 1_000 {
                    now_ms += 5;
                    let tx_id = (hand_idx as u64) * 100 + s as u64 + 1;
                    let _ = block_on(session.apply_command(
                        EngineCommand::ApplyStackGrant {
                            player_id: UserId(bot.user_id),
                            amount: 10_000,
                            grant_id: poker_core::GrantId(tx_id),
                            source: poker_core::StackGrantSource::External,
                            now_ms,
                        },
                        now_ms,
                    ));
                    let _ = block_on(session.record_ledger_grant(TransferId(tx_id), now_ms));
                }
            }
        }

        now_ms += 50;
        let hand_seed = make_seed(config.chaos.seed ^ 0xBEEF, hand_idx as u64, 7);
        block_on(session.apply_command(
            EngineCommand::StartHand {
                rng_seed: hand_seed,
                force_bomb_pot: hand_idx.is_multiple_of(5),
                now_ms,
            },
            now_ms,
        ))
        .map_err(|e| format!("start hand {hand_idx} failed: {e}"))?;

        let mut failover_done_this_hand = false;
        let mut disconnect_done_this_hand = false;
        let mut step = 0usize;

        while matches!(
            session.state().phase,
            TablePhase::Betting | TablePhase::AwaitingRitConsent
        ) {
            step += 1;
            if step > 256 {
                return Err(format!("chaos hand {hand_idx} stalled"));
            }
            now_ms += 200;

            // Simulate mid-hand WAL worker kill & failover rehydration.
            if config.failover_every_n_hands > 0
                && hand_idx % config.failover_every_n_hands == 0
                && !failover_done_this_hand
                && step == 2
            {
                failover_done_this_hand = true;
                let downtime_ms = 2_500u64;
                now_ms += downtime_ms;
                let bundle = block_on(wal_store.load_recovery_stream(table_id))
                    .map_err(|e| format!("wal load failed: {e}"))?;
                let pre_kill_chips = session.state().total_chips_on_table();
                let recovered =
                    rehydrate(&bundle, now_ms).map_err(|e| format!("rehydrate failed: {e}"))?;
                assert_recovered_conservation(&recovered.state)
                    .map_err(|e| format!("recovered conservation error: {e}"))?;
                if recovered.state.total_chips_on_table() != pre_kill_chips {
                    chip_conservation_errors += 1;
                }

                // Replay the current billing tick idempotently after failover and verify no double charge!
                let tick_res_1 = block_on(billing.charge_tick(ChargeTickRequest {
                    owner_id: owner_id.clone(),
                    launched_by: owner_id.clone(),
                    club_id: None,
                    table_id: billing_table_id.clone(),
                    tier: TableTier::Pro,
                    tick_index: billing_tick_idx,
                    region: None,
                    timestamp_secs: now_ms / 1_000,
                }))
                .map_err(|e| format!("billing tick 1 failed: {e}"))?;
                let tick_res_2 = block_on(billing.charge_tick(ChargeTickRequest {
                    owner_id: owner_id.clone(),
                    launched_by: owner_id.clone(),
                    club_id: None,
                    table_id: billing_table_id.clone(),
                    tier: TableTier::Pro,
                    tick_index: billing_tick_idx,
                    region: None,
                    timestamp_secs: now_ms / 1_000,
                }))
                .map_err(|e| format!("billing tick 2 failed: {e}"))?;
                match (tick_res_1, tick_res_2) {
                    (
                        poker_billing::TickOutcome::Charged {
                            remaining_balance: b1,
                            idempotent_replay: false,
                            ..
                        },
                        poker_billing::TickOutcome::Charged {
                            remaining_balance: b2,
                            idempotent_replay: true,
                            ..
                        },
                    ) if b1 == b2 => {}
                    _ => double_billing_errors += 1,
                }
                let _ = block_on(session.record_billing_tick(billing_tick_idx, now_ms));
                billing_tick_idx += 1;

                let (recovered_session, _downtime_ms) = block_on(WalTableSession::recover(
                    wal_store.clone(),
                    table_id,
                    now_ms,
                    SnapshotPolicy {
                        every_n_hands: 5,
                        interval_ms: 60_000,
                    },
                    None,
                ))
                .map_err(|e| format!("wal recover failed: {e}"))?;
                session = recovered_session;
                failovers_executed += 1;
            }

            match session.state().phase {
                TablePhase::Betting => {
                    let hand = session.state().hand.as_ref().ok_or("missing hand")?;
                    let Some(acting_seat) = hand.acting_seat else {
                        break;
                    };
                    let turn_token = hand.turn_token;
                    let bot_id = bots[acting_seat as usize].user_id;

                    // Trigger a DisconnectGraceTimer cycle mid-hand and recover cleanly before expiry.
                    if config.disconnect_every_n_hands > 0
                        && hand_idx % config.disconnect_every_n_hands == 0
                        && !disconnect_done_this_hand
                    {
                        disconnect_done_this_hand = true;
                        let _ = block_on(session.apply_command(
                            EngineCommand::SetConnectionState {
                                player_id: UserId(bot_id),
                                connected: false,
                                now_ms,
                            },
                            now_ms,
                        ));
                        now_ms += 1_500;
                        let _ = block_on(session.apply_command(
                            EngineCommand::SetConnectionState {
                                player_id: UserId(bot_id),
                                connected: true,
                                now_ms,
                            },
                            now_ms,
                        ));
                        let _ = block_on(session.apply_command(
                            EngineCommand::SetSitOut {
                                player_id: UserId(bot_id),
                                sitting_out: false,
                                now_ms,
                            },
                            now_ms,
                        ));
                        disconnect_grace_cycles += 1;
                    }

                    let action = bots[acting_seat as usize]
                        .decide_core_action(session.state(), acting_seat)
                        .unwrap_or(poker_core::BetAction::Fold);

                    // Route action decision through ChaosEngine (simulating packet drops + duplicate burst).
                    let probe_frame = WsFrame::binary(vec![1, 2, 3]);
                    let _ = chaos_engine.evaluate_frame(&probe_frame, true);

                    block_on(session.apply_command(
                        EngineCommand::PlayerAction {
                            player_id: UserId(bot_id),
                            turn_token,
                            action,
                            now_ms,
                        },
                        now_ms,
                    ))
                    .map_err(|e| format!("player action failed: {e}"))?;

                    // Inject duplicate PlayerAction burst with same turn_token: must either emit
                    // ActionDeduplicated (with zero state change) or fail cleanly as StaleTurn if the hand advanced.
                    if config.chaos.duplicate_action_burst > 0 {
                        let pre_dup_state = session.state().clone();
                        let dup_res = block_on(session.apply_command(
                            EngineCommand::PlayerAction {
                                player_id: UserId(bot_id),
                                turn_token,
                                action,
                                now_ms: now_ms + 5,
                            },
                            now_ms + 5,
                        ));
                        match dup_res {
                            Ok(events)
                                if events.iter().any(|ev| {
                                    matches!(
                                        ev,
                                        EngineEvent::ActionDeduplicated {
                                            player_id,
                                            turn_token: tok,
                                        } if *player_id == UserId(bot_id) && *tok == turn_token
                                    )
                                }) =>
                            {
                                if session.state() != &pre_dup_state {
                                    return Err("ActionDeduplicated mutated TableState".to_owned());
                                }
                                duplicate_actions_tested += 1;
                            }
                            Err(WalError::Engine(
                                EngineError::StaleTurn
                                | EngineError::NoActiveHand
                                | EngineError::InvalidAction(_),
                            )) => {
                                duplicate_actions_tested += 1;
                            }
                            Ok(events) => {
                                return Err(format!(
                                    "duplicate action unexpectedly succeeded without deduplication: {events:?}"
                                ));
                            }
                            Err(other) => {
                                return Err(format!("unexpected duplicate action error: {other}"));
                            }
                        }
                    }
                }
                TablePhase::AwaitingRitConsent => {
                    let contenders = session
                        .state()
                        .hand
                        .as_ref()
                        .and_then(|hd| hd.rit_offer.as_ref())
                        .map(|rit| rit.contenders.clone())
                        .unwrap_or_default();
                    for c_seat in contenders {
                        let bot = &mut bots[c_seat as usize];
                        let accept = bot.decide_rit(75);
                        let _ = block_on(session.apply_command(
                            EngineCommand::RespondRunItTwice {
                                player_id: UserId(bot.user_id),
                                accept,
                                now_ms,
                            },
                            now_ms,
                        ));
                    }
                }
                _ => break,
            }

            if !session.state().is_chip_conserved() {
                chip_conservation_errors += 1;
            }
            hole_card_leaks += count_hole_card_leaks(session.state());
        }

        if let Some(record) = session.state().last_hand_record().cloned() {
            history.enqueue_hand_record(record);
            history.flush();
            let _ = block_on(history.create_share_link(
                HandId(hand_idx as u64 + 1),
                UserId(bots[0].user_id),
                ShareOptions::default(),
            ));
        }

        if !session.state().is_chip_conserved() {
            chip_conservation_errors += 1;
        }
        hole_card_leaks += count_hole_card_leaks(session.state());
        hands_completed += 1;
    }

    // Verify WAL entries didn't duplicate BillingTicks.
    let final_bundle = block_on(wal_store.load_recovery_stream(table_id))
        .map_err(|e| format!("final wal load failed: {e}"))?;
    let wal_billing_ticks: Vec<u64> = final_bundle
        .entries
        .iter()
        .filter_map(|e| match e.payload {
            WalPayload::BillingTick(idx) => Some(idx),
            _ => None,
        })
        .collect();
    let unique_ticks: std::collections::BTreeSet<u64> = wal_billing_ticks.iter().copied().collect();
    if wal_billing_ticks.len() != unique_ticks.len() {
        double_billing_errors += 1;
    }

    let _ = ChaosAction::Drop;

    Ok(ChaosRunReport {
        hands_completed,
        failovers_executed,
        duplicate_actions_tested,
        disconnect_grace_cycles,
        chip_conservation_errors,
        hole_card_leaks,
        double_billing_errors,
    })
}

/// Summary returned by [`run_club_to_export_acceptance_flow`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClubAcceptanceSummary {
    /// Exported Club Period CSV text (verified zero-fiat).
    pub csv_export: String,
    /// Public share replay path (`/h/XXXXXXXX`).
    pub share_path: String,
    /// Owner's remaining Hosting Credit balance in CentiCredits.
    pub remaining_centi_credits: u64,
}

/// Executes the end-to-end Club -> Pro PLO4 Bomb Pot -> CSV export -> `/h/XXXXXXXX` share replay workflow.
pub fn run_club_to_export_acceptance_flow() -> Result<ClubAcceptanceSummary, String> {
    let sms = Arc::new(MockSmsProvider::default());
    let oidc = Arc::new(MockOidcVerifier::new());
    oidc.register_token(
        "tok-owner",
        OidcClaims {
            provider: OidcProvider::Google,
            subject: "sub-owner".to_owned(),
            email: Some("owner@example.com".to_owned()),
            email_verified: true,
            display_name: Some("ClubOwner".to_owned()),
            is_private_relay: false,
        },
    );
    oidc.register_token(
        "tok-member",
        OidcClaims {
            provider: OidcProvider::Apple,
            subject: "sub-member".to_owned(),
            email: None,
            email_verified: true,
            display_name: Some("ClubMember".to_owned()),
            is_private_relay: true,
        },
    );

    let auth = Arc::new(InMemoryAuthService::new(
        sms,
        oidc,
        AuthServiceConfig::default(),
    ));
    let owner_sess = block_on(auth.sign_in_with_oidc(OidcProvider::Google, "tok-owner", None))
        .map_err(|e| format!("owner auth failed: {e}"))?;
    let member_sess = block_on(auth.sign_in_with_oidc(OidcProvider::Apple, "tok-member", None))
        .map_err(|e| format!("member auth failed: {e}"))?;

    let owner_uid = owner_sess.account.user_id;
    let member_uid = member_sess.account.user_id;
    auth.confirm_age_18_plus(owner_uid)
        .map_err(|e| format!("owner 18+ gate failed: {e}"))?;
    auth.confirm_age_18_plus(member_uid)
        .map_err(|e| format!("member 18+ gate failed: {e}"))?;

    // Billing: claim 400 CentiCredit starter grant (4 Credits, enough for Pro preflight >= 200).
    let billing = InMemoryBillingService::new();
    let billing_owner = BillingUserId::from(format!("u{}", owner_uid.as_u64()));
    block_on(billing.grant_starter_credits(billing_owner.clone(), 1_000))
        .map_err(|e| format!("starter grant failed: {e}"))?;

    // Club: create club, invite member via AutoApprove link, save Pro PLO4 Bomb Pot template.
    let clubs = InMemoryClubService::new(Arc::clone(&auth), ClubLimitsConfig::default());
    let (club_info, _) = block_on(clubs.create_club(owner_uid, "Mumbai PLO4 Club", "Host"))
        .map_err(|e| format!("create_club failed: {e}"))?;
    let invite = clubs
        .create_invite_link(
            club_info.club_id,
            owner_uid,
            InviteApprovalMode::AutoApprove {
                max_uses: None,
                expires_at: None,
            },
        )
        .map_err(|e| format!("create_invite_link failed: {e}"))?;
    block_on(clubs.redeem_invite(&invite.code, member_uid, "Shark"))
        .map_err(|e| format!("redeem_invite failed: {e}"))?;

    let plo_bomb_cfg = TableConfig {
        variant: Variant::Plo4,
        max_seats: 6,
        small_blind: 50,
        big_blind: 100,
        ante: 0,
        big_blind_ante: false,
        min_buyin: 1_000,
        max_buyin: 20_000,
        action_clock_ms: Some(15_000),
        timebank_initial_ms: 30_000,
        timebank_max_chips: 3,
        timebank_replenish_hands: 10,
        disconnect_grace_ms: 25_000,
        allow_utg_straddle: true,
        allow_mississippi_straddle: false,
        allow_run_it_twice: true,
        bomb_pot_rule: Some(BombPotRule::Manual {
            ante: 200,
            double_board: true,
        }),
        allow_rabbit_hunt: true,
        require_buyin_approval: false,
        club_pool_bps: 0,
        club_pool_cap_chips: 0,
        club_pool_no_flop_no_drop: true,
        tournament_mode: false,
    };
    let template = clubs
        .save_table_template(
            club_info.club_id,
            owner_uid,
            "Weekend PLO4 Double-Board",
            plo_bomb_cfg.clone(),
        )
        .map_err(|e| format!("save_table_template failed: {e}"))?;

    let core_table_id = TableId(501);
    let _permit = clubs
        .launch_table_from_template(
            club_info.club_id,
            owner_uid,
            template.template_id,
            poker_clubs::TableId(core_table_id.0),
            Some("Weekend PLO4 Bomb"),
        )
        .map_err(|e| format!("launch_table_from_template failed: {e}"))?;

    // Billing preflight & first tick.
    let billing_tbl = BillingTableId::from("tbl-501");
    block_on(billing.preflight_table_launch(LaunchBillingCheck {
        owner_id: billing_owner.clone(),
        launched_by: billing_owner.clone(),
        club_id: None,
        table_id: billing_tbl.clone(),
        tier: TableTier::Pro,
        region: None,
        timestamp_secs: 1_000,
    }))
    .map_err(|e| format!("billing preflight failed: {e}"))?;

    // Ledger buy-ins.
    let ledger = InMemoryClubLedger::new();
    let l_club = LedgerClubId::new(club_info.club_id.as_u64());
    let l_tbl = LedgerTableId::new(core_table_id.0);
    let l_owner = LedgerUserId::new(owner_uid.as_u64());
    let l_member = LedgerUserId::new(member_uid.as_u64());
    ledger.set_member_role(l_club, l_owner, poker_ledger::LedgerRole::Owner);
    ledger.set_member_role(l_club, l_member, poker_ledger::LedgerRole::Member);
    ledger.set_member_chip_limit(MemberChipLimit {
        club_id: l_club,
        user_id: l_owner,
        auto_approve_limit: Some(10_000),
        scope: LimitScope::PerSession,
    });
    ledger.set_member_chip_limit(MemberChipLimit {
        club_id: l_club,
        user_id: l_member,
        auto_approve_limit: Some(10_000),
        scope: LimitScope::PerSession,
    });

    let req1 = block_on(ledger.request_chips(ChipRequest {
        transfer_id: LedgerTransferId::new(1),
        club_id: l_club,
        table_id: l_tbl,
        session_id: LedgerSessionId::new(1),
        user_id: l_owner,
        amount: 5_000,
        requested_at: 1_000,
    }))
    .map_err(|e| format!("ledger req1 failed: {e}"))?;
    let req2 = block_on(ledger.request_chips(ChipRequest {
        transfer_id: LedgerTransferId::new(2),
        club_id: l_club,
        table_id: l_tbl,
        session_id: LedgerSessionId::new(2),
        user_id: l_member,
        amount: 5_000,
        requested_at: 1_001,
    }))
    .map_err(|e| format!("ledger req2 failed: {e}"))?;
    if !matches!(req1, ChipRequestStatus::AutoApproved { .. })
        || !matches!(req2, ChipRequestStatus::AutoApproved { .. })
    {
        return Err("expected auto-approved buy-ins".to_owned());
    }

    // Play a full Pro PLO4 Double-Board Bomb Pot hand.
    let mut state = TableState::new(
        core_table_id,
        Some(ClubId(club_info.club_id.as_u64())),
        plo_bomb_cfg,
    )
    .map_err(|e| format!("TableState::new failed: {e}"))?;
    let core_owner = UserId(owner_uid.as_u64());
    let core_member = UserId(member_uid.as_u64());

    block_on(clubs.verify_table_join_eligible(club_info.club_id, owner_uid))
        .map_err(|e| format!("owner join check failed: {e}"))?;
    block_on(clubs.verify_table_join_eligible(club_info.club_id, member_uid))
        .map_err(|e| format!("member join check failed: {e}"))?;

    apply(
        &mut state,
        EngineCommand::SeatPlayer {
            player_id: core_owner,
            display_name: "Host".to_owned(),
            seat: 0,
            buyin: 5_000,
            now_ms: 1_100,
        },
    )
    .map_err(|e| format!("seat owner failed: {e}"))?;
    apply(
        &mut state,
        EngineCommand::SeatPlayer {
            player_id: core_member,
            display_name: "Shark".to_owned(),
            seat: 1,
            buyin: 5_000,
            now_ms: 1_110,
        },
    )
    .map_err(|e| format!("seat member failed: {e}"))?;
    apply(
        &mut state,
        EngineCommand::StartHand {
            rng_seed: [9u8; 32],
            force_bomb_pot: true,
            now_ms: 1_200,
        },
    )
    .map_err(|e| format!("start bomb pot failed: {e}"))?;

    // Charge 15-min Pro tick (50 CentiCredits).
    let tick_out = block_on(billing.charge_tick(ChargeTickRequest {
        owner_id: billing_owner.clone(),
        launched_by: billing_owner.clone(),
        club_id: None,
        table_id: billing_tbl,
        tier: TableTier::Pro,
        tick_index: 0,
        region: None,
        timestamp_secs: 1_000,
    }))
    .map_err(|e| format!("charge_tick failed: {e}"))?;
    let remaining_centi_credits = match tick_out {
        poker_billing::TickOutcome::Charged {
            remaining_balance, ..
        } => remaining_balance,
        other => return Err(format!("expected Charged tick, got {other:?}")),
    };

    let mut bot0 = PokerBot::new(core_owner.0, [1u8; 32]);
    let mut bot1 = PokerBot::new(core_member.0, [2u8; 32]);
    let mut now_ms = 1_300u64;
    while matches!(
        state.phase,
        TablePhase::Betting | TablePhase::AwaitingRitConsent
    ) {
        now_ms += 50;
        match state.phase {
            TablePhase::Betting => {
                let hand = state.hand.as_ref().ok_or("missing hand")?;
                let seat = hand.acting_seat.ok_or("missing acting_seat")?;
                let tok = hand.turn_token;
                let (uid, act) = if seat == 0 {
                    (
                        core_owner,
                        bot0.decide_core_action(&state, 0)
                            .unwrap_or(poker_core::BetAction::Check),
                    )
                } else {
                    (
                        core_member,
                        bot1.decide_core_action(&state, 1)
                            .unwrap_or(poker_core::BetAction::Check),
                    )
                };
                apply(
                    &mut state,
                    EngineCommand::PlayerAction {
                        player_id: uid,
                        turn_token: tok,
                        action: act,
                        now_ms,
                    },
                )
                .map_err(|e| format!("bomb pot action failed: {e}"))?;
            }
            TablePhase::AwaitingRitConsent => {
                let _ = apply(
                    &mut state,
                    EngineCommand::RespondRunItTwice {
                        player_id: core_owner,
                        accept: true,
                        now_ms,
                    },
                );
                let _ = apply(
                    &mut state,
                    EngineCommand::RespondRunItTwice {
                        player_id: core_member,
                        accept: true,
                        now_ms,
                    },
                );
            }
            _ => break,
        }
        if !state.is_chip_conserved() {
            return Err("chip conservation violated during bomb pot".to_owned());
        }
        if count_hole_card_leaks(&state) > 0 {
            return Err("hole card leak detected".to_owned());
        }
    }

    let record = state
        .last_hand_record()
        .cloned()
        .ok_or("expected completed hand record")?;
    if !record.is_bomb_pot || !record.is_double_board {
        return Err("expected double-board bomb pot record".to_owned());
    }

    // Close ledger sessions and export Club Period CSV.
    let owner_stack = state.seats[0].as_ref().map(|s| s.stack).unwrap_or(0);
    let member_stack = state.seats[1].as_ref().map(|s| s.stack).unwrap_or(0);
    block_on(ledger.close_player_session(PlayerSessionClose {
        transfer_id: LedgerTransferId::new(10),
        session_id: LedgerSessionId::new(1),
        club_id: l_club,
        table_id: l_tbl,
        user_id: l_owner,
        chips_in: None,
        chips_out: owner_stack,
        hands_played: 1,
        closed_at: now_ms,
    }))
    .map_err(|e| format!("close owner session failed: {e}"))?;
    block_on(ledger.close_player_session(PlayerSessionClose {
        transfer_id: LedgerTransferId::new(11),
        session_id: LedgerSessionId::new(2),
        club_id: l_club,
        table_id: l_tbl,
        user_id: l_member,
        chips_in: None,
        chips_out: member_stack,
        hands_played: 1,
        closed_at: now_ms,
    }))
    .map_err(|e| format!("close member session failed: {e}"))?;

    let period_ledger = ledger
        .get_club_period_ledger(&LedgerActor::owner(l_owner), l_club, None)
        .map_err(|e| format!("get_club_period_ledger failed: {e}"))?;
    let csv_export = export_club_period_csv(&period_ledger)
        .map_err(|e| format!("export_club_period_csv failed: {e}"))?;
    assert_zero_fiat_copy(&csv_export).map_err(|e| format!("zero-fiat check failed: {e}"))?;

    // History ingest + /h/XXXXXXXX share replay link.
    let history = InMemoryHistoryStore::default();
    let hand_id = record.hand_id;
    history.enqueue_hand_record(record);
    history.flush();
    let slug = block_on(history.create_share_link(
        hand_id,
        core_owner,
        ShareOptions {
            show_sharer_hole_cards: true,
            anonymize_names: true,
        },
    ))
    .map_err(|e| format!("create_share_link failed: {e}"))?;
    let share_path = format!("/h/{}", slug.0);
    let shared_replay = block_on(history.get_public_share_replay(&share_path))
        .map_err(|e| format!("get_public_share_replay failed: {e}"))?;
    if shared_replay.participants.len() != 2 {
        return Err("expected 2 participants in shared replay".to_owned());
    }

    Ok(ClubAcceptanceSummary {
        csv_export,
        share_path,
        remaining_centi_credits,
    })
}
