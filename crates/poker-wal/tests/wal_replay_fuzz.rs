//! Layer 1 deterministic WAL replay fuzzing, every-sequence crash/recovery, and malformed-byte
//! decoder resilience tests for `poker-wal`.

use std::collections::BTreeSet;
use std::future::Future;
use std::task::{Context, Poll, Waker};

use poker_core::{
    apply, BetAction, ClubId, EngineCommand, HandId, HandSeedProof, SeedContribution, ShowMask,
    TableConfig, TableId, TablePhase, TableState, UserId, Variant,
};
use poker_wal::{
    assert_recovered_conservation, compress_bytes, crc32, decode_sealed_snapshot, decode_snapshot,
    decode_wal_frames, decompress_bytes, encode_sealed_snapshot, encode_snapshot, encode_wal_frame,
    rehydrate, rehydrate_encrypted, ChaCha20HmacCipher, InMemoryKmsKeyProvider, InMemoryWalStore,
    KeyId, RecoveryBundle, SnapshotPolicy, TransferId, WalEntry, WalError, WalPayload, WalStore,
    WalTableSession,
};

fn block_on<F: Future>(fut: F) -> F::Output {
    let mut cx = Context::from_waker(Waker::noop());
    let mut pinned = Box::pin(fut);
    loop {
        match pinned.as_mut().poll(&mut cx) {
            Poll::Ready(out) => return out,
            Poll::Pending => std::thread::yield_now(),
        }
    }
}

/// Deterministic SplitMix64 PRNG so every run is 100% reproducible without external crates.
#[derive(Clone, Debug)]
struct Rng(u64);

impl Rng {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn gen_range(&mut self, upper_exclusive: u64) -> u64 {
        assert!(upper_exclusive > 0);
        self.next_u64() % upper_exclusive
    }

    fn next_bool(&mut self) -> bool {
        (self.next_u64() & 1) == 1
    }

    fn seed32(&mut self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for chunk in out.as_chunks_mut::<8>().0 {
            chunk.copy_from_slice(&self.next_u64().to_le_bytes());
        }
        out
    }

    fn fill_bytes(&mut self, buf: &mut [u8]) {
        let mut i = 0;
        while i < buf.len() {
            let word = self.next_u64().to_le_bytes();
            let take = (buf.len() - i).min(8);
            buf[i..i + take].copy_from_slice(&word[..take]);
            i += take;
        }
    }
}

#[derive(Clone, Debug)]
enum ScriptMode {
    /// Drive players all-in (via raises / pot-limit raises) so RIT offer triggers, then respond.
    ForceRit { accept_all: bool },
    /// Mix checks/calls/raises/folds with at least one mid-hand disconnect & reconnect.
    DisconnectReconnect,
    /// Multi-street betting with randomized legal actions (plus occasional disconnects/pre-actions).
    SeededMix,
    /// Tournament scenario exercising `UpdateBlinds` and `SetPauseAfterHand` mid-hand.
    TournamentLifecycle,
}

#[derive(Clone, Debug)]
struct Scenario {
    name: &'static str,
    table_id: TableId,
    variant: Variant,
    num_seats: u8,
    club_pool_bps: u16,
    club_pool_cap_chips: u64,
    club_pool_no_flop_no_drop: bool,
    allow_rit: bool,
    tournament_mode: bool,
    ante: u64,
    big_blind_ante: bool,
    buyin: u64,
    rng_seed: u64,
    mode: ScriptMode,
}

fn build_config(s: &Scenario) -> TableConfig {
    let max_seats = s.num_seats.max(2);
    TableConfig {
        variant: s.variant,
        max_seats,
        small_blind: 50,
        big_blind: 100,
        ante: s.ante,
        big_blind_ante: s.big_blind_ante,
        min_buyin: 1_000,
        max_buyin: 50_000,
        action_clock_ms: Some(15_000),
        timebank_initial_ms: 20_000,
        timebank_max_chips: 3,
        timebank_replenish_hands: 10,
        disconnect_grace_ms: 25_000,
        allow_utg_straddle: false,
        allow_mississippi_straddle: false,
        allow_run_it_twice: s.allow_rit,
        bomb_pot_rule: None,
        allow_rabbit_hunt: true,
        require_buyin_approval: false,
        club_pool_bps: s.club_pool_bps,
        club_pool_cap_chips: s.club_pool_cap_chips,
        club_pool_no_flop_no_drop: s.club_pool_no_flop_no_drop,
        tournament_mode: s.tournament_mode,
    }
}

fn compute_pot_limit_max_raise_to(state: &TableState, seat_idx: usize) -> u64 {
    let hand = state.hand.as_ref().expect("active hand");
    let seat = state.seats[seat_idx].as_ref().expect("occupied seat");
    let to_call = hand.current_bet.saturating_sub(seat.street_bet);
    let pots_total: u64 = hand.pots.iter().map(|p| p.amount).sum();
    let street_bets: u64 = state
        .seats
        .iter()
        .flatten()
        .map(|s| s.street_bet)
        .sum();
    let pot_after_call = pots_total
        .saturating_add(hand.dead_pot)
        .saturating_add(street_bets)
        .saturating_add(to_call);
    let raw_max = hand.current_bet.saturating_add(pot_after_call);
    let stack_cap = seat.street_bet.saturating_add(seat.stack);
    raw_max.min(stack_cap)
}

fn try_bet_action(
    state: &TableState,
    player_id: UserId,
    turn_token: u64,
    action: BetAction,
    ts: u64,
) -> Option<EngineCommand> {
    let mut probe = state.clone();
    let cmd = EngineCommand::PlayerAction {
        player_id,
        turn_token,
        action,
        now_ms: ts,
    };
    if apply(&mut probe, cmd.clone()).is_ok() {
        Some(cmd)
    } else {
        None
    }
}

fn pick_action_command(
    state: &TableState,
    mode: &ScriptMode,
    rng: &mut Rng,
    ts: u64,
) -> EngineCommand {
    let hand = state.hand.as_ref().expect("active hand");
    let seat_idx = hand.acting_seat.expect("acting seat") as usize;
    let seat = state.seats[seat_idx].as_ref().expect("occupied seat");
    let player_id = seat.player_id;
    let turn_token = hand.turn_token;
    let to_call = hand.current_bet.saturating_sub(seat.street_bet);
    let max_to = seat.street_bet.saturating_add(seat.stack);
    let bb = state.config.big_blind;

    let candidates: Vec<BetAction> = match mode {
        ScriptMode::ForceRit { .. } => {
            let raise_to = if state.config.variant.is_omaha() {
                compute_pot_limit_max_raise_to(state, seat_idx)
            } else {
                max_to
            };
            if hand.current_bet == 0 {
                vec![BetAction::Bet(raise_to), BetAction::Check]
            } else if raise_to > hand.current_bet {
                vec![BetAction::RaiseTo(raise_to), BetAction::Call]
            } else {
                vec![BetAction::Call]
            }
        }
        ScriptMode::DisconnectReconnect | ScriptMode::TournamentLifecycle | ScriptMode::SeededMix => {
            let roll = rng.gen_range(100);
            if to_call == 0 {
                if roll < 55 {
                    vec![BetAction::Check]
                } else if roll < 85 {
                    let amt = bb.saturating_mul(1 + rng.gen_range(3)).min(seat.stack);
                    vec![BetAction::Bet(amt), BetAction::Check]
                } else {
                    let amt = if state.config.variant.is_omaha() {
                        compute_pot_limit_max_raise_to(state, seat_idx)
                    } else {
                        seat.stack.min(bb.saturating_mul(6))
                    };
                    vec![BetAction::Bet(amt), BetAction::Check]
                }
            } else if roll < 18 {
                vec![BetAction::Fold, BetAction::Call]
            } else if roll < 75 {
                vec![BetAction::Call]
            } else {
                let min_raise_to = hand
                    .current_bet
                    .saturating_add(hand.min_raise_increment.max(bb));
                let target = if state.config.variant.is_omaha() {
                    compute_pot_limit_max_raise_to(state, seat_idx)
                } else {
                    min_raise_to.saturating_add(rng.gen_range(3) * bb).min(max_to)
                };
                vec![BetAction::RaiseTo(target), BetAction::Call]
            }
        }
    };

    for action in candidates {
        if let Some(cmd) = try_bet_action(state, player_id, turn_token, action, ts) {
            return cmd;
        }
    }
    EngineCommand::PlayerAction {
        player_id,
        turn_token,
        action: if to_call == 0 {
            BetAction::Check
        } else {
            BetAction::Call
        },
        now_ms: ts,
    }
}

fn shift_command_time(cmd: &EngineCommand, delta: u64) -> EngineCommand {
    let mut shifted = cmd.clone();
    match &mut shifted {
        EngineCommand::SeatPlayer { now_ms, .. }
        | EngineCommand::StandUp { now_ms, .. }
        | EngineCommand::SetSitOut { now_ms, .. }
        | EngineCommand::SetStraddle { now_ms, .. }
        | EngineCommand::QueueBombPot { now_ms, .. }
        | EngineCommand::JoinWaitlist { now_ms, .. }
        | EngineCommand::ClaimWaitlistSeat { now_ms, .. }
        | EngineCommand::ApplyStackGrant { now_ms, .. }
        | EngineCommand::AdjustStack { now_ms, .. }
        | EngineCommand::StartHand { now_ms, .. }
        | EngineCommand::PlayerAction { now_ms, .. }
        | EngineCommand::SetPreAction { now_ms, .. }
        | EngineCommand::RespondRunItTwice { now_ms, .. }
        | EngineCommand::ShowCards { now_ms, .. }
        | EngineCommand::RequestRabbitHunt { now_ms, .. }
        | EngineCommand::SetConnectionState { now_ms, .. }
        | EngineCommand::PauseTable { now_ms, .. }
        | EngineCommand::ResumeTable { now_ms, .. }
        | EngineCommand::UpdateRules { now_ms, .. }
        | EngineCommand::Tick { now_ms, .. }
        | EngineCommand::ManagerKick { now_ms, .. }
        | EngineCommand::ActivateTimebank { now_ms, .. }
        | EngineCommand::ClearFinishedHand { now_ms, .. }
        | EngineCommand::UpdateBlinds { now_ms, .. }
        | EngineCommand::SetPauseAfterHand { now_ms, .. } => {
            *now_ms = now_ms.saturating_add(delta);
        }
    }
    shifted
}

fn finish_hand_with_checks(
    session: &mut WalTableSession<InMemoryWalStore>,
    mut ts: u64,
    accept_rit: bool,
    scenario_name: &str,
) {
    let mut steps = 0usize;
    while session.state().hand.is_some() {
        steps += 1;
        assert!(
            steps <= 200,
            "hand got stuck after recovery in scenario {scenario_name} (phase={:?})",
            session.state().phase
        );
        if session.state().phase == TablePhase::AwaitingRitConsent {
            let pending_pid = session
                .state()
                .hand
                .as_ref()
                .and_then(|h| h.rit_offer.as_ref())
                .and_then(|r| r.responses.iter().find(|(_, resp)| resp.is_none()))
                .map(|(seat, _)| {
                    session.state().seats[*seat as usize]
                        .as_ref()
                        .unwrap()
                        .player_id
                })
                .expect("pending RIT responder");
            block_on(session.apply_command(
                EngineCommand::RespondRunItTwice {
                    player_id: pending_pid,
                    accept: accept_rit,
                    now_ms: ts,
                },
                ts,
            ))
            .unwrap();
        } else {
            let hand = session.state().hand.as_ref().unwrap();
            let seat_idx = hand.acting_seat.expect("acting seat") as usize;
            let seat = session.state().seats[seat_idx].as_ref().unwrap();
            let pid = seat.player_id;
            let tok = hand.turn_token;
            // Reconnect if disconnected so completion path doesn't stall on grace wait.
            if !seat.connected {
                block_on(session.apply_command(
                    EngineCommand::SetConnectionState {
                        player_id: pid,
                        connected: true,
                        now_ms: ts,
                    },
                    ts,
                ))
                .unwrap();
                ts += 10;
            }
            let action = if session.state().hand.as_ref().unwrap().current_bet
                > session.state().seats[seat_idx].as_ref().unwrap().street_bet
            {
                BetAction::Call
            } else {
                BetAction::Check
            };
            block_on(session.apply_command(
                EngineCommand::PlayerAction {
                    player_id: pid,
                    turn_token: tok,
                    action,
                    now_ms: ts,
                },
                ts,
            ))
            .unwrap();
        }
        assert!(
            session.state().is_chip_conserved(),
            "chip conservation broken while completing hand in {scenario_name}"
        );
        ts += 20;
    }
}

struct RecordedRun {
    entries: Vec<WalEntry>,
    states_at_seq: Vec<TableState>,
    saw_rit_offer: bool,
    saw_disconnect: bool,
    saw_reconnect: bool,
    final_state: TableState,
}

fn record_scenario(s: &Scenario) -> RecordedRun {
    let mut rng = Rng::new(s.rng_seed);
    let store = InMemoryWalStore::new();
    let cfg = build_config(s);
    let policy = SnapshotPolicy {
        every_n_hands: 0,
        interval_ms: 0,
    };

    let mut ts = 10_000u64;
    let mut session = block_on(WalTableSession::create(
        store.clone(),
        s.table_id,
        Some(ClubId(7)),
        cfg,
        ts,
        policy,
    ))
    .unwrap();
    let mut states_at_seq = vec![session.state().clone()];
    ts += 10;

    for seat in 0..s.num_seats {
        block_on(session.apply_command(
            EngineCommand::SeatPlayer {
                player_id: UserId(u64::from(seat) + 1),
                display_name: format!("P{}", seat + 1),
                seat,
                buyin: s.buyin,
                now_ms: ts,
            },
            ts,
        ))
        .unwrap();
        states_at_seq.push(session.state().clone());
        ts += 10;
    }

    // Exercise non-command WAL metadata payloads on selected scenarios.
    if s.table_id.0.is_multiple_of(3) {
        let proof = HandSeedProof {
            server_seed: "11".repeat(32),
            server_commit: "22".repeat(32),
            final_seed: "33".repeat(32),
            contributions: vec![SeedContribution {
                player_id: UserId(1),
                seat: 0,
                client_commit: "44".repeat(32),
                client_secret: Some("55".repeat(32)),
                verified: true,
            }],
        };
        block_on(session.record_seed_ceremony(HandId(1), proof, ts)).unwrap();
        states_at_seq.push(session.state().clone());
        ts += 10;

        assert!(block_on(session.record_billing_tick(1, ts)).unwrap());
        states_at_seq.push(session.state().clone());
        ts += 10;

        assert!(block_on(session.record_ledger_grant(TransferId(s.table_id.0 * 100 + 1), ts)).unwrap());
        states_at_seq.push(session.state().clone());
        ts += 10;
    }

    block_on(session.apply_command(
        EngineCommand::StartHand {
            rng_seed: rng.seed32(),
            force_bomb_pot: false,
            now_ms: ts,
        },
        ts,
    ))
    .unwrap();
    states_at_seq.push(session.state().clone());
    ts += 50;

    let mut saw_rit_offer = false;
    let mut saw_disconnect = false;
    let mut saw_reconnect = false;
    let mut did_tournament_updates = false;
    let mut steps = 0usize;

    while session.state().hand.is_some() {
        steps += 1;
        assert!(
            steps <= 120,
            "scenario {} exceeded max steps while generating hand (phase={:?})",
            s.name,
            session.state().phase
        );

        if matches!(s.mode, ScriptMode::TournamentLifecycle) && !did_tournament_updates {
            did_tournament_updates = true;
            block_on(session.apply_command(
                EngineCommand::UpdateBlinds {
                    small_blind: 100,
                    big_blind: 200,
                    ante: if s.big_blind_ante { 200 } else { 50 },
                    big_blind_ante: s.big_blind_ante,
                    now_ms: ts,
                },
                ts,
            ))
            .unwrap();
            states_at_seq.push(session.state().clone());
            ts += 20;

            block_on(session.apply_command(
                EngineCommand::SetPauseAfterHand {
                    paused: true,
                    now_ms: ts,
                },
                ts,
            ))
            .unwrap();
            states_at_seq.push(session.state().clone());
            ts += 20;
        }

        if session.state().phase == TablePhase::AwaitingRitConsent {
            saw_rit_offer = true;
            let accept = match s.mode {
                ScriptMode::ForceRit { accept_all } => accept_all,
                _ => rng.next_bool(),
            };
            let pending_pid = session
                .state()
                .hand
                .as_ref()
                .and_then(|h| h.rit_offer.as_ref())
                .and_then(|r| r.responses.iter().find(|(_, resp)| resp.is_none()))
                .map(|(seat, _)| {
                    session.state().seats[*seat as usize]
                        .as_ref()
                        .unwrap()
                        .player_id
                })
                .expect("pending RIT contender");
            block_on(session.apply_command(
                EngineCommand::RespondRunItTwice {
                    player_id: pending_pid,
                    accept,
                    now_ms: ts,
                },
                ts,
            ))
            .unwrap();
            states_at_seq.push(session.state().clone());
            ts += 40;
            continue;
        }

        // Inject disconnect + reconnect mid-hand on DisconnectReconnect and some SeededMix runs.
        let want_disconnect = matches!(s.mode, ScriptMode::DisconnectReconnect)
            || (matches!(s.mode, ScriptMode::SeededMix) && steps == 2);
        if want_disconnect && !saw_disconnect {
            let actor_seat = session.state().hand.as_ref().unwrap().acting_seat.unwrap() as usize;
            let actor_pid = session.state().seats[actor_seat].as_ref().unwrap().player_id;
            block_on(session.apply_command(
                EngineCommand::SetConnectionState {
                    player_id: actor_pid,
                    connected: false,
                    now_ms: ts,
                },
                ts,
            ))
            .unwrap();
            states_at_seq.push(session.state().clone());
            saw_disconnect = true;
            ts += 150;

            // Advance a small amount within grace period, then reconnect.
            block_on(session.apply_command(
                EngineCommand::SetConnectionState {
                    player_id: actor_pid,
                    connected: true,
                    now_ms: ts,
                },
                ts,
            ))
            .unwrap();
            states_at_seq.push(session.state().clone());
            saw_reconnect = true;
            ts += 50;
            continue;
        }

        let cmd = pick_action_command(session.state(), &s.mode, &mut rng, ts);
        block_on(session.apply_command(cmd, ts)).unwrap();
        states_at_seq.push(session.state().clone());
        ts += 50;
    }

    // Exercise post-hand ShowCards on scenarios with a completed last_hand.
    if session.state().last_hand.is_some() && matches!(s.mode, ScriptMode::SeededMix) {
        let winner_pid = session
            .state()
            .seats
            .iter()
            .flatten()
            .find(|seat| seat.in_hand && !seat.folded)
            .map(|seat| seat.player_id);
        if let Some(pid) = winner_pid {
            let mut probe = session.state().clone();
            let show_cmd = EngineCommand::ShowCards {
                player_id: pid,
                mask: ShowMask::Both,
                now_ms: ts,
            };
            if apply(&mut probe, show_cmd.clone()).is_ok() {
                block_on(session.apply_command(show_cmd, ts)).unwrap();
                states_at_seq.push(session.state().clone());
            }
        }
    }

    let entries = store.all_entries(s.table_id).unwrap();
    assert_eq!(
        entries.len(),
        states_at_seq.len(),
        "entry count must match recorded state snapshots for {}",
        s.name
    );
    assert!(session.state().is_chip_conserved());

    RecordedRun {
        entries,
        states_at_seq,
        saw_rit_offer,
        saw_disconnect,
        saw_reconnect,
        final_state: session.state().clone(),
    }
}

fn verify_every_seq_recovery(s: &Scenario, run: &RecordedRun) -> (usize, usize) {
    let k = run.entries.len();
    let policy = SnapshotPolicy {
        every_n_hands: 0,
        interval_ms: 0,
    };
    let key_provider = InMemoryKmsKeyProvider::new(KeyId(1), [0x5A; 32]);
    let cipher = ChaCha20HmacCipher::new(key_provider);
    let mut checkpoints_tested = 0usize;

    for i in 1..=k {
        let prefix = &run.entries[..i];
        let expected_base = &run.states_at_seq[i - 1];
        let last_entry_ts = prefix.last().unwrap().timestamp_ms;
        let downtime_ms = ((i as u64) * 733) % 5_000 + 100;
        let recovery_now = last_entry_ts + downtime_ms;

        // 1. Frame encode/decode round-trip for every entry in prefix 1..=i.
        let mut framed = Vec::new();
        for entry in prefix {
            let one_frame = encode_wal_frame(entry);
            let decoded_one = decode_wal_frames(&one_frame, false).unwrap();
            assert_eq!(decoded_one.len(), 1);
            assert_eq!(&decoded_one[0], entry);
            framed.extend_from_slice(&one_frame);
        }
        let decoded_all = decode_wal_frames(&framed, false).unwrap();
        assert_eq!(decoded_all.as_slice(), prefix);

        // 2. Crash recovery from an empty store replaying frames 1..=i.
        let fresh_store = InMemoryWalStore::new();
        for entry in prefix {
            block_on(fresh_store.append(entry.clone())).unwrap();
        }
        let bundle = block_on(fresh_store.load_recovery_stream(s.table_id)).unwrap();
        assert!(bundle.snapshot.is_none());
        let recovered = rehydrate(&bundle, recovery_now).unwrap();

        let mut expected_shifted = expected_base.clone();
        expected_shifted.shift_deadlines(downtime_ms);
        assert_eq!(
            recovered.state, expected_shifted,
            "state mismatch recovering {} at seq {i}/{k}",
            s.name
        );
        assert_eq!(recovered.wal_seq, i as u64);
        assert_eq!(recovered.downtime_ms, downtime_ms);
        assert_recovered_conservation(&recovered.state).unwrap();

        // 3. Snapshot encode/decode round-trip (plain on every i, sealed every 3rd i and endpoints).
        let (mut session, session_dt) = block_on(WalTableSession::recover(
            fresh_store.clone(),
            s.table_id,
            recovery_now,
            policy,
            None,
        ))
        .unwrap();
        assert_eq!(session_dt, downtime_ms);
        assert_eq!(session.state(), &expected_shifted);
        assert!(session.state().is_chip_conserved());

        // Save snapshot at `recovery_now` after recovery; `WalTableSession::save_snapshot`
        // adjusts `WalSnapshotData::timestamp_ms` by the unpersisted post-recovery shift so
        // un-shifted state/commands keep their authoritative timestamp and subsequent recoveries
        // preserve prior deadline shifts.
        let use_cipher = i == 1 || i == k || i % 3 == 0;
        block_on(session.save_snapshot(recovery_now, if use_cipher { Some(&cipher) } else { None }))
            .unwrap();
        let snap_bundle = block_on(fresh_store.load_recovery_stream(s.table_id)).unwrap();
        let snap_rec = snap_bundle.snapshot.as_ref().expect("saved snapshot");
        let snap_decoded = if use_cipher {
            decode_sealed_snapshot(snap_rec.table_id, snap_rec.wal_seq, &snap_rec.data, &cipher)
                .unwrap()
        } else {
            decode_snapshot(&snap_rec.data).unwrap()
        };
        assert_eq!(snap_decoded.timestamp_ms, last_entry_ts);
        let materialized = snap_decoded.materialize_state().unwrap();
        assert_eq!(
            materialized, *expected_base,
            "snapshot round-trip mismatch for {} at seq {i}/{k}",
            s.name
        );
        assert!(materialized.is_chip_conserved());

        // Re-encode the decoded snapshot and verify deterministic round-trip equality.
        let reencoded = encode_snapshot(&snap_decoded).unwrap();
        let redecoded = decode_snapshot(&reencoded).unwrap();
        assert_eq!(redecoded, snap_decoded);

        // Verify rehydrate from checkpoint snapshot (plain or encrypted) matches exactly.
        let snap_recovered = if use_cipher {
            rehydrate_encrypted(&snap_bundle, recovery_now, &cipher).unwrap()
        } else {
            rehydrate(&snap_bundle, recovery_now).unwrap()
        };
        assert_eq!(snap_recovered.state, expected_shifted);
        assert_recovered_conservation(&snap_recovered.state).unwrap();

        // Verify a second crash recovery preserves BOTH deadline extensions.
        let second_downtime_ms = 1_500u64;
        let mut expected_double_shifted = expected_base.clone();
        expected_double_shifted.shift_deadlines(downtime_ms + second_downtime_ms);
        let double_recovered = if use_cipher {
            rehydrate_encrypted(&snap_bundle, recovery_now + second_downtime_ms, &cipher).unwrap()
        } else {
            rehydrate(&snap_bundle, recovery_now + second_downtime_ms).unwrap()
        };
        assert_eq!(
            double_recovered.downtime_ms,
            downtime_ms + second_downtime_ms
        );
        assert_eq!(double_recovered.state, expected_double_shifted);
        assert_recovered_conservation(&double_recovered.state).unwrap();

        // 4. Replay the remaining tail i+1..=K onto an independent recovered session (shifted by
        //    downtime_ms) and verify the exact uninterrupted end state is reproduced cleanly.
        let replay_store = InMemoryWalStore::new();
        for entry in prefix {
            block_on(replay_store.append(entry.clone())).unwrap();
        }
        block_on(replay_store.save_snapshot(s.table_id, snap_rec.wal_seq, &snap_rec.data)).unwrap();
        let (mut replay_session, _) = block_on(WalTableSession::recover(
            replay_store,
            s.table_id,
            recovery_now,
            policy,
            if use_cipher { Some(&cipher) } else { None },
        ))
        .unwrap();
        for tail_entry in &run.entries[i..] {
            let shifted_ts = tail_entry.timestamp_ms.saturating_add(downtime_ms);
            match &tail_entry.payload {
                WalPayload::CommandWithSeed(cmd) => {
                    let shifted_cmd = shift_command_time(cmd, downtime_ms);
                    block_on(replay_session.apply_command(shifted_cmd, shifted_ts)).unwrap();
                }
                WalPayload::BillingTick(tick_idx) => {
                    block_on(replay_session.record_billing_tick(*tick_idx, shifted_ts)).unwrap();
                }
                WalPayload::LedgerGrant(tx_id) => {
                    block_on(replay_session.record_ledger_grant(*tx_id, shifted_ts)).unwrap();
                }
                WalPayload::SeedCeremonyInputs { hand_id, proof } => {
                    block_on(replay_session.record_seed_ceremony(*hand_id, proof.clone(), shifted_ts))
                        .unwrap();
                }
                WalPayload::TableCreated { .. } | WalPayload::Scrubbed => {}
            }
            assert!(
                replay_session.state().is_chip_conserved(),
                "chip conservation failed during tail replay for {} at seq {i}->{}/{}",
                s.name,
                tail_entry.wal_seq,
                k
            );
        }
        assert_eq!(
            replay_session.state().hand_counter,
            run.final_state.hand_counter
        );
        assert_eq!(replay_session.state().total_in, run.final_state.total_in);
        assert_eq!(replay_session.state().total_out, run.final_state.total_out);
        assert_eq!(
            replay_session.state().club_pool_collected,
            run.final_state.club_pool_collected
        );
        assert_eq!(
            replay_session.state().pending_blinds,
            run.final_state.pending_blinds
        );
        assert_eq!(
            replay_session.state().pause_after_hand,
            run.final_state.pause_after_hand
        );
        assert_eq!(replay_session.state().phase, run.final_state.phase);
        assert!(replay_session.state().hand.is_none());
        let replay_stacks: Vec<Option<(UserId, u64)>> = replay_session
            .state()
            .seats
            .iter()
            .map(|slot| slot.as_ref().map(|seat| (seat.player_id, seat.stack)))
            .collect();
        let final_stacks: Vec<Option<(UserId, u64)>> = run
            .final_state
            .seats
            .iter()
            .map(|slot| slot.as_ref().map(|seat| (seat.player_id, seat.stack)))
            .collect();
        assert_eq!(
            replay_stacks, final_stacks,
            "final stacks diverged after recovery for {} at seq {i}/{k}",
            s.name
        );

        // 5. If mid-hand, also ensure an independent generic driver can finish the hand cleanly.
        if session.state().hand.is_some() {
            let accept_rit = matches!(s.mode, ScriptMode::ForceRit { accept_all: true });
            finish_hand_with_checks(&mut session, recovery_now + 10, accept_rit, s.name);
        }
        checkpoints_tested += 1;
    }

    // 6. Test checkpoint + tail recovery: snapshot at midpoint saved at `mid_recovery_now`
    //    after a simulated crash, double-recovery preserving shifted deadlines, then replay midpoint+1..=K.
    let mid = (k / 2).max(1);
    let mid_store = InMemoryWalStore::new();
    for entry in &run.entries[..mid] {
        block_on(mid_store.append(entry.clone())).unwrap();
    }
    let mid_ts = run.entries[mid - 1].timestamp_ms;
    let mid_downtime_ms = 2_500u64;
    let mid_recovery_now = mid_ts + mid_downtime_ms;
    let (mut mid_session, mid_dt) = block_on(WalTableSession::recover(
        mid_store.clone(),
        s.table_id,
        mid_recovery_now,
        policy,
        None,
    ))
    .unwrap();
    assert_eq!(mid_dt, mid_downtime_ms);
    let mut mid_expected_shifted = run.states_at_seq[mid - 1].clone();
    mid_expected_shifted.shift_deadlines(mid_downtime_ms);
    assert_eq!(mid_session.state(), &mid_expected_shifted);
    block_on(mid_session.save_snapshot(mid_recovery_now, Some(&cipher))).unwrap();

    let mid_bundle_before_tail = block_on(mid_store.load_recovery_stream(s.table_id)).unwrap();
    let mid_second_downtime_ms = 1_250u64;
    let mut mid_expected_double = run.states_at_seq[mid - 1].clone();
    mid_expected_double.shift_deadlines(mid_downtime_ms + mid_second_downtime_ms);
    let mid_double_rec = rehydrate_encrypted(
        &mid_bundle_before_tail,
        mid_recovery_now + mid_second_downtime_ms,
        &cipher,
    )
    .unwrap();
    assert_eq!(
        mid_double_rec.downtime_ms,
        mid_downtime_ms + mid_second_downtime_ms
    );
    assert_eq!(mid_double_rec.state, mid_expected_double);
    assert_recovered_conservation(&mid_double_rec.state).unwrap();

    for entry in &run.entries[mid..] {
        block_on(mid_store.append(entry.clone())).unwrap();
    }
    let full_bundle = block_on(mid_store.load_recovery_stream(s.table_id)).unwrap();
    let full_rec = rehydrate_encrypted(&full_bundle, run.entries[k - 1].timestamp_ms, &cipher).unwrap();
    assert_eq!(full_rec.state, run.final_state);
    assert_recovered_conservation(&full_rec.state).unwrap();

    // Verify re-encoding full snapshot with sealed cipher fails with wrong AAD.
    let snap_bytes = full_bundle.snapshot.as_ref().unwrap().data.as_slice();
    assert!(decode_sealed_snapshot(TableId(s.table_id.0 + 999), mid as u64, snap_bytes, &cipher).is_err());

    (k, checkpoints_tested)
}

#[test]
fn wal_every_seq_crash_recovery_matrix_nlh_plo4() {
    let scenarios = vec![
        Scenario {
            name: "nlh_2p_rit_accept_pool0",
            table_id: TableId(1),
            variant: Variant::Nlh,
            num_seats: 2,
            club_pool_bps: 0,
            club_pool_cap_chips: 0,
            club_pool_no_flop_no_drop: true,
            allow_rit: true,
            tournament_mode: false,
            ante: 0,
            big_blind_ante: false,
            buyin: 4_000,
            rng_seed: 0xA11C_E001,
            mode: ScriptMode::ForceRit { accept_all: true },
        },
        Scenario {
            name: "nlh_2p_rit_decline_pool500",
            table_id: TableId(2),
            variant: Variant::Nlh,
            num_seats: 2,
            club_pool_bps: 500,
            club_pool_cap_chips: 60,
            club_pool_no_flop_no_drop: true,
            allow_rit: true,
            tournament_mode: false,
            ante: 0,
            big_blind_ante: false,
            buyin: 4_000,
            rng_seed: 0xA11C_E002,
            mode: ScriptMode::ForceRit { accept_all: false },
        },
        Scenario {
            name: "nlh_3p_disconnect_pool250",
            table_id: TableId(3),
            variant: Variant::Nlh,
            num_seats: 3,
            club_pool_bps: 250,
            club_pool_cap_chips: 100,
            club_pool_no_flop_no_drop: true,
            allow_rit: true,
            tournament_mode: false,
            ante: 0,
            big_blind_ante: false,
            buyin: 5_000,
            rng_seed: 0xB0B0_0003,
            mode: ScriptMode::DisconnectReconnect,
        },
        Scenario {
            name: "nlh_4p_pool500_always_drop",
            table_id: TableId(4),
            variant: Variant::Nlh,
            num_seats: 4,
            club_pool_bps: 500,
            club_pool_cap_chips: 150,
            club_pool_no_flop_no_drop: false,
            allow_rit: true,
            tournament_mode: false,
            ante: 25,
            big_blind_ante: true,
            buyin: 6_000,
            rng_seed: 0xC0DE_0004,
            mode: ScriptMode::SeededMix,
        },
        Scenario {
            name: "nlh_6p_disconnect_pool300",
            table_id: TableId(5),
            variant: Variant::Nlh,
            num_seats: 6,
            club_pool_bps: 300,
            club_pool_cap_chips: 120,
            club_pool_no_flop_no_drop: true,
            allow_rit: true,
            tournament_mode: false,
            ante: 0,
            big_blind_ante: false,
            buyin: 10_000,
            rng_seed: 0xD00D_0005,
            mode: ScriptMode::DisconnectReconnect,
        },
        Scenario {
            name: "plo4_2p_rit_accept_pool0",
            table_id: TableId(6),
            variant: Variant::Plo4,
            num_seats: 2,
            club_pool_bps: 0,
            club_pool_cap_chips: 0,
            club_pool_no_flop_no_drop: true,
            allow_rit: true,
            tournament_mode: false,
            ante: 0,
            big_blind_ante: false,
            buyin: 1_500,
            rng_seed: 0xE11A_0006,
            mode: ScriptMode::ForceRit { accept_all: true },
        },
        Scenario {
            name: "plo4_3p_rit_decline_pool400",
            table_id: TableId(7),
            variant: Variant::Plo4,
            num_seats: 3,
            club_pool_bps: 400,
            club_pool_cap_chips: 80,
            club_pool_no_flop_no_drop: true,
            allow_rit: true,
            tournament_mode: false,
            ante: 0,
            big_blind_ante: false,
            buyin: 2_000,
            rng_seed: 0xE11A_0007,
            mode: ScriptMode::ForceRit { accept_all: false },
        },
        Scenario {
            name: "plo4_4p_disconnect_pool500",
            table_id: TableId(8),
            variant: Variant::Plo4,
            num_seats: 4,
            club_pool_bps: 500,
            club_pool_cap_chips: 100,
            club_pool_no_flop_no_drop: true,
            allow_rit: true,
            tournament_mode: false,
            ante: 0,
            big_blind_ante: false,
            buyin: 8_000,
            rng_seed: 0xF00D_0008,
            mode: ScriptMode::DisconnectReconnect,
        },
        Scenario {
            name: "plo4_6p_seeded_pool175",
            table_id: TableId(9),
            variant: Variant::Plo4,
            num_seats: 6,
            club_pool_bps: 175,
            club_pool_cap_chips: 90,
            club_pool_no_flop_no_drop: true,
            allow_rit: true,
            tournament_mode: false,
            ante: 0,
            big_blind_ante: false,
            buyin: 12_000,
            rng_seed: 0xF00D_0009,
            mode: ScriptMode::SeededMix,
        },
        Scenario {
            name: "nlh_2p_tournament_bba",
            table_id: TableId(10),
            variant: Variant::Nlh,
            num_seats: 2,
            club_pool_bps: 0,
            club_pool_cap_chips: 0,
            club_pool_no_flop_no_drop: true,
            allow_rit: false,
            tournament_mode: true,
            ante: 25,
            big_blind_ante: true,
            buyin: 5_000,
            rng_seed: 0x1010_0010,
            mode: ScriptMode::TournamentLifecycle,
        },
        Scenario {
            name: "nlh_5p_tournament_ante",
            table_id: TableId(11),
            variant: Variant::Nlh,
            num_seats: 5,
            club_pool_bps: 0,
            club_pool_cap_chips: 0,
            club_pool_no_flop_no_drop: true,
            allow_rit: false,
            tournament_mode: true,
            ante: 25,
            big_blind_ante: false,
            buyin: 6_000,
            rng_seed: 0x1010_0011,
            mode: ScriptMode::TournamentLifecycle,
        },
        Scenario {
            name: "plo4_4p_tournament_bba",
            table_id: TableId(12),
            variant: Variant::Plo4,
            num_seats: 4,
            club_pool_bps: 0,
            club_pool_cap_chips: 0,
            club_pool_no_flop_no_drop: true,
            allow_rit: false,
            tournament_mode: true,
            ante: 25,
            big_blind_ante: true,
            buyin: 7_000,
            rng_seed: 0x1010_0012,
            mode: ScriptMode::TournamentLifecycle,
        },
        Scenario {
            name: "plo4_6p_tournament_disconnect",
            table_id: TableId(13),
            variant: Variant::Plo4,
            num_seats: 6,
            club_pool_bps: 0,
            club_pool_cap_chips: 0,
            club_pool_no_flop_no_drop: true,
            allow_rit: false,
            tournament_mode: true,
            ante: 25,
            big_blind_ante: false,
            buyin: 8_000,
            rng_seed: 0x1010_0013,
            mode: ScriptMode::DisconnectReconnect,
        },
        Scenario {
            name: "nlh_5p_pool100_seeded",
            table_id: TableId(14),
            variant: Variant::Nlh,
            num_seats: 5,
            club_pool_bps: 100,
            club_pool_cap_chips: 50,
            club_pool_no_flop_no_drop: true,
            allow_rit: true,
            tournament_mode: false,
            ante: 0,
            big_blind_ante: false,
            buyin: 8_000,
            rng_seed: 0x2020_0014,
            mode: ScriptMode::SeededMix,
        },
        Scenario {
            name: "plo4_5p_pool350_seeded",
            table_id: TableId(15),
            variant: Variant::Plo4,
            num_seats: 5,
            club_pool_bps: 350,
            club_pool_cap_chips: 120,
            club_pool_no_flop_no_drop: false,
            allow_rit: true,
            tournament_mode: false,
            ante: 0,
            big_blind_ante: false,
            buyin: 9_000,
            rng_seed: 0x2020_0015,
            mode: ScriptMode::SeededMix,
        },
        Scenario {
            name: "plo5_2p_rit_accept_pool0",
            table_id: TableId(16),
            variant: Variant::Plo5,
            num_seats: 2,
            club_pool_bps: 0,
            club_pool_cap_chips: 0,
            club_pool_no_flop_no_drop: true,
            allow_rit: true,
            tournament_mode: false,
            ante: 0,
            big_blind_ante: false,
            buyin: 1_500,
            rng_seed: 0x3030_0016,
            mode: ScriptMode::ForceRit { accept_all: true },
        },
        Scenario {
            name: "plo5_4p_disconnect_pool500",
            table_id: TableId(17),
            variant: Variant::Plo5,
            num_seats: 4,
            club_pool_bps: 500,
            club_pool_cap_chips: 100,
            club_pool_no_flop_no_drop: true,
            allow_rit: true,
            tournament_mode: false,
            ante: 0,
            big_blind_ante: false,
            buyin: 8_000,
            rng_seed: 0x3030_0017,
            mode: ScriptMode::DisconnectReconnect,
        },
        Scenario {
            name: "plo5_9p_seeded_pool250",
            table_id: TableId(18),
            variant: Variant::Plo5,
            num_seats: 9,
            club_pool_bps: 250,
            club_pool_cap_chips: 120,
            club_pool_no_flop_no_drop: true,
            allow_rit: true,
            tournament_mode: false,
            ante: 0,
            big_blind_ante: false,
            buyin: 10_000,
            rng_seed: 0x3030_0018,
            mode: ScriptMode::SeededMix,
        },
        Scenario {
            name: "plo5_5p_tournament_bba",
            table_id: TableId(19),
            variant: Variant::Plo5,
            num_seats: 5,
            club_pool_bps: 0,
            club_pool_cap_chips: 0,
            club_pool_no_flop_no_drop: true,
            allow_rit: false,
            tournament_mode: true,
            ante: 25,
            big_blind_ante: true,
            buyin: 7_000,
            rng_seed: 0x3030_0019,
            mode: ScriptMode::TournamentLifecycle,
        },
    ];

    let mut total_entries = 0usize;
    let mut total_checkpoints = 0usize;
    let mut saw_any_rit = false;
    let mut saw_any_disconnect = false;
    let mut saw_any_reconnect = false;
    let mut saw_tournament = false;
    let mut saw_pool_bps_500 = false;
    let mut saw_pool_bps_0 = false;

    for s in &scenarios {
        let run = record_scenario(s);
        saw_any_rit |= run.saw_rit_offer;
        saw_any_disconnect |= run.saw_disconnect;
        saw_any_reconnect |= run.saw_reconnect;
        saw_tournament |= s.tournament_mode;
        saw_pool_bps_500 |= s.club_pool_bps == 500;
        saw_pool_bps_0 |= s.club_pool_bps == 0;
        if matches!(s.mode, ScriptMode::ForceRit { .. }) {
            assert!(
                run.saw_rit_offer,
                "expected RIT offer to trigger in scenario {}",
                s.name
            );
        }
        if matches!(s.mode, ScriptMode::DisconnectReconnect) {
            assert!(
                run.saw_disconnect && run.saw_reconnect,
                "expected disconnect+reconnect in scenario {}",
                s.name
            );
        }
        let (k, checked) = verify_every_seq_recovery(s, &run);
        total_entries += k;
        total_checkpoints += checked;
    }

    assert!(saw_any_rit, "matrix must cover Run It Twice offers");
    assert!(saw_any_disconnect && saw_any_reconnect, "matrix must cover disconnect/reconnect");
    assert!(saw_tournament, "matrix must cover tournament_mode");
    assert!(saw_pool_bps_500 && saw_pool_bps_0, "matrix must cover club_pool_bps 0..=500");
    assert_eq!(total_entries, total_checkpoints);
    assert!(total_checkpoints >= 150);
}

#[test]
fn wal_recovery_rejects_non_contiguous_and_scrubbed_tail() {
    let entry1 = WalEntry {
        table_id: TableId(77),
        wal_seq: 1,
        timestamp_ms: 1_000,
        payload: WalPayload::TableCreated {
            club_id: None,
            config: TableConfig {
                variant: Variant::Nlh,
                max_seats: 6,
                small_blind: 50,
                big_blind: 100,
                ante: 0,
                big_blind_ante: false,
                min_buyin: 1_000,
                max_buyin: 10_000,
                action_clock_ms: Some(15_000),
                timebank_initial_ms: 15_000,
                timebank_max_chips: 3,
                timebank_replenish_hands: 10,
                disconnect_grace_ms: 25_000,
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
            },
        },
    };
    let gap_entry = WalEntry {
        table_id: TableId(77),
        wal_seq: 3,
        timestamp_ms: 1_100,
        payload: WalPayload::BillingTick(1),
    };
    let bundle_gap = RecoveryBundle {
        table_id: TableId(77),
        snapshot: None,
        entries: vec![entry1.clone(), gap_entry],
        last_wal_timestamp_ms: 1_100,
    };
    assert!(matches!(
        rehydrate(&bundle_gap, 1_200),
        Err(WalError::NonContiguousSeq {
            expected: 2,
            actual: 3
        })
    ));

    let scrubbed_entry = WalEntry {
        table_id: TableId(77),
        wal_seq: 2,
        timestamp_ms: 1_100,
        payload: WalPayload::Scrubbed,
    };
    let bundle_scrubbed = RecoveryBundle {
        table_id: TableId(77),
        snapshot: None,
        entries: vec![entry1, scrubbed_entry],
        last_wal_timestamp_ms: 1_100,
    };
    assert!(matches!(
        rehydrate(&bundle_scrubbed, 1_200),
        Err(WalError::CorruptedPayload(_))
    ));
}

fn wrap_wal_frame_with_crc(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + payload.len() + 4);
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(payload);
    out.extend_from_slice(&crc32(payload).to_le_bytes());
    out
}

fn wrap_compressed_snapshot_with_crc(raw_payload: &[u8]) -> Vec<u8> {
    let mut out = compress_bytes(raw_payload);
    let c = crc32(&out);
    out.extend_from_slice(&c.to_le_bytes());
    out
}

#[test]
fn wal_decoders_survive_malformed_truncated_oversized_and_random_bytes() {
    let key_provider = InMemoryKmsKeyProvider::new(KeyId(1), [0x3C; 32]);
    let cipher = ChaCha20HmacCipher::new(key_provider);

    // Prepare one valid frame, plain snapshot, and sealed snapshot for truncation & bit-flip tests.
    let cfg = TableConfig {
        variant: Variant::Nlh,
        max_seats: 6,
        small_blind: 50,
        big_blind: 100,
        ante: 0,
        big_blind_ante: false,
        min_buyin: 1_000,
        max_buyin: 20_000,
        action_clock_ms: Some(15_000),
        timebank_initial_ms: 20_000,
        timebank_max_chips: 3,
        timebank_replenish_hands: 10,
        disconnect_grace_ms: 25_000,
        allow_utg_straddle: false,
        allow_mississippi_straddle: false,
        allow_run_it_twice: true,
        bomb_pot_rule: None,
        allow_rabbit_hunt: true,
        require_buyin_approval: false,
        club_pool_bps: 250,
        club_pool_cap_chips: 100,
        club_pool_no_flop_no_drop: true,
        tournament_mode: false,
    };
    let valid_entry = WalEntry {
        table_id: TableId(1),
        wal_seq: 1,
        timestamp_ms: 1_000,
        payload: WalPayload::TableCreated {
            club_id: Some(ClubId(5)),
            config: cfg.clone(),
        },
    };
    let valid_frame = encode_wal_frame(&valid_entry);
    assert_eq!(decode_wal_frames(&valid_frame, false).unwrap(), vec![valid_entry]);

    let base_state = TableState::new(TableId(1), Some(ClubId(5)), cfg).unwrap();
    let snap_data = poker_wal::WalSnapshotData {
        wal_seq: 1,
        timestamp_ms: 1_000,
        base_state,
        hand_commands: Vec::new(),
        applied_billing_ticks: BTreeSet::new(),
        applied_ledger_grants: BTreeSet::new(),
        seed_proofs: std::collections::BTreeMap::new(),
    };
    let valid_snap = encode_snapshot(&snap_data).unwrap();
    let valid_sealed = encode_sealed_snapshot(&snap_data, &cipher, [0x77; 12]).unwrap();
    assert_eq!(decode_snapshot(&valid_snap).unwrap(), snap_data);
    assert_eq!(
        decode_sealed_snapshot(TableId(1), 1, &valid_sealed, &cipher).unwrap(),
        snap_data
    );

    // 1. Empty and short prefixes.
    assert!(decode_wal_frames(&[], false).unwrap().is_empty());
    assert!(decode_wal_frames(&[], true).unwrap().is_empty());
    assert!(decode_snapshot(&[]).is_err());
    assert!(decode_sealed_snapshot(TableId(1), 1, &[], &cipher).is_err());
    assert!(decompress_bytes(&[]).is_err());
    for len in 1..16 {
        let zeros = vec![0u8; len];
        let ones = vec![0xFFu8; len];
        assert!(decode_wal_frames(&zeros, false).is_err());
        assert!(decode_wal_frames(&ones, false).is_err());
        assert!(decode_wal_frames(&zeros, true).unwrap().is_empty());
        assert!(decode_wal_frames(&ones, true).unwrap().is_empty());
        assert!(decode_snapshot(&zeros).is_err());
        assert!(decode_snapshot(&ones).is_err());
        assert!(decode_sealed_snapshot(TableId(1), 1, &zeros, &cipher).is_err());
        if len == 5 {
            assert_eq!(decompress_bytes(&zeros).unwrap(), Vec::<u8>::new());
        } else {
            assert!(decompress_bytes(&zeros).is_err());
        }
    }

    // 2. Every proper prefix truncation of valid frame, plain snapshot, and sealed snapshot.
    for cut in 1..valid_frame.len() {
        assert!(decode_wal_frames(&valid_frame[..cut], false).is_err());
        assert!(decode_wal_frames(&valid_frame[..cut], true).unwrap().is_empty());
    }
    for cut in 1..valid_snap.len() {
        assert!(decode_snapshot(&valid_snap[..cut]).is_err());
    }
    for cut in 1..valid_sealed.len() {
        assert!(decode_sealed_snapshot(TableId(1), 1, &valid_sealed[..cut], &cipher).is_err());
    }

    // 3. Every single-byte corruption (XOR 0x01 / 0xFF) must be rejected cleanly.
    for idx in 0..valid_frame.len() {
        let mut mutated = valid_frame.clone();
        mutated[idx] ^= 0x55;
        assert!(decode_wal_frames(&mutated, false).is_err());
        let _ = decode_wal_frames(&mutated, true);
    }
    for idx in 0..valid_snap.len() {
        let mut mutated = valid_snap.clone();
        mutated[idx] ^= 0xAA;
        assert!(decode_snapshot(&mutated).is_err());
    }
    for idx in 0..valid_sealed.len() {
        let mut mutated = valid_sealed.clone();
        mutated[idx] ^= 0x01;
        assert!(decode_sealed_snapshot(TableId(1), 1, &mutated, &cipher).is_err());
    }

    // 4. Oversized frame lengths, oversized decompression lengths, bad LZ77 opcodes,
    //    and crafted valid-CRC payloads with bad magic/tags/collection lengths.
    for bad_len in [
        u32::MAX,
        u32::MAX - 3,
        u32::MAX - 7,
        0x7FFF_FFFF,
        0x1000_0000,
        1_000_000,
    ] {
        let mut frame = Vec::new();
        frame.extend_from_slice(&bad_len.to_le_bytes());
        frame.extend_from_slice(b"PWF3\x00\x00\x00\x00");
        assert!(decode_wal_frames(&frame, false).is_err());
        assert!(decode_wal_frames(&frame, true).unwrap().is_empty());

        let mut comp = vec![1u8]; // LZ77 mode
        comp.extend_from_slice(&bad_len.to_le_bytes());
        comp.extend_from_slice(&[0x00, 0x41]);
        assert!(decompress_bytes(&comp).is_err());
        let mut snap = comp.clone();
        snap.extend_from_slice(&crc32(&comp).to_le_bytes());
        assert!(decode_snapshot(&snap).is_err());
    }

    // Exact boundary: MAX_SNAPSHOT_UNCOMPRESSED_LEN + 1 and raw length mismatch.
    let over_cap = (16u32 * 1024 * 1024) + 1;
    let mut comp_over = vec![0u8];
    comp_over.extend_from_slice(&over_cap.to_le_bytes());
    assert!(decompress_bytes(&comp_over).is_err());

    // Invalid compression mode (2, 255).
    for mode in [2u8, 255u8] {
        let mut comp = vec![mode];
        comp.extend_from_slice(&4u32.to_le_bytes());
        comp.extend_from_slice(b"PWS6");
        assert!(decompress_bytes(&comp).is_err());
    }

    // Corrupt LZ77 opcodes: literal overflow, truncated match, dist == 0, dist > out.len(), length mismatch.
    let lz77_cases: &[&[u8]] = &[
        &[0x05, 0x41],                   // literal run asks for 6 bytes, only 1 present
        &[0x80],                         // match opcode missing distance bytes
        &[0x80, 0x00, 0x00],             // dist == 0
        &[0x00, 0x41, 0x80, 0x05, 0x00], // dist 5 > out.len() 1
        &[0x00, 0x41, 0x85, 0x01, 0x00], // match expands past orig_len
        &[0x00, 0x41],                   // decompressed length 1 != orig_len 4
    ];
    for body in lz77_cases {
        let mut comp = vec![1u8];
        comp.extend_from_slice(&4u32.to_le_bytes());
        comp.extend_from_slice(body);
        assert!(decompress_bytes(&comp).is_err());
    }

    // Valid CRC frames with bad magic, unknown payload tag, oversized string len, invalid UTF-8, trailing bytes.
    let bad_wal_payloads: &[Vec<u8>] = &[
        Vec::new(),
        b"PWF9".to_vec(),
        {
            let mut p = b"PWF3".to_vec();
            p.extend_from_slice(&1u64.to_le_bytes());
            p.extend_from_slice(&1u64.to_le_bytes());
            p.extend_from_slice(&1u64.to_le_bytes());
            p.push(255); // unknown WalPayload tag
            p
        },
        {
            let mut p = b"PWF3".to_vec();
            p.extend_from_slice(&1u64.to_le_bytes());
            p.extend_from_slice(&1u64.to_le_bytes());
            p.extend_from_slice(&1u64.to_le_bytes());
            p.push(4); // Scrubbed
            p.push(0x99); // trailing byte
            p
        },
        {
            let mut p = b"PWF3".to_vec();
            p.extend_from_slice(&1u64.to_le_bytes());
            p.extend_from_slice(&1u64.to_le_bytes());
            p.extend_from_slice(&1u64.to_le_bytes());
            p.push(5); // SeedCeremonyInputs
            p.extend_from_slice(&1u64.to_le_bytes());
            p.extend_from_slice(&u32::MAX.to_le_bytes()); // oversized string length
            p
        },
        {
            let mut p = b"PWF3".to_vec();
            p.extend_from_slice(&1u64.to_le_bytes());
            p.extend_from_slice(&1u64.to_le_bytes());
            p.extend_from_slice(&1u64.to_le_bytes());
            p.push(5); // SeedCeremonyInputs
            p.extend_from_slice(&1u64.to_le_bytes());
            p.extend_from_slice(&2u32.to_le_bytes());
            p.extend_from_slice(&[0xFF, 0xFE]); // invalid UTF-8
            p
        },
    ];
    for payload in bad_wal_payloads {
        let frame = wrap_wal_frame_with_crc(payload);
        assert!(decode_wal_frames(&frame, false).is_err());
        assert!(decode_wal_frames(&frame, true).unwrap().is_empty());
    }

    // Valid CRC snapshots with bad magic, oversized collection lengths, invalid TablePhase/Variant.
    let bad_snap_raws: &[Vec<u8>] = &[
        Vec::new(),
        b"PWS9".to_vec(),
        {
            let mut r = b"PWS6".to_vec();
            r.extend_from_slice(&1u64.to_le_bytes());
            r.extend_from_slice(&1u64.to_le_bytes());
            r.extend_from_slice(&1u64.to_le_bytes());
            r.push(0); // club_id None
            r.push(99); // invalid Variant
            r
        },
        {
            let mut r = b"PWS6".to_vec();
            r.extend_from_slice(&1u64.to_le_bytes());
            r.extend_from_slice(&1u64.to_le_bytes());
            r.extend_from_slice(&1u64.to_le_bytes());
            r.push(2); // invalid bool byte
            r
        },
    ];
    for raw in bad_snap_raws {
        let snap = wrap_compressed_snapshot_with_crc(raw);
        assert!(decode_snapshot(&snap).is_err());
    }

    // Sealed snapshot with wrong key id / magic / AAD.
    let mut wrong_key = valid_sealed.clone();
    wrong_key[4..8].copy_from_slice(&999u32.to_le_bytes());
    assert!(decode_sealed_snapshot(TableId(1), 1, &wrong_key, &cipher).is_err());
    let mut wrong_magic = valid_sealed.clone();
    wrong_magic[..4].copy_from_slice(b"PWE9");
    assert!(decode_sealed_snapshot(TableId(1), 1, &wrong_magic, &cipher).is_err());
    assert!(decode_sealed_snapshot(TableId(2), 1, &valid_sealed, &cipher).is_err());
    assert!(decode_sealed_snapshot(TableId(1), 2, &valid_sealed, &cipher).is_err());

    // 5. 2,000 deterministic pseudo-random byte slices across all decoders.
    let mut rng = Rng::new(0xDEAD_BEEF_CAFE_BABEu64);
    let mut buf = Vec::new();
    for i in 0..2_000usize {
        let len = (1 + rng.gen_range(512)) as usize;
        buf.resize(len, 0);
        rng.fill_bytes(&mut buf);

        if i % 5 == 0 && len >= 4 {
            // Bias some inputs toward valid magic prefixes.
            let magic = match (i / 5) % 4 {
                0 => b"PWF3",
                1 => b"PWS6",
                2 => b"PWE1",
                _ => b"PWF1",
            };
            buf[..4].copy_from_slice(magic);
        }

        assert!(decode_wal_frames(&buf, false).is_err());
        let _ = decode_wal_frames(&buf, true);
        assert!(decode_snapshot(&buf).is_err());
        assert!(decode_sealed_snapshot(TableId(1), 1, &buf, &cipher).is_err());
        if !(len == 5 && buf == [0u8; 5]) {
            assert!(decompress_bytes(&buf).is_err());
        }

        // Also wrap random bytes with valid CRC32 (and valid frame length / snapshot raw header).
        let framed = wrap_wal_frame_with_crc(&buf);
        assert!(decode_wal_frames(&framed, false).is_err());
        let _ = decode_wal_frames(&framed, true);

        let wrapped_snap = wrap_compressed_snapshot_with_crc(&buf);
        assert!(decode_snapshot(&wrapped_snap).is_err());
    }
}
