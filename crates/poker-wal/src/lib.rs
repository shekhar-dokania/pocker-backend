//! Module 04: `poker-wal` — Write-Ahead Log, Compressed/Encrypted Snapshots & Crash Recovery.
//!
//! Persists deterministic `poker-core` transitions (`EngineCommand` + `rng_seed`),
//! idempotent `BillingTick` and `LedgerGrant` checkpoints, periodic compressed/encrypted
//! `TableState` snapshots, and provides deterministic [`rehydrate`] failover reconstruction
//! with fair timer deadline extension (`downtime_ms`).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod codec;
pub mod crypto;
pub mod recovery;
pub mod store;
pub mod types;

pub use codec::{
    compress_bytes, crc32, decode_sealed_snapshot, decode_snapshot, decode_wal_frames,
    decompress_bytes, encode_sealed_snapshot, encode_snapshot, encode_wal_frame, WalSnapshotData,
};
pub use crypto::{
    fill_csprng_nonce, is_sealed_envelope, is_sensitive_entry, open_wal_frame,
    plaintext_fallback_allowed, scrub_entry, seal_wal_frame, wal_entry_aad, ChaCha20HmacCipher,
    InMemoryKmsKeyProvider, KeyId, KmsKeyProvider, WalCipher,
};
pub use recovery::{
    assert_recovered_conservation, rehydrate, rehydrate_encrypted,
    rehydrate_encrypted_with_fallback, WalTableSession,
};
pub use store::{FaultInjectingWalStore, InMemoryWalStore, WalFault, WalStore};
pub use types::{
    BoxFuture, RecoveredTable, RecoveryBundle, SnapshotPolicy, TransferId, WalEntry, WalError,
    WalPayload, WalSnapshotRecord, DEFAULT_SNAPSHOT_EVERY_N_HANDS, DEFAULT_SNAPSHOT_INTERVAL_MS,
};

#[cfg(test)]
mod tests {
    use super::*;
    use poker_core::{
        BetAction, ClubId, EngineCommand, GrantId, ShowMask, TableConfig, TableId, TablePhase,
        TableState, UserId, Variant,
    };
    use std::future::Future;
    use std::task::{Context, Poll, Waker};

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

    fn test_config(allow_rit: bool) -> TableConfig {
        TableConfig {
            variant: Variant::Nlh,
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
            allow_utg_straddle: false,
            allow_mississippi_straddle: false,
            allow_run_it_twice: allow_rit,
            bomb_pot_rule: None,
            allow_rabbit_hunt: true,
            require_buyin_approval: false,
            club_pool_bps: 0,
            club_pool_cap_chips: 0,
            club_pool_no_flop_no_drop: true,
            tournament_mode: false,
        }
    }

    fn setup_two_player_session(
        store: FaultInjectingWalStore,
        allow_rit: bool,
        policy: SnapshotPolicy,
    ) -> WalTableSession<FaultInjectingWalStore> {
        block_on(async {
            let mut session = WalTableSession::create(
                store,
                TableId(42),
                Some(ClubId(7)),
                test_config(allow_rit),
                1_000,
                policy,
            )
            .await
            .unwrap();

            session
                .apply_command(
                    EngineCommand::SeatPlayer {
                        player_id: UserId(1),
                        display_name: "Alice".into(),
                        seat: 0,
                        buyin: 5_000,
                        now_ms: 1_010,
                    },
                    1_010,
                )
                .await
                .unwrap();

            session
                .apply_command(
                    EngineCommand::SeatPlayer {
                        player_id: UserId(2),
                        display_name: "Bob".into(),
                        seat: 1,
                        buyin: 5_000,
                        now_ms: 1_020,
                    },
                    1_020,
                )
                .await
                .unwrap();

            session
        })
    }

    fn assert_crash_recovery_equals(
        pre_crash_state: &TableState,
        store: &FaultInjectingWalStore,
        table_id: TableId,
        downtime_ms: u64,
        last_ts_ms: u64,
        cipher: Option<&dyn WalCipher>,
    ) -> RecoveredTable {
        let recovery_now = last_ts_ms + downtime_ms;
        let bundle = block_on(store.load_recovery_stream(table_id)).unwrap();
        let recovered = match cipher {
            Some(c) => rehydrate_encrypted(&bundle, recovery_now, c).unwrap(),
            None => rehydrate(&bundle, recovery_now).unwrap(),
        };

        let mut expected = pre_crash_state.clone();
        expected.shift_deadlines(downtime_ms);

        assert_eq!(recovered.downtime_ms, downtime_ms);
        assert_eq!(recovered.state, expected);
        assert_recovered_conservation(&recovered.state).unwrap();
        recovered
    }

    #[test]
    fn crash_and_rehydrate_at_preflop_flop_turn_and_showdown() {
        let store = FaultInjectingWalStore::new();
        let mut session =
            setup_two_player_session(store.clone(), false, SnapshotPolicy::default());

        // Start Hand 1 (Preflop)
        block_on(session.apply_command(
            EngineCommand::StartHand {
                rng_seed: [0xAB; 32],
                force_bomb_pot: false,
                now_ms: 2_000,
            },
            2_000,
        ))
        .unwrap();

        // Crash at Preflop after 4_500ms downtime
        let preflop_state = session.state().clone();
        assert!(preflop_state.hand.is_some());
        let preflop_rec =
            assert_crash_recovery_equals(&preflop_state, &store, TableId(42), 4_500, 2_000, None);
        assert_eq!(
            preflop_rec.state.hand.as_ref().unwrap().timers.action_deadline_ms,
            preflop_state
                .hand
                .as_ref()
                .unwrap()
                .timers
                .action_deadline_ms
                .map(|d| d + 4_500)
        );

        // Complete Preflop -> Flop (heads-up: dealer/SB acts first preflop)
        let actor_pf1 = session.state().hand.as_ref().unwrap().acting_seat.unwrap();
        let p_pf1 = session.state().seats[actor_pf1 as usize]
            .as_ref()
            .unwrap()
            .player_id;
        let tok_pf1 = session.state().hand.as_ref().unwrap().turn_token;
        block_on(session.apply_command(
            EngineCommand::PlayerAction {
                player_id: p_pf1,
                turn_token: tok_pf1,
                action: BetAction::Call,
                now_ms: 2_500,
            },
            2_500,
        ))
        .unwrap();

        let actor_pf2 = session.state().hand.as_ref().unwrap().acting_seat.unwrap();
        let p_pf2 = session.state().seats[actor_pf2 as usize]
            .as_ref()
            .unwrap()
            .player_id;
        let tok_pf2 = session.state().hand.as_ref().unwrap().turn_token;
        block_on(session.apply_command(
            EngineCommand::PlayerAction {
                player_id: p_pf2,
                turn_token: tok_pf2,
                action: BetAction::Check,
                now_ms: 3_000,
            },
            3_000,
        ))
        .unwrap();

        // Crash at Flop (including snapshot mid-hand + partial tail write!)
        let flop_state = session.state().clone();
        assert_eq!(
            flop_state.hand.as_ref().unwrap().street,
            poker_core::Street::Flop
        );
        block_on(session.save_snapshot(3_000, None)).unwrap();

        // Inject a partial tail write crash right after Flop snapshot
        store.arm_fault(WalFault::PartialTailWriteNext { keep_bytes: 7 });
        let actor_fl1 = session.state().hand.as_ref().unwrap().acting_seat.unwrap();
        let p_fl1 = session.state().seats[actor_fl1 as usize]
            .as_ref()
            .unwrap()
            .player_id;
        let tok_fl1 = session.state().hand.as_ref().unwrap().turn_token;
        let err = block_on(session.apply_command(
            EngineCommand::PlayerAction {
                player_id: p_fl1,
                turn_token: tok_fl1,
                action: BetAction::Check,
                now_ms: 3_500,
            },
            3_500,
        ))
        .unwrap_err();
        assert!(matches!(err, WalError::FaultInjected(_)));

        // Recovery truncates partial tail cleanly and matches Flop state exactly!
        assert_crash_recovery_equals(&flop_state, &store, TableId(42), 2_200, 3_000, None);

        // Now play through Flop -> Turn
        block_on(session.apply_command(
            EngineCommand::PlayerAction {
                player_id: p_fl1,
                turn_token: tok_fl1,
                action: BetAction::Check,
                now_ms: 3_600,
            },
            3_600,
        ))
        .unwrap();
        let actor_fl2 = session.state().hand.as_ref().unwrap().acting_seat.unwrap();
        let p_fl2 = session.state().seats[actor_fl2 as usize]
            .as_ref()
            .unwrap()
            .player_id;
        let tok_fl2 = session.state().hand.as_ref().unwrap().turn_token;
        block_on(session.apply_command(
            EngineCommand::PlayerAction {
                player_id: p_fl2,
                turn_token: tok_fl2,
                action: BetAction::Check,
                now_ms: 3_800,
            },
            3_800,
        ))
        .unwrap();

        // Crash at Turn
        let turn_state = session.state().clone();
        assert_eq!(
            turn_state.hand.as_ref().unwrap().street,
            poker_core::Street::Turn
        );
        assert_crash_recovery_equals(&turn_state, &store, TableId(42), 1_750, 3_800, None);

        // Check down Turn & River -> Showdown (BetweenHands)
        for t in [4_000u64, 4_200, 4_400, 4_600] {
            let actor = session.state().hand.as_ref().unwrap().acting_seat.unwrap();
            let pid = session.state().seats[actor as usize]
                .as_ref()
                .unwrap()
                .player_id;
            let tok = session.state().hand.as_ref().unwrap().turn_token;
            block_on(session.apply_command(
                EngineCommand::PlayerAction {
                    player_id: pid,
                    turn_token: tok,
                    action: BetAction::Check,
                    now_ms: t,
                },
                t,
            ))
            .unwrap();
        }

        // Optionally show cards at Showdown/BetweenHands
        block_on(session.apply_command(
            EngineCommand::ShowCards {
                player_id: UserId(1),
                mask: ShowMask::First,
                now_ms: 4_800,
            },
            4_800,
        ))
        .unwrap();

        let showdown_state = session.state().clone();
        assert_eq!(showdown_state.phase, TablePhase::BetweenHands);
        assert!(showdown_state.last_hand.is_some());
        assert_crash_recovery_equals(&showdown_state, &store, TableId(42), 5_000, 4_800, None);
    }

    #[test]
    fn crash_and_rehydrate_at_rit_offer_and_disconnect_grace() {
        let store = FaultInjectingWalStore::new();
        let mut session = setup_two_player_session(store.clone(), true, SnapshotPolicy::default());

        block_on(session.apply_command(
            EngineCommand::StartHand {
                rng_seed: [0x55; 32],
                force_bomb_pot: false,
                now_ms: 10_000,
            },
            10_000,
        ))
        .unwrap();

        // Acting player disconnects -> normal action clock finishes first, then DisconnectGraceTimer starts.
        let actor = session.state().hand.as_ref().unwrap().acting_seat.unwrap();
        let actor_id = session.state().seats[actor as usize]
            .as_ref()
            .unwrap()
            .player_id;
        block_on(session.apply_command(
            EngineCommand::SetConnectionState {
                player_id: actor_id,
                connected: false,
                now_ms: 11_000,
            },
            11_000,
        ))
        .unwrap();
        let action_dl = session
            .state()
            .hand
            .as_ref()
            .unwrap()
            .timers
            .action_deadline_ms
            .expect("action clock should still run on disconnect");
        block_on(session.apply_command(EngineCommand::Tick { now_ms: action_dl }, action_dl))
            .unwrap();

        let grace_state = session.state().clone();
        let orig_grace = grace_state
            .hand
            .as_ref()
            .unwrap()
            .timers
            .grace_deadline_ms
            .expect("grace timer should be active");
        let rec_grace =
            assert_crash_recovery_equals(&grace_state, &store, TableId(42), 8_000, action_dl, None);
        assert_eq!(
            rec_grace
                .state
                .hand
                .as_ref()
                .unwrap()
                .timers
                .grace_deadline_ms,
            Some(orig_grace + 8_000)
        );

        // Reconnect and go all-in preflop to trigger RIT Offer
        let reconn_ms = action_dl + 1_000;
        block_on(session.apply_command(
            EngineCommand::SetConnectionState {
                player_id: actor_id,
                connected: true,
                now_ms: reconn_ms,
            },
            reconn_ms,
        ))
        .unwrap();
        let tok1 = session.state().hand.as_ref().unwrap().turn_token;
        block_on(session.apply_command(
            EngineCommand::PlayerAction {
                player_id: actor_id,
                turn_token: tok1,
                action: BetAction::RaiseTo(5_000),
                now_ms: reconn_ms + 100,
            },
            reconn_ms + 100,
        ))
        .unwrap();

        let other = session.state().hand.as_ref().unwrap().acting_seat.unwrap();
        let other_id = session.state().seats[other as usize]
            .as_ref()
            .unwrap()
            .player_id;
        let tok2 = session.state().hand.as_ref().unwrap().turn_token;
        block_on(session.apply_command(
            EngineCommand::PlayerAction {
                player_id: other_id,
                turn_token: tok2,
                action: BetAction::Call,
                now_ms: reconn_ms + 200,
            },
            reconn_ms + 200,
        ))
        .unwrap();

        let rit_state = session.state().clone();
        assert_eq!(rit_state.phase, TablePhase::AwaitingRitConsent);
        let orig_rit_dl = rit_state
            .hand
            .as_ref()
            .unwrap()
            .rit_offer
            .as_ref()
            .unwrap()
            .deadline_ms;

        let rec_rit = assert_crash_recovery_equals(
            &rit_state,
            &store,
            TableId(42),
            3_500,
            reconn_ms + 200,
            None,
        );
        assert_eq!(
            rec_rit
                .state
                .hand
                .as_ref()
                .unwrap()
                .rit_offer
                .as_ref()
                .unwrap()
                .deadline_ms,
            orig_rit_dl + 3_500
        );
    }

    #[test]
    fn encrypted_snapshots_scrubbing_and_idempotent_checkpoints() {
        let mut kms = InMemoryKmsKeyProvider::new(KeyId(1), [0x42; 32]);
        kms.rotate_key(KeyId(2), [0x99; 32]);
        let cipher = ChaCha20HmacCipher::new(kms);

        let store = FaultInjectingWalStore::new();
        let policy = SnapshotPolicy {
            every_n_hands: 1,
            interval_ms: 300_000,
        };
        let mut session = setup_two_player_session(store.clone(), false, policy);

        // Record idempotent billing ticks and ledger grants
        assert!(block_on(session.record_billing_tick(0, 1_500)).unwrap());
        assert!(!block_on(session.record_billing_tick(0, 1_501)).unwrap()); // duplicate suppressed
        assert!(block_on(session.record_ledger_grant(TransferId(700), 1_510)).unwrap());
        assert!(!block_on(session.record_ledger_grant(TransferId(700), 1_511)).unwrap());

        block_on(session.apply_command_with_cipher(
            EngineCommand::ApplyStackGrant {
                player_id: UserId(1),
                amount: 1_000,
                grant_id: GrantId(700),
                source: poker_core::StackGrantSource::External,
                now_ms: 1_600,
            },
            1_600,
            Some(&cipher),
        ))
        .unwrap();

        // Play a fast fold hand to trigger encrypted snapshot at HandCompleted
        block_on(session.apply_command_with_cipher(
            EngineCommand::StartHand {
                rng_seed: [0xDE; 32],
                force_bomb_pot: false,
                now_ms: 2_000,
            },
            2_000,
            Some(&cipher),
        ))
        .unwrap();

        let actor = session.state().hand.as_ref().unwrap().acting_seat.unwrap();
        let pid = session.state().seats[actor as usize]
            .as_ref()
            .unwrap()
            .player_id;
        let tok = session.state().hand.as_ref().unwrap().turn_token;
        block_on(session.apply_command_with_cipher(
            EngineCommand::PlayerAction {
                player_id: pid,
                turn_token: tok,
                action: BetAction::Fold,
                now_ms: 2_100,
            },
            2_100,
            Some(&cipher),
        ))
        .unwrap();

        // Snapshot was automatically persisted and encrypted; verify raw snapshot fails plaintext decode
        let bundle_before_scrub = block_on(store.load_recovery_stream(TableId(42))).unwrap();
        let snap = bundle_before_scrub.snapshot.as_ref().unwrap();
        assert!(decode_snapshot(&snap.data).is_err());

        // Scrub superseded WAL entries and verify StartHand seed was zeroed/scrubbed
        let scrubbed_count = block_on(session.scrub_superseded_entries()).unwrap();
        assert_eq!(scrubbed_count, 1);
        let all = store.inner().all_entries(TableId(42)).unwrap();
        assert!(all
            .iter()
            .any(|e| matches!(e.payload, WalPayload::Scrubbed)));
        assert!(!all.iter().any(|e| matches!(
            e.payload,
            WalPayload::CommandWithSeed(EngineCommand::StartHand { .. })
        )));

        // Append one more billing tick AFTER snapshot, then recover using cipher
        assert!(block_on(session.record_billing_tick(1, 2_500)).unwrap());
        let recovered =
            assert_crash_recovery_equals(session.state(), &store, TableId(42), 1_000, 2_500, Some(&cipher));
        assert!(recovered.applied_billing_ticks.contains(&0));
        assert!(recovered.applied_billing_ticks.contains(&1));
        assert_eq!(recovered.applied_billing_ticks.len(), 2);
        assert!(recovered.applied_ledger_grants.contains(&TransferId(700)));

        // Tampered ciphertext must be rejected by HMAC
        let mut tampered_bundle = block_on(store.load_recovery_stream(TableId(42))).unwrap();
        let last = tampered_bundle
            .snapshot
            .as_mut()
            .unwrap()
            .data
            .last_mut()
            .unwrap();
        *last ^= 0xFF;
        assert!(matches!(
            rehydrate_encrypted(&tampered_bundle, 4_000, &cipher),
            Err(WalError::Encryption(_))
        ));
    }

    #[test]
    fn fault_injection_and_compression_crc_guards() {
        let store = FaultInjectingWalStore::new();
        let mut session =
            setup_two_player_session(store.clone(), false, SnapshotPolicy::default());

        // FailNextSnapshot leaves state intact
        store.arm_fault(WalFault::FailNextSnapshot);
        assert!(matches!(
            block_on(session.save_snapshot(1_500, None)),
            Err(WalError::FaultInjected(_))
        ));

        // FailAfterAppends(1): first succeeds, second fails
        store.arm_fault(WalFault::FailAfterAppends(1));
        block_on(session.apply_command(
            EngineCommand::PauseTable {
                reason: "break".into(),
                now_ms: 1_600,
            },
            1_600,
        ))
        .unwrap();
        assert!(matches!(
            block_on(session.apply_command(EngineCommand::ResumeTable { now_ms: 1_700 }, 1_700)),
            Err(WalError::FaultInjected(_))
        ));

        // Compression round-trip on repetitive data actually shrinks payload
        let repetitive = vec![0xAA; 2048];
        let compressed = compress_bytes(&repetitive);
        assert!(compressed.len() < 128);
        assert_eq!(decompress_bytes(&compressed).unwrap(), repetitive);

        // Strict WAL frame decoder rejects truncated/corrupted frames when truncate_partial_tail=false
        let entry = WalEntry {
            table_id: TableId(1),
            wal_seq: 1,
            timestamp_ms: 100,
            payload: WalPayload::BillingTick(5),
        };
        let frame = encode_wal_frame(&entry);
        assert!(decode_wal_frames(&frame[..frame.len() - 3], false).is_err());
        assert!(decode_wal_frames(&frame[..frame.len() - 3], true)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn plo4_bomb_pot_periodic_snapshot_and_session_recover_continuation() {
        let store = FaultInjectingWalStore::new();
        let plo_cfg = TableConfig {
            variant: Variant::Plo4,
            max_seats: 6,
            small_blind: 50,
            big_blind: 100,
            ante: 0,
            big_blind_ante: false,
            min_buyin: 1_000,
            max_buyin: 50_000,
            action_clock_ms: Some(15_000),
            timebank_initial_ms: 30_000,
            timebank_max_chips: 3,
            timebank_replenish_hands: 5,
            disconnect_grace_ms: 25_000,
            allow_utg_straddle: true,
            allow_mississippi_straddle: true,
            allow_run_it_twice: true,
            bomb_pot_rule: Some(poker_core::BombPotRule::EveryNHands {
                n: 2,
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

        let policy = SnapshotPolicy {
            every_n_hands: 2,
            interval_ms: 300_000,
        };

        let mut session = block_on(async {
            let mut s = WalTableSession::create(
                store.clone(),
                TableId(99),
                None,
                plo_cfg,
                1_000,
                policy,
            )
            .await
            .unwrap();
            for (seat, uid, name) in [(0u8, 1u64, "A"), (1, 2, "B"), (2, 3, "C")] {
                s.apply_command(
                    EngineCommand::SeatPlayer {
                        player_id: UserId(uid),
                        display_name: name.into(),
                        seat,
                        buyin: 10_000,
                        now_ms: 1_000 + u64::from(seat),
                    },
                    1_000 + u64::from(seat),
                )
                .await
                .unwrap();
            }
            // Add a waitlisted player to test waitlist deadline shifting on recovery
            s.apply_command(
                EngineCommand::JoinWaitlist {
                    player_id: UserId(4),
                    display_name: "D".into(),
                    now_ms: 1_100,
                },
                1_100,
            )
            .await
            .unwrap();
            s
        });

        // Hand 1: fast fold to complete hand 1
        block_on(session.apply_command(
            EngineCommand::StartHand {
                rng_seed: [0x11; 32],
                force_bomb_pot: false,
                now_ms: 2_000,
            },
            2_000,
        ))
        .unwrap();
        while session.state().hand.is_some() {
            let actor = session.state().hand.as_ref().unwrap().acting_seat.unwrap();
            let pid = session.state().seats[actor as usize]
                .as_ref()
                .unwrap()
                .player_id;
            let tok = session.state().hand.as_ref().unwrap().turn_token;
            block_on(session.apply_command(
                EngineCommand::PlayerAction {
                    player_id: pid,
                    turn_token: tok,
                    action: BetAction::Fold,
                    now_ms: 2_100,
                },
                2_100,
            ))
            .unwrap();
        }

        // Hand 2: automatic Double-Board PLO4 Bomb Pot (every 2 hands) -> starts on Flop!
        block_on(session.apply_command(
            EngineCommand::StartHand {
                rng_seed: [0x22; 32],
                force_bomb_pot: false,
                now_ms: 3_000,
            },
            3_000,
        ))
        .unwrap();
        assert!(session.state().hand.as_ref().unwrap().is_double_board);
        assert!(session.state().hand.as_ref().unwrap().board_b.is_some());

        // Arm partial tail crash after 1 more action, then recover full WalTableSession & continue playing!
        store.arm_fault(WalFault::PartialTailAfterAppends {
            remaining: 1,
            keep_bytes: 5,
        });
        let a1 = session.state().hand.as_ref().unwrap().acting_seat.unwrap();
        let p1 = session.state().seats[a1 as usize].as_ref().unwrap().player_id;
        let t1 = session.state().hand.as_ref().unwrap().turn_token;
        block_on(session.apply_command(
            EngineCommand::PlayerAction {
                player_id: p1,
                turn_token: t1,
                action: BetAction::Check,
                now_ms: 3_100,
            },
            3_100,
        ))
        .unwrap();

        let pre_crash_state = session.state().clone();
        let a2 = pre_crash_state.hand.as_ref().unwrap().acting_seat.unwrap();
        let p2 = pre_crash_state.seats[a2 as usize].as_ref().unwrap().player_id;
        let t2 = pre_crash_state.hand.as_ref().unwrap().turn_token;
        let err = block_on(session.apply_command(
            EngineCommand::PlayerAction {
                player_id: p2,
                turn_token: t2,
                action: BetAction::Check,
                now_ms: 3_200,
            },
            3_200,
        ))
        .unwrap_err();
        assert!(matches!(err, WalError::FaultInjected(_)));

        // Recover live WalTableSession on standby node 2_500ms later and continue the hand!
        let (mut recovered_session, downtime_ms) = block_on(WalTableSession::recover(
            store.clone(),
            TableId(99),
            3_100 + 2_500,
            policy,
            None,
        ))
        .unwrap();
        assert_eq!(downtime_ms, 2_500);

        let mut expected = pre_crash_state;
        expected.shift_deadlines(2_500);
        assert_eq!(recovered_session.state(), &expected);

        // Continue applying p2's Check on the recovered standby session cleanly!
        block_on(recovered_session.apply_command(
            EngineCommand::PlayerAction {
                player_id: p2,
                turn_token: t2,
                action: BetAction::Check,
                now_ms: 5_700,
            },
            5_700,
        ))
        .unwrap();
        assert_recovered_conservation(recovered_session.state()).unwrap();
    }

    #[test]
    fn noop_tick_does_not_append_or_advance_wal_seq() {
        let store = FaultInjectingWalStore::new();
        let policy = SnapshotPolicy {
            every_n_hands: 0,
            interval_ms: 0,
        };
        let mut session = setup_two_player_session(store.clone(), false, policy);
        block_on(session.apply_command(
            EngineCommand::StartHand {
                rng_seed: [0x33; 32],
                force_bomb_pot: false,
                now_ms: 2_000,
            },
            2_000,
        ))
        .unwrap();

        let seq_before = session.wal_seq();
        let count_before = store.inner().all_entries(TableId(42)).unwrap().len();
        assert_eq!(seq_before, count_before as u64);

        // Repeated no-op ticks before action deadline must not touch the WAL.
        for ts in [2_050, 2_100, 2_150] {
            let evs = block_on(session.apply_command(EngineCommand::Tick { now_ms: ts }, ts)).unwrap();
            assert!(evs.is_empty());
            assert_eq!(session.wal_seq(), seq_before);
            assert_eq!(
                store.inner().all_entries(TableId(42)).unwrap().len(),
                count_before
            );
        }

        // Advancing past the action deadline mutates state/emits events and appends normally.
        let evs = block_on(session.apply_command(EngineCommand::Tick { now_ms: 200_000 }, 200_000))
            .unwrap();
        assert!(!evs.is_empty());
        assert_eq!(session.wal_seq(), seq_before + 1);
        assert_eq!(
            store.inner().all_entries(TableId(42)).unwrap().len(),
            count_before + 1
        );

        let (recovered, _) =
            block_on(WalTableSession::recover(store, TableId(42), 200_500, policy, None)).unwrap();
        assert_eq!(recovered.wal_seq(), seq_before + 1);
        assert_recovered_conservation(recovered.state()).unwrap();
    }

    #[test]
    fn v1_wal_and_snapshot_decode_compat_and_v2_preserves_new_fields() {
        // Construct a synthetic V1 WAL frame (`PWF1`) with TableCreated and verify decoding.
        let mut v1_payload = Vec::new();
        v1_payload.extend_from_slice(b"PWF1");
        v1_payload.extend_from_slice(&77u64.to_le_bytes()); // table_id
        v1_payload.extend_from_slice(&1u64.to_le_bytes()); // wal_seq
        v1_payload.extend_from_slice(&1_000u64.to_le_bytes()); // timestamp_ms
        v1_payload.push(0); // WalPayload::TableCreated
        v1_payload.push(0); // club_id: None
        // V1 TableConfig:
        v1_payload.push(1); // Variant::Plo4
        v1_payload.push(6); // max_seats
        v1_payload.extend_from_slice(&50u64.to_le_bytes()); // sb
        v1_payload.extend_from_slice(&100u64.to_le_bytes()); // bb
        v1_payload.extend_from_slice(&0u64.to_le_bytes()); // ante
        v1_payload.push(0); // bba
        v1_payload.extend_from_slice(&1_000u64.to_le_bytes()); // min_buyin
        v1_payload.extend_from_slice(&20_000u64.to_le_bytes()); // max_buyin
        v1_payload.push(1); // action_clock_ms: Some
        v1_payload.extend_from_slice(&15_000u64.to_le_bytes());
        v1_payload.extend_from_slice(&30_000u64.to_le_bytes()); // timebank_initial_ms
        v1_payload.extend_from_slice(&10u32.to_le_bytes()); // timebank_replenish_hands
        v1_payload.extend_from_slice(&25_000u64.to_le_bytes()); // disconnect_grace_ms
        v1_payload.push(0); // allow_utg_straddle
        v1_payload.push(0); // allow_mississippi_straddle
        v1_payload.push(1); // allow_run_it_twice
        v1_payload.push(0); // bomb_pot_rule: None
        v1_payload.push(1); // allow_rabbit_hunt

        let mut v1_frame = Vec::new();
        v1_frame.extend_from_slice(&(v1_payload.len() as u32).to_le_bytes());
        v1_frame.extend_from_slice(&v1_payload);
        v1_frame.extend_from_slice(&crc32(&v1_payload).to_le_bytes());

        let decoded_v1 = decode_wal_frames(&v1_frame, false).unwrap();
        assert_eq!(decoded_v1.len(), 1);
        match &decoded_v1[0].payload {
            WalPayload::TableCreated { config, .. } => {
                assert_eq!(config.variant, Variant::Plo4);
                assert!(!config.require_buyin_approval);
                assert_eq!(config.timebank_max_chips, 3);
            }
            other => panic!("unexpected payload: {other:?}"),
        }

        // Construct a synthetic V1 snapshot (`PWS1`) with 1 occupied seat and verify decoding.
        let mut v1_snap = Vec::new();
        v1_snap.extend_from_slice(b"PWS1");
        v1_snap.extend_from_slice(&2u64.to_le_bytes()); // wal_seq
        v1_snap.extend_from_slice(&2_000u64.to_le_bytes()); // timestamp_ms
        // write_table_state_base V1:
        v1_snap.extend_from_slice(&77u64.to_le_bytes()); // table_id
        v1_snap.push(0); // club_id: None
        v1_snap.extend_from_slice(&v1_payload[30..]); // V1 TableConfig bytes
        v1_snap.push(0); // pending_config: None
        v1_snap.push(0); // phase: WaitingForHand
        v1_snap.push(0); // paused
        v1_snap.push(0); // pause_reason: None
        v1_snap.extend_from_slice(&1u32.to_le_bytes()); // seats.len = 1
        v1_snap.push(1); // seat 0 = Some
        v1_snap.extend_from_slice(&9u64.to_le_bytes()); // player_id
        v1_snap.extend_from_slice(&3u32.to_le_bytes()); // display_name len
        v1_snap.extend_from_slice(b"Bob");
        v1_snap.extend_from_slice(&5_000u64.to_le_bytes()); // stack
        v1_snap.extend_from_slice(&0u64.to_le_bytes()); // pending_topup
        v1_snap.extend_from_slice(&0u64.to_le_bytes()); // street_bet
        v1_snap.extend_from_slice(&0u64.to_le_bytes()); // total_committed
        v1_snap.push(0); // sitting_out
        v1_snap.push(0); // leaving_after_hand
        v1_snap.push(0); // straddle_enabled
        v1_snap.push(1); // connected
        v1_snap.extend_from_slice(&30_000u64.to_le_bytes()); // timebank_ms
        v1_snap.push(0); // in_hand
        v1_snap.extend_from_slice(&0u64.to_le_bytes()); // hand_starting_stack
        v1_snap.push(0); // folded
        v1_snap.push(0); // all_in
        v1_snap.push(0); // acted_this_round
        v1_snap.push(0); // acted_on_full_raise
        v1_snap.extend_from_slice(&0u32.to_le_bytes()); // hole_cards len
        v1_snap.push(0); // revealed_mask
        v1_snap.push(0); // pre_action: None
        v1_snap.extend_from_slice(&0u32.to_le_bytes()); // waitlist len
        v1_snap.push(0); // dealer_seat: None
        v1_snap.extend_from_slice(&0u64.to_le_bytes()); // hand_counter
        v1_snap.extend_from_slice(&1u64.to_le_bytes()); // next_turn_token
        v1_snap.push(0); // queued_bomb_pot: None
        v1_snap.extend_from_slice(&0u32.to_le_bytes()); // grants len
        v1_snap.extend_from_slice(&5_000u64.to_le_bytes()); // total_in
        v1_snap.extend_from_slice(&0u64.to_le_bytes()); // total_out
        v1_snap.extend_from_slice(&8_000u64.to_le_bytes()); // rit_offer_timeout_ms
        v1_snap.extend_from_slice(&45_000u64.to_le_bytes()); // waitlist_claim_timeout_ms
        v1_snap.extend_from_slice(&0u32.to_le_bytes()); // hand_commands len
        v1_snap.extend_from_slice(&0u32.to_le_bytes()); // applied_billing_ticks len
        v1_snap.extend_from_slice(&0u32.to_le_bytes()); // applied_ledger_grants len

        let mut v1_snap_compressed = compress_bytes(&v1_snap);
        v1_snap_compressed.extend_from_slice(&crc32(&v1_snap_compressed).to_le_bytes());
        let decoded_snap = decode_snapshot(&v1_snap_compressed).unwrap();
        assert_eq!(decoded_snap.base_state.config.variant, Variant::Plo4);
        assert_eq!(decoded_snap.base_state.config.timebank_max_chips, 3);
        assert_eq!(
            decoded_snap.base_state.seats[0].as_ref().unwrap().timebank_chips,
            1
        );

        // V2 roundtrip preserves ROE, roe_current_variant, roe_orbit_anchor_seat, require_buyin_approval, timebank_max_chips, timebank_chips.
        let store = FaultInjectingWalStore::new();
        let mut cfg = test_config(false);
        cfg.variant = Variant::Roe;
        cfg.require_buyin_approval = true;
        cfg.timebank_max_chips = 5;
        let mut session = block_on(WalTableSession::create(
            store.clone(),
            TableId(88),
            None,
            cfg,
            1_000,
            SnapshotPolicy {
                every_n_hands: 1,
                interval_ms: 0,
            },
        ))
        .unwrap();
        for (seat, uid, name) in [(0u8, 1u64, "A"), (1, 2, "B")] {
            block_on(session.apply_command(
                EngineCommand::SeatPlayer {
                    player_id: UserId(uid),
                    display_name: name.into(),
                    seat,
                    buyin: 5_000,
                    now_ms: 1_100,
                },
                1_100,
            ))
            .unwrap();
        }
        // Play 2 hands so ROE rotates from Nlh -> Plo4 on hand 3 (heads-up anchor=0, dealer=1, dealer=0).
        for h in 0..3 {
            block_on(session.apply_command(
                EngineCommand::StartHand {
                    rng_seed: [h as u8; 32],
                    force_bomb_pot: false,
                    now_ms: 2_000 + h * 1_000,
                },
                2_000 + h * 1_000,
            ))
            .unwrap();
            if h < 2 {
                while session.state().hand.is_some() {
                    let a = session.state().hand.as_ref().unwrap().acting_seat.unwrap();
                    let pid = session.state().seats[a as usize].as_ref().unwrap().player_id;
                    let tok = session.state().hand.as_ref().unwrap().turn_token;
                    block_on(session.apply_command(
                        EngineCommand::PlayerAction {
                            player_id: pid,
                            turn_token: tok,
                            action: BetAction::Fold,
                            now_ms: 2_100 + h * 1_000,
                        },
                        2_100 + h * 1_000,
                    ))
                    .unwrap();
                }
            }
        }
        assert_eq!(session.state().active_variant(), Variant::Plo4);
        let expected_state = session.state().clone();
        let (recovered, _) =
            block_on(WalTableSession::recover(store, TableId(88), 4_000, SnapshotPolicy::default(), None))
                .unwrap();
        assert_eq!(recovered.state(), &expected_state);
        assert!(recovered.state().config.require_buyin_approval);
        assert_eq!(recovered.state().config.timebank_max_chips, 5);
        assert_eq!(
            recovered.state().seats[0].as_ref().unwrap().timebank_chips,
            5
        );
    }

    #[test]
    fn pre_action_all_variants_wal_command_and_snapshot_roundtrip() {
        use poker_core::PreAction;

        let store = FaultInjectingWalStore::new();
        let mut session = block_on(WalTableSession::create(
            store.clone(),
            TableId(99),
            None,
            test_config(false),
            1_000,
            SnapshotPolicy {
                every_n_hands: 1,
                interval_ms: 0,
            },
        ))
        .unwrap();

        for (seat, uid, name) in [(0u8, 1u64, "A"), (1, 2, "B"), (2, 3, "C")] {
            block_on(session.apply_command(
                EngineCommand::SeatPlayer {
                    player_id: UserId(uid),
                    display_name: name.into(),
                    seat,
                    buyin: 5_000,
                    now_ms: 1_100,
                },
                1_100,
            ))
            .unwrap();
        }
        block_on(session.apply_command(
            EngineCommand::StartHand {
                rng_seed: [0x11; 32],
                force_bomb_pot: false,
                now_ms: 1_200,
            },
            1_200,
        ))
        .unwrap();

        // Acting seat is 0 (BTN); seat 1 (SB) and seat 2 (BB) are waiting to act.
        // Round-trip every PreAction variant via WAL commands & recovery (including snapshot).
        let bb_uid = UserId(3);
        let sb_uid = UserId(2);
        let variants = [
            (bb_uid, PreAction::Check),
            (bb_uid, PreAction::CheckOrFold),
            (bb_uid, PreAction::Fold),
            (bb_uid, PreAction::CallAny),
            (bb_uid, PreAction::None),
            (sb_uid, PreAction::Call { expected_bet: 100 }),
            (bb_uid, PreAction::CallAny),
        ];
        for (i, (uid, pa)) in variants.iter().enumerate() {
            block_on(session.apply_command(
                EngineCommand::SetPreAction {
                    player_id: *uid,
                    pre_action: *pa,
                    now_ms: 1_300 + i as u64,
                },
                1_300 + i as u64,
            ))
            .unwrap();
        }
        assert_eq!(
            session.state().seats[1].as_ref().unwrap().pre_action,
            Some(PreAction::Call { expected_bet: 100 })
        );
        assert_eq!(
            session.state().seats[2].as_ref().unwrap().pre_action,
            Some(PreAction::CallAny)
        );

        let last_ts = 1_300 + (variants.len() as u64 - 1);
        let expected = session.state().clone();
        let (recovered, _) = block_on(WalTableSession::recover(
            store,
            TableId(99),
            last_ts,
            SnapshotPolicy::default(),
            None,
        ))
        .unwrap();
        assert_eq!(recovered.state(), &expected);
        assert_eq!(
            recovered.state().seats[1].as_ref().unwrap().pre_action,
            Some(PreAction::Call { expected_bet: 100 })
        );
        assert_eq!(
            recovered.state().seats[2].as_ref().unwrap().pre_action,
            Some(PreAction::CallAny)
        );

        // Verify direct codec round-trip for every PreAction variant including None inside WalPayload::CommandWithSeed.
        for pa in [
            PreAction::None,
            PreAction::CheckOrFold,
            PreAction::Check,
            PreAction::Call { expected_bet: 250 },
            PreAction::Fold,
            PreAction::CallAny,
        ] {
            let cmd = EngineCommand::SetPreAction {
                player_id: UserId(42),
                pre_action: pa,
                now_ms: 9_999,
            };
            let entry = WalEntry {
                table_id: TableId(99),
                wal_seq: 1,
                timestamp_ms: 9_999,
                payload: WalPayload::CommandWithSeed(cmd),
            };
            let frame = codec::encode_wal_frame(&entry);
            let decoded = codec::decode_wal_frames(&frame, true).unwrap();
            assert_eq!(decoded.len(), 1);
            assert_eq!(decoded[0], entry);
        }
    }

    #[test]
    fn seed_ceremony_inputs_wal_roundtrip_recovery_and_scrub() {
        use poker_core::{HandId, HandSeedProof, SeedContribution};

        let store = FaultInjectingWalStore::new();
        let mut session =
            setup_two_player_session(store.clone(), false, SnapshotPolicy::default());

        let proof = HandSeedProof {
            server_seed: "aa".repeat(32),
            server_commit: "bb".repeat(32),
            final_seed: "cc".repeat(32),
            contributions: vec![
                SeedContribution {
                    player_id: UserId(1),
                    seat: 0,
                    client_commit: "11".repeat(32),
                    client_secret: Some("22".repeat(32)),
                    verified: true,
                },
                SeedContribution {
                    player_id: UserId(2),
                    seat: 1,
                    client_commit: "33".repeat(32),
                    client_secret: None,
                    verified: false,
                },
            ],
        };

        block_on(session.record_seed_ceremony(HandId(1), proof.clone(), 1_900)).unwrap();
        let seed_seq = session.wal_seq();
        block_on(session.apply_command(
            EngineCommand::StartHand {
                rng_seed: [0xCC; 32],
                force_bomb_pot: false,
                now_ms: 2_000,
            },
            2_000,
        ))
        .unwrap();

        // Recovery before snapshot preserves seed proof in RecoveredTable / WalTableSession.
        let (recovered, _) = block_on(WalTableSession::recover(
            store.clone(),
            TableId(42),
            2_500,
            SnapshotPolicy::default(),
            None,
        ))
        .unwrap();
        assert_eq!(recovered.seed_proofs().get(&HandId(1)), Some(&proof));

        // Snapshot + scrub scrubs the WAL tail entry while preserving proof inside snapshot.
        block_on(session.save_snapshot(2_600, None)).unwrap();
        let scrubbed_count = block_on(session.scrub_superseded_entries()).unwrap();
        assert!(scrubbed_count >= 2);
        let bundle = block_on(store.load_recovery_stream(TableId(42))).unwrap();
        assert!(bundle.entries.is_empty());
        assert!(codec::decode_snapshot(&bundle.snapshot.unwrap().data)
            .unwrap()
            .seed_proofs
            .get(&HandId(1))
            == Some(&proof));
        let _ = seed_seq;
    }

    #[test]
    fn clear_finished_hand_command_wal_roundtrip() {
        let entry = WalEntry {
            table_id: TableId(42),
            wal_seq: 99,
            timestamp_ms: 12_345,
            payload: WalPayload::CommandWithSeed(EngineCommand::ClearFinishedHand {
                now_ms: 12_345,
            }),
        };
        let frame = codec::encode_wal_frame(&entry);
        let decoded = codec::decode_wal_frames(&frame, true).unwrap();
        assert_eq!(decoded, vec![entry]);
    }

    #[test]
    fn inactivity_counters_wal_snapshot_v3_roundtrip() {
        let store = FaultInjectingWalStore::new();
        let mut session =
            setup_two_player_session(store.clone(), false, SnapshotPolicy::default());

        // Hand 1: timeout seat 0 once -> consecutive_timeouts == 1.
        block_on(session.apply_command(
            EngineCommand::StartHand {
                rng_seed: [0x21; 32],
                force_bomb_pot: false,
                now_ms: 2_000,
            },
            2_000,
        ))
        .unwrap();
        let dl = session
            .state()
            .hand
            .as_ref()
            .unwrap()
            .timers
            .action_deadline_ms
            .unwrap();
        block_on(session.apply_command(EngineCommand::Tick { now_ms: dl }, dl)).unwrap();

        // Finish hand cleanly or mark seat 1 offline for 1 hand, save snapshot, and recover.
        block_on(session.apply_command(
            EngineCommand::SetConnectionState {
                player_id: UserId(2),
                connected: false,
                now_ms: dl + 100,
            },
            dl + 100,
        ))
        .unwrap();
        let seat0_ct_before = session.state().seats[0].as_ref().unwrap().consecutive_timeouts;
        assert_eq!(seat0_ct_before, 1);

        block_on(session.save_snapshot(dl + 200, None)).unwrap();
        let (recovered, _) = block_on(WalTableSession::recover(
            store,
            TableId(42),
            dl + 300,
            SnapshotPolicy::default(),
            None,
        ))
        .unwrap();
        assert_eq!(
            recovered.state().seats[0]
                .as_ref()
                .unwrap()
                .consecutive_timeouts,
            1
        );
    }

    #[test]
    fn snapshot_v5_roundtrips_club_pool_config_and_collected() {
        let store = FaultInjectingWalStore::new();
        let mut cfg = test_config(false);
        cfg.club_pool_bps = 500;
        cfg.club_pool_cap_chips = 60;
        cfg.club_pool_no_flop_no_drop = true;
        let mut session = block_on(WalTableSession::create(
            store.clone(),
            TableId(99),
            None,
            cfg,
            1_000,
            SnapshotPolicy::default(),
        ))
        .unwrap();
        block_on(session.apply_command(
            EngineCommand::SeatPlayer {
                player_id: UserId(1),
                display_name: "A".into(),
                seat: 0,
                buyin: 5_000,
                now_ms: 1_010,
            },
            1_010,
        ))
        .unwrap();
        block_on(session.apply_command(
            EngineCommand::SeatPlayer {
                player_id: UserId(2),
                display_name: "B".into(),
                seat: 1,
                buyin: 5_000,
                now_ms: 1_020,
            },
            1_020,
        ))
        .unwrap();
        block_on(session.apply_command(
            EngineCommand::StartHand {
                rng_seed: [7u8; 32],
                force_bomb_pot: false,
                now_ms: 1_030,
            },
            1_030,
        ))
        .unwrap();
        let mut ts = 1_040u64;
        while session.state().hand.is_some() {
            let h = session.state().hand.as_ref().unwrap();
            let seat = h.acting_seat.unwrap();
            let pid = session.state().seats[seat as usize].as_ref().unwrap().player_id;
            let tok = h.turn_token;
            let action = if h.current_bet
                > session.state().seats[seat as usize].as_ref().unwrap().street_bet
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
            ts += 10;
        }
        let collected = session.state().club_pool_collected;
        assert!(collected > 0);
        block_on(session.save_snapshot(ts + 100, None)).unwrap();

        let (recovered, _) = block_on(WalTableSession::recover(
            store,
            TableId(99),
            ts + 200,
            SnapshotPolicy::default(),
            None,
        ))
        .unwrap();
        assert_eq!(recovered.state().config.club_pool_bps, 500);
        assert_eq!(recovered.state().config.club_pool_cap_chips, 60);
        assert!(recovered.state().config.club_pool_no_flop_no_drop);
        assert_eq!(recovered.state().club_pool_collected, collected);
        assert!(recovered.state().is_chip_conserved());
    }

    #[test]
    fn snapshot_v6_roundtrips_tournament_state() {
        let store = FaultInjectingWalStore::new();
        let mut cfg = test_config(false);
        cfg.tournament_mode = true;
        cfg.ante = 25;
        cfg.big_blind_ante = true;
        let mut session = block_on(WalTableSession::create(
            store.clone(),
            TableId(106),
            Some(ClubId(7)),
            cfg,
            1_000,
            SnapshotPolicy::default(),
        ))
        .unwrap();

        block_on(session.apply_command(
            EngineCommand::SeatPlayer {
                player_id: UserId(1),
                display_name: "A".into(),
                seat: 0,
                buyin: 5_000,
                now_ms: 1_010,
            },
            1_010,
        ))
        .unwrap();
        block_on(session.apply_command(
            EngineCommand::SeatPlayer {
                player_id: UserId(2),
                display_name: "B".into(),
                seat: 1,
                buyin: 5_000,
                now_ms: 1_020,
            },
            1_020,
        ))
        .unwrap();
        block_on(session.apply_command(
            EngineCommand::SetPauseAfterHand {
                paused: true,
                now_ms: 1_025,
            },
            1_025,
        ))
        .unwrap();
        // Temporarily clear so hand starts, then stage UpdateBlinds + SetPauseAfterHand mid-hand.
        block_on(session.apply_command(
            EngineCommand::SetPauseAfterHand {
                paused: false,
                now_ms: 1_026,
            },
            1_026,
        ))
        .unwrap();
        block_on(session.apply_command(
            EngineCommand::StartHand {
                rng_seed: [0x66; 32],
                force_bomb_pot: false,
                now_ms: 1_030,
            },
            1_030,
        ))
        .unwrap();
        block_on(session.apply_command(
            EngineCommand::UpdateBlinds {
                small_blind: 100,
                big_blind: 200,
                ante: 200,
                big_blind_ante: true,
                now_ms: 1_040,
            },
            1_040,
        ))
        .unwrap();
        block_on(session.apply_command(
            EngineCommand::SetPauseAfterHand {
                paused: true,
                now_ms: 1_050,
            },
            1_050,
        ))
        .unwrap();
        assert_eq!(
            session.state().pending_blinds,
            Some(poker_core::PendingBlinds {
                small_blind: 100,
                big_blind: 200,
                ante: 200,
                big_blind_ante: true,
            })
        );
        assert!(session.state().pause_after_hand);

        // Snapshot directly verifies V8 magic ("PWS8") and full state roundtrip (incl. saved_timebanks, disconnect_grace_history, & offline/sitout timestamps).
        let mut base = session.state().clone();
        base.hand = None;
        base.last_hand = None;
        base.paused_at_ms = Some(999);
        base.saved_timebanks.insert(UserId(42), (1, 15_000));
        base.disconnect_grace_history
            .insert(UserId(42), vec![1_000, 5_000]);
        if let Some(s) = base.seats[0].as_mut() {
            s.disconnected_since_ms = Some(12_000);
            s.sitting_out_since_ms = Some(15_000);
        }
        let direct = WalSnapshotData {
            wal_seq: 1,
            timestamp_ms: 1_050,
            base_state: base,
            hand_commands: Vec::new(),
            applied_billing_ticks: std::collections::BTreeSet::new(),
            applied_ledger_grants: std::collections::BTreeSet::new(),
            seed_proofs: std::collections::BTreeMap::new(),
        };
        let encoded = encode_snapshot(&direct).unwrap();
        let raw = decompress_bytes(&encoded[..encoded.len() - 4]).unwrap();
        assert_eq!(&raw[..4], b"PWS8");
        let decoded = decode_snapshot(&encoded).unwrap();
        assert!(decoded.base_state.config.tournament_mode);
        assert_eq!(decoded.base_state.paused_at_ms, Some(999));
        assert_eq!(decoded.base_state.saved_timebanks.get(&UserId(42)), Some(&(1, 15_000)));
        assert_eq!(
            decoded.base_state.disconnect_grace_history.get(&UserId(42)),
            Some(&vec![1_000, 5_000])
        );
        assert_eq!(
            decoded.base_state.seats[0].as_ref().unwrap().disconnected_since_ms,
            Some(12_000)
        );
        assert_eq!(
            decoded.base_state.seats[0].as_ref().unwrap().sitting_out_since_ms,
            Some(15_000)
        );
        assert_eq!(
            decoded.base_state.pending_blinds,
            Some(poker_core::PendingBlinds {
                small_blind: 100,
                big_blind: 200,
                ante: 200,
                big_blind_ante: true,
            })
        );
        assert!(decoded.base_state.pause_after_hand);

        // Full WAL + snapshot session recovery mid-hand matches exactly.
        block_on(session.save_snapshot(1_060, None)).unwrap();
        let expected = session.state().clone();
        let (recovered, _) = block_on(WalTableSession::recover(
            store,
            TableId(106),
            1_060,
            SnapshotPolicy::default(),
            None,
        ))
        .unwrap();
        assert_eq!(recovered.state(), &expected);
        assert!(recovered.state().config.tournament_mode);
        assert_eq!(
            recovered.state().pending_blinds,
            Some(poker_core::PendingBlinds {
                small_blind: 100,
                big_blind: 200,
                ante: 200,
                big_blind_ante: true,
            })
        );
        assert!(recovered.state().pause_after_hand);
        assert!(recovered.state().is_chip_conserved());

        // Older V1 snapshot compatibility check defaults tournament fields to false/None/false.
        let mut v1_payload = Vec::new();
        v1_payload.extend_from_slice(b"PWF1");
        v1_payload.extend_from_slice(&77u64.to_le_bytes());
        v1_payload.extend_from_slice(&1u64.to_le_bytes());
        v1_payload.extend_from_slice(&1_000u64.to_le_bytes());
        v1_payload.push(0); // TableCreated
        v1_payload.push(0); // club_id: None
        v1_payload.push(0); // Variant::Nlh
        v1_payload.push(6); // max_seats
        v1_payload.extend_from_slice(&50u64.to_le_bytes());
        v1_payload.extend_from_slice(&100u64.to_le_bytes());
        v1_payload.extend_from_slice(&0u64.to_le_bytes());
        v1_payload.push(0);
        v1_payload.extend_from_slice(&1_000u64.to_le_bytes());
        v1_payload.extend_from_slice(&20_000u64.to_le_bytes());
        v1_payload.push(0);
        v1_payload.extend_from_slice(&0u64.to_le_bytes());
        v1_payload.extend_from_slice(&0u32.to_le_bytes());
        v1_payload.extend_from_slice(&10_000u64.to_le_bytes());
        v1_payload.push(0);
        v1_payload.push(0);
        v1_payload.push(0);
        v1_payload.push(0);
        v1_payload.push(0);
        let mut v1_snap = Vec::new();
        v1_snap.extend_from_slice(b"PWS1");
        v1_snap.extend_from_slice(&2u64.to_le_bytes());
        v1_snap.extend_from_slice(&2_000u64.to_le_bytes());
        v1_snap.extend_from_slice(&77u64.to_le_bytes());
        v1_snap.push(0);
        v1_snap.extend_from_slice(&v1_payload[30..]);
        v1_snap.push(0);
        v1_snap.push(0);
        v1_snap.push(0);
        v1_snap.push(0);
        v1_snap.extend_from_slice(&0u32.to_le_bytes());
        v1_snap.extend_from_slice(&0u32.to_le_bytes());
        v1_snap.push(0);
        v1_snap.extend_from_slice(&0u64.to_le_bytes());
        v1_snap.extend_from_slice(&1u64.to_le_bytes());
        v1_snap.push(0);
        v1_snap.extend_from_slice(&0u32.to_le_bytes());
        v1_snap.extend_from_slice(&0u64.to_le_bytes());
        v1_snap.extend_from_slice(&0u64.to_le_bytes());
        v1_snap.extend_from_slice(&8_000u64.to_le_bytes());
        v1_snap.extend_from_slice(&45_000u64.to_le_bytes());
        v1_snap.extend_from_slice(&0u32.to_le_bytes());
        v1_snap.extend_from_slice(&0u32.to_le_bytes());
        v1_snap.extend_from_slice(&0u32.to_le_bytes());
        let mut v1_compressed = compress_bytes(&v1_snap);
        v1_compressed.extend_from_slice(&crc32(&v1_compressed).to_le_bytes());
        let dec_v1 = decode_snapshot(&v1_compressed).unwrap();
        assert!(!dec_v1.base_state.config.tournament_mode);
        assert_eq!(dec_v1.base_state.pending_blinds, None);
        assert!(!dec_v1.base_state.pause_after_hand);
    }

    #[test]
    fn double_recovery_with_snapshot_preserves_both_deadline_extensions() {
        let store = FaultInjectingWalStore::new();
        let mut session =
            setup_two_player_session(store.clone(), false, SnapshotPolicy::default());

        let t0 = 2_000u64;
        block_on(session.apply_command(
            EngineCommand::StartHand {
                rng_seed: [0x5A; 32],
                force_bomb_pot: false,
                now_ms: t0,
            },
            t0,
        ))
        .unwrap();
        let pre_crash_state = session.state().clone();
        let initial_deadline = pre_crash_state
            .hand
            .as_ref()
            .unwrap()
            .timers
            .action_deadline_ms
            .expect("active action deadline");

        // Crash #1 -> recover at T1 -> save snapshot at wall-clock T1.
        let dt1 = 3_000u64;
        let t1 = t0 + dt1;
        let (mut rec1, observed_dt1) = block_on(WalTableSession::recover(
            store.clone(),
            TableId(42),
            t1,
            SnapshotPolicy::default(),
            None,
        ))
        .unwrap();
        assert_eq!(observed_dt1, dt1);
        assert_eq!(
            rec1.state().hand.as_ref().unwrap().timers.action_deadline_ms,
            Some(initial_deadline + dt1)
        );
        block_on(rec1.save_snapshot(t1, None)).unwrap();

        // Crash #2 -> recover at T2 from the snapshot saved at T1.
        let dt2 = 4_000u64;
        let t2 = t1 + dt2;
        let (rec2, observed_dt2) = block_on(WalTableSession::recover(
            store.clone(),
            TableId(42),
            t2,
            SnapshotPolicy::default(),
            None,
        ))
        .unwrap();
        assert_eq!(observed_dt2, dt1 + dt2);
        let mut expected_double = pre_crash_state.clone();
        expected_double.shift_deadlines(dt1 + dt2);
        assert_eq!(rec2.state(), &expected_double);
        assert_eq!(
            rec2.state().hand.as_ref().unwrap().timers.action_deadline_ms,
            Some(initial_deadline + dt1 + dt2)
        );
        assert_recovered_conservation(rec2.state()).unwrap();

        // Also simulate PG/NATS-style stores where outer WalSnapshotRecord.timestamp_ms and
        // RecoveryBundle.last_wal_timestamp_ms are populated with wall-clock saved_at_ms = T1.
        let mut pg_style_bundle = block_on(store.load_recovery_stream(TableId(42))).unwrap();
        pg_style_bundle.snapshot.as_mut().unwrap().timestamp_ms = t1;
        pg_style_bundle.last_wal_timestamp_ms = t1;
        let pg_rec2 = rehydrate(&pg_style_bundle, t2).unwrap();
        assert_eq!(pg_rec2.downtime_ms, dt1 + dt2);
        assert_eq!(pg_rec2.last_wal_timestamp_ms, t0);
        assert_eq!(pg_rec2.state, expected_double);
    }

    #[test]
    fn plaintext_snapshot_fallback_and_sealed_snapshot_wrong_key_rejected() {
        let store = FaultInjectingWalStore::new();
        let policy = SnapshotPolicy {
            every_n_hands: 0,
            interval_ms: 0,
        };
        let mut session = setup_two_player_session(store.clone(), false, policy);
        let cipher = ChaCha20HmacCipher::new(InMemoryKmsKeyProvider::new(KeyId(1), [0x42; 32]));
        let wrong_cipher =
            ChaCha20HmacCipher::new(InMemoryKmsKeyProvider::new(KeyId(1), [0x77; 32]));

        block_on(session.apply_command(
            EngineCommand::StartHand {
                rng_seed: [0xCD; 32],
                force_bomb_pot: false,
                now_ms: 2_000,
            },
            2_000,
        ))
        .unwrap();

        // 1. Save plaintext snapshot (cipher: None) -> recover with cipher: Some(&cipher).
        block_on(session.save_snapshot(2_000, None)).unwrap();
        let plaintext_bundle = block_on(store.load_recovery_stream(TableId(42))).unwrap();
        assert!(!is_sealed_envelope(
            &plaintext_bundle.snapshot.as_ref().unwrap().data
        ));

        let pre_plain_state = session.state().clone();
        // SEC-09: With cipher enabled and fallback disabled (default), plaintext snapshots fail closed.
        let rejected = block_on(WalTableSession::recover(
            store.clone(),
            TableId(42),
            3_000,
            policy,
            Some(&cipher),
        ));
        assert!(matches!(rejected, Err(WalError::Encryption(_))));

        // Only explicit opt-in allows one-time legacy plaintext snapshot recovery.
        let rec_from_plain =
            rehydrate_encrypted_with_fallback(&plaintext_bundle, 3_000, &cipher, true).unwrap();
        let mut expected_plain = pre_plain_state;
        expected_plain.shift_deadlines(1_000);
        assert_eq!(&rec_from_plain.state, &expected_plain);
        assert_recovered_conservation(&rec_from_plain.state).unwrap();

        // 2. Advance WAL and save sealed snapshot (cipher: Some(&cipher)) -> recover with same key.
        block_on(session.apply_command_with_cipher(
            EngineCommand::PauseTable {
                reason: "seal upgrade".into(),
                now_ms: 2_100,
            },
            2_100,
            Some(&cipher),
        ))
        .unwrap();
        block_on(session.save_snapshot(2_100, Some(&cipher))).unwrap();
        let sealed_bundle = block_on(store.load_recovery_stream(TableId(42))).unwrap();
        let sealed_snap = sealed_bundle.snapshot.as_ref().unwrap();
        assert!(is_sealed_envelope(&sealed_snap.data));
        assert!(decode_snapshot(&sealed_snap.data).is_err());

        let (rec_from_sealed, dt_sealed) = block_on(WalTableSession::recover(
            store.clone(),
            TableId(42),
            3_600,
            policy,
            Some(&cipher),
        ))
        .unwrap();
        let mut expected_sealed = session.state().clone();
        expected_sealed.shift_deadlines(dt_sealed);
        assert_eq!(rec_from_sealed.state(), &expected_sealed);
        assert_recovered_conservation(rec_from_sealed.state()).unwrap();

        // 3. Recover sealed snapshot with wrong key -> fails cleanly with WalError::Encryption.
        let wrong_res = block_on(WalTableSession::recover(
            store,
            TableId(42),
            3_600,
            policy,
            Some(&wrong_cipher),
        ));
        assert!(matches!(wrong_res, Err(WalError::Encryption(_))));
    }

    #[test]
    fn wal_entry_seal_open_aad_and_csprng_nonces() {
        let cipher = ChaCha20HmacCipher::new(InMemoryKmsKeyProvider::new(KeyId(1), [0x5A; 32]));
        let n1 = fill_csprng_nonce().unwrap();
        let n2 = fill_csprng_nonce().unwrap();
        assert_ne!(n1, n2, "CSPRNG nonces must be unique");

        let frame = b"secret-start-hand-seed-payload";
        let sealed = seal_wal_frame(TableId(7), 3, frame, &cipher).unwrap();
        assert!(is_sealed_envelope(&sealed));
        assert_ne!(&sealed[..], frame);

        // Correct AAD succeeds
        let opened = open_wal_frame(TableId(7), 3, &sealed, &cipher, false).unwrap();
        assert_eq!(opened.as_slice(), frame);

        // Wrong table_id or wal_seq fails authentication
        assert!(open_wal_frame(TableId(8), 3, &sealed, &cipher, false).is_err());
        assert!(open_wal_frame(TableId(7), 4, &sealed, &cipher, false).is_err());

        // Plaintext entry fails closed when fallback disabled, succeeds only on explicit opt-in
        assert!(open_wal_frame(TableId(7), 3, frame, &cipher, false).is_err());
        assert_eq!(
            open_wal_frame(TableId(7), 3, frame, &cipher, true).unwrap().as_slice(),
            frame
        );

        // TournamentInternal grant round-trips via codec tag 25
        let internal_entry = WalEntry {
            table_id: TableId(7),
            wal_seq: 4,
            timestamp_ms: 1_234,
            payload: WalPayload::CommandWithSeed(EngineCommand::ApplyStackGrant {
                player_id: UserId(1),
                amount: 500,
                grant_id: GrantId(999),
                source: poker_core::StackGrantSource::TournamentInternal,
                now_ms: 1_234,
            }),
        };
        let enc = encode_wal_frame(&internal_entry);
        let dec = decode_wal_frames(&enc, false).unwrap();
        assert_eq!(dec, vec![internal_entry]);
    }
}
