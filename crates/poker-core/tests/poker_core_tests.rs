//! Unit and randomized property tests for `poker-core`.

use poker_core::{
    apply, project_view, BetAction, BombPotRule, ClubId, EngineCommand, EngineError, EngineEvent,
    GrantId, PreAction, ProjectedHoleCards, ShowMask, StraddleKind, Street, TableConfig, TableId,
    TablePhase, TableState, TimelineEventKind, UserId, Variant,
};
use poker_eval::rng::ChaCha20Rng;

fn base_config(variant: Variant) -> TableConfig {
    TableConfig {
        variant,
        max_seats: 9,
        small_blind: 10,
        big_blind: 20,
        ante: 0,
        big_blind_ante: false,
        min_buyin: 100,
        max_buyin: 10_000,
        action_clock_ms: Some(15_000),
        timebank_initial_ms: 30_000,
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
    }
}

fn seed(n: u64) -> [u8; 32] {
    let mut s = [0u8; 32];
    s[..8].copy_from_slice(&n.to_le_bytes());
    s[8..16].copy_from_slice(&(n ^ 0xA5A5_5A5A_DEAD_BEEF).to_le_bytes());
    s
}

fn seat_players(state: &mut TableState, count: u8, stack: u64) {
    for i in 0..count {
        apply(
            state,
            EngineCommand::SeatPlayer {
                player_id: UserId(u64::from(i) + 1),
                display_name: format!("P{}", i + 1),
                seat: i,
                buyin: stack,
                now_ms: 1_000,
            },
        )
        .unwrap();
    }
}

fn assert_no_hole_card_leaks(state: &TableState) {
    // Check spectator view (None) and every seated player's view.
    let mut viewers: Vec<Option<UserId>> = vec![None];
    for s in state.seats.iter().flatten() {
        viewers.push(Some(s.player_id));
    }

    for viewer in viewers {
        let view = project_view(state, viewer);
        for (idx, seat_view_opt) in view.seats.iter().enumerate() {
            let Some(sv) = seat_view_opt else {
                continue;
            };
            let auth = state.seats[idx].as_ref().unwrap();
            let is_owner = viewer == Some(auth.player_id);
            match &sv.hole_cards {
                ProjectedHoleCards::NotDealt => {
                    assert!(!auth.in_hand || auth.hole_cards.is_empty());
                }
                ProjectedHoleCards::Cards(cards) => {
                    assert_eq!(cards.len(), auth.hole_cards.len());
                    for (ci, opt_c) in cards.iter().enumerate() {
                        let allowed = is_owner || ((auth.revealed_mask & (1u8 << ci)) != 0);
                        if allowed {
                            assert_eq!(*opt_c, Some(auth.hole_cards[ci]));
                        } else {
                            assert_eq!(
                                *opt_c, None,
                                "HOLE CARD LEAK: viewer={viewer:?} saw seat {idx} card {ci}"
                            );
                        }
                    }
                }
            }
            if !is_owner {
                assert_eq!(sv.pre_action, None);
            }
        }
    }
}

fn acting_info(state: &TableState) -> (UserId, u64, u8) {
    let hand = state.hand.as_ref().unwrap();
    let seat = hand.acting_seat.unwrap();
    let pid = state.seats[seat as usize].as_ref().unwrap().player_id;
    (pid, hand.turn_token, seat)
}

#[test]
fn heads_up_blind_inversion_and_conservation() {
    let mut cfg = base_config(Variant::Nlh);
    cfg.max_seats = 2;
    let mut state = TableState::new(TableId(1), None, cfg).unwrap();
    seat_players(&mut state, 2, 1_000);

    apply(
        &mut state,
        EngineCommand::StartHand {
            rng_seed: seed(1),
            force_bomb_pot: false,
            now_ms: 2_000,
        },
    )
    .unwrap();

    // First hand: dealer = seat 0, so in HU seat 0 is SB and acts FIRST preflop.
    let hand = state.hand.as_ref().unwrap();
    assert_eq!(hand.dealer_seat, 0);
    assert_eq!(hand.sb_seat, Some(0));
    assert_eq!(hand.bb_seat, Some(1));
    assert_eq!(hand.acting_seat, Some(0));
    assert!(state.is_chip_conserved());
    assert_no_hole_card_leaks(&state);

    // Seat 0 calls 20 -> Seat 1 gets BB option.
    let (pid, tok, _) = acting_info(&state);
    apply(
        &mut state,
        EngineCommand::PlayerAction {
            player_id: pid,
            turn_token: tok,
            action: BetAction::Call,
            now_ms: 2_500,
        },
    )
    .unwrap();
    assert_eq!(state.hand.as_ref().unwrap().acting_seat, Some(1));

    // Seat 1 checks -> advances to Flop, where Seat 1 (BB) acts FIRST postflop!
    let (pid, tok, _) = acting_info(&state);
    apply(
        &mut state,
        EngineCommand::PlayerAction {
            player_id: pid,
            turn_token: tok,
            action: BetAction::Check,
            now_ms: 3_000,
        },
    )
    .unwrap();
    let hand = state.hand.as_ref().unwrap();
    assert_eq!(hand.street, Street::Flop);
    assert_eq!(hand.acting_seat, Some(1));

    // Seat 1 bets 40, Seat 0 folds -> Seat 1 wins uncontested.
    let (pid, tok, _) = acting_info(&state);
    apply(
        &mut state,
        EngineCommand::PlayerAction {
            player_id: pid,
            turn_token: tok,
            action: BetAction::Bet(40),
            now_ms: 3_500,
        },
    )
    .unwrap();

    let (pid, tok, _) = acting_info(&state);
    let evs = apply(
        &mut state,
        EngineCommand::PlayerAction {
            player_id: pid,
            turn_token: tok,
            action: BetAction::Fold,
            now_ms: 4_000,
        },
    )
    .unwrap();

    assert!(evs
        .iter()
        .any(|e| matches!(e, EngineEvent::UncalledBetReturned { amount: 40, .. })));
    assert_eq!(state.phase, TablePhase::BetweenHands);
    assert_eq!(state.seats[0].as_ref().unwrap().stack, 980);
    assert_eq!(state.seats[1].as_ref().unwrap().stack, 1_020);
    assert!(state.is_chip_conserved());
    assert_no_hole_card_leaks(&state);
}

#[test]
fn utg_and_mississippi_straddles() {
    // Test UTG Straddle with 4 players
    let mut cfg = base_config(Variant::Nlh);
    cfg.allow_utg_straddle = true;
    let mut state = TableState::new(TableId(2), None, cfg).unwrap();
    seat_players(&mut state, 4, 1_000);

    // Seat 3 will be UTG when dealer = 0 (SB=1, BB=2, UTG=3).
    apply(
        &mut state,
        EngineCommand::SetStraddle {
            player_id: UserId(4),
            enabled: true,
            now_ms: 1_100,
        },
    )
    .unwrap();

    let evs = apply(
        &mut state,
        EngineCommand::StartHand {
            rng_seed: seed(42),
            force_bomb_pot: false,
            now_ms: 2_000,
        },
    )
    .unwrap();

    assert!(evs.iter().any(|e| matches!(
        e,
        EngineEvent::HandStarted {
            straddle: Some((3, StraddleKind::Utg)),
            ..
        }
    )));
    let hand = state.hand.as_ref().unwrap();
    assert_eq!(hand.current_bet, 40);
    assert_eq!(hand.min_raise_increment, 40); // min-raise becomes straddle_amount = 40 -> to 80
    assert_eq!(hand.acting_seat, Some(0)); // left of UTG(3) is BTN(0)

    // Attempt raise below 80 (e.g. to 60) -> must fail!
    let (pid, tok, _) = acting_info(&state);
    assert!(matches!(
        apply(
            &mut state,
            EngineCommand::PlayerAction {
                player_id: pid,
                turn_token: tok,
                action: BetAction::RaiseTo(60),
                now_ms: 2_100,
            }
        ),
        Err(EngineError::InvalidAction(_))
    ));

    // Everyone calls 40 around to UTG(3) who gets last option.
    for expected_seat in [0u8, 1, 2] {
        let (pid, tok, seat) = acting_info(&state);
        assert_eq!(seat, expected_seat);
        apply(
            &mut state,
            EngineCommand::PlayerAction {
                player_id: pid,
                turn_token: tok,
                action: BetAction::Call,
                now_ms: 2_200,
            },
        )
        .unwrap();
    }
    assert_eq!(state.hand.as_ref().unwrap().acting_seat, Some(3));
    let (pid, tok, _) = acting_info(&state);
    apply(
        &mut state,
        EngineCommand::PlayerAction {
            player_id: pid,
            turn_token: tok,
            action: BetAction::Check,
            now_ms: 2_300,
        },
    )
    .unwrap();
    assert_eq!(state.hand.as_ref().unwrap().street, Street::Flop);

    // Now test Mississippi Straddle on hand 2 (dealer moves to seat 1).
    let mut next_cfg = state.config.clone();
    next_cfg.allow_utg_straddle = false;
    next_cfg.allow_mississippi_straddle = true;
    apply(
        &mut state,
        EngineCommand::UpdateRules {
            next_config: next_cfg,
            now_ms: 2_400,
        },
    )
    .unwrap();
    // Fold out to end hand 1 quickly
    while state.phase == TablePhase::Betting {
        let (pid, tok, _) = acting_info(&state);
        apply(
            &mut state,
            EngineCommand::PlayerAction {
                player_id: pid,
                turn_token: tok,
                action: BetAction::Fold,
                now_ms: 2_500,
            },
        )
        .unwrap();
    }
    // Enable straddle for seat 1 (who will be dealer on hand 2)
    apply(
        &mut state,
        EngineCommand::SetStraddle {
            player_id: UserId(2),
            enabled: true,
            now_ms: 2_600,
        },
    )
    .unwrap();
    apply(
        &mut state,
        EngineCommand::StartHand {
            rng_seed: seed(43),
            force_bomb_pot: false,
            now_ms: 3_000,
        },
    )
    .unwrap();
    // Dealer=1 (Mississippi straddle), SB=2, BB=3 -> Preflop starts at UTG(0), then SB(2), BB(3), and BTN(1) acts LAST!
    assert_eq!(
        state.hand.as_ref().unwrap().straddle,
        Some((1, StraddleKind::Mississippi))
    );
    for expected_seat in [0u8, 2, 3, 1] {
        let (pid, tok, seat) = acting_info(&state);
        assert_eq!(seat, expected_seat);
        let action = if seat == 1 {
            BetAction::Check
        } else {
            BetAction::Call
        };
        apply(
            &mut state,
            EngineCommand::PlayerAction {
                player_id: pid,
                turn_token: tok,
                action,
                now_ms: 3_100,
            },
        )
        .unwrap();
    }
    assert_eq!(state.hand.as_ref().unwrap().street, Street::Flop);
    assert!(state.is_chip_conserved());
}

#[test]
fn short_all_in_does_not_reopen_betting_for_prior_actors() {
    let mut cfg = base_config(Variant::Nlh);
    cfg.min_buyin = 50;
    let mut state = TableState::new(TableId(3), None, cfg).unwrap();

    // Seat 0: 1000, Seat 1: 1000, Seat 2: 140 (short), Seat 3: 1000
    for (i, stack) in [1_000u64, 1_000, 140, 1_000].into_iter().enumerate() {
        apply(
            &mut state,
            EngineCommand::SeatPlayer {
                player_id: UserId(i as u64 + 1),
                display_name: format!("P{i}"),
                seat: i as u8,
                buyin: stack,
                now_ms: 1_000,
            },
        )
        .unwrap();
    }
    apply(
        &mut state,
        EngineCommand::StartHand {
            rng_seed: seed(99),
            force_bomb_pot: false,
            now_ms: 2_000,
        },
    )
    .unwrap();
    // Dealer=0, SB=1, BB=2 (140 stack, posted 20 -> 120 left), UTG=3.
    // Let's get to Flop cleanly: UTG calls 20, BTN calls 20, SB calls 20, BB checks.
    for act in [BetAction::Call, BetAction::Call, BetAction::Call, BetAction::Check] {
        let (pid, tok, _) = acting_info(&state);
        apply(
            &mut state,
            EngineCommand::PlayerAction {
                player_id: pid,
                turn_token: tok,
                action: act,
                now_ms: 2_100,
            },
        )
        .unwrap();
    }
    assert_eq!(state.hand.as_ref().unwrap().street, Street::Flop);
    // Flop order: SB(1), BB(2, 120 left), UTG(3), BTN(0).
    // SB(1) bets 100.
    let (pid, tok, seat) = acting_info(&state);
    assert_eq!(seat, 1);
    apply(
        &mut state,
        EngineCommand::PlayerAction {
            player_id: pid,
            turn_token: tok,
            action: BetAction::Bet(100),
            now_ms: 2_200,
        },
    )
    .unwrap();

    // BB(2) goes short all-in to 120 (+20 < 100 min increment).
    let (pid, tok, seat) = acting_info(&state);
    assert_eq!(seat, 2);
    apply(
        &mut state,
        EngineCommand::PlayerAction {
            player_id: pid,
            turn_token: tok,
            action: BetAction::RaiseTo(120),
            now_ms: 2_300,
        },
    )
    .unwrap();

    // UTG(3) HAS NOT ACTED yet facing the 100 bet, so UTG(3) CAN raise (min 120+100=220), or call 120!
    // Let's have UTG(3) call 120, BTN(0) fold -> now back to SB(1), who ALREADY bet 100!
    let (pid, tok, seat) = acting_info(&state);
    assert_eq!(seat, 3);
    apply(
        &mut state,
        EngineCommand::PlayerAction {
            player_id: pid,
            turn_token: tok,
            action: BetAction::Call,
            now_ms: 2_400,
        },
    )
    .unwrap();

    let (pid, tok, seat) = acting_info(&state);
    assert_eq!(seat, 0);
    apply(
        &mut state,
        EngineCommand::PlayerAction {
            player_id: pid,
            turn_token: tok,
            action: BetAction::Fold,
            now_ms: 2_500,
        },
    )
    .unwrap();

    // SB(1) cannot raise because BB's +20 short all-in did NOT reopen betting!
    let (pid, tok, seat) = acting_info(&state);
    assert_eq!(seat, 1);
    let err = apply(
        &mut state,
        EngineCommand::PlayerAction {
            player_id: pid,
            turn_token: tok,
            action: BetAction::RaiseTo(300),
            now_ms: 2_600,
        },
    )
    .unwrap_err();
    assert!(matches!(err, EngineError::InvalidAction(_)));

    // Calling the extra 20 succeeds and advances to Turn.
    apply(
        &mut state,
        EngineCommand::PlayerAction {
            player_id: pid,
            turn_token: tok,
            action: BetAction::Call,
            now_ms: 2_700,
        },
    )
    .unwrap();
    assert_eq!(state.hand.as_ref().unwrap().street, Street::Turn);
    assert!(state.is_chip_conserved());
}

#[test]
fn plo4_pot_limit_cap_enforced() {
    let cfg = base_config(Variant::Plo4);
    let mut state = TableState::new(TableId(4), None, cfg).unwrap();
    seat_players(&mut state, 3, 2_000);
    apply(
        &mut state,
        EngineCommand::StartHand {
            rng_seed: seed(7),
            force_bomb_pot: false,
            now_ms: 2_000,
        },
    )
    .unwrap();
    // Dealer=0, SB=1(10), BB=2(20), UTG=0 acts first.
    // Total pot = 30. Call=20 -> pot after call = 50 -> max raise to = 20 + 50 = 70!
    let (pid, tok, _) = acting_info(&state);
    assert!(matches!(
        apply(
            &mut state,
            EngineCommand::PlayerAction {
                player_id: pid,
                turn_token: tok,
                action: BetAction::RaiseTo(71),
                now_ms: 2_100,
            }
        ),
        Err(EngineError::InvalidAction(_))
    ));
    apply(
        &mut state,
        EngineCommand::PlayerAction {
            player_id: pid,
            turn_token: tok,
            action: BetAction::RaiseTo(70),
            now_ms: 2_200,
        },
    )
    .unwrap();
    assert_eq!(state.hand.as_ref().unwrap().current_bet, 70);
    assert!(state.is_chip_conserved());
}

#[test]
fn double_board_bomb_pot_splits_both_boards() {
    let mut cfg = base_config(Variant::Plo4);
    cfg.bomb_pot_rule = Some(BombPotRule::Manual {
        ante: 50,
        double_board: true,
    });
    let mut state = TableState::new(TableId(5), Some(ClubId(10)), cfg).unwrap();
    seat_players(&mut state, 4, 1_000);

    apply(
        &mut state,
        EngineCommand::QueueBombPot {
            ante: None,
            double_board: None,
            now_ms: 1_500,
        },
    )
    .unwrap();
    let evs = apply(
        &mut state,
        EngineCommand::StartHand {
            rng_seed: seed(123),
            force_bomb_pot: false,
            now_ms: 2_000,
        },
    )
    .unwrap();

    assert!(evs.iter().any(|e| matches!(
        e,
        EngineEvent::HandStarted {
            is_bomb_pot: true,
            is_double_board: true,
            ..
        }
    )));
    let hand = state.hand.as_ref().unwrap();
    assert_eq!(hand.street, Street::Flop);
    assert_eq!(hand.board_a.len(), 3);
    assert_eq!(hand.board_b.as_ref().unwrap().len(), 3);
    assert_eq!(hand.pots[0].amount, 200);

    // Check down Flop, Turn, River to Showdown.
    while state.phase == TablePhase::Betting {
        let (pid, tok, _) = acting_info(&state);
        apply(
            &mut state,
            EngineCommand::PlayerAction {
                player_id: pid,
                turn_token: tok,
                action: BetAction::Check,
                now_ms: 3_000,
            },
        )
        .unwrap();
    }

    assert_eq!(state.phase, TablePhase::BetweenHands);
    let rec = state.last_hand_record().unwrap();
    assert!(rec.is_bomb_pot);
    assert!(rec.is_double_board);
    assert_eq!(rec.board_a.len(), 5);
    assert_eq!(rec.board_b.as_ref().unwrap().len(), 5);
    assert!(state.is_chip_conserved());

    // Sum of all PotAward entries must equal 200.
    let awarded: u64 = rec
        .timeline
        .iter()
        .filter_map(|t| match t.kind {
            TimelineEventKind::PotAward { amount, .. } => Some(amount),
            _ => None,
        })
        .sum();
    assert_eq!(awarded, 200);
}

#[test]
fn run_it_twice_accept_decline_and_timeout() {
    // 1. Mutual accept -> 2 boards dealt and pot split 50/50
    let mut cfg = base_config(Variant::Nlh);
    cfg.allow_run_it_twice = true;
    let mut state = TableState::new(TableId(6), None, cfg.clone()).unwrap();
    seat_players(&mut state, 2, 500);

    apply(
        &mut state,
        EngineCommand::StartHand {
            rng_seed: seed(77),
            force_bomb_pot: false,
            now_ms: 1_000,
        },
    )
    .unwrap();
    // Seat 0 shoves all-in 500, Seat 1 calls 500
    let (pid, tok, _) = acting_info(&state);
    apply(
        &mut state,
        EngineCommand::PlayerAction {
            player_id: pid,
            turn_token: tok,
            action: BetAction::RaiseTo(500),
            now_ms: 1_100,
        },
    )
    .unwrap();
    let (pid, tok, _) = acting_info(&state);
    let evs = apply(
        &mut state,
        EngineCommand::PlayerAction {
            player_id: pid,
            turn_token: tok,
            action: BetAction::Call,
            now_ms: 1_200,
        },
    )
    .unwrap();
    assert_eq!(state.phase, TablePhase::AwaitingRitConsent);
    assert!(evs.iter().any(|e| matches!(e, EngineEvent::RitOffered { .. })));

    // Seat 0 accepts -> still awaiting Seat 1
    apply(
        &mut state,
        EngineCommand::RespondRunItTwice {
            player_id: UserId(1),
            accept: true,
            now_ms: 2_000,
        },
    )
    .unwrap();
    assert_eq!(state.phase, TablePhase::AwaitingRitConsent);

    // Seat 1 accepts -> resolves RIT, deals 2 boards, settles!
    let evs = apply(
        &mut state,
        EngineCommand::RespondRunItTwice {
            player_id: UserId(2),
            accept: true,
            now_ms: 2_500,
        },
    )
    .unwrap();
    assert!(evs
        .iter()
        .any(|e| matches!(e, EngineEvent::RitResolved { accepted: true })));
    assert_eq!(state.phase, TablePhase::BetweenHands);
    let rec = state.last_hand_record().unwrap();
    assert!(rec.is_run_it_twice);
    assert_eq!(rec.board_a.len(), 5);
    assert_eq!(rec.board_b.as_ref().unwrap().len(), 5);
    assert_ne!(rec.board_a, *rec.board_b.as_ref().unwrap());
    assert!(state.is_chip_conserved());

    // 2. Decline & timeout tests
    let mut state2 = TableState::new(TableId(7), None, cfg).unwrap();
    seat_players(&mut state2, 2, 500);
    apply(
        &mut state2,
        EngineCommand::StartHand {
            rng_seed: seed(88),
            force_bomb_pot: false,
            now_ms: 1_000,
        },
    )
    .unwrap();
    let (pid, tok, _) = acting_info(&state2);
    apply(
        &mut state2,
        EngineCommand::PlayerAction {
            player_id: pid,
            turn_token: tok,
            action: BetAction::RaiseTo(500),
            now_ms: 1_100,
        },
    )
    .unwrap();
    let (pid, tok, _) = acting_info(&state2);
    apply(
        &mut state2,
        EngineCommand::PlayerAction {
            player_id: pid,
            turn_token: tok,
            action: BetAction::Call,
            now_ms: 1_200,
        },
    )
    .unwrap();
    assert_eq!(state2.phase, TablePhase::AwaitingRitConsent);

    // Timeout via Tick -> runs once
    let evs = apply(&mut state2, EngineCommand::Tick { now_ms: 20_000 }).unwrap();
    assert!(evs
        .iter()
        .any(|e| matches!(e, EngineEvent::RitResolved { accepted: false })));
    assert_eq!(state2.phase, TablePhase::BetweenHands);
    let rec2 = state2.last_hand_record().unwrap();
    assert!(!rec2.is_run_it_twice);
    assert!(rec2.board_b.is_none());
    assert!(state2.is_chip_conserved());
}

#[test]
fn rabbit_hunt_and_show_one_show_both_muck() {
    let cfg = base_config(Variant::Nlh);
    let mut state = TableState::new(TableId(8), None, cfg).unwrap();
    seat_players(&mut state, 2, 1_000);
    apply(
        &mut state,
        EngineCommand::StartHand {
            rng_seed: seed(5),
            force_bomb_pot: false,
            now_ms: 1_000,
        },
    )
    .unwrap();

    // Seat 0 folds preflop -> Seat 1 wins without showdown before River.
    let (pid, tok, _) = acting_info(&state);
    apply(
        &mut state,
        EngineCommand::PlayerAction {
            player_id: pid,
            turn_token: tok,
            action: BetAction::Fold,
            now_ms: 1_100,
        },
    )
    .unwrap();

    // Before showing, spectator cannot see either player's cards.
    assert_no_hole_card_leaks(&state);
    let spec_view = project_view(&state, None);
    assert_eq!(
        spec_view.seats[1].as_ref().unwrap().hole_cards,
        ProjectedHoleCards::Cards(vec![None, None])
    );

    // Seat 1 shows ONLY First card!
    apply(
        &mut state,
        EngineCommand::ShowCards {
            player_id: UserId(2),
            mask: ShowMask::First,
            now_ms: 1_200,
        },
    )
    .unwrap();
    let spec_view = project_view(&state, None);
    let auth_c0 = state.seats[1].as_ref().unwrap().hole_cards[0];
    assert_eq!(
        spec_view.seats[1].as_ref().unwrap().hole_cards,
        ProjectedHoleCards::Cards(vec![Some(auth_c0), None])
    );
    assert_no_hole_card_leaks(&state);

    // Rabbit hunt reveals all remaining cards through the river (5 from preflop), marked not_dealt: true
    let evs = apply(
        &mut state,
        EngineCommand::RequestRabbitHunt {
            player_id: UserId(1),
            now_ms: 1_300,
        },
    )
    .unwrap();
    assert!(evs.iter().any(|e| matches!(
        e,
        EngineEvent::RabbitHuntRevealed {
            cards,
            not_dealt: true
        } if cards.len() == 5
    )));
    // Second rabbit hunt request fails
    assert!(matches!(
        apply(
            &mut state,
            EngineCommand::RequestRabbitHunt {
                player_id: UserId(1),
                now_ms: 1_400,
            }
        ),
        Err(EngineError::RabbitHuntUnavailable(_))
    ));
}

#[test]
fn odd_chip_clockwise_from_dealer_and_multiway_side_pots() {
    // Verify clockwise odd chip distribution directly and through a hand
    let awards = poker_core::pots::distribute_amount_clockwise(101, &[0, 3, 5], 3, 9);
    // Clockwise after dealer 3: seat 5 (dist 2), seat 0 (dist 6), seat 3 (dist 9 / dealer last)
    // Remainder = 101 % 3 = 2 -> seat 5 gets 34, seat 0 gets 34, seat 3 gets 33!
    assert_eq!(awards, vec![(5, 34), (0, 34), (3, 33)]);

    // Multi-way side pots: A=100, B=300, C=500 -> B & C commit 500, A all-in 100
    let mut cfg = base_config(Variant::Nlh);
    cfg.min_buyin = 100;
    let mut state = TableState::new(TableId(9), None, cfg).unwrap();
    for (i, stack) in [100u64, 300, 500].into_iter().enumerate() {
        apply(
            &mut state,
            EngineCommand::SeatPlayer {
                player_id: UserId(i as u64 + 1),
                display_name: format!("P{i}"),
                seat: i as u8,
                buyin: stack,
                now_ms: 1_000,
            },
        )
        .unwrap();
    }
    apply(
        &mut state,
        EngineCommand::StartHand {
            rng_seed: seed(321),
            force_bomb_pot: false,
            now_ms: 2_000,
        },
    )
    .unwrap();
    // Dealer=0(100), SB=1(300), BB=2(500). UTG/BTN(0) shoves 100, SB(1) shoves 300, BB(2) calls 300.
    for act in [
        BetAction::RaiseTo(100),
        BetAction::RaiseTo(300),
        BetAction::Call,
    ] {
        let (pid, tok, _) = acting_info(&state);
        apply(
            &mut state,
            EngineCommand::PlayerAction {
                player_id: pid,
                turn_token: tok,
                action: act,
                now_ms: 2_100,
            },
        )
        .unwrap();
    }
    assert_eq!(state.phase, TablePhase::BetweenHands);
    let rec = state.last_hand_record().unwrap();
    let awarded: u64 = rec
        .timeline
        .iter()
        .filter_map(|t| match t.kind {
            TimelineEventKind::PotAward { amount, .. } => Some(amount),
            _ => None,
        })
        .sum();
    assert_eq!(awarded, 700); // 100 + 300 + 300
    assert!(state.is_chip_conserved());
}

#[test]
fn disconnect_grace_timer_timebank_and_pause() {
    let mut cfg = base_config(Variant::Nlh);
    cfg.action_clock_ms = Some(10_000);
    cfg.timebank_initial_ms = 20_000;
    cfg.disconnect_grace_ms = 25_000;
    let mut state = TableState::new(TableId(10), None, cfg).unwrap();
    seat_players(&mut state, 2, 1_000);

    apply(
        &mut state,
        EngineCommand::StartHand {
            rng_seed: seed(11),
            force_bomb_pot: false,
            now_ms: 10_000,
        },
    )
    .unwrap();
    // Turn deadline is 20_000. At 14_000, Seat 0 disconnects (6_000ms remaining on action clock).
    // Normal action clock continues running first (no immediate grace pause).
    let evs = apply(
        &mut state,
        EngineCommand::SetConnectionState {
            player_id: UserId(1),
            connected: false,
            now_ms: 14_000,
        },
    )
    .unwrap();
    assert!(!evs
        .iter()
        .any(|e| matches!(e, EngineEvent::DisconnectGraceStarted { .. })));
    assert_eq!(
        state.hand.as_ref().unwrap().timers.action_deadline_ms,
        Some(20_000)
    );
    assert_eq!(state.hand.as_ref().unwrap().timers.grace_deadline_ms, None);

    // Reconnect before action clock expires at 16_000 -> no grace used, action deadline stays 20_000.
    let evs = apply(
        &mut state,
        EngineCommand::SetConnectionState {
            player_id: UserId(1),
            connected: true,
            now_ms: 16_000,
        },
    )
    .unwrap();
    assert!(!evs
        .iter()
        .any(|e| matches!(e, EngineEvent::DisconnectGraceCancelled { .. })));
    assert_eq!(
        state.hand.as_ref().unwrap().timers.action_deadline_ms,
        Some(20_000)
    );

    // Disconnect again at 18_000 and let action clock expire at 20_000 -> NOW grace starts (20_000 + 25_000 = 45_000)!
    apply(
        &mut state,
        EngineCommand::SetConnectionState {
            player_id: UserId(1),
            connected: false,
            now_ms: 18_000,
        },
    )
    .unwrap();
    let evs = apply(&mut state, EngineCommand::Tick { now_ms: 20_000 }).unwrap();
    assert!(evs.iter().any(|e| matches!(
        e,
        EngineEvent::DisconnectGraceStarted {
            deadline_ms: 45_000,
            ..
        }
    )));
    assert_eq!(state.hand.as_ref().unwrap().timers.action_deadline_ms, None);

    // Tick at 25_000 (before grace 45_000): does NOT fold!
    apply(&mut state, EngineCommand::Tick { now_ms: 25_000 }).unwrap();
    assert_eq!(state.hand.as_ref().unwrap().acting_seat, Some(0));

    // Reconnect at 26_000 -> grace cancelled, bounded reconnect window granted (min(19_000, min(10_000, 10_000)) = 10_000 -> deadline 36_000)
    let evs = apply(
        &mut state,
        EngineCommand::SetConnectionState {
            player_id: UserId(1),
            connected: true,
            now_ms: 26_000,
        },
    )
    .unwrap();
    assert!(evs
        .iter()
        .any(|e| matches!(e, EngineEvent::DisconnectGraceCancelled { .. })));
    assert_eq!(
        state.hand.as_ref().unwrap().timers.action_deadline_ms,
        Some(36_000)
    );

    // Pause at 34_000 (2_000ms left), Tick at 100_000 -> does NOT expire!
    apply(
        &mut state,
        EngineCommand::PauseTable {
            reason: "Floor pause".into(),
            now_ms: 34_000,
        },
    )
    .unwrap();
    apply(&mut state, EngineCommand::Tick { now_ms: 100_000 }).unwrap();
    assert_eq!(state.hand.as_ref().unwrap().acting_seat, Some(0));

    // Resume at 100_000 -> deadline is 102_000
    apply(&mut state, EngineCommand::ResumeTable { now_ms: 100_000 }).unwrap();
    assert_eq!(
        state.hand.as_ref().unwrap().timers.action_deadline_ms,
        Some(102_000)
    );

    // Expire action clock at 102_000 -> NEVER auto-activates timebank; auto-folds Seat 0 directly!
    let evs = apply(&mut state, EngineCommand::Tick { now_ms: 102_000 }).unwrap();
    assert!(!evs.iter().any(|e| matches!(e, EngineEvent::TimebankActivated { .. })));
    assert!(evs.iter().any(|e| matches!(
        e,
        EngineEvent::ActionApplied {
            action: BetAction::Fold,
            is_auto: true,
            ..
        }
    )));
    // Player's unused timebank chips remain intact.
    assert_eq!(state.seats[0].as_ref().unwrap().timebank_chips, 3);
    assert_eq!(state.phase, TablePhase::BetweenHands);
    assert!(state.is_chip_conserved());
}

#[test]
fn waitlist_preactions_grants_and_idempotency() {
    let mut cfg = base_config(Variant::Nlh);
    cfg.max_seats = 2;
    let mut state = TableState::new(TableId(11), None, cfg).unwrap();
    seat_players(&mut state, 2, 1_000);

    // Player 3 joins waitlist
    apply(
        &mut state,
        EngineCommand::JoinWaitlist {
            player_id: UserId(3),
            display_name: "P3".into(),
            now_ms: 1_000,
        },
    )
    .unwrap();
    // Player 4 joins waitlist
    apply(
        &mut state,
        EngineCommand::JoinWaitlist {
            player_id: UserId(4),
            display_name: "P4".into(),
            now_ms: 1_100,
        },
    )
    .unwrap();

    // Player 1 stands up -> seat 0 opens, offered to Player 3 with 45s deadline
    let evs = apply(
        &mut state,
        EngineCommand::StandUp {
            player_id: UserId(1),
            now_ms: 2_000,
        },
    )
    .unwrap();
    assert!(evs.iter().any(|e| matches!(
        e,
        EngineEvent::WaitlistSeatOffered {
            player_id: UserId(3),
            deadline_ms: 47_000
        }
    )));

    // Direct SeatPlayer for Player 5 blocked by waitlist priority
    assert!(matches!(
        apply(
            &mut state,
            EngineCommand::SeatPlayer {
                player_id: UserId(5),
                display_name: "P5".into(),
                seat: 0,
                buyin: 500,
                now_ms: 3_000,
            }
        ),
        Err(EngineError::WaitlistPriority)
    ));

    // Expire Player 3's offer at 47_000 -> Player 4 receives offer
    let evs = apply(&mut state, EngineCommand::Tick { now_ms: 47_000 }).unwrap();
    assert!(evs.iter().any(|e| matches!(
        e,
        EngineEvent::WaitlistOfferExpired {
            player_id: UserId(3)
        }
    )));
    assert!(evs.iter().any(|e| matches!(
        e,
        EngineEvent::WaitlistSeatOffered {
            player_id: UserId(4),
            deadline_ms: 92_000
        }
    )));

    // Player 4 claims seat 0
    apply(
        &mut state,
        EngineCommand::ClaimWaitlistSeat {
            player_id: UserId(4),
            seat: 0,
            buyin: 1_000,
            now_ms: 50_000,
        },
    )
    .unwrap();

    // Start hand, test idempotent grant + pre-action + duplicate PlayerAction + StaleTurn
    apply(
        &mut state,
        EngineCommand::StartHand {
            rng_seed: seed(19),
            force_bomb_pot: false,
            now_ms: 51_000,
        },
    )
    .unwrap();

    // Mid-hand grant queued as pending_topup, idempotent on GrantId
    let evs = apply(
        &mut state,
        EngineCommand::ApplyStackGrant {
            player_id: UserId(4),
            amount: 500,
            grant_id: GrantId(777),
            source: poker_core::StackGrantSource::External,
            now_ms: 51_100,
        },
    )
    .unwrap();
    assert!(matches!(
        evs[0],
        EngineEvent::StackGrantApplied { pending: true, .. }
    ));
    let dup = apply(
        &mut state,
        EngineCommand::ApplyStackGrant {
            player_id: UserId(4),
            amount: 500,
            grant_id: GrantId(777),
            source: poker_core::StackGrantSource::External,
            now_ms: 51_200,
        },
    )
    .unwrap();
    assert!(dup.is_empty());
    assert!(state.is_chip_conserved());

    // Set PreAction::Check for BB (UserId(2)); when SB raises, Check auto-clears!
    apply(
        &mut state,
        EngineCommand::SetPreAction {
            player_id: UserId(2),
            pre_action: PreAction::Check,
            now_ms: 51_300,
        },
    )
    .unwrap();

    let (pid, tok, _) = acting_info(&state);
    let evs = apply(
        &mut state,
        EngineCommand::PlayerAction {
            player_id: pid,
            turn_token: tok,
            action: BetAction::RaiseTo(60),
            now_ms: 51_400,
        },
    )
    .unwrap();
    assert!(evs
        .iter()
        .any(|e| matches!(e, EngineEvent::PreActionCleared { player_id: UserId(2), .. })));

    // Retry exact same (player_id, turn_token, action) -> ActionDeduplicated
    let dedup = apply(
        &mut state,
        EngineCommand::PlayerAction {
            player_id: pid,
            turn_token: tok,
            action: BetAction::RaiseTo(60),
            now_ms: 51_500,
        },
    )
    .unwrap();
    assert!(matches!(
        dedup[0],
        EngineEvent::ActionDeduplicated { .. }
    ));

    // Retry with stale token & different action -> StaleTurn
    assert!(matches!(
        apply(
            &mut state,
            EngineCommand::PlayerAction {
                player_id: pid,
                turn_token: tok,
                action: BetAction::Fold,
                now_ms: 51_600,
            }
        ),
        Err(EngineError::StaleTurn)
    ));
}

#[test]
fn randomized_property_100k_hands_conservation_and_redaction() {
    let mut rng = ChaCha20Rng::from_seed([0x42; 32]);
    let total_hands = 100_000usize;

    let mut hands_completed = 0usize;
    let mut rit_count = 0usize;
    let mut bomb_pot_count = 0usize;
    let mut straddle_count = 0usize;
    let mut disconnect_auto_count = 0usize;

    // Run batches of hands across fresh randomized table configs
    while hands_completed < total_hands {
        let is_plo = (rng.next_u32() % 2) == 1;
        let max_seats = 2 + (rng.next_u32() % 8) as u8; // 2..=9
        let double_board = (rng.next_u32() % 2) == 1;
        let sb = 10;
        let bb = 20;
        let ante = match rng.next_u32() % 3 {
            0 => 0,
            1 => 2,
            _ => 20,
        };
        let bba = ante == 20 && rng.next_u32().is_multiple_of(2);

        let cfg = TableConfig {
            variant: if is_plo { Variant::Plo4 } else { Variant::Nlh },
            max_seats,
            small_blind: sb,
            big_blind: bb,
            ante,
            big_blind_ante: bba,
            min_buyin: 100,
            max_buyin: 50_000,
            action_clock_ms: Some(10_000),
            timebank_initial_ms: 10_000,
            timebank_max_chips: 3,
            timebank_replenish_hands: 5,
            disconnect_grace_ms: 15_000,
            allow_utg_straddle: rng.next_u32().is_multiple_of(2),
            allow_mississippi_straddle: rng.next_u32().is_multiple_of(2),
            allow_run_it_twice: true,
            bomb_pot_rule: Some(BombPotRule::EveryNHands {
                n: 7,
                ante: 40,
                double_board,
            }),
            allow_rabbit_hunt: true,
            require_buyin_approval: false,
            club_pool_bps: 0,
            club_pool_cap_chips: 0,
            club_pool_no_flop_no_drop: true,
            tournament_mode: false,
        };

        let mut state = TableState::new(TableId(999), Some(ClubId(1)), cfg).unwrap();
        let num_players = 2 + (rng.next_u32() % u32::from(max_seats - 1)) as u8;
        for i in 0..num_players {
            let buyin = 100 + u64::from(rng.next_u32() % 2_000);
            apply(
                &mut state,
                EngineCommand::SeatPlayer {
                    player_id: UserId(u64::from(i) + 1),
                    display_name: format!("Bot{i}"),
                    seat: i,
                    buyin,
                    now_ms: 1_000,
                },
            )
            .unwrap();
            if rng.next_u32().is_multiple_of(3) {
                apply(
                    &mut state,
                    EngineCommand::SetStraddle {
                        player_id: UserId(u64::from(i) + 1),
                        enabled: true,
                        now_ms: 1_000,
                    },
                )
                .unwrap();
            }
        }

        let mut now_ms = 2_000u64;
        // Play up to 50 hands on this table until stacks bust or batch limit
        for _ in 0..50 {
            if hands_completed >= total_hands {
                break;
            }
            // Top up any busted players randomly
            for s_idx in 0..max_seats {
                let topup_pid = state.seats[s_idx as usize]
                    .as_ref()
                    .filter(|s| s.stack < 100)
                    .map(|s| s.player_id);
                if let Some(pid) = topup_pid {
                    let grant_id = GrantId(now_ms + u64::from(s_idx) * 1_000_000);
                    apply(
                        &mut state,
                        EngineCommand::ApplyStackGrant {
                            player_id: pid,
                            amount: 1_000,
                            grant_id,
                            source: poker_core::StackGrantSource::External,
                            now_ms,
                        },
                    )
                    .unwrap();
                }
            }

            let mut hand_seed = [0u8; 32];
            for chunk in hand_seed.as_chunks_mut::<4>().0 {
                *chunk = rng.next_u32().to_le_bytes();
            }
            let force_bp = rng.next_u32().is_multiple_of(12);

            let evs = match apply(
                &mut state,
                EngineCommand::StartHand {
                    rng_seed: hand_seed,
                    force_bomb_pot: force_bp,
                    now_ms,
                },
            ) {
                Ok(e) => e,
                Err(EngineError::NotEnoughPlayers) => break,
                Err(e) => panic!("unexpected StartHand error: {e:?}"),
            };

            for e in &evs {
                match e {
                    EngineEvent::HandStarted {
                        is_bomb_pot: true, ..
                    } => bomb_pot_count += 1,
                    EngineEvent::HandStarted {
                        straddle: Some(_), ..
                    } => straddle_count += 1,
                    _ => {}
                }
            }

            assert!(state.is_chip_conserved());
            // Sample redaction check every 10 hands and on all early steps to keep test blazing fast
            let check_leak_detailed = hands_completed.is_multiple_of(10);
            if check_leak_detailed {
                assert_no_hole_card_leaks(&state);
            }

            let mut steps = 0usize;
            while state.phase == TablePhase::Betting || state.phase == TablePhase::AwaitingRitConsent
            {
                steps += 1;
                assert!(steps < 500, "hand stuck in infinite loop");
                now_ms += 500;

                if state.phase == TablePhase::AwaitingRitConsent {
                    if rng.next_u32().is_multiple_of(5) {
                        // Force RIT timeout
                        now_ms += 10_000;
                        apply(&mut state, EngineCommand::Tick { now_ms }).unwrap();
                    } else {
                        let pending_pid = {
                            let h = state.hand.as_ref().unwrap();
                            let rit = h.rit_offer.as_ref().unwrap();
                            let seat = rit.responses.iter().find(|(_, r)| r.is_none()).unwrap().0;
                            state.seats[seat as usize].as_ref().unwrap().player_id
                        };
                        let accept = !rng.next_u32().is_multiple_of(4);
                        let evs = apply(
                            &mut state,
                            EngineCommand::RespondRunItTwice {
                                player_id: pending_pid,
                                accept,
                                now_ms,
                            },
                        )
                        .unwrap();
                        if evs
                            .iter()
                            .any(|e| matches!(e, EngineEvent::RitResolved { accepted: true }))
                        {
                            rit_count += 1;
                        }
                    }
                    assert!(state.is_chip_conserved());
                    continue;
                }

                // Random mid-hand disconnect / reconnect / tick
                let (pid, tok, seat_idx) = acting_info(&state);
                if rng.next_u32().is_multiple_of(20) {
                    apply(
                        &mut state,
                        EngineCommand::SetConnectionState {
                            player_id: pid,
                            connected: false,
                            now_ms,
                        },
                    )
                    .unwrap();
                    if rng.next_u32().is_multiple_of(2) {
                        now_ms += 20_000;
                        let evs = apply(&mut state, EngineCommand::Tick { now_ms }).unwrap();
                        if evs
                            .iter()
                            .any(|e| matches!(e, EngineEvent::ActionApplied { is_auto: true, .. }))
                        {
                            disconnect_auto_count += 1;
                        }
                        assert!(state.is_chip_conserved());
                        continue;
                    } else {
                        apply(
                            &mut state,
                            EngineCommand::SetConnectionState {
                                player_id: pid,
                                connected: true,
                                now_ms: now_ms + 1_000,
                            },
                        )
                        .unwrap();
                        now_ms += 1_000;
                    }
                }

                // Choose a random legal action
                let action = pick_random_legal_action(&state, seat_idx, &mut rng);
                apply(
                    &mut state,
                    EngineCommand::PlayerAction {
                        player_id: pid,
                        turn_token: tok,
                        action,
                        now_ms,
                    },
                )
                .unwrap();
                assert!(
                    state.is_chip_conserved(),
                    "chip conservation failed at hand {hands_completed} step {steps} action={action:?} seat={seat_idx}: on_table={} total_in={} total_out={} phase={:?} hand={:?}",
                    state.total_chips_on_table(),
                    state.total_in,
                    state.total_out,
                    state.phase,
                    state.hand.as_ref().map(|h| (&h.pots, h.dead_pot, h.street))
                );
                if check_leak_detailed {
                    assert_no_hole_card_leaks(&state);
                }
            }

            assert_eq!(state.phase, TablePhase::BetweenHands);
            assert!(state.is_chip_conserved());
            assert_no_hole_card_leaks(&state);

            // Occasionally exercise RabbitHunt and ShowCards
            if rng.next_u32().is_multiple_of(8) {
                let _ = apply(
                    &mut state,
                    EngineCommand::RequestRabbitHunt {
                        player_id: UserId(1),
                        now_ms,
                    },
                );
            }
            if rng.next_u32().is_multiple_of(6) {
                let _ = apply(
                    &mut state,
                    EngineCommand::ShowCards {
                        player_id: UserId(1),
                        mask: ShowMask::First,
                        now_ms,
                    },
                );
                assert_no_hole_card_leaks(&state);
            }

            hands_completed += 1;
        }
    }

    assert_eq!(hands_completed, total_hands);
    assert!(rit_count > 10);
    assert!(bomb_pot_count > 100);
    assert!(straddle_count > 100);
    assert!(disconnect_auto_count > 10);
}

fn pick_random_legal_action(
    state: &TableState,
    seat_idx: u8,
    rng: &mut ChaCha20Rng,
) -> BetAction {
    let hand = state.hand.as_ref().unwrap();
    let seat = state.seats[seat_idx as usize].as_ref().unwrap();
    let current_bet = hand.current_bet;
    let to_call = current_bet.saturating_sub(seat.street_bet);
    let max_stack_target = seat.street_bet + seat.stack;
    let has_opponent_with_chips = state.seats.iter().enumerate().any(|(idx, slot)| {
        idx != seat_idx as usize
            && slot
                .as_ref()
                .is_some_and(|s| s.in_hand && !s.folded && !s.all_in && s.stack > 0)
    });

    if current_bet == 0 {
        let roll = rng.next_u32() % 10;
        if roll < 5 || seat.stack == 0 || !has_opponent_with_chips {
            return BetAction::Check;
        }
        let max_allowed = match state.active_variant() {
            Variant::Nlh | Variant::Roe => seat.stack,
            Variant::Plo4 | Variant::Plo5 => {
                let pot: u64 = hand.pots.iter().map(|p| p.amount).sum::<u64>()
                    + state.seats.iter().flatten().map(|s| s.street_bet).sum::<u64>();
                poker_eval::plo_max_street_bet(0, seat.street_bet, pot).min(seat.stack)
            }
        };
        let min_bet = state.config.big_blind.min(max_allowed);
        if max_allowed <= min_bet {
            return BetAction::Bet(max_allowed);
        }
        let span = max_allowed - min_bet + 1;
        let amt = min_bet + (u64::from(rng.next_u32()) % span);
        BetAction::Bet(amt)
    } else {
        let roll = rng.next_u32() % 12;
        if roll < 2 {
            return BetAction::Fold;
        }
        if to_call == 0 {
            // BB/straddler option
            if roll < 8 || seat.acted_on_full_raise || seat.stack == 0 || !has_opponent_with_chips {
                return BetAction::Check;
            }
        } else if roll < 9
            || seat.acted_on_full_raise
            || max_stack_target <= current_bet
            || !has_opponent_with_chips
        {
            return BetAction::Call;
        }

        // Attempt a legal RaiseTo
        let max_allowed = match state.active_variant() {
            Variant::Nlh | Variant::Roe => max_stack_target,
            Variant::Plo4 | Variant::Plo5 => {
                let pot: u64 = hand.pots.iter().map(|p| p.amount).sum::<u64>()
                    + state.seats.iter().flatten().map(|s| s.street_bet).sum::<u64>();
                poker_eval::plo_max_street_bet(current_bet, seat.street_bet, pot)
                    .min(max_stack_target)
            }
        };
        let min_raise_to = current_bet
            .saturating_add(hand.min_raise_increment)
            .min(max_allowed);
        if max_allowed <= current_bet {
            return if to_call == 0 {
                BetAction::Check
            } else {
                BetAction::Call
            };
        }
        if max_allowed <= min_raise_to {
            if max_allowed == max_stack_target {
                return BetAction::RaiseTo(max_allowed);
            }
            return if to_call == 0 {
                BetAction::Check
            } else {
                BetAction::Call
            };
        }
        let span = max_allowed - min_raise_to + 1;
        let target = min_raise_to + (u64::from(rng.next_u32()) % span);
        BetAction::RaiseTo(target)
    }
}

#[test]
fn adjust_stack_deferred_standup_shift_deadlines_and_check_or_fold() {
    let cfg = base_config(Variant::Nlh);
    let mut state = TableState::new(TableId(12), None, cfg).unwrap();
    seat_players(&mut state, 3, 1_000);

    // AdjustStack works between hands (+250 and -100), rejects underflow
    apply(
        &mut state,
        EngineCommand::AdjustStack {
            seat: 0,
            delta: 250,
            reason: "Bonus".into(),
            now_ms: 1_100,
        },
    )
    .unwrap();
    apply(
        &mut state,
        EngineCommand::AdjustStack {
            seat: 1,
            delta: -100,
            reason: "Correction".into(),
            now_ms: 1_200,
        },
    )
    .unwrap();
    assert_eq!(state.seats[0].as_ref().unwrap().stack, 1_250);
    assert_eq!(state.seats[1].as_ref().unwrap().stack, 900);
    assert!(state.is_chip_conserved());

    assert!(matches!(
        apply(
            &mut state,
            EngineCommand::AdjustStack {
                seat: 1,
                delta: -1_000,
                reason: "Too much".into(),
                now_ms: 1_300,
            }
        ),
        Err(EngineError::InvalidAmount(_))
    ));

    // Start hand -> AdjustStack rejected mid-hand
    apply(
        &mut state,
        EngineCommand::StartHand {
            rng_seed: seed(2026),
            force_bomb_pot: false,
            now_ms: 2_000,
        },
    )
    .unwrap();
    assert!(matches!(
        apply(
            &mut state,
            EngineCommand::AdjustStack {
                seat: 0,
                delta: 10,
                reason: "Mid-hand".into(),
                now_ms: 2_100,
            }
        ),
        Err(EngineError::HandInProgress)
    ));

    // shift_deadlines shifts active action_deadline_ms forward
    let orig_dl = state.hand.as_ref().unwrap().timers.action_deadline_ms.unwrap();
    state.shift_deadlines(5_000);
    assert_eq!(
        state.hand.as_ref().unwrap().timers.action_deadline_ms,
        Some(orig_dl + 5_000)
    );

    // Seat 2 (BB) sets CheckOrFold, Seat 1 (SB) stands up mid-hand (deferred)
    apply(
        &mut state,
        EngineCommand::SetPreAction {
            player_id: UserId(3),
            pre_action: PreAction::CheckOrFold,
            now_ms: 2_200,
        },
    )
    .unwrap();
    let evs = apply(
        &mut state,
        EngineCommand::StandUp {
            player_id: UserId(2),
            now_ms: 2_300,
        },
    )
    .unwrap();
    assert!(evs
        .iter()
        .any(|e| matches!(e, EngineEvent::StandUpDeferred { seat: 1, .. })));

    // Dealer(0) raises to 60 -> SB(1) folds -> BB(2) auto-folds via CheckOrFold!
    let (pid, tok, seat) = acting_info(&state);
    assert_eq!(seat, 0);
    apply(
        &mut state,
        EngineCommand::PlayerAction {
            player_id: pid,
            turn_token: tok,
            action: BetAction::RaiseTo(60),
            now_ms: 2_400,
        },
    )
    .unwrap();
    let (pid, tok, seat) = acting_info(&state);
    assert_eq!(seat, 1);
    let evs = apply(
        &mut state,
        EngineCommand::PlayerAction {
            player_id: pid,
            turn_token: tok,
            action: BetAction::Fold,
            now_ms: 2_500,
        },
    )
    .unwrap();

    // BB(2) auto-folded via CheckOrFold and SB(1) stood up at hand completion!
    assert!(evs.iter().any(|e| matches!(
        e,
        EngineEvent::ActionApplied {
            seat: 2,
            action: BetAction::Fold,
            is_auto: true,
            ..
        }
    )));
    assert!(evs
        .iter()
        .any(|e| matches!(e, EngineEvent::PlayerStoodUp { seat: 1, .. })));
    assert!(state.seats[1].is_none());
    assert!(state.is_chip_conserved());

    // ShowMask::Second and ShowMask::Both reveal expected cards
    apply(
        &mut state,
        EngineCommand::ShowCards {
            player_id: UserId(1),
            mask: ShowMask::Second,
            now_ms: 2_600,
        },
    )
    .unwrap();
    let v = project_view(&state, None);
    let c1 = state.seats[0].as_ref().unwrap().hole_cards[1];
    assert_eq!(
        v.seats[0].as_ref().unwrap().hole_cards,
        ProjectedHoleCards::Cards(vec![None, Some(c1)])
    );
    apply(
        &mut state,
        EngineCommand::ShowCards {
            player_id: UserId(1),
            mask: ShowMask::Both,
            now_ms: 2_700,
        },
    )
    .unwrap();
    let v2 = project_view(&state, None);
    let c0 = state.seats[0].as_ref().unwrap().hole_cards[0];
    assert_eq!(
        v2.seats[0].as_ref().unwrap().hole_cards,
        ProjectedHoleCards::Cards(vec![Some(c0), Some(c1)])
    );
}

#[test]
fn plo4_pot_limit_with_big_blind_ante_does_not_double_count_dead_pot() {
    let mut cfg = base_config(Variant::Plo4);
    cfg.small_blind = 10;
    cfg.big_blind = 20;
    cfg.ante = 20;
    cfg.big_blind_ante = true;
    cfg.min_buyin = 200;
    cfg.max_buyin = 2_000;

    let mut state = TableState::new(TableId(901), None, cfg).unwrap();
    seat_players(&mut state, 3, 1_000);

    apply(
        &mut state,
        EngineCommand::StartHand {
            rng_seed: seed(901),
            force_bomb_pot: false,
            now_ms: 1_000,
        },
    )
    .unwrap();

    // Seat 0 = BTN (acts first preflop), Seat 1 = SB (10), Seat 2 = BB (20 + 20 BBA dead_pot).
    // Total pot including street bets = 20 (BBA in pots[0]) + 10 (SB) + 20 (BB) = 50.
    // Max pot-limit raise for BTN (street_bet=0, current_bet=20):
    // call = 20 -> pot_after_call = 70 -> max_street_bet = 20 + 70 = 90.
    // (If dead_pot were double-counted, max would incorrectly be 110.)
    let hand = state.hand.as_ref().unwrap();
    let actor_seat = hand.acting_seat.unwrap();
    let actor_id = state.seats[actor_seat as usize].as_ref().unwrap().player_id;
    let tok = hand.turn_token;

    // 91 must be rejected as exceeding pot limit!
    let over = apply(
        &mut state,
        EngineCommand::PlayerAction {
            player_id: actor_id,
            turn_token: tok,
            action: BetAction::RaiseTo(91),
            now_ms: 1_100,
        },
    );
    assert!(
        matches!(over, Err(EngineError::InvalidAction("raise exceeds pot limit"))),
        "expected pot-limit rejection at 91, got {over:?}"
    );

    // Exact pot-limit raise to 90 must succeed!
    apply(
        &mut state,
        EngineCommand::PlayerAction {
            player_id: actor_id,
            turn_token: tok,
            action: BetAction::RaiseTo(90),
            now_ms: 1_200,
        },
    )
    .unwrap();
    assert!(state.is_chip_conserved());
}

#[test]
fn disconnect_while_table_paused_preserves_grace_timer_until_resume() {
    let mut cfg = base_config(Variant::Nlh);
    cfg.action_clock_ms = Some(15_000);
    cfg.disconnect_grace_ms = 30_000;

    let mut state = TableState::new(TableId(902), None, cfg).unwrap();
    seat_players(&mut state, 2, 1_000);

    apply(
        &mut state,
        EngineCommand::StartHand {
            rng_seed: seed(902),
            force_bomb_pot: false,
            now_ms: 1_000,
        },
    )
    .unwrap();

    let acting_seat = state.hand.as_ref().unwrap().acting_seat.unwrap();
    let acting_id = state.seats[acting_seat as usize].as_ref().unwrap().player_id;

    // Pause table at t=2_000.
    apply(
        &mut state,
        EngineCommand::PauseTable {
            reason: "Floor break".into(),
            now_ms: 2_000,
        },
    )
    .unwrap();

    // Acting player disconnects while table is paused at t=5_000.
    // On a clocked table, the saved action clock remaining time (14_000ms) is preserved, NOT replaced by grace yet.
    apply(
        &mut state,
        EngineCommand::SetConnectionState {
            player_id: acting_id,
            connected: false,
            now_ms: 5_000,
        },
    )
    .unwrap();
    assert_eq!(state.hand.as_ref().unwrap().timers.grace_deadline_ms, None);
    assert_eq!(
        state.hand.as_ref().unwrap().timers.saved_action_remaining_ms,
        Some(14_000)
    );

    // Table stays paused for 10 minutes, then resumes at t=605_000.
    // Action clock ALWAYS resumes (even though acting player is still offline) so the table never hangs.
    apply(
        &mut state,
        EngineCommand::ResumeTable { now_ms: 605_000 },
    )
    .unwrap();
    assert_eq!(
        state.hand.as_ref().unwrap().timers.action_deadline_ms,
        Some(619_000)
    );
    assert_eq!(state.hand.as_ref().unwrap().timers.grace_deadline_ms, None);

    // Expire action clock at t=619_000 while still offline -> transitions to disconnect grace (619_000 + 30_000 = 649_000).
    apply(&mut state, EngineCommand::Tick { now_ms: 619_000 }).unwrap();
    assert_eq!(
        state.hand.as_ref().unwrap().timers.grace_deadline_ms,
        Some(649_000)
    );

    // Pause while inside grace at t=625_000 (24_000ms grace left) -> preserves saved_grace_remaining_ms until resume.
    apply(
        &mut state,
        EngineCommand::PauseTable {
            reason: "Second break".into(),
            now_ms: 625_000,
        },
    )
    .unwrap();
    assert_eq!(state.hand.as_ref().unwrap().timers.grace_deadline_ms, None);
    assert_eq!(
        state.hand.as_ref().unwrap().timers.saved_grace_remaining_ms,
        Some(24_000)
    );
    apply(
        &mut state,
        EngineCommand::ResumeTable { now_ms: 700_000 },
    )
    .unwrap();
    assert_eq!(
        state.hand.as_ref().unwrap().timers.grace_deadline_ms,
        Some(724_000)
    );

    // Tick at t=701_000 must NOT auto-fold the player (still 23s of grace left).
    apply(&mut state, EngineCommand::Tick { now_ms: 701_000 }).unwrap();
    assert!(state.hand.is_some());
    assert!(!state.seats[acting_seat as usize].as_ref().unwrap().folded);
}

#[test]
fn auto_sitout_on_turn_timeout_and_sit_back_in() {
    let mut cfg = base_config(Variant::Nlh);
    cfg.action_clock_ms = Some(10_000);
    cfg.timebank_initial_ms = 5_000;
    let mut state = TableState::new(TableId(910), None, cfg).unwrap();
    seat_players(&mut state, 3, 1_000);

    apply(
        &mut state,
        EngineCommand::StartHand {
            rng_seed: seed(910),
            force_bomb_pot: false,
            now_ms: 1_000,
        },
    )
    .unwrap();

    let (acting_id, _tok, acting_seat) = acting_info(&state);

    // 1st regular clock timeout at 11_000 -> auto-folds/checks without setting sitting_out (1/3).
    let evs = apply(&mut state, EngineCommand::Tick { now_ms: 11_000 }).unwrap();
    assert!(!evs.iter().any(|e| matches!(e, EngineEvent::TimebankActivated { .. })));
    assert!(evs.iter().any(|e| matches!(
        e,
        EngineEvent::ActionApplied {
            seat,
            action: BetAction::Fold,
            is_auto: true,
            ..
        } if *seat == acting_seat
    )));
    assert!(!evs
        .iter()
        .any(|e| matches!(e, EngineEvent::SitOutChanged { sitting_out: true, .. })));
    assert!(!state.seats[acting_seat as usize].as_ref().unwrap().sitting_out);
    assert_eq!(
        state.seats[acting_seat as usize]
            .as_ref()
            .unwrap()
            .consecutive_timeouts,
        1
    );

    // Finish hand 1 manually (other players act), and verify acting player IS still dealt into hand 2.
    while state.phase == TablePhase::Betting {
        let (pid, tok, _) = acting_info(&state);
        apply(
            &mut state,
            EngineCommand::PlayerAction {
                player_id: pid,
                turn_token: tok,
                action: BetAction::Fold,
                now_ms: 17_000,
            },
        )
        .unwrap();
    }

    // Hand 2 -> let target player time out a 2nd consecutive time (2/3), still NOT sitting out;
    // then make a manual action on Hand 3 to verify the streak resets to 0.
    apply(
        &mut state,
        EngineCommand::StartHand {
            rng_seed: seed(911),
            force_bomb_pot: false,
            now_ms: 20_000,
        },
    )
    .unwrap();
    assert!(state.seats[acting_seat as usize].as_ref().unwrap().in_hand);
    let mut ts = 20_500u64;
    while state.phase == TablePhase::Betting {
        let (pid, tok, sidx) = acting_info(&state);
        if pid == acting_id {
            let dl = state.hand.as_ref().unwrap().timers.action_deadline_ms.unwrap();
            apply(&mut state, EngineCommand::Tick { now_ms: dl }).unwrap();
            assert_eq!(state.seats[sidx as usize].as_ref().unwrap().consecutive_timeouts, 2);
            assert!(!state.seats[sidx as usize].as_ref().unwrap().sitting_out);
            ts = dl + 500;
        } else {
            apply(
                &mut state,
                EngineCommand::PlayerAction {
                    player_id: pid,
                    turn_token: tok,
                    action: BetAction::Fold,
                    now_ms: ts,
                },
            )
            .unwrap();
            ts += 500;
        }
    }

    // Hand 3: acting_id takes one manual action -> consecutive_timeouts resets to 0!
    apply(
        &mut state,
        EngineCommand::StartHand {
            rng_seed: seed(912),
            force_bomb_pot: false,
            now_ms: 40_000,
        },
    )
    .unwrap();
    ts = 40_500;
    let mut manual_acted = false;
    while state.phase == TablePhase::Betting {
        let (pid, tok, _) = acting_info(&state);
        let cur_bet = state.hand.as_ref().unwrap().current_bet;
        let s_bet = state
            .seats
            .iter()
            .flatten()
            .find(|s| s.player_id == pid)
            .unwrap()
            .street_bet;
        let act = if pid == acting_id && !manual_acted {
            manual_acted = true;
            if s_bet < cur_bet {
                BetAction::Call
            } else {
                BetAction::Check
            }
        } else {
            BetAction::Fold
        };
        apply(
            &mut state,
            EngineCommand::PlayerAction {
                player_id: pid,
                turn_token: tok,
                action: act,
                now_ms: ts,
            },
        )
        .unwrap();
        ts += 500;
    }
    assert!(manual_acted);
    assert_eq!(
        state.seats[acting_seat as usize]
            .as_ref()
            .unwrap()
            .consecutive_timeouts,
        0
    );

    // Trigger 3 consecutive timeouts for acting_id across hands -> 3rd strike sets sitting_out = true!
    let mut expected_strikes = 0u8;
    let mut hand_idx = 0u64;
    while !state.seats[acting_seat as usize].as_ref().unwrap().sitting_out {
        hand_idx += 1;
        assert!(hand_idx <= 5, "should sit out within 3 timeouts");
        apply(
            &mut state,
            EngineCommand::StartHand {
                rng_seed: seed(920 + hand_idx),
                force_bomb_pot: false,
                now_ms: ts + 5_000,
            },
        )
        .unwrap();
        ts += 5_500;
        while state.phase == TablePhase::Betting {
            let (pid, tok, sidx) = acting_info(&state);
            if pid == acting_id {
                expected_strikes += 1;
                let dl = state.hand.as_ref().unwrap().timers.action_deadline_ms.unwrap();
                let evs = apply(&mut state, EngineCommand::Tick { now_ms: dl }).unwrap();
                let s = state.seats[sidx as usize].as_ref().unwrap();
                assert_eq!(s.consecutive_timeouts, expected_strikes);
                if expected_strikes < 3 {
                    assert!(!s.sitting_out);
                } else {
                    assert!(s.sitting_out);
                    assert!(evs.iter().any(|e| matches!(
                        e,
                        EngineEvent::SitOutChanged {
                            seat,
                            sitting_out: true,
                            ..
                        } if *seat == acting_seat
                    )));
                }
                ts = dl + 500;
            } else {
                let target_folded = state.seats[acting_seat as usize]
                    .as_ref()
                    .is_some_and(|s| s.folded || !s.in_hand);
                let hand = state.hand.as_ref().unwrap();
                let cur_bet = hand.current_bet;
                let s_bet = state.seats[sidx as usize].as_ref().unwrap().street_bet;
                let act = if target_folded {
                    BetAction::Fold
                } else if s_bet < cur_bet {
                    BetAction::Call
                } else if cur_bet == 0 && hand.street != Street::Preflop {
                    BetAction::Bet(20)
                } else {
                    BetAction::Check
                };
                apply(
                    &mut state,
                    EngineCommand::PlayerAction {
                        player_id: pid,
                        turn_token: tok,
                        action: act,
                        now_ms: ts,
                    },
                )
                .unwrap();
                ts += 500;
            }
        }
    }
    assert_eq!(expected_strikes, 3);
    assert!(state.seats[acting_seat as usize].as_ref().unwrap().sitting_out);

    // Start next hand -> timed-out player must now be skipped!
    let evs = apply(
        &mut state,
        EngineCommand::StartHand {
            rng_seed: seed(930),
            force_bomb_pot: false,
            now_ms: ts + 5_000,
        },
    )
    .unwrap();
    let participants = evs
        .iter()
        .find_map(|e| match e {
            EngineEvent::HandStarted { participants, .. } => Some(participants.clone()),
            _ => None,
        })
        .unwrap();
    assert!(!participants.contains(&acting_seat));
    assert!(!state.seats[acting_seat as usize].as_ref().unwrap().in_hand);

    // Finish hand, sit back in (resets consecutive_timeouts = 0), and verify next hand deals them back in.
    while state.phase == TablePhase::Betting {
        let (pid, tok, _) = acting_info(&state);
        apply(
            &mut state,
            EngineCommand::PlayerAction {
                player_id: pid,
                turn_token: tok,
                action: BetAction::Fold,
                now_ms: ts + 6_000,
            },
        )
        .unwrap();
        ts += 500;
    }
    let evs = apply(
        &mut state,
        EngineCommand::SetSitOut {
            player_id: acting_id,
            sitting_out: false,
            now_ms: ts + 7_000,
        },
    )
    .unwrap();
    assert!(evs.iter().any(|e| matches!(
        e,
        EngineEvent::SitOutChanged {
            seat,
            sitting_out: false,
            ..
        } if *seat == acting_seat
    )));
    assert_eq!(
        state.seats[acting_seat as usize]
            .as_ref()
            .unwrap()
            .consecutive_timeouts,
        0
    );

    let evs = apply(
        &mut state,
        EngineCommand::StartHand {
            rng_seed: seed(931),
            force_bomb_pot: false,
            now_ms: ts + 8_000,
        },
    )
    .unwrap();
    let participants = evs
        .iter()
        .find_map(|e| match e {
            EngineEvent::HandStarted { participants, .. } => Some(participants.clone()),
            _ => None,
        })
        .unwrap();
    assert!(participants.contains(&acting_seat));
    assert!(state.is_chip_conserved());
}

#[test]
fn inactivity_sit_out_then_sit_back_clears_stale_hand_and_show_cards() {
    let mut cfg = base_config(Variant::Nlh);
    cfg.action_clock_ms = Some(10_000);
    let mut state = TableState::new(TableId(913), None, cfg).unwrap();
    seat_players(&mut state, 2, 1_000);
    apply(
        &mut state,
        EngineCommand::StartHand {
            rng_seed: seed(913),
            force_bomb_pot: false,
            now_ms: 1_000,
        },
    )
    .unwrap();

    // Acting seat disconnects mid-hand and grace timer expires -> auto-folds and sets sitting_out = true, ending the heads-up hand.
    let (acting_id, acting_seat, _) = {
        let h = state.hand.as_ref().unwrap();
        let seat = h.acting_seat.unwrap();
        let pid = state.seats[seat as usize].as_ref().unwrap().player_id;
        (pid, seat, h.timers.action_deadline_ms.unwrap())
    };
    apply(
        &mut state,
        EngineCommand::SetConnectionState {
            player_id: acting_id,
            connected: false,
            now_ms: 2_000,
        },
    )
    .unwrap();
    let action_dl = state
        .hand
        .as_ref()
        .unwrap()
        .timers
        .action_deadline_ms
        .unwrap();
    apply(&mut state, EngineCommand::Tick { now_ms: action_dl }).unwrap();
    let deadline_ms = state
        .hand
        .as_ref()
        .unwrap()
        .timers
        .grace_deadline_ms
        .unwrap();
    let evs = apply(
        &mut state,
        EngineCommand::Tick {
            now_ms: deadline_ms + 1,
        },
    )
    .unwrap();
    assert!(evs
        .iter()
        .any(|e| matches!(e, EngineEvent::HandCompleted(_))));
    assert!(state.hand.is_none());
    assert!(state.seats[acting_seat as usize].as_ref().unwrap().sitting_out);
    assert!(state.last_hand.is_some());

    // Player clicks "I'm Back" while only 1 active player was left -> stale finished hand & old hole cards must clear!
    apply(
        &mut state,
        EngineCommand::SetSitOut {
            player_id: acting_id,
            sitting_out: false,
            now_ms: deadline_ms + 5_000,
        },
    )
    .unwrap();
    assert_eq!(state.phase, TablePhase::WaitingForHand);
    assert!(state.last_hand.is_none());
    for s in state.seats.iter().flatten() {
        assert!(s.hole_cards.is_empty());
        assert!(!s.in_hand);
    }

    let pv = project_view(&state, Some(acting_id));
    assert_eq!(pv.phase, TablePhase::WaitingForHand);
    assert!(pv.seats.iter().flatten().all(|s| matches!(s.hole_cards, ProjectedHoleCards::NotDealt)));

    // Old ShowCards request from the cleared stale hand must now be rejected.
    let res = apply(
        &mut state,
        EngineCommand::ShowCards {
            player_id: acting_id,
            mask: ShowMask::Both,
            now_ms: deadline_ms + 5_100,
        },
    );
    assert!(matches!(res, Err(EngineError::ShowCardsUnavailable)));
}

#[test]
fn disconnect_sets_sitting_out_and_reconnect_preserves_until_sit_back_in() {
    let mut cfg = base_config(Variant::Nlh);
    cfg.disconnect_grace_ms = 5_000;
    let mut state = TableState::new(TableId(911), None, cfg).unwrap();
    seat_players(&mut state, 3, 1_000);

    apply(
        &mut state,
        EngineCommand::StartHand {
            rng_seed: seed(913),
            force_bomb_pot: false,
            now_ms: 1_000,
        },
    )
    .unwrap();

    // 1. Transient mid-hand disconnect + reconnect (non-acting / all-in player) does NOT set sitting_out.
    let evs = apply(
        &mut state,
        EngineCommand::SetConnectionState {
            player_id: UserId(2),
            connected: false,
            now_ms: 2_000,
        },
    )
    .unwrap();
    assert!(!evs
        .iter()
        .any(|e| matches!(e, EngineEvent::SitOutChanged { .. })));
    assert!(!state.seats[1].as_ref().unwrap().connected);
    assert!(!state.seats[1].as_ref().unwrap().sitting_out);

    // Reconnect before next hand -> connected = true, still NOT sitting_out!
    apply(
        &mut state,
        EngineCommand::SetConnectionState {
            player_id: UserId(2),
            connected: true,
            now_ms: 3_000,
        },
    )
    .unwrap();
    assert!(state.seats[1].as_ref().unwrap().connected);
    assert!(!state.seats[1].as_ref().unwrap().sitting_out);

    // Finish hand and start next hand -> seat 1 IS dealt into hand 2!
    while state.phase == TablePhase::Betting {
        let (pid, tok, _) = acting_info(&state);
        apply(
            &mut state,
            EngineCommand::PlayerAction {
                player_id: pid,
                turn_token: tok,
                action: BetAction::Fold,
                now_ms: 4_000,
            },
        )
        .unwrap();
    }
    apply(
        &mut state,
        EngineCommand::StartHand {
            rng_seed: seed(914),
            force_bomb_pot: false,
            now_ms: 5_000,
        },
    )
    .unwrap();
    assert!(state.seats[1].as_ref().unwrap().in_hand);

    // Finish hand 2, then keep seat 1 offline when hand 3 deals (1st missed deal offline) ->
    // skipped for hand 3, offline_hands_missed == 1, NOT sitting_out yet!
    while state.phase == TablePhase::Betting {
        let (pid, tok, _) = acting_info(&state);
        apply(
            &mut state,
            EngineCommand::PlayerAction {
                player_id: pid,
                turn_token: tok,
                action: BetAction::Fold,
                now_ms: 6_000,
            },
        )
        .unwrap();
    }
    apply(
        &mut state,
        EngineCommand::SetConnectionState {
            player_id: UserId(2),
            connected: false,
            now_ms: 7_000,
        },
    )
    .unwrap();
    let evs = apply(
        &mut state,
        EngineCommand::StartHand {
            rng_seed: seed(915),
            force_bomb_pot: false,
            now_ms: 8_000,
        },
    )
    .unwrap();
    assert!(!evs
        .iter()
        .any(|e| matches!(e, EngineEvent::SitOutChanged { .. })));
    assert!(!state.seats[1].as_ref().unwrap().in_hand);
    assert!(!state.seats[1].as_ref().unwrap().sitting_out);
    assert_eq!(state.seats[1].as_ref().unwrap().offline_hands_missed, 1);

    // Reconnecting after missing just 1 hand offline resets offline_hands_missed and auto-rejoins!
    apply(
        &mut state,
        EngineCommand::SetConnectionState {
            player_id: UserId(2),
            connected: true,
            now_ms: 8_500,
        },
    )
    .unwrap();
    assert_eq!(state.seats[1].as_ref().unwrap().offline_hands_missed, 0);
    assert!(!state.seats[1].as_ref().unwrap().sitting_out);

    while state.phase == TablePhase::Betting {
        let (pid, tok, _) = acting_info(&state);
        apply(
            &mut state,
            EngineCommand::PlayerAction {
                player_id: pid,
                turn_token: tok,
                action: BetAction::Fold,
                now_ms: 9_000,
            },
        )
        .unwrap();
    }
    apply(
        &mut state,
        EngineCommand::StartHand {
            rng_seed: seed(916),
            force_bomb_pot: false,
            now_ms: 9_500,
        },
    )
    .unwrap();
    assert!(state.seats[1].as_ref().unwrap().in_hand);

    // Finish hand 4, disconnect seat 1 for 2 consecutive deals -> 1st stays active, 2nd sets sitting_out = true!
    while state.phase == TablePhase::Betting {
        let (pid, tok, _) = acting_info(&state);
        apply(
            &mut state,
            EngineCommand::PlayerAction {
                player_id: pid,
                turn_token: tok,
                action: BetAction::Fold,
                now_ms: 10_000,
            },
        )
        .unwrap();
    }
    apply(
        &mut state,
        EngineCommand::SetConnectionState {
            player_id: UserId(2),
            connected: false,
            now_ms: 10_500,
        },
    )
    .unwrap();
    apply(
        &mut state,
        EngineCommand::StartHand {
            rng_seed: seed(917),
            force_bomb_pot: false,
            now_ms: 11_000,
        },
    )
    .unwrap();
    assert_eq!(state.seats[1].as_ref().unwrap().offline_hands_missed, 1);
    assert!(!state.seats[1].as_ref().unwrap().sitting_out);
    while state.phase == TablePhase::Betting {
        let (pid, tok, _) = acting_info(&state);
        apply(
            &mut state,
            EngineCommand::PlayerAction {
                player_id: pid,
                turn_token: tok,
                action: BetAction::Fold,
                now_ms: 11_500,
            },
        )
        .unwrap();
    }
    let evs = apply(
        &mut state,
        EngineCommand::StartHand {
            rng_seed: seed(918),
            force_bomb_pot: false,
            now_ms: 12_000,
        },
    )
    .unwrap();
    assert!(evs.iter().any(|e| matches!(
        e,
        EngineEvent::SitOutChanged {
            player_id: UserId(2),
            seat: 1,
            sitting_out: true,
        }
    )));
    assert!(!state.seats[1].as_ref().unwrap().in_hand);
    assert!(state.seats[1].as_ref().unwrap().sitting_out);
    assert_eq!(state.seats[1].as_ref().unwrap().offline_hands_missed, 2);

    // Reconnecting after missing 2+ hands offline preserves sitting_out = true until explicit SetSitOut(false).
    apply(
        &mut state,
        EngineCommand::SetConnectionState {
            player_id: UserId(2),
            connected: true,
            now_ms: 12_500,
        },
    )
    .unwrap();
    assert!(state.seats[1].as_ref().unwrap().connected);
    assert!(state.seats[1].as_ref().unwrap().sitting_out);

    apply(
        &mut state,
        EngineCommand::SetSitOut {
            player_id: UserId(2),
            sitting_out: false,
            now_ms: 13_000,
        },
    )
    .unwrap();
    assert!(!state.seats[1].as_ref().unwrap().sitting_out);
    assert_eq!(state.seats[1].as_ref().unwrap().offline_hands_missed, 0);

    // 3. Disconnecting while acting lets action clock run first, then enters disconnect_grace_ms;
    // when grace expires it auto-acts and sets sitting_out immediately, persisting across reconnect.
    let (acting_id, _tok, acting_seat) = acting_info(&state);
    let action_dl = state
        .hand
        .as_ref()
        .unwrap()
        .timers
        .action_deadline_ms
        .unwrap();
    apply(
        &mut state,
        EngineCommand::SetConnectionState {
            player_id: acting_id,
            connected: false,
            now_ms: action_dl.saturating_sub(1_000),
        },
    )
    .unwrap();
    apply(&mut state, EngineCommand::Tick { now_ms: action_dl }).unwrap();
    let grace_dl = state
        .hand
        .as_ref()
        .unwrap()
        .timers
        .grace_deadline_ms
        .unwrap();
    let evs = apply(&mut state, EngineCommand::Tick { now_ms: grace_dl }).unwrap();
    assert!(evs.iter().any(|e| matches!(
        e,
        EngineEvent::SitOutChanged {
            player_id,
            seat,
            sitting_out: true,
        } if *player_id == acting_id && *seat == acting_seat
    )));
    assert!(state.seats[acting_seat as usize].as_ref().unwrap().sitting_out);

    apply(
        &mut state,
        EngineCommand::SetConnectionState {
            player_id: acting_id,
            connected: true,
            now_ms: 20_000,
        },
    )
    .unwrap();
    assert!(state.seats[acting_seat as usize].as_ref().unwrap().sitting_out);
}

#[test]
fn manager_kick_between_hands_mid_hand_and_rejoin() {
    let cfg = base_config(Variant::Nlh);
    let mut state = TableState::new(TableId(912), None, cfg).unwrap();
    seat_players(&mut state, 3, 1_000);

    // 1. Mismatched expected_seat is rejected cleanly.
    assert!(apply(
        &mut state,
        EngineCommand::ManagerKick {
            player_id: UserId(2),
            expected_seat: Some(0),
            now_ms: 1_100,
        }
    )
    .is_err());

    // 2. Kick between hands immediately vacates seat and allows immediate rejoin.
    let evs = apply(
        &mut state,
        EngineCommand::ManagerKick {
            player_id: UserId(2),
            expected_seat: Some(1),
            now_ms: 1_200,
        },
    )
    .unwrap();
    assert!(evs.iter().any(|e| matches!(
        e,
        EngineEvent::PlayerStoodUp {
            player_id: UserId(2),
            seat: 1,
            cashout: 1_000,
            session_chips_in: 1_000,
            session_chips_out_offset: 0,
            hands_played: 0,
        }
    )));
    assert!(state.seats[1].is_none());
    assert!(state.is_chip_conserved());

    // Immediate rejoin succeeds with no ban.
    apply(
        &mut state,
        EngineCommand::SeatPlayer {
            player_id: UserId(2),
            display_name: "P2".into(),
            seat: 1,
            buyin: 1_000,
            now_ms: 1_300,
        },
    )
    .unwrap();
    assert!(state.seats[1].is_some());

    // 3. Kick mid-hand on non-acting seat (seat 2) -> defers standup, auto-folds when turn arrives without stalling!
    apply(
        &mut state,
        EngineCommand::StartHand {
            rng_seed: seed(915),
            force_bomb_pot: false,
            now_ms: 2_000,
        },
    )
    .unwrap();
    // Dealer=0 acts first preflop; SB=1, BB=2. Kick seat 2 (BB) while seat 0 is acting.
    let evs = apply(
        &mut state,
        EngineCommand::ManagerKick {
            player_id: UserId(3),
            expected_seat: Some(2),
            now_ms: 2_100,
        },
    )
    .unwrap();
    assert!(evs.iter().any(|e| matches!(
        e,
        EngineEvent::StandUpDeferred {
            player_id: UserId(3),
            seat: 2,
        }
    )));
    assert!(state.seats[2].as_ref().unwrap().leaving_after_hand);
    assert!(state.seats[2].as_ref().unwrap().sitting_out);

    // Seat 0 calls, Seat 1 calls -> action reaches Seat 2, which auto-folds immediately to Flop!
    let (p0, t0, s0) = acting_info(&state);
    assert_eq!(s0, 0);
    apply(
        &mut state,
        EngineCommand::PlayerAction {
            player_id: p0,
            turn_token: t0,
            action: BetAction::Call,
            now_ms: 2_200,
        },
    )
    .unwrap();
    let (p1, t1, s1) = acting_info(&state);
    assert_eq!(s1, 1);
    let evs = apply(
        &mut state,
        EngineCommand::PlayerAction {
            player_id: p1,
            turn_token: t1,
            action: BetAction::Call,
            now_ms: 2_300,
        },
    )
    .unwrap();
    assert!(evs.iter().any(|e| matches!(
        e,
        EngineEvent::ActionApplied {
            seat: 2,
            action: BetAction::Fold,
            is_auto: true,
            ..
        }
    )));
    assert_eq!(state.hand.as_ref().unwrap().street, Street::Flop);

    // 4. Kick acting seat (seat 1) mid-hand -> immediately auto-folds and finishes hand + vacates both kicked seats!
    let (_, _, acting_s) = acting_info(&state);
    assert_eq!(acting_s, 1);
    let evs = apply(
        &mut state,
        EngineCommand::ManagerKick {
            player_id: UserId(2),
            expected_seat: Some(1),
            now_ms: 2_400,
        },
    )
    .unwrap();
    assert!(evs.iter().any(|e| matches!(
        e,
        EngineEvent::ActionApplied {
            seat: 1,
            action: BetAction::Fold,
            is_auto: true,
            ..
        }
    )));
    assert_eq!(state.phase, TablePhase::BetweenHands);
    assert!(state.seats[1].is_none());
    assert!(state.seats[2].is_none());
    assert!(state.is_chip_conserved());

    // Both kicked players can immediately rejoin.
    apply(
        &mut state,
        EngineCommand::SeatPlayer {
            player_id: UserId(2),
            display_name: "P2".into(),
            seat: 1,
            buyin: 1_000,
            now_ms: 2_500,
        },
    )
    .unwrap();
    apply(
        &mut state,
        EngineCommand::SeatPlayer {
            player_id: UserId(3),
            display_name: "P3".into(),
            seat: 2,
            buyin: 1_000,
            now_ms: 2_500,
        },
    )
    .unwrap();
}

#[test]
fn fold_allowed_when_check_is_available() {
    let mut cfg = base_config(Variant::Nlh);
    cfg.max_seats = 2;
    let mut state = TableState::new(TableId(913), None, cfg).unwrap();
    seat_players(&mut state, 2, 1_000);

    // Preflop BB option (to_call == 0): Fold must succeed.
    apply(
        &mut state,
        EngineCommand::StartHand {
            rng_seed: seed(916),
            force_bomb_pot: false,
            now_ms: 1_000,
        },
    )
    .unwrap();
    let (p0, t0, _) = acting_info(&state);
    apply(
        &mut state,
        EngineCommand::PlayerAction {
            player_id: p0,
            turn_token: t0,
            action: BetAction::Call,
            now_ms: 1_100,
        },
    )
    .unwrap();
    let (p1, t1, s1) = acting_info(&state);
    assert_eq!(s1, 1);
    let evs = apply(
        &mut state,
        EngineCommand::PlayerAction {
            player_id: p1,
            turn_token: t1,
            action: BetAction::Fold,
            now_ms: 1_200,
        },
    )
    .unwrap();
    assert!(evs.iter().any(|e| matches!(
        e,
        EngineEvent::ActionApplied {
            seat: 1,
            action: BetAction::Fold,
            is_auto: false,
            ..
        }
    )));
    assert_eq!(state.phase, TablePhase::BetweenHands);
    assert!(state.is_chip_conserved());

    // Postflop unbet (current_bet == 0, to_call == 0): Fold must succeed.
    apply(
        &mut state,
        EngineCommand::StartHand {
            rng_seed: seed(917),
            force_bomb_pot: false,
            now_ms: 2_000,
        },
    )
    .unwrap();
    for act in [BetAction::Call, BetAction::Check] {
        let (pid, tok, _) = acting_info(&state);
        apply(
            &mut state,
            EngineCommand::PlayerAction {
                player_id: pid,
                turn_token: tok,
                action: act,
                now_ms: 2_100,
            },
        )
        .unwrap();
    }
    assert_eq!(state.hand.as_ref().unwrap().street, Street::Flop);
    assert_eq!(state.hand.as_ref().unwrap().current_bet, 0);
    let (pf, tf, _) = acting_info(&state);
    apply(
        &mut state,
        EngineCommand::PlayerAction {
            player_id: pf,
            turn_token: tf,
            action: BetAction::Fold,
            now_ms: 2_200,
        },
    )
    .unwrap();
    assert_eq!(state.phase, TablePhase::BetweenHands);
    assert!(state.is_chip_conserved());
}

#[test]
fn manual_timebank_activation_and_clock_preservation() {
    // Validation bounds check.
    let mut bad_cfg = base_config(Variant::Nlh);
    bad_cfg.timebank_initial_ms = 120_001;
    assert!(matches!(
        TableState::new(TableId(914), None, bad_cfg),
        Err(EngineError::InvalidConfig(_))
    ));
    let mut bad_chips_cfg = base_config(Variant::Nlh);
    bad_chips_cfg.timebank_max_chips = 11;
    assert!(matches!(
        TableState::new(TableId(9140), None, bad_chips_cfg),
        Err(EngineError::InvalidConfig(_))
    ));

    // timebank_initial_ms == 0 disables timebank.
    let mut zero_tb_cfg = base_config(Variant::Nlh);
    zero_tb_cfg.action_clock_ms = Some(10_000);
    zero_tb_cfg.timebank_initial_ms = 0;
    let mut zero_state = TableState::new(TableId(915), None, zero_tb_cfg).unwrap();
    seat_players(&mut zero_state, 2, 1_000);
    apply(
        &mut zero_state,
        EngineCommand::StartHand {
            rng_seed: seed(918),
            force_bomb_pot: false,
            now_ms: 1_000,
        },
    )
    .unwrap();
    let (zid, ztok, zseat) = acting_info(&zero_state);
    assert_eq!(zero_state.seats[zseat as usize].as_ref().unwrap().timebank_ms, 0);
    assert_eq!(zero_state.seats[zseat as usize].as_ref().unwrap().timebank_chips, 0);
    assert!(apply(
        &mut zero_state,
        EngineCommand::ActivateTimebank {
            player_id: zid,
            hand_id: 1,
            turn_token: ztok,
            now_ms: 2_000,
        }
    )
    .is_err());

    // Multi-chip discrete timebank: 3 chips x 30s = 90s; stacking allowed, no fractional deductions, replenishment +1 chip.
    let mut cfg = base_config(Variant::Nlh);
    cfg.action_clock_ms = Some(15_000);
    cfg.timebank_initial_ms = 30_000;
    cfg.timebank_max_chips = 3;
    cfg.timebank_replenish_hands = 2;
    cfg.disconnect_grace_ms = 25_000;
    let mut state = TableState::new(TableId(916), None, cfg).unwrap();
    seat_players(&mut state, 2, 1_000);

    apply(
        &mut state,
        EngineCommand::StartHand {
            rng_seed: seed(919),
            force_bomb_pot: false,
            now_ms: 1_000,
        },
    )
    .unwrap();
    let (pid, tok, seat) = acting_info(&state);
    assert_eq!(state.hand.as_ref().unwrap().timers.action_deadline_ms, Some(16_000));
    assert_eq!(state.seats[seat as usize].as_ref().unwrap().timebank_chips, 3);
    assert_eq!(state.seats[seat as usize].as_ref().unwrap().timebank_ms, 90_000);

    // Wrong player / stale token rejected.
    let other_id = if pid == UserId(1) { UserId(2) } else { UserId(1) };
    assert!(matches!(
        apply(
            &mut state,
            EngineCommand::ActivateTimebank {
                player_id: other_id,
                hand_id: 1,
                turn_token: tok,
                now_ms: 2_000,
            }
        ),
        Err(EngineError::StaleTurn)
    ));

    // 1st manual activation at t=4_000: consumes 1 chip (leaving 2 chips / 60s), extends deadline 16_000 -> 46_000.
    let evs = apply(
        &mut state,
        EngineCommand::ActivateTimebank {
            player_id: pid,
            hand_id: 1,
            turn_token: tok,
            now_ms: 4_000,
        },
    )
    .unwrap();
    assert!(evs.iter().any(|e| matches!(
        e,
        EngineEvent::TimebankActivated {
            deadline_ms: 46_000,
            ..
        }
    )));
    assert_eq!(state.seats[seat as usize].as_ref().unwrap().timebank_chips, 2);
    assert_eq!(state.seats[seat as usize].as_ref().unwrap().timebank_ms, 60_000);
    let pv = project_view(&state, Some(pid));
    assert!(pv.is_timebank_active);
    assert!(pv.using_timebank);
    assert_eq!(pv.seats[seat as usize].as_ref().unwrap().timebank_chips, 2);

    // 2nd stacked activation at t=5_000: consumes 1 more chip (leaving 1 chip / 30s), extends deadline 46_000 -> 76_000.
    let evs = apply(
        &mut state,
        EngineCommand::ActivateTimebank {
            player_id: pid,
            hand_id: 1,
            turn_token: tok,
            now_ms: 5_000,
        },
    )
    .unwrap();
    assert!(evs.iter().any(|e| matches!(
        e,
        EngineEvent::TimebankActivated {
            deadline_ms: 76_000,
            ..
        }
    )));
    assert_eq!(state.seats[seat as usize].as_ref().unwrap().timebank_chips, 1);
    assert_eq!(state.seats[seat as usize].as_ref().unwrap().timebank_ms, 30_000);

    // Pause at t=6_000 (70_000ms left): no fractional deduction from timebank_ms or chips.
    apply(
        &mut state,
        EngineCommand::PauseTable {
            reason: "Check clock".into(),
            now_ms: 6_000,
        },
    )
    .unwrap();
    assert_eq!(state.seats[seat as usize].as_ref().unwrap().timebank_chips, 1);
    assert_eq!(state.seats[seat as usize].as_ref().unwrap().timebank_ms, 30_000);

    // Resume at t=100_000 -> action_deadline_ms = 170_000.
    apply(&mut state, EngineCommand::ResumeTable { now_ms: 100_000 }).unwrap();
    assert_eq!(state.hand.as_ref().unwrap().timers.action_deadline_ms, Some(170_000));

    // Disconnect at t=114_000 -> no fractional deduction from timebank_ms or chips.
    apply(
        &mut state,
        EngineCommand::SetConnectionState {
            player_id: pid,
            connected: false,
            now_ms: 114_000,
        },
    )
    .unwrap();
    assert_eq!(state.seats[seat as usize].as_ref().unwrap().timebank_chips, 1);
    assert_eq!(state.seats[seat as usize].as_ref().unwrap().timebank_ms, 30_000);

    // Reconnect at t=120_000 -> action_deadline_ms stays 170_000 (clock does not pause on disconnect).
    apply(
        &mut state,
        EngineCommand::SetConnectionState {
            player_id: pid,
            connected: true,
            now_ms: 120_000,
        },
    )
    .unwrap();
    assert_eq!(state.hand.as_ref().unwrap().timers.action_deadline_ms, Some(170_000));

    // Act (fold) at t=125_000 -> no fractional deduction (remains 1 chip / 30_000 ms), resets is_timebank_active.
    apply(
        &mut state,
        EngineCommand::PlayerAction {
            player_id: pid,
            turn_token: tok,
            action: BetAction::Fold,
            now_ms: 125_000,
        },
    )
    .unwrap();
    assert_eq!(state.seats[seat as usize].as_ref().unwrap().timebank_chips, 1);
    assert_eq!(state.seats[seat as usize].as_ref().unwrap().timebank_ms, 30_000);
    assert!(!project_view(&state, Some(pid)).is_timebank_active);

    // Hand 2 (multiple of replenish_hands=2): adds +1 chip (1 -> 2, 60_000 ms).
    apply(
        &mut state,
        EngineCommand::StartHand {
            rng_seed: seed(920),
            force_bomb_pot: false,
            now_ms: 130_000,
        },
    )
    .unwrap();
    assert_eq!(state.seats[seat as usize].as_ref().unwrap().timebank_chips, 2);
    assert_eq!(state.seats[seat as usize].as_ref().unwrap().timebank_ms, 60_000);
}

#[test]
fn kicked_player_cannot_bypass_mid_hand_autofold_via_set_sit_out_false() {
    let mut cfg = base_config(Variant::Nlh);
    cfg.allow_run_it_twice = true;
    let mut state = TableState::new(TableId(917), None, cfg).unwrap();
    seat_players(&mut state, 3, 1_000);

    apply(
        &mut state,
        EngineCommand::StartHand {
            rng_seed: seed(920),
            force_bomb_pot: false,
            now_ms: 1_000,
        },
    )
    .unwrap();

    // Kick seat 2 (non-acting BB) mid-hand while seat 0 is acting.
    apply(
        &mut state,
        EngineCommand::ManagerKick {
            player_id: UserId(3),
            expected_seat: Some(2),
            now_ms: 1_100,
        },
    )
    .unwrap();
    assert!(state.seats[2].as_ref().unwrap().leaving_after_hand);
    assert!(state.seats[2].as_ref().unwrap().sitting_out);

    // Kicked player attempting SetSitOut { sitting_out: false } must be rejected cleanly.
    let res = apply(
        &mut state,
        EngineCommand::SetSitOut {
            player_id: UserId(3),
            sitting_out: false,
            now_ms: 1_200,
        },
    );
    assert!(matches!(res, Err(EngineError::InvalidAction(_))));
    assert!(state.seats[2].as_ref().unwrap().sitting_out);
    assert!(state.seats[2].as_ref().unwrap().leaving_after_hand);

    // Seat 0 calls, Seat 1 calls -> Seat 2 MUST still auto-fold immediately without receiving a turn clock!
    let (p0, t0, s0) = acting_info(&state);
    assert_eq!(s0, 0);
    apply(
        &mut state,
        EngineCommand::PlayerAction {
            player_id: p0,
            turn_token: t0,
            action: BetAction::Call,
            now_ms: 1_300,
        },
    )
    .unwrap();
    let (p1, t1, s1) = acting_info(&state);
    assert_eq!(s1, 1);
    let evs = apply(
        &mut state,
        EngineCommand::PlayerAction {
            player_id: p1,
            turn_token: t1,
            action: BetAction::Call,
            now_ms: 1_400,
        },
    )
    .unwrap();
    assert!(evs.iter().any(|e| matches!(
        e,
        EngineEvent::ActionApplied {
            seat: 2,
            action: BetAction::Fold,
            is_auto: true,
            ..
        }
    )));
    assert_eq!(state.hand.as_ref().unwrap().street, Street::Flop);

    // Finish hand via all-in on Flop while paused -> kick during paused RIT -> ResumeTable resolves RIT without stalling.
    let (pf1, tf1, _) = acting_info(&state);
    apply(
        &mut state,
        EngineCommand::PlayerAction {
            player_id: pf1,
            turn_token: tf1,
            action: BetAction::Bet(980),
            now_ms: 1_500,
        },
    )
    .unwrap();
    let (pf2, tf2, _) = acting_info(&state);
    apply(
        &mut state,
        EngineCommand::PlayerAction {
            player_id: pf2,
            turn_token: tf2,
            action: BetAction::Call,
            now_ms: 1_600,
        },
    )
    .unwrap();
    assert_eq!(state.phase, TablePhase::AwaitingRitConsent);

    apply(
        &mut state,
        EngineCommand::PauseTable {
            reason: "Check paused RIT kick".into(),
            now_ms: 1_700,
        },
    )
    .unwrap();
    apply(
        &mut state,
        EngineCommand::ManagerKick {
            player_id: UserId(2),
            expected_seat: Some(1),
            now_ms: 1_800,
        },
    )
    .unwrap();
    let evs = apply(&mut state, EngineCommand::ResumeTable { now_ms: 1_900 }).unwrap();
    assert!(evs
        .iter()
        .any(|e| matches!(e, EngineEvent::RitResolved { accepted: false })));
    assert_eq!(state.phase, TablePhase::BetweenHands);
    assert!(state.seats[1].is_none());
    assert!(state.seats[2].is_none());
    assert!(state.is_chip_conserved());
}

#[test]
fn roe_rotates_nlh_and_plo4_every_orbit_and_resets_on_rules_update() {
    let mut cfg = base_config(Variant::Roe);
    cfg.max_seats = 3;
    let mut state = TableState::new(TableId(950), None, cfg.clone()).unwrap();
    assert!(Variant::Roe.is_roe());
    assert!(!Variant::Nlh.is_roe());
    assert_eq!(state.active_variant(), Variant::Nlh);
    seat_players(&mut state, 3, 2_000);

    // Play 6 hands (2 full 3-player orbits):
    // Hand 1 (dealer 0): NLH (2 hole cards)
    // Hand 2 (dealer 1): NLH
    // Hand 3 (dealer 2): NLH
    // Hand 4 (dealer 0): flips to PLO4 (4 hole cards)
    // Hand 5 (dealer 1): PLO4
    // Hand 6 (dealer 2): PLO4
    // Hand 7 (dealer 0): flips back to NLH
    let expected_variants = [
        Variant::Nlh,
        Variant::Nlh,
        Variant::Nlh,
        Variant::Plo4,
        Variant::Plo4,
        Variant::Plo4,
        Variant::Nlh,
    ];
    for (idx, &expected_var) in expected_variants.iter().enumerate() {
        apply(
            &mut state,
            EngineCommand::StartHand {
                rng_seed: seed(951 + idx as u64),
                force_bomb_pot: false,
                now_ms: 1_000 + (idx as u64) * 100,
            },
        )
        .unwrap();
        assert_eq!(state.active_variant(), expected_var, "hand {}", idx + 1);
        let pv = project_view(&state, None);
        assert_eq!(pv.active_variant, expected_var);
        let expected_hole_len = if expected_var == Variant::Plo4 { 4 } else { 2 };
        for slot in state.seats.iter().flatten() {
            assert_eq!(slot.hole_cards.len(), expected_hole_len);
        }
        // Fold down to end hand quickly and check CompletedHandRecord.variant
        let mut completed_record = None;
        while state.phase == TablePhase::Betting {
            let (pid, tok, _) = acting_info(&state);
            let evs = apply(
                &mut state,
                EngineCommand::PlayerAction {
                    player_id: pid,
                    turn_token: tok,
                    action: BetAction::Fold,
                    now_ms: 1_050 + (idx as u64) * 100,
                },
            )
            .unwrap();
            for ev in evs {
                if let EngineEvent::HandCompleted(rec) = ev {
                    completed_record = Some(rec);
                }
            }
        }
        assert_eq!(completed_record.unwrap().variant, expected_var);
    }

    // Switching away to Plo4 and back to Roe resets ROE state to Nlh + anchor None.
    let mut plo_cfg = cfg.clone();
    plo_cfg.variant = Variant::Plo4;
    apply(
        &mut state,
        EngineCommand::UpdateRules {
            next_config: plo_cfg,
            now_ms: 5_000,
        },
    )
    .unwrap();
    assert_eq!(state.active_variant(), Variant::Plo4);
    assert_eq!(state.roe_orbit_anchor_seat, None);

    apply(
        &mut state,
        EngineCommand::UpdateRules {
            next_config: cfg,
            now_ms: 5_100,
        },
    )
    .unwrap();
    assert_eq!(state.active_variant(), Variant::Nlh);
    assert_eq!(state.roe_orbit_anchor_seat, None);
}

#[test]
fn resume_inactive_table_clears_felt_while_mid_hand_resume_preserves_hand() {
    let cfg = base_config(Variant::Nlh);
    let mut state = TableState::new(TableId(952), None, cfg).unwrap();
    seat_players(&mut state, 2, 1_000);

    // Start hand 1 and play to showdown/fold -> BetweenHands with last_hand populated.
    apply(
        &mut state,
        EngineCommand::StartHand {
            rng_seed: seed(952),
            force_bomb_pot: false,
            now_ms: 1_000,
        },
    )
    .unwrap();
    let (p0, t0, _) = acting_info(&state);
    apply(
        &mut state,
        EngineCommand::PlayerAction {
            player_id: p0,
            turn_token: t0,
            action: BetAction::Fold,
            now_ms: 1_100,
        },
    )
    .unwrap();
    assert_eq!(state.phase, TablePhase::BetweenHands);
    assert!(state.last_hand.is_some());

    // Pause inactive table and resume -> felt must be completely clean!
    apply(
        &mut state,
        EngineCommand::PauseTable {
            reason: "Inactivity".into(),
            now_ms: 2_000,
        },
    )
    .unwrap();
    apply(&mut state, EngineCommand::ResumeTable { now_ms: 3_000 }).unwrap();
    assert!(state.last_hand.is_none());
    assert_eq!(state.phase, TablePhase::WaitingForHand);
    for s in state.seats.iter().flatten() {
        assert!(!s.in_hand);
        assert!(!s.folded);
        assert!(!s.all_in);
        assert_eq!(s.street_bet, 0);
        assert_eq!(s.total_committed, 0);
        assert!(s.hole_cards.is_empty());
        assert_eq!(s.revealed_mask, 0);
        assert_eq!(s.pre_action, None);
    }

    // Mid-hand pause & resume preserves active hand.
    apply(
        &mut state,
        EngineCommand::StartHand {
            rng_seed: seed(953),
            force_bomb_pot: false,
            now_ms: 4_000,
        },
    )
    .unwrap();
    apply(
        &mut state,
        EngineCommand::PauseTable {
            reason: "Floor pause".into(),
            now_ms: 4_500,
        },
    )
    .unwrap();
    apply(&mut state, EngineCommand::ResumeTable { now_ms: 5_500 }).unwrap();
    assert!(state.hand.is_some());
    assert_eq!(state.phase, TablePhase::Betting);
}

#[test]
fn pre_action_call_any_checks_when_uncontested_and_calls_through_raises() {
    let mut state = TableState::new(TableId(960), None, base_config(Variant::Nlh)).unwrap();
    seat_players(&mut state, 3, 1_000);
    apply(
        &mut state,
        EngineCommand::StartHand {
            rng_seed: seed(960),
            force_bomb_pot: false,
            now_ms: 1_000,
        },
    )
    .unwrap();

    // Seat 0 (BTN) acts first preflop; Seat 1 (SB) and Seat 2 (BB) wait.
    let (p0, tok0, seat0) = acting_info(&state);
    assert_eq!(seat0, 0);

    // Seat 2 (BB) queues CallAny.
    let bb_uid = UserId(3);
    apply(
        &mut state,
        EngineCommand::SetPreAction {
            player_id: bb_uid,
            pre_action: PreAction::CallAny,
            now_ms: 1_050,
        },
    )
    .unwrap();

    // Owner sees CallAny; other players & spectators see None.
    assert_no_hole_card_leaks(&state);
    assert_eq!(
        project_view(&state, Some(bb_uid)).seats[2]
            .as_ref()
            .unwrap()
            .pre_action,
        Some(PreAction::CallAny)
    );
    assert_eq!(
        project_view(&state, Some(UserId(1))).seats[2]
            .as_ref()
            .unwrap()
            .pre_action,
        None
    );

    // Seat 0 raises to 80 -> CallAny must NOT auto-clear!
    let evs = apply(
        &mut state,
        EngineCommand::PlayerAction {
            player_id: p0,
            turn_token: tok0,
            action: BetAction::RaiseTo(80),
            now_ms: 1_100,
        },
    )
    .unwrap();
    assert!(!evs.iter().any(|e| matches!(
        e,
        EngineEvent::PreActionCleared {
            player_id,
            ..
        } if *player_id == bb_uid
    )));
    assert_eq!(
        state.seats[2].as_ref().unwrap().pre_action,
        Some(PreAction::CallAny)
    );

    // Seat 1 raises again to 160 -> CallAny STILL stays queued and executes BetAction::Call when Seat 1 completes.
    let (p1, tok1, seat1) = acting_info(&state);
    assert_eq!(seat1, 1);
    let evs = apply(
        &mut state,
        EngineCommand::PlayerAction {
            player_id: p1,
            turn_token: tok1,
            action: BetAction::RaiseTo(160),
            now_ms: 1_200,
        },
    )
    .unwrap();
    assert!(evs.iter().any(|e| matches!(
        e,
        EngineEvent::ActionApplied {
            seat: 2,
            action: BetAction::Call,
            chips_committed: 140,
            is_auto: true,
            ..
        }
    )));
    // Executed CallAny never sets sitting_out!
    assert!(!state.seats[2].as_ref().unwrap().sitting_out);
    assert_eq!(state.seats[2].as_ref().unwrap().pre_action, None);

    // Seat 0 calls 160 -> Flop dealt, Seat 1 acts first.
    let (p0, tok0, seat0) = acting_info(&state);
    assert_eq!(seat0, 0);
    apply(
        &mut state,
        EngineCommand::PlayerAction {
            player_id: p0,
            turn_token: tok0,
            action: BetAction::Call,
            now_ms: 1_300,
        },
    )
    .unwrap();
    assert_eq!(state.hand.as_ref().unwrap().street, Street::Flop);

    // On Flop (to_call == 0), BB queues CallAny; SB checks -> BB auto-checks via CallAny!
    let (p1, tok1, seat1) = acting_info(&state);
    assert_eq!(seat1, 1);
    apply(
        &mut state,
        EngineCommand::SetPreAction {
            player_id: bb_uid,
            pre_action: PreAction::CallAny,
            now_ms: 1_350,
        },
    )
    .unwrap();
    let evs = apply(
        &mut state,
        EngineCommand::PlayerAction {
            player_id: p1,
            turn_token: tok1,
            action: BetAction::Check,
            now_ms: 1_400,
        },
    )
    .unwrap();
    assert!(evs.iter().any(|e| matches!(
        e,
        EngineEvent::ActionApplied {
            seat: 2,
            action: BetAction::Check,
            is_auto: true,
            ..
        }
    )));
    assert!(!state.seats[2].as_ref().unwrap().sitting_out);
}

#[test]
fn pre_action_validation_and_clear_semantics() {
    let mut state = TableState::new(TableId(961), None, base_config(Variant::Nlh)).unwrap();
    seat_players(&mut state, 3, 1_000);

    // WaitingForHand: non-None rejected with NoActiveHand, PreAction::None allowed when seated.
    assert!(matches!(
        apply(
            &mut state,
            EngineCommand::SetPreAction {
                player_id: UserId(1),
                pre_action: PreAction::CheckOrFold,
                now_ms: 900,
            }
        ),
        Err(EngineError::NoActiveHand)
    ));
    apply(
        &mut state,
        EngineCommand::SetPreAction {
            player_id: UserId(1),
            pre_action: PreAction::None,
            now_ms: 901,
        },
    )
    .unwrap();

    apply(
        &mut state,
        EngineCommand::StartHand {
            rng_seed: seed(961),
            force_bomb_pot: false,
            now_ms: 1_000,
        },
    )
    .unwrap();

    // Seat 0 is acting preflop: cannot set non-None pre-action on own turn, but None succeeds.
    let (p0, tok0, seat0) = acting_info(&state);
    assert_eq!(seat0, 0);
    assert!(matches!(
        apply(
            &mut state,
            EngineCommand::SetPreAction {
                player_id: p0,
                pre_action: PreAction::Fold,
                now_ms: 1_010,
            }
        ),
        Err(EngineError::InvalidAction(_))
    ));
    apply(
        &mut state,
        EngineCommand::SetPreAction {
            player_id: p0,
            pre_action: PreAction::None,
            now_ms: 1_011,
        },
    )
    .unwrap();

    // Seat 1 (SB, street_bet=10, current_bet=20) cannot pre-Check (facing a bet) or Call with stale expected_bet < 20.
    let sb_uid = UserId(2);
    assert!(matches!(
        apply(
            &mut state,
            EngineCommand::SetPreAction {
                player_id: sb_uid,
                pre_action: PreAction::Check,
                now_ms: 1_020,
            }
        ),
        Err(EngineError::InvalidAction(_))
    ));
    assert!(matches!(
        apply(
            &mut state,
            EngineCommand::SetPreAction {
                player_id: sb_uid,
                pre_action: PreAction::Call { expected_bet: 10 },
                now_ms: 1_021,
            }
        ),
        Err(EngineError::InvalidAction(_))
    ));

    // Seat 2 (BB, street_bet=20, current_bet=20) cannot pre-Call when to_call == 0.
    let bb_uid = UserId(3);
    assert!(matches!(
        apply(
            &mut state,
            EngineCommand::SetPreAction {
                player_id: bb_uid,
                pre_action: PreAction::Call { expected_bet: 20 },
                now_ms: 1_022,
            }
        ),
        Err(EngineError::InvalidAction(_))
    ));

    // Seat 1 sets Call { expected_bet: 20 } validly; Seat 0 raises to 60 -> Seat 1's Call auto-clears!
    apply(
        &mut state,
        EngineCommand::SetPreAction {
            player_id: sb_uid,
            pre_action: PreAction::Call { expected_bet: 20 },
            now_ms: 1_030,
        },
    )
    .unwrap();
    let evs = apply(
        &mut state,
        EngineCommand::PlayerAction {
            player_id: p0,
            turn_token: tok0,
            action: BetAction::RaiseTo(60),
            now_ms: 1_100,
        },
    )
    .unwrap();
    assert!(evs.iter().any(|e| matches!(
        e,
        EngineEvent::PreActionCleared {
            seat: 1,
            player_id,
        } if *player_id == sb_uid
    )));
    assert_eq!(state.seats[1].as_ref().unwrap().pre_action, None);

    // Seat 1 folds -> folded player cannot set non-None pre-action, while PreAction::None still succeeds.
    let (p1, tok1, seat1) = acting_info(&state);
    assert_eq!(seat1, 1);
    apply(
        &mut state,
        EngineCommand::PlayerAction {
            player_id: p1,
            turn_token: tok1,
            action: BetAction::Fold,
            now_ms: 1_200,
        },
    )
    .unwrap();
    assert!(matches!(
        apply(
            &mut state,
            EngineCommand::SetPreAction {
                player_id: sb_uid,
                pre_action: PreAction::CallAny,
                now_ms: 1_210,
            }
        ),
        Err(EngineError::InvalidAction(_))
    ));
    apply(
        &mut state,
        EngineCommand::SetPreAction {
            player_id: sb_uid,
            pre_action: PreAction::None,
            now_ms: 1_211,
        },
    )
    .unwrap();

    // Seat 2 sets PreAction::Fold? Wait, Seat 2 is currently acting; let Seat 2 fold to reach BetweenHands.
    let (p2, tok2, seat2) = acting_info(&state);
    assert_eq!(seat2, 2);
    apply(
        &mut state,
        EngineCommand::PlayerAction {
            player_id: p2,
            turn_token: tok2,
            action: BetAction::Fold,
            now_ms: 1_300,
        },
    )
    .unwrap();
    assert_eq!(state.phase, TablePhase::BetweenHands);
    assert!(matches!(
        apply(
            &mut state,
            EngineCommand::SetPreAction {
                player_id: p0,
                pre_action: PreAction::CheckOrFold,
                now_ms: 1_310,
            }
        ),
        Err(EngineError::NoActiveHand)
    ));
    apply(
        &mut state,
        EngineCommand::SetPreAction {
            player_id: p0,
            pre_action: PreAction::None,
            now_ms: 1_311,
        },
    )
    .unwrap();

    // During AwaitingRitConsent (hand.is_some(), phase != Betting), non-None returns InvalidAction, None succeeds.
    let mut rit_cfg = base_config(Variant::Nlh);
    rit_cfg.allow_run_it_twice = true;
    let mut rit_state = TableState::new(TableId(963), None, rit_cfg).unwrap();
    seat_players(&mut rit_state, 2, 1_000);
    apply(
        &mut rit_state,
        EngineCommand::StartHand {
            rng_seed: seed(963),
            force_bomb_pot: false,
            now_ms: 2_000,
        },
    )
    .unwrap();
    let (a0, tok0, _) = acting_info(&rit_state);
    apply(
        &mut rit_state,
        EngineCommand::PlayerAction {
            player_id: a0,
            turn_token: tok0,
            action: BetAction::RaiseTo(1_000),
            now_ms: 2_100,
        },
    )
    .unwrap();
    let (a1, tok1, _) = acting_info(&rit_state);
    apply(
        &mut rit_state,
        EngineCommand::PlayerAction {
            player_id: a1,
            turn_token: tok1,
            action: BetAction::Call,
            now_ms: 2_200,
        },
    )
    .unwrap();
    assert_eq!(rit_state.phase, TablePhase::AwaitingRitConsent);
    assert!(matches!(
        apply(
            &mut rit_state,
            EngineCommand::SetPreAction {
                player_id: a0,
                pre_action: PreAction::CheckOrFold,
                now_ms: 2_210,
            }
        ),
        Err(EngineError::InvalidAction(_))
    ));
    apply(
        &mut rit_state,
        EngineCommand::SetPreAction {
            player_id: a0,
            pre_action: PreAction::None,
            now_ms: 2_211,
        },
    )
    .unwrap();
}

#[test]
fn pre_action_fold_and_check_or_fold_never_trigger_sit_out() {
    let mut state = TableState::new(TableId(962), None, base_config(Variant::Nlh)).unwrap();
    seat_players(&mut state, 3, 1_000);
    apply(
        &mut state,
        EngineCommand::StartHand {
            rng_seed: seed(962),
            force_bomb_pot: false,
            now_ms: 1_000,
        },
    )
    .unwrap();

    // Seat 1 sets PreAction::Fold; Seat 2 sets PreAction::CheckOrFold.
    apply(
        &mut state,
        EngineCommand::SetPreAction {
            player_id: UserId(2),
            pre_action: PreAction::Fold,
            now_ms: 1_010,
        },
    )
    .unwrap();
    apply(
        &mut state,
        EngineCommand::SetPreAction {
            player_id: UserId(3),
            pre_action: PreAction::CheckOrFold,
            now_ms: 1_020,
        },
    )
    .unwrap();

    // Seat 0 raises to 60 -> Seat 1 auto-folds (PreAction::Fold), Seat 2 auto-folds (PreAction::CheckOrFold).
    let (p0, tok0, seat0) = acting_info(&state);
    assert_eq!(seat0, 0);
    let evs = apply(
        &mut state,
        EngineCommand::PlayerAction {
            player_id: p0,
            turn_token: tok0,
            action: BetAction::RaiseTo(60),
            now_ms: 1_100,
        },
    )
    .unwrap();

    assert!(evs.iter().any(|e| matches!(
        e,
        EngineEvent::ActionApplied {
            seat: 1,
            action: BetAction::Fold,
            is_auto: true,
            ..
        }
    )));
    assert!(evs.iter().any(|e| matches!(
        e,
        EngineEvent::ActionApplied {
            seat: 2,
            action: BetAction::Fold,
            is_auto: true,
            ..
        }
    )));
    assert!(!evs
        .iter()
        .any(|e| matches!(e, EngineEvent::SitOutChanged { .. })));
    assert!(!state.seats[1].as_ref().unwrap().sitting_out);
    assert!(!state.seats[2].as_ref().unwrap().sitting_out);
}

#[test]
fn pre_action_short_stack_all_in_and_disconnect_and_uncontested_clear() {
    // 1. Short-stack player (stack < to_call) queues Call { expected_bet: current_bet }
    //    and goes all-in automatically when turn arrives, conserving chips and never sitting out.
    let mut cfg = base_config(Variant::Nlh);
    cfg.min_buyin = 20;
    let mut state = TableState::new(TableId(964), None, cfg).unwrap();
    for (seat, uid, stack) in [(0u8, 1u64, 1_000), (1, 2, 1_000), (2, 3, 50)] {
        apply(
            &mut state,
            EngineCommand::SeatPlayer {
                player_id: UserId(uid),
                display_name: format!("P{uid}"),
                seat,
                buyin: stack,
                now_ms: 1_000,
            },
        )
        .unwrap();
    }
    apply(
        &mut state,
        EngineCommand::StartHand {
            rng_seed: seed(964),
            force_bomb_pot: false,
            now_ms: 1_100,
        },
    )
    .unwrap();
    // Seat 0 (BTN) raises to 80; Seat 2 (BB) has street_bet=20, remaining stack=30 (to_call=60 > 30).
    let (p0, t0, s0) = acting_info(&state);
    assert_eq!(s0, 0);
    apply(
        &mut state,
        EngineCommand::PlayerAction {
            player_id: p0,
            turn_token: t0,
            action: BetAction::RaiseTo(80),
            now_ms: 1_200,
        },
    )
    .unwrap();

    // Seat 2 queues Call { expected_bet: 80 } even though stack (30) < to_call (60).
    apply(
        &mut state,
        EngineCommand::SetPreAction {
            player_id: UserId(3),
            pre_action: PreAction::Call { expected_bet: 80 },
            now_ms: 1_250,
        },
    )
    .unwrap();

    // Seat 1 (SB) calls 80 -> Seat 2's turn arrives and auto-calls all-in for 30!
    let (p1, t1, s1) = acting_info(&state);
    assert_eq!(s1, 1);
    let evs = apply(
        &mut state,
        EngineCommand::PlayerAction {
            player_id: p1,
            turn_token: t1,
            action: BetAction::Call,
            now_ms: 1_300,
        },
    )
    .unwrap();
    assert!(evs.iter().any(|e| matches!(
        e,
        EngineEvent::ActionApplied {
            seat: 2,
            action: BetAction::Call,
            chips_committed: 30,
            is_all_in: true,
            is_auto: true,
            ..
        }
    )));
    let s2 = state.seats[2].as_ref().unwrap();
    assert_eq!(s2.stack, 0);
    assert!(s2.all_in);
    assert!(!s2.sitting_out);
    assert_eq!(s2.pre_action, None);
    assert!(state.is_chip_conserved());

    // 2. Queued CallAny executes immediately even if player disconnects before turn arrives,
    //    and uncontested finish_betting_round clears leftover pre-actions with PreActionCleared.
    let mut state2 = TableState::new(TableId(965), None, base_config(Variant::Nlh)).unwrap();
    seat_players(&mut state2, 3, 1_000);
    apply(
        &mut state2,
        EngineCommand::StartHand {
            rng_seed: seed(965),
            force_bomb_pot: false,
            now_ms: 2_000,
        },
    )
    .unwrap();
    // Seat 0 acts; Seat 2 queues CallAny, then disconnects before turn arrives.
    apply(
        &mut state2,
        EngineCommand::SetPreAction {
            player_id: UserId(3),
            pre_action: PreAction::CallAny,
            now_ms: 2_050,
        },
    )
    .unwrap();
    apply(
        &mut state2,
        EngineCommand::SetConnectionState {
            player_id: UserId(3),
            connected: false,
            now_ms: 2_060,
        },
    )
    .unwrap();
    let (p0, t0, _) = acting_info(&state2);
    apply(
        &mut state2,
        EngineCommand::PlayerAction {
            player_id: p0,
            turn_token: t0,
            action: BetAction::RaiseTo(200),
            now_ms: 2_100,
        },
    )
    .unwrap();
    let (p1, t1, _) = acting_info(&state2);
    let evs = apply(
        &mut state2,
        EngineCommand::PlayerAction {
            player_id: p1,
            turn_token: t1,
            action: BetAction::Call,
            now_ms: 2_200,
        },
    )
    .unwrap();
    // Disconnected Seat 2 immediately auto-called via CallAny (and on Flop Seat 1 acts first, so no DisconnectGraceStarted!).
    assert!(evs.iter().any(|e| matches!(
        e,
        EngineEvent::ActionApplied {
            seat: 2,
            action: BetAction::Call,
            chips_committed: 180,
            is_auto: true,
            ..
        }
    )));
    assert!(!evs.iter().any(|e| matches!(
        e,
        EngineEvent::DisconnectGraceStarted { seat: 2, .. }
    )));
    assert!(!state2.seats[2].as_ref().unwrap().sitting_out);

    // On Flop (Seat 1 acts first, checks; Seat 2 reconnects and checks), Seat 0 queues CallAny,
    // then Seat 2 is kicked -> uncontested win clears Seat 0's pre-action via finish_betting_round!
    apply(
        &mut state2,
        EngineCommand::SetConnectionState {
            player_id: UserId(3),
            connected: true,
            now_ms: 2_250,
        },
    )
    .unwrap();
    assert_eq!(state2.hand.as_ref().unwrap().street, Street::Flop);
    let (p1_flop, t1_flop, s1_flop) = acting_info(&state2);
    assert_eq!(s1_flop, 1);
    apply(
        &mut state2,
        EngineCommand::PlayerAction {
            player_id: p1_flop,
            turn_token: t1_flop,
            action: BetAction::Check,
            now_ms: 2_255,
        },
    )
    .unwrap();
    assert_eq!(acting_info(&state2).2, 2);
    apply(
        &mut state2,
        EngineCommand::SetPreAction {
            player_id: UserId(1),
            pre_action: PreAction::CallAny,
            now_ms: 2_260,
        },
    )
    .unwrap();
    let kick_evs = apply(
        &mut state2,
        EngineCommand::ManagerKick {
            player_id: UserId(3),
            expected_seat: Some(2),
            now_ms: 2_300,
        },
    )
    .unwrap();
    // Seat 1 is still in hand on Flop after Seat 2 is kicked -> Seat 1 acts next? Wait: Seat 1 already checked, Seat 0 is next!
    // Actually on Flop with Seat 0 still to act, Seat 0's CallAny executes Check when Seat 2 is kicked, finishing Flop -> Turn!
    assert!(kick_evs.iter().any(|e| matches!(
        e,
        EngineEvent::ActionApplied {
            seat: 0,
            action: BetAction::Check,
            is_auto: true,
            ..
        }
    )));
    assert_eq!(state2.hand.as_ref().unwrap().street, Street::Turn);
    assert_eq!(state2.seats[0].as_ref().unwrap().pre_action, None);

    // Now on Turn, Seat 0 queues CallAny while Seat 1 acts, then Seat 1 is kicked -> uncontested win clears Seat 0's pre-action via finish_betting_round!
    assert_eq!(acting_info(&state2).2, 1);
    apply(
        &mut state2,
        EngineCommand::SetPreAction {
            player_id: UserId(1),
            pre_action: PreAction::CallAny,
            now_ms: 2_310,
        },
    )
    .unwrap();
    let kick_evs2 = apply(
        &mut state2,
        EngineCommand::ManagerKick {
            player_id: UserId(2),
            expected_seat: Some(1),
            now_ms: 2_320,
        },
    )
    .unwrap();
    assert!(kick_evs2.iter().any(|e| matches!(
        e,
        EngineEvent::PreActionCleared {
            seat: 0,
            player_id,
        } if *player_id == UserId(1)
    )));
    assert_eq!(state2.seats[0].as_ref().unwrap().pre_action, None);
    assert!(state2.is_chip_conserved());
}

#[test]
fn commit_reveal_fairness_publishes_hash_live_and_verifies_boards_without_leaking_hole_cards() {
    fn assert_strictly_increasing_subsequence(haystack: &[poker_eval::Card], needle: &[poker_eval::Card]) {
        let mut cursor = 0usize;
        for card in needle {
            let rel = haystack[cursor..]
                .iter()
                .position(|c| c == card)
                .expect("dealt card missing or out of order in committed fairness_runout");
            cursor += rel + 1;
        }
    }

    // 1. Normal NLH hand reaching showdown + Double-Board Bomb Pot.
    for is_bomb_pot in [false, true] {
        let mut cfg = base_config(Variant::Nlh);
        if is_bomb_pot {
            cfg.bomb_pot_rule = Some(BombPotRule::Manual {
                ante: 20,
                double_board: true,
            });
        }
        let mut state = TableState::new(TableId(77), None, cfg).unwrap();
        seat_players(&mut state, 4, 1_000);
        apply(
            &mut state,
            EngineCommand::StartHand {
                rng_seed: seed(if is_bomb_pot { 444 } else { 333 }),
                force_bomb_pot: is_bomb_pot,
                now_ms: 1_000,
            },
        )
        .unwrap();

        let test_digest = |data: &[u8]| -> [u8; 32] {
            let mut out = [0u8; 32];
            for (i, &b) in data.iter().enumerate() {
                let slot = i % 32;
                out[slot] = out[slot].wrapping_add(b).rotate_left(((i % 7) + 1) as u32);
            }
            out
        };
        let preimage = state
            .active_fairness_preimage()
            .expect("active hand must produce fairness preimage");
        let computed_hash = poker_eval::hex_encode(&test_digest(preimage.as_bytes()));
        state.set_active_fairness_hash(computed_hash.clone());

        let live_view = state.project_view(Some(UserId(1)));
        let live_hash = live_view
            .fairness_hash
            .clone()
            .expect("live view must expose pre-deal fairness_hash once populated");
        assert_eq!(live_hash, computed_hash);
        assert_eq!(live_hash.len(), 64);

        // Play all players to check/call to showdown.
        let mut ts = 1_100u64;
        while let Some(hand) = state.hand.as_ref() {
            let cur_bet = hand.current_bet;
            let (pid, tok, seat_idx) = acting_info(&state);
            let s_bet = state.seats[seat_idx as usize].as_ref().unwrap().street_bet;
            let act = if s_bet < cur_bet {
                BetAction::Call
            } else {
                BetAction::Check
            };
            apply(
                &mut state,
                EngineCommand::PlayerAction {
                    player_id: pid,
                    turn_token: tok,
                    action: act,
                    now_ms: ts,
                },
            )
            .unwrap();
            ts += 50;
        }

        let after_view = state.project_view(Some(UserId(1)));
        assert_eq!(after_view.fairness_hash, None);

        let record = &state.last_hand.as_ref().expect("completed hand").record;
        let rec_hash = record
            .fairness_hash
            .as_deref()
            .expect("completed hand must carry fairness_hash");
        let rec_salt = record
            .fairness_salt
            .as_deref()
            .expect("completed hand must reveal fairness_salt");
        assert_eq!(rec_hash, live_hash);
        assert!(record.fairness_runout.len() <= poker_eval::MAX_COMMITTED_RUNOUT_CARDS);
        assert!(poker_eval::verify_hand_fairness_with(
            &record.fairness_runout,
            rec_salt,
            rec_hash,
            test_digest
        ));
        assert_strictly_increasing_subsequence(&record.fairness_runout, &record.board_a);
        if let Some(board_b) = &record.board_b {
            assert_strictly_increasing_subsequence(&record.fairness_runout, board_b);
        }

        // Confidentiality: committed runout contains NONE of the dealt player hole cards.
        for p in &record.participants {
            for hole in &p.dealt_hole_cards {
                assert!(!record.fairness_runout.contains(hole));
            }
        }
    }
}

#[test]
fn clear_finished_hand_resets_showdown_felt_and_is_idempotent() {
    let mut state = TableState::new(TableId(78), None, base_config(Variant::Nlh)).unwrap();
    seat_players(&mut state, 2, 1_000);
    apply(
        &mut state,
        EngineCommand::StartHand {
            rng_seed: seed(55),
            force_bomb_pot: false,
            now_ms: 1_000,
        },
    )
    .unwrap();

    // Play all-in so one hand reaches BetweenHands with last_hand & seat hand state set.
    let (p0, t0, _) = acting_info(&state);
    apply(
        &mut state,
        EngineCommand::PlayerAction {
            player_id: p0,
            turn_token: t0,
            action: BetAction::RaiseTo(1_000),
            now_ms: 1_100,
        },
    )
    .unwrap();
    let (p1, t1, _) = acting_info(&state);
    apply(
        &mut state,
        EngineCommand::PlayerAction {
            player_id: p1,
            turn_token: t1,
            action: BetAction::Call,
            now_ms: 1_200,
        },
    )
    .unwrap();

    assert!(state.hand.is_none());
    assert_eq!(state.phase, TablePhase::BetweenHands);
    assert!(state.last_hand.is_some());

    let events = apply(&mut state, EngineCommand::ClearFinishedHand { now_ms: 6_200 }).unwrap();
    assert_eq!(events, vec![EngineEvent::FinishedHandCleared]);
    assert_eq!(state.phase, TablePhase::WaitingForHand);
    assert!(state.last_hand.is_none());
    for s in state.seats.iter().flatten() {
        assert!(!s.in_hand);
        assert!(!s.folded);
        assert!(!s.all_in);
        assert_eq!(s.street_bet, 0);
        assert!(s.hole_cards.is_empty());
    }

    let v = state.project_view(Some(UserId(1)));
    assert!(v.board_a.is_empty());
    assert!(v.board_b.is_none());
    assert!(v.current_hand_id.is_none());

    // Second call is a clean no-op.
    let second = apply(&mut state, EngineCommand::ClearFinishedHand { now_ms: 6_300 }).unwrap();
    assert!(second.is_empty());
}

#[test]
fn next_tick_deadline_tracks_earliest_armed_timer_and_pause_state() {
    let mut cfg = base_config(Variant::Nlh);
    cfg.max_seats = 2;
    cfg.action_clock_ms = Some(15_000);
    cfg.disconnect_grace_ms = 5_000;
    cfg.allow_run_it_twice = true;

    let mut state = TableState::new(TableId(79), None, cfg).unwrap();
    assert_eq!(state.next_tick_deadline_ms(), None);

    seat_players(&mut state, 2, 1_000);
    // Queue a waitlisted player and claim offer when a seat frees or inspect direct waitlist deadline.
    state.waitlist.push_back(poker_core::WaitlistEntry {
        player_id: UserId(99),
        display_name: "Waiter".into(),
        joined_at_ms: 900,
        offered_at_ms: Some(950),
        claim_deadline_ms: Some(30_950),
    });
    assert_eq!(state.next_tick_deadline_ms(), Some(30_950));

    // Waitlist claim deadline stays armed even while paused.
    apply(
        &mut state,
        EngineCommand::PauseTable {
            reason: "Hold".into(),
            now_ms: 960,
        },
    )
    .unwrap();
    assert_eq!(state.next_tick_deadline_ms(), Some(30_950));
    apply(&mut state, EngineCommand::ResumeTable { now_ms: 970 }).unwrap();

    // Start hand -> Betting phase arms action_deadline_ms = 1_000 + 15_000 = 16_000 (< 30_950 waitlist).
    apply(
        &mut state,
        EngineCommand::StartHand {
            rng_seed: seed(79),
            force_bomb_pot: false,
            now_ms: 1_000,
        },
    )
    .unwrap();
    assert_eq!(state.next_tick_deadline_ms(), Some(16_000));

    // Acting player disconnect on a clocked table keeps action_deadline_ms = 16_000 running first.
    let (acting_id, _, _) = acting_info(&state);
    apply(
        &mut state,
        EngineCommand::SetConnectionState {
            player_id: acting_id,
            connected: false,
            now_ms: 1_200,
        },
    )
    .unwrap();
    assert_eq!(state.next_tick_deadline_ms(), Some(16_000));

    // Once action clock expires at 16_000 while disconnected, shorter grace deadline arms (16_000 + 5_000 = 21_000).
    apply(&mut state, EngineCommand::Tick { now_ms: 16_000 }).unwrap();
    assert_eq!(state.next_tick_deadline_ms(), Some(21_000));

    // Pausing ignores Betting deadlines and falls back to the waitlist claim deadline.
    apply(
        &mut state,
        EngineCommand::PauseTable {
            reason: "Break".into(),
            now_ms: 1_300,
        },
    )
    .unwrap();
    assert_eq!(state.next_tick_deadline_ms(), Some(30_950));
    apply(&mut state, EngineCommand::ResumeTable { now_ms: 1_400 }).unwrap();
    apply(
        &mut state,
        EngineCommand::SetConnectionState {
            player_id: acting_id,
            connected: true,
            now_ms: 1_450,
        },
    )
    .unwrap();

    // Put both players all-in to reach AwaitingRitConsent and verify rit_offer deadline.
    let (p0, t0, _) = acting_info(&state);
    apply(
        &mut state,
        EngineCommand::PlayerAction {
            player_id: p0,
            turn_token: t0,
            action: BetAction::RaiseTo(1_000),
            now_ms: 1_500,
        },
    )
    .unwrap();
    let (p1, t1, _) = acting_info(&state);
    apply(
        &mut state,
        EngineCommand::PlayerAction {
            player_id: p1,
            turn_token: t1,
            action: BetAction::Call,
            now_ms: 1_600,
        },
    )
    .unwrap();
    assert_eq!(state.phase, TablePhase::AwaitingRitConsent);
    let rit_dl = state.hand.as_ref().unwrap().rit_offer.as_ref().unwrap().deadline_ms;
    assert_eq!(state.next_tick_deadline_ms(), Some(rit_dl.min(30_950)));

    // Decline RIT -> reaches BetweenHands with only waitlist deadline left, then Clear waitlist -> None.
    apply(
        &mut state,
        EngineCommand::RespondRunItTwice {
            player_id: UserId(1),
            accept: false,
            now_ms: 1_700,
        },
    )
    .unwrap();
    assert_eq!(state.phase, TablePhase::BetweenHands);
    assert_eq!(state.next_tick_deadline_ms(), Some(30_950));
    state.waitlist.clear();
    assert_eq!(state.next_tick_deadline_ms(), None);
}

#[test]
fn heads_up_sb_all_in_blind_runs_out_immediately_without_prompting_bb() {
    // Case A: SB stack <= SB (5, 10) -> SB is already all-in on posting the blind, so BB is never
    // prompted and the hand deals out immediately to showdown.
    for sb_stack in [5u64, 10u64] {
        let mut cfg = base_config(Variant::Nlh);
        cfg.max_seats = 2;
        cfg.small_blind = 10;
        cfg.big_blind = 20;
        let mut state = TableState::new(TableId(1), None, cfg).unwrap();
        seat_players(&mut state, 2, 1_000);
        // On hand 1 of a 2-seat table, seat 0 is dealer/SB and seat 1 is BB.
        state.seats[0].as_mut().unwrap().stack = sb_stack;
        state.seats[0].as_mut().unwrap().session_chips_in = sb_stack;
        state.total_in = sb_stack + 1_000;

        let events = apply(
            &mut state,
            EngineCommand::StartHand {
                rng_seed: seed(100 + sb_stack),
                force_bomb_pot: false,
                now_ms: 2_000,
            },
        )
        .unwrap();

        assert!(
            !events
                .iter()
                .any(|e| matches!(e, EngineEvent::TurnStarted { .. })),
            "sb_stack={sb_stack}: BB must not be prompted when SB is all-in <= BB"
        );
        assert!(
            events
                .iter()
                .any(|e| matches!(e, EngineEvent::HandCompleted(_))),
            "sb_stack={sb_stack}: hand must complete directly to showdown"
        );
        assert_eq!(state.phase, TablePhase::BetweenHands);
        assert!(state.hand.is_none());
        let completed = events
            .iter()
            .find_map(|e| match e {
                EngineEvent::HandCompleted(rec) => Some(rec),
                _ => None,
            })
            .unwrap();
        assert_eq!(completed.board_a.len(), 5);
        assert!(state.is_chip_conserved());
    }

    // Case B: SB stack in (SB, BB] (15, 20) -> SB still acts to call all-in; once SB calls all-in,
    // BB must NOT be prompted for a dead option and the hand runs straight to showdown.
    for sb_stack in [15u64, 20u64] {
        let mut cfg = base_config(Variant::Nlh);
        cfg.max_seats = 2;
        cfg.small_blind = 10;
        cfg.big_blind = 20;
        let mut state = TableState::new(TableId(10 + sb_stack), None, cfg).unwrap();
        seat_players(&mut state, 2, 1_000);
        state.seats[0].as_mut().unwrap().stack = sb_stack;
        state.seats[0].as_mut().unwrap().session_chips_in = sb_stack;
        state.total_in = sb_stack + 1_000;

        apply(
            &mut state,
            EngineCommand::StartHand {
                rng_seed: seed(150 + sb_stack),
                force_bomb_pot: false,
                now_ms: 2_000,
            },
        )
        .unwrap();
        let (sb_pid, sb_tok, sb_seat) = acting_info(&state);
        assert_eq!(sb_seat, 0);
        let events = apply(
            &mut state,
            EngineCommand::PlayerAction {
                player_id: sb_pid,
                turn_token: sb_tok,
                action: BetAction::Call,
                now_ms: 2_100,
            },
        )
        .unwrap();
        assert!(
            !events
                .iter()
                .any(|e| matches!(e, EngineEvent::TurnStarted { .. })),
            "sb_stack={sb_stack}: BB must not be prompted after SB calls all-in <= BB"
        );
        assert_eq!(state.phase, TablePhase::BetweenHands);
        let completed = events
            .iter()
            .find_map(|e| match e {
                EngineEvent::HandCompleted(rec) => Some(rec),
                _ => None,
            })
            .unwrap();
        assert_eq!(completed.board_a.len(), 5);
        assert!(state.is_chip_conserved());
    }
}

#[test]
fn heads_up_sb_shove_rejects_bb_raise_and_completes_on_call() {
    let mut cfg = base_config(Variant::Nlh);
    cfg.max_seats = 2;
    cfg.small_blind = 10;
    cfg.big_blind = 20;
    let mut state = TableState::new(TableId(2), None, cfg).unwrap();
    seat_players(&mut state, 2, 500);
    state.seats[0].as_mut().unwrap().stack = 200;
    state.seats[0].as_mut().unwrap().session_chips_in = 200;
    state.total_in = 700;

    apply(
        &mut state,
        EngineCommand::StartHand {
            rng_seed: seed(202),
            force_bomb_pot: false,
            now_ms: 2_000,
        },
    )
    .unwrap();

    // SB (seat 0) shoves all-in for 200 (> BB 20).
    let (sb_pid, sb_tok, sb_seat) = acting_info(&state);
    assert_eq!(sb_seat, 0);
    apply(
        &mut state,
        EngineCommand::PlayerAction {
            player_id: sb_pid,
            turn_token: sb_tok,
            action: BetAction::RaiseTo(200),
            now_ms: 2_100,
        },
    )
    .unwrap();

    // BB (seat 1) is prompted to face the all-in bet.
    let (bb_pid, bb_tok, bb_seat) = acting_info(&state);
    assert_eq!(bb_seat, 1);

    // BB raising against an all-in opponent must be rejected.
    let err = apply(
        &mut state,
        EngineCommand::PlayerAction {
            player_id: bb_pid,
            turn_token: bb_tok,
            action: BetAction::RaiseTo(300),
            now_ms: 2_200,
        },
    )
    .unwrap_err();
    assert!(
        matches!(err, EngineError::InvalidAction(msg) if msg.contains("all-in")),
        "expected InvalidAction for raising against all-in opponent, got {err:?}"
    );

    // Calling completes the betting round and deals out straight to showdown.
    let events = apply(
        &mut state,
        EngineCommand::PlayerAction {
            player_id: bb_pid,
            turn_token: bb_tok,
            action: BetAction::Call,
            now_ms: 2_300,
        },
    )
    .unwrap();
    assert_eq!(state.phase, TablePhase::BetweenHands);
    let completed = events
        .iter()
        .find_map(|e| match e {
            EngineEvent::HandCompleted(rec) => Some(rec),
            _ => None,
        })
        .unwrap();
    assert_eq!(completed.board_a.len(), 5);
    assert!(state.is_chip_conserved());
}

#[test]
fn three_way_all_in_finishes_when_covered_and_allows_raise_with_two_active_stacks() {
    // Part A: 2 opponents all-in, 3rd player already covers -> finishes immediately to showdown.
    let mut cfg = base_config(Variant::Nlh);
    cfg.max_seats = 3;
    cfg.small_blind = 10;
    cfg.big_blind = 20;
    let mut state_a = TableState::new(TableId(3), None, cfg.clone()).unwrap();
    seat_players(&mut state_a, 3, 500);
    // Hand 1 on 3-seat table: BTN=0, SB=1, BB=2. BTN acts first preflop.
    state_a.seats[1].as_mut().unwrap().stack = 100;
    state_a.seats[1].as_mut().unwrap().session_chips_in = 100;
    state_a.seats[2].as_mut().unwrap().stack = 150;
    state_a.seats[2].as_mut().unwrap().session_chips_in = 150;
    state_a.total_in = 750;

    apply(
        &mut state_a,
        EngineCommand::StartHand {
            rng_seed: seed(303),
            force_bomb_pot: false,
            now_ms: 2_000,
        },
    )
    .unwrap();

    // Seat 0 (BTN, stack 500) raises to 200.
    let (p0, t0, s0) = acting_info(&state_a);
    assert_eq!(s0, 0);
    apply(
        &mut state_a,
        EngineCommand::PlayerAction {
            player_id: p0,
            turn_token: t0,
            action: BetAction::RaiseTo(200),
            now_ms: 2_100,
        },
    )
    .unwrap();

    // Seat 1 (SB, stack 100) calls all-in.
    let (p1, t1, s1) = acting_info(&state_a);
    assert_eq!(s1, 1);
    apply(
        &mut state_a,
        EngineCommand::PlayerAction {
            player_id: p1,
            turn_token: t1,
            action: BetAction::Call,
            now_ms: 2_200,
        },
    )
    .unwrap();

    // Seat 2 (BB, stack 150) calls all-in -> Seat 0 covers both & faces no bet -> showdown immediately!
    let (p2, t2, s2) = acting_info(&state_a);
    assert_eq!(s2, 2);
    let events = apply(
        &mut state_a,
        EngineCommand::PlayerAction {
            player_id: p2,
            turn_token: t2,
            action: BetAction::Call,
            now_ms: 2_300,
        },
    )
    .unwrap();
    assert_eq!(state_a.phase, TablePhase::BetweenHands);
    let completed = events
        .iter()
        .find_map(|e| match e {
            EngineEvent::HandCompleted(rec) => Some(rec),
            _ => None,
        })
        .unwrap();
    assert_eq!(completed.board_a.len(), 5);
    assert!(state_a.is_chip_conserved());

    // Part B: 1 opponent all-in, 2 players still have chips -> RaiseTo IS still legal.
    let mut state_b = TableState::new(TableId(4), None, cfg).unwrap();
    seat_players(&mut state_b, 3, 500);
    state_b.seats[0].as_mut().unwrap().stack = 100;
    state_b.seats[0].as_mut().unwrap().session_chips_in = 100;
    state_b.total_in = 1_100;

    apply(
        &mut state_b,
        EngineCommand::StartHand {
            rng_seed: seed(304),
            force_bomb_pot: false,
            now_ms: 2_000,
        },
    )
    .unwrap();

    // Seat 0 shoves all-in for 100.
    let (p0, t0, s0) = acting_info(&state_b);
    assert_eq!(s0, 0);
    apply(
        &mut state_b,
        EngineCommand::PlayerAction {
            player_id: p0,
            turn_token: t0,
            action: BetAction::RaiseTo(100),
            now_ms: 2_100,
        },
    )
    .unwrap();

    // Seat 1 can raise because seat 2 still has chips.
    let (p1, t1, s1) = acting_info(&state_b);
    assert_eq!(s1, 1);
    apply(
        &mut state_b,
        EngineCommand::PlayerAction {
            player_id: p1,
            turn_token: t1,
            action: BetAction::RaiseTo(250),
            now_ms: 2_200,
        },
    )
    .unwrap();
    assert_eq!(acting_info(&state_b).2, 2);
    assert!(state_b.is_chip_conserved());
}

#[test]
fn postflop_bet_rejected_when_all_opponents_are_all_in() {
    // Also exercise BetAction::Bet guard directly when state somehow reaches an actor with zero
    // opponents holding chips (defense-in-depth alongside betting_round_done).
    let mut cfg = base_config(Variant::Nlh);
    cfg.max_seats = 2;
    cfg.small_blind = 10;
    cfg.big_blind = 20;
    let mut state = TableState::new(TableId(5), None, cfg).unwrap();
    seat_players(&mut state, 2, 500);
    apply(
        &mut state,
        EngineCommand::StartHand {
            rng_seed: seed(305),
            force_bomb_pot: false,
            now_ms: 2_000,
        },
    )
    .unwrap();
    // Move to flop with both players having chips.
    let (p0, t0, _) = acting_info(&state);
    apply(
        &mut state,
        EngineCommand::PlayerAction {
            player_id: p0,
            turn_token: t0,
            action: BetAction::Call,
            now_ms: 2_100,
        },
    )
    .unwrap();
    let (p1, t1, _) = acting_info(&state);
    apply(
        &mut state,
        EngineCommand::PlayerAction {
            player_id: p1,
            turn_token: t1,
            action: BetAction::Check,
            now_ms: 2_200,
        },
    )
    .unwrap();
    assert_eq!(state.hand.as_ref().unwrap().street, Street::Flop);
    let (actor_pid, actor_tok, actor_seat) = acting_info(&state);
    let opp_seat = 1 - actor_seat;
    state.seats[opp_seat as usize].as_mut().unwrap().stack = 0;
    state.seats[opp_seat as usize].as_mut().unwrap().all_in = true;

    let err = apply(
        &mut state,
        EngineCommand::PlayerAction {
            player_id: actor_pid,
            turn_token: actor_tok,
            action: BetAction::Bet(20),
            now_ms: 2_300,
        },
    )
    .unwrap_err();
    assert!(
        matches!(err, EngineError::InvalidAction(msg) if msg.contains("all-in")),
        "expected InvalidAction for betting when opponent is all-in, got {err:?}"
    );
}

#[test]
fn plo5_pot_limit_cap_and_show_mask_five_cards() {
    let cfg = base_config(Variant::Plo5);
    assert!(Variant::Plo5.is_omaha());
    assert!(!Variant::Plo5.is_roe());
    let mut state = TableState::new(TableId(901), None, cfg).unwrap();
    seat_players(&mut state, 3, 2_000);
    apply(
        &mut state,
        EngineCommand::StartHand {
            rng_seed: seed(701),
            force_bomb_pot: false,
            now_ms: 2_000,
        },
    )
    .unwrap();

    for seat in state.seats.iter().flatten() {
        assert_eq!(seat.hole_cards.len(), 5);
    }

    // Dealer=0, SB=1(10), BB=2(20), UTG=0 acts first.
    // Total pot = 30. Call=20 -> pot after call = 50 -> max raise to = 70.
    let (pid, tok, _) = acting_info(&state);
    assert!(matches!(
        apply(
            &mut state,
            EngineCommand::PlayerAction {
                player_id: pid,
                turn_token: tok,
                action: BetAction::RaiseTo(71),
                now_ms: 2_100,
            }
        ),
        Err(EngineError::InvalidAction(_))
    ));
    apply(
        &mut state,
        EngineCommand::PlayerAction {
            player_id: pid,
            turn_token: tok,
            action: BetAction::RaiseTo(70),
            now_ms: 2_200,
        },
    )
    .unwrap();
    assert_eq!(state.hand.as_ref().unwrap().current_bet, 70);

    // Other two fold so UTG wins preflop and can show 5th card via ShowMask::Custom(0b10000).
    for _ in 0..2 {
        let (p, t, _) = acting_info(&state);
        apply(
            &mut state,
            EngineCommand::PlayerAction {
                player_id: p,
                turn_token: t,
                action: BetAction::Fold,
                now_ms: 2_300,
            },
        )
        .unwrap();
    }
    assert_eq!(state.phase, TablePhase::BetweenHands);
    apply(
        &mut state,
        EngineCommand::ShowCards {
            player_id: UserId(1),
            mask: ShowMask::Custom(0b10001),
            now_ms: 2_400,
        },
    )
    .unwrap();
    let spec = project_view(&state, None);
    let auth = &state.seats[0].as_ref().unwrap().hole_cards;
    assert_eq!(
        spec.seats[0].as_ref().unwrap().hole_cards,
        ProjectedHoleCards::Cards(vec![
            Some(auth[0]),
            None,
            None,
            None,
            Some(auth[4]),
        ])
    );
    assert!(state.is_chip_conserved());
}

#[test]
fn plo5_nine_max_full_hand_rit_and_bomb_pot_invariants() {
    // 1. 9-max PLO5 full hand through showdown: 9 * 5 + 5 = 50 <= 52 cards.
    let mut cfg = base_config(Variant::Plo5);
    cfg.max_seats = 9;
    cfg.allow_run_it_twice = true;
    cfg.bomb_pot_rule = Some(BombPotRule::Manual {
        ante: 40,
        double_board: true,
    });
    let mut state = TableState::new(TableId(902), Some(ClubId(1)), cfg.clone()).unwrap();
    seat_players(&mut state, 9, 2_000);

    apply(
        &mut state,
        EngineCommand::StartHand {
            rng_seed: seed(702),
            force_bomb_pot: false,
            now_ms: 1_000,
        },
    )
    .unwrap();
    assert_eq!(state.active_variant(), Variant::Plo5);
    assert_eq!(state.hand.as_ref().unwrap().deck.remaining_len(), 7);
    assert_eq!(state.hand.as_ref().unwrap().fairness_runout.len(), 7);
    assert_no_hole_card_leaks(&state);

    // Check/call down all 9 seats to River Showdown.
    while state.phase == TablePhase::Betting {
        let (pid, tok, seat_idx) = acting_info(&state);
        let current_bet = state.hand.as_ref().unwrap().current_bet;
        let street_bet = state.seats[seat_idx as usize].as_ref().unwrap().street_bet;
        let action = if current_bet > street_bet {
            BetAction::Call
        } else {
            BetAction::Check
        };
        apply(
            &mut state,
            EngineCommand::PlayerAction {
                player_id: pid,
                turn_token: tok,
                action,
                now_ms: 1_100,
            },
        )
        .unwrap();
    }
    assert_eq!(state.phase, TablePhase::BetweenHands);
    let rec = state.last_hand_record().unwrap();
    assert_eq!(rec.variant, Variant::Plo5);
    assert!(!rec.is_bomb_pot);
    assert_eq!(rec.board_a.len(), 5);
    assert_eq!(rec.participants.len(), 9);
    for p in &rec.participants {
        assert_eq!(p.dealt_hole_cards.len(), 5);
    }
    assert!(state.is_chip_conserved());

    // 2. 9-max PLO5 preflop all-in safely skips RIT (7 remaining < 10 needed for 2 runouts).
    let mut state_pre_allin = TableState::new(TableId(903), None, cfg.clone()).unwrap();
    seat_players(&mut state_pre_allin, 9, 100);
    apply(
        &mut state_pre_allin,
        EngineCommand::StartHand {
            rng_seed: seed(703),
            force_bomb_pot: false,
            now_ms: 2_000,
        },
    )
    .unwrap();
    let mut saw_rit_pre = false;
    while state_pre_allin.phase == TablePhase::Betting {
        let (pid, tok, seat_idx) = acting_info(&state_pre_allin);
        let s = state_pre_allin.seats[seat_idx as usize].as_ref().unwrap();
        let h = state_pre_allin.hand.as_ref().unwrap();
        let max_target = s.street_bet + s.stack;
        let action = if h.current_bet == 0 {
            BetAction::Bet(s.stack)
        } else if max_target > h.current_bet && !s.acted_on_full_raise {
            let pot: u64 = h.pots.iter().map(|p| p.amount).sum::<u64>()
                + state_pre_allin
                    .seats
                    .iter()
                    .flatten()
                    .map(|x| x.street_bet)
                    .sum::<u64>();
            let allowed = poker_eval::plo_max_street_bet(h.current_bet, s.street_bet, pot).min(max_target);
            if allowed > h.current_bet {
                BetAction::RaiseTo(allowed)
            } else {
                BetAction::Call
            }
        } else {
            BetAction::Call
        };
        let evs = apply(
            &mut state_pre_allin,
            EngineCommand::PlayerAction {
                player_id: pid,
                turn_token: tok,
                action,
                now_ms: 2_100,
            },
        )
        .unwrap();
        if evs.iter().any(|e| matches!(e, EngineEvent::RitOffered { .. })) {
            saw_rit_pre = true;
        }
    }
    assert!(!saw_rit_pre, "9-max PLO5 preflop all-in must safely skip RIT");
    assert_eq!(state_pre_allin.phase, TablePhase::BetweenHands);
    assert!(state_pre_allin.is_chip_conserved());

    // 3. 9-max PLO5 flop all-in offers RIT (4 cards left >= 2*2=4 needed).
    let mut state_flop_allin = TableState::new(TableId(904), None, cfg.clone()).unwrap();
    seat_players(&mut state_flop_allin, 9, 200);
    apply(
        &mut state_flop_allin,
        EngineCommand::StartHand {
            rng_seed: seed(704),
            force_bomb_pot: false,
            now_ms: 3_000,
        },
    )
    .unwrap();
    // Call around preflop to see the flop.
    while state_flop_allin.phase == TablePhase::Betting
        && state_flop_allin.hand.as_ref().unwrap().street == Street::Preflop
    {
        let (pid, tok, seat_idx) = acting_info(&state_flop_allin);
        let h = state_flop_allin.hand.as_ref().unwrap();
        let s = state_flop_allin.seats[seat_idx as usize].as_ref().unwrap();
        let action = if h.current_bet > s.street_bet {
            BetAction::Call
        } else {
            BetAction::Check
        };
        apply(
            &mut state_flop_allin,
            EngineCommand::PlayerAction {
                player_id: pid,
                turn_token: tok,
                action,
                now_ms: 3_100,
            },
        )
        .unwrap();
    }
    assert_eq!(state_flop_allin.hand.as_ref().unwrap().street, Street::Flop);
    assert_eq!(state_flop_allin.hand.as_ref().unwrap().deck.remaining_len(), 4);
    // Shove on the flop with everyone calling -> RIT offered!
    let mut saw_rit_flop = false;
    while state_flop_allin.phase == TablePhase::Betting {
        let (pid, tok, seat_idx) = acting_info(&state_flop_allin);
        let h = state_flop_allin.hand.as_ref().unwrap();
        let s = state_flop_allin.seats[seat_idx as usize].as_ref().unwrap();
        let action = if h.current_bet == 0 {
            BetAction::Bet(s.stack)
        } else {
            BetAction::Call
        };
        let evs = apply(
            &mut state_flop_allin,
            EngineCommand::PlayerAction {
                player_id: pid,
                turn_token: tok,
                action,
                now_ms: 3_200,
            },
        )
        .unwrap();
        if evs.iter().any(|e| matches!(e, EngineEvent::RitOffered { .. })) {
            saw_rit_flop = true;
        }
    }
    assert!(saw_rit_flop, "9-max PLO5 flop all-in must offer RIT");
    assert_eq!(state_flop_allin.phase, TablePhase::AwaitingRitConsent);

    // 4. 8-max PLO5 preflop all-in offers RIT (52 - 40 = 12 >= 10 needed).
    let mut cfg8 = cfg.clone();
    cfg8.max_seats = 8;
    let mut state_8max = TableState::new(TableId(905), None, cfg8).unwrap();
    seat_players(&mut state_8max, 8, 100);
    apply(
        &mut state_8max,
        EngineCommand::StartHand {
            rng_seed: seed(705),
            force_bomb_pot: false,
            now_ms: 4_000,
        },
    )
    .unwrap();
    let mut saw_rit_8max = false;
    while state_8max.phase == TablePhase::Betting {
        let (pid, tok, seat_idx) = acting_info(&state_8max);
        let s = state_8max.seats[seat_idx as usize].as_ref().unwrap();
        let h = state_8max.hand.as_ref().unwrap();
        let max_target = s.street_bet + s.stack;
        let action = if h.current_bet == 0 {
            BetAction::Bet(s.stack)
        } else if max_target > h.current_bet && !s.acted_on_full_raise {
            let pot: u64 = h.pots.iter().map(|p| p.amount).sum::<u64>()
                + state_8max
                    .seats
                    .iter()
                    .flatten()
                    .map(|x| x.street_bet)
                    .sum::<u64>();
            let allowed = poker_eval::plo_max_street_bet(h.current_bet, s.street_bet, pot).min(max_target);
            if allowed > h.current_bet {
                BetAction::RaiseTo(allowed)
            } else {
                BetAction::Call
            }
        } else {
            BetAction::Call
        };
        let evs = apply(
            &mut state_8max,
            EngineCommand::PlayerAction {
                player_id: pid,
                turn_token: tok,
                action,
                now_ms: 4_100,
            },
        )
        .unwrap();
        if evs.iter().any(|e| matches!(e, EngineEvent::RitOffered { .. })) {
            saw_rit_8max = true;
        }
    }
    assert!(saw_rit_8max, "8-max PLO5 preflop all-in must offer RIT");

    // 5. 9-max PLO5 Bomb Pot stays Double-Board PLO4 (4 hole cards, 9*4 + 10 = 46 <= 52).
    apply(
        &mut state,
        EngineCommand::StartHand {
            rng_seed: seed(706),
            force_bomb_pot: true,
            now_ms: 5_000,
        },
    )
    .unwrap();
    assert_eq!(state.active_variant(), Variant::Plo4);
    for seat in state.seats.iter().flatten() {
        assert_eq!(seat.hole_cards.len(), 4);
    }
    while state.phase == TablePhase::Betting {
        let (pid, tok, _) = acting_info(&state);
        apply(
            &mut state,
            EngineCommand::PlayerAction {
                player_id: pid,
                turn_token: tok,
                action: BetAction::Check,
                now_ms: 5_100,
            },
        )
        .unwrap();
    }
    let bp_rec = state.last_hand_record().unwrap();
    assert!(bp_rec.is_bomb_pot);
    assert!(bp_rec.is_double_board);
    assert_eq!(bp_rec.variant, Variant::Plo5);
    assert!(bp_rec.participants.iter().all(|p| p.dealt_hole_cards.len() == 4));
    assert!(state.is_chip_conserved());
}

#[test]
fn offline_auto_sitout_after_two_minutes_respects_pause_and_reconnect() {
    use poker_core::OFFLINE_AUTO_SITOUT_MS;

    let cfg = base_config(Variant::Nlh);
    let mut state = TableState::new(TableId(950), None, cfg).unwrap();
    seat_players(&mut state, 2, 1_000);

    // Player 2 disconnects between hands at t=10_000.
    apply(
        &mut state,
        EngineCommand::SetConnectionState {
            player_id: UserId(2),
            connected: false,
            now_ms: 10_000,
        },
    )
    .unwrap();
    assert_eq!(
        state.next_tick_deadline_ms(),
        Some(10_000 + OFFLINE_AUTO_SITOUT_MS)
    );

    // Before 2m: stays active.
    apply(
        &mut state,
        EngineCommand::Tick {
            now_ms: 10_000 + OFFLINE_AUTO_SITOUT_MS - 1,
        },
    )
    .unwrap();
    assert!(!state.seats[1].as_ref().unwrap().sitting_out);

    // Pause for 5m at t=50_000 -> paused time must NOT count toward 2m offline sit-out!
    apply(
        &mut state,
        EngineCommand::PauseTable {
            reason: "Floor pause".into(),
            now_ms: 50_000,
        },
    )
    .unwrap();
    apply(
        &mut state,
        EngineCommand::Tick {
            now_ms: 350_000,
        },
    )
    .unwrap();
    assert!(!state.seats[1].as_ref().unwrap().sitting_out);

    // Resume at t=350_000 -> remaining 80_000ms -> deadline is 430_000.
    apply(&mut state, EngineCommand::ResumeTable { now_ms: 350_000 }).unwrap();
    assert_eq!(state.next_tick_deadline_ms(), Some(430_000));

    // Reconnect before deadline cancels auto-sit-out.
    apply(
        &mut state,
        EngineCommand::SetConnectionState {
            player_id: UserId(2),
            connected: true,
            now_ms: 420_000,
        },
    )
    .unwrap();
    assert_eq!(state.next_tick_deadline_ms(), None);
    apply(&mut state, EngineCommand::Tick { now_ms: 500_000 }).unwrap();
    assert!(!state.seats[1].as_ref().unwrap().sitting_out);

    // Disconnect again at t=500_000 and let full 2m elapse -> auto-sits-out!
    apply(
        &mut state,
        EngineCommand::SetConnectionState {
            player_id: UserId(2),
            connected: false,
            now_ms: 500_000,
        },
    )
    .unwrap();
    let evs = apply(
        &mut state,
        EngineCommand::Tick {
            now_ms: 500_000 + OFFLINE_AUTO_SITOUT_MS,
        },
    )
    .unwrap();
    assert!(evs.iter().any(|e| matches!(
        e,
        EngineEvent::SitOutChanged {
            player_id: UserId(2),
            seat: 1,
            sitting_out: true,
        }
    )));
    assert!(state.seats[1].as_ref().unwrap().sitting_out);
    assert_eq!(
        state.seats[1].as_ref().unwrap().sitting_out_since_ms,
        Some(500_000 + OFFLINE_AUTO_SITOUT_MS)
    );
}

#[test]
fn tournament_sitting_out_fast_auto_checks_or_folds_and_never_auto_stands_up() {
    use poker_core::CASH_SITOUT_AUTO_STANDUP_MS;

    let mut cfg = base_config(Variant::Nlh);
    cfg.tournament_mode = true;
    cfg.action_clock_ms = Some(15_000);
    let mut state = TableState::new(TableId(951), None, cfg).unwrap();
    seat_players(&mut state, 2, 1_000);

    // Player 2 sits out at t=1_000.
    apply(
        &mut state,
        EngineCommand::SetSitOut {
            player_id: UserId(2),
            sitting_out: true,
            now_ms: 1_000,
        },
    )
    .unwrap();

    // Even after 20 minutes (> 15m cash auto-stand-up), tournament player stays seated.
    let later = 1_000 + CASH_SITOUT_AUTO_STANDUP_MS + 300_000;
    apply(&mut state, EngineCommand::Tick { now_ms: later }).unwrap();
    assert!(state.seats[1].is_some());
    assert!(state.seats[1].as_ref().unwrap().sitting_out);

    // Start hand: in HU, dealer/SB acts first preflop.
    // Case A: p1 raises -> sitting-out p2 MUST immediately auto-fold without stalling.
    let evs = apply(
        &mut state,
        EngineCommand::StartHand {
            rng_seed: seed(951),
            force_bomb_pot: false,
            now_ms: later + 1_000,
        },
    )
    .unwrap();
    if let Some((pid, tok, _)) = state.hand.as_ref().and_then(|h| {
        let s = h.acting_seat?;
        Some((state.seats[s as usize].as_ref()?.player_id, h.turn_token, s))
    }) {
        assert_eq!(pid, UserId(1));
        let act_evs = apply(
            &mut state,
            EngineCommand::PlayerAction {
                player_id: pid,
                turn_token: tok,
                action: BetAction::RaiseTo(60),
                now_ms: later + 2_000,
            },
        )
        .unwrap();
        assert!(act_evs.iter().any(|e| matches!(
            e,
            EngineEvent::ActionApplied {
                player_id: UserId(2),
                action: BetAction::Fold,
                is_auto: true,
                ..
            }
        )));
    } else {
        // p2 acted first (SB) and auto-folded immediately during StartHand!
        assert!(evs.iter().any(|e| matches!(
            e,
            EngineEvent::ActionApplied {
                player_id: UserId(2),
                action: BetAction::Fold,
                is_auto: true,
                ..
            }
        )));
    }
    assert!(state.hand.is_none());
    assert!(state.seats[1].as_ref().unwrap().stack < 1_000); // still posted blind!
    assert!(state.is_chip_conserved());

    // Case B: p1 limps/calls -> sitting-out p2 (BB) immediately auto-checks when free!
    let evs2 = apply(
        &mut state,
        EngineCommand::StartHand {
            rng_seed: seed(952),
            force_bomb_pot: false,
            now_ms: later + 5_000,
        },
    )
    .unwrap();
    if state.hand.is_some() {
        let (pid, tok, _) = acting_info(&state);
        assert_eq!(pid, UserId(1));
        let call_evs = apply(
            &mut state,
            EngineCommand::PlayerAction {
                player_id: pid,
                turn_token: tok,
                action: BetAction::Call,
                now_ms: later + 6_000,
            },
        )
        .unwrap();
        assert!(call_evs.iter().any(|e| matches!(
            e,
            EngineEvent::ActionApplied {
                player_id: UserId(2),
                action: BetAction::Check,
                is_auto: true,
                ..
            }
        )));
    } else {
        assert!(evs2.iter().any(|e| matches!(
            e,
            EngineEvent::ActionApplied {
                player_id: UserId(2),
                action: BetAction::Fold,
                is_auto: true,
                ..
            }
        )));
    }
    assert!(state.is_chip_conserved());
}

#[test]
fn cash_sitting_out_auto_stands_up_after_15_minutes_and_offers_waitlist() {
    use poker_core::CASH_SITOUT_AUTO_STANDUP_MS;

    let mut cfg = base_config(Variant::Nlh);
    cfg.max_seats = 3;
    let mut state = TableState::new(TableId(952), None, cfg).unwrap();
    seat_players(&mut state, 3, 1_000);

    // Queue a waitlisted player.
    apply(
        &mut state,
        EngineCommand::JoinWaitlist {
            player_id: UserId(9),
            display_name: "Waiter".into(),
            now_ms: 500,
        },
    )
    .unwrap();

    // Seat 1 (UserId(2)) sits out at t=1_000 and stays out for 15 minutes.
    apply(
        &mut state,
        EngineCommand::SetSitOut {
            player_id: UserId(2),
            sitting_out: true,
            now_ms: 1_000,
        },
    )
    .unwrap();

    // Pause for 5 minutes -> paused time must NOT count toward 15m auto-stand-up.
    apply(
        &mut state,
        EngineCommand::PauseTable {
            reason: "Break".into(),
            now_ms: 100_000,
        },
    )
    .unwrap();
    apply(&mut state, EngineCommand::ResumeTable { now_ms: 400_000 }).unwrap();

    // Before adjusted 15m deadline: still seated.
    let expected_dl = 1_000 + CASH_SITOUT_AUTO_STANDUP_MS + 300_000;
    assert_eq!(state.next_tick_deadline_ms(), Some(expected_dl));
    apply(
        &mut state,
        EngineCommand::Tick {
            now_ms: expected_dl - 1,
        },
    )
    .unwrap();
    assert!(state.seats[1].is_some());

    // At adjusted 15m deadline: auto-stands-up cleanly, saves timebank, and offers seat to waitlist.
    let evs = apply(
        &mut state,
        EngineCommand::Tick {
            now_ms: expected_dl,
        },
    )
    .unwrap();
    assert!(state.seats[1].is_none());
    assert!(evs.iter().any(|e| matches!(
        e,
        EngineEvent::PlayerStoodUp {
            player_id: UserId(2),
            seat: 1,
            cashout: 1_000,
            ..
        }
    )));
    assert!(state.saved_timebanks.contains_key(&UserId(2)));
    assert!(state.waitlist.front().is_some_and(|w| w.offered_at_ms.is_some()));
    assert!(state.is_chip_conserved());
}
