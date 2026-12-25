//! Exhaustive, property, and edge-case tests for `poker-eval`.

use core::str::FromStr;
use poker_eval::{
    compute_all_in_equity_bps, eval_5, eval_nlh_7, eval_plo4, eval_plo5, plo_max_street_bet, Card,
    ChaCha20Rng, Deck, EquityVariant, EvalError, HandCategory, HandRank,
};

fn c(s: &str) -> Card {
    Card::from_str(s).expect("valid test card")
}

#[test]
fn card_roundtrip_and_encoding() {
    for byte in 0..52u8 {
        let card = Card::from_u8(byte).unwrap();
        let text = format!("{card}");
        let parsed = Card::from_str(&text).unwrap();
        assert_eq!(card, parsed);
    }
    assert_eq!(Card::from_u8(52), Err(EvalError::InvalidCardByte(52)));
    assert_eq!(Card::from_str("1s"), Err(EvalError::InvalidCardString));
    assert_eq!(Card::from_str("Ax"), Err(EvalError::InvalidCardString));
}

#[test]
fn deck_deterministic_and_complete() {
    let seed = [0x42u8; 32];
    let mut d1 = Deck::new_shuffled(seed);
    let mut d2 = Deck::new_shuffled(seed);
    assert_eq!(d1, d2);

    let mut seen = 0u64;
    for _ in 0..52 {
        let card = d1.deal_one().unwrap();
        let bit = 1u64 << card.0;
        assert_eq!(seen & bit, 0, "duplicate card dealt: {card}");
        seen |= bit;
        assert_eq!(Some(card), d2.deal_one());
    }
    assert_eq!(seen, (1u64 << 52) - 1);
    assert_eq!(d1.deal_one(), None);
    assert_eq!(d1.remaining_len(), 0);
}

#[test]
fn exhaustive_all_2_598_960_five_card_hands() {
    let mut counts = [0u64; 9];
    let mut royal_flushes = 0u64;

    for i0 in 0..48u8 {
        for i1 in (i0 + 1)..49u8 {
            for i2 in (i1 + 1)..50u8 {
                for i3 in (i2 + 1)..51u8 {
                    for i4 in (i3 + 1)..52u8 {
                        let rank = eval_5([Card(i0), Card(i1), Card(i2), Card(i3), Card(i4)]);
                        let cat = rank.category();
                        counts[cat as usize] += 1;
                        if cat == HandCategory::StraightFlush
                            && rank.description().to_string() == "Royal Flush"
                        {
                            royal_flushes += 1;
                        }
                    }
                }
            }
        }
    }

    assert_eq!(counts[HandCategory::HighCard as usize], 1_302_540);
    assert_eq!(counts[HandCategory::OnePair as usize], 1_098_240);
    assert_eq!(counts[HandCategory::TwoPair as usize], 123_552);
    assert_eq!(counts[HandCategory::ThreeOfAKind as usize], 54_912);
    assert_eq!(counts[HandCategory::Straight as usize], 10_200);
    assert_eq!(counts[HandCategory::Flush as usize], 5_108);
    assert_eq!(counts[HandCategory::FullHouse as usize], 3_744);
    assert_eq!(counts[HandCategory::FourOfAKind as usize], 624);
    assert_eq!(counts[HandCategory::StraightFlush as usize], 40);
    assert_eq!(royal_flushes, 4);
    assert_eq!(counts.iter().sum::<u64>(), 2_598_960);
}

#[test]
fn nlh_7_matches_bruteforce_21_combo_oracle() {
    let mut rng = ChaCha20Rng::from_seed([0xAB; 32]);

    for trial in 0..5_000u32 {
        let mut seed = [0u8; 32];
        let (chunks, _) = seed.as_chunks_mut::<4>();
        for chunk in chunks {
            *chunk = rng.next_u32().to_le_bytes();
        }
        let mut deck = Deck::new_shuffled(seed);
        let hole = deck.deal::<2>().unwrap();
        let board_len = match trial % 3 {
            0 => 3,
            1 => 4,
            _ => 5,
        };
        let mut board = Vec::with_capacity(board_len);
        for _ in 0..board_len {
            board.push(deck.deal_one().unwrap());
        }

        let fast = eval_nlh_7(hole, &board).unwrap();
        assert_eq!(
            eval_5(fast.best_five),
            fast.rank,
            "best_five rank mismatch on trial {trial}"
        );

        let mut all = Vec::with_capacity(2 + board_len);
        all.extend_from_slice(&hole);
        all.extend_from_slice(&board);

        let mut oracle = HandRank(0);
        for a in 0..all.len() {
            for b in (a + 1)..all.len() {
                for c_i in (b + 1)..all.len() {
                    for d in (c_i + 1)..all.len() {
                        for e in (d + 1)..all.len() {
                            let r = eval_5([all[a], all[b], all[c_i], all[d], all[e]]);
                            if r > oracle {
                                oracle = r;
                            }
                        }
                    }
                }
            }
        }
        assert_eq!(fast.rank, oracle, "NLH 7-card mismatch on trial {trial}");
    }
}

#[test]
fn nlh_edge_cases_two_trips_three_pairs_wheel_and_descriptions() {
    // Two trips in 7 cards: AAA KKK 2 -> Full House, Aces full of Kings
    let fh = eval_nlh_7(
        [c("As"), c("Ah")],
        &[c("Ad"), c("Ks"), c("Kh"), c("Kd"), c("2c")],
    )
    .unwrap();
    assert_eq!(fh.category, HandCategory::FullHouse);
    assert_eq!(fh.description().to_string(), "Full House, Aces full of Kings");

    // Three pairs in 7 cards: AA KK QQ 2 -> Two Pair, Aces and Kings with Q kicker
    let tp_q = eval_nlh_7(
        [c("As"), c("Ah")],
        &[c("Ks"), c("Kh"), c("Qs"), c("Qh"), c("2c")],
    )
    .unwrap();
    let tp_j = eval_nlh_7(
        [c("As"), c("Ah")],
        &[c("Ks"), c("Kh"), c("Js"), c("Jh"), c("2c")],
    )
    .unwrap();
    assert_eq!(tp_q.category, HandCategory::TwoPair);
    assert!(tp_q.rank > tp_j.rank);

    // Wheel straight flush vs 6-high straight flush
    let sf_wheel = eval_nlh_7(
        [c("As"), c("2s")],
        &[c("3s"), c("4s"), c("5s"), c("Kh"), c("Qd")],
    )
    .unwrap();
    let sf_six = eval_nlh_7(
        [c("6s"), c("2s")],
        &[c("3s"), c("4s"), c("5s"), c("Kh"), c("Qd")],
    )
    .unwrap();
    assert_eq!(sf_wheel.category, HandCategory::StraightFlush);
    assert!(sf_six.rank > sf_wheel.rank);
    assert_eq!(
        sf_wheel.description().to_string(),
        "Straight Flush, Five high"
    );
}

#[test]
fn plo4_enforces_strict_two_hole_three_board_rules() {
    // 4 spades on board: As Ks Qs Js 2d
    let board = [c("As"), c("Ks"), c("Qs"), c("Js"), c("2d")];

    // Counter-example 1: Player holds 1 spade (Ts) + 3 offsuit rags -> CANNOT use Ts alone for Royal Flush!
    // No 2-hole + 3-board combo makes a flush, straight, or pair -> High Card Ace.
    let one_spade = eval_plo4([c("Ts"), c("6c"), c("4d"), c("3h")], board).unwrap();
    assert_eq!(one_spade.category, HandCategory::HighCard);

    // Counter-example 2: Player holds 2 spades (3s 4s) -> makes Ace-high Flush (As Ks Qs 4s 3s)
    let two_spades = eval_plo4([c("3s"), c("4s"), c("7h"), c("8h")], board).unwrap();
    assert_eq!(two_spades.category, HandCategory::Flush);
    assert!(two_spades.rank > one_spade.rank);

    // Counter-example 3: Quads on board (7c 7d 7h 7s Ac)
    // Player with 2s 2h 3d 4c uses 2s 2h + 7c 7d 7h -> Full House, Sevens full of Twos
    // Player with Ad Kc Qh Jd CANNOT play board quads -> uses Ad Kc + 7c 7d 7h -> Three of a Kind, Sevens!
    let quad_board = [c("7c"), c("7d"), c("7h"), c("7s"), c("Ac")];
    let pocket_twos = eval_plo4([c("2s"), c("2h"), c("3d"), c("4c")], quad_board).unwrap();
    let broadway_no_pair = eval_plo4([c("Ad"), c("Kc"), c("Qh"), c("Jd")], quad_board).unwrap();
    assert_eq!(pocket_twos.category, HandCategory::FullHouse);
    assert_eq!(broadway_no_pair.category, HandCategory::ThreeOfAKind);
    assert!(pocket_twos.rank > broadway_no_pair.rank);
}

#[test]
fn plo4_rejects_duplicate_cards() {
    let board = [c("As"), c("Ks"), c("Qs"), c("Js"), c("2d")];
    let err = eval_plo4([c("As"), c("9c"), c("8c"), c("7d")], board).unwrap_err();
    assert_eq!(err, EvalError::DuplicateCard(c("As")));
}

#[test]
fn plo5_enforces_strict_two_hole_three_board_rules() {
    // 4 spades on board: As Ks Qs Js 2d
    let board = [c("As"), c("Ks"), c("Qs"), c("Js"), c("2d")];

    // Holding 1 spade (Ts) + 4 offsuit rags cannot use Ts alone for Royal Flush.
    let one_spade = eval_plo5([c("Ts"), c("6c"), c("4d"), c("3h"), c("5c")], board).unwrap();
    assert_eq!(one_spade.category, HandCategory::HighCard);

    // Holding 2 spades (3s 4s) uses 3s 4s + As Ks Qs -> Ace-high Flush.
    let two_spades = eval_plo5([c("3s"), c("4s"), c("7h"), c("8h"), c("9c")], board).unwrap();
    assert_eq!(two_spades.category, HandCategory::Flush);
    assert!(two_spades.rank > one_spade.rank);

    // Holding 5th card enables a straight/flush via pairs (0,4)/(3,4) that PLO4 wouldn't see.
    let fifth_card_matters =
        eval_plo5([c("7h"), c("8h"), c("9c"), c("3s"), c("Ts")], board).unwrap();
    assert_eq!(fifth_card_matters.category, HandCategory::Flush);

    // Quads on board (7c 7d 7h 7s Ac):
    // Holding 2s 2h 3d 4c 5c uses 2s 2h + 7c 7d 7h -> Full House, Sevens full of Twos.
    // Holding Ad Kc Qh Jd Tc cannot play board quads -> Three of a Kind, Sevens.
    let quad_board = [c("7c"), c("7d"), c("7h"), c("7s"), c("Ac")];
    let pocket_twos =
        eval_plo5([c("2s"), c("2h"), c("3d"), c("4c"), c("5c")], quad_board).unwrap();
    let broadway_no_pair =
        eval_plo5([c("Ad"), c("Kc"), c("Qh"), c("Jd"), c("Tc")], quad_board).unwrap();
    assert_eq!(pocket_twos.category, HandCategory::FullHouse);
    assert_eq!(broadway_no_pair.category, HandCategory::ThreeOfAKind);
    assert!(pocket_twos.rank > broadway_no_pair.rank);
}

#[test]
fn plo5_rejects_invalid_and_duplicate_cards_and_matches_oracle() {
    let board = [c("As"), c("Ks"), c("Qs"), c("Js"), c("2d")];
    assert_eq!(
        eval_plo5([c("As"), c("9c"), c("8c"), c("7d"), c("6h")], board).unwrap_err(),
        EvalError::DuplicateCard(c("As"))
    );
    assert_eq!(
        eval_plo5([c("9s"), c("9s"), c("8c"), c("7d"), c("6h")], board).unwrap_err(),
        EvalError::DuplicateCard(c("9s"))
    );
    assert_eq!(
        eval_plo5([Card(52), c("9c"), c("8c"), c("7d"), c("6h")], board).unwrap_err(),
        EvalError::InvalidCardByte(52)
    );
    assert_eq!(
        eval_plo5(
            [c("9c"), c("8c"), c("7d"), c("6h"), c("5s")],
            [c("As"), c("Ks"), c("Qs"), c("Js"), Card(60)],
        )
        .unwrap_err(),
        EvalError::InvalidCardByte(60)
    );

    // Randomized 100-combo oracle verification.
    let mut rng = ChaCha20Rng::from_seed([0x5E; 32]);
    for trial in 0..1_000u32 {
        let mut seed = [0u8; 32];
        for chunk in seed.as_chunks_mut::<4>().0 {
            *chunk = rng.next_u32().to_le_bytes();
        }
        let mut deck = Deck::new_shuffled(seed);
        let hole = deck.deal::<5>().unwrap();
        let board = deck.deal::<5>().unwrap();
        let fast = eval_plo5(hole, board).unwrap();
        assert_eq!(eval_5(fast.best_five), fast.rank);

        let mut oracle = HandRank(0);
        for h0 in 0..5 {
            for h1 in (h0 + 1)..5 {
                for b0 in 0..5 {
                    for b1 in (b0 + 1)..5 {
                        for b2 in (b1 + 1)..5 {
                            let r = eval_5([hole[h0], hole[h1], board[b0], board[b1], board[b2]]);
                            if r > oracle {
                                oracle = r;
                            }
                        }
                    }
                }
            }
        }
        assert_eq!(fast.rank, oracle, "PLO5 mismatch on trial {trial}");
    }

    // EquityVariant::Plo5 integration sanity check.
    let h1 = [c("As"), c("Ah"), c("Ks"), c("Kh"), c("Qd")];
    let h2 = [c("9c"), c("8c"), c("7d"), c("6d"), c("5h")];
    let hands: [&[Card]; 2] = [&h1, &h2];
    let mut out = [0u32; 2];
    compute_all_in_equity_bps(EquityVariant::Plo5, &hands, &[], &[], 99, &mut out).unwrap();
    assert_eq!(out[0] + out[1], 10_000);
    assert!(out[0] > 5_000);
}

#[test]
fn eval_5_unsorted_non_flush_regression() {
    // s0 == s1 == s4 (Spades), s2 == s3 (Clubs) -> High Card, NOT Flush!
    let rank = eval_5([c("As"), c("Ks"), c("Qc"), c("Jc"), c("9s")]);
    assert_eq!(rank.category(), HandCategory::HighCard);
}

#[test]
fn plo_pot_limit_bet_math() {
    // Preflop 5/10: pot = 15, current_bet = 10, UTG has 0 in -> pot open = 35
    assert_eq!(plo_max_street_bet(10, 0, 15), 35);

    // UTG opens 35 (total pot = 50), BTN has 0 in -> pot 3-bet = 120
    assert_eq!(plo_max_street_bet(35, 0, 50), 120);

    // SB (5 in) raises first in over BB (10), pot = 15 -> max street bet = 30
    assert_eq!(plo_max_street_bet(10, 5, 15), 30);

    // Postflop: pot 100, P1 bets 100 (total pot = 200, current_bet = 100), P2 has 0 in -> pot raise = 400
    assert_eq!(plo_max_street_bet(100, 0, 200), 400);

    // Postflop: P2 already bet 40, P1 raised to 120 (pot before P2 = 260) -> call = 80, pot_after_call = 340 -> max = 460
    assert_eq!(plo_max_street_bet(120, 40, 260), 460);
}

#[test]
fn equity_rejects_invalid_card_bytes_without_shift_overflow() {
    let h1 = [c("As"), c("Ah"), c("Ks"), c("Kh"), c("Qd")];
    let h2 = [c("9c"), c("8c"), c("7d"), c("6d"), c("5h")];
    let mut out = [0u32; 2];

    for bad in [52u8, 63, 64, 255] {
        // Invalid card in player hand
        let bad_hand = [Card(bad), c("Ah"), c("Ks"), c("Kh"), c("Qd")];
        let hands_bad: [&[Card]; 2] = [&bad_hand, &h2];
        assert_eq!(
            compute_all_in_equity_bps(EquityVariant::Plo5, &hands_bad, &[], &[], 1, &mut out),
            Err(EvalError::InvalidCardByte(bad))
        );

        // Invalid card on board
        let valid_hands: [&[Card]; 2] = [&h1, &h2];
        assert_eq!(
            compute_all_in_equity_bps(
                EquityVariant::Plo5,
                &valid_hands,
                &[c("2c"), c("3d"), Card(bad)],
                &[],
                1,
                &mut out,
            ),
            Err(EvalError::InvalidCardByte(bad))
        );

        // Invalid card in dead_cards (must neither ignore 52..=63 nor panic on >= 64)
        assert_eq!(
            compute_all_in_equity_bps(
                EquityVariant::Plo5,
                &valid_hands,
                &[],
                &[Card(bad)],
                1,
                &mut out,
            ),
            Err(EvalError::InvalidCardByte(bad))
        );
    }

    // Also verify NLH and PLO4 reject >= 52 in hands/board/dead_cards
    let nlh1 = [c("As"), Card(64)];
    let nlh2 = [c("Ks"), c("Kh")];
    let nlh_hands: [&[Card]; 2] = [&nlh1, &nlh2];
    assert_eq!(
        compute_all_in_equity_bps(EquityVariant::Nlh, &nlh_hands, &[], &[], 1, &mut out),
        Err(EvalError::InvalidCardByte(64))
    );
    let plo1 = [c("As"), c("Ah"), c("Ks"), c("Kh")];
    let plo2 = [c("9c"), c("8c"), c("7d"), c("6d")];
    let plo_hands: [&[Card]; 2] = [&plo1, &plo2];
    assert_eq!(
        compute_all_in_equity_bps(EquityVariant::Plo4, &plo_hands, &[], &[Card(55)], 1, &mut out),
        Err(EvalError::InvalidCardByte(55))
    );
}
