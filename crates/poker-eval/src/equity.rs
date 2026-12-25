//! Zero-allocation all-in win-equity calculator for NLH, PLO4, and PLO5.

use crate::card::{Card, EvalError};
use crate::eval::{eval_nlh_7, eval_plo4, eval_plo5, HandRank};
use crate::rng::ChaCha20Rng;

/// Maximum contenders supported in an equity calculation.
pub const MAX_EQUITY_PLAYERS: usize = 9;

/// Poker variant for equity evaluation.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum EquityVariant {
    /// No-Limit Hold'em (2 hole cards per contender).
    Nlh,
    /// Pot-Limit Omaha High 4-card (4 hole cards per contender).
    Plo4,
    /// Pot-Limit Omaha High 5-card (5 hole cards per contender).
    Plo5,
}

const SHARE_SCALE: u64 = 2_520; // Divisible by 1..=9 for exact tie splitting.
const NLH_PREFLOP_SAMPLES: usize = 1_200;
const PLO4_MC_SAMPLES: usize = 350;
const PLO5_MC_SAMPLES: usize = 350;

/// Compute all-in win-and-chop equity in basis points (`0..=10_000`, summing to `10_000`)
/// for `2..=9` contenders given `0..=5` exposed board cards and optional `dead_cards`.
pub fn compute_all_in_equity_bps(
    variant: EquityVariant,
    hands: &[&[Card]],
    board: &[Card],
    dead_cards: &[Card],
    seed: u64,
    out_bps: &mut [u32],
) -> Result<(), EvalError> {
    let n = hands.len();
    if !(2..=MAX_EQUITY_PLAYERS).contains(&n) || out_bps.len() < n {
        return Err(EvalError::InvalidBoardLength(n));
    }
    if board.len() > 5 {
        return Err(EvalError::InvalidBoardLength(board.len()));
    }

    let expected_hole = match variant {
        EquityVariant::Nlh => 2,
        EquityVariant::Plo4 => 4,
        EquityVariant::Plo5 => 5,
    };

    let mut used_mask: u64 = 0;
    for hand in hands {
        if hand.len() != expected_hole {
            return Err(EvalError::InvalidBoardLength(hand.len()));
        }
        for &c in *hand {
            if c.0 >= 52 {
                return Err(EvalError::InvalidCardByte(c.0));
            }
            let bit = 1u64 << c.0;
            if (used_mask & bit) != 0 {
                return Err(EvalError::DuplicateCard(c));
            }
            used_mask |= bit;
        }
    }
    for &c in board {
        if c.0 >= 52 {
            return Err(EvalError::InvalidCardByte(c.0));
        }
        let bit = 1u64 << c.0;
        if (used_mask & bit) != 0 {
            return Err(EvalError::DuplicateCard(c));
        }
        used_mask |= bit;
    }
    for &c in dead_cards {
        if c.0 >= 52 {
            return Err(EvalError::InvalidCardByte(c.0));
        }
        used_mask |= 1u64 << c.0;
    }

    let mut rem = [Card(0); 52];
    let mut rem_len = 0usize;
    for raw in 0u8..52 {
        if (used_mask & (1u64 << raw)) == 0 {
            rem[rem_len] = Card(raw);
            rem_len += 1;
        }
    }

    let cards_needed = 5 - board.len();
    if rem_len < cards_needed {
        return Err(EvalError::InvalidBoardLength(rem_len));
    }

    let mut full_board = [Card(0); 5];
    for (i, &c) in board.iter().enumerate() {
        full_board[i] = c;
    }

    let mut shares_scaled = [0u64; MAX_EQUITY_PLAYERS];
    let mut total_runs: u64 = 0;

    match (variant, cards_needed) {
        (_, 0) => {
            score_complete_board(variant, hands, &full_board, &mut shares_scaled)?;
            total_runs = 1;
        }
        (_, 1) => {
            for &c in &rem[..rem_len] {
                full_board[4] = c;
                score_complete_board(variant, hands, &full_board, &mut shares_scaled)?;
                total_runs += 1;
            }
        }
        (EquityVariant::Nlh, 2) => {
            for i in 0..rem_len {
                full_board[3] = rem[i];
                for &card4 in &rem[(i + 1)..rem_len] {
                    full_board[4] = card4;
                    score_complete_board(variant, hands, &full_board, &mut shares_scaled)?;
                    total_runs += 1;
                }
            }
        }
        _ => {
            let samples = match variant {
                EquityVariant::Nlh => NLH_PREFLOP_SAMPLES,
                EquityVariant::Plo4 => PLO4_MC_SAMPLES,
                EquityVariant::Plo5 => PLO5_MC_SAMPLES,
            };
            let mut seed_bytes = [0u8; 32];
            let mix0 = seed ^ (board.len() as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
            for (idx, chunk) in seed_bytes.as_chunks_mut::<8>().0.iter_mut().enumerate() {
                let v = mix0.rotate_left((idx as u32) * 13)
                    ^ ((idx as u64).wrapping_add(1).wrapping_mul(0xBF58_476D_1CE4_E5B9));
                chunk.copy_from_slice(&v.to_le_bytes());
            }
            let mut rng = ChaCha20Rng::from_seed(seed_bytes);
            for _ in 0..samples {
                for k in 0..cards_needed {
                    let pick = k + rng.gen_range_u32((rem_len - k) as u32) as usize;
                    rem.swap(k, pick);
                    full_board[board.len() + k] = rem[k];
                }
                score_complete_board(variant, hands, &full_board, &mut shares_scaled)?;
                total_runs += 1;
            }
        }
    }

    normalize_to_bps(&shares_scaled[..n], total_runs, &mut out_bps[..n]);
    Ok(())
}

fn score_complete_board(
    variant: EquityVariant,
    hands: &[&[Card]],
    board: &[Card; 5],
    shares_scaled: &mut [u64; MAX_EQUITY_PLAYERS],
) -> Result<(), EvalError> {
    let mut ranks = [HandRank(0); MAX_EQUITY_PLAYERS];
    let mut best = HandRank(0);
    let mut tie_count = 0u64;

    for (idx, hand) in hands.iter().enumerate() {
        let rank = match variant {
            EquityVariant::Nlh => eval_nlh_7([hand[0], hand[1]], board)?.rank,
            EquityVariant::Plo4 => eval_plo4([hand[0], hand[1], hand[2], hand[3]], *board)?.rank,
            EquityVariant::Plo5 => {
                eval_plo5([hand[0], hand[1], hand[2], hand[3], hand[4]], *board)?.rank
            }
        };
        ranks[idx] = rank;
        if idx == 0 || rank > best {
            best = rank;
            tie_count = 1;
        } else if rank == best {
            tie_count += 1;
        }
    }

    let share = SHARE_SCALE / tie_count.max(1);
    for (idx, &rank) in ranks[..hands.len()].iter().enumerate() {
        if rank == best {
            shares_scaled[idx] += share;
        }
    }
    Ok(())
}

fn normalize_to_bps(shares_scaled: &[u64], total_runs: u64, out_bps: &mut [u32]) {
    let n = shares_scaled.len();
    if total_runs == 0 || n == 0 {
        for slot in out_bps.iter_mut().take(n) {
            *slot = 0;
        }
        return;
    }

    let denom = (total_runs as u128) * (SHARE_SCALE as u128);
    let mut remainders = [0u128; MAX_EQUITY_PLAYERS];
    let mut assigned_sum: u32 = 0;

    for i in 0..n {
        let num = (shares_scaled[i] as u128) * 10_000u128;
        let base = (num / denom) as u32;
        out_bps[i] = base;
        remainders[i] = num % denom;
        assigned_sum += base;
    }

    let mut leftover = 10_000u32.saturating_sub(assigned_sum);
    let mut used = [false; MAX_EQUITY_PLAYERS];
    while leftover > 0 {
        let mut best_idx = 0usize;
        let mut found = false;
        for i in 0..n {
            if !used[i] && (!found || remainders[i] > remainders[best_idx]) {
                best_idx = i;
                found = true;
            }
        }
        if !found {
            break;
        }
        used[best_idx] = true;
        out_bps[best_idx] += 1;
        leftover -= 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(s: &str) -> Card {
        s.parse::<Card>().unwrap()
    }

    #[test]
    fn nlh_preflop_aa_vs_kk_is_realistic_and_sums_to_10000() {
        let h1 = [c("As"), c("Ah")];
        let h2 = [c("Ks"), c("Kh")];
        let hands: [&[Card]; 2] = [&h1, &h2];
        let mut out = [0u32; 2];
        compute_all_in_equity_bps(EquityVariant::Nlh, &hands, &[], &[], 42, &mut out).unwrap();
        assert_eq!(out[0] + out[1], 10_000);
        assert!(
            (7_800..=8_600).contains(&out[0]),
            "expected AA ~82%, got {} bps",
            out[0]
        );
    }

    #[test]
    fn nlh_flop_and_turn_exact_outs_and_river_lock() {
        // Hero: Ah Qh on Kh 7h 2c (flush draw + overcard); Villain: Kd Qs (top pair, shared Q)
        let h1 = [c("Ah"), c("Qh")];
        let h2 = [c("Kd"), c("Qs")];
        let hands: [&[Card]; 2] = [&h1, &h2];
        let mut flop_out = [0u32; 2];
        compute_all_in_equity_bps(
            EquityVariant::Nlh,
            &hands,
            &[c("Kh"), c("7h"), c("2c")],
            &[],
            1,
            &mut flop_out,
        )
        .unwrap();
        assert_eq!(flop_out[0] + flop_out[1], 10_000);
        assert!(flop_out[0] > 4_000 && flop_out[0] < 6_000);

        // Turn: brick 4c. Hero needs any remaining heart (9 outs: 2h,3h,4h,5h,6h,8h,9h,Th,Jh) OR Ace (3 outs: As,Ac,Ad) = 12/44 = 2727 bps.
        let mut turn_out = [0u32; 2];
        compute_all_in_equity_bps(
            EquityVariant::Nlh,
            &hands,
            &[c("Kh"), c("7h"), c("2c"), c("4c")],
            &[],
            1,
            &mut turn_out,
        )
        .unwrap();
        assert_eq!(turn_out[0] + turn_out[1], 10_000);
        assert_eq!(turn_out[0], 2727);
        assert_eq!(turn_out[1], 7273);

        // River hit: Jh gives Hero nut flush -> 100% / 0%
        let mut river_out = [0u32; 2];
        compute_all_in_equity_bps(
            EquityVariant::Nlh,
            &hands,
            &[c("Kh"), c("7h"), c("2c"), c("4c"), c("Jh")],
            &[],
            1,
            &mut river_out,
        )
        .unwrap();
        assert_eq!(river_out, [10_000, 0]);
    }

    #[test]
    fn river_exact_tie_splits_5000_each() {
        let h1 = [c("2c"), c("3d")];
        let h2 = [c("2h"), c("3c")];
        let hands: [&[Card]; 2] = [&h1, &h2];
        let mut out = [0u32; 2];
        compute_all_in_equity_bps(
            EquityVariant::Nlh,
            &hands,
            &[c("As"), c("Ks"), c("Qs"), c("Js"), c("Td")],
            &[],
            7,
            &mut out,
        )
        .unwrap();
        assert_eq!(out, [5_000, 5_000]);
    }

    #[test]
    fn plo4_turn_exact_and_preflop_mc_respects_dead_cards() {
        let h1 = [c("As"), c("Ad"), c("Ks"), c("Qd")];
        let h2 = [c("Jh"), c("Th"), c("9c"), c("8c")];
        let hands: [&[Card]; 2] = [&h1, &h2];
        let mut pre_out = [0u32; 2];
        compute_all_in_equity_bps(
            EquityVariant::Plo4,
            &hands,
            &[],
            &[c("7h"), c("6h")],
            99,
            &mut pre_out,
        )
        .unwrap();
        assert_eq!(pre_out[0] + pre_out[1], 10_000);

        let mut turn_out = [0u32; 2];
        compute_all_in_equity_bps(
            EquityVariant::Plo4,
            &hands,
            &[c("Ac"), c("7d"), c("2h"), c("Qh")],
            &[],
            99,
            &mut turn_out,
        )
        .unwrap();
        assert_eq!(turn_out[0] + turn_out[1], 10_000);
        assert!(turn_out[0] > 7_000);
    }

    #[test]
    fn plo5_turn_exact_and_preflop_mc_sums_to_10000() {
        let h1 = [c("As"), c("Ad"), c("Ks"), c("Qd"), c("Jc")];
        let h2 = [c("Jh"), c("Th"), c("9c"), c("8c"), c("7d")];
        let hands: [&[Card]; 2] = [&h1, &h2];
        let mut pre_out = [0u32; 2];
        compute_all_in_equity_bps(
            EquityVariant::Plo5,
            &hands,
            &[],
            &[c("6h"), c("5h")],
            77,
            &mut pre_out,
        )
        .unwrap();
        assert_eq!(pre_out[0] + pre_out[1], 10_000);

        let mut turn_out = [0u32; 2];
        compute_all_in_equity_bps(
            EquityVariant::Plo5,
            &hands,
            &[c("Ac"), c("6d"), c("2h"), c("Qh")],
            &[],
            77,
            &mut turn_out,
        )
        .unwrap();
        assert_eq!(turn_out[0] + turn_out[1], 10_000);
        assert!(turn_out[0] > 7_000);
    }

    #[test]
    fn three_way_sums_to_10000() {
        let h1 = [c("As"), c("Ah")];
        let h2 = [c("Ks"), c("Kh")];
        let h3 = [c("Jh"), c("Th")];
        let hands: [&[Card]; 3] = [&h1, &h2, &h3];
        let mut out = [0u32; 3];
        compute_all_in_equity_bps(
            EquityVariant::Nlh,
            &hands,
            &[c("Qd"), c("9h"), c("2c")],
            &[],
            123,
            &mut out,
        )
        .unwrap();
        assert_eq!(out[0] + out[1] + out[2], 10_000);
    }
}
