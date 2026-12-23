//! Exact-sum virtual prize pool payout and knockout bounty/PKO calculators.

use crate::types::{BountyMode, BountyResolution, PayoutScheme};

/// Compute exact chip prizes for each paid finish position from `prize_pool`.
///
/// Guarantees:
/// - `payouts.iter().sum::<u64>() == prize_pool` whenever `prize_pool > 0 && total_entries > 0`.
/// - Any integer rounding remainder is awarded to 1st place (`payouts[0]`).
/// - Paid place count is clamped to `total_entries`.
pub fn compute_payouts(prize_pool: u64, total_entries: usize, scheme: &PayoutScheme) -> Vec<u64> {
    if prize_pool == 0 || total_entries == 0 {
        return Vec::new();
    }
    if total_entries == 1 {
        return vec![prize_pool];
    }

    let weights_bps: Vec<u32> = match scheme {
        PayoutScheme::WinnerTakeAll => vec![10_000],
        PayoutScheme::Top2 => truncated_weights(&[6_500, 3_500], total_entries),
        PayoutScheme::Top3 => truncated_weights(&[5_000, 3_000, 2_000], total_entries),
        PayoutScheme::Top15Pct => {
            let paid = total_entries.saturating_mul(15).div_ceil(100).clamp(1, total_entries);
            standard_curve_weights(paid)
        }
        PayoutScheme::Top20Pct => {
            let paid = total_entries.saturating_mul(20).div_ceil(100).clamp(1, total_entries);
            standard_curve_weights(paid)
        }
        PayoutScheme::Custom(bps) => {
            if bps.is_empty() {
                vec![10_000]
            } else {
                bps.iter()
                    .take(total_entries)
                    .map(|&w| u32::from(w))
                    .collect()
            }
        }
    };

    let total_weight: u128 = weights_bps.iter().map(|&w| u128::from(w)).sum();
    if total_weight == 0 {
        return vec![prize_pool];
    }

    let pool_128 = u128::from(prize_pool);
    let mut payouts = Vec::with_capacity(weights_bps.len());
    let mut distributed = 0u64;
    for w in weights_bps {
        let share = (pool_128 * u128::from(w) / total_weight) as u64;
        distributed = distributed.saturating_add(share);
        payouts.push(share);
    }

    // Conservation: award any integer rounding remainder to 1st place.
    let remainder = prize_pool.saturating_sub(distributed);
    if let Some(first) = payouts.first_mut() {
        *first = first.saturating_add(remainder);
    }

    payouts
}

fn truncated_weights(base: &[u32], total_entries: usize) -> Vec<u32> {
    let take = base.len().min(total_entries);
    if take == 0 {
        vec![10_000]
    } else {
        base[..take].to_vec()
    }
}

/// Generates smooth monotonically non-increasing payout weights for `paid` finish places.
fn standard_curve_weights(paid: usize) -> Vec<u32> {
    match paid {
        0 | 1 => vec![10_000],
        2 => vec![6_500, 3_500],
        3 => vec![5_000, 3_000, 2_000],
        4 => vec![4_000, 2_700, 1_900, 1_400],
        5 => vec![3_600, 2_400, 1_700, 1_300, 1_000],
        6 => vec![3_200, 2_200, 1_550, 1_200, 1_000, 850],
        7 => vec![3_000, 2_050, 1_450, 1_125, 925, 775, 675],
        8 => vec![2_850, 1_950, 1_375, 1_075, 875, 725, 625, 525],
        9 => vec![2_700, 1_850, 1_300, 1_025, 825, 700, 600, 525, 475],
        n => {
            // Smooth geometric decay with integer scaling (exponent ratio ~ 0.80 per place).
            let mut weights = Vec::with_capacity(n);
            let mut cur = 100_000u64;
            for _ in 0..n {
                weights.push(cur.max(1) as u32);
                cur = (cur * 80) / 100;
            }
            weights
        }
    }
}

/// Resolve a knockout bounty across `killer_count` eliminators (single killer or split pot).
///
/// Guarantees exact virtual chip conservation:
/// `locked_awards.iter().sum::<u64>() + added_head_bounties.iter().sum::<u64>() == victim_bounty`
/// whenever `mode != BountyMode::None && killer_count > 0`.
pub fn resolve_knockout_bounty(
    mode: BountyMode,
    victim_bounty: u64,
    killer_count: usize,
) -> BountyResolution {
    if mode == BountyMode::None || victim_bounty == 0 || killer_count == 0 {
        return BountyResolution {
            locked_awards: vec![0; killer_count],
            added_head_bounties: vec![0; killer_count],
        };
    }

    match mode {
        BountyMode::None => unreachable!(),
        BountyMode::Fixed => BountyResolution {
            locked_awards: split_exact(victim_bounty, killer_count),
            added_head_bounties: vec![0; killer_count],
        },
        BountyMode::Progressive => {
            // Standard PKO: 50% immediate locked award (receives odd 1-chip remainder), 50% added to killer head bounty.
            let head_total = victim_bounty / 2;
            let locked_total = victim_bounty - head_total;
            BountyResolution {
                locked_awards: split_exact(locked_total, killer_count),
                added_head_bounties: split_exact(head_total, killer_count),
            }
        }
    }
}

fn split_exact(total: u64, count: usize) -> Vec<u64> {
    let k = count as u64;
    let base = total / k;
    let rem = (total % k) as usize;
    (0..count)
        .map(|idx| base + u64::from(idx < rem))
        .collect()
}
