//! Built-in tournament blind and break schedule preset generator.

use crate::types::{BlindLevel, BlindSpeed};

/// Standard 5-minute break duration in seconds.
pub const DEFAULT_BREAK_DURATION_SECS: u64 = 300;

/// Classic tournament BB multiplier progression relative to the starting level BB.
const BB_MULTIPLIERS: &[(u64, u64)] = &[
    // (numerator, denominator) -> BB = base_bb * num / den
    (1, 1),
    (3, 2),
    (2, 1),
    (3, 1),
    (4, 1),
    (5, 1),
    (6, 1),
    (8, 1),
    (10, 1),
    (12, 1),
    (16, 1),
    (20, 1),
    (25, 1),
    (30, 1),
    (40, 1),
    (50, 1),
    (60, 1),
    (80, 1),
    (100, 1),
    (120, 1),
];

/// Generates a realistic escalating Big Blind Ante (BBA) blind schedule with periodic
/// 5-minute breaks tailored to `speed` and `starting_stack`.
pub fn generate_blind_schedule(speed: BlindSpeed, starting_stack: u64) -> Vec<BlindLevel> {
    let (level_duration_secs, break_every_n_levels, target_starting_bbs): (u64, u32, u64) =
        match speed {
            BlindSpeed::Deepstack => (900, 4, 200),
            BlindSpeed::Regular | BlindSpeed::Custom => (600, 6, 100),
            BlindSpeed::Turbo => (300, 8, 50),
            BlindSpeed::Hyper => (180, 10, 25),
        };

    let stack = starting_stack.max(50);
    let raw_base_bb = (stack / target_starting_bbs).max(2);
    let base_bb = round_nice_bb(raw_base_bb);

    let mut levels = Vec::with_capacity(BB_MULTIPLIERS.len() + 5);
    let mut prev_bb = 0u64;

    for (idx, &(num, den)) in BB_MULTIPLIERS.iter().enumerate() {
        let level_num = (idx as u32) + 1;
        let scaled = base_bb.saturating_mul(num) / den;
        let mut bb = round_nice_bb(scaled.max(2));
        if bb <= prev_bb {
            bb = prev_bb.saturating_add(prev_bb.max(2) / 2);
            if bb <= prev_bb {
                bb = prev_bb.saturating_add(1);
            }
        }
        prev_bb = bb;
        let sb = (bb / 2).max(1).min(bb);
        let (ante, big_blind_ante) = if level_num >= 3 { (bb, true) } else { (0, false) };

        levels.push(BlindLevel {
            level: level_num,
            small_blind: sb,
            big_blind: bb,
            ante,
            big_blind_ante,
            duration_secs: level_duration_secs,
            is_break: false,
        });

        if level_num.is_multiple_of(break_every_n_levels) && idx + 1 < BB_MULTIPLIERS.len() {
            levels.push(BlindLevel {
                level: level_num,
                small_blind: 0,
                big_blind: 0,
                ante: 0,
                big_blind_ante: false,
                duration_secs: DEFAULT_BREAK_DURATION_SECS,
                is_break: true,
            });
        }
    }

    levels
}

/// Rounds a positive chip value to a clean poker chip denomination (`1, 2, 2.5, 4, 5, 6, 8` × `10^k`).
fn round_nice_bb(val: u64) -> u64 {
    if val <= 20 {
        return val.max(2) & !1; // Keep even >= 2 so SB = BB / 2 is exact.
    }
    if val <= 25 {
        return 20;
    }
    if val <= 50 {
        return if val < 40 { 30 } else { 50 };
    }
    let mut mag = 10u64;
    while val >= mag.saturating_mul(10) {
        mag = mag.saturating_mul(10);
    }
    let steps = [10u64, 12, 15, 20, 25, 30, 40, 50, 60, 80, 100];
    let unit = (mag / 10).max(1);
    let mut best = unit * 10;
    for s in steps {
        let cand = unit.saturating_mul(s);
        if cand <= val {
            best = cand;
        } else {
            break;
        }
    }
    best.max(2)
}
