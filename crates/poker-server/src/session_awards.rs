//! Session "Awards Night" recap computation (`GET /v1/tables/{id_or_code}/awards`).
//!
//! Computes up to 4 **Play Chips** superlatives (**No Cash Value**) for live or archived tables
//! strictly from aggregated session ledger rows, public hand summaries, and player VPIP stats —
//! never exposing Club Pool totals or hidden hole cards.

use serde::{Deserialize, Serialize};

/// Canonical public share URL included on awards recaps.
pub const DEFAULT_AWARDS_SHARE_URL: &str = "https://acekicker.app";

/// Minimum hands dealt required before a player qualifies for the `action_magnet` award.
pub const ACTION_MAGNET_MIN_HANDS: u64 = 5;

/// Single Play Chips session award card returned by `GET /v1/tables/{id_or_code}/awards`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionAward {
    /// Stable machine key (`"table_boss"`, `"action_magnet"`, `"ice_cold"`, `"cooler_victim"`).
    pub key: String,
    /// Human-readable award title.
    pub title: String,
    /// Short compliance-safe subtitle describing the award.
    pub subtitle: String,
    /// Winning player's numeric user ID.
    pub winner_user_id: u64,
    /// Winning player's display name.
    pub winner_name: String,
    /// Formatted stat badge label (e.g. `"+1,420 Play Chips"`).
    pub stat_label: String,
}

/// Exact JSON response contract for `GET /v1/tables/{id_or_code}/awards`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableAwardsResponse {
    /// Numeric table identifier.
    pub table_id: u64,
    /// Display name of the table.
    pub table_name: String,
    /// Total hands observed for this table.
    pub total_hands: u64,
    /// Up to 4 computed Play Chips superlatives.
    pub awards: Vec<SessionAward>,
    /// Public share URL for the recap.
    pub share_url: String,
}

/// Aggregated per-player ledger input used for `table_boss` (and fallback `cooler_victim`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AwardLedgerPlayer {
    /// Player user ID.
    pub user_id: u64,
    /// Player display name.
    pub display_name: String,
    /// Cumulative Play Chips net delta for this table.
    pub net_delta: i64,
    /// Total hands played at this table.
    pub hands_played: u32,
}

/// Per-player VPIP input used for `action_magnet`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AwardVpipPlayer {
    /// Player user ID.
    pub user_id: u64,
    /// Player display name.
    pub display_name: String,
    /// Hands dealt sample size.
    pub hands_dealt: u64,
    /// Hands where the player voluntarily put Play Chips in preflop.
    pub vpip_hands: u64,
}

/// Single showdown pot win candidate used for `ice_cold`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AwardShowdownWin {
    /// Winner user ID.
    pub winner_user_id: u64,
    /// Winner display name.
    pub winner_name: String,
    /// Showdown pot size in Play Chips.
    pub pot: u64,
}

/// Candidate for the `cooler_victim` award.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AwardCoolerCandidate {
    /// Player user ID.
    pub user_id: u64,
    /// Player display name.
    pub display_name: String,
    /// All-In EV shortfall (`ev_delta - net_delta`), where `> 0` indicates running below EV.
    pub ev_shortfall: Option<i64>,
    /// Negative net delta swing (`< 0`), used as fallback when All-In EV data is unavailable.
    pub single_hand_net_delta: i64,
}

/// Input bundle passed to [`compute_session_awards`].
#[derive(Debug, Clone, Default)]
pub struct SessionAwardsInput {
    /// Aggregated ledger players for the table.
    pub ledger_players: Vec<AwardLedgerPlayer>,
    /// Player VPIP stats for eligible table participants.
    pub vpip_players: Vec<AwardVpipPlayer>,
    /// Showdown pot wins observed on the table.
    pub showdown_wins: Vec<AwardShowdownWin>,
    /// Cooler/runout swing candidates (EV shortfall or negative swing).
    pub cooler_candidates: Vec<AwardCoolerCandidate>,
}

/// Formats an unsigned integer with ASCII comma thousands separators (e.g. `1420` -> `"1,420"`).
#[must_use]
pub fn format_chips(n: u64) -> String {
    let s = n.to_string();
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (i, &b) in bytes.iter().enumerate() {
        if i > 0 && (bytes.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(b as char);
    }
    out
}

/// Computes up to 4 Play Chips awards for a table session.
///
/// Order: `table_boss`, `action_magnet`, `ice_cold`, `cooler_victim`.
/// Returns an empty `Vec` when no player qualifies for any award.
#[must_use]
pub fn compute_session_awards(input: &SessionAwardsInput) -> Vec<SessionAward> {
    let mut awards = Vec::with_capacity(4);

    // 1. Table Boss — highest net_delta > 0
    if let Some(boss) = input
        .ledger_players
        .iter()
        .filter(|p| p.net_delta > 0)
        .max_by(|a, b| a.net_delta.cmp(&b.net_delta).then_with(|| b.user_id.cmp(&a.user_id)))
    {
        awards.push(SessionAward {
            key: "table_boss".to_owned(),
            title: "Table Boss".to_owned(),
            subtitle: "Biggest Play Chips gain".to_owned(),
            winner_user_id: boss.user_id,
            winner_name: boss.display_name.clone(),
            stat_label: format!("+{} Play Chips", format_chips(boss.net_delta as u64)),
        });
    }

    // 2. Action Magnet — highest VPIP% among players with >= 5 hands
    if let Some((magnet, vpip_pct)) = input
        .vpip_players
        .iter()
        .filter(|p| p.hands_dealt >= ACTION_MAGNET_MIN_HANDS)
        .map(|p| {
            let pct = ((p.vpip_hands.saturating_mul(100)) as f64 / p.hands_dealt as f64)
                .round()
                .clamp(0.0, 100.0) as u64;
            let basis = p.vpip_hands.saturating_mul(10_000) / p.hands_dealt;
            (p, pct, basis)
        })
        .max_by(|a, b| {
            a.2.cmp(&b.2)
                .then_with(|| a.0.hands_dealt.cmp(&b.0.hands_dealt))
                .then_with(|| b.0.user_id.cmp(&a.0.user_id))
        })
        .map(|(p, pct, _)| (p, pct))
    {
        awards.push(SessionAward {
            key: "action_magnet".to_owned(),
            title: "Action Magnet".to_owned(),
            subtitle: "Highest VPIP at the table".to_owned(),
            winner_user_id: magnet.user_id,
            winner_name: magnet.display_name.clone(),
            stat_label: format!("{vpip_pct}% VPIP \u{00b7} {} hands", magnet.hands_dealt),
        });
    }

    // 3. Ice Cold — largest single showdown pot won
    if let Some(cold) = input
        .showdown_wins
        .iter()
        .filter(|w| w.pot > 0)
        .max_by(|a, b| {
            a.pot
                .cmp(&b.pot)
                .then_with(|| b.winner_user_id.cmp(&a.winner_user_id))
        })
    {
        awards.push(SessionAward {
            key: "ice_cold".to_owned(),
            title: "Ice Cold".to_owned(),
            subtitle: "Biggest showdown pot won".to_owned(),
            winner_user_id: cold.winner_user_id,
            winner_name: cold.winner_name.clone(),
            stat_label: format!("Won {} pot", format_chips(cold.pot)),
        });
    }

    // 4. Cooler Victim — largest All-In EV shortfall (> 0), or biggest negative swing (< 0)
    let ev_victim = input
        .cooler_candidates
        .iter()
        .filter_map(|c| c.ev_shortfall.filter(|&s| s > 0).map(|s| (c, s)))
        .max_by(|a, b| a.1.cmp(&b.1).then_with(|| b.0.user_id.cmp(&a.0.user_id)));

    if let Some((victim, shortfall)) = ev_victim {
        awards.push(SessionAward {
            key: "cooler_victim".to_owned(),
            title: "Cooler Victim".to_owned(),
            subtitle: "Toughest runout swing".to_owned(),
            winner_user_id: victim.user_id,
            winner_name: victim.display_name.clone(),
            stat_label: format!("{} below EV", format_chips(shortfall as u64)),
        });
    } else if let Some(victim) = input
        .cooler_candidates
        .iter()
        .filter(|c| c.single_hand_net_delta < 0)
        .min_by(|a, b| {
            a.single_hand_net_delta
                .cmp(&b.single_hand_net_delta)
                .then_with(|| a.user_id.cmp(&b.user_id))
        })
    {
        let abs_swing = victim.single_hand_net_delta.unsigned_abs();
        awards.push(SessionAward {
            key: "cooler_victim".to_owned(),
            title: "Cooler Victim".to_owned(),
            subtitle: "Toughest runout swing".to_owned(),
            winner_user_id: victim.user_id,
            winner_name: victim.display_name.clone(),
            stat_label: format!("-{} swing", format_chips(abs_swing)),
        });
    }

    awards
}

#[cfg(test)]
mod tests {
    use super::*;

    const FORBIDDEN_TERMS: &[&str] = &[
        "rake",
        "real money",
        "cashout",
        "payout",
        "settlement",
        "withdraw",
        "deposit",
        "agent",
        "union",
    ];

    fn assert_compliant(awards: &[SessionAward]) {
        for a in awards {
            for field in [&a.title, &a.subtitle, &a.stat_label] {
                let lower = field.to_ascii_lowercase();
                for term in FORBIDDEN_TERMS {
                    assert!(
                        !lower.contains(term),
                        "forbidden term '{term}' found in award copy: {field:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn empty_input_returns_no_awards() {
        let awards = compute_session_awards(&SessionAwardsInput::default());
        assert!(awards.is_empty());
    }

    #[test]
    fn small_samples_and_non_positive_deltas_skipped() {
        let input = SessionAwardsInput {
            ledger_players: vec![AwardLedgerPlayer {
                user_id: 1,
                display_name: "Alex".to_owned(),
                net_delta: 0,
                hands_played: 3,
            }],
            vpip_players: vec![AwardVpipPlayer {
                user_id: 1,
                display_name: "Alex".to_owned(),
                hands_dealt: 4,
                vpip_hands: 4,
            }],
            showdown_wins: vec![AwardShowdownWin {
                winner_user_id: 1,
                winner_name: "Alex".to_owned(),
                pot: 0,
            }],
            cooler_candidates: vec![AwardCoolerCandidate {
                user_id: 1,
                display_name: "Alex".to_owned(),
                ev_shortfall: Some(0),
                single_hand_net_delta: 50,
            }],
        };
        let awards = compute_session_awards(&input);
        assert!(awards.is_empty());
    }

    #[test]
    fn computes_all_four_awards_with_ev_shortfall() {
        let input = SessionAwardsInput {
            ledger_players: vec![
                AwardLedgerPlayer {
                    user_id: 7,
                    display_name: "Alex".to_owned(),
                    net_delta: 1420,
                    hands_played: 25,
                },
                AwardLedgerPlayer {
                    user_id: 9,
                    display_name: "Sam".to_owned(),
                    net_delta: -600,
                    hands_played: 25,
                },
            ],
            vpip_players: vec![
                AwardVpipPlayer {
                    user_id: 7,
                    display_name: "Alex".to_owned(),
                    hands_dealt: 20,
                    vpip_hands: 6,
                },
                AwardVpipPlayer {
                    user_id: 9,
                    display_name: "Sam".to_owned(),
                    hands_dealt: 10,
                    vpip_hands: 7,
                },
                // Too few hands (< 5), must be ignored even at 100% VPIP.
                AwardVpipPlayer {
                    user_id: 11,
                    display_name: "Tiny".to_owned(),
                    hands_dealt: 4,
                    vpip_hands: 4,
                },
            ],
            showdown_wins: vec![
                AwardShowdownWin {
                    winner_user_id: 7,
                    winner_name: "Alex".to_owned(),
                    pot: 850,
                },
                AwardShowdownWin {
                    winner_user_id: 9,
                    winner_name: "Sam".to_owned(),
                    pot: 2150,
                },
            ],
            cooler_candidates: vec![
                AwardCoolerCandidate {
                    user_id: 9,
                    display_name: "Sam".to_owned(),
                    ev_shortfall: Some(980),
                    single_hand_net_delta: -1200,
                },
                AwardCoolerCandidate {
                    user_id: 12,
                    display_name: "Lee".to_owned(),
                    ev_shortfall: None,
                    single_hand_net_delta: -5000,
                },
            ],
        };

        let awards = compute_session_awards(&input);
        assert_eq!(awards.len(), 4);
        assert_compliant(&awards);

        assert_eq!(awards[0].key, "table_boss");
        assert_eq!(awards[0].title, "Table Boss");
        assert_eq!(awards[0].subtitle, "Biggest Play Chips gain");
        assert_eq!(awards[0].winner_user_id, 7);
        assert_eq!(awards[0].winner_name, "Alex");
        assert_eq!(awards[0].stat_label, "+1,420 Play Chips");

        assert_eq!(awards[1].key, "action_magnet");
        assert_eq!(awards[1].title, "Action Magnet");
        assert_eq!(awards[1].subtitle, "Highest VPIP at the table");
        assert_eq!(awards[1].winner_user_id, 9);
        assert_eq!(awards[1].stat_label, "70% VPIP \u{00b7} 10 hands");

        assert_eq!(awards[2].key, "ice_cold");
        assert_eq!(awards[2].title, "Ice Cold");
        assert_eq!(awards[2].subtitle, "Biggest showdown pot won");
        assert_eq!(awards[2].winner_user_id, 9);
        assert_eq!(awards[2].stat_label, "Won 2,150 pot");

        assert_eq!(awards[3].key, "cooler_victim");
        assert_eq!(awards[3].title, "Cooler Victim");
        assert_eq!(awards[3].subtitle, "Toughest runout swing");
        assert_eq!(awards[3].winner_user_id, 9);
        assert_eq!(awards[3].stat_label, "980 below EV");
    }

    #[test]
    fn cooler_victim_falls_back_to_negative_swing_when_no_ev() {
        let input = SessionAwardsInput {
            cooler_candidates: vec![
                AwardCoolerCandidate {
                    user_id: 3,
                    display_name: "Mia".to_owned(),
                    ev_shortfall: None,
                    single_hand_net_delta: -450,
                },
                AwardCoolerCandidate {
                    user_id: 4,
                    display_name: "Ben".to_owned(),
                    ev_shortfall: None,
                    single_hand_net_delta: -1250,
                },
            ],
            ..Default::default()
        };

        let awards = compute_session_awards(&input);
        assert_eq!(awards.len(), 1);
        assert_compliant(&awards);
        assert_eq!(awards[0].key, "cooler_victim");
        assert_eq!(awards[0].winner_user_id, 4);
        assert_eq!(awards[0].stat_label, "-1,250 swing");
    }

    #[test]
    fn format_chips_adds_commas() {
        assert_eq!(format_chips(0), "0");
        assert_eq!(format_chips(999), "999");
        assert_eq!(format_chips(1_000), "1,000");
        assert_eq!(format_chips(1_420), "1,420");
        assert_eq!(format_chips(1_234_567), "1,234,567");
    }
}
