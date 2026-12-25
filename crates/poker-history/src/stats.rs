//! Pure, deterministic Player & Opponent Stats extractor and plain-English tendency engine.
//!
//! All metrics reflect historical **Play Chips** outcomes (`Virtual Chip Win Rate`, `BB/100`,
//! **No Cash Value**). Hidden hole cards and post-hand `RabbitHuntPeek` cards are strictly
//! excluded from showdown samples and river bluff metrics.

use std::collections::{HashMap, HashSet};

use poker_core::{
    BetAction, Card, CompletedHandRecord, HandCategory, StraddleKind, Street, TimelineEventKind,
    Variant,
};
use serde::{Deserialize, Serialize};

/// Accumulated per-player action, showdown, bet-sizing, and `BB/100` counters (`Play Chips`,
/// **No Cash Value**).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlayerStatCounters {
    /// Total hands dealt to the player.
    pub hands_dealt: u64,
    /// Hands where the player voluntarily put Play Chips in the pot preflop.
    pub vpip_cnt: u64,
    /// Hands where the player raised preflop.
    pub pfr_cnt: u64,
    /// Preflop 3-bets made.
    pub threebet_cnt: u64,
    /// Preflop opportunities to 3-bet an open raise.
    pub threebet_opp: u64,
    /// Folds when facing a preflop 3-bet as the original raiser.
    pub fold_to_3bet_cnt: u64,
    /// Opportunities facing a preflop 3-bet as the original raiser.
    pub fold_to_3bet_opp: u64,
    /// Preflop 4-bets made.
    pub fourbet_cnt: u64,
    /// Preflop opportunities to 4-bet facing a 3-bet.
    pub fourbet_opp: u64,
    /// Preflop open/over-limps made.
    pub limp_cnt: u64,
    /// Preflop opportunities to limp in an unraised pot (excluding BB option).
    pub limp_opp: u64,
    /// Hands where the player limped preflop and later folded preflop facing a raise.
    pub limp_fold_cnt: u64,
    /// Attempt-to-steal raises from CO, BTN, or SB in an unopened pot.
    pub ats_cnt: u64,
    /// Opportunities to attempt a steal from CO, BTN, or SB in an unopened pot.
    pub ats_opp: u64,
    /// Folds from the BB facing a late-position steal open.
    pub fold_bb_vs_steal_cnt: u64,
    /// Opportunities in the BB facing a late-position steal open.
    pub fold_bb_vs_steal_opp: u64,
    /// Preflop squeeze raises (3-betting an open plus at least one caller).
    pub squeeze_cnt: u64,
    /// Opportunities to squeeze preflop.
    pub squeeze_opp: u64,
    /// Straddles posted preflop.
    pub straddle_cnt: u64,
    /// Hands where the player saw the flop without folding preflop.
    pub saw_flop_cnt: u64,
    /// Flop continuation bets made as the preflop aggressor.
    pub cbet_flop_cnt: u64,
    /// Opportunities to continuation bet the flop as the preflop aggressor.
    pub cbet_flop_opp: u64,
    /// Folds facing a flop continuation bet.
    pub fold_cbet_flop_cnt: u64,
    /// Opportunities facing a flop continuation bet.
    pub fold_cbet_flop_opp: u64,
    /// Flop check-raises made after checking earlier on the flop.
    pub xr_flop_cnt: u64,
    /// Opportunities to check-raise the flop facing a bet after checking.
    pub xr_flop_opp: u64,
    /// Turn double-barrel bets made after c-betting the flop.
    pub turn_barrel_cnt: u64,
    /// Opportunities to barrel the turn after c-betting the flop.
    pub turn_barrel_opp: u64,
    /// Folds facing a turn barrel.
    pub fold_turn_barrel_cnt: u64,
    /// Opportunities facing a turn barrel.
    pub fold_turn_barrel_opp: u64,
    /// River bets made when first to wager on the river.
    pub river_bet_cnt: u64,
    /// Opportunities to bet the river into an unchecked/unbet pot.
    pub river_bet_opp: u64,
    /// Folds facing a river bet or raise.
    pub fold_river_bet_cnt: u64,
    /// Opportunities facing a river bet or raise.
    pub fold_river_bet_opp: u64,
    /// Flop donk bets made out of position before the preflop aggressor acted.
    pub donk_flop_cnt: u64,
    /// Opportunities to donk bet the flop before the preflop aggressor acted.
    pub donk_flop_opp: u64,
    /// Total postflop bets and raises.
    pub postflop_bets_raises: u64,
    /// Total postflop calls.
    pub postflop_calls: u64,
    /// Total postflop folds.
    pub postflop_folds: u64,
    /// Hands reaching showdown after seeing the flop.
    pub wtsd_cnt: u64,
    /// Hands won at showdown after seeing the flop.
    pub wsd_cnt: u64,
    /// Hands won after seeing the flop (showdown or non-showdown).
    pub wwsf_cnt: u64,
    /// Revealed river-aggressor showdowns classified as bluffs / missed draws.
    pub river_showdown_bluffs: u64,
    /// Total revealed river-aggressor showdowns observed.
    pub river_showdown_total: u64,
    /// Postflop bets/raises sized `<= 40%` of the pot.
    pub bet_size_small_cnt: u64,
    /// Postflop bets/raises sized `41..=75%` of the pot.
    pub bet_size_med_cnt: u64,
    /// Postflop bets/raises sized `76..=100%` of the pot.
    pub bet_size_large_cnt: u64,
    /// Postflop bets/raises sized `> 100%` of the pot.
    pub bet_size_overbet_cnt: u64,
    /// Times Run It Twice was offered to the player.
    pub rit_offered_cnt: u64,
    /// Times Run It Twice was mutually accepted involving the player.
    pub rit_accepted_cnt: u64,
    /// Cumulative net Play Chips won expressed in `BB * 100`.
    pub total_bb_won_x100: i64,
    /// Cumulative net Play Chips won in hands reaching showdown (`BB * 100`).
    pub showdown_bb_won_x100: i64,
    /// Cumulative net Play Chips won in hands ending without showdown (`BB * 100`).
    pub non_showdown_bb_won_x100: i64,
}

impl PlayerStatCounters {
    /// Adds `other`'s counters into `self` using saturating arithmetic.
    pub fn merge_from(&mut self, other: &Self) {
        self.hands_dealt = self.hands_dealt.saturating_add(other.hands_dealt);
        self.vpip_cnt = self.vpip_cnt.saturating_add(other.vpip_cnt);
        self.pfr_cnt = self.pfr_cnt.saturating_add(other.pfr_cnt);
        self.threebet_cnt = self.threebet_cnt.saturating_add(other.threebet_cnt);
        self.threebet_opp = self.threebet_opp.saturating_add(other.threebet_opp);
        self.fold_to_3bet_cnt = self.fold_to_3bet_cnt.saturating_add(other.fold_to_3bet_cnt);
        self.fold_to_3bet_opp = self.fold_to_3bet_opp.saturating_add(other.fold_to_3bet_opp);
        self.fourbet_cnt = self.fourbet_cnt.saturating_add(other.fourbet_cnt);
        self.fourbet_opp = self.fourbet_opp.saturating_add(other.fourbet_opp);
        self.limp_cnt = self.limp_cnt.saturating_add(other.limp_cnt);
        self.limp_opp = self.limp_opp.saturating_add(other.limp_opp);
        self.limp_fold_cnt = self.limp_fold_cnt.saturating_add(other.limp_fold_cnt);
        self.ats_cnt = self.ats_cnt.saturating_add(other.ats_cnt);
        self.ats_opp = self.ats_opp.saturating_add(other.ats_opp);
        self.fold_bb_vs_steal_cnt = self
            .fold_bb_vs_steal_cnt
            .saturating_add(other.fold_bb_vs_steal_cnt);
        self.fold_bb_vs_steal_opp = self
            .fold_bb_vs_steal_opp
            .saturating_add(other.fold_bb_vs_steal_opp);
        self.squeeze_cnt = self.squeeze_cnt.saturating_add(other.squeeze_cnt);
        self.squeeze_opp = self.squeeze_opp.saturating_add(other.squeeze_opp);
        self.straddle_cnt = self.straddle_cnt.saturating_add(other.straddle_cnt);
        self.saw_flop_cnt = self.saw_flop_cnt.saturating_add(other.saw_flop_cnt);
        self.cbet_flop_cnt = self.cbet_flop_cnt.saturating_add(other.cbet_flop_cnt);
        self.cbet_flop_opp = self.cbet_flop_opp.saturating_add(other.cbet_flop_opp);
        self.fold_cbet_flop_cnt = self
            .fold_cbet_flop_cnt
            .saturating_add(other.fold_cbet_flop_cnt);
        self.fold_cbet_flop_opp = self
            .fold_cbet_flop_opp
            .saturating_add(other.fold_cbet_flop_opp);
        self.xr_flop_cnt = self.xr_flop_cnt.saturating_add(other.xr_flop_cnt);
        self.xr_flop_opp = self.xr_flop_opp.saturating_add(other.xr_flop_opp);
        self.turn_barrel_cnt = self.turn_barrel_cnt.saturating_add(other.turn_barrel_cnt);
        self.turn_barrel_opp = self.turn_barrel_opp.saturating_add(other.turn_barrel_opp);
        self.fold_turn_barrel_cnt = self
            .fold_turn_barrel_cnt
            .saturating_add(other.fold_turn_barrel_cnt);
        self.fold_turn_barrel_opp = self
            .fold_turn_barrel_opp
            .saturating_add(other.fold_turn_barrel_opp);
        self.river_bet_cnt = self.river_bet_cnt.saturating_add(other.river_bet_cnt);
        self.river_bet_opp = self.river_bet_opp.saturating_add(other.river_bet_opp);
        self.fold_river_bet_cnt = self
            .fold_river_bet_cnt
            .saturating_add(other.fold_river_bet_cnt);
        self.fold_river_bet_opp = self
            .fold_river_bet_opp
            .saturating_add(other.fold_river_bet_opp);
        self.donk_flop_cnt = self.donk_flop_cnt.saturating_add(other.donk_flop_cnt);
        self.donk_flop_opp = self.donk_flop_opp.saturating_add(other.donk_flop_opp);
        self.postflop_bets_raises = self
            .postflop_bets_raises
            .saturating_add(other.postflop_bets_raises);
        self.postflop_calls = self.postflop_calls.saturating_add(other.postflop_calls);
        self.postflop_folds = self.postflop_folds.saturating_add(other.postflop_folds);
        self.wtsd_cnt = self.wtsd_cnt.saturating_add(other.wtsd_cnt);
        self.wsd_cnt = self.wsd_cnt.saturating_add(other.wsd_cnt);
        self.wwsf_cnt = self.wwsf_cnt.saturating_add(other.wwsf_cnt);
        self.river_showdown_bluffs = self
            .river_showdown_bluffs
            .saturating_add(other.river_showdown_bluffs);
        self.river_showdown_total = self
            .river_showdown_total
            .saturating_add(other.river_showdown_total);
        self.bet_size_small_cnt = self
            .bet_size_small_cnt
            .saturating_add(other.bet_size_small_cnt);
        self.bet_size_med_cnt = self.bet_size_med_cnt.saturating_add(other.bet_size_med_cnt);
        self.bet_size_large_cnt = self
            .bet_size_large_cnt
            .saturating_add(other.bet_size_large_cnt);
        self.bet_size_overbet_cnt = self
            .bet_size_overbet_cnt
            .saturating_add(other.bet_size_overbet_cnt);
        self.rit_offered_cnt = self.rit_offered_cnt.saturating_add(other.rit_offered_cnt);
        self.rit_accepted_cnt = self.rit_accepted_cnt.saturating_add(other.rit_accepted_cnt);
        self.total_bb_won_x100 = self
            .total_bb_won_x100
            .saturating_add(other.total_bb_won_x100);
        self.showdown_bb_won_x100 = self
            .showdown_bb_won_x100
            .saturating_add(other.showdown_bb_won_x100);
        self.non_showdown_bb_won_x100 = self
            .non_showdown_bb_won_x100
            .saturating_add(other.non_showdown_bb_won_x100);
    }
}

/// Ordered head-to-head (`hero` vs `villain`) historical counters inside a scope.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct H2hStatCounters {
    /// Total hands played together at the same table.
    pub hands_together: u64,
    /// Hero's cumulative net Play Chips across hands shared with villain.
    pub hero_net_chips: i64,
    /// Hero's cumulative net `BB * 100` across hands shared with villain.
    pub hero_net_bb_x100: i64,
    /// Hero's largest positive net Play Chips gain in a shared hand.
    pub biggest_pot_won: i64,
    /// Hero's largest Play Chips loss magnitude (`>= 0`) in a shared hand.
    pub biggest_pot_lost: i64,
    /// Times hero 3-bet against villain's preflop open raise.
    pub hero_3bet_vs_cnt: u64,
    /// Opportunities hero had to 3-bet villain's preflop open raise.
    pub hero_3bet_vs_opp: u64,
    /// Times hero won the pot or forced a fold when c-betting the flop against villain.
    pub hero_cbet_win_cnt: u64,
    /// Times hero c-bet the flop while villain remained in the hand facing it.
    pub hero_cbet_opp: u64,
    /// Revealed river-aggressor showdowns by villain classified as bluffs / missed draws.
    pub villain_showdown_bluffs: u64,
    /// Total revealed river-aggressor showdowns by villain observed.
    pub villain_showdown_total: u64,
}

impl H2hStatCounters {
    /// Merges `other` into `self` using saturating sums and max pot magnitudes.
    pub fn merge_from(&mut self, other: &Self) {
        self.hands_together = self.hands_together.saturating_add(other.hands_together);
        self.hero_net_chips = self.hero_net_chips.saturating_add(other.hero_net_chips);
        self.hero_net_bb_x100 = self.hero_net_bb_x100.saturating_add(other.hero_net_bb_x100);
        self.biggest_pot_won = self.biggest_pot_won.max(other.biggest_pot_won);
        self.biggest_pot_lost = self.biggest_pot_lost.max(other.biggest_pot_lost);
        self.hero_3bet_vs_cnt = self.hero_3bet_vs_cnt.saturating_add(other.hero_3bet_vs_cnt);
        self.hero_3bet_vs_opp = self.hero_3bet_vs_opp.saturating_add(other.hero_3bet_vs_opp);
        self.hero_cbet_win_cnt = self
            .hero_cbet_win_cnt
            .saturating_add(other.hero_cbet_win_cnt);
        self.hero_cbet_opp = self.hero_cbet_opp.saturating_add(other.hero_cbet_opp);
        self.villain_showdown_bluffs = self
            .villain_showdown_bluffs
            .saturating_add(other.villain_showdown_bluffs);
        self.villain_showdown_total = self
            .villain_showdown_total
            .saturating_add(other.villain_showdown_total);
    }
}

/// Publicly revealed showdown hand sample stored for scouting (never includes hidden cards or
/// `RabbitHuntPeek` cards).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShowdownSampleRecord {
    /// Global hand identifier.
    pub hand_id: u64,
    /// Table identifier.
    pub table_id: u64,
    /// Optional club identifier (`None` for non-club hands).
    pub club_id: Option<u64>,
    /// Player whose cards were revealed at showdown.
    pub user_id: u64,
    /// Variant string (`"Nlh"`, `"Plo4"`, `"Plo5"`, or `"Roe"`).
    pub variant: String,
    /// Revealed hole cards only (formatted like `"As"`, `"Kh"`).
    pub hole_cards: Vec<String>,
    /// Dealt primary community board cards (`board_a` only).
    pub board_cards: Vec<String>,
    /// Human-readable evaluated hand category (e.g. `"Two Pair"`).
    pub hand_category: String,
    /// Player's net Play Chips delta in this hand.
    pub net_delta: i64,
    /// Total pot awarded in Play Chips.
    pub pot_size: u64,
    /// Hand completion timestamp in milliseconds.
    pub timestamp_ms: u64,
}

/// Single counter delta targeting one `(scope, user, variant, format, position, stack)` bucket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlayerBucketDelta {
    /// Scope kind (`"global_self"` or `"club"`; extensible without schema migrations).
    pub scope_kind: String,
    /// Scope identifier (`0` for `"global_self"`, `club_id` for `"club"`).
    pub scope_id: i64,
    /// Player user ID.
    pub user_id: u64,
    /// Variant string (`"Nlh"`, `"Plo4"`, `"Plo5"`, or `"Roe"`).
    pub variant: String,
    /// Game format (`"cash"` or `"tournament"`).
    pub format: String,
    /// Position bucket (`"all"`, `"ep"`, `"mp"`, `"co"`, `"btn"`, `"sb"`, `"bb"`).
    pub position_bucket: String,
    /// Effective starting stack bucket (`"all"`, `"lt15"`, `"b15_30"`, `"b30_60"`, `"b60_100"`, `"gt100"`).
    pub stack_bucket: String,
    /// Incremental counter delta for this hand.
    pub counters: PlayerStatCounters,
}

/// Single ordered head-to-head delta emitted for a `(hero, villain)` pair within a club scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct H2hPairDelta {
    /// Scope kind (`"club"`; extensible without schema migrations).
    pub scope_kind: String,
    /// Scope identifier (`club_id`).
    pub scope_id: i64,
    /// Hero user ID.
    pub hero_user_id: u64,
    /// Villain user ID.
    pub villain_user_id: u64,
    /// Variant string (`"Nlh"`, `"Plo4"`, `"Plo5"`, or `"Roe"`).
    pub variant: String,
    /// Incremental head-to-head counters for this hand.
    pub counters: H2hStatCounters,
}

/// Complete extraction output produced from one [`CompletedHandRecord`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandStatsExtraction {
    /// Hand identifier from the input record.
    pub hand_id: u64,
    /// Table identifier.
    pub table_id: u64,
    /// Optional club identifier.
    pub club_id: Option<u64>,
    /// Variant string (`"Nlh"`, `"Plo4"`, `"Plo5"`, or `"Roe"`).
    pub variant: String,
    /// Format string (`"cash"` or `"tournament"`).
    pub format: String,
    /// Player stat bucket deltas (3 per scope per participant).
    pub player_deltas: Vec<PlayerBucketDelta>,
    /// Club-scoped ordered H2H deltas for every participant pair.
    pub h2h_deltas: Vec<H2hPairDelta>,
    /// Publicly revealed showdown samples only.
    pub showdown_samples: Vec<ShowdownSampleRecord>,
}

/// Reliability tier based on observed hand count.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SampleConfidence {
    /// Fewer than 20 observed hands.
    #[default]
    Low,
    /// Between 20 and 99 observed hands.
    Developing,
    /// 100 or more observed hands.
    Reliable,
}

impl SampleConfidence {
    /// Derives [`SampleConfidence`] using default thresholds (`20` and `100`).
    #[must_use]
    pub const fn from_hands(hands: u64) -> Self {
        Self::from_hands_with_threshold(hands, 100)
    }

    /// Derives [`SampleConfidence`] with a configurable `reliable_threshold`.
    #[must_use]
    pub const fn from_hands_with_threshold(hands: u64, reliable_threshold: u64) -> Self {
        if hands >= reliable_threshold {
            Self::Reliable
        } else if hands >= 20 {
            Self::Developing
        } else {
            Self::Low
        }
    }

    /// Wire string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Developing => "developing",
            Self::Reliable => "reliable",
        }
    }
}

/// Historical playing-style archetype derived solely from past Play Chips tendencies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlayerArchetype {
    /// Very tight and selective preflop.
    Nit,
    /// Tight and passive preflop.
    Rock,
    /// Tight-aggressive regular style.
    Tag,
    /// Loose-aggressive active style.
    Lag,
    /// Enters many pots and calls down frequently.
    CallingStation,
    /// Very loose and highly aggressive across streets.
    Maniac,
    /// Plays cautiously postflop and folds often to flop bets.
    FitOrFold,
    /// Gives up the big blind frequently against late-position opens.
    BlindFolder,
    /// Shows up with missed draws/high-card bluffs when betting the river.
    RiverBluffer,
    /// Well-rounded mix of frequencies without extreme deviations.
    Balanced,
    /// Insufficient hand sample to classify.
    Unknown,
}

impl PlayerArchetype {
    /// Stable snake-case key for API responses.
    #[must_use]
    pub const fn key(self) -> &'static str {
        match self {
            Self::Nit => "nit",
            Self::Rock => "rock",
            Self::Tag => "tag",
            Self::Lag => "lag",
            Self::CallingStation => "calling_station",
            Self::Maniac => "maniac",
            Self::FitOrFold => "fit_or_fold",
            Self::BlindFolder => "blind_folder",
            Self::RiverBluffer => "river_bluffer",
            Self::Balanced => "balanced",
            Self::Unknown => "unknown",
        }
    }

    /// Display label shown in UI badges.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Nit => "Nit",
            Self::Rock => "Rock",
            Self::Tag => "TAG",
            Self::Lag => "LAG",
            Self::CallingStation => "Calling Station",
            Self::Maniac => "Maniac",
            Self::FitOrFold => "Fit or Fold",
            Self::BlindFolder => "Blind Folder",
            Self::RiverBluffer => "River Bluffer",
            Self::Balanced => "Balanced",
            Self::Unknown => "Unknown",
        }
    }

    /// Plain-English summary describing historical tendencies.
    #[must_use]
    pub const fn summary(self) -> &'static str {
        match self {
            Self::Nit => "Plays very few hands and rarely continues without strong holdings.",
            Self::Rock => "Enters tight ranges and tends to call rather than build big pots early.",
            Self::Tag => "Selective preflop with consistent aggression in contested pots.",
            Self::Lag => "Plays a wide range actively and applies pressure on multiple streets.",
            Self::CallingStation => "Calls frequently preflop and postflop, often reaching showdown with marginal hands.",
            Self::Maniac => "Enters nearly half of pots and fires raises relentlessly across streets.",
            Self::FitOrFold => "Continues mainly when connecting with the board and folds readily to flop pressure.",
            Self::BlindFolder => "Frequently surrenders the big blind when facing late-position steals.",
            Self::RiverBluffer => "Historically turns up high-card or weak holdings when firing the river.",
            Self::Balanced => "Shows steady frequencies across preflop selection and postflop continuation.",
            Self::Unknown => "Not enough hands recorded yet to classify historical tendencies.",
        }
    }
}

/// Plain-English historical tendency note surfaced for Pro scouting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExploitTip {
    /// Short headline summarizing the tendency.
    pub title: String,
    /// Concise plain-English explanation grounded in past Play Chips hands.
    pub body: String,
    /// Priority severity (`"high"`, `"medium"`, or `"info"`).
    pub severity: String,
    /// UI accent tone (`"exploit"`, `"caution"`, or `"info"`).
    pub tone: String,
}

/// Plain-English self-leak finding surfaced in a Pro player's personal report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeroLeak {
    /// Short headline naming the historical leak.
    pub title: String,
    /// Concise plain-English suggestion for review.
    pub body: String,
    /// Rough historical Play Chips win-rate impact band (e.g. `"~2–5 BB/100"`).
    pub estimated_impact: String,
}

/// Derived percentages, ratios, and `BB/100` Virtual Chip Win Rate figures computed from
/// [`PlayerStatCounters`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DerivedPlayerMetrics {
    /// Total hands dealt in this sample.
    pub hands_dealt: u64,
    /// Sample reliability bucket.
    pub sample_confidence: SampleConfidence,
    /// Voluntarily Put In Pot percentage (`0..=100`).
    pub vpip: f64,
    /// Preflop Raise percentage (`0..=100`).
    pub pfr: f64,
    /// Went To Showdown percentage of hands seeing the flop.
    pub wtsd: Option<f64>,
    /// Won Money/Chips At Showdown percentage of showdowns.
    pub wsd: Option<f64>,
    /// Won When Saw Flop percentage of flops seen.
    pub wwsf: Option<f64>,
    /// Virtual Chip Win Rate in `BB/100` (`Play Chips`, No Cash Value).
    pub bb_per_100: f64,
    /// Showdown Virtual Chip Win Rate in `BB/100`.
    pub showdown_bb_per_100: f64,
    /// Non-showdown Virtual Chip Win Rate in `BB/100`.
    pub non_showdown_bb_per_100: f64,
    /// Postflop Aggression Factor (`(bets + raises) / calls`).
    pub af: Option<f64>,
    /// Postflop Aggression Frequency (`(bets + raises) / (bets + raises + calls + folds) * 100`).
    pub afq: Option<f64>,
    /// Preflop 3-bet percentage when facing an open raise.
    pub threebet_pct: Option<f64>,
    /// Fold to preflop 3-bet percentage.
    pub fold_to_3bet_pct: Option<f64>,
    /// Preflop 4-bet percentage when facing a 3-bet.
    pub fourbet_pct: Option<f64>,
    /// Preflop limp percentage when facing an unraised pot.
    pub limp_pct: Option<f64>,
    /// Percentage of limps that later folded preflop.
    pub limp_fold_pct: Option<f64>,
    /// Attempt-to-steal percentage from CO/BTN/SB.
    pub ats_pct: Option<f64>,
    /// Fold BB vs steal percentage.
    pub fold_bb_vs_steal_pct: Option<f64>,
    /// Preflop squeeze percentage.
    pub squeeze_pct: Option<f64>,
    /// Straddle frequency as percentage of hands dealt.
    pub straddle_pct: f64,
    /// Percentage of dealt hands that reached the flop.
    pub saw_flop_pct: f64,
    /// Flop c-bet percentage as preflop aggressor.
    pub cbet_flop_pct: Option<f64>,
    /// Fold to flop c-bet percentage.
    pub fold_cbet_flop_pct: Option<f64>,
    /// Flop check-raise percentage.
    pub xr_flop_pct: Option<f64>,
    /// Turn double-barrel percentage after flop c-bet.
    pub turn_barrel_pct: Option<f64>,
    /// Fold to turn barrel percentage.
    pub fold_turn_barrel_pct: Option<f64>,
    /// River bet percentage when offered.
    pub river_bet_pct: Option<f64>,
    /// Fold to river bet/raise percentage.
    pub fold_river_bet_pct: Option<f64>,
    /// Flop donk bet percentage before preflop aggressor acts.
    pub donk_flop_pct: Option<f64>,
    /// Observed river showdown bluff percentage (strictly revealed showdowns only).
    pub river_bluff_pct: Option<f64>,
    /// Run It Twice acceptance percentage when offered.
    pub rit_accept_pct: Option<f64>,
    /// Small postflop bet/raise sizing share (`<= 40%` pot).
    pub bet_size_small_pct: Option<f64>,
    /// Medium postflop bet/raise sizing share (`41..=75%` pot).
    pub bet_size_med_pct: Option<f64>,
    /// Large postflop bet/raise sizing share (`76..=100%` pot).
    pub bet_size_large_pct: Option<f64>,
    /// Overbet postflop sizing share (`> 100%` pot).
    pub bet_size_overbet_pct: Option<f64>,
}

/// Computes rounded percentage, aggression, sizing, and `BB/100` metrics from raw counters.
#[must_use]
pub fn compute_derived_metrics(counters: &PlayerStatCounters) -> DerivedPlayerMetrics {
    let total_sized = counters
        .bet_size_small_cnt
        .saturating_add(counters.bet_size_med_cnt)
        .saturating_add(counters.bet_size_large_cnt)
        .saturating_add(counters.bet_size_overbet_cnt);
    let postflop_total = counters
        .postflop_bets_raises
        .saturating_add(counters.postflop_calls)
        .saturating_add(counters.postflop_folds);

    let af = if counters.postflop_calls > 0 {
        Some(round1(
            counters.postflop_bets_raises as f64 / counters.postflop_calls as f64,
        ))
    } else if counters.postflop_bets_raises > 0 {
        Some(round1(counters.postflop_bets_raises as f64))
    } else {
        None
    };

    DerivedPlayerMetrics {
        hands_dealt: counters.hands_dealt,
        sample_confidence: SampleConfidence::from_hands(counters.hands_dealt),
        vpip: pct_or_zero(counters.vpip_cnt, counters.hands_dealt),
        pfr: pct_or_zero(counters.pfr_cnt, counters.hands_dealt),
        wtsd: opt_pct(counters.wtsd_cnt, counters.saw_flop_cnt),
        wsd: opt_pct(counters.wsd_cnt, counters.wtsd_cnt),
        wwsf: opt_pct(counters.wwsf_cnt, counters.saw_flop_cnt),
        bb_per_100: bb_per_100(counters.total_bb_won_x100, counters.hands_dealt),
        showdown_bb_per_100: bb_per_100(counters.showdown_bb_won_x100, counters.hands_dealt),
        non_showdown_bb_per_100: bb_per_100(counters.non_showdown_bb_won_x100, counters.hands_dealt),
        af,
        afq: opt_pct(counters.postflop_bets_raises, postflop_total),
        threebet_pct: opt_pct(counters.threebet_cnt, counters.threebet_opp),
        fold_to_3bet_pct: opt_pct(counters.fold_to_3bet_cnt, counters.fold_to_3bet_opp),
        fourbet_pct: opt_pct(counters.fourbet_cnt, counters.fourbet_opp),
        limp_pct: opt_pct(counters.limp_cnt, counters.limp_opp),
        limp_fold_pct: opt_pct(counters.limp_fold_cnt, counters.limp_cnt),
        ats_pct: opt_pct(counters.ats_cnt, counters.ats_opp),
        fold_bb_vs_steal_pct: opt_pct(
            counters.fold_bb_vs_steal_cnt,
            counters.fold_bb_vs_steal_opp,
        ),
        squeeze_pct: opt_pct(counters.squeeze_cnt, counters.squeeze_opp),
        straddle_pct: pct_or_zero(counters.straddle_cnt, counters.hands_dealt),
        saw_flop_pct: pct_or_zero(counters.saw_flop_cnt, counters.hands_dealt),
        cbet_flop_pct: opt_pct(counters.cbet_flop_cnt, counters.cbet_flop_opp),
        fold_cbet_flop_pct: opt_pct(counters.fold_cbet_flop_cnt, counters.fold_cbet_flop_opp),
        xr_flop_pct: opt_pct(counters.xr_flop_cnt, counters.xr_flop_opp),
        turn_barrel_pct: opt_pct(counters.turn_barrel_cnt, counters.turn_barrel_opp),
        fold_turn_barrel_pct: opt_pct(
            counters.fold_turn_barrel_cnt,
            counters.fold_turn_barrel_opp,
        ),
        river_bet_pct: opt_pct(counters.river_bet_cnt, counters.river_bet_opp),
        fold_river_bet_pct: opt_pct(counters.fold_river_bet_cnt, counters.fold_river_bet_opp),
        donk_flop_pct: opt_pct(counters.donk_flop_cnt, counters.donk_flop_opp),
        river_bluff_pct: opt_pct(counters.river_showdown_bluffs, counters.river_showdown_total),
        rit_accept_pct: opt_pct(counters.rit_accepted_cnt, counters.rit_offered_cnt),
        bet_size_small_pct: opt_pct(counters.bet_size_small_cnt, total_sized),
        bet_size_med_pct: opt_pct(counters.bet_size_med_cnt, total_sized),
        bet_size_large_pct: opt_pct(counters.bet_size_large_cnt, total_sized),
        bet_size_overbet_pct: opt_pct(counters.bet_size_overbet_cnt, total_sized),
    }
}

/// Classifies a player's historical playing-style archetype once `hands_dealt >= min_hands`.
#[must_use]
pub fn classify_player_archetype(counters: &PlayerStatCounters, min_hands: u64) -> PlayerArchetype {
    if counters.hands_dealt < min_hands.max(1) {
        return PlayerArchetype::Unknown;
    }
    let m = compute_derived_metrics(counters);
    let af = m.af.unwrap_or(1.5);
    let wtsd = m.wtsd.unwrap_or(25.0);
    let gap = m.vpip - m.pfr;

    if counters.river_showdown_total >= 4 && m.river_bluff_pct.unwrap_or(0.0) >= 45.0 {
        return PlayerArchetype::RiverBluffer;
    }
    if m.vpip >= 42.0 && m.pfr >= 30.0 && af >= 2.8 {
        return PlayerArchetype::Maniac;
    }
    if m.vpip >= 38.0 && gap >= 18.0 && wtsd >= 32.0 && af < 1.6 {
        return PlayerArchetype::CallingStation;
    }
    if counters.fold_bb_vs_steal_opp >= 8 && m.fold_bb_vs_steal_pct.unwrap_or(0.0) >= 70.0 {
        return PlayerArchetype::BlindFolder;
    }
    if counters.fold_cbet_flop_opp >= 8 && m.fold_cbet_flop_pct.unwrap_or(0.0) >= 65.0 {
        return PlayerArchetype::FitOrFold;
    }
    if m.vpip <= 16.0 && m.pfr <= 13.0 {
        return PlayerArchetype::Nit;
    }
    if m.vpip <= 20.0 && gap >= 6.0 {
        return PlayerArchetype::Rock;
    }
    if (17.0..=27.0).contains(&m.vpip) && m.pfr >= 13.0 && gap <= 9.0 && af >= 1.5 {
        return PlayerArchetype::Tag;
    }
    if (28.0..=42.0).contains(&m.vpip) && m.pfr >= 20.0 && af >= 1.8 {
        return PlayerArchetype::Lag;
    }
    PlayerArchetype::Balanced
}

/// Generates up to 5 plain-English historical tendency tips from `counters`.
#[must_use]
pub fn generate_exploit_tips(counters: &PlayerStatCounters, min_hands: u64) -> Vec<ExploitTip> {
    if counters.hands_dealt < min_hands.max(1) {
        return Vec::new();
    }
    let m = compute_derived_metrics(counters);
    let mut tips = Vec::new();

    if counters.fold_cbet_flop_opp >= 6 {
        if let Some(pct) = m.fold_cbet_flop_pct {
            if pct >= 60.0 {
                tips.push(ExploitTip {
                    title: "C-bet frequently on dry flops".to_owned(),
                    body: format!(
                        "Historically folds to {pct:.0}% of flop continuation bets ({} opportunities).",
                        counters.fold_cbet_flop_opp
                    ),
                    severity: "high".to_owned(),
                    tone: "exploit".to_owned(),
                });
            } else if pct <= 35.0 {
                tips.push(ExploitTip {
                    title: "Value-bet wider on flops".to_owned(),
                    body: format!(
                        "Historically folds to only {pct:.0}% of flop continuation bets; cut back light bluffs.",
                    ),
                    severity: "high".to_owned(),
                    tone: "caution".to_owned(),
                });
            }
        }
    }

    if counters.fold_bb_vs_steal_opp >= 6 {
        if let Some(pct) = m.fold_bb_vs_steal_pct {
            if pct >= 65.0 {
                tips.push(ExploitTip {
                    title: "Apply late-position steal pressure".to_owned(),
                    body: format!(
                        "Historically folds the big blind {pct:.0}% of the time against CO/BTN/SB opens.",
                    ),
                    severity: "high".to_owned(),
                    tone: "exploit".to_owned(),
                });
            }
        }
    }

    if counters.fold_to_3bet_opp >= 5 {
        if let Some(pct) = m.fold_to_3bet_pct {
            if pct >= 65.0 {
                tips.push(ExploitTip {
                    title: "Widen 3-bet pressure vs opens".to_owned(),
                    body: format!(
                        "Historically folds {pct:.0}% of preflop opens when facing a 3-bet.",
                    ),
                    severity: "high".to_owned(),
                    tone: "exploit".to_owned(),
                });
            } else if pct <= 35.0 {
                tips.push(ExploitTip {
                    title: "Tighten 3-bets for value".to_owned(),
                    body: format!(
                        "Historically continues against {:.0}% of 3-bets; lean toward strong value hands.",
                        100.0 - pct
                    ),
                    severity: "medium".to_owned(),
                    tone: "caution".to_owned(),
                });
            }
        }
    }

    if counters.river_showdown_total >= 3 {
        if let Some(pct) = m.river_bluff_pct {
            if pct >= 40.0 {
                tips.push(ExploitTip {
                    title: "Call down lighter on missed draws".to_owned(),
                    body: format!(
                        "Historically showed missed or high-card holdings in {pct:.0}% of revealed river bets ({} showdowns).",
                        counters.river_showdown_total
                    ),
                    severity: "high".to_owned(),
                    tone: "exploit".to_owned(),
                });
            }
        }
    }

    if let (Some(wtsd), Some(wsd)) = (m.wtsd, m.wsd) {
        if counters.saw_flop_cnt >= 10 && wtsd >= 34.0 && wsd < 45.0 {
            tips.push(ExploitTip {
                title: "Favor thin value over bluffs".to_owned(),
                body: format!(
                    "Goes to showdown {wtsd:.0}% of flops seen while winning only {wsd:.0}% at showdown.",
                ),
                severity: "medium".to_owned(),
                tone: "exploit".to_owned(),
            });
        }
    }

    if counters.limp_opp >= 10 {
        if let Some(pct) = m.limp_pct {
            if pct >= 25.0 {
                tips.push(ExploitTip {
                    title: "Isolate limps in position".to_owned(),
                    body: format!(
                        "Historically limps {pct:.0}% of unraised preflop spots; raising with position isolates capped ranges.",
                    ),
                    severity: "medium".to_owned(),
                    tone: "exploit".to_owned(),
                });
            }
        }
    }

    if counters.limp_cnt >= 5 {
        if let Some(pct) = m.limp_fold_pct {
            if pct >= 55.0 {
                tips.push(ExploitTip {
                    title: "Punish limp-folds preflop".to_owned(),
                    body: format!(
                        "Historically folds {pct:.0}% of preflop limps when facing an isolation raise.",
                    ),
                    severity: "medium".to_owned(),
                    tone: "exploit".to_owned(),
                });
            }
        }
    }

    if counters.fold_turn_barrel_opp >= 5 {
        if let Some(pct) = m.fold_turn_barrel_pct {
            if pct >= 60.0 {
                tips.push(ExploitTip {
                    title: "Pressure capped turn ranges".to_owned(),
                    body: format!(
                        "Historically folds {pct:.0}% of the time facing a turn barrel.",
                    ),
                    severity: "medium".to_owned(),
                    tone: "exploit".to_owned(),
                });
            }
        }
    }

    if counters.cbet_flop_opp >= 6 {
        if let Some(pct) = m.cbet_flop_pct {
            if pct >= 75.0 {
                tips.push(ExploitTip {
                    title: "Contest frequent flop c-bets".to_owned(),
                    body: format!(
                        "Historically continuation bets {pct:.0}% of flops; mixing in calls or check-raises tests weak stabs.",
                    ),
                    severity: "info".to_owned(),
                    tone: "info".to_owned(),
                });
            }
        }
    }

    if m.vpip >= 35.0 && (m.vpip - m.pfr) >= 18.0 {
        tips.push(ExploitTip {
            title: "Build pots in position".to_owned(),
            body: format!(
                "Wide VPIP/PFR gap ({:.0}% / {:.0}%) suggests frequent passive calls with dominated hands.",
                m.vpip, m.pfr
            ),
            severity: "info".to_owned(),
            tone: "exploit".to_owned(),
        });
    }

    tips.sort_by_key(|t| match t.severity.as_str() {
        "high" => 0,
        "medium" => 1,
        _ => 2,
    });
    tips.truncate(5);
    tips
}

/// Detects up to 5 actionable historical self-leaks (with rough `BB/100` impact estimates).
#[must_use]
pub fn detect_hero_leaks(counters: &PlayerStatCounters, min_hands: u64) -> Vec<HeroLeak> {
    if counters.hands_dealt < min_hands.max(1) {
        return Vec::new();
    }
    let m = compute_derived_metrics(counters);
    let mut leaks = Vec::new();

    if counters.fold_bb_vs_steal_opp >= 6 {
        if let Some(pct) = m.fold_bb_vs_steal_pct {
            if pct >= 65.0 {
                leaks.push(HeroLeak {
                    title: "Over-folding the big blind".to_owned(),
                    body: format!(
                        "You folded the BB {pct:.0}% of the time vs late-position steals. Defending suited and connected hands can preserve Play Chips over time."
                    ),
                    estimated_impact: "~2–4 BB/100".to_owned(),
                });
            }
        }
    }

    if counters.fold_cbet_flop_opp >= 6 {
        if let Some(pct) = m.fold_cbet_flop_pct {
            if pct >= 60.0 {
                leaks.push(HeroLeak {
                    title: "Folding too often to flop c-bets".to_owned(),
                    body: format!(
                        "You folded {pct:.0}% facing flop continuation bets. Continuing with backdoor equity and middle pairs helps prevent being pushed off pots."
                    ),
                    estimated_impact: "~2–5 BB/100".to_owned(),
                });
            }
        }
    }

    if m.vpip >= 30.0 && (m.vpip - m.pfr) >= 14.0 {
        leaks.push(HeroLeak {
            title: "Passive preflop entry gap".to_owned(),
            body: format!(
                "Your VPIP ({:.0}%) sits {:.0} points above PFR ({:.0}%). Entering more pots as the raiser instead of calling keeps initiative.",
                m.vpip,
                m.vpip - m.pfr,
                m.pfr
            ),
            estimated_impact: "~3–6 BB/100".to_owned(),
        });
    }

    if let (Some(wtsd), Some(wsd)) = (m.wtsd, m.wsd) {
        if counters.saw_flop_cnt >= 10 && wtsd >= 35.0 && wsd < 46.0 {
            leaks.push(HeroLeak {
                title: "Calling down too wide to showdown".to_owned(),
                body: format!(
                    "You reached showdown on {wtsd:.0}% of flops seen while winning {wsd:.0}% at showdown. Releasing weak bluff-catchers can lift Virtual Chip Win Rate."
                ),
                estimated_impact: "~2–5 BB/100".to_owned(),
            });
        }
    }

    if counters.threebet_opp >= 15 {
        if let Some(pct) = m.threebet_pct {
            if pct < 4.0 {
                leaks.push(HeroLeak {
                    title: "Low preflop 3-bet frequency".to_owned(),
                    body: format!(
                        "You 3-bet only {pct:.1}% of open raises. Mixing in strong suited and broadway hands builds bigger pots with initiative."
                    ),
                    estimated_impact: "~1–3 BB/100".to_owned(),
                });
            }
        }
    }

    if counters.limp_opp >= 10 {
        if let Some(pct) = m.limp_pct {
            if pct >= 20.0 {
                leaks.push(HeroLeak {
                    title: "Frequent preflop open-limping".to_owned(),
                    body: format!(
                        "You limped {pct:.0}% of unraised preflop spots. Raising playable hands or folding weaker ones avoids playing capped multiway pots."
                    ),
                    estimated_impact: "~2–4 BB/100".to_owned(),
                });
            }
        }
    }

    if counters.cbet_flop_opp >= 8 {
        if let Some(pct) = m.cbet_flop_pct {
            if pct < 38.0 {
                leaks.push(HeroLeak {
                    title: "Missed flop c-bet spots".to_owned(),
                    body: format!(
                        "You continuation-bet {pct:.0}% of flops as preflop aggressor. Small bets on favorable boards can win uncontested Play Chips pots."
                    ),
                    estimated_impact: "~1–3 BB/100".to_owned(),
                });
            }
        }
    }

    if counters.fold_to_3bet_opp >= 5 {
        if let Some(pct) = m.fold_to_3bet_pct {
            if pct >= 68.0 {
                leaks.push(HeroLeak {
                    title: "Over-folding to 3-bets".to_owned(),
                    body: format!(
                        "You folded {pct:.0}% facing preflop 3-bets. Tightening early-position opens slightly or defending suited hands in position helps stabilize BB/100."
                    ),
                    estimated_impact: "~2–3 BB/100".to_owned(),
                });
            }
        }
    }

    leaks.truncate(5);
    leaks
}

/// Extracts per-player bucket deltas, club-scoped H2H deltas, and revealed-only showdown samples
/// from a [`CompletedHandRecord`].
///
/// Guarantees:
/// - Never reads unrevealed hole cards (`revealed_mask` bit must be set).
/// - Never includes `RabbitHuntPeek` cards in board cards, showdowns, or bluff metrics.
/// - Emits `("all", "all")`, `(position, "all")`, and `("all", stack)` buckets per scope.
#[must_use]
pub fn extract_hand_stats(record: &CompletedHandRecord, format: &str) -> HandStatsExtraction {
    let variant_str = match record.variant {
        Variant::Nlh => "Nlh",
        Variant::Plo4 => "Plo4",
        Variant::Plo5 => "Plo5",
        Variant::Roe => "Roe",
    };
    let format_str = if format.eq_ignore_ascii_case("tournament") {
        "tournament"
    } else {
        "cash"
    };

    let bb = record.big_blind.max(1);
    let positions = assign_positions(record);
    let stack_buckets: HashMap<u8, &'static str> = record
        .participants
        .iter()
        .map(|p| (p.seat, stack_bucket_for(p.starting_stack, bb)))
        .collect();

    let mut counters_by_seat: HashMap<u8, PlayerStatCounters> = record
        .participants
        .iter()
        .map(|p| {
            let c = PlayerStatCounters {
                hands_dealt: 1,
                ..PlayerStatCounters::default()
            };
            (p.seat, c)
        })
        .collect();

    let mut active_seats: HashSet<u8> = record.participants.iter().map(|p| p.seat).collect();
    let mut folded_seats: HashSet<u8> = HashSet::new();
    let mut saw_flop_seats: HashSet<u8> = if record.is_bomb_pot && !record.board_a.is_empty() {
        active_seats.clone()
    } else {
        HashSet::new()
    };

    let mut street_contrib: HashMap<u8, u64> = HashMap::new();
    let mut current_street = if record.is_bomb_pot {
        Street::Flop
    } else {
        Street::Preflop
    };
    let mut primary_board_len: usize = 0;
    let mut pot_chips: u64 = 0;
    let mut current_street_bet: u64 = 0;
    let mut total_pot_awarded: u64 = 0;

    // Preflop state
    let mut preflop_raise_count: u32 = 0;
    let mut preflop_aggressor: Option<u8> = None;
    let mut preflop_opener: Option<u8> = None;
    let mut preflop_3bet_victim: Option<u8> = None;
    let mut preflop_limpers: HashSet<u8> = HashSet::new();
    let mut preflop_callers_since_raise: usize = 0;
    let mut steal_open = false;
    let mut vpip_marked: HashSet<u8> = HashSet::new();
    let mut pfr_marked: HashSet<u8> = HashSet::new();
    let mut threebet_opp_marked: HashSet<u8> = HashSet::new();
    let mut fold_3bet_opp_marked: HashSet<u8> = HashSet::new();
    let mut fourbet_opp_marked: HashSet<u8> = HashSet::new();
    let mut limp_opp_marked: HashSet<u8> = HashSet::new();
    let mut ats_opp_marked: HashSet<u8> = HashSet::new();
    let mut fold_bb_steal_opp_marked: HashSet<u8> = HashSet::new();
    let mut squeeze_opp_marked: HashSet<u8> = HashSet::new();
    let mut straddle_marked: HashSet<u8> = HashSet::new();

    // Postflop state
    let mut flop_cbet_opp_marked = false;
    let mut flop_cbet_made = false;
    let mut flop_cbet_actor: Option<u8> = None;
    let mut flop_cbet_faced_by: HashSet<u8> = HashSet::new();
    let mut flop_bets_raises: u32 = 0;
    let mut flop_checked_seats: HashSet<u8> = HashSet::new();
    let mut flop_donk_opp_marked: HashSet<u8> = HashSet::new();
    let mut flop_aggressor_acted = false;
    let mut flop_xr_opp_marked: HashSet<u8> = HashSet::new();

    let mut turn_barrel_opp_marked = false;
    let mut turn_barrel_made = false;
    let mut turn_barrel_actor: Option<u8> = None;
    let mut turn_bets_raises: u32 = 0;
    let mut turn_barrel_opp_marked_seats: HashSet<u8> = HashSet::new();

    let mut river_bet_opp_marked: HashSet<u8> = HashSet::new();
    let mut river_bets_raises: u32 = 0;
    let mut river_fold_opp_marked: HashSet<u8> = HashSet::new();
    let mut river_aggressor_seats: HashSet<u8> = HashSet::new();

    // Showdown / award state
    let mut went_to_showdown = false;
    let mut showdown_evals: HashMap<u8, (HandCategory, [Card; 5])> = HashMap::new();
    let mut pot_winners: HashSet<u8> = HashSet::new();

    // H2H tracking (by seat pairs)
    let mut h2h_3bet_vs_opp: HashSet<(u8, u8)> = HashSet::new();
    let mut h2h_3bet_vs_cnt: HashSet<(u8, u8)> = HashSet::new();
    let mut h2h_cbet_opp: HashSet<(u8, u8)> = HashSet::new();
    let mut h2h_cbet_folded: HashSet<(u8, u8)> = HashSet::new();

    for entry in &record.timeline {
        match &entry.kind {
            TimelineEventKind::RabbitHuntPeek { .. } => {
                // Strictly ignore rabbit-hunt cards for all stats, boards, and bluff metrics.
                continue;
            }
            TimelineEventKind::PostBlind { seat, amount, .. } => {
                pot_chips = pot_chips.saturating_add(*amount);
                let c = street_contrib.entry(*seat).or_insert(0);
                *c = c.saturating_add(*amount);
                current_street_bet = current_street_bet.max(*c);
            }
            TimelineEventKind::PostAnte { amount, .. }
            | TimelineEventKind::BombPotAnte { amount, .. } => {
                pot_chips = pot_chips.saturating_add(*amount);
            }
            TimelineEventKind::Straddle { seat, amount, .. } => {
                pot_chips = pot_chips.saturating_add(*amount);
                let c = street_contrib.entry(*seat).or_insert(0);
                *c = c.saturating_add(*amount);
                current_street_bet = current_street_bet.max(*c);
                if straddle_marked.insert(*seat) {
                    if let Some(cnt) = counters_by_seat.get_mut(seat) {
                        cnt.straddle_cnt += 1;
                    }
                }
            }
            TimelineEventKind::BoardDealt { board_index, cards } => {
                if *board_index == 0 {
                    primary_board_len = primary_board_len.saturating_add(cards.len());
                    let next_street = match primary_board_len {
                        0..=2 => current_street,
                        3 => Street::Flop,
                        4 => Street::Turn,
                        _ => Street::River,
                    };
                    if next_street != current_street {
                        current_street = next_street;
                        street_contrib.clear();
                        current_street_bet = 0;
                        if current_street == Street::Flop {
                            for &s in &active_seats {
                                saw_flop_seats.insert(s);
                            }
                        }
                    }
                }
            }
            TimelineEventKind::RitConsent {
                accepted,
                contenders,
            } => {
                for seat in contenders {
                    if let Some(cnt) = counters_by_seat.get_mut(seat) {
                        cnt.rit_offered_cnt += 1;
                        if *accepted {
                            cnt.rit_accepted_cnt += 1;
                        }
                    }
                }
            }
            TimelineEventKind::ShowdownEval {
                seat,
                category,
                best_five,
                ..
            } => {
                went_to_showdown = true;
                showdown_evals
                    .entry(*seat)
                    .and_modify(|existing| {
                        if *category > existing.0 {
                            *existing = (*category, *best_five);
                        }
                    })
                    .or_insert((*category, *best_five));
            }
            TimelineEventKind::PotAward { seat, amount, .. } => {
                total_pot_awarded = total_pot_awarded.saturating_add(*amount);
                if *amount > 0 {
                    pot_winners.insert(*seat);
                }
            }
            TimelineEventKind::SidePotFormed { .. } => {}
            TimelineEventKind::Check { seat } => {
                let street = if current_street == Street::Preflop && entry.street != Street::Preflop
                {
                    entry.street
                } else {
                    current_street
                };
                if street == Street::Flop {
                    if !flop_cbet_opp_marked
                        && flop_bets_raises == 0
                        && !record.is_bomb_pot
                        && preflop_aggressor == Some(*seat)
                    {
                        flop_cbet_opp_marked = true;
                        flop_aggressor_acted = true;
                        if let Some(cnt) = counters_by_seat.get_mut(seat) {
                            cnt.cbet_flop_opp += 1;
                        }
                    } else if flop_bets_raises == 0
                        && !record.is_bomb_pot
                        && preflop_aggressor.is_some_and(|p| p != *seat && active_seats.contains(&p))
                        && !flop_aggressor_acted
                        && flop_donk_opp_marked.insert(*seat)
                    {
                        if let Some(cnt) = counters_by_seat.get_mut(seat) {
                            cnt.donk_flop_opp += 1;
                        }
                    }
                    flop_checked_seats.insert(*seat);
                } else if street == Street::Turn {
                    if !turn_barrel_opp_marked
                        && turn_bets_raises == 0
                        && flop_cbet_actor == Some(*seat)
                    {
                        turn_barrel_opp_marked = true;
                        if let Some(cnt) = counters_by_seat.get_mut(seat) {
                            cnt.turn_barrel_opp += 1;
                        }
                    }
                } else if street == Street::River
                    && river_bets_raises == 0
                    && river_bet_opp_marked.insert(*seat)
                {
                    if let Some(cnt) = counters_by_seat.get_mut(seat) {
                        cnt.river_bet_opp += 1;
                    }
                }
            }
            TimelineEventKind::Fold { seat } => {
                handle_fold(
                    *seat,
                    current_street,
                    record.is_bomb_pot,
                    &positions,
                    preflop_raise_count,
                    preflop_3bet_victim,
                    steal_open,
                    preflop_callers_since_raise,
                    &preflop_limpers,
                    flop_cbet_made,
                    flop_cbet_actor,
                    flop_bets_raises,
                    turn_barrel_made,
                    turn_barrel_actor,
                    turn_bets_raises,
                    river_bets_raises,
                    &mut counters_by_seat,
                    &mut active_seats,
                    &mut folded_seats,
                    &mut threebet_opp_marked,
                    &mut fold_3bet_opp_marked,
                    &mut fourbet_opp_marked,
                    &mut limp_opp_marked,
                    &mut ats_opp_marked,
                    &mut fold_bb_steal_opp_marked,
                    &mut squeeze_opp_marked,
                    &mut flop_cbet_faced_by,
                    &mut turn_barrel_opp_marked_seats,
                    &mut river_fold_opp_marked,
                    &mut h2h_3bet_vs_opp,
                    preflop_opener,
                    &mut h2h_cbet_opp,
                    &mut h2h_cbet_folded,
                );
            }
            TimelineEventKind::DisconnectAutoAction { seat, action } => match action {
                BetAction::Fold => {
                    handle_fold(
                        *seat,
                        current_street,
                        record.is_bomb_pot,
                        &positions,
                        preflop_raise_count,
                        preflop_3bet_victim,
                        steal_open,
                        preflop_callers_since_raise,
                        &preflop_limpers,
                        flop_cbet_made,
                        flop_cbet_actor,
                        flop_bets_raises,
                        turn_barrel_made,
                        turn_barrel_actor,
                        turn_bets_raises,
                        river_bets_raises,
                        &mut counters_by_seat,
                        &mut active_seats,
                        &mut folded_seats,
                        &mut threebet_opp_marked,
                        &mut fold_3bet_opp_marked,
                        &mut fourbet_opp_marked,
                        &mut limp_opp_marked,
                        &mut ats_opp_marked,
                        &mut fold_bb_steal_opp_marked,
                        &mut squeeze_opp_marked,
                        &mut flop_cbet_faced_by,
                        &mut turn_barrel_opp_marked_seats,
                        &mut river_fold_opp_marked,
                        &mut h2h_3bet_vs_opp,
                        preflop_opener,
                        &mut h2h_cbet_opp,
                        &mut h2h_cbet_folded,
                    );
                }
                BetAction::Check if current_street == Street::Flop => {
                    flop_checked_seats.insert(*seat);
                }
                _ => {}
            },
            TimelineEventKind::Call { seat, amount } => {
                let seat = *seat;
                let amount = *amount;
                let pos = positions.get(&seat).copied().unwrap_or("mp");
                if current_street == Street::Preflop {
                    if !record.is_bomb_pot {
                        if vpip_marked.insert(seat) {
                            if let Some(cnt) = counters_by_seat.get_mut(&seat) {
                                cnt.vpip_cnt += 1;
                            }
                        }
                        if preflop_raise_count == 0 {
                            if pos != "bb" && limp_opp_marked.insert(seat) {
                                if let Some(cnt) = counters_by_seat.get_mut(&seat) {
                                    cnt.limp_opp += 1;
                                }
                            }
                            if pos != "bb" && preflop_limpers.insert(seat) {
                                if let Some(cnt) = counters_by_seat.get_mut(&seat) {
                                    cnt.limp_cnt += 1;
                                }
                            }
                            if preflop_limpers.is_empty()
                                && is_steal_pos(pos)
                                && ats_opp_marked.insert(seat)
                            {
                                if let Some(cnt) = counters_by_seat.get_mut(&seat) {
                                    cnt.ats_opp += 1;
                                }
                            }
                        } else if preflop_raise_count == 1 {
                            if threebet_opp_marked.insert(seat) {
                                if let Some(cnt) = counters_by_seat.get_mut(&seat) {
                                    cnt.threebet_opp += 1;
                                }
                                if let Some(opener) = preflop_opener {
                                    if opener != seat {
                                        h2h_3bet_vs_opp.insert((seat, opener));
                                    }
                                }
                            }
                            if preflop_callers_since_raise >= 1 && squeeze_opp_marked.insert(seat) {
                                if let Some(cnt) = counters_by_seat.get_mut(&seat) {
                                    cnt.squeeze_opp += 1;
                                }
                            }
                            if steal_open
                                && preflop_callers_since_raise == 0
                                && pos == "bb"
                                && fold_bb_steal_opp_marked.insert(seat)
                            {
                                if let Some(cnt) = counters_by_seat.get_mut(&seat) {
                                    cnt.fold_bb_vs_steal_opp += 1;
                                }
                            }
                            preflop_callers_since_raise += 1;
                        } else if preflop_raise_count == 2 {
                            if preflop_3bet_victim == Some(seat)
                                && fold_3bet_opp_marked.insert(seat)
                            {
                                if let Some(cnt) = counters_by_seat.get_mut(&seat) {
                                    cnt.fold_to_3bet_opp += 1;
                                }
                            }
                            if fourbet_opp_marked.insert(seat) {
                                if let Some(cnt) = counters_by_seat.get_mut(&seat) {
                                    cnt.fourbet_opp += 1;
                                }
                            }
                        }
                    }
                } else {
                    if let Some(cnt) = counters_by_seat.get_mut(&seat) {
                        cnt.postflop_calls += 1;
                    }
                    if current_street == Street::Flop {
                        if flop_cbet_made
                            && flop_bets_raises == 1
                            && flop_cbet_actor != Some(seat)
                            && flop_cbet_faced_by.insert(seat)
                        {
                            if let Some(cnt) = counters_by_seat.get_mut(&seat) {
                                cnt.fold_cbet_flop_opp += 1;
                            }
                            if let Some(cbettor) = flop_cbet_actor {
                                h2h_cbet_opp.insert((cbettor, seat));
                            }
                        }
                        if flop_bets_raises == 1
                            && flop_checked_seats.contains(&seat)
                            && flop_xr_opp_marked.insert(seat)
                        {
                            if let Some(cnt) = counters_by_seat.get_mut(&seat) {
                                cnt.xr_flop_opp += 1;
                            }
                        }
                    } else if current_street == Street::Turn
                        && turn_barrel_made
                        && turn_bets_raises == 1
                        && turn_barrel_actor != Some(seat)
                        && turn_barrel_opp_marked_seats.insert(seat)
                    {
                        if let Some(cnt) = counters_by_seat.get_mut(&seat) {
                            cnt.fold_turn_barrel_opp += 1;
                        }
                    } else if current_street == Street::River
                        && river_bets_raises > 0
                        && river_fold_opp_marked.insert(seat)
                    {
                        if let Some(cnt) = counters_by_seat.get_mut(&seat) {
                            cnt.fold_river_bet_opp += 1;
                        }
                    }
                }

                pot_chips = pot_chips.saturating_add(amount);
                let c = street_contrib.entry(seat).or_insert(0);
                *c = c.saturating_add(amount);
                current_street_bet = current_street_bet.max(*c);
            }
            TimelineEventKind::Bet { seat, amount } => {
                let seat = *seat;
                let amount = *amount;
                let pot_before = pot_chips.max(1);
                let pos = positions.get(&seat).copied().unwrap_or("mp");

                if current_street == Street::Preflop {
                    if !record.is_bomb_pot {
                        if vpip_marked.insert(seat) {
                            if let Some(cnt) = counters_by_seat.get_mut(&seat) {
                                cnt.vpip_cnt += 1;
                            }
                        }
                        if pfr_marked.insert(seat) {
                            if let Some(cnt) = counters_by_seat.get_mut(&seat) {
                                cnt.pfr_cnt += 1;
                            }
                        }
                        if preflop_raise_count == 0 {
                            if pos != "bb" && limp_opp_marked.insert(seat) {
                                if let Some(cnt) = counters_by_seat.get_mut(&seat) {
                                    cnt.limp_opp += 1;
                                }
                            }
                            if preflop_limpers.is_empty()
                                && is_steal_pos(pos)
                                && ats_opp_marked.insert(seat)
                            {
                                steal_open = true;
                                if let Some(cnt) = counters_by_seat.get_mut(&seat) {
                                    cnt.ats_opp += 1;
                                    cnt.ats_cnt += 1;
                                }
                            }
                            preflop_opener = Some(seat);
                        }
                        preflop_raise_count += 1;
                        preflop_aggressor = Some(seat);
                        preflop_callers_since_raise = 0;
                    }
                } else {
                    record_sizing_bucket(&mut counters_by_seat, seat, amount, pot_before);
                    if let Some(cnt) = counters_by_seat.get_mut(&seat) {
                        cnt.postflop_bets_raises += 1;
                    }
                    if current_street == Street::Flop {
                        if flop_bets_raises == 0 && !record.is_bomb_pot {
                            if preflop_aggressor == Some(seat) && !flop_cbet_opp_marked {
                                flop_cbet_opp_marked = true;
                                flop_aggressor_acted = true;
                                flop_cbet_made = true;
                                flop_cbet_actor = Some(seat);
                                if let Some(cnt) = counters_by_seat.get_mut(&seat) {
                                    cnt.cbet_flop_opp += 1;
                                    cnt.cbet_flop_cnt += 1;
                                }
                            } else if preflop_aggressor
                                .is_some_and(|p| p != seat && active_seats.contains(&p))
                                && !flop_aggressor_acted
                                && flop_donk_opp_marked.insert(seat)
                            {
                                if let Some(cnt) = counters_by_seat.get_mut(&seat) {
                                    cnt.donk_flop_opp += 1;
                                    cnt.donk_flop_cnt += 1;
                                }
                            }
                        }
                        flop_bets_raises += 1;
                    } else if current_street == Street::Turn {
                        if turn_bets_raises == 0
                            && flop_cbet_actor == Some(seat)
                            && !turn_barrel_opp_marked
                        {
                            turn_barrel_opp_marked = true;
                            turn_barrel_made = true;
                            turn_barrel_actor = Some(seat);
                            if let Some(cnt) = counters_by_seat.get_mut(&seat) {
                                cnt.turn_barrel_opp += 1;
                                cnt.turn_barrel_cnt += 1;
                            }
                        }
                        turn_bets_raises += 1;
                    } else if current_street == Street::River {
                        if river_bets_raises == 0 && river_bet_opp_marked.insert(seat) {
                            if let Some(cnt) = counters_by_seat.get_mut(&seat) {
                                cnt.river_bet_opp += 1;
                                cnt.river_bet_cnt += 1;
                            }
                        }
                        river_bets_raises += 1;
                        river_aggressor_seats.insert(seat);
                    }
                }

                pot_chips = pot_chips.saturating_add(amount);
                let c = street_contrib.entry(seat).or_insert(0);
                *c = c.saturating_add(amount);
                current_street_bet = current_street_bet.max(*c);
            }
            TimelineEventKind::RaiseTo { seat, amount } => {
                let seat = *seat;
                let amount = *amount;
                let prev_contrib = street_contrib.get(&seat).copied().unwrap_or(0);
                let added = amount.saturating_sub(prev_contrib);
                let to_call = current_street_bet.saturating_sub(prev_contrib);
                let pot_after_call = pot_chips.saturating_add(to_call).max(1);
                let raise_amt = amount.saturating_sub(current_street_bet);
                let pos = positions.get(&seat).copied().unwrap_or("mp");

                if current_street == Street::Preflop {
                    if !record.is_bomb_pot {
                        if vpip_marked.insert(seat) {
                            if let Some(cnt) = counters_by_seat.get_mut(&seat) {
                                cnt.vpip_cnt += 1;
                            }
                        }
                        if pfr_marked.insert(seat) {
                            if let Some(cnt) = counters_by_seat.get_mut(&seat) {
                                cnt.pfr_cnt += 1;
                            }
                        }
                        if preflop_raise_count == 0 {
                            if pos != "bb" && limp_opp_marked.insert(seat) {
                                if let Some(cnt) = counters_by_seat.get_mut(&seat) {
                                    cnt.limp_opp += 1;
                                }
                            }
                            if preflop_limpers.is_empty()
                                && is_steal_pos(pos)
                                && ats_opp_marked.insert(seat)
                            {
                                steal_open = true;
                                if let Some(cnt) = counters_by_seat.get_mut(&seat) {
                                    cnt.ats_opp += 1;
                                    cnt.ats_cnt += 1;
                                }
                            }
                            preflop_opener = Some(seat);
                        } else if preflop_raise_count == 1 {
                            if threebet_opp_marked.insert(seat) {
                                if let Some(cnt) = counters_by_seat.get_mut(&seat) {
                                    cnt.threebet_opp += 1;
                                    cnt.threebet_cnt += 1;
                                }
                                if let Some(opener) = preflop_opener {
                                    if opener != seat {
                                        h2h_3bet_vs_opp.insert((seat, opener));
                                        h2h_3bet_vs_cnt.insert((seat, opener));
                                    }
                                }
                            }
                            if preflop_callers_since_raise >= 1 && squeeze_opp_marked.insert(seat) {
                                if let Some(cnt) = counters_by_seat.get_mut(&seat) {
                                    cnt.squeeze_opp += 1;
                                    cnt.squeeze_cnt += 1;
                                }
                            }
                            if steal_open
                                && preflop_callers_since_raise == 0
                                && pos == "bb"
                                && fold_bb_steal_opp_marked.insert(seat)
                            {
                                if let Some(cnt) = counters_by_seat.get_mut(&seat) {
                                    cnt.fold_bb_vs_steal_opp += 1;
                                }
                            }
                            preflop_3bet_victim = preflop_aggressor;
                        } else if preflop_raise_count == 2 {
                            if preflop_3bet_victim == Some(seat)
                                && fold_3bet_opp_marked.insert(seat)
                            {
                                if let Some(cnt) = counters_by_seat.get_mut(&seat) {
                                    cnt.fold_to_3bet_opp += 1;
                                }
                            }
                            if fourbet_opp_marked.insert(seat) {
                                if let Some(cnt) = counters_by_seat.get_mut(&seat) {
                                    cnt.fourbet_opp += 1;
                                    cnt.fourbet_cnt += 1;
                                }
                            }
                        }
                        preflop_raise_count += 1;
                        preflop_aggressor = Some(seat);
                        preflop_callers_since_raise = 0;
                    }
                } else {
                    record_sizing_bucket(&mut counters_by_seat, seat, raise_amt, pot_after_call);
                    if let Some(cnt) = counters_by_seat.get_mut(&seat) {
                        cnt.postflop_bets_raises += 1;
                    }
                    if current_street == Street::Flop {
                        if flop_cbet_made
                            && flop_bets_raises == 1
                            && flop_cbet_actor != Some(seat)
                            && flop_cbet_faced_by.insert(seat)
                        {
                            if let Some(cnt) = counters_by_seat.get_mut(&seat) {
                                cnt.fold_cbet_flop_opp += 1;
                            }
                            if let Some(cbettor) = flop_cbet_actor {
                                h2h_cbet_opp.insert((cbettor, seat));
                            }
                        }
                        if flop_bets_raises == 1
                            && flop_checked_seats.contains(&seat)
                            && flop_xr_opp_marked.insert(seat)
                        {
                            if let Some(cnt) = counters_by_seat.get_mut(&seat) {
                                cnt.xr_flop_opp += 1;
                                cnt.xr_flop_cnt += 1;
                            }
                        }
                        flop_bets_raises += 1;
                    } else if current_street == Street::Turn {
                        if turn_barrel_made
                            && turn_bets_raises == 1
                            && turn_barrel_actor != Some(seat)
                            && turn_barrel_opp_marked_seats.insert(seat)
                        {
                            if let Some(cnt) = counters_by_seat.get_mut(&seat) {
                                cnt.fold_turn_barrel_opp += 1;
                            }
                        }
                        turn_bets_raises += 1;
                    } else if current_street == Street::River {
                        if river_bets_raises > 0 && river_fold_opp_marked.insert(seat) {
                            if let Some(cnt) = counters_by_seat.get_mut(&seat) {
                                cnt.fold_river_bet_opp += 1;
                            }
                        }
                        river_bets_raises += 1;
                        river_aggressor_seats.insert(seat);
                    }
                }

                pot_chips = pot_chips.saturating_add(added);
                street_contrib.insert(seat, amount);
                current_street_bet = current_street_bet.max(amount);
            }
        }
    }

    // Also count straddle metadata if the record specifies a straddle seat not yet in timeline.
    if let Some((seat, StraddleKind::Utg | StraddleKind::Mississippi)) = record.straddle {
        if straddle_marked.insert(seat) {
            if let Some(cnt) = counters_by_seat.get_mut(&seat) {
                cnt.straddle_cnt += 1;
            }
        }
    }

    let pot_size = if total_pot_awarded > 0 {
        total_pot_awarded
    } else {
        pot_chips
    };

    // Finalize showdown, win metrics, revealed-only bluff flags, and BB/100 profit split.
    let mut bluff_by_seat: HashMap<u8, bool> = HashMap::new();
    let mut showdown_samples = Vec::new();
    let board_card_strs: Vec<String> = record.board_a.iter().map(ToString::to_string).collect();

    for p in &record.participants {
        let bb_won_x100 = delta_to_bb_x100(p.net_delta, bb);
        let saw_flop = saw_flop_seats.contains(&p.seat);
        let won_pot = if !pot_winners.is_empty() {
            pot_winners.contains(&p.seat)
        } else {
            p.net_delta > 0
        };

        if let Some(cnt) = counters_by_seat.get_mut(&p.seat) {
            if saw_flop {
                cnt.saw_flop_cnt += 1;
                if won_pot {
                    cnt.wwsf_cnt += 1;
                }
                if went_to_showdown && !folded_seats.contains(&p.seat) {
                    cnt.wtsd_cnt += 1;
                    if won_pot {
                        cnt.wsd_cnt += 1;
                    }
                }
            }
            cnt.total_bb_won_x100 = bb_won_x100;
            if went_to_showdown {
                cnt.showdown_bb_won_x100 = bb_won_x100;
            } else {
                cnt.non_showdown_bb_won_x100 = bb_won_x100;
            }
        }

        // Strict confidentiality: only inspect hole cards when revealed_mask != 0 AND evaluated at showdown.
        if p.revealed_mask != 0 {
            if let Some((cat, best_five)) = showdown_evals.get(&p.seat) {
                let revealed_cards: Vec<Card> = p
                    .dealt_hole_cards
                    .iter()
                    .enumerate()
                    .filter(|(idx, _)| *idx < 8 && (p.revealed_mask & (1u8 << idx)) != 0)
                    .map(|(_, &c)| c)
                    .collect();

                if !revealed_cards.is_empty() {
                    if river_aggressor_seats.contains(&p.seat) {
                        let is_bluff =
                            is_river_showdown_bluff(*cat, best_five, &revealed_cards, &record.board_a);
                        bluff_by_seat.insert(p.seat, is_bluff);
                        if let Some(cnt) = counters_by_seat.get_mut(&p.seat) {
                            cnt.river_showdown_total += 1;
                            if is_bluff {
                                cnt.river_showdown_bluffs += 1;
                            }
                        }
                    }

                    showdown_samples.push(ShowdownSampleRecord {
                        hand_id: record.hand_id.0,
                        table_id: record.table_id.0,
                        club_id: record.club_id.map(|c| c.0),
                        user_id: p.player_id.0,
                        variant: variant_str.to_owned(),
                        hole_cards: revealed_cards.iter().map(ToString::to_string).collect(),
                        board_cards: board_card_strs.clone(),
                        hand_category: format_hand_category(*cat).to_owned(),
                        net_delta: p.net_delta,
                        pot_size,
                        timestamp_ms: record.timestamp_ms,
                    });
                }
            }
        }
    }

    // Emit player bucket deltas: global_self + club (if present), each with 3 buckets.
    let mut player_deltas = Vec::with_capacity(record.participants.len() * 6);
    for p in &record.participants {
        let Some(counters) = counters_by_seat.get(&p.seat) else {
            continue;
        };
        let pos = positions.get(&p.seat).copied().unwrap_or("mp");
        let stack = stack_buckets.get(&p.seat).copied().unwrap_or("b60_100");

        let mut scopes = vec![("global_self", 0i64)];
        if let Some(cid) = record.club_id {
            scopes.push(("club", cid.0 as i64));
        }
        for (scope_kind, scope_id) in scopes {
            for (position_bucket, stack_bucket) in
                [("all", "all"), (pos, "all"), ("all", stack)]
            {
                player_deltas.push(PlayerBucketDelta {
                    scope_kind: scope_kind.to_owned(),
                    scope_id,
                    user_id: p.player_id.0,
                    variant: variant_str.to_owned(),
                    format: format_str.to_owned(),
                    position_bucket: position_bucket.to_owned(),
                    stack_bucket: stack_bucket.to_owned(),
                    counters: counters.clone(),
                });
            }
        }
    }

    // Emit ordered H2H deltas for club hands only.
    let mut h2h_deltas = Vec::new();
    if let Some(cid) = record.club_id {
        for hero in &record.participants {
            let hero_bb_won_x100 = delta_to_bb_x100(hero.net_delta, bb);
            let hero_won_pot = if !pot_winners.is_empty() {
                pot_winners.contains(&hero.seat)
            } else {
                hero.net_delta > 0
            };
            for villain in &record.participants {
                if hero.player_id == villain.player_id {
                    continue;
                }
                let cbet_opp = u64::from(h2h_cbet_opp.contains(&(hero.seat, villain.seat)));
                let cbet_win = u64::from(
                    cbet_opp == 1
                        && (h2h_cbet_folded.contains(&(hero.seat, villain.seat)) || hero_won_pot),
                );
                let villain_bluff_opt = bluff_by_seat.get(&villain.seat).copied();
                h2h_deltas.push(H2hPairDelta {
                    scope_kind: "club".to_owned(),
                    scope_id: cid.0 as i64,
                    hero_user_id: hero.player_id.0,
                    villain_user_id: villain.player_id.0,
                    variant: variant_str.to_owned(),
                    counters: H2hStatCounters {
                        hands_together: 1,
                        hero_net_chips: hero.net_delta,
                        hero_net_bb_x100: hero_bb_won_x100,
                        biggest_pot_won: if hero.net_delta > 0 {
                            hero.net_delta
                        } else {
                            0
                        },
                        biggest_pot_lost: if hero.net_delta < 0 {
                            hero.net_delta.saturating_abs()
                        } else {
                            0
                        },
                        hero_3bet_vs_cnt: u64::from(
                            h2h_3bet_vs_cnt.contains(&(hero.seat, villain.seat)),
                        ),
                        hero_3bet_vs_opp: u64::from(
                            h2h_3bet_vs_opp.contains(&(hero.seat, villain.seat)),
                        ),
                        hero_cbet_win_cnt: cbet_win,
                        hero_cbet_opp: cbet_opp,
                        villain_showdown_bluffs: u64::from(villain_bluff_opt == Some(true)),
                        villain_showdown_total: u64::from(villain_bluff_opt.is_some()),
                    },
                });
            }
        }
    }

    HandStatsExtraction {
        hand_id: record.hand_id.0,
        table_id: record.table_id.0,
        club_id: record.club_id.map(|c| c.0),
        variant: variant_str.to_owned(),
        format: format_str.to_owned(),
        player_deltas,
        h2h_deltas,
        showdown_samples,
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_fold(
    seat: u8,
    current_street: Street,
    is_bomb_pot: bool,
    positions: &HashMap<u8, &'static str>,
    preflop_raise_count: u32,
    preflop_3bet_victim: Option<u8>,
    steal_open: bool,
    preflop_callers_since_raise: usize,
    preflop_limpers: &HashSet<u8>,
    flop_cbet_made: bool,
    flop_cbet_actor: Option<u8>,
    flop_bets_raises: u32,
    turn_barrel_made: bool,
    turn_barrel_actor: Option<u8>,
    turn_bets_raises: u32,
    river_bets_raises: u32,
    counters_by_seat: &mut HashMap<u8, PlayerStatCounters>,
    active_seats: &mut HashSet<u8>,
    folded_seats: &mut HashSet<u8>,
    threebet_opp_marked: &mut HashSet<u8>,
    fold_3bet_opp_marked: &mut HashSet<u8>,
    fourbet_opp_marked: &mut HashSet<u8>,
    limp_opp_marked: &mut HashSet<u8>,
    ats_opp_marked: &mut HashSet<u8>,
    fold_bb_steal_opp_marked: &mut HashSet<u8>,
    squeeze_opp_marked: &mut HashSet<u8>,
    flop_cbet_faced_by: &mut HashSet<u8>,
    turn_barrel_opp_marked_seats: &mut HashSet<u8>,
    river_fold_opp_marked: &mut HashSet<u8>,
    h2h_3bet_vs_opp: &mut HashSet<(u8, u8)>,
    preflop_opener: Option<u8>,
    h2h_cbet_opp: &mut HashSet<(u8, u8)>,
    h2h_cbet_folded: &mut HashSet<(u8, u8)>,
) {
    let pos = positions.get(&seat).copied().unwrap_or("mp");
    if current_street == Street::Preflop {
        if !is_bomb_pot {
            if preflop_limpers.contains(&seat) {
                if let Some(cnt) = counters_by_seat.get_mut(&seat) {
                    cnt.limp_fold_cnt += 1;
                }
            }
            if preflop_raise_count == 0 {
                if pos != "bb" && limp_opp_marked.insert(seat) {
                    if let Some(cnt) = counters_by_seat.get_mut(&seat) {
                        cnt.limp_opp += 1;
                    }
                }
                if preflop_limpers.is_empty() && is_steal_pos(pos) && ats_opp_marked.insert(seat) {
                    if let Some(cnt) = counters_by_seat.get_mut(&seat) {
                        cnt.ats_opp += 1;
                    }
                }
            } else if preflop_raise_count == 1 {
                if threebet_opp_marked.insert(seat) {
                    if let Some(cnt) = counters_by_seat.get_mut(&seat) {
                        cnt.threebet_opp += 1;
                    }
                    if let Some(opener) = preflop_opener {
                        if opener != seat {
                            h2h_3bet_vs_opp.insert((seat, opener));
                        }
                    }
                }
                if preflop_callers_since_raise >= 1 && squeeze_opp_marked.insert(seat) {
                    if let Some(cnt) = counters_by_seat.get_mut(&seat) {
                        cnt.squeeze_opp += 1;
                    }
                }
                if steal_open
                    && preflop_callers_since_raise == 0
                    && pos == "bb"
                    && fold_bb_steal_opp_marked.insert(seat)
                {
                    if let Some(cnt) = counters_by_seat.get_mut(&seat) {
                        cnt.fold_bb_vs_steal_opp += 1;
                        cnt.fold_bb_vs_steal_cnt += 1;
                    }
                }
            } else if preflop_raise_count == 2 {
                if preflop_3bet_victim == Some(seat) && fold_3bet_opp_marked.insert(seat) {
                    if let Some(cnt) = counters_by_seat.get_mut(&seat) {
                        cnt.fold_to_3bet_opp += 1;
                        cnt.fold_to_3bet_cnt += 1;
                    }
                }
                if fourbet_opp_marked.insert(seat) {
                    if let Some(cnt) = counters_by_seat.get_mut(&seat) {
                        cnt.fourbet_opp += 1;
                    }
                }
            }
        }
    } else {
        if let Some(cnt) = counters_by_seat.get_mut(&seat) {
            cnt.postflop_folds += 1;
        }
        if current_street == Street::Flop {
            if flop_cbet_made
                && flop_bets_raises == 1
                && flop_cbet_actor != Some(seat)
                && flop_cbet_faced_by.insert(seat)
            {
                if let Some(cnt) = counters_by_seat.get_mut(&seat) {
                    cnt.fold_cbet_flop_opp += 1;
                    cnt.fold_cbet_flop_cnt += 1;
                }
                if let Some(cbettor) = flop_cbet_actor {
                    h2h_cbet_opp.insert((cbettor, seat));
                    h2h_cbet_folded.insert((cbettor, seat));
                }
            }
        } else if current_street == Street::Turn
            && turn_barrel_made
            && turn_bets_raises == 1
            && turn_barrel_actor != Some(seat)
            && turn_barrel_opp_marked_seats.insert(seat)
        {
            if let Some(cnt) = counters_by_seat.get_mut(&seat) {
                cnt.fold_turn_barrel_opp += 1;
                cnt.fold_turn_barrel_cnt += 1;
            }
        } else if current_street == Street::River
            && river_bets_raises > 0
            && river_fold_opp_marked.insert(seat)
        {
            if let Some(cnt) = counters_by_seat.get_mut(&seat) {
                cnt.fold_river_bet_opp += 1;
                cnt.fold_river_bet_cnt += 1;
            }
        }
    }
    active_seats.remove(&seat);
    folded_seats.insert(seat);
}

fn record_sizing_bucket(
    counters_by_seat: &mut HashMap<u8, PlayerStatCounters>,
    seat: u8,
    wager: u64,
    pot_ref: u64,
) {
    let pct = (u128::from(wager) * 100) / u128::from(pot_ref.max(1));
    if let Some(cnt) = counters_by_seat.get_mut(&seat) {
        if pct <= 40 {
            cnt.bet_size_small_cnt += 1;
        } else if pct <= 75 {
            cnt.bet_size_med_cnt += 1;
        } else if pct <= 100 {
            cnt.bet_size_large_cnt += 1;
        } else {
            cnt.bet_size_overbet_cnt += 1;
        }
    }
}

fn assign_positions(record: &CompletedHandRecord) -> HashMap<u8, &'static str> {
    let mut seats: Vec<u8> = record.participants.iter().map(|p| p.seat).collect();
    seats.sort_unstable();
    let n = seats.len();
    if n == 0 {
        return HashMap::new();
    }
    let start_idx = seats
        .iter()
        .position(|&s| s >= record.dealer_seat)
        .unwrap_or(0);
    let mut clockwise = Vec::with_capacity(n);
    for i in 0..n {
        clockwise.push(seats[(start_idx + i) % n]);
    }

    let mut map = HashMap::with_capacity(n);
    for (idx, seat) in clockwise.into_iter().enumerate() {
        let label = match n {
            1 => "btn",
            2 => {
                if idx == 0 {
                    "btn"
                } else {
                    "bb"
                }
            }
            3 => match idx {
                0 => "btn",
                1 => "sb",
                _ => "bb",
            },
            4 => match idx {
                0 => "btn",
                1 => "sb",
                2 => "bb",
                _ => "co",
            },
            5 => match idx {
                0 => "btn",
                1 => "sb",
                2 => "bb",
                3 => "mp",
                _ => "co",
            },
            6 => match idx {
                0 => "btn",
                1 => "sb",
                2 => "bb",
                3 => "ep",
                4 => "mp",
                _ => "co",
            },
            _ => match idx {
                0 => "btn",
                1 => "sb",
                2 => "bb",
                i if i == n - 1 => "co",
                i => {
                    let early_count = (n.saturating_sub(4)) / 2;
                    if i < 3 + early_count {
                        "ep"
                    } else {
                        "mp"
                    }
                }
            },
        };
        map.insert(seat, label);
    }
    map
}

fn stack_bucket_for(starting_stack: u64, big_blind: u64) -> &'static str {
    let stack = u128::from(starting_stack);
    let bb = u128::from(big_blind.max(1));
    if stack < bb * 15 {
        "lt15"
    } else if stack < bb * 30 {
        "b15_30"
    } else if stack < bb * 60 {
        "b30_60"
    } else if stack <= bb * 100 {
        "b60_100"
    } else {
        "gt100"
    }
}

fn is_steal_pos(pos: &str) -> bool {
    matches!(pos, "co" | "btn" | "sb")
}

fn is_river_showdown_bluff(
    cat: HandCategory,
    best_five: &[Card; 5],
    revealed_cards: &[Card],
    board: &[Card],
) -> bool {
    if cat == HandCategory::HighCard {
        return true;
    }
    if cat != HandCategory::OnePair {
        return false;
    }
    // Find the rank of the pair inside best_five.
    let mut rank_counts = [0u8; 13];
    for c in best_five {
        rank_counts[usize::from(c.rank_idx())] += 1;
    }
    let Some(pair_rank) = rank_counts.iter().position(|&n| n == 2).map(|r| r as u8) else {
        return false;
    };

    // Check if the board itself contains this pair (playing the board pair without improvement).
    let mut board_counts = [0u8; 13];
    let mut board_ranks: Vec<u8> = board.iter().map(|c| c.rank_idx()).collect();
    for &r in &board_ranks {
        board_counts[usize::from(r)] += 1;
    }
    if board_counts[usize::from(pair_rank)] >= 2 {
        return true;
    }

    // Check if revealed hole card actually matches the pair and whether it sits below the 2nd highest board rank.
    let hole_matches_pair = revealed_cards.iter().any(|c| c.rank_idx() == pair_rank);
    if !hole_matches_pair {
        return false;
    }
    board_ranks.sort_unstable_by(|a, b| b.cmp(a));
    board_ranks.dedup();
    if let Some(&second_highest) = board_ranks.get(1) {
        pair_rank < second_highest
    } else {
        false
    }
}

fn format_hand_category(cat: HandCategory) -> &'static str {
    match cat {
        HandCategory::HighCard => "High Card",
        HandCategory::OnePair => "One Pair",
        HandCategory::TwoPair => "Two Pair",
        HandCategory::ThreeOfAKind => "Three of a Kind",
        HandCategory::Straight => "Straight",
        HandCategory::Flush => "Flush",
        HandCategory::FullHouse => "Full House",
        HandCategory::FourOfAKind => "Four of a Kind",
        HandCategory::StraightFlush => "Straight Flush",
    }
}

fn delta_to_bb_x100(net_delta: i64, big_blind: u64) -> i64 {
    let bb = i128::from(big_blind.max(1));
    ((i128::from(net_delta) * 100) / bb).clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
}

fn pct_or_zero(num: u64, den: u64) -> f64 {
    if den == 0 {
        0.0
    } else {
        round1((num as f64 * 100.0) / den as f64)
    }
}

fn opt_pct(num: u64, den: u64) -> Option<f64> {
    if den == 0 {
        None
    } else {
        Some(round1((num as f64 * 100.0) / den as f64))
    }
}

fn bb_per_100(total_bb_x100: i64, hands_dealt: u64) -> f64 {
    if hands_dealt == 0 {
        0.0
    } else {
        // total_bb_x100 / hands_dealt already equals (total_bb / hands_dealt) * 100.
        round1(total_bb_x100 as f64 / hands_dealt as f64)
    }
}

fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

#[cfg(test)]
mod tests {
    use super::*;
    use poker_core::{
        ClubId, HandId, HandParticipantRecord, HandTimelineEntry, TableId, UserId,
    };

    fn card(s: &str) -> Card {
        s.parse::<Card>().expect("valid card")
    }

    fn base_record(club_id: Option<u64>) -> CompletedHandRecord {
        CompletedHandRecord {
            hand_id: HandId(42),
            timestamp_ms: 1_700_000_000_000,
            table_id: TableId(9),
            club_id: club_id.map(ClubId),
            variant: Variant::Nlh,
            small_blind: 10,
            big_blind: 20,
            ante: 0,
            big_blind_ante: false,
            straddle: None,
            is_bomb_pot: false,
            is_double_board: false,
            is_run_it_twice: false,
            dealer_seat: 0,
            board_a: vec![card("As"), card("Kd"), card("7c"), card("2h"), card("3s")],
            board_b: None,
            participants: vec![
                HandParticipantRecord {
                    seat: 0,
                    player_id: UserId(1),
                    display_name: "Hero".to_owned(),
                    starting_stack: 2_000, // 100 BB => b60_100
                    ending_stack: 2_250,
                    net_delta: 250,
                    dealt_hole_cards: vec![card("Ah"), card("Qh")],
                    revealed_mask: 0b11,
                },
                HandParticipantRecord {
                    seat: 1,
                    player_id: UserId(2),
                    display_name: "Villain".to_owned(),
                    starting_stack: 500, // 25 BB => b15_30
                    ending_stack: 250,
                    net_delta: -250,
                    dealt_hole_cards: vec![card("9c"), card("8c")],
                    revealed_mask: 0b00, // HIDDEN - must never leak!
                },
                HandParticipantRecord {
                    seat: 2,
                    player_id: UserId(3),
                    display_name: "BBPlayer".to_owned(),
                    starting_stack: 4_000, // 200 BB => gt100
                    ending_stack: 4_000,
                    net_delta: 0,
                    dealt_hole_cards: vec![card("2d"), card("7d")],
                    revealed_mask: 0b11,
                },
            ],
            timeline: vec![
                HandTimelineEntry {
                    street: Street::Preflop,
                    kind: TimelineEventKind::PostBlind {
                        seat: 1,
                        amount: 10,
                        is_small_blind: true,
                    },
                },
                HandTimelineEntry {
                    street: Street::Preflop,
                    kind: TimelineEventKind::PostBlind {
                        seat: 2,
                        amount: 20,
                        is_small_blind: false,
                    },
                },
                // Hero BTN opens (ATS + PFR + VPIP)
                HandTimelineEntry {
                    street: Street::Preflop,
                    kind: TimelineEventKind::RaiseTo { seat: 0, amount: 60 },
                },
                // SB calls (VPIP + 3bet opp missed)
                HandTimelineEntry {
                    street: Street::Preflop,
                    kind: TimelineEventKind::Call { seat: 1, amount: 50 },
                },
                // BB folds (not steal opp since SB called)
                HandTimelineEntry {
                    street: Street::Preflop,
                    kind: TimelineEventKind::Fold { seat: 2 },
                },
                HandTimelineEntry {
                    street: Street::Flop,
                    kind: TimelineEventKind::BoardDealt {
                        board_index: 0,
                        cards: vec![card("As"), card("Kd"), card("7c")],
                    },
                },
                // SB checks
                HandTimelineEntry {
                    street: Street::Flop,
                    kind: TimelineEventKind::Check { seat: 1 },
                },
                // Hero c-bets 65 into 140 (~46% => med sizing)
                HandTimelineEntry {
                    street: Street::Flop,
                    kind: TimelineEventKind::Bet { seat: 0, amount: 65 },
                },
                // SB calls
                HandTimelineEntry {
                    street: Street::Flop,
                    kind: TimelineEventKind::Call { seat: 1, amount: 65 },
                },
                HandTimelineEntry {
                    street: Street::Turn,
                    kind: TimelineEventKind::BoardDealt {
                        board_index: 0,
                        cards: vec![card("2h")],
                    },
                },
                HandTimelineEntry {
                    street: Street::Turn,
                    kind: TimelineEventKind::Check { seat: 1 },
                },
                // Hero barrels 125 into 270 (~46% => med sizing)
                HandTimelineEntry {
                    street: Street::Turn,
                    kind: TimelineEventKind::Bet {
                        seat: 0,
                        amount: 125,
                    },
                },
                HandTimelineEntry {
                    street: Street::Turn,
                    kind: TimelineEventKind::Call {
                        seat: 1,
                        amount: 125,
                    },
                },
                HandTimelineEntry {
                    street: Street::River,
                    kind: TimelineEventKind::BoardDealt {
                        board_index: 0,
                        cards: vec![card("3s")],
                    },
                },
                HandTimelineEntry {
                    street: Street::River,
                    kind: TimelineEventKind::Check { seat: 1 },
                },
                // Hero bets 0? No, check -> check, let's test showdown eval with revealed Hero and hidden Villain
                HandTimelineEntry {
                    street: Street::River,
                    kind: TimelineEventKind::Check { seat: 0 },
                },
                HandTimelineEntry {
                    street: Street::River,
                    kind: TimelineEventKind::ShowdownEval {
                        board_index: 0,
                        seat: 0,
                        category: HandCategory::OnePair,
                        best_five: [
                            card("As"),
                            card("Ah"),
                            card("Kd"),
                            card("Qh"),
                            card("7c"),
                        ],
                    },
                },
                HandTimelineEntry {
                    street: Street::River,
                    kind: TimelineEventKind::ShowdownEval {
                        board_index: 0,
                        seat: 1,
                        category: HandCategory::HighCard,
                        best_five: [
                            card("As"),
                            card("Kd"),
                            card("9c"),
                            card("8c"),
                            card("7c"),
                        ],
                    },
                },
                HandTimelineEntry {
                    street: Street::River,
                    kind: TimelineEventKind::PotAward {
                        pot_index: 0,
                        board_index: 0,
                        seat: 0,
                        amount: 520,
                    },
                },
                // RabbitHuntPeek must NEVER appear in showdown samples or bluff metrics.
                HandTimelineEntry {
                    street: Street::River,
                    kind: TimelineEventKind::RabbitHuntPeek {
                        cards: vec![card("Jc"), card("Tc")],
                        not_dealt: true,
                    },
                },
            ],
            fairness_hash: None,
            fairness_runout: Vec::new(),
            fairness_salt: None,
            seed_proof: None,
        }
    }

    #[test]
    fn extracts_preflop_postflop_sizing_buckets_and_h2h() {
        let rec = base_record(Some(77));
        let ext = extract_hand_stats(&rec, "cash");

        // 3 players * 2 scopes (global_self + club) * 3 buckets each = 18
        assert_eq!(ext.player_deltas.len(), 18);
        // 3 players => 3 * 2 = 6 ordered H2H deltas
        assert_eq!(ext.h2h_deltas.len(), 6);

        let hero_btn = ext
            .player_deltas
            .iter()
            .find(|d| {
                d.scope_kind == "club"
                    && d.scope_id == 77
                    && d.user_id == 1
                    && d.position_bucket == "btn"
                    && d.stack_bucket == "all"
            })
            .expect("hero btn bucket");
        assert_eq!(hero_btn.counters.hands_dealt, 1);
        assert_eq!(hero_btn.counters.vpip_cnt, 1);
        assert_eq!(hero_btn.counters.pfr_cnt, 1);
        assert_eq!(hero_btn.counters.ats_opp, 1);
        assert_eq!(hero_btn.counters.ats_cnt, 1);
        assert_eq!(hero_btn.counters.saw_flop_cnt, 1);
        assert_eq!(hero_btn.counters.cbet_flop_opp, 1);
        assert_eq!(hero_btn.counters.cbet_flop_cnt, 1);
        assert_eq!(hero_btn.counters.turn_barrel_opp, 1);
        assert_eq!(hero_btn.counters.turn_barrel_cnt, 1);
        assert_eq!(hero_btn.counters.bet_size_med_cnt, 2);
        assert_eq!(hero_btn.counters.wtsd_cnt, 1);
        assert_eq!(hero_btn.counters.wsd_cnt, 1);
        assert_eq!(hero_btn.counters.wwsf_cnt, 1);
        assert_eq!(hero_btn.counters.total_bb_won_x100, 1250);
        assert_eq!(hero_btn.counters.showdown_bb_won_x100, 1250);
        assert_eq!(hero_btn.counters.non_showdown_bb_won_x100, 0);

        let villain_stack = ext
            .player_deltas
            .iter()
            .find(|d| {
                d.scope_kind == "global_self"
                    && d.user_id == 2
                    && d.position_bucket == "all"
                    && d.stack_bucket == "b15_30"
            })
            .expect("villain stack bucket");
        assert_eq!(villain_stack.counters.donk_flop_opp, 1);
        assert_eq!(villain_stack.counters.fold_cbet_flop_opp, 1);
        assert_eq!(villain_stack.counters.fold_cbet_flop_cnt, 0);
        assert_eq!(villain_stack.counters.fold_turn_barrel_opp, 1);
        assert_eq!(villain_stack.counters.threebet_opp, 1);
        assert_eq!(villain_stack.counters.total_bb_won_x100, -1250);

        let h2h = ext
            .h2h_deltas
            .iter()
            .find(|h| h.hero_user_id == 1 && h.villain_user_id == 2)
            .expect("h2h 1->2");
        assert_eq!(h2h.counters.hands_together, 1);
        assert_eq!(h2h.counters.hero_net_chips, 250);
        assert_eq!(h2h.counters.biggest_pot_won, 250);
        assert_eq!(h2h.counters.hero_cbet_opp, 1);
        assert_eq!(h2h.counters.hero_cbet_win_cnt, 1);
        assert_eq!(h2h.counters.villain_showdown_total, 0);
    }

    #[test]
    fn showdown_samples_exclude_hidden_cards_and_rabbit_hunt() {
        let rec = base_record(Some(77));
        let ext = extract_hand_stats(&rec, "cash");

        // Only Hero (revealed_mask=0b11) appears; Villain (0b00) and folded BB (no ShowdownEval) are excluded.
        assert_eq!(ext.showdown_samples.len(), 1);
        let sample = &ext.showdown_samples[0];
        assert_eq!(sample.user_id, 1);
        assert_eq!(sample.hole_cards, vec!["Ah", "Qh"]);
        assert_eq!(sample.board_cards, vec!["As", "Kd", "7c", "2h", "3s"]);
        assert!(!sample.board_cards.contains(&"Jc".to_owned()));
        assert!(!sample.board_cards.contains(&"Tc".to_owned()));
        assert_eq!(sample.hand_category, "One Pair");
    }

    #[test]
    fn river_showdown_bluff_requires_revealed_mask() {
        let mut rec = base_record(Some(10));
        rec.timeline.retain(|e| {
            !matches!(
                e.kind,
                TimelineEventKind::ShowdownEval { .. }
                    | TimelineEventKind::PotAward { .. }
                    | TimelineEventKind::RabbitHuntPeek { .. }
            )
        });
        // Replace river check by Hero with a river bet (100% pot => large sizing) and call by Villain.
        rec.timeline.pop(); // remove hero check
        rec.timeline.push(HandTimelineEntry {
            street: Street::River,
            kind: TimelineEventKind::Bet {
                seat: 0,
                amount: 520,
            },
        });
        rec.timeline.push(HandTimelineEntry {
            street: Street::River,
            kind: TimelineEventKind::Call {
                seat: 1,
                amount: 520,
            },
        });
        rec.timeline.push(HandTimelineEntry {
            street: Street::River,
            kind: TimelineEventKind::ShowdownEval {
                board_index: 0,
                seat: 0,
                category: HandCategory::HighCard,
                best_five: [
                    card("As"),
                    card("Kd"),
                    card("Qh"),
                    card("7c"),
                    card("3s"),
                ],
            },
        });
        rec.timeline.push(HandTimelineEntry {
            street: Street::River,
            kind: TimelineEventKind::ShowdownEval {
                board_index: 0,
                seat: 1,
                category: HandCategory::HighCard,
                best_five: [
                    card("As"),
                    card("Kd"),
                    card("9c"),
                    card("8c"),
                    card("7c"),
                ],
            },
        });
        rec.timeline.push(HandTimelineEntry {
            street: Street::River,
            kind: TimelineEventKind::PotAward {
                pot_index: 0,
                board_index: 0,
                seat: 0,
                amount: 1_560,
            },
        });

        let ext = extract_hand_stats(&rec, "cash");
        let hero = ext
            .player_deltas
            .iter()
            .find(|d| d.scope_kind == "global_self" && d.user_id == 1 && d.position_bucket == "all" && d.stack_bucket == "all")
            .unwrap();
        assert_eq!(hero.counters.river_showdown_total, 1);
        assert_eq!(hero.counters.river_showdown_bluffs, 1);
        assert_eq!(hero.counters.bet_size_large_cnt, 1);

        // Villain was hidden (revealed_mask=0) => must NOT be counted.
        let villain = ext
            .player_deltas
            .iter()
            .find(|d| d.scope_kind == "global_self" && d.user_id == 2 && d.position_bucket == "all" && d.stack_bucket == "all")
            .unwrap();
        assert_eq!(villain.counters.river_showdown_total, 0);
        assert_eq!(villain.counters.river_showdown_bluffs, 0);
    }

    #[test]
    fn non_showdown_hand_tracks_red_line_and_bb_steal_fold() {
        let rec = CompletedHandRecord {
            hand_id: HandId(99),
            timestamp_ms: 1_700_000_001_000,
            table_id: TableId(5),
            club_id: Some(ClubId(3)),
            variant: Variant::Nlh,
            small_blind: 5,
            big_blind: 10,
            ante: 0,
            big_blind_ante: false,
            straddle: None,
            is_bomb_pot: false,
            is_double_board: false,
            is_run_it_twice: false,
            dealer_seat: 0,
            board_a: Vec::new(),
            board_b: None,
            participants: vec![
                HandParticipantRecord {
                    seat: 0,
                    player_id: UserId(10),
                    display_name: "Stealer".to_owned(),
                    starting_stack: 100, // 10 BB => lt15
                    ending_stack: 110,
                    net_delta: 10,
                    dealt_hole_cards: vec![card("Kd"), card("Jd")],
                    revealed_mask: 0,
                },
                HandParticipantRecord {
                    seat: 1,
                    player_id: UserId(11),
                    display_name: "Folder".to_owned(),
                    starting_stack: 400, // 40 BB => b30_60
                    ending_stack: 390,
                    net_delta: -10,
                    dealt_hole_cards: vec![card("2c"), card("8h")],
                    revealed_mask: 0,
                },
            ],
            timeline: vec![
                HandTimelineEntry {
                    street: Street::Preflop,
                    kind: TimelineEventKind::PostBlind {
                        seat: 0,
                        amount: 5,
                        is_small_blind: true,
                    },
                },
                HandTimelineEntry {
                    street: Street::Preflop,
                    kind: TimelineEventKind::PostBlind {
                        seat: 1,
                        amount: 10,
                        is_small_blind: false,
                    },
                },
                HandTimelineEntry {
                    street: Street::Preflop,
                    kind: TimelineEventKind::RaiseTo { seat: 0, amount: 25 },
                },
                HandTimelineEntry {
                    street: Street::Preflop,
                    kind: TimelineEventKind::Fold { seat: 1 },
                },
                HandTimelineEntry {
                    street: Street::Preflop,
                    kind: TimelineEventKind::PotAward {
                        pot_index: 0,
                        board_index: 0,
                        seat: 0,
                        amount: 15,
                    },
                },
            ],
            fairness_hash: None,
            fairness_runout: Vec::new(),
            fairness_salt: None,
            seed_proof: None,
        };

        let ext = extract_hand_stats(&rec, "tournament");
        assert_eq!(ext.format, "tournament");
        let bb_all = ext
            .player_deltas
            .iter()
            .find(|d| d.scope_kind == "club" && d.user_id == 11 && d.position_bucket == "all" && d.stack_bucket == "all")
            .unwrap();
        assert_eq!(bb_all.counters.fold_bb_vs_steal_opp, 1);
        assert_eq!(bb_all.counters.fold_bb_vs_steal_cnt, 1);
        assert_eq!(bb_all.counters.non_showdown_bb_won_x100, -100);
        assert_eq!(bb_all.counters.showdown_bb_won_x100, 0);

        assert!(ext
            .player_deltas
            .iter()
            .any(|d| d.user_id == 10 && d.stack_bucket == "lt15"));
        assert!(ext
            .player_deltas
            .iter()
            .any(|d| d.user_id == 11 && d.stack_bucket == "b30_60"));
    }

    #[test]
    fn archetypes_exploit_tips_and_leaks_work_deterministically() {
        let mut c = PlayerStatCounters {
            hands_dealt: 100,
            vpip_cnt: 48,
            pfr_cnt: 14,
            saw_flop_cnt: 45,
            wtsd_cnt: 20,
            wsd_cnt: 7,
            postflop_bets_raises: 12,
            postflop_calls: 24,
            postflop_folds: 10,
            fold_cbet_flop_opp: 12,
            fold_cbet_flop_cnt: 9,
            fold_bb_vs_steal_opp: 10,
            fold_bb_vs_steal_cnt: 8,
            limp_opp: 20,
            limp_cnt: 8,
            limp_fold_cnt: 5,
            total_bb_won_x100: -1500,
            ..Default::default()
        };

        assert_eq!(classify_player_archetype(&c, 30), PlayerArchetype::CallingStation);
        assert_eq!(
            compute_derived_metrics(&c).sample_confidence,
            SampleConfidence::Reliable
        );
        let tips = generate_exploit_tips(&c, 30);
        assert!(!tips.is_empty());
        assert!(tips.len() <= 5);
        let leaks = detect_hero_leaks(&c, 30);
        assert!(leaks.len() >= 3);

        // Below min_hands => Unknown / empty
        assert_eq!(classify_player_archetype(&c, 150), PlayerArchetype::Unknown);
        assert!(generate_exploit_tips(&c, 150).is_empty());
        assert!(detect_hero_leaks(&c, 150).is_empty());

        // Tight-aggressive check
        c = PlayerStatCounters {
            hands_dealt: 60,
            vpip_cnt: 14, // 23.3%
            pfr_cnt: 11,  // 18.3%
            postflop_bets_raises: 20,
            postflop_calls: 10,
            ..Default::default()
        };
        assert_eq!(classify_player_archetype(&c, 30), PlayerArchetype::Tag);
        assert_eq!(
            compute_derived_metrics(&c).sample_confidence,
            SampleConfidence::Developing
        );
    }

    #[test]
    fn non_club_hands_emit_only_global_self_and_no_h2h() {
        let rec = base_record(None);
        let ext = extract_hand_stats(&rec, "cash");
        assert!(ext.h2h_deltas.is_empty());
        assert!(ext.player_deltas.iter().all(|d| d.scope_kind == "global_self" && d.scope_id == 0));
    }

    #[test]
    fn threebet_fold_to_3bet_squeeze_checkraise_and_rit_extract_cleanly() {
        let rec = CompletedHandRecord {
            hand_id: HandId(101),
            timestamp_ms: 1_700_000_002_000,
            table_id: TableId(2),
            club_id: Some(ClubId(8)),
            variant: Variant::Plo4,
            small_blind: 10,
            big_blind: 20,
            ante: 0,
            big_blind_ante: false,
            straddle: Some((3, StraddleKind::Utg)),
            is_bomb_pot: false,
            is_double_board: false,
            is_run_it_twice: true,
            dealer_seat: 0,
            board_a: vec![card("2s"), card("5s"), card("9d")],
            board_b: None,
            participants: vec![
                HandParticipantRecord {
                    seat: 0,
                    player_id: UserId(1),
                    display_name: "BTN".to_owned(),
                    starting_stack: 1_500,
                    ending_stack: 1_440,
                    net_delta: -60,
                    dealt_hole_cards: vec![card("As"), card("Ks"), card("Qs"), card("Js")],
                    revealed_mask: 0,
                },
                HandParticipantRecord {
                    seat: 1,
                    player_id: UserId(2),
                    display_name: "SB".to_owned(),
                    starting_stack: 1_500,
                    ending_stack: 1_500,
                    net_delta: 0,
                    dealt_hole_cards: vec![card("3c"), card("4c"), card("5c"), card("6c")],
                    revealed_mask: 0,
                },
                HandParticipantRecord {
                    seat: 2,
                    player_id: UserId(3),
                    display_name: "BB".to_owned(),
                    starting_stack: 1_500,
                    ending_stack: 1_560,
                    net_delta: 60,
                    dealt_hole_cards: vec![card("Ah"), card("Ad"), card("Kd"), card("Qd")],
                    revealed_mask: 0,
                },
                HandParticipantRecord {
                    seat: 3,
                    player_id: UserId(4),
                    display_name: "UTG".to_owned(),
                    starting_stack: 1_500,
                    ending_stack: 1_500,
                    net_delta: 0,
                    dealt_hole_cards: vec![card("7h"), card("8h"), card("9h"), card("Th")],
                    revealed_mask: 0,
                },
            ],
            timeline: vec![
                HandTimelineEntry {
                    street: Street::Preflop,
                    kind: TimelineEventKind::PostBlind {
                        seat: 1,
                        amount: 10,
                        is_small_blind: true,
                    },
                },
                HandTimelineEntry {
                    street: Street::Preflop,
                    kind: TimelineEventKind::PostBlind {
                        seat: 2,
                        amount: 20,
                        is_small_blind: false,
                    },
                },
                HandTimelineEntry {
                    street: Street::Preflop,
                    kind: TimelineEventKind::Straddle {
                        seat: 3,
                        kind: StraddleKind::Utg,
                        amount: 40,
                    },
                },
                HandTimelineEntry {
                    street: Street::Preflop,
                    kind: TimelineEventKind::RaiseTo { seat: 0, amount: 120 },
                },
                HandTimelineEntry {
                    street: Street::Preflop,
                    kind: TimelineEventKind::Call { seat: 1, amount: 110 },
                },
                // BB squeezes (3-bet + squeeze)
                HandTimelineEntry {
                    street: Street::Preflop,
                    kind: TimelineEventKind::RaiseTo { seat: 2, amount: 400 },
                },
                HandTimelineEntry {
                    street: Street::Preflop,
                    kind: TimelineEventKind::Fold { seat: 3 },
                },
                // BTN folds to 3-bet
                HandTimelineEntry {
                    street: Street::Preflop,
                    kind: TimelineEventKind::Fold { seat: 0 },
                },
                HandTimelineEntry {
                    street: Street::Preflop,
                    kind: TimelineEventKind::Call { seat: 1, amount: 280 },
                },
                HandTimelineEntry {
                    street: Street::Flop,
                    kind: TimelineEventKind::BoardDealt {
                        board_index: 0,
                        cards: vec![card("2s"), card("5s"), card("9d")],
                    },
                },
                // SB checks, BB c-bets 200 into ~960 (small sizing <= 40%), SB check-raises to 2000 (overbet)
                HandTimelineEntry {
                    street: Street::Flop,
                    kind: TimelineEventKind::Check { seat: 1 },
                },
                HandTimelineEntry {
                    street: Street::Flop,
                    kind: TimelineEventKind::Bet {
                        seat: 2,
                        amount: 200,
                    },
                },
                HandTimelineEntry {
                    street: Street::Flop,
                    kind: TimelineEventKind::RaiseTo {
                        seat: 1,
                        amount: 2_000,
                    },
                },
                HandTimelineEntry {
                    street: Street::Flop,
                    kind: TimelineEventKind::RitConsent {
                        accepted: true,
                        contenders: vec![1, 2],
                    },
                },
                HandTimelineEntry {
                    street: Street::Flop,
                    kind: TimelineEventKind::PotAward {
                        pot_index: 0,
                        board_index: 0,
                        seat: 2,
                        amount: 1_200,
                    },
                },
            ],
            fairness_hash: None,
            fairness_runout: Vec::new(),
            fairness_salt: None,
            seed_proof: None,
        };

        let ext = extract_hand_stats(&rec, "cash");
        let bb = ext
            .player_deltas
            .iter()
            .find(|d| d.scope_kind == "club" && d.user_id == 3 && d.position_bucket == "all" && d.stack_bucket == "all")
            .unwrap();
        assert_eq!(bb.counters.threebet_cnt, 1);
        assert_eq!(bb.counters.squeeze_cnt, 1);
        assert_eq!(bb.counters.bet_size_small_cnt, 1);
        assert_eq!(bb.counters.rit_offered_cnt, 1);
        assert_eq!(bb.counters.rit_accepted_cnt, 1);

        let btn = ext
            .player_deltas
            .iter()
            .find(|d| d.scope_kind == "club" && d.user_id == 1 && d.position_bucket == "all" && d.stack_bucket == "all")
            .unwrap();
        assert_eq!(btn.counters.fold_to_3bet_opp, 1);
        assert_eq!(btn.counters.fold_to_3bet_cnt, 1);

        let sb = ext
            .player_deltas
            .iter()
            .find(|d| d.scope_kind == "club" && d.user_id == 2 && d.position_bucket == "all" && d.stack_bucket == "all")
            .unwrap();
        assert_eq!(sb.counters.xr_flop_opp, 1);
        assert_eq!(sb.counters.xr_flop_cnt, 1);
        assert_eq!(sb.counters.bet_size_overbet_cnt, 1);

        let utg = ext
            .player_deltas
            .iter()
            .find(|d| d.scope_kind == "club" && d.user_id == 4 && d.position_bucket == "all" && d.stack_bucket == "all")
            .unwrap();
        assert_eq!(utg.counters.straddle_cnt, 1);
    }
}
