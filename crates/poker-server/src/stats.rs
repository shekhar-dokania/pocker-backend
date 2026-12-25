//! Server service for Player & Opponent Stats ("Table Intel & Smart HUD").
//!
//! All metrics reflect **Play Chips** outcomes (`Virtual Chip Win Rate`, `BB/100`,
//! **No Cash Value**). Opponent stats are strictly club-scoped and suppressed when a club's
//! `allow_opponent_hud` guardrail is `false`. Pro fields are omitted server-side for Free callers.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, RwLock};

use poker_billing::{BillingError, BillingPort, UserId as BillingUserId};
use poker_core::{CompletedHandRecord, HandId};
use poker_history::{
    classify_player_archetype, compute_derived_metrics, detect_hero_leaks, extract_hand_stats,
    generate_exploit_tips, DerivedPlayerMetrics, ExploitTip, H2hStatCounters, HeroLeak,
    PlayerArchetype, PlayerStatCounters, SampleConfidence, ShowdownSampleRecord,
};
use poker_pg::{
    PgStatsRepo, PlayerBucketRow, PlayerNoteRecord, StatsEntitlementRecord, StatsRepoError,
    TournamentCareerSummary, MAX_SHOWDOWN_SAMPLES_PER_USER_CLUB,
};
use serde::{Deserialize, Serialize};

use crate::remote_config::RemoteStatsConfig;

/// Compliance notice included in stats API responses.
pub const STATS_COMPLIANCE_NOTICE: &str =
    "Play Chips analytics only — No Cash Value. Virtual Chip Win Rate and BB/100 reflect historical play only.";

/// Free-tier allowed color tags for player notes.
const FREE_NOTE_COLORS: &[&str] = &["none", "red", "green", "blue"];

/// Pro-tier allowed color tags for player notes.
const PRO_NOTE_COLORS: &[&str] = &["none", "red", "green", "yellow", "blue", "purple"];

/// Maximum Unicode character length for private note text.
pub const MAX_NOTE_TEXT_CHARS: usize = 280;

/// Service errors surfaced by [`StatsService`] and mapped to HTTP status codes in `http_api.rs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StatsServiceError {
    /// Invalid request parameter or payload.
    BadRequest(String),
    /// Caller lacks active Pro entitlement for the requested feature.
    ProRequired(String),
    /// Insufficient Hosting Credits to redeem the requested Pro pass.
    InsufficientCredits {
        /// Available centi-credits.
        available_centi: u64,
        /// Required centi-credits.
        required_centi: u64,
    },
    /// Hosting Credit wallet is delinquent (e.g., pending chargeback or reversal).
    WalletDelinquent,
    /// Unexpected internal or database failure.
    Internal(String),
}

/// Credit-wallet pass pricing option returned in entitlement payloads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreditPassOption {
    /// Pass duration key (`"24h"`, `"7d"`, or `"30d"`).
    pub pass_kind: String,
    /// Cost in centi-credits (from Remote Config).
    pub cost_centi: u64,
    /// Pass duration in seconds.
    pub duration_secs: u64,
}

/// Serialized Stats Pro entitlement state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntitlementView {
    /// Whether the caller currently holds active Pro access.
    pub is_pro: bool,
    /// Stored tier (`"free"|"trial"|"credit_pass"|"apple_sub"|"google_sub"`).
    pub tier: String,
    /// Effective active entitlement source (`"free"|"trial"|"credit_pass"|"apple_sub"|"google_sub"`).
    pub source: String,
    /// Active Pro expiration timestamp (epoch seconds), or `None` when Free.
    pub expires_at_secs: Option<u64>,
    /// Whether the one-time free trial can still be activated.
    pub trial_available: bool,
    /// Whether the one-time free trial has already been consumed.
    pub trial_used: bool,
    /// Whether the user is currently inside an active free trial window.
    pub trial_active: bool,
    /// Epoch seconds when the trial began, if ever started.
    pub trial_started_at_secs: Option<u64>,
    /// Expiration timestamp of the trial or credit pass (epoch seconds), if any.
    pub pass_expires_at_secs: Option<u64>,
    /// Future store subscription provider slot (`"apple_sub"` | `"google_sub"`).
    pub sub_provider: Option<String>,
    /// Future store subscription status slot.
    pub sub_status: Option<String>,
    /// Future store subscription expiration timestamp slot (epoch seconds).
    pub sub_expires_at_secs: Option<u64>,
    /// Available Hosting Credit pass options priced via Remote Config.
    pub credit_passes: Vec<CreditPassOption>,
    /// Reserved monthly subscription SKU from Remote Config.
    pub pro_monthly_sku: String,
    /// Reserved annual subscription SKU from Remote Config.
    pub pro_annual_sku: String,
    /// Play-chip compliance notice.
    pub compliance_notice: String,
}

/// Response payload returned after applying a verified store subscription receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantSubscriptionResponse {
    /// `true` if this receipt was newly applied; `false` on an exact or stale idempotent replay.
    pub applied: bool,
    /// `true` if this call replayed a previously applied receipt state.
    pub idempotent_replay: bool,
    /// Resulting entitlement state.
    #[serde(flatten)]
    pub entitlement: EntitlementView,
}

/// Response payload for `POST /v1/stats/trial`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrialActivationResponse {
    /// `true` if the trial was newly activated; `false` if already used earlier.
    pub activated: bool,
    /// Resulting entitlement state.
    #[serde(flatten)]
    pub entitlement: EntitlementView,
}

/// Response payload for `POST /v1/stats/redeem-pass`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedeemPassResponse {
    /// Redeemed pass key (`"24h"`, `"7d"`, or `"30d"`).
    pub pass_kind: String,
    /// Centi-credits debited (`0` on idempotent replay).
    pub charged_centi: u64,
    /// Remaining Hosting Credit balance in centi-credits.
    pub balance_after_centi: u64,
    /// Whether this response replayed a prior idempotency key.
    pub idempotent_replay: bool,
    /// Updated entitlement state.
    pub entitlement: EntitlementView,
}

/// Archetype badge summary returned in API responses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchetypeView {
    /// Stable snake-case key (e.g. `"tag"`).
    pub key: String,
    /// Display label (e.g. `"TAG"`).
    pub label: String,
    /// Plain-English summary of historical tendencies.
    pub summary: String,
}

impl From<PlayerArchetype> for ArchetypeView {
    fn from(a: PlayerArchetype) -> Self {
        Self {
            key: a.key().to_owned(),
            label: a.label().to_owned(),
            summary: a.summary().to_owned(),
        }
    }
}

/// Free-tier core stats bundle.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BasicStatsView {
    /// Voluntarily Put In Pot percentage.
    pub vpip: f64,
    /// Preflop Raise percentage.
    pub pfr: f64,
    /// Went To Showdown percentage.
    pub wtsd: Option<f64>,
    /// Won At Showdown percentage.
    pub wsd: Option<f64>,
    /// Won When Saw Flop percentage.
    pub wwsf: Option<f64>,
    /// Virtual Chip Win Rate in `BB/100` (`Play Chips`, No Cash Value).
    pub bb_per_100: f64,
    /// Postflop Aggression Factor.
    pub af: Option<f64>,
    /// Postflop Aggression Frequency percentage.
    pub afq: Option<f64>,
}

/// Pro-tier advanced frequency metrics bundle.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AdvancedStatsView {
    /// Preflop 3-bet percentage.
    pub threebet_pct: Option<f64>,
    /// Fold to preflop 3-bet percentage.
    pub fold_to_3bet_pct: Option<f64>,
    /// Preflop 4-bet percentage.
    pub fourbet_pct: Option<f64>,
    /// Preflop limp percentage.
    pub limp_pct: Option<f64>,
    /// Preflop limp-fold percentage.
    pub limp_fold_pct: Option<f64>,
    /// Attempt-to-steal percentage.
    pub ats_pct: Option<f64>,
    /// Fold BB vs steal percentage.
    pub fold_bb_vs_steal_pct: Option<f64>,
    /// Preflop squeeze percentage.
    pub squeeze_pct: Option<f64>,
    /// Straddle percentage of hands dealt.
    pub straddle_pct: f64,
    /// Flops seen percentage of hands dealt.
    pub saw_flop_pct: f64,
    /// Flop c-bet percentage.
    pub cbet_flop_pct: Option<f64>,
    /// Fold to flop c-bet percentage.
    pub fold_cbet_flop_pct: Option<f64>,
    /// Flop check-raise percentage.
    pub xr_flop_pct: Option<f64>,
    /// Turn double-barrel percentage.
    pub turn_barrel_pct: Option<f64>,
    /// Fold to turn barrel percentage.
    pub fold_turn_barrel_pct: Option<f64>,
    /// River bet percentage.
    pub river_bet_pct: Option<f64>,
    /// Fold to river bet percentage.
    pub fold_river_bet_pct: Option<f64>,
    /// Flop donk bet percentage.
    pub donk_flop_pct: Option<f64>,
    /// Revealed river showdown bluff percentage.
    pub river_bluff_pct: Option<f64>,
    /// Run It Twice acceptance percentage.
    pub rit_accept_pct: Option<f64>,
}

/// Pro-tier position breakdown row.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PositionBreakdownRow {
    /// Position bucket (`"ep"|"mp"|"co"|"btn"|"sb"|"bb"`).
    pub position: String,
    /// Hands dealt from this position.
    pub hands_dealt: u64,
    /// VPIP percentage.
    pub vpip: f64,
    /// PFR percentage.
    pub pfr: f64,
    /// 3-bet percentage.
    pub threebet_pct: Option<f64>,
    /// Attempt-to-steal percentage.
    pub ats_pct: Option<f64>,
    /// Virtual Chip Win Rate in `BB/100`.
    pub bb_per_100: f64,
}

/// Pro-tier effective stack breakdown row.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StackBreakdownRow {
    /// Stack bucket (`"lt15"|"b15_30"|"b30_60"|"b60_100"|"gt100"`).
    pub stack_bucket: String,
    /// Hands dealt in this stack band.
    pub hands_dealt: u64,
    /// VPIP percentage.
    pub vpip: f64,
    /// PFR percentage.
    pub pfr: f64,
    /// 3-bet percentage.
    pub threebet_pct: Option<f64>,
    /// Virtual Chip Win Rate in `BB/100`.
    pub bb_per_100: f64,
}

/// Pro-tier postflop bet sizing distribution.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BetSizingView {
    /// Count of bets/raises sized `<= 40%` pot.
    pub small_cnt: u64,
    /// Count of bets/raises sized `41..=75%` pot.
    pub med_cnt: u64,
    /// Count of bets/raises sized `76..=100%` pot.
    pub large_cnt: u64,
    /// Count of overbets (`> 100%` pot).
    pub overbet_cnt: u64,
    /// Small sizing share percentage.
    pub small_pct: Option<f64>,
    /// Medium sizing share percentage.
    pub med_pct: Option<f64>,
    /// Large sizing share percentage.
    pub large_pct: Option<f64>,
    /// Overbet sizing share percentage.
    pub overbet_pct: Option<f64>,
}

/// Pro-tier showdown vs non-showdown `BB/100` profit split.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProfitSplitView {
    /// Total net `BB * 100` (`Play Chips`, No Cash Value).
    pub total_bb_won_x100: i64,
    /// Showdown net `BB * 100`.
    pub showdown_bb_won_x100: i64,
    /// Non-showdown net `BB * 100`.
    pub non_showdown_bb_won_x100: i64,
    /// Total Virtual Chip Win Rate in `BB/100`.
    pub bb_per_100: f64,
    /// Showdown Virtual Chip Win Rate in `BB/100`.
    pub showdown_bb_per_100: f64,
    /// Non-showdown Virtual Chip Win Rate in `BB/100`.
    pub non_showdown_bb_per_100: f64,
}

/// Pro-tier head-to-head view against an opponent inside a club scope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct H2hView {
    /// Total hands played together.
    pub hands_together: u64,
    /// Hero's cumulative net Play Chips across shared hands.
    pub hero_net_chips: i64,
    /// Hero's net `BB/100` across shared hands.
    pub hero_net_bb_per_100: f64,
    /// Largest net Play Chips gain by hero in a shared hand.
    pub biggest_pot_won: i64,
    /// Largest net Play Chips loss magnitude by hero in a shared hand.
    pub biggest_pot_lost: i64,
    /// Hero 3-bet percentage vs villain's opens.
    pub hero_3bet_vs_pct: Option<f64>,
    /// Hero flop c-bet success percentage against villain.
    pub hero_cbet_win_pct: Option<f64>,
    /// Observed villain river showdown bluff percentage.
    pub villain_river_bluff_pct: Option<f64>,
}

/// Private note projection with Pro-redacted `note_text`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoteView {
    /// Color tag (`"none"|"red"|"green"|"yellow"|"blue"|"purple"`).
    pub color_tag: String,
    /// Private note text (omitted for Free callers).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note_text: Option<String>,
    /// Last update timestamp in milliseconds.
    pub updated_at_ms: u64,
}

/// Response payload for `PUT /v1/stats/notes/{target_user_id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpsertNoteResponse {
    /// Author user ID.
    pub owner_user_id: u64,
    /// Subject user ID.
    pub target_user_id: u64,
    /// Saved color tag.
    pub color_tag: String,
    /// Saved private note text (omitted for Free callers).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note_text: Option<String>,
    /// Update timestamp in milliseconds.
    pub updated_at_ms: u64,
    /// Whether the caller currently holds Pro access.
    pub is_pro: bool,
}

/// Response payload for `GET /v1/stats/me`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SelfStatsResponse {
    /// Caller user ID.
    pub user_id: u64,
    /// Scope kind (`"global_self"` or `"club"`).
    pub scope_kind: String,
    /// Optional club filter ID.
    pub club_id: Option<u64>,
    /// Normalized variant filter (`"all"`, `"Nlh"`, `"Plo4"`, `"Plo5"`, or `"Roe"`).
    pub variant: String,
    /// Normalized format filter (`"all"`, `"cash"`, or `"tournament"`).
    pub format: String,
    /// Whether caller has active Pro entitlement.
    pub is_pro: bool,
    /// Whether Pro fields were redacted server-side.
    pub pro_locked: bool,
    /// Total hands dealt in this scope/filter.
    pub hands_dealt: u64,
    /// Sample reliability label (`"low"|"developing"|"reliable"`).
    pub sample_confidence: String,
    /// Free-tier basic stats.
    pub basics: BasicStatsView,
    /// Historical style archetype.
    pub archetype: ArchetypeView,
    /// Tournament career summary (`Play Chips`, No Cash Value).
    pub tournament_career: TournamentCareerSummary,
    /// Pro-only advanced stats (omitted for Free callers).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub advanced: Option<AdvancedStatsView>,
    /// Pro-only positional breakdown (omitted for Free callers).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub by_position: Option<Vec<PositionBreakdownRow>>,
    /// Pro-only stack depth breakdown (omitted for Free callers).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub by_stack: Option<Vec<StackBreakdownRow>>,
    /// Pro-only postflop bet sizing distribution (omitted for Free callers).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sizing: Option<BetSizingView>,
    /// Pro-only showdown vs non-showdown profit split (omitted for Free callers).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profit_split: Option<ProfitSplitView>,
    /// Pro-only self-leak diagnostics (omitted for Free callers).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub leaks: Option<Vec<HeroLeak>>,
    /// Pro-only revealed showdown samples (omitted for Free callers).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub showdowns: Option<Vec<ShowdownSampleRecord>>,
    /// Play-chip compliance notice.
    pub compliance_notice: String,
}

/// One seated player entry inside `GET /v1/stats/table/{table_id}/hud`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TableHudPlayerView {
    /// Seat index (`0..max_seats`).
    pub seat: u8,
    /// Player user ID.
    pub user_id: u64,
    /// Display name snapshot at the table.
    pub display_name: String,
    /// `true` when this seat belongs to the authenticated caller.
    pub is_self: bool,
    /// `true` when opponent stats were suppressed by `hud_allowed=false`.
    pub stats_suppressed: bool,
    /// `true` when caller is Free (Pro fields omitted server-side).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pro_locked: Option<bool>,
    /// Caller's own private note for this seat (never suppressed by club HUD setting).
    pub note: Option<NoteView>,
    /// Hands dealt (omitted for opponents when `hud_allowed=false`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hands_dealt: Option<u64>,
    /// Sample confidence label (omitted for opponents when `hud_allowed=false`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sample_confidence: Option<String>,
    /// VPIP percentage (omitted for opponents when `hud_allowed=false`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vpip: Option<f64>,
    /// PFR percentage (omitted for opponents when `hud_allowed=false`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pfr: Option<f64>,
    /// Historical archetype badge (omitted for opponents when `hud_allowed=false`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub archetype: Option<ArchetypeView>,
    /// Postflop Aggression Factor (self or Pro only; omitted for Free opponents and when suppressed).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub af: Option<f64>,
    /// Pro-only 3-bet percentage.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub threebet_pct: Option<f64>,
    /// Pro-only flop c-bet percentage.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cbet_flop_pct: Option<f64>,
    /// Pro-only fold to flop c-bet percentage.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fold_cbet_flop_pct: Option<f64>,
    /// Pro-only fold BB vs steal percentage.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fold_bb_vs_steal_pct: Option<f64>,
    /// Pro-only revealed river bluff percentage.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub river_bluff_pct: Option<f64>,
    /// Pro-only WTSD percentage.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wtsd: Option<f64>,
    /// Pro-only W$SD percentage.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wsd: Option<f64>,
}

/// Response payload for `GET /v1/stats/table/{table_id}/hud`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TableHudResponse {
    /// Table identifier.
    pub table_id: u64,
    /// Optional club identifier (`None` for standalone/quick-seat tables).
    pub club_id: Option<u64>,
    /// Table variant string (`"Nlh"`, `"Plo4"`, `"Plo5"`, or `"Roe"`).
    pub variant: String,
    /// Table format (`"cash"` or `"tournament"`).
    pub format: String,
    /// Whether the club's guardrail allows opponent HUD (`false` for non-club tables).
    pub club_hud_enabled: bool,
    /// Effective permission for opponent HUD at this table.
    pub hud_allowed: bool,
    /// Whether the caller currently holds Pro access.
    pub is_pro: bool,
    /// Seated player HUD summaries ordered by seat index.
    pub players: Vec<TableHudPlayerView>,
    /// Play-chip compliance notice.
    pub compliance_notice: String,
}

/// Response payload for `GET /v1/stats/players/{target_user_id}`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PlayerProfileResponse {
    /// Subject player user ID.
    pub target_user_id: u64,
    /// Club scope identifier (`None` only when viewing self globally).
    pub club_id: Option<u64>,
    /// Normalized variant filter (`"all"`, `"Nlh"`, `"Plo4"`, `"Plo5"`, or `"Roe"`).
    pub variant: String,
    /// `true` if `target_user_id` is the authenticated caller.
    pub is_self: bool,
    /// Whether opponent HUD & stats are allowed in this scope.
    pub hud_allowed: bool,
    /// Whether opponent stats were suppressed by `hud_allowed=false`.
    pub stats_suppressed: bool,
    /// Whether caller has active Pro entitlement.
    pub is_pro: bool,
    /// Whether Pro fields were redacted server-side.
    pub pro_locked: bool,
    /// Caller's private note on this player (always preserved even when `hud_allowed=false`).
    pub note: Option<NoteView>,
    /// Hands dealt (omitted when `stats_suppressed=true`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hands_dealt: Option<u64>,
    /// Sample reliability label (omitted when `stats_suppressed=true`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sample_confidence: Option<String>,
    /// Free-tier basic stats (omitted when `stats_suppressed=true`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub basics: Option<BasicStatsView>,
    /// Historical archetype badge (omitted when `stats_suppressed=true`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub archetype: Option<ArchetypeView>,
    /// Pro-only advanced stats (omitted for Free callers and when suppressed).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub advanced: Option<AdvancedStatsView>,
    /// Pro-only positional breakdown (omitted for Free callers and when suppressed).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub by_position: Option<Vec<PositionBreakdownRow>>,
    /// Pro-only stack depth breakdown (omitted for Free callers and when suppressed).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub by_stack: Option<Vec<StackBreakdownRow>>,
    /// Pro-only postflop bet sizing distribution (omitted for Free callers and when suppressed).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sizing: Option<BetSizingView>,
    /// Pro-only showdown vs non-showdown profit split (omitted for Free callers and when suppressed).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profit_split: Option<ProfitSplitView>,
    /// Pro-only head-to-head breakdown (omitted for self, Free callers, and when suppressed).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub h2h: Option<H2hView>,
    /// Pro-only plain-English historical exploit tips (omitted for Free callers and when suppressed).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exploit_tips: Option<Vec<ExploitTip>>,
    /// Pro-only revealed showdown samples (omitted for Free callers and when suppressed).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub showdowns: Option<Vec<ShowdownSampleRecord>>,
    /// Play-chip compliance notice.
    pub compliance_notice: String,
}

type BucketKey = (String, i64, u64, String, String, String, String);
type H2hKey = (String, i64, u64, u64, String);

#[derive(Default)]
struct InMemoryStatsStore {
    ingested_hands: HashSet<u64>,
    hand_participants: HashMap<u64, HashSet<u64>>,
    buckets: HashMap<BucketKey, PlayerStatCounters>,
    h2h: HashMap<H2hKey, H2hStatCounters>,
    showdowns: HashMap<(u64, Option<u64>), Vec<ShowdownSampleRecord>>,
    notes: HashMap<(u64, u64), PlayerNoteRecord>,
    entitlements: HashMap<u64, StatsEntitlementRecord>,
    club_hud_overrides: HashMap<u64, bool>,
}

/// Hybrid PostgreSQL / in-memory service backing all `/v1/stats/*` endpoints.
pub struct StatsService {
    pg_stats: Option<Arc<PgStatsRepo>>,
    memory: RwLock<InMemoryStatsStore>,
}

impl StatsService {
    /// Creates a new [`StatsService`] backed by PostgreSQL when `pg_stats` is `Some`, or
    /// strictly in-memory otherwise (used by integration tests).
    pub fn new(pg_stats: Option<Arc<PgStatsRepo>>) -> Self {
        Self {
            pg_stats,
            memory: RwLock::new(InMemoryStatsStore::default()),
        }
    }

    /// Returns `true` if backed by PostgreSQL.
    #[must_use]
    pub fn is_pg_backed(&self) -> bool {
        self.pg_stats.is_some()
    }

    /// Records a completed hand in the in-memory fallback store (idempotent per `(table_id, hand_id)`).
    pub fn ingest_hand_in_memory(&self, record: &CompletedHandRecord, format: &str) {
        if self.pg_stats.is_some() {
            return;
        }
        let synthetic_id = (record.table_id.0 << 32) | (record.hand_id.0 & 0xFFFF_FFFF);
        let mut global_record = record.clone();
        global_record.hand_id = HandId(synthetic_id);
        let extracted = extract_hand_stats(&global_record, format);

        let Ok(mut store) = self.memory.write() else {
            return;
        };
        if !store.ingested_hands.insert(synthetic_id) {
            return;
        }
        let participants: HashSet<u64> = record.participants.iter().map(|p| p.player_id.0).collect();
        store.hand_participants.insert(synthetic_id, participants);

        for delta in extracted.player_deltas {
            let key = (
                delta.scope_kind,
                delta.scope_id,
                delta.user_id,
                delta.variant,
                delta.format,
                delta.position_bucket,
                delta.stack_bucket,
            );
            store
                .buckets
                .entry(key)
                .or_default()
                .merge_from(&delta.counters);
        }
        for h2h in extracted.h2h_deltas {
            let key = (
                h2h.scope_kind,
                h2h.scope_id,
                h2h.hero_user_id,
                h2h.villain_user_id,
                h2h.variant,
            );
            store.h2h.entry(key).or_default().merge_from(&h2h.counters);
        }
        for sample in extracted.showdown_samples {
            let list = store
                .showdowns
                .entry((sample.user_id, sample.club_id))
                .or_default();
            if !list.iter().any(|s| s.hand_id == sample.hand_id) {
                list.push(sample);
                list.sort_by(|a, b| b.timestamp_ms.cmp(&a.timestamp_ms).then(b.hand_id.cmp(&a.hand_id)));
                list.truncate(MAX_SHOWDOWN_SAMPLES_PER_USER_CLUB as usize);
            }
        }
    }

    /// Stores an in-memory `allow_opponent_hud` override for a club (used when `pg_club` is `None`).
    pub fn set_club_hud_allowed_override(&self, club_id: u64, allowed: bool) {
        if let Ok(mut store) = self.memory.write() {
            store.club_hud_overrides.insert(club_id, allowed);
        }
    }

    /// Reads an in-memory `allow_opponent_hud` override for a club, if set.
    #[must_use]
    pub fn club_hud_allowed_override(&self, club_id: u64) -> Option<bool> {
        self.memory
            .read()
            .ok()
            .and_then(|s| s.club_hud_overrides.get(&club_id).copied())
    }

    /// Loads a user's entitlement view computed at `now_secs`.
    pub async fn get_entitlement(
        &self,
        user_id: u64,
        cfg: &RemoteStatsConfig,
        now_secs: u64,
    ) -> Result<EntitlementView, StatsServiceError> {
        let rec = self.load_entitlement_record(user_id).await?;
        Ok(build_entitlement_view(&rec, cfg, now_secs))
    }

    /// Activates the one-time free trial for `user_id` if unused.
    pub async fn activate_trial(
        &self,
        user_id: u64,
        cfg: &RemoteStatsConfig,
        now_secs: u64,
    ) -> Result<TrialActivationResponse, StatsServiceError> {
        let (rec, activated) = if let Some(pg) = &self.pg_stats {
            pg.activate_trial(user_id, cfg.pro_trial_days, now_secs)
                .await
                .map_err(StatsServiceError::Internal)?
        } else {
            let mut store = self
                .memory
                .write()
                .map_err(|_| StatsServiceError::Internal("stats lock poisoned".to_owned()))?;
            let entry = store
                .entitlements
                .entry(user_id)
                .or_insert_with(|| StatsEntitlementRecord::free(user_id));
            if entry.trial_used {
                (entry.clone(), false)
            } else {
                let end = entry
                    .pass_expires_at_secs
                    .unwrap_or(0)
                    .max(now_secs)
                    .saturating_add(cfg.pro_trial_days.max(1).saturating_mul(86_400));
                entry.tier = "trial".to_owned();
                entry.trial_started_at_secs = Some(now_secs);
                entry.trial_used = true;
                entry.pass_expires_at_secs = Some(end);
                entry.updated_at_secs = now_secs;
                (entry.clone(), true)
            }
        };

        Ok(TrialActivationResponse {
            activated,
            entitlement: build_entitlement_view(&rec, cfg, now_secs),
        })
    }

    /// Atomically redeems a Hosting Credit pass (`"24h"`, `"7d"`, or `"30d"`) for Pro access.
    #[allow(clippy::too_many_arguments)]
    pub async fn redeem_credit_pass(
        &self,
        billing: &dyn BillingPort,
        user_id: u64,
        pass_kind: &str,
        idempotency_key: Option<String>,
        cfg: &RemoteStatsConfig,
        now_secs: u64,
    ) -> Result<RedeemPassResponse, StatsServiceError> {
        let normalized = pass_kind.trim().to_ascii_lowercase();
        let (cost_centi, duration_secs) = match normalized.as_str() {
            "24h" => (cfg.credit_pass_24h_cost_centi, 86_400u64),
            "7d" => (cfg.credit_pass_7d_cost_centi, 7 * 86_400u64),
            "30d" => (cfg.credit_pass_30d_cost_centi, 30 * 86_400u64),
            _ => {
                return Err(StatsServiceError::BadRequest(
                    "pass_kind must be one of '24h', '7d', or '30d'".to_owned(),
                ));
            }
        };
        let idem_key = idempotency_key
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("stats_pass:{user_id}:{normalized}:{now_secs}"));

        if let Some(pg) = &self.pg_stats {
            let outcome = pg
                .redeem_credit_pass(
                    user_id,
                    &normalized,
                    cost_centi,
                    duration_secs,
                    &idem_key,
                    now_secs,
                )
                .await
                .map_err(|err| match err {
                    StatsRepoError::InsufficientCredits {
                        available_centi,
                        required_centi,
                    } => StatsServiceError::InsufficientCredits {
                        available_centi,
                        required_centi,
                    },
                    StatsRepoError::WalletDelinquent => StatsServiceError::WalletDelinquent,
                    StatsRepoError::Database(m) => StatsServiceError::Internal(m),
                })?;
            return Ok(RedeemPassResponse {
                pass_kind: normalized,
                charged_centi: outcome.charged_centi,
                balance_after_centi: outcome.balance_after_centi,
                idempotent_replay: outcome.idempotent_replay,
                entitlement: build_entitlement_view(&outcome.entitlement, cfg, now_secs),
            });
        }

        let (balance_after, idempotent_replay) = billing
            .debit_credits(
                BillingUserId::from(user_id.to_string()),
                cost_centi,
                format!("Table Intel Pro Pass ({normalized})"),
                idem_key,
                now_secs,
            )
            .await
            .map_err(|err| match err {
                BillingError::InsufficientCredits {
                    available,
                    required,
                    ..
                } => StatsServiceError::InsufficientCredits {
                    available_centi: available,
                    required_centi: required,
                },
                other => StatsServiceError::Internal(format!("billing debit failed: {other:?}")),
            })?;

        let ent = {
            let mut store = self
                .memory
                .write()
                .map_err(|_| StatsServiceError::Internal("stats lock poisoned".to_owned()))?;
            let entry = store
                .entitlements
                .entry(user_id)
                .or_insert_with(|| StatsEntitlementRecord::free(user_id));
            if !idempotent_replay {
                let active_sub_exp = if entry.sub_status.as_deref() == Some("active") {
                    entry.sub_expires_at_secs.unwrap_or(0)
                } else {
                    0
                };
                let base = now_secs
                    .max(entry.pass_expires_at_secs.unwrap_or(0))
                    .max(active_sub_exp);
                entry.tier = "credit_pass".to_owned();
                entry.pass_expires_at_secs = Some(base.saturating_add(duration_secs));
                entry.updated_at_secs = now_secs;
            }
            entry.clone()
        };

        Ok(RedeemPassResponse {
            pass_kind: normalized,
            charged_centi: if idempotent_replay { 0 } else { cost_centi },
            balance_after_centi: balance_after,
            idempotent_replay,
            entitlement: build_entitlement_view(&ent, cfg, now_secs),
        })
    }

    /// Applies a verified store subscription receipt (`pro_monthly_sku` or `pro_annual_sku`)
    /// idempotently by `(provider, original_tx_id)`.
    #[allow(clippy::too_many_arguments)]
    pub async fn grant_subscription_entitlement(
        &self,
        user_id: u64,
        provider: &str,
        product_id: &str,
        original_tx_id: &str,
        expires_at_secs: u64,
        status: &str,
        cfg: &RemoteStatsConfig,
        now_secs: u64,
    ) -> Result<GrantSubscriptionResponse, StatsServiceError> {
        let provider = provider.trim();
        if !matches!(provider, "apple_sub" | "google_sub") {
            return Err(StatsServiceError::BadRequest(
                "provider must be 'apple_sub' or 'google_sub'".to_owned(),
            ));
        }
        let status = status.trim();
        if !matches!(status, "active" | "grace" | "expired" | "revoked") {
            return Err(StatsServiceError::BadRequest(
                "status must be 'active', 'grace', 'expired', or 'revoked'".to_owned(),
            ));
        }
        let product_id = product_id.trim();
        let monthly = cfg.pro_monthly_sku.trim();
        let annual = cfg.pro_annual_sku.trim();
        let sku_allowed = (!monthly.is_empty() && product_id == monthly)
            || (!annual.is_empty() && product_id == annual);
        if product_id.is_empty() || !sku_allowed {
            return Err(StatsServiceError::BadRequest(
                "product_id must match configured pro_monthly_sku or pro_annual_sku".to_owned(),
            ));
        }
        let original_tx_id = original_tx_id.trim();
        if original_tx_id.is_empty() {
            return Err(StatsServiceError::BadRequest(
                "original_tx_id must be non-empty".to_owned(),
            ));
        }

        let (rec, applied) = if let Some(pg) = &self.pg_stats {
            pg.grant_subscription_entitlement(
                user_id,
                provider,
                product_id,
                original_tx_id,
                expires_at_secs,
                status,
                now_secs,
            )
            .await
            .map_err(|msg| {
                if msg.contains("already bound to another user") {
                    StatsServiceError::BadRequest(msg)
                } else {
                    StatsServiceError::Internal(msg)
                }
            })?
        } else {
            let mut store = self
                .memory
                .write()
                .map_err(|_| StatsServiceError::Internal("stats lock poisoned".to_owned()))?;
            let bound_other = store.entitlements.iter().any(|(&uid, rec)| {
                uid != user_id
                    && rec.sub_provider.as_deref() == Some(provider)
                    && rec.sub_original_tx_id.as_deref() == Some(original_tx_id)
            });
            if bound_other {
                return Err(StatsServiceError::BadRequest(
                    "subscription transaction is already bound to another user".to_owned(),
                ));
            }
            let entry = store
                .entitlements
                .entry(user_id)
                .or_insert_with(|| StatsEntitlementRecord::free(user_id));
            let same_tx = entry.sub_provider.as_deref() == Some(provider)
                && entry.sub_original_tx_id.as_deref() == Some(original_tx_id);
            let exact_replay = same_tx
                && entry.sub_product_id.as_deref() == Some(product_id)
                && entry.sub_expires_at_secs == Some(expires_at_secs)
                && entry.sub_status.as_deref() == Some(status);
            let stale_renewal = same_tx
                && entry.sub_product_id.as_deref() == Some(product_id)
                && matches!(status, "active" | "grace")
                && matches!(entry.sub_status.as_deref(), Some("active" | "grace"))
                && entry.sub_expires_at_secs.unwrap_or(0) >= expires_at_secs;

            if exact_replay || stale_renewal {
                (entry.clone(), false)
            } else {
                entry.tier = if matches!(status, "active" | "grace") {
                    provider.to_owned()
                } else if entry.pass_expires_at_secs.is_some_and(|exp| exp > now_secs) {
                    if entry.tier == "trial" {
                        "trial".to_owned()
                    } else {
                        "credit_pass".to_owned()
                    }
                } else {
                    "free".to_owned()
                };
                entry.sub_provider = Some(provider.to_owned());
                entry.sub_product_id = Some(product_id.to_owned());
                entry.sub_original_tx_id = Some(original_tx_id.to_owned());
                entry.sub_expires_at_secs = Some(expires_at_secs);
                entry.sub_status = Some(status.to_owned());
                entry.updated_at_secs = now_secs;
                (entry.clone(), true)
            }
        };

        Ok(GrantSubscriptionResponse {
            applied,
            idempotent_replay: !applied,
            entitlement: build_entitlement_view(&rec, cfg, now_secs),
        })
    }

    /// Applies an authoritative store webhook lifecycle transition (`"active"`, `"grace"`,
    /// `"expired"`, or `"revoked"`) to a matching subscription in `stats_entitlements`.
    ///
    /// Accepts multiple candidate identifiers (`tx_identifiers`) such as Apple
    /// `(originalTransactionId, transactionId)` or Google `(purchaseToken, sha256(purchaseToken), orderId)`.
    /// Returns `Ok(false)` cleanly when no matching subscription exists.
    pub async fn apply_subscription_webhook_status(
        &self,
        provider: &str,
        tx_identifiers: &[String],
        status: &str,
        expires_at_secs: Option<u64>,
        now_secs: u64,
    ) -> Result<bool, StatsServiceError> {
        let provider = provider.trim();
        if !matches!(provider, "apple_sub" | "google_sub") {
            return Err(StatsServiceError::BadRequest(
                "provider must be 'apple_sub' or 'google_sub'".to_owned(),
            ));
        }
        let status = status.trim();
        if !matches!(status, "active" | "grace" | "expired" | "revoked") {
            return Err(StatsServiceError::BadRequest(
                "status must be 'active', 'grace', 'expired', or 'revoked'".to_owned(),
            ));
        }
        let mut ids: Vec<String> = tx_identifiers
            .iter()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect();
        ids.sort();
        ids.dedup();
        if ids.is_empty() {
            return Ok(false);
        }

        if let Some(pg) = &self.pg_stats {
            return pg
                .apply_subscription_webhook_status(provider, &ids, status, expires_at_secs, now_secs)
                .await
                .map_err(StatsServiceError::Internal);
        }

        let mut store = self
            .memory
            .write()
            .map_err(|_| StatsServiceError::Internal("stats lock poisoned".to_owned()))?;
        let Some(entry) = store.entitlements.values_mut().find(|rec| {
            rec.sub_provider.as_deref() == Some(provider)
                && rec
                    .sub_original_tx_id
                    .as_deref()
                    .is_some_and(|tx_id| ids.iter().any(|candidate| candidate == tx_id))
        }) else {
            return Ok(false);
        };

        entry.sub_expires_at_secs = match status {
            "active" | "grace" => match (entry.sub_expires_at_secs, expires_at_secs) {
                (Some(cur), Some(new_exp)) => Some(cur.max(new_exp)),
                (Some(cur), None) => Some(cur),
                (None, new_exp) => new_exp,
            },
            "revoked" | "expired" => expires_at_secs.or(entry.sub_expires_at_secs),
            _ => entry.sub_expires_at_secs,
        };
        entry.sub_status = Some(status.to_owned());
        entry.tier = if matches!(status, "active" | "grace") {
            provider.to_owned()
        } else if entry.pass_expires_at_secs.is_some_and(|exp| exp > now_secs) {
            if entry.tier == "trial" {
                "trial".to_owned()
            } else {
                "credit_pass".to_owned()
            }
        } else {
            "free".to_owned()
        };
        entry.updated_at_secs = now_secs;
        Ok(true)
    }

    /// Builds `GET /v1/stats/me` with strict server-side Pro redaction.
    pub async fn get_self_stats(
        &self,
        user_id: u64,
        club_id: Option<u64>,
        variant_raw: Option<&str>,
        format_raw: Option<&str>,
        cfg: &RemoteStatsConfig,
        now_secs: u64,
    ) -> Result<SelfStatsResponse, StatsServiceError> {
        let variant_filter = normalize_variant_filter(variant_raw)?;
        let format_filter = normalize_format_filter(format_raw)?;
        let ent = self.load_entitlement_record(user_id).await?;
        let is_pro = is_entitlement_pro(&ent, now_secs);

        let (scope_kind, scope_id) = match club_id {
            Some(cid) => ("club", cid as i64),
            None => ("global_self", 0),
        };
        let rows = self
            .load_player_buckets(
                scope_kind,
                scope_id,
                user_id,
                variant_filter.as_deref(),
                format_filter.as_deref(),
            )
            .await?;

        let (overall, by_pos, by_stk) = aggregate_buckets(&rows);
        let derived = compute_derived_metrics(&overall);
        let confidence =
            SampleConfidence::from_hands_with_threshold(overall.hands_dealt, cfg.min_hands_for_reliable);
        let archetype = classify_player_archetype(&overall, cfg.min_hands_for_archetype);
        let tournament_career = self.load_tournament_career(user_id, club_id).await?;

        let (advanced, by_position, by_stack, sizing, profit_split, leaks, showdowns) = if is_pro {
            let samples = self
                .load_showdowns(user_id, None, club_id, variant_filter.as_deref(), 30)
                .await?;
            (
                Some(to_advanced_view(&derived)),
                Some(to_position_views(&by_pos)),
                Some(to_stack_views(&by_stk)),
                Some(to_sizing_view(&overall, &derived)),
                Some(to_profit_split_view(&overall, &derived)),
                Some(detect_hero_leaks(&overall, cfg.min_hands_for_archetype)),
                Some(samples),
            )
        } else {
            (None, None, None, None, None, None, None)
        };

        Ok(SelfStatsResponse {
            user_id,
            scope_kind: scope_kind.to_owned(),
            club_id,
            variant: variant_filter.unwrap_or_else(|| "all".to_owned()),
            format: format_filter.unwrap_or_else(|| "all".to_owned()),
            is_pro,
            pro_locked: !is_pro,
            hands_dealt: overall.hands_dealt,
            sample_confidence: confidence.as_str().to_owned(),
            basics: to_basic_view(&derived),
            archetype: archetype.into(),
            tournament_career,
            advanced,
            by_position,
            by_stack,
            sizing,
            profit_split,
            leaks,
            showdowns,
            compliance_notice: STATS_COMPLIANCE_NOTICE.to_owned(),
        })
    }

    /// Builds `GET /v1/stats/table/{table_id}/hud` enforcing club guardrails and Pro redaction.
    #[allow(clippy::too_many_arguments)]
    pub async fn get_table_hud(
        &self,
        viewer_id: u64,
        table_id: u64,
        club_id: Option<u64>,
        variant: &str,
        format: &str,
        club_hud_enabled: bool,
        seated: Vec<(u8, u64, String)>,
        cfg: &RemoteStatsConfig,
        now_secs: u64,
    ) -> Result<TableHudResponse, StatsServiceError> {
        let ent = self.load_entitlement_record(viewer_id).await?;
        let is_pro = is_entitlement_pro(&ent, now_secs);
        let hud_allowed = cfg.opponent_hud_enabled && club_id.is_some() && club_hud_enabled;

        let target_ids: Vec<u64> = seated.iter().map(|(_, uid, _)| *uid).collect();
        let notes = self.load_notes_for_targets(viewer_id, &target_ids).await?;

        let mut counters_by_uid: HashMap<u64, PlayerStatCounters> = if hud_allowed {
            if let Some(cid) = club_id {
                self.load_table_hud_players(cid, &target_ids, Some(variant), Some(format))
                    .await?
            } else {
                HashMap::new()
            }
        } else {
            HashMap::new()
        };

        // Always load caller's own stats even if opponent HUD is disabled or table is non-club.
        if let std::collections::hash_map::Entry::Vacant(entry) = counters_by_uid.entry(viewer_id) {
            let (scope_kind, scope_id) = match club_id {
                Some(cid) => ("club", cid as i64),
                None => ("global_self", 0),
            };
            if let Ok(self_rows) = self
                .load_player_buckets(scope_kind, scope_id, viewer_id, Some(variant), Some(format))
                .await
            {
                let (overall, _, _) = aggregate_buckets(&self_rows);
                entry.insert(overall);
            }
        }

        let mut players = Vec::with_capacity(seated.len());
        for (seat, uid, display_name) in seated {
            let is_self = uid == viewer_id;
            let note = notes
                .get(&uid)
                .map(|n| project_note(n, is_pro));

            if !is_self && !hud_allowed {
                players.push(TableHudPlayerView {
                    seat,
                    user_id: uid,
                    display_name,
                    is_self: false,
                    stats_suppressed: true,
                    pro_locked: None,
                    note,
                    hands_dealt: None,
                    sample_confidence: None,
                    vpip: None,
                    pfr: None,
                    archetype: None,
                    af: None,
                    threebet_pct: None,
                    cbet_flop_pct: None,
                    fold_cbet_flop_pct: None,
                    fold_bb_vs_steal_pct: None,
                    river_bluff_pct: None,
                    wtsd: None,
                    wsd: None,
                });
                continue;
            }

            let counters = counters_by_uid.get(&uid).cloned().unwrap_or_default();
            let derived = compute_derived_metrics(&counters);
            let confidence = SampleConfidence::from_hands_with_threshold(
                counters.hands_dealt,
                cfg.min_hands_for_reliable,
            );
            let archetype = classify_player_archetype(&counters, cfg.min_hands_for_archetype);
            let show_pro = is_pro;
            let show_af = is_self || is_pro;

            players.push(TableHudPlayerView {
                seat,
                user_id: uid,
                display_name,
                is_self,
                stats_suppressed: false,
                pro_locked: Some(!is_pro),
                note,
                hands_dealt: Some(counters.hands_dealt),
                sample_confidence: Some(confidence.as_str().to_owned()),
                vpip: Some(derived.vpip),
                pfr: Some(derived.pfr),
                archetype: Some(archetype.into()),
                af: if show_af { derived.af } else { None },
                threebet_pct: if show_pro { derived.threebet_pct } else { None },
                cbet_flop_pct: if show_pro { derived.cbet_flop_pct } else { None },
                fold_cbet_flop_pct: if show_pro {
                    derived.fold_cbet_flop_pct
                } else {
                    None
                },
                fold_bb_vs_steal_pct: if show_pro {
                    derived.fold_bb_vs_steal_pct
                } else {
                    None
                },
                river_bluff_pct: if show_pro { derived.river_bluff_pct } else { None },
                wtsd: if show_pro { derived.wtsd } else { None },
                wsd: if show_pro { derived.wsd } else { None },
            });
        }

        Ok(TableHudResponse {
            table_id,
            club_id,
            variant: variant.to_owned(),
            format: format.to_owned(),
            club_hud_enabled: club_id.is_some() && club_hud_enabled,
            hud_allowed,
            is_pro,
            players,
            compliance_notice: STATS_COMPLIANCE_NOTICE.to_owned(),
        })
    }

    /// Returns `true` if `viewer_id` and `target_user_id` share at least one tracked hand in `club_id`.
    pub async fn has_shared_hands(
        &self,
        club_id: u64,
        viewer_id: u64,
        target_user_id: u64,
    ) -> Result<bool, StatsServiceError> {
        let h2h = self
            .load_h2h("club", club_id as i64, viewer_id, target_user_id, None)
            .await?;
        Ok(h2h.hands_together >= 1)
    }

    /// Builds `GET /v1/stats/players/{target_user_id}` enforcing club guardrails and Pro redaction.
    #[allow(clippy::too_many_arguments)]
    pub async fn get_player_profile(
        &self,
        viewer_id: u64,
        target_user_id: u64,
        club_id: Option<u64>,
        variant_raw: Option<&str>,
        club_hud_enabled: bool,
        show_profit_split: bool,
        cfg: &RemoteStatsConfig,
        now_secs: u64,
    ) -> Result<PlayerProfileResponse, StatsServiceError> {
        let variant_filter = normalize_variant_filter(variant_raw)?;
        let is_self = viewer_id == target_user_id;
        let ent = self.load_entitlement_record(viewer_id).await?;
        let is_pro = is_entitlement_pro(&ent, now_secs);
        let note = self
            .load_note(viewer_id, target_user_id)
            .await?
            .map(|n| project_note(&n, is_pro));

        let hud_allowed = if is_self {
            true
        } else {
            cfg.opponent_hud_enabled && club_id.is_some() && club_hud_enabled
        };

        if !is_self && !hud_allowed {
            return Ok(PlayerProfileResponse {
                target_user_id,
                club_id,
                variant: variant_filter.unwrap_or_else(|| "all".to_owned()),
                is_self: false,
                hud_allowed: false,
                stats_suppressed: true,
                is_pro,
                pro_locked: !is_pro,
                note,
                hands_dealt: None,
                sample_confidence: None,
                basics: None,
                archetype: None,
                advanced: None,
                by_position: None,
                by_stack: None,
                sizing: None,
                profit_split: None,
                h2h: None,
                exploit_tips: None,
                showdowns: None,
                compliance_notice: STATS_COMPLIANCE_NOTICE.to_owned(),
            });
        }

        let (scope_kind, scope_id) = match club_id {
            Some(cid) => ("club", cid as i64),
            None => ("global_self", 0),
        };
        let rows = self
            .load_player_buckets(
                scope_kind,
                scope_id,
                target_user_id,
                variant_filter.as_deref(),
                None,
            )
            .await?;
        let (overall, by_pos, by_stk) = aggregate_buckets(&rows);
        let derived = compute_derived_metrics(&overall);
        let confidence = SampleConfidence::from_hands_with_threshold(
            overall.hands_dealt,
            cfg.min_hands_for_reliable,
        );
        let archetype = classify_player_archetype(&overall, cfg.min_hands_for_archetype);

        let (advanced, by_position, by_stack, sizing, profit_split, h2h, exploit_tips, showdowns) =
            if is_pro {
                let h2h_view = if !is_self {
                    if let Some(cid) = club_id {
                        let h2h_raw = self
                            .load_h2h(
                                "club",
                                cid as i64,
                                viewer_id,
                                target_user_id,
                                variant_filter.as_deref(),
                            )
                            .await?;
                        Some(to_h2h_view(&h2h_raw))
                    } else {
                        None
                    }
                } else {
                    None
                };
                let samples = self
                    .load_showdowns(
                        target_user_id,
                        if is_self { None } else { Some(viewer_id) },
                        club_id,
                        variant_filter.as_deref(),
                        30,
                    )
                    .await?;
                let profit_split_view = if is_self || show_profit_split {
                    Some(to_profit_split_view(&overall, &derived))
                } else {
                    None
                };
                (
                    Some(to_advanced_view(&derived)),
                    Some(to_position_views(&by_pos)),
                    Some(to_stack_views(&by_stk)),
                    Some(to_sizing_view(&overall, &derived)),
                    profit_split_view,
                    h2h_view,
                    Some(generate_exploit_tips(&overall, cfg.min_hands_for_archetype)),
                    Some(samples),
                )
            } else {
                (None, None, None, None, None, None, None, None)
            };

        Ok(PlayerProfileResponse {
            target_user_id,
            club_id,
            variant: variant_filter.unwrap_or_else(|| "all".to_owned()),
            is_self,
            hud_allowed,
            stats_suppressed: false,
            is_pro,
            pro_locked: !is_pro,
            note,
            hands_dealt: Some(overall.hands_dealt),
            sample_confidence: Some(confidence.as_str().to_owned()),
            basics: Some(to_basic_view(&derived)),
            archetype: Some(archetype.into()),
            advanced,
            by_position,
            by_stack,
            sizing,
            profit_split,
            h2h,
            exploit_tips,
            showdowns,
            compliance_notice: STATS_COMPLIANCE_NOTICE.to_owned(),
        })
    }

    /// Creates or updates a private player note enforcing Free vs Pro gating.
    #[allow(clippy::too_many_arguments)]
    pub async fn upsert_note(
        &self,
        owner_user_id: u64,
        target_user_id: u64,
        color_tag_raw: &str,
        note_text_opt: Option<&str>,
        cfg: &RemoteStatsConfig,
        now_secs: u64,
        now_ms: u64,
    ) -> Result<UpsertNoteResponse, StatsServiceError> {
        let _ = cfg;
        let ent = self.load_entitlement_record(owner_user_id).await?;
        let is_pro = is_entitlement_pro(&ent, now_secs);
        let color_tag = color_tag_raw.trim().to_ascii_lowercase();

        if !PRO_NOTE_COLORS.contains(&color_tag.as_str()) {
            return Err(StatsServiceError::BadRequest(
                "color_tag must be one of none, red, green, yellow, blue, purple".to_owned(),
            ));
        }
        if !is_pro && !FREE_NOTE_COLORS.contains(&color_tag.as_str()) {
            return Err(StatsServiceError::ProRequired(
                "Yellow and purple color tags require Table Intel Pro.".to_owned(),
            ));
        }

        let existing = self.load_note(owner_user_id, target_user_id).await?;
        let next_text = match note_text_opt {
            Some(raw) => {
                let trimmed = raw.trim();
                if !is_pro && !trimmed.is_empty() {
                    return Err(StatsServiceError::ProRequired(
                        "Written player notes require Table Intel Pro.".to_owned(),
                    ));
                }
                if trimmed.chars().count() > MAX_NOTE_TEXT_CHARS {
                    return Err(StatsServiceError::BadRequest(format!(
                        "note_text must be at most {MAX_NOTE_TEXT_CHARS} characters"
                    )));
                }
                trimmed.to_owned()
            }
            None => existing.map(|n| n.note_text).unwrap_or_default(),
        };

        let saved = if let Some(pg) = &self.pg_stats {
            pg.upsert_note(owner_user_id, target_user_id, &color_tag, &next_text, now_ms)
                .await
                .map_err(StatsServiceError::Internal)?
        } else {
            let rec = PlayerNoteRecord {
                owner_user_id,
                target_user_id,
                color_tag,
                note_text: next_text,
                updated_at_ms: now_ms,
            };
            let mut store = self
                .memory
                .write()
                .map_err(|_| StatsServiceError::Internal("stats lock poisoned".to_owned()))?;
            store
                .notes
                .insert((owner_user_id, target_user_id), rec.clone());
            rec
        };

        Ok(UpsertNoteResponse {
            owner_user_id: saved.owner_user_id,
            target_user_id: saved.target_user_id,
            color_tag: saved.color_tag,
            note_text: if is_pro { Some(saved.note_text) } else { None },
            updated_at_ms: saved.updated_at_ms,
            is_pro,
        })
    }

    async fn load_entitlement_record(
        &self,
        user_id: u64,
    ) -> Result<StatsEntitlementRecord, StatsServiceError> {
        if let Some(pg) = &self.pg_stats {
            pg.get_entitlement(user_id)
                .await
                .map_err(StatsServiceError::Internal)
        } else {
            let store = self
                .memory
                .read()
                .map_err(|_| StatsServiceError::Internal("stats lock poisoned".to_owned()))?;
            Ok(store
                .entitlements
                .get(&user_id)
                .cloned()
                .unwrap_or_else(|| StatsEntitlementRecord::free(user_id)))
        }
    }

    /// Loads `(hands_dealt, vpip_hands)` counters for session award calculations.
    /// Club tables use club-scoped buckets; standalone tables use `global_self` buckets.
    pub async fn load_player_vpip_counters(
        &self,
        club_id: Option<u64>,
        user_ids: &[u64],
    ) -> HashMap<u64, (u64, u64)> {
        if user_ids.is_empty() {
            return HashMap::new();
        }
        let mut out = HashMap::new();
        if let Some(cid) = club_id {
            if let Ok(map) = self.load_table_hud_players(cid, user_ids, None, None).await {
                for (uid, cnt) in map {
                    out.insert(uid, (cnt.hands_dealt, cnt.vpip_cnt));
                }
            }
        } else {
            for &uid in user_ids {
                if let Ok(rows) = self
                    .load_player_buckets("global_self", 0, uid, None, None)
                    .await
                {
                    let (overall, _, _) = aggregate_buckets(&rows);
                    if overall.hands_dealt > 0 {
                        out.insert(uid, (overall.hands_dealt, overall.vpip_cnt));
                    }
                }
            }
        }
        out
    }

    async fn load_player_buckets(
        &self,
        scope_kind: &str,
        scope_id: i64,
        user_id: u64,
        variant: Option<&str>,
        format: Option<&str>,
    ) -> Result<Vec<PlayerBucketRow>, StatsServiceError> {
        if let Some(pg) = &self.pg_stats {
            pg.get_player_buckets(scope_kind, scope_id, user_id, variant, format)
                .await
                .map_err(StatsServiceError::Internal)
        } else {
            let store = self
                .memory
                .read()
                .map_err(|_| StatsServiceError::Internal("stats lock poisoned".to_owned()))?;
            let out = store
                .buckets
                .iter()
                .filter(|((sk, sid, uid, var, fmt, _, _), _)| {
                    sk == scope_kind
                        && *sid == scope_id
                        && *uid == user_id
                        && variant.is_none_or(|v| v == var)
                        && format.is_none_or(|f| f == fmt)
                })
                .map(|((sk, sid, uid, var, fmt, pos, stk), counters)| PlayerBucketRow {
                    scope_kind: sk.clone(),
                    scope_id: *sid,
                    user_id: *uid,
                    variant: var.clone(),
                    format: fmt.clone(),
                    position_bucket: pos.clone(),
                    stack_bucket: stk.clone(),
                    counters: counters.clone(),
                })
                .collect();
            Ok(out)
        }
    }

    async fn load_table_hud_players(
        &self,
        club_id: u64,
        user_ids: &[u64],
        variant: Option<&str>,
        format: Option<&str>,
    ) -> Result<HashMap<u64, PlayerStatCounters>, StatsServiceError> {
        if let Some(pg) = &self.pg_stats {
            pg.get_table_hud_players(club_id, user_ids, variant, format)
                .await
                .map_err(StatsServiceError::Internal)
        } else {
            let store = self
                .memory
                .read()
                .map_err(|_| StatsServiceError::Internal("stats lock poisoned".to_owned()))?;
            let id_set: HashSet<u64> = user_ids.iter().copied().collect();
            let mut out: HashMap<u64, PlayerStatCounters> = HashMap::new();
            for ((sk, sid, uid, var, fmt, pos, stk), counters) in &store.buckets {
                if sk == "club"
                    && *sid == club_id as i64
                    && id_set.contains(uid)
                    && pos == "all"
                    && stk == "all"
                    && variant.is_none_or(|v| v == var)
                    && format.is_none_or(|f| f == fmt)
                {
                    out.entry(*uid).or_default().merge_from(counters);
                }
            }
            Ok(out)
        }
    }

    async fn load_h2h(
        &self,
        scope_kind: &str,
        scope_id: i64,
        hero_user_id: u64,
        villain_user_id: u64,
        variant: Option<&str>,
    ) -> Result<H2hStatCounters, StatsServiceError> {
        if let Some(pg) = &self.pg_stats {
            pg.get_h2h(scope_kind, scope_id, hero_user_id, villain_user_id, variant)
                .await
                .map_err(StatsServiceError::Internal)
        } else {
            let store = self
                .memory
                .read()
                .map_err(|_| StatsServiceError::Internal("stats lock poisoned".to_owned()))?;
            let mut acc = H2hStatCounters::default();
            for ((sk, sid, h, v, var), counters) in &store.h2h {
                if sk == scope_kind
                    && *sid == scope_id
                    && *h == hero_user_id
                    && *v == villain_user_id
                    && variant.is_none_or(|f| f == var)
                {
                    acc.merge_from(counters);
                }
            }
            Ok(acc)
        }
    }

    async fn load_showdowns(
        &self,
        user_id: u64,
        viewer_user_id: Option<u64>,
        club_id: Option<u64>,
        variant: Option<&str>,
        limit: i64,
    ) -> Result<Vec<ShowdownSampleRecord>, StatsServiceError> {
        if let Some(pg) = &self.pg_stats {
            pg.list_showdowns_for_viewer(user_id, viewer_user_id, club_id, variant, limit)
                .await
                .map_err(StatsServiceError::Internal)
        } else {
            let store = self
                .memory
                .read()
                .map_err(|_| StatsServiceError::Internal("stats lock poisoned".to_owned()))?;
            let filter_witness = viewer_user_id.filter(|&v| v != user_id);
            let mut items: Vec<ShowdownSampleRecord> = store
                .showdowns
                .iter()
                .filter(|((uid, cid), _)| *uid == user_id && club_id.is_none_or(|c| *cid == Some(c)))
                .flat_map(|(_, list)| list.iter())
                .filter(|s| variant.is_none_or(|v| v == s.variant))
                .filter(|s| {
                    filter_witness.is_none_or(|viewer| {
                        store
                            .hand_participants
                            .get(&s.hand_id)
                            .is_some_and(|set| set.contains(&viewer))
                    })
                })
                .cloned()
                .collect();
            items.sort_by(|a, b| b.timestamp_ms.cmp(&a.timestamp_ms).then(b.hand_id.cmp(&a.hand_id)));
            items.truncate(limit.clamp(1, MAX_SHOWDOWN_SAMPLES_PER_USER_CLUB) as usize);
            Ok(items)
        }
    }

    async fn load_tournament_career(
        &self,
        user_id: u64,
        club_id: Option<u64>,
    ) -> Result<TournamentCareerSummary, StatsServiceError> {
        if let Some(pg) = &self.pg_stats {
            pg.get_tournament_career(user_id, club_id)
                .await
                .map_err(StatsServiceError::Internal)
        } else {
            Ok(TournamentCareerSummary::default())
        }
    }

    async fn load_note(
        &self,
        owner_user_id: u64,
        target_user_id: u64,
    ) -> Result<Option<PlayerNoteRecord>, StatsServiceError> {
        if let Some(pg) = &self.pg_stats {
            pg.get_note(owner_user_id, target_user_id)
                .await
                .map_err(StatsServiceError::Internal)
        } else {
            let store = self
                .memory
                .read()
                .map_err(|_| StatsServiceError::Internal("stats lock poisoned".to_owned()))?;
            Ok(store.notes.get(&(owner_user_id, target_user_id)).cloned())
        }
    }

    async fn load_notes_for_targets(
        &self,
        owner_user_id: u64,
        target_user_ids: &[u64],
    ) -> Result<HashMap<u64, PlayerNoteRecord>, StatsServiceError> {
        if let Some(pg) = &self.pg_stats {
            pg.list_notes_for_targets(owner_user_id, target_user_ids)
                .await
                .map_err(StatsServiceError::Internal)
        } else {
            let store = self
                .memory
                .read()
                .map_err(|_| StatsServiceError::Internal("stats lock poisoned".to_owned()))?;
            let mut out = HashMap::new();
            for &tid in target_user_ids {
                if let Some(n) = store.notes.get(&(owner_user_id, tid)) {
                    out.insert(tid, n.clone());
                }
            }
            Ok(out)
        }
    }
}

fn is_entitlement_pro(rec: &StatsEntitlementRecord, now_secs: u64) -> bool {
    let pass_active = rec.pass_expires_at_secs.is_some_and(|exp| exp > now_secs);
    let sub_active = rec.sub_expires_at_secs.is_some_and(|exp| exp > now_secs)
        && matches!(rec.sub_status.as_deref(), Some("active" | "grace"));
    pass_active || sub_active
}

fn build_entitlement_view(
    rec: &StatsEntitlementRecord,
    cfg: &RemoteStatsConfig,
    now_secs: u64,
) -> EntitlementView {
    let pass_active = rec.pass_expires_at_secs.is_some_and(|exp| exp > now_secs);
    let sub_active = rec.sub_expires_at_secs.is_some_and(|exp| exp > now_secs)
        && matches!(rec.sub_status.as_deref(), Some("active" | "grace"));
    let is_pro = pass_active || sub_active;
    let expires_at_secs = if is_pro {
        let p = if pass_active {
            rec.pass_expires_at_secs.unwrap_or(0)
        } else {
            0
        };
        let s = if sub_active {
            rec.sub_expires_at_secs.unwrap_or(0)
        } else {
            0
        };
        Some(p.max(s))
    } else {
        None
    };

    let source = if sub_active {
        rec.sub_provider
            .clone()
            .unwrap_or_else(|| "apple_sub".to_owned())
    } else if pass_active {
        if rec.tier == "trial" {
            "trial".to_owned()
        } else {
            "credit_pass".to_owned()
        }
    } else {
        "free".to_owned()
    };

    EntitlementView {
        is_pro,
        tier: rec.tier.clone(),
        source,
        expires_at_secs,
        trial_available: !rec.trial_used,
        trial_used: rec.trial_used,
        trial_active: rec.tier == "trial" && pass_active,
        trial_started_at_secs: rec.trial_started_at_secs,
        pass_expires_at_secs: rec.pass_expires_at_secs,
        sub_provider: rec.sub_provider.clone(),
        sub_status: rec.sub_status.clone(),
        sub_expires_at_secs: rec.sub_expires_at_secs,
        credit_passes: vec![
            CreditPassOption {
                pass_kind: "24h".to_owned(),
                cost_centi: cfg.credit_pass_24h_cost_centi,
                duration_secs: 86_400,
            },
            CreditPassOption {
                pass_kind: "7d".to_owned(),
                cost_centi: cfg.credit_pass_7d_cost_centi,
                duration_secs: 7 * 86_400,
            },
            CreditPassOption {
                pass_kind: "30d".to_owned(),
                cost_centi: cfg.credit_pass_30d_cost_centi,
                duration_secs: 30 * 86_400,
            },
        ],
        pro_monthly_sku: cfg.pro_monthly_sku.clone(),
        pro_annual_sku: cfg.pro_annual_sku.clone(),
        compliance_notice: STATS_COMPLIANCE_NOTICE.to_owned(),
    }
}

fn aggregate_buckets(
    rows: &[PlayerBucketRow],
) -> (
    PlayerStatCounters,
    HashMap<String, PlayerStatCounters>,
    HashMap<String, PlayerStatCounters>,
) {
    let mut overall = PlayerStatCounters::default();
    let mut by_pos: HashMap<String, PlayerStatCounters> = HashMap::new();
    let mut by_stk: HashMap<String, PlayerStatCounters> = HashMap::new();

    for row in rows {
        if row.position_bucket == "all" && row.stack_bucket == "all" {
            overall.merge_from(&row.counters);
        } else if row.stack_bucket == "all" {
            by_pos
                .entry(row.position_bucket.clone())
                .or_default()
                .merge_from(&row.counters);
        } else if row.position_bucket == "all" {
            by_stk
                .entry(row.stack_bucket.clone())
                .or_default()
                .merge_from(&row.counters);
        }
    }
    (overall, by_pos, by_stk)
}

fn project_note(n: &PlayerNoteRecord, is_pro: bool) -> NoteView {
    NoteView {
        color_tag: n.color_tag.clone(),
        note_text: if is_pro {
            Some(n.note_text.clone())
        } else {
            None
        },
        updated_at_ms: n.updated_at_ms,
    }
}

fn to_basic_view(d: &DerivedPlayerMetrics) -> BasicStatsView {
    BasicStatsView {
        vpip: d.vpip,
        pfr: d.pfr,
        wtsd: d.wtsd,
        wsd: d.wsd,
        wwsf: d.wwsf,
        bb_per_100: d.bb_per_100,
        af: d.af,
        afq: d.afq,
    }
}

fn to_advanced_view(d: &DerivedPlayerMetrics) -> AdvancedStatsView {
    AdvancedStatsView {
        threebet_pct: d.threebet_pct,
        fold_to_3bet_pct: d.fold_to_3bet_pct,
        fourbet_pct: d.fourbet_pct,
        limp_pct: d.limp_pct,
        limp_fold_pct: d.limp_fold_pct,
        ats_pct: d.ats_pct,
        fold_bb_vs_steal_pct: d.fold_bb_vs_steal_pct,
        squeeze_pct: d.squeeze_pct,
        straddle_pct: d.straddle_pct,
        saw_flop_pct: d.saw_flop_pct,
        cbet_flop_pct: d.cbet_flop_pct,
        fold_cbet_flop_pct: d.fold_cbet_flop_pct,
        xr_flop_pct: d.xr_flop_pct,
        turn_barrel_pct: d.turn_barrel_pct,
        fold_turn_barrel_pct: d.fold_turn_barrel_pct,
        river_bet_pct: d.river_bet_pct,
        fold_river_bet_pct: d.fold_river_bet_pct,
        donk_flop_pct: d.donk_flop_pct,
        river_bluff_pct: d.river_bluff_pct,
        rit_accept_pct: d.rit_accept_pct,
    }
}

fn to_position_views(map: &HashMap<String, PlayerStatCounters>) -> Vec<PositionBreakdownRow> {
    const ORDER: &[&str] = &["ep", "mp", "co", "btn", "sb", "bb"];
    let mut out = Vec::new();
    for &pos in ORDER {
        if let Some(cnt) = map.get(pos) {
            let d = compute_derived_metrics(cnt);
            out.push(PositionBreakdownRow {
                position: pos.to_owned(),
                hands_dealt: cnt.hands_dealt,
                vpip: d.vpip,
                pfr: d.pfr,
                threebet_pct: d.threebet_pct,
                ats_pct: d.ats_pct,
                bb_per_100: d.bb_per_100,
            });
        }
    }
    out
}

fn to_stack_views(map: &HashMap<String, PlayerStatCounters>) -> Vec<StackBreakdownRow> {
    const ORDER: &[&str] = &["lt15", "b15_30", "b30_60", "b60_100", "gt100"];
    let mut out = Vec::new();
    for &stk in ORDER {
        if let Some(cnt) = map.get(stk) {
            let d = compute_derived_metrics(cnt);
            out.push(StackBreakdownRow {
                stack_bucket: stk.to_owned(),
                hands_dealt: cnt.hands_dealt,
                vpip: d.vpip,
                pfr: d.pfr,
                threebet_pct: d.threebet_pct,
                bb_per_100: d.bb_per_100,
            });
        }
    }
    out
}

fn to_sizing_view(c: &PlayerStatCounters, d: &DerivedPlayerMetrics) -> BetSizingView {
    BetSizingView {
        small_cnt: c.bet_size_small_cnt,
        med_cnt: c.bet_size_med_cnt,
        large_cnt: c.bet_size_large_cnt,
        overbet_cnt: c.bet_size_overbet_cnt,
        small_pct: d.bet_size_small_pct,
        med_pct: d.bet_size_med_pct,
        large_pct: d.bet_size_large_pct,
        overbet_pct: d.bet_size_overbet_pct,
    }
}

fn to_profit_split_view(c: &PlayerStatCounters, d: &DerivedPlayerMetrics) -> ProfitSplitView {
    ProfitSplitView {
        total_bb_won_x100: c.total_bb_won_x100,
        showdown_bb_won_x100: c.showdown_bb_won_x100,
        non_showdown_bb_won_x100: c.non_showdown_bb_won_x100,
        bb_per_100: d.bb_per_100,
        showdown_bb_per_100: d.showdown_bb_per_100,
        non_showdown_bb_per_100: d.non_showdown_bb_per_100,
    }
}

fn to_h2h_view(h: &H2hStatCounters) -> H2hView {
    let hero_net_bb_per_100 = if h.hands_together > 0 {
        ((h.hero_net_bb_x100 as f64 / h.hands_together as f64) * 10.0).round() / 10.0
    } else {
        0.0
    };
    let opt = |n: u64, d: u64| {
        if d == 0 {
            None
        } else {
            Some(((n as f64 * 100.0 / d as f64) * 10.0).round() / 10.0)
        }
    };
    H2hView {
        hands_together: h.hands_together,
        hero_net_chips: h.hero_net_chips,
        hero_net_bb_per_100,
        biggest_pot_won: h.biggest_pot_won,
        biggest_pot_lost: h.biggest_pot_lost,
        hero_3bet_vs_pct: opt(h.hero_3bet_vs_cnt, h.hero_3bet_vs_opp),
        hero_cbet_win_pct: opt(h.hero_cbet_win_cnt, h.hero_cbet_opp),
        villain_river_bluff_pct: opt(h.villain_showdown_bluffs, h.villain_showdown_total),
    }
}

fn normalize_variant_filter(raw: Option<&str>) -> Result<Option<String>, StatsServiceError> {
    let Some(val) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if val.eq_ignore_ascii_case("all") {
        Ok(None)
    } else if val.eq_ignore_ascii_case("nlh") {
        Ok(Some("Nlh".to_owned()))
    } else if val.eq_ignore_ascii_case("plo5") {
        Ok(Some("Plo5".to_owned()))
    } else if val.eq_ignore_ascii_case("plo4") || val.eq_ignore_ascii_case("plo") {
        Ok(Some("Plo4".to_owned()))
    } else if val.eq_ignore_ascii_case("roe") {
        Ok(Some("Roe".to_owned()))
    } else {
        Err(StatsServiceError::BadRequest(
            "variant must be one of all, NLH, PLO4, PLO5, or ROE".to_owned(),
        ))
    }
}

fn normalize_format_filter(raw: Option<&str>) -> Result<Option<String>, StatsServiceError> {
    let Some(val) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if val.eq_ignore_ascii_case("all") {
        Ok(None)
    } else if val.eq_ignore_ascii_case("cash") {
        Ok(Some("cash".to_owned()))
    } else if val.eq_ignore_ascii_case("tournament") || val.eq_ignore_ascii_case("mtt") {
        Ok(Some("tournament".to_owned()))
    } else {
        Err(StatsServiceError::BadRequest(
            "format must be one of all, cash, or tournament".to_owned(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::normalize_variant_filter;

    #[test]
    fn normalize_variant_filter_accepts_plo5_and_existing_variants() {
        assert_eq!(normalize_variant_filter(None).unwrap(), None);
        assert_eq!(normalize_variant_filter(Some("all")).unwrap(), None);
        assert_eq!(
            normalize_variant_filter(Some("nlh")).unwrap().as_deref(),
            Some("Nlh")
        );
        assert_eq!(
            normalize_variant_filter(Some("plo4")).unwrap().as_deref(),
            Some("Plo4")
        );
        assert_eq!(
            normalize_variant_filter(Some("PLO5")).unwrap().as_deref(),
            Some("Plo5")
        );
        assert_eq!(
            normalize_variant_filter(Some("roe")).unwrap().as_deref(),
            Some("Roe")
        );
        assert!(normalize_variant_filter(Some("stud")).is_err());
    }
}
