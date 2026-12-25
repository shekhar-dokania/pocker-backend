//! PostgreSQL repository for Player & Opponent Stats ("Table Intel & Smart HUD").
//!
//! All metrics reflect **Play Chips** outcomes (`Virtual Chip Win Rate`, `BB/100`,
//! **No Cash Value**).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;

use poker_core::{CompletedHandRecord, HandId};
use poker_history::{extract_hand_stats, H2hStatCounters, PlayerStatCounters, ShowdownSampleRecord};
use serde::{Deserialize, Serialize};
use sqlx::{postgres::PgRow, PgPool, Row};

use crate::codec::CompletedHandDto;

/// Maximum showdown samples retained per `(user_id, club_id)`.
pub const MAX_SHOWDOWN_SAMPLES_PER_USER_CLUB: i64 = 30;

/// Stored bucket row returned from [`PgStatsRepo::get_player_buckets`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlayerBucketRow {
    /// Scope kind (`"global_self"`, `"club"`, or future cross-club scope).
    pub scope_kind: String,
    /// Scope ID (`0` for `"global_self"`, `club_id` for `"club"`).
    pub scope_id: i64,
    /// Player user ID.
    pub user_id: u64,
    /// Variant (`"Nlh"`, `"Plo4"`, `"Plo5"`, `"Roe"`).
    pub variant: String,
    /// Format (`"cash"`, `"tournament"`).
    pub format: String,
    /// Position bucket (`"all"`, `"ep"`, `"mp"`, `"co"`, `"btn"`, `"sb"`, `"bb"`).
    pub position_bucket: String,
    /// Stack bucket (`"all"`, `"lt15"`, `"b15_30"`, `"b30_60"`, `"b60_100"`, `"gt100"`).
    pub stack_bucket: String,
    /// Accumulated counters.
    pub counters: PlayerStatCounters,
}

/// Stored private player note created by `owner_user_id` about `target_user_id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlayerNoteRecord {
    /// Author user ID.
    pub owner_user_id: u64,
    /// Subject user ID.
    pub target_user_id: u64,
    /// Color tag (`"none"|"red"|"green"|"yellow"|"blue"|"purple"`).
    pub color_tag: String,
    /// Private note text (up to 280 characters; Pro tier only in API responses).
    pub note_text: String,
    /// Last update timestamp in milliseconds.
    pub updated_at_ms: u64,
}

/// Persisted Stats Pro entitlement record (supporting free trial, credit passes, and future store
/// subscriptions).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatsEntitlementRecord {
    /// User ID.
    pub user_id: u64,
    /// Tier (`"free"|"trial"|"credit_pass"|"apple_sub"|"google_sub"`).
    pub tier: String,
    /// Epoch seconds when the one-time trial was started.
    pub trial_started_at_secs: Option<u64>,
    /// Whether the one-time trial has already been consumed.
    pub trial_used: bool,
    /// Epoch seconds when the current trial or credit pass expires.
    pub pass_expires_at_secs: Option<u64>,
    /// Future store subscription provider (`"apple_sub"` | `"google_sub"`).
    pub sub_provider: Option<String>,
    /// Future store subscription product SKU.
    pub sub_product_id: Option<String>,
    /// Future store original transaction ID.
    pub sub_original_tx_id: Option<String>,
    /// Future store subscription expiration timestamp (epoch seconds).
    pub sub_expires_at_secs: Option<u64>,
    /// Future store subscription status (`"active"|"grace"|"expired"|"revoked"`).
    pub sub_status: Option<String>,
    /// Last update timestamp (epoch seconds).
    pub updated_at_secs: u64,
}

impl StatsEntitlementRecord {
    /// Constructs a default Free entitlement record for `user_id`.
    #[must_use]
    pub fn free(user_id: u64) -> Self {
        Self {
            user_id,
            tier: "free".to_owned(),
            trial_started_at_secs: None,
            trial_used: false,
            pass_expires_at_secs: None,
            sub_provider: None,
            sub_product_id: None,
            sub_original_tx_id: None,
            sub_expires_at_secs: None,
            sub_status: None,
            updated_at_secs: 0,
        }
    }
}

/// Aggregated tournament career summary read from `tournament_entries JOIN club_tournaments`
/// (`Play Chips`, **No Cash Value**).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct TournamentCareerSummary {
    /// Distinct tournaments entered.
    pub tournaments_played: u64,
    /// Tournaments where the player finished with Play Chips payout (`> 0`).
    pub itm_count: u64,
    /// In-the-money percentage (`0..=100`, `None` when 0 tournaments played).
    pub itm_pct: Option<f64>,
    /// First-place tournament finishes.
    pub wins: u64,
    /// Cumulative Play Chips awarded across tournament finishes.
    pub total_payout_chips: u64,
    /// Cumulative tournament knockouts scored.
    pub total_knockouts: u64,
    /// Cumulative bounty Play Chips collected.
    pub bounties_won_chips: u64,
    /// Average finish rank across completed entries (`None` when none finished).
    pub avg_finish_rank: Option<f64>,
    /// Total entries (including re-entries).
    pub total_entries: u64,
    /// Total rebuys taken.
    pub total_rebuys: u64,
    /// Total add-ons taken.
    pub total_addons: u64,
}

/// Outcome returned by [`PgStatsRepo::redeem_credit_pass`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedeemCreditPassOutcome {
    /// Updated entitlement record.
    pub entitlement: StatsEntitlementRecord,
    /// Remaining Hosting Credit balance in centi-credits after debit.
    pub balance_after_centi: u64,
    /// Actual centi-credits charged (`0` if idempotent replay).
    pub charged_centi: u64,
    /// Whether this call matched an already-processed idempotency key.
    pub idempotent_replay: bool,
}

/// Error type returned by [`PgStatsRepo::redeem_credit_pass`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StatsRepoError {
    /// Caller's Hosting Credit wallet balance is lower than the requested pass cost.
    InsufficientCredits {
        /// Available centi-credits.
        available_centi: u64,
        /// Required centi-credits.
        required_centi: u64,
    },
    /// Caller's Hosting Credit wallet is delinquent (e.g., pending chargeback/reversal).
    WalletDelinquent,
    /// Database or serialization failure.
    Database(String),
}

impl fmt::Display for StatsRepoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InsufficientCredits {
                available_centi,
                required_centi,
            } => write!(
                f,
                "insufficient hosting credits: available {available_centi}, required {required_centi}"
            ),
            Self::WalletDelinquent => {
                write!(f, "hosting credit wallet is delinquent")
            }
            Self::Database(msg) => write!(f, "{msg}"),
        }
    }
}

impl std::error::Error for StatsRepoError {}

/// Durable PostgreSQL repository for stats ingestion, HUD reads, notes, and Pro entitlements.
pub struct PgStatsRepo {
    pool: PgPool,
}

impl PgStatsRepo {
    /// Constructs a new [`PgStatsRepo`] sharing `pool`.
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Resolves whether `table_id` is a `"tournament"` or `"cash"` table.
    pub async fn resolve_hand_format(&self, table_id: u64) -> String {
        let is_tournament = sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM tournament_tables WHERE table_id = $1)
                 OR COALESCE((SELECT (config_json->>'tournament_mode')::boolean FROM active_tables WHERE table_id = $1), FALSE)",
        )
        .bind(table_id as i64)
        .fetch_one(&self.pool)
        .await
        .unwrap_or(false);
        if is_tournament {
            "tournament".to_owned()
        } else {
            "cash".to_owned()
        }
    }

    /// Idempotently extracts and persists stats for a completed hand record inside a single PG
    /// transaction. `record.hand_id` MUST be the globally unique `hand_records.hand_id`.
    ///
    /// Returns `Ok(true)` if newly ingested, or `Ok(false)` if already processed.
    pub async fn ingest_hand_record(
        &self,
        record: &CompletedHandRecord,
        format: &str,
    ) -> Result<bool, String> {
        let now_ms = current_unix_ms() as i64;
        let hand_id_i64 = record.hand_id.0 as i64;

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| format!("stats ingest begin: {e}"))?;

        let claimed = sqlx::query(
            "INSERT INTO stats_ingested_hands (hand_id, ingested_at_ms)
             VALUES ($1, $2)
             ON CONFLICT (hand_id) DO NOTHING",
        )
        .bind(hand_id_i64)
        .bind(now_ms)
        .execute(&mut *tx)
        .await
        .map_err(|e| format!("stats_ingested_hands claim: {e}"))?;

        if claimed.rows_affected() == 0 {
            tx.rollback()
                .await
                .map_err(|e| format!("stats ingest rollback: {e}"))?;
            return Ok(false);
        }

        let extracted = extract_hand_stats(record, format);

        #[allow(clippy::type_complexity)]
        let mut player_map: BTreeMap<
            (&str, i64, u64, &str, &str, &str, &str),
            PlayerStatCounters,
        > = BTreeMap::new();
        for delta in &extracted.player_deltas {
            player_map
                .entry((
                    delta.scope_kind.as_str(),
                    delta.scope_id,
                    delta.user_id,
                    delta.variant.as_str(),
                    delta.format.as_str(),
                    delta.position_bucket.as_str(),
                    delta.stack_bucket.as_str(),
                ))
                .or_default()
                .merge_from(&delta.counters);
        }

        if !player_map.is_empty() {
            let n = player_map.len();
            let mut scope_kinds = Vec::with_capacity(n);
            let mut scope_ids = Vec::with_capacity(n);
            let mut user_ids = Vec::with_capacity(n);
            let mut variants = Vec::with_capacity(n);
            let mut formats = Vec::with_capacity(n);
            let mut position_buckets = Vec::with_capacity(n);
            let mut stack_buckets = Vec::with_capacity(n);
            let mut hands_dealt = Vec::with_capacity(n);
            let mut vpip_cnt = Vec::with_capacity(n);
            let mut pfr_cnt = Vec::with_capacity(n);
            let mut threebet_cnt = Vec::with_capacity(n);
            let mut threebet_opp = Vec::with_capacity(n);
            let mut fold_to_3bet_cnt = Vec::with_capacity(n);
            let mut fold_to_3bet_opp = Vec::with_capacity(n);
            let mut fourbet_cnt = Vec::with_capacity(n);
            let mut fourbet_opp = Vec::with_capacity(n);
            let mut limp_cnt = Vec::with_capacity(n);
            let mut limp_opp = Vec::with_capacity(n);
            let mut limp_fold_cnt = Vec::with_capacity(n);
            let mut ats_cnt = Vec::with_capacity(n);
            let mut ats_opp = Vec::with_capacity(n);
            let mut fold_bb_vs_steal_cnt = Vec::with_capacity(n);
            let mut fold_bb_vs_steal_opp = Vec::with_capacity(n);
            let mut squeeze_cnt = Vec::with_capacity(n);
            let mut squeeze_opp = Vec::with_capacity(n);
            let mut straddle_cnt = Vec::with_capacity(n);
            let mut saw_flop_cnt = Vec::with_capacity(n);
            let mut cbet_flop_cnt = Vec::with_capacity(n);
            let mut cbet_flop_opp = Vec::with_capacity(n);
            let mut fold_cbet_flop_cnt = Vec::with_capacity(n);
            let mut fold_cbet_flop_opp = Vec::with_capacity(n);
            let mut xr_flop_cnt = Vec::with_capacity(n);
            let mut xr_flop_opp = Vec::with_capacity(n);
            let mut turn_barrel_cnt = Vec::with_capacity(n);
            let mut turn_barrel_opp = Vec::with_capacity(n);
            let mut fold_turn_barrel_cnt = Vec::with_capacity(n);
            let mut fold_turn_barrel_opp = Vec::with_capacity(n);
            let mut river_bet_cnt = Vec::with_capacity(n);
            let mut river_bet_opp = Vec::with_capacity(n);
            let mut fold_river_bet_cnt = Vec::with_capacity(n);
            let mut fold_river_bet_opp = Vec::with_capacity(n);
            let mut donk_flop_cnt = Vec::with_capacity(n);
            let mut donk_flop_opp = Vec::with_capacity(n);
            let mut postflop_bets_raises = Vec::with_capacity(n);
            let mut postflop_calls = Vec::with_capacity(n);
            let mut postflop_folds = Vec::with_capacity(n);
            let mut wtsd_cnt = Vec::with_capacity(n);
            let mut wsd_cnt = Vec::with_capacity(n);
            let mut wwsf_cnt = Vec::with_capacity(n);
            let mut river_showdown_bluffs = Vec::with_capacity(n);
            let mut river_showdown_total = Vec::with_capacity(n);
            let mut bet_size_small_cnt = Vec::with_capacity(n);
            let mut bet_size_med_cnt = Vec::with_capacity(n);
            let mut bet_size_large_cnt = Vec::with_capacity(n);
            let mut bet_size_overbet_cnt = Vec::with_capacity(n);
            let mut rit_offered_cnt = Vec::with_capacity(n);
            let mut rit_accepted_cnt = Vec::with_capacity(n);
            let mut total_bb_won_x100 = Vec::with_capacity(n);
            let mut showdown_bb_won_x100 = Vec::with_capacity(n);
            let mut non_showdown_bb_won_x100 = Vec::with_capacity(n);

            for (
                (scope_kind, scope_id, user_id, variant, format, position_bucket, stack_bucket),
                c,
            ) in player_map
            {
                scope_kinds.push(scope_kind);
                scope_ids.push(scope_id);
                user_ids.push(user_id as i64);
                variants.push(variant);
                formats.push(format);
                position_buckets.push(position_bucket);
                stack_buckets.push(stack_bucket);
                hands_dealt.push(c.hands_dealt as i64);
                vpip_cnt.push(c.vpip_cnt as i64);
                pfr_cnt.push(c.pfr_cnt as i64);
                threebet_cnt.push(c.threebet_cnt as i64);
                threebet_opp.push(c.threebet_opp as i64);
                fold_to_3bet_cnt.push(c.fold_to_3bet_cnt as i64);
                fold_to_3bet_opp.push(c.fold_to_3bet_opp as i64);
                fourbet_cnt.push(c.fourbet_cnt as i64);
                fourbet_opp.push(c.fourbet_opp as i64);
                limp_cnt.push(c.limp_cnt as i64);
                limp_opp.push(c.limp_opp as i64);
                limp_fold_cnt.push(c.limp_fold_cnt as i64);
                ats_cnt.push(c.ats_cnt as i64);
                ats_opp.push(c.ats_opp as i64);
                fold_bb_vs_steal_cnt.push(c.fold_bb_vs_steal_cnt as i64);
                fold_bb_vs_steal_opp.push(c.fold_bb_vs_steal_opp as i64);
                squeeze_cnt.push(c.squeeze_cnt as i64);
                squeeze_opp.push(c.squeeze_opp as i64);
                straddle_cnt.push(c.straddle_cnt as i64);
                saw_flop_cnt.push(c.saw_flop_cnt as i64);
                cbet_flop_cnt.push(c.cbet_flop_cnt as i64);
                cbet_flop_opp.push(c.cbet_flop_opp as i64);
                fold_cbet_flop_cnt.push(c.fold_cbet_flop_cnt as i64);
                fold_cbet_flop_opp.push(c.fold_cbet_flop_opp as i64);
                xr_flop_cnt.push(c.xr_flop_cnt as i64);
                xr_flop_opp.push(c.xr_flop_opp as i64);
                turn_barrel_cnt.push(c.turn_barrel_cnt as i64);
                turn_barrel_opp.push(c.turn_barrel_opp as i64);
                fold_turn_barrel_cnt.push(c.fold_turn_barrel_cnt as i64);
                fold_turn_barrel_opp.push(c.fold_turn_barrel_opp as i64);
                river_bet_cnt.push(c.river_bet_cnt as i64);
                river_bet_opp.push(c.river_bet_opp as i64);
                fold_river_bet_cnt.push(c.fold_river_bet_cnt as i64);
                fold_river_bet_opp.push(c.fold_river_bet_opp as i64);
                donk_flop_cnt.push(c.donk_flop_cnt as i64);
                donk_flop_opp.push(c.donk_flop_opp as i64);
                postflop_bets_raises.push(c.postflop_bets_raises as i64);
                postflop_calls.push(c.postflop_calls as i64);
                postflop_folds.push(c.postflop_folds as i64);
                wtsd_cnt.push(c.wtsd_cnt as i64);
                wsd_cnt.push(c.wsd_cnt as i64);
                wwsf_cnt.push(c.wwsf_cnt as i64);
                river_showdown_bluffs.push(c.river_showdown_bluffs as i64);
                river_showdown_total.push(c.river_showdown_total as i64);
                bet_size_small_cnt.push(c.bet_size_small_cnt as i64);
                bet_size_med_cnt.push(c.bet_size_med_cnt as i64);
                bet_size_large_cnt.push(c.bet_size_large_cnt as i64);
                bet_size_overbet_cnt.push(c.bet_size_overbet_cnt as i64);
                rit_offered_cnt.push(c.rit_offered_cnt as i64);
                rit_accepted_cnt.push(c.rit_accepted_cnt as i64);
                total_bb_won_x100.push(c.total_bb_won_x100);
                showdown_bb_won_x100.push(c.showdown_bb_won_x100);
                non_showdown_bb_won_x100.push(c.non_showdown_bb_won_x100);
            }

            sqlx::query(
                "INSERT INTO player_stat_buckets (
                    scope_kind, scope_id, user_id, variant, format, position_bucket, stack_bucket,
                    hands_dealt, vpip_cnt, pfr_cnt,
                    threebet_cnt, threebet_opp, fold_to_3bet_cnt, fold_to_3bet_opp,
                    fourbet_cnt, fourbet_opp, limp_cnt, limp_opp, limp_fold_cnt,
                    ats_cnt, ats_opp, fold_bb_vs_steal_cnt, fold_bb_vs_steal_opp,
                    squeeze_cnt, squeeze_opp, straddle_cnt,
                    saw_flop_cnt, cbet_flop_cnt, cbet_flop_opp,
                    fold_cbet_flop_cnt, fold_cbet_flop_opp,
                    xr_flop_cnt, xr_flop_opp,
                    turn_barrel_cnt, turn_barrel_opp,
                    fold_turn_barrel_cnt, fold_turn_barrel_opp,
                    river_bet_cnt, river_bet_opp,
                    fold_river_bet_cnt, fold_river_bet_opp,
                    donk_flop_cnt, donk_flop_opp,
                    postflop_bets_raises, postflop_calls, postflop_folds,
                    wtsd_cnt, wsd_cnt, wwsf_cnt,
                    river_showdown_bluffs, river_showdown_total,
                    bet_size_small_cnt, bet_size_med_cnt, bet_size_large_cnt, bet_size_overbet_cnt,
                    rit_offered_cnt, rit_accepted_cnt,
                    total_bb_won_x100, showdown_bb_won_x100, non_showdown_bb_won_x100,
                    updated_at_ms
                )
                SELECT
                    u.scope_kind, u.scope_id, u.user_id, u.variant, u.format, u.position_bucket, u.stack_bucket,
                    u.hands_dealt, u.vpip_cnt, u.pfr_cnt,
                    u.threebet_cnt, u.threebet_opp, u.fold_to_3bet_cnt, u.fold_to_3bet_opp,
                    u.fourbet_cnt, u.fourbet_opp, u.limp_cnt, u.limp_opp, u.limp_fold_cnt,
                    u.ats_cnt, u.ats_opp, u.fold_bb_vs_steal_cnt, u.fold_bb_vs_steal_opp,
                    u.squeeze_cnt, u.squeeze_opp, u.straddle_cnt,
                    u.saw_flop_cnt, u.cbet_flop_cnt, u.cbet_flop_opp,
                    u.fold_cbet_flop_cnt, u.fold_cbet_flop_opp,
                    u.xr_flop_cnt, u.xr_flop_opp,
                    u.turn_barrel_cnt, u.turn_barrel_opp,
                    u.fold_turn_barrel_cnt, u.fold_turn_barrel_opp,
                    u.river_bet_cnt, u.river_bet_opp,
                    u.fold_river_bet_cnt, u.fold_river_bet_opp,
                    u.donk_flop_cnt, u.donk_flop_opp,
                    u.postflop_bets_raises, u.postflop_calls, u.postflop_folds,
                    u.wtsd_cnt, u.wsd_cnt, u.wwsf_cnt,
                    u.river_showdown_bluffs, u.river_showdown_total,
                    u.bet_size_small_cnt, u.bet_size_med_cnt, u.bet_size_large_cnt, u.bet_size_overbet_cnt,
                    u.rit_offered_cnt, u.rit_accepted_cnt,
                    u.total_bb_won_x100, u.showdown_bb_won_x100, u.non_showdown_bb_won_x100,
                    $61::BIGINT
                FROM UNNEST(
                    $1::TEXT[], $2::BIGINT[], $3::BIGINT[], $4::TEXT[], $5::TEXT[], $6::TEXT[], $7::TEXT[],
                    $8::BIGINT[], $9::BIGINT[], $10::BIGINT[],
                    $11::BIGINT[], $12::BIGINT[], $13::BIGINT[], $14::BIGINT[],
                    $15::BIGINT[], $16::BIGINT[], $17::BIGINT[], $18::BIGINT[], $19::BIGINT[],
                    $20::BIGINT[], $21::BIGINT[], $22::BIGINT[], $23::BIGINT[],
                    $24::BIGINT[], $25::BIGINT[], $26::BIGINT[],
                    $27::BIGINT[], $28::BIGINT[], $29::BIGINT[],
                    $30::BIGINT[], $31::BIGINT[],
                    $32::BIGINT[], $33::BIGINT[],
                    $34::BIGINT[], $35::BIGINT[],
                    $36::BIGINT[], $37::BIGINT[],
                    $38::BIGINT[], $39::BIGINT[],
                    $40::BIGINT[], $41::BIGINT[],
                    $42::BIGINT[], $43::BIGINT[],
                    $44::BIGINT[], $45::BIGINT[], $46::BIGINT[],
                    $47::BIGINT[], $48::BIGINT[], $49::BIGINT[],
                    $50::BIGINT[], $51::BIGINT[],
                    $52::BIGINT[], $53::BIGINT[], $54::BIGINT[], $55::BIGINT[],
                    $56::BIGINT[], $57::BIGINT[],
                    $58::BIGINT[], $59::BIGINT[], $60::BIGINT[]
                ) AS u(
                    scope_kind, scope_id, user_id, variant, format, position_bucket, stack_bucket,
                    hands_dealt, vpip_cnt, pfr_cnt,
                    threebet_cnt, threebet_opp, fold_to_3bet_cnt, fold_to_3bet_opp,
                    fourbet_cnt, fourbet_opp, limp_cnt, limp_opp, limp_fold_cnt,
                    ats_cnt, ats_opp, fold_bb_vs_steal_cnt, fold_bb_vs_steal_opp,
                    squeeze_cnt, squeeze_opp, straddle_cnt,
                    saw_flop_cnt, cbet_flop_cnt, cbet_flop_opp,
                    fold_cbet_flop_cnt, fold_cbet_flop_opp,
                    xr_flop_cnt, xr_flop_opp,
                    turn_barrel_cnt, turn_barrel_opp,
                    fold_turn_barrel_cnt, fold_turn_barrel_opp,
                    river_bet_cnt, river_bet_opp,
                    fold_river_bet_cnt, fold_river_bet_opp,
                    donk_flop_cnt, donk_flop_opp,
                    postflop_bets_raises, postflop_calls, postflop_folds,
                    wtsd_cnt, wsd_cnt, wwsf_cnt,
                    river_showdown_bluffs, river_showdown_total,
                    bet_size_small_cnt, bet_size_med_cnt, bet_size_large_cnt, bet_size_overbet_cnt,
                    rit_offered_cnt, rit_accepted_cnt,
                    total_bb_won_x100, showdown_bb_won_x100, non_showdown_bb_won_x100
                )
                ON CONFLICT (scope_kind, scope_id, user_id, variant, format, position_bucket, stack_bucket)
                DO UPDATE SET
                    hands_dealt = player_stat_buckets.hands_dealt + EXCLUDED.hands_dealt,
                    vpip_cnt = player_stat_buckets.vpip_cnt + EXCLUDED.vpip_cnt,
                    pfr_cnt = player_stat_buckets.pfr_cnt + EXCLUDED.pfr_cnt,
                    threebet_cnt = player_stat_buckets.threebet_cnt + EXCLUDED.threebet_cnt,
                    threebet_opp = player_stat_buckets.threebet_opp + EXCLUDED.threebet_opp,
                    fold_to_3bet_cnt = player_stat_buckets.fold_to_3bet_cnt + EXCLUDED.fold_to_3bet_cnt,
                    fold_to_3bet_opp = player_stat_buckets.fold_to_3bet_opp + EXCLUDED.fold_to_3bet_opp,
                    fourbet_cnt = player_stat_buckets.fourbet_cnt + EXCLUDED.fourbet_cnt,
                    fourbet_opp = player_stat_buckets.fourbet_opp + EXCLUDED.fourbet_opp,
                    limp_cnt = player_stat_buckets.limp_cnt + EXCLUDED.limp_cnt,
                    limp_opp = player_stat_buckets.limp_opp + EXCLUDED.limp_opp,
                    limp_fold_cnt = player_stat_buckets.limp_fold_cnt + EXCLUDED.limp_fold_cnt,
                    ats_cnt = player_stat_buckets.ats_cnt + EXCLUDED.ats_cnt,
                    ats_opp = player_stat_buckets.ats_opp + EXCLUDED.ats_opp,
                    fold_bb_vs_steal_cnt = player_stat_buckets.fold_bb_vs_steal_cnt + EXCLUDED.fold_bb_vs_steal_cnt,
                    fold_bb_vs_steal_opp = player_stat_buckets.fold_bb_vs_steal_opp + EXCLUDED.fold_bb_vs_steal_opp,
                    squeeze_cnt = player_stat_buckets.squeeze_cnt + EXCLUDED.squeeze_cnt,
                    squeeze_opp = player_stat_buckets.squeeze_opp + EXCLUDED.squeeze_opp,
                    straddle_cnt = player_stat_buckets.straddle_cnt + EXCLUDED.straddle_cnt,
                    saw_flop_cnt = player_stat_buckets.saw_flop_cnt + EXCLUDED.saw_flop_cnt,
                    cbet_flop_cnt = player_stat_buckets.cbet_flop_cnt + EXCLUDED.cbet_flop_cnt,
                    cbet_flop_opp = player_stat_buckets.cbet_flop_opp + EXCLUDED.cbet_flop_opp,
                    fold_cbet_flop_cnt = player_stat_buckets.fold_cbet_flop_cnt + EXCLUDED.fold_cbet_flop_cnt,
                    fold_cbet_flop_opp = player_stat_buckets.fold_cbet_flop_opp + EXCLUDED.fold_cbet_flop_opp,
                    xr_flop_cnt = player_stat_buckets.xr_flop_cnt + EXCLUDED.xr_flop_cnt,
                    xr_flop_opp = player_stat_buckets.xr_flop_opp + EXCLUDED.xr_flop_opp,
                    turn_barrel_cnt = player_stat_buckets.turn_barrel_cnt + EXCLUDED.turn_barrel_cnt,
                    turn_barrel_opp = player_stat_buckets.turn_barrel_opp + EXCLUDED.turn_barrel_opp,
                    fold_turn_barrel_cnt = player_stat_buckets.fold_turn_barrel_cnt + EXCLUDED.fold_turn_barrel_cnt,
                    fold_turn_barrel_opp = player_stat_buckets.fold_turn_barrel_opp + EXCLUDED.fold_turn_barrel_opp,
                    river_bet_cnt = player_stat_buckets.river_bet_cnt + EXCLUDED.river_bet_cnt,
                    river_bet_opp = player_stat_buckets.river_bet_opp + EXCLUDED.river_bet_opp,
                    fold_river_bet_cnt = player_stat_buckets.fold_river_bet_cnt + EXCLUDED.fold_river_bet_cnt,
                    fold_river_bet_opp = player_stat_buckets.fold_river_bet_opp + EXCLUDED.fold_river_bet_opp,
                    donk_flop_cnt = player_stat_buckets.donk_flop_cnt + EXCLUDED.donk_flop_cnt,
                    donk_flop_opp = player_stat_buckets.donk_flop_opp + EXCLUDED.donk_flop_opp,
                    postflop_bets_raises = player_stat_buckets.postflop_bets_raises + EXCLUDED.postflop_bets_raises,
                    postflop_calls = player_stat_buckets.postflop_calls + EXCLUDED.postflop_calls,
                    postflop_folds = player_stat_buckets.postflop_folds + EXCLUDED.postflop_folds,
                    wtsd_cnt = player_stat_buckets.wtsd_cnt + EXCLUDED.wtsd_cnt,
                    wsd_cnt = player_stat_buckets.wsd_cnt + EXCLUDED.wsd_cnt,
                    wwsf_cnt = player_stat_buckets.wwsf_cnt + EXCLUDED.wwsf_cnt,
                    river_showdown_bluffs = player_stat_buckets.river_showdown_bluffs + EXCLUDED.river_showdown_bluffs,
                    river_showdown_total = player_stat_buckets.river_showdown_total + EXCLUDED.river_showdown_total,
                    bet_size_small_cnt = player_stat_buckets.bet_size_small_cnt + EXCLUDED.bet_size_small_cnt,
                    bet_size_med_cnt = player_stat_buckets.bet_size_med_cnt + EXCLUDED.bet_size_med_cnt,
                    bet_size_large_cnt = player_stat_buckets.bet_size_large_cnt + EXCLUDED.bet_size_large_cnt,
                    bet_size_overbet_cnt = player_stat_buckets.bet_size_overbet_cnt + EXCLUDED.bet_size_overbet_cnt,
                    rit_offered_cnt = player_stat_buckets.rit_offered_cnt + EXCLUDED.rit_offered_cnt,
                    rit_accepted_cnt = player_stat_buckets.rit_accepted_cnt + EXCLUDED.rit_accepted_cnt,
                    total_bb_won_x100 = player_stat_buckets.total_bb_won_x100 + EXCLUDED.total_bb_won_x100,
                    showdown_bb_won_x100 = player_stat_buckets.showdown_bb_won_x100 + EXCLUDED.showdown_bb_won_x100,
                    non_showdown_bb_won_x100 = player_stat_buckets.non_showdown_bb_won_x100 + EXCLUDED.non_showdown_bb_won_x100,
                    updated_at_ms = EXCLUDED.updated_at_ms",
            )
            .bind(&scope_kinds)
            .bind(&scope_ids)
            .bind(&user_ids)
            .bind(&variants)
            .bind(&formats)
            .bind(&position_buckets)
            .bind(&stack_buckets)
            .bind(&hands_dealt)
            .bind(&vpip_cnt)
            .bind(&pfr_cnt)
            .bind(&threebet_cnt)
            .bind(&threebet_opp)
            .bind(&fold_to_3bet_cnt)
            .bind(&fold_to_3bet_opp)
            .bind(&fourbet_cnt)
            .bind(&fourbet_opp)
            .bind(&limp_cnt)
            .bind(&limp_opp)
            .bind(&limp_fold_cnt)
            .bind(&ats_cnt)
            .bind(&ats_opp)
            .bind(&fold_bb_vs_steal_cnt)
            .bind(&fold_bb_vs_steal_opp)
            .bind(&squeeze_cnt)
            .bind(&squeeze_opp)
            .bind(&straddle_cnt)
            .bind(&saw_flop_cnt)
            .bind(&cbet_flop_cnt)
            .bind(&cbet_flop_opp)
            .bind(&fold_cbet_flop_cnt)
            .bind(&fold_cbet_flop_opp)
            .bind(&xr_flop_cnt)
            .bind(&xr_flop_opp)
            .bind(&turn_barrel_cnt)
            .bind(&turn_barrel_opp)
            .bind(&fold_turn_barrel_cnt)
            .bind(&fold_turn_barrel_opp)
            .bind(&river_bet_cnt)
            .bind(&river_bet_opp)
            .bind(&fold_river_bet_cnt)
            .bind(&fold_river_bet_opp)
            .bind(&donk_flop_cnt)
            .bind(&donk_flop_opp)
            .bind(&postflop_bets_raises)
            .bind(&postflop_calls)
            .bind(&postflop_folds)
            .bind(&wtsd_cnt)
            .bind(&wsd_cnt)
            .bind(&wwsf_cnt)
            .bind(&river_showdown_bluffs)
            .bind(&river_showdown_total)
            .bind(&bet_size_small_cnt)
            .bind(&bet_size_med_cnt)
            .bind(&bet_size_large_cnt)
            .bind(&bet_size_overbet_cnt)
            .bind(&rit_offered_cnt)
            .bind(&rit_accepted_cnt)
            .bind(&total_bb_won_x100)
            .bind(&showdown_bb_won_x100)
            .bind(&non_showdown_bb_won_x100)
            .bind(now_ms)
            .execute(&mut *tx)
            .await
            .map_err(|e| {
                log::error!(
                    "[poker-pg] upsert player_stat_buckets batch ({n} rows, hand {hand_id_i64}): {e}"
                );
                format!("upsert player_stat_buckets: {e}")
            })?;
        }

        let mut h2h_map: BTreeMap<(&str, i64, u64, u64, &str), H2hStatCounters> = BTreeMap::new();
        for h2h in &extracted.h2h_deltas {
            h2h_map
                .entry((
                    h2h.scope_kind.as_str(),
                    h2h.scope_id,
                    h2h.hero_user_id,
                    h2h.villain_user_id,
                    h2h.variant.as_str(),
                ))
                .or_default()
                .merge_from(&h2h.counters);
        }

        if !h2h_map.is_empty() {
            let n = h2h_map.len();
            let mut scope_kinds = Vec::with_capacity(n);
            let mut scope_ids = Vec::with_capacity(n);
            let mut hero_user_ids = Vec::with_capacity(n);
            let mut villain_user_ids = Vec::with_capacity(n);
            let mut variants = Vec::with_capacity(n);
            let mut hands_together = Vec::with_capacity(n);
            let mut hero_net_chips = Vec::with_capacity(n);
            let mut hero_net_bb_x100 = Vec::with_capacity(n);
            let mut biggest_pot_won = Vec::with_capacity(n);
            let mut biggest_pot_lost = Vec::with_capacity(n);
            let mut hero_3bet_vs_cnt = Vec::with_capacity(n);
            let mut hero_3bet_vs_opp = Vec::with_capacity(n);
            let mut hero_cbet_win_cnt = Vec::with_capacity(n);
            let mut hero_cbet_opp = Vec::with_capacity(n);
            let mut villain_showdown_bluffs = Vec::with_capacity(n);
            let mut villain_showdown_total = Vec::with_capacity(n);

            for ((scope_kind, scope_id, hero_user_id, villain_user_id, variant), c) in h2h_map {
                scope_kinds.push(scope_kind);
                scope_ids.push(scope_id);
                hero_user_ids.push(hero_user_id as i64);
                villain_user_ids.push(villain_user_id as i64);
                variants.push(variant);
                hands_together.push(c.hands_together as i64);
                hero_net_chips.push(c.hero_net_chips);
                hero_net_bb_x100.push(c.hero_net_bb_x100);
                biggest_pot_won.push(c.biggest_pot_won);
                biggest_pot_lost.push(c.biggest_pot_lost);
                hero_3bet_vs_cnt.push(c.hero_3bet_vs_cnt as i64);
                hero_3bet_vs_opp.push(c.hero_3bet_vs_opp as i64);
                hero_cbet_win_cnt.push(c.hero_cbet_win_cnt as i64);
                hero_cbet_opp.push(c.hero_cbet_opp as i64);
                villain_showdown_bluffs.push(c.villain_showdown_bluffs as i64);
                villain_showdown_total.push(c.villain_showdown_total as i64);
            }

            sqlx::query(
                "INSERT INTO h2h_stat_buckets (
                    scope_kind, scope_id, hero_user_id, villain_user_id, variant,
                    hands_together, hero_net_chips, hero_net_bb_x100,
                    biggest_pot_won, biggest_pot_lost,
                    hero_3bet_vs_cnt, hero_3bet_vs_opp,
                    hero_cbet_win_cnt, hero_cbet_opp,
                    villain_showdown_bluffs, villain_showdown_total,
                    updated_at_ms
                )
                SELECT
                    u.scope_kind, u.scope_id, u.hero_user_id, u.villain_user_id, u.variant,
                    u.hands_together, u.hero_net_chips, u.hero_net_bb_x100,
                    u.biggest_pot_won, u.biggest_pot_lost,
                    u.hero_3bet_vs_cnt, u.hero_3bet_vs_opp,
                    u.hero_cbet_win_cnt, u.hero_cbet_opp,
                    u.villain_showdown_bluffs, u.villain_showdown_total,
                    $17::BIGINT
                FROM UNNEST(
                    $1::TEXT[], $2::BIGINT[], $3::BIGINT[], $4::BIGINT[], $5::TEXT[],
                    $6::BIGINT[], $7::BIGINT[], $8::BIGINT[],
                    $9::BIGINT[], $10::BIGINT[],
                    $11::BIGINT[], $12::BIGINT[],
                    $13::BIGINT[], $14::BIGINT[],
                    $15::BIGINT[], $16::BIGINT[]
                ) AS u(
                    scope_kind, scope_id, hero_user_id, villain_user_id, variant,
                    hands_together, hero_net_chips, hero_net_bb_x100,
                    biggest_pot_won, biggest_pot_lost,
                    hero_3bet_vs_cnt, hero_3bet_vs_opp,
                    hero_cbet_win_cnt, hero_cbet_opp,
                    villain_showdown_bluffs, villain_showdown_total
                )
                ON CONFLICT (scope_kind, scope_id, hero_user_id, villain_user_id, variant)
                DO UPDATE SET
                    hands_together = h2h_stat_buckets.hands_together + EXCLUDED.hands_together,
                    hero_net_chips = h2h_stat_buckets.hero_net_chips + EXCLUDED.hero_net_chips,
                    hero_net_bb_x100 = h2h_stat_buckets.hero_net_bb_x100 + EXCLUDED.hero_net_bb_x100,
                    biggest_pot_won = GREATEST(h2h_stat_buckets.biggest_pot_won, EXCLUDED.biggest_pot_won),
                    biggest_pot_lost = GREATEST(h2h_stat_buckets.biggest_pot_lost, EXCLUDED.biggest_pot_lost),
                    hero_3bet_vs_cnt = h2h_stat_buckets.hero_3bet_vs_cnt + EXCLUDED.hero_3bet_vs_cnt,
                    hero_3bet_vs_opp = h2h_stat_buckets.hero_3bet_vs_opp + EXCLUDED.hero_3bet_vs_opp,
                    hero_cbet_win_cnt = h2h_stat_buckets.hero_cbet_win_cnt + EXCLUDED.hero_cbet_win_cnt,
                    hero_cbet_opp = h2h_stat_buckets.hero_cbet_opp + EXCLUDED.hero_cbet_opp,
                    villain_showdown_bluffs = h2h_stat_buckets.villain_showdown_bluffs + EXCLUDED.villain_showdown_bluffs,
                    villain_showdown_total = h2h_stat_buckets.villain_showdown_total + EXCLUDED.villain_showdown_total,
                    updated_at_ms = EXCLUDED.updated_at_ms",
            )
            .bind(&scope_kinds)
            .bind(&scope_ids)
            .bind(&hero_user_ids)
            .bind(&villain_user_ids)
            .bind(&variants)
            .bind(&hands_together)
            .bind(&hero_net_chips)
            .bind(&hero_net_bb_x100)
            .bind(&biggest_pot_won)
            .bind(&biggest_pot_lost)
            .bind(&hero_3bet_vs_cnt)
            .bind(&hero_3bet_vs_opp)
            .bind(&hero_cbet_win_cnt)
            .bind(&hero_cbet_opp)
            .bind(&villain_showdown_bluffs)
            .bind(&villain_showdown_total)
            .bind(now_ms)
            .execute(&mut *tx)
            .await
            .map_err(|e| {
                log::error!(
                    "[poker-pg] upsert h2h_stat_buckets batch ({n} rows, hand {hand_id_i64}): {e}"
                );
                format!("upsert h2h_stat_buckets: {e}")
            })?;
        }

        let mut prune_keys: HashSet<(i64, Option<i64>)> = HashSet::new();
        for sample in &extracted.showdown_samples {
            let hole_json =
                serde_json::to_value(&sample.hole_cards).unwrap_or_else(|_| serde_json::json!([]));
            let board_json =
                serde_json::to_value(&sample.board_cards).unwrap_or_else(|_| serde_json::json!([]));
            let club_i64 = sample.club_id.map(|c| c as i64);
            sqlx::query(
                "INSERT INTO player_showdown_samples (
                    hand_id, table_id, club_id, user_id, variant,
                    hole_cards_json, board_cards_json, hand_category,
                    net_delta, pot_size, timestamp_ms
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
                ON CONFLICT (hand_id, user_id) DO NOTHING",
            )
            .bind(sample.hand_id as i64)
            .bind(sample.table_id as i64)
            .bind(club_i64)
            .bind(sample.user_id as i64)
            .bind(&sample.variant)
            .bind(hole_json)
            .bind(board_json)
            .bind(&sample.hand_category)
            .bind(sample.net_delta)
            .bind(sample.pot_size as i64)
            .bind(sample.timestamp_ms as i64)
            .execute(&mut *tx)
            .await
            .map_err(|e| format!("insert player_showdown_samples: {e}"))?;
            prune_keys.insert((sample.user_id as i64, club_i64));
        }

        for (uid, club_i64) in prune_keys {
            sqlx::query(
                "DELETE FROM player_showdown_samples
                 WHERE sample_id IN (
                     SELECT sample_id FROM player_showdown_samples
                     WHERE user_id = $1 AND club_id IS NOT DISTINCT FROM $2
                     ORDER BY timestamp_ms DESC, sample_id DESC
                     OFFSET $3
                 )",
            )
            .bind(uid)
            .bind(club_i64)
            .bind(MAX_SHOWDOWN_SAMPLES_PER_USER_CLUB)
            .execute(&mut *tx)
            .await
            .map_err(|e| format!("prune player_showdown_samples: {e}"))?;
        }

        tx.commit()
            .await
            .map_err(|e| format!("stats ingest commit: {e}"))?;
        Ok(true)
    }

    /// Backfills up to `batch_limit` historical hands from `hand_records` not yet recorded in
    /// `stats_ingested_hands`.
    pub async fn backfill_unprocessed_hands(&self, batch_limit: i64) -> Result<usize, String> {
        let limit = batch_limit.clamp(1, 500);
        let rows = sqlx::query(
            "SELECT h.hand_id, h.record_json,
                    (EXISTS(SELECT 1 FROM tournament_tables tt WHERE tt.table_id = h.table_id)
                     OR COALESCE((a.config_json->>'tournament_mode')::boolean, FALSE)) AS is_tournament
             FROM hand_records h
             LEFT JOIN stats_ingested_hands s ON s.hand_id = h.hand_id
             LEFT JOIN active_tables a ON a.table_id = h.table_id
             WHERE s.hand_id IS NULL
             ORDER BY h.hand_id ASC
             LIMIT $1",
        )
        .bind(limit)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| format!("backfill query: {e}"))?;

        let mut ingested = 0usize;
        for row in rows {
            let global_hand_id: i64 = row
                .try_get("hand_id")
                .map_err(|e| format!("backfill hand_id col: {e}"))?;
            let is_tournament: bool = row.try_get("is_tournament").unwrap_or(false);
            let record_json: serde_json::Value = row
                .try_get("record_json")
                .map_err(|e| format!("backfill record_json col: {e}"))?;
            let Ok(dto) = serde_json::from_value::<CompletedHandDto>(record_json) else {
                // Mark malformed historical rows as processed so backfill never stalls forever.
                let _ = sqlx::query(
                    "INSERT INTO stats_ingested_hands (hand_id, ingested_at_ms) VALUES ($1, $2) ON CONFLICT DO NOTHING",
                )
                .bind(global_hand_id)
                .bind(current_unix_ms() as i64)
                .execute(&self.pool)
                .await;
                continue;
            };
            let mut record = dto.into_record();
            record.hand_id = HandId(global_hand_id as u64);
            let fmt = if is_tournament { "tournament" } else { "cash" };
            if self.ingest_hand_record(&record, fmt).await? {
                ingested += 1;
            }
        }
        Ok(ingested)
    }

    /// Loads stat bucket rows matching `(scope_kind, scope_id, user_id)` and optional
    /// `variant`/`format` filters.
    pub async fn get_player_buckets(
        &self,
        scope_kind: &str,
        scope_id: i64,
        user_id: u64,
        variant: Option<&str>,
        format: Option<&str>,
    ) -> Result<Vec<PlayerBucketRow>, String> {
        let rows = sqlx::query(
            "SELECT scope_kind, scope_id, user_id, variant, format, position_bucket, stack_bucket,
                    hands_dealt, vpip_cnt, pfr_cnt,
                    threebet_cnt, threebet_opp, fold_to_3bet_cnt, fold_to_3bet_opp,
                    fourbet_cnt, fourbet_opp, limp_cnt, limp_opp, limp_fold_cnt,
                    ats_cnt, ats_opp, fold_bb_vs_steal_cnt, fold_bb_vs_steal_opp,
                    squeeze_cnt, squeeze_opp, straddle_cnt,
                    saw_flop_cnt, cbet_flop_cnt, cbet_flop_opp,
                    fold_cbet_flop_cnt, fold_cbet_flop_opp,
                    xr_flop_cnt, xr_flop_opp,
                    turn_barrel_cnt, turn_barrel_opp,
                    fold_turn_barrel_cnt, fold_turn_barrel_opp,
                    river_bet_cnt, river_bet_opp,
                    fold_river_bet_cnt, fold_river_bet_opp,
                    donk_flop_cnt, donk_flop_opp,
                    postflop_bets_raises, postflop_calls, postflop_folds,
                    wtsd_cnt, wsd_cnt, wwsf_cnt,
                    river_showdown_bluffs, river_showdown_total,
                    bet_size_small_cnt, bet_size_med_cnt, bet_size_large_cnt, bet_size_overbet_cnt,
                    rit_offered_cnt, rit_accepted_cnt,
                    total_bb_won_x100, showdown_bb_won_x100, non_showdown_bb_won_x100
             FROM player_stat_buckets
             WHERE scope_kind = $1
               AND scope_id = $2
               AND user_id = $3
               AND ($4::TEXT IS NULL OR variant = $4)
               AND ($5::TEXT IS NULL OR format = $5)",
        )
        .bind(scope_kind)
        .bind(scope_id)
        .bind(user_id as i64)
        .bind(variant)
        .bind(format)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| format!("get_player_buckets: {e}"))?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(decode_bucket_row(&row)?);
        }
        Ok(out)
    }

    /// Batch-loads `("all", "all")` aggregated counters for seated players in a club table HUD.
    pub async fn get_table_hud_players(
        &self,
        club_id: u64,
        user_ids: &[u64],
        variant: Option<&str>,
        format: Option<&str>,
    ) -> Result<HashMap<u64, PlayerStatCounters>, String> {
        if user_ids.is_empty() {
            return Ok(HashMap::new());
        }
        let ids_i64: Vec<i64> = user_ids.iter().map(|&u| u as i64).collect();
        let rows = sqlx::query(
            "SELECT scope_kind, scope_id, user_id, variant, format, position_bucket, stack_bucket,
                    hands_dealt, vpip_cnt, pfr_cnt,
                    threebet_cnt, threebet_opp, fold_to_3bet_cnt, fold_to_3bet_opp,
                    fourbet_cnt, fourbet_opp, limp_cnt, limp_opp, limp_fold_cnt,
                    ats_cnt, ats_opp, fold_bb_vs_steal_cnt, fold_bb_vs_steal_opp,
                    squeeze_cnt, squeeze_opp, straddle_cnt,
                    saw_flop_cnt, cbet_flop_cnt, cbet_flop_opp,
                    fold_cbet_flop_cnt, fold_cbet_flop_opp,
                    xr_flop_cnt, xr_flop_opp,
                    turn_barrel_cnt, turn_barrel_opp,
                    fold_turn_barrel_cnt, fold_turn_barrel_opp,
                    river_bet_cnt, river_bet_opp,
                    fold_river_bet_cnt, fold_river_bet_opp,
                    donk_flop_cnt, donk_flop_opp,
                    postflop_bets_raises, postflop_calls, postflop_folds,
                    wtsd_cnt, wsd_cnt, wwsf_cnt,
                    river_showdown_bluffs, river_showdown_total,
                    bet_size_small_cnt, bet_size_med_cnt, bet_size_large_cnt, bet_size_overbet_cnt,
                    rit_offered_cnt, rit_accepted_cnt,
                    total_bb_won_x100, showdown_bb_won_x100, non_showdown_bb_won_x100
             FROM player_stat_buckets
             WHERE scope_kind = 'club'
               AND scope_id = $1
               AND user_id = ANY($2::BIGINT[])
               AND position_bucket = 'all'
               AND stack_bucket = 'all'
               AND ($3::TEXT IS NULL OR variant = $3)
               AND ($4::TEXT IS NULL OR format = $4)",
        )
        .bind(club_id as i64)
        .bind(&ids_i64)
        .bind(variant)
        .bind(format)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| format!("get_table_hud_players: {e}"))?;

        let mut map: HashMap<u64, PlayerStatCounters> = HashMap::new();
        for row in rows {
            let decoded = decode_bucket_row(&row)?;
            map.entry(decoded.user_id)
                .or_default()
                .merge_from(&decoded.counters);
        }
        Ok(map)
    }

    /// Loads aggregated head-to-head counters for `(hero_user_id, villain_user_id)` in a scope.
    pub async fn get_h2h(
        &self,
        scope_kind: &str,
        scope_id: i64,
        hero_user_id: u64,
        villain_user_id: u64,
        variant: Option<&str>,
    ) -> Result<H2hStatCounters, String> {
        let rows = sqlx::query(
            "SELECT hands_together, hero_net_chips, hero_net_bb_x100,
                    biggest_pot_won, biggest_pot_lost,
                    hero_3bet_vs_cnt, hero_3bet_vs_opp,
                    hero_cbet_win_cnt, hero_cbet_opp,
                    villain_showdown_bluffs, villain_showdown_total
             FROM h2h_stat_buckets
             WHERE scope_kind = $1
               AND scope_id = $2
               AND hero_user_id = $3
               AND villain_user_id = $4
               AND ($5::TEXT IS NULL OR variant = $5)",
        )
        .bind(scope_kind)
        .bind(scope_id)
        .bind(hero_user_id as i64)
        .bind(villain_user_id as i64)
        .bind(variant)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| format!("get_h2h: {e}"))?;

        let mut acc = H2hStatCounters::default();
        for row in rows {
            let item = H2hStatCounters {
                hands_together: row.try_get::<i64, _>("hands_together").unwrap_or(0) as u64,
                hero_net_chips: row.try_get::<i64, _>("hero_net_chips").unwrap_or(0),
                hero_net_bb_x100: row.try_get::<i64, _>("hero_net_bb_x100").unwrap_or(0),
                biggest_pot_won: row.try_get::<i64, _>("biggest_pot_won").unwrap_or(0),
                biggest_pot_lost: row.try_get::<i64, _>("biggest_pot_lost").unwrap_or(0),
                hero_3bet_vs_cnt: row.try_get::<i64, _>("hero_3bet_vs_cnt").unwrap_or(0) as u64,
                hero_3bet_vs_opp: row.try_get::<i64, _>("hero_3bet_vs_opp").unwrap_or(0) as u64,
                hero_cbet_win_cnt: row.try_get::<i64, _>("hero_cbet_win_cnt").unwrap_or(0) as u64,
                hero_cbet_opp: row.try_get::<i64, _>("hero_cbet_opp").unwrap_or(0) as u64,
                villain_showdown_bluffs: row
                    .try_get::<i64, _>("villain_showdown_bluffs")
                    .unwrap_or(0) as u64,
                villain_showdown_total: row
                    .try_get::<i64, _>("villain_showdown_total")
                    .unwrap_or(0) as u64,
            };
            acc.merge_from(&item);
        }
        Ok(acc)
    }

    /// Lists up to `limit` (capped at 30) revealed showdown samples for `user_id`.
    pub async fn list_showdowns(
        &self,
        user_id: u64,
        club_id: Option<u64>,
        variant: Option<&str>,
        limit: i64,
    ) -> Result<Vec<ShowdownSampleRecord>, String> {
        self.list_showdowns_for_viewer(user_id, None, club_id, variant, limit)
            .await
    }

    /// Lists showdown samples for `user_id`, optionally restricting opponent samples to hands
    /// witnessed by `viewer_user_id` (present in `hand_participants`).
    pub async fn list_showdowns_for_viewer(
        &self,
        user_id: u64,
        viewer_user_id: Option<u64>,
        club_id: Option<u64>,
        variant: Option<&str>,
        limit: i64,
    ) -> Result<Vec<ShowdownSampleRecord>, String> {
        let lim = limit.clamp(1, MAX_SHOWDOWN_SAMPLES_PER_USER_CLUB);
        let filter_witness = viewer_user_id.filter(|&v| v != user_id);
        let rows = sqlx::query(
            "SELECT s.hand_id, s.table_id, s.club_id, s.user_id, s.variant,
                    s.hole_cards_json, s.board_cards_json, s.hand_category,
                    s.net_delta, s.pot_size, s.timestamp_ms
             FROM player_showdown_samples s
             WHERE s.user_id = $1
               AND ($2::BIGINT IS NULL OR s.club_id = $2)
               AND ($3::TEXT IS NULL OR s.variant = $3)
               AND (
                   $5::BIGINT IS NULL
                   OR EXISTS (
                       SELECT 1 FROM hand_participants hp
                       WHERE hp.hand_id = s.hand_id
                         AND hp.user_id = $5
                   )
               )
             ORDER BY s.timestamp_ms DESC, s.sample_id DESC
             LIMIT $4",
        )
        .bind(user_id as i64)
        .bind(club_id.map(|c| c as i64))
        .bind(variant)
        .bind(lim)
        .bind(filter_witness.map(|v| v as i64))
        .fetch_all(&self.pool)
        .await
        .map_err(|e| format!("list_showdowns: {e}"))?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let hole_val: serde_json::Value = row
                .try_get("hole_cards_json")
                .unwrap_or_else(|_| serde_json::json!([]));
            let board_val: serde_json::Value = row
                .try_get("board_cards_json")
                .unwrap_or_else(|_| serde_json::json!([]));
            let hole_cards: Vec<String> = serde_json::from_value(hole_val).unwrap_or_default();
            let board_cards: Vec<String> = serde_json::from_value(board_val).unwrap_or_default();
            out.push(ShowdownSampleRecord {
                hand_id: row.try_get::<i64, _>("hand_id").unwrap_or(0) as u64,
                table_id: row.try_get::<i64, _>("table_id").unwrap_or(0) as u64,
                club_id: row
                    .try_get::<Option<i64>, _>("club_id")
                    .ok()
                    .flatten()
                    .map(|v| v as u64),
                user_id: row.try_get::<i64, _>("user_id").unwrap_or(0) as u64,
                variant: row.try_get("variant").unwrap_or_default(),
                hole_cards,
                board_cards,
                hand_category: row.try_get("hand_category").unwrap_or_default(),
                net_delta: row.try_get::<i64, _>("net_delta").unwrap_or(0),
                pot_size: row.try_get::<i64, _>("pot_size").unwrap_or(0).max(0) as u64,
                timestamp_ms: row.try_get::<i64, _>("timestamp_ms").unwrap_or(0).max(0) as u64,
            });
        }
        Ok(out)
    }

    /// Queries aggregated tournament career stats from `tournament_entries JOIN club_tournaments`.
    pub async fn get_tournament_career(
        &self,
        user_id: u64,
        club_id: Option<u64>,
    ) -> Result<TournamentCareerSummary, String> {
        let row = sqlx::query(
            "SELECT
                COUNT(*)::BIGINT AS tournaments_played,
                COUNT(*) FILTER (WHERE e.payout_chips > 0)::BIGINT AS itm_count,
                COUNT(*) FILTER (WHERE e.finish_rank = 1)::BIGINT AS wins,
                COALESCE(SUM(e.payout_chips), 0)::BIGINT AS total_payout_chips,
                COALESCE(SUM(e.knockouts), 0)::BIGINT AS total_knockouts,
                COALESCE(SUM(e.bounties_won_chips), 0)::BIGINT AS bounties_won_chips,
                AVG(e.finish_rank)::DOUBLE PRECISION AS avg_finish_rank,
                COALESCE(SUM(e.entry_count), 0)::BIGINT AS total_entries,
                COALESCE(SUM(e.rebuy_count), 0)::BIGINT AS total_rebuys,
                COUNT(*) FILTER (WHERE e.addon_taken)::BIGINT AS total_addons
             FROM tournament_entries e
             JOIN club_tournaments t ON t.id = e.tournament_id
             WHERE e.user_id = $1
               AND ($2::BIGINT IS NULL OR t.club_id = $2)",
        )
        .bind(user_id as i64)
        .bind(club_id.map(|c| c as i64))
        .fetch_one(&self.pool)
        .await
        .map_err(|e| format!("get_tournament_career: {e}"))?;

        let tournaments_played = row.try_get::<i64, _>("tournaments_played").unwrap_or(0).max(0) as u64;
        let itm_count = row.try_get::<i64, _>("itm_count").unwrap_or(0).max(0) as u64;
        let itm_pct = if tournaments_played > 0 {
            Some(((itm_count as f64 * 100.0) / tournaments_played as f64 * 10.0).round() / 10.0)
        } else {
            None
        };
        let avg_finish_rank = row
            .try_get::<Option<f64>, _>("avg_finish_rank")
            .ok()
            .flatten()
            .map(|v| (v * 10.0).round() / 10.0);

        Ok(TournamentCareerSummary {
            tournaments_played,
            itm_count,
            itm_pct,
            wins: row.try_get::<i64, _>("wins").unwrap_or(0).max(0) as u64,
            total_payout_chips: row.try_get::<i64, _>("total_payout_chips").unwrap_or(0).max(0) as u64,
            total_knockouts: row.try_get::<i64, _>("total_knockouts").unwrap_or(0).max(0) as u64,
            bounties_won_chips: row.try_get::<i64, _>("bounties_won_chips").unwrap_or(0).max(0) as u64,
            avg_finish_rank,
            total_entries: row.try_get::<i64, _>("total_entries").unwrap_or(0).max(0) as u64,
            total_rebuys: row.try_get::<i64, _>("total_rebuys").unwrap_or(0).max(0) as u64,
            total_addons: row.try_get::<i64, _>("total_addons").unwrap_or(0).max(0) as u64,
        })
    }

    /// Reads a single private player note written by `owner_user_id` for `target_user_id`.
    pub async fn get_note(
        &self,
        owner_user_id: u64,
        target_user_id: u64,
    ) -> Result<Option<PlayerNoteRecord>, String> {
        let row = sqlx::query(
            "SELECT owner_user_id, target_user_id, color_tag, note_text, updated_at_ms
             FROM player_notes
             WHERE owner_user_id = $1 AND target_user_id = $2",
        )
        .bind(owner_user_id as i64)
        .bind(target_user_id as i64)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| format!("get_note: {e}"))?;
        Ok(row.map(|r| decode_note_row(&r)))
    }

    /// Batch-loads private notes written by `owner_user_id` for a list of `target_user_ids`.
    pub async fn list_notes_for_targets(
        &self,
        owner_user_id: u64,
        target_user_ids: &[u64],
    ) -> Result<HashMap<u64, PlayerNoteRecord>, String> {
        if target_user_ids.is_empty() {
            return Ok(HashMap::new());
        }
        let ids_i64: Vec<i64> = target_user_ids.iter().map(|&u| u as i64).collect();
        let rows = sqlx::query(
            "SELECT owner_user_id, target_user_id, color_tag, note_text, updated_at_ms
             FROM player_notes
             WHERE owner_user_id = $1 AND target_user_id = ANY($2::BIGINT[])",
        )
        .bind(owner_user_id as i64)
        .bind(&ids_i64)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| format!("list_notes_for_targets: {e}"))?;

        let mut map = HashMap::with_capacity(rows.len());
        for row in rows {
            let note = decode_note_row(&row);
            map.insert(note.target_user_id, note);
        }
        Ok(map)
    }

    /// Creates or updates a private note for `(owner_user_id, target_user_id)`.
    pub async fn upsert_note(
        &self,
        owner_user_id: u64,
        target_user_id: u64,
        color_tag: &str,
        note_text: &str,
        updated_at_ms: u64,
    ) -> Result<PlayerNoteRecord, String> {
        let row = sqlx::query(
            "INSERT INTO player_notes (owner_user_id, target_user_id, color_tag, note_text, updated_at_ms)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (owner_user_id, target_user_id) DO UPDATE SET
                 color_tag = EXCLUDED.color_tag,
                 note_text = EXCLUDED.note_text,
                 updated_at_ms = EXCLUDED.updated_at_ms
             RETURNING owner_user_id, target_user_id, color_tag, note_text, updated_at_ms",
        )
        .bind(owner_user_id as i64)
        .bind(target_user_id as i64)
        .bind(color_tag)
        .bind(note_text)
        .bind(updated_at_ms as i64)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| format!("upsert_note: {e}"))?;
        Ok(decode_note_row(&row))
    }

    /// Reads a user's current Stats Pro entitlement row (defaulting to Free if absent).
    pub async fn get_entitlement(&self, user_id: u64) -> Result<StatsEntitlementRecord, String> {
        let row = sqlx::query(
            "SELECT user_id, tier, trial_started_at_secs, trial_used, pass_expires_at_secs,
                    sub_provider, sub_product_id, sub_original_tx_id, sub_expires_at_secs,
                    sub_status, updated_at_secs
             FROM stats_entitlements
             WHERE user_id = $1",
        )
        .bind(user_id as i64)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| format!("get_entitlement: {e}"))?;
        Ok(row
            .map(|r| decode_entitlement_row(&r))
            .unwrap_or_else(|| StatsEntitlementRecord::free(user_id)))
    }

    /// Atomically activates the one-time free trial for `user_id` if never used before.
    ///
    /// Returns `(record, newly_activated)`. Re-calling after activation never extends or resets
    /// the trial.
    pub async fn activate_trial(
        &self,
        user_id: u64,
        trial_days: u64,
        now_secs: u64,
    ) -> Result<(StatsEntitlementRecord, bool), String> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| format!("activate_trial begin: {e}"))?;

        sqlx::query(
            "INSERT INTO stats_entitlements (user_id, tier, trial_used, updated_at_secs)
             VALUES ($1, 'free', FALSE, $2)
             ON CONFLICT (user_id) DO NOTHING",
        )
        .bind(user_id as i64)
        .bind(now_secs as i64)
        .execute(&mut *tx)
        .await
        .map_err(|e| format!("activate_trial ensure: {e}"))?;

        let row = sqlx::query(
            "SELECT user_id, tier, trial_started_at_secs, trial_used, pass_expires_at_secs,
                    sub_provider, sub_product_id, sub_original_tx_id, sub_expires_at_secs,
                    sub_status, updated_at_secs
             FROM stats_entitlements
             WHERE user_id = $1
             FOR UPDATE",
        )
        .bind(user_id as i64)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| format!("activate_trial lock: {e}"))?;

        let current = decode_entitlement_row(&row);
        if current.trial_used {
            tx.commit()
                .await
                .map_err(|e| format!("activate_trial commit noop: {e}"))?;
            return Ok((current, false));
        }

        // SEC-08: Block 7-day Stats Pro trial grants for recreated tombstoned identities.
        let tombstoned: bool =
            sqlx::query_scalar("SELECT identity_tombstoned FROM users WHERE user_id = $1")
                .bind(user_id as i64)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| format!("activate_trial tombstone check: {e}"))?
                .unwrap_or(false);
        if tombstoned {
            tx.commit()
                .await
                .map_err(|e| format!("activate_trial commit tombstoned: {e}"))?;
            return Ok((current, false));
        }

        let trial_end = current
            .pass_expires_at_secs
            .unwrap_or(0)
            .max(now_secs)
            .saturating_add(trial_days.max(1).saturating_mul(86_400));
        let updated_row = sqlx::query(
            "UPDATE stats_entitlements
             SET tier = 'trial',
                 trial_started_at_secs = $2,
                 trial_used = TRUE,
                 pass_expires_at_secs = $3,
                 updated_at_secs = $2
             WHERE user_id = $1
             RETURNING user_id, tier, trial_started_at_secs, trial_used, pass_expires_at_secs,
                       sub_provider, sub_product_id, sub_original_tx_id, sub_expires_at_secs,
                       sub_status, updated_at_secs",
        )
        .bind(user_id as i64)
        .bind(now_secs as i64)
        .bind(trial_end as i64)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| format!("activate_trial update: {e}"))?;

        tx.commit()
            .await
            .map_err(|e| format!("activate_trial commit: {e}"))?;
        Ok((decode_entitlement_row(&updated_row), true))
    }

    /// Atomically debits Hosting Credits from `credit_wallets` (keyed by `user_id.to_string()`,
    /// matching [`crate::PgBillingRepo`]), inserts a `credit_ledger_entries` row with a unique
    /// `idempotency_key`, and extends `stats_entitlements.pass_expires_at_secs`.
    #[allow(clippy::too_many_arguments)]
    pub async fn redeem_credit_pass(
        &self,
        user_id: u64,
        pass_kind: &str,
        cost_centi: u64,
        duration_secs: u64,
        idempotency_key: &str,
        now_secs: u64,
    ) -> Result<RedeemCreditPassOutcome, StatsRepoError> {
        let owner_id = user_id.to_string();
        let cost_i64 = cost_centi as i64;
        let reason = format!("Table Intel Pro Pass ({pass_kind})");

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| StatsRepoError::Database(format!("redeem_pass begin: {e}")))?;

        // Ensure wallet row exists and lock it before checking balance or idempotency.
        sqlx::query(
            "INSERT INTO credit_wallets (owner_id, balance_centi, starter_granted, delinquent, updated_at_secs)
             VALUES ($1, 0, FALSE, FALSE, $2)
             ON CONFLICT (owner_id) DO NOTHING",
        )
        .bind(&owner_id)
        .bind(now_secs as i64)
        .execute(&mut *tx)
        .await
        .map_err(|e| StatsRepoError::Database(format!("redeem_pass ensure wallet: {e}")))?;

        let wallet_row = sqlx::query(
            "SELECT balance_centi, delinquent FROM credit_wallets WHERE owner_id = $1 FOR UPDATE",
        )
        .bind(&owner_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| StatsRepoError::Database(format!("redeem_pass lock wallet: {e}")))?;
        let bal_i64: i64 = wallet_row
            .try_get("balance_centi")
            .map_err(|e| StatsRepoError::Database(format!("redeem_pass bal col: {e}")))?;
        let delinquent: bool = wallet_row
            .try_get("delinquent")
            .map_err(|e| StatsRepoError::Database(format!("redeem_pass del col: {e}")))?;

        let existing_ledger: Option<i64> = sqlx::query_scalar(
            "SELECT balance_after_centi FROM credit_ledger_entries WHERE idempotency_key = $1",
        )
        .bind(idempotency_key)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| StatsRepoError::Database(format!("redeem_pass check idem: {e}")))?;

        if existing_ledger.is_some() {
            let ent_row = sqlx::query(
                "SELECT user_id, tier, trial_started_at_secs, trial_used, pass_expires_at_secs,
                        sub_provider, sub_product_id, sub_original_tx_id, sub_expires_at_secs,
                        sub_status, updated_at_secs
                 FROM stats_entitlements
                 WHERE user_id = $1",
            )
            .bind(user_id as i64)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| StatsRepoError::Database(format!("redeem_pass fetch ent: {e}")))?;
            tx.commit()
                .await
                .map_err(|e| StatsRepoError::Database(format!("redeem_pass idem commit: {e}")))?;
            let ent = ent_row
                .map(|r| decode_entitlement_row(&r))
                .unwrap_or_else(|| StatsEntitlementRecord::free(user_id));
            return Ok(RedeemCreditPassOutcome {
                entitlement: ent,
                balance_after_centi: bal_i64.max(0) as u64,
                charged_centi: 0,
                idempotent_replay: true,
            });
        }

        if delinquent {
            return Err(StatsRepoError::WalletDelinquent);
        }

        if bal_i64 < cost_i64 {
            return Err(StatsRepoError::InsufficientCredits {
                available_centi: bal_i64.max(0) as u64,
                required_centi: cost_centi,
            });
        }

        let new_bal_i64: i64 = sqlx::query_scalar(
            "UPDATE credit_wallets
             SET balance_centi = balance_centi - $2, updated_at_secs = $3
             WHERE owner_id = $1
             RETURNING balance_centi",
        )
        .bind(&owner_id)
        .bind(cost_i64)
        .bind(now_secs as i64)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| StatsRepoError::Database(format!("redeem_pass debit wallet: {e}")))?;

        sqlx::query(
            "INSERT INTO credit_ledger_entries
             (owner_id, delta_centi, balance_after_centi, reason, idempotency_key, created_at_secs)
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(&owner_id)
        .bind(-cost_i64)
        .bind(new_bal_i64)
        .bind(&reason)
        .bind(idempotency_key)
        .bind(now_secs as i64)
        .execute(&mut *tx)
        .await
        .map_err(|e| StatsRepoError::Database(format!("redeem_pass insert ledger: {e}")))?;

        sqlx::query(
            "INSERT INTO stats_entitlements (user_id, tier, trial_used, updated_at_secs)
             VALUES ($1, 'free', FALSE, $2)
             ON CONFLICT (user_id) DO NOTHING",
        )
        .bind(user_id as i64)
        .bind(now_secs as i64)
        .execute(&mut *tx)
        .await
        .map_err(|e| StatsRepoError::Database(format!("redeem_pass ensure ent: {e}")))?;

        let cur_row = sqlx::query(
            "SELECT user_id, tier, trial_started_at_secs, trial_used, pass_expires_at_secs,
                    sub_provider, sub_product_id, sub_original_tx_id, sub_expires_at_secs,
                    sub_status, updated_at_secs
             FROM stats_entitlements
             WHERE user_id = $1
             FOR UPDATE",
        )
        .bind(user_id as i64)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| StatsRepoError::Database(format!("redeem_pass lock ent: {e}")))?;
        let cur = decode_entitlement_row(&cur_row);
        let active_sub_exp = if cur.sub_status.as_deref() == Some("active") {
            cur.sub_expires_at_secs.unwrap_or(0)
        } else {
            0
        };
        let base_exp = now_secs
            .max(cur.pass_expires_at_secs.unwrap_or(0))
            .max(active_sub_exp);
        let next_exp = base_exp.saturating_add(duration_secs);

        let upd_row = sqlx::query(
            "UPDATE stats_entitlements
             SET tier = 'credit_pass',
                 pass_expires_at_secs = $2,
                 updated_at_secs = $3
             WHERE user_id = $1
             RETURNING user_id, tier, trial_started_at_secs, trial_used, pass_expires_at_secs,
                       sub_provider, sub_product_id, sub_original_tx_id, sub_expires_at_secs,
                       sub_status, updated_at_secs",
        )
        .bind(user_id as i64)
        .bind(next_exp as i64)
        .bind(now_secs as i64)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| StatsRepoError::Database(format!("redeem_pass update ent: {e}")))?;

        tx.commit()
            .await
            .map_err(|e| StatsRepoError::Database(format!("redeem_pass commit: {e}")))?;

        Ok(RedeemCreditPassOutcome {
            entitlement: decode_entitlement_row(&upd_row),
            balance_after_centi: new_bal_i64.max(0) as u64,
            charged_centi: cost_centi,
            idempotent_replay: false,
        })
    }

    /// Atomically applies a verified store subscription receipt (`"apple_sub"` or `"google_sub"`)
    /// to `stats_entitlements`, idempotent by `(provider, original_tx_id)`.
    ///
    /// Rejects claiming an `original_tx_id` already bound to a different `user_id`, and ignores
    /// exact or stale replays so out-of-order deliveries never shorten an active subscription.
    /// Returns `(record, newly_applied)` (`false` on idempotent/stale replay).
    #[allow(clippy::too_many_arguments)]
    pub async fn grant_subscription_entitlement(
        &self,
        user_id: u64,
        provider: &str,
        product_id: &str,
        original_tx_id: &str,
        expires_at_secs: u64,
        status: &str,
        now_secs: u64,
    ) -> Result<(StatsEntitlementRecord, bool), String> {
        if !matches!(provider, "apple_sub" | "google_sub") {
            return Err("provider must be 'apple_sub' or 'google_sub'".to_owned());
        }
        if !matches!(status, "active" | "grace" | "expired" | "revoked") {
            return Err("status must be 'active', 'grace', 'expired', or 'revoked'".to_owned());
        }
        let product_id = product_id.trim();
        let original_tx_id = original_tx_id.trim();
        if product_id.is_empty() || original_tx_id.is_empty() {
            return Err("product_id and original_tx_id must be non-empty".to_owned());
        }

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| format!("grant_subscription begin: {e}"))?;

        let lock_key = format!("stats_sub:{provider}:{original_tx_id}");
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
            .bind(&lock_key)
            .execute(&mut *tx)
            .await
            .map_err(|e| format!("grant_subscription advisory lock: {e}"))?;

        let bound_other: Option<i64> = sqlx::query_scalar(
            "SELECT user_id FROM stats_entitlements
             WHERE sub_provider = $1 AND sub_original_tx_id = $2 AND user_id <> $3
             LIMIT 1",
        )
        .bind(provider)
        .bind(original_tx_id)
        .bind(user_id as i64)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| format!("grant_subscription conflict check: {e}"))?;
        if bound_other.is_some() {
            return Err("subscription transaction is already bound to another user".to_owned());
        }

        sqlx::query(
            "INSERT INTO stats_entitlements (user_id, tier, trial_used, updated_at_secs)
             VALUES ($1, 'free', FALSE, $2)
             ON CONFLICT (user_id) DO NOTHING",
        )
        .bind(user_id as i64)
        .bind(now_secs as i64)
        .execute(&mut *tx)
        .await
        .map_err(|e| format!("grant_subscription ensure: {e}"))?;

        let row = sqlx::query(
            "SELECT user_id, tier, trial_started_at_secs, trial_used, pass_expires_at_secs,
                    sub_provider, sub_product_id, sub_original_tx_id, sub_expires_at_secs,
                    sub_status, updated_at_secs
             FROM stats_entitlements
             WHERE user_id = $1
             FOR UPDATE",
        )
        .bind(user_id as i64)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| format!("grant_subscription lock: {e}"))?;

        let current = decode_entitlement_row(&row);
        let same_tx = current.sub_provider.as_deref() == Some(provider)
            && current.sub_original_tx_id.as_deref() == Some(original_tx_id);
        let exact_replay = same_tx
            && current.sub_product_id.as_deref() == Some(product_id)
            && current.sub_expires_at_secs == Some(expires_at_secs)
            && current.sub_status.as_deref() == Some(status);
        let stale_renewal = same_tx
            && current.sub_product_id.as_deref() == Some(product_id)
            && matches!(status, "active" | "grace")
            && matches!(current.sub_status.as_deref(), Some("active" | "grace"))
            && current.sub_expires_at_secs.unwrap_or(0) >= expires_at_secs;

        if exact_replay || stale_renewal {
            tx.commit()
                .await
                .map_err(|e| format!("grant_subscription noop commit: {e}"))?;
            return Ok((current, false));
        }

        let next_tier = if matches!(status, "active" | "grace") {
            provider
        } else if current.pass_expires_at_secs.is_some_and(|exp| exp > now_secs) {
            if current.tier == "trial" {
                "trial"
            } else {
                "credit_pass"
            }
        } else {
            "free"
        };

        let upd_row = sqlx::query(
            "UPDATE stats_entitlements
             SET tier = $2,
                 sub_provider = $3,
                 sub_product_id = $4,
                 sub_original_tx_id = $5,
                 sub_expires_at_secs = $6,
                 sub_status = $7,
                 updated_at_secs = $8
             WHERE user_id = $1
             RETURNING user_id, tier, trial_started_at_secs, trial_used, pass_expires_at_secs,
                       sub_provider, sub_product_id, sub_original_tx_id, sub_expires_at_secs,
                       sub_status, updated_at_secs",
        )
        .bind(user_id as i64)
        .bind(next_tier)
        .bind(provider)
        .bind(product_id)
        .bind(original_tx_id)
        .bind(expires_at_secs as i64)
        .bind(status)
        .bind(now_secs as i64)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| format!("grant_subscription update: {e}"))?;

        tx.commit()
            .await
            .map_err(|e| format!("grant_subscription commit: {e}"))?;
        Ok((decode_entitlement_row(&upd_row), true))
    }

    /// Applies an authoritative store webhook lifecycle transition (`"active"`, `"grace"`,
    /// `"expired"`, or `"revoked"`) to the `stats_entitlements` row matching `provider` and
    /// any identifier in `tx_identifiers` (supporting both raw transaction IDs / purchase tokens
    /// and SHA-256 token hashes).
    ///
    /// Returns `Ok(false)` cleanly when no matching subscription exists (e.g., a one-time
    /// Hosting Credit pack webhook). Uses `pg_advisory_xact_lock` + `FOR UPDATE` row locking.
    pub async fn apply_subscription_webhook_status(
        &self,
        provider: &str,
        tx_identifiers: &[String],
        status: &str,
        expires_at_secs: Option<u64>,
        now_secs: u64,
    ) -> Result<bool, String> {
        if !matches!(provider, "apple_sub" | "google_sub") {
            return Err("provider must be 'apple_sub' or 'google_sub'".to_owned());
        }
        if !matches!(status, "active" | "grace" | "expired" | "revoked") {
            return Err("status must be 'active', 'grace', 'expired', or 'revoked'".to_owned());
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

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| format!("apply_subscription_webhook begin: {e}"))?;

        for id in &ids {
            let lock_key = format!("stats_sub:{provider}:{id}");
            sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
                .bind(&lock_key)
                .execute(&mut *tx)
                .await
                .map_err(|e| format!("apply_subscription_webhook advisory lock: {e}"))?;
        }

        let row = sqlx::query(
            "SELECT user_id, tier, trial_started_at_secs, trial_used, pass_expires_at_secs,
                    sub_provider, sub_product_id, sub_original_tx_id, sub_expires_at_secs,
                    sub_status, updated_at_secs
             FROM stats_entitlements
             WHERE sub_provider = $1 AND sub_original_tx_id = ANY($2)
             ORDER BY user_id ASC
             LIMIT 1
             FOR UPDATE",
        )
        .bind(provider)
        .bind(&ids)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| format!("apply_subscription_webhook lookup: {e}"))?;

        let Some(row) = row else {
            tx.commit()
                .await
                .map_err(|e| format!("apply_subscription_webhook noop commit: {e}"))?;
            return Ok(false);
        };

        let current = decode_entitlement_row(&row);
        let next_expires_at_secs = match status {
            "active" | "grace" => match (current.sub_expires_at_secs, expires_at_secs) {
                (Some(cur), Some(new_exp)) => Some(cur.max(new_exp)),
                (Some(cur), None) => Some(cur),
                (None, new_exp) => new_exp,
            },
            "revoked" | "expired" => expires_at_secs.or(current.sub_expires_at_secs),
            _ => current.sub_expires_at_secs,
        };

        let next_tier = if matches!(status, "active" | "grace") {
            provider
        } else if current.pass_expires_at_secs.is_some_and(|exp| exp > now_secs) {
            if current.tier == "trial" {
                "trial"
            } else {
                "credit_pass"
            }
        } else {
            "free"
        };

        sqlx::query(
            "UPDATE stats_entitlements
             SET tier = $2,
                 sub_status = $3,
                 sub_expires_at_secs = $4,
                 updated_at_secs = $5
             WHERE user_id = $1",
        )
        .bind(current.user_id as i64)
        .bind(next_tier)
        .bind(status)
        .bind(next_expires_at_secs.map(|v| v as i64))
        .bind(now_secs as i64)
        .execute(&mut *tx)
        .await
        .map_err(|e| format!("apply_subscription_webhook update: {e}"))?;

        tx.commit()
            .await
            .map_err(|e| format!("apply_subscription_webhook commit: {e}"))?;
        Ok(true)
    }
}

fn decode_bucket_row(row: &PgRow) -> Result<PlayerBucketRow, String> {
    let get_u64 = |col: &str| row.try_get::<i64, _>(col).unwrap_or(0).max(0) as u64;
    Ok(PlayerBucketRow {
        scope_kind: row
            .try_get("scope_kind")
            .map_err(|e| format!("scope_kind col: {e}"))?,
        scope_id: row
            .try_get("scope_id")
            .map_err(|e| format!("scope_id col: {e}"))?,
        user_id: get_u64("user_id"),
        variant: row
            .try_get("variant")
            .map_err(|e| format!("variant col: {e}"))?,
        format: row
            .try_get("format")
            .map_err(|e| format!("format col: {e}"))?,
        position_bucket: row
            .try_get("position_bucket")
            .map_err(|e| format!("position_bucket col: {e}"))?,
        stack_bucket: row
            .try_get("stack_bucket")
            .map_err(|e| format!("stack_bucket col: {e}"))?,
        counters: PlayerStatCounters {
            hands_dealt: get_u64("hands_dealt"),
            vpip_cnt: get_u64("vpip_cnt"),
            pfr_cnt: get_u64("pfr_cnt"),
            threebet_cnt: get_u64("threebet_cnt"),
            threebet_opp: get_u64("threebet_opp"),
            fold_to_3bet_cnt: get_u64("fold_to_3bet_cnt"),
            fold_to_3bet_opp: get_u64("fold_to_3bet_opp"),
            fourbet_cnt: get_u64("fourbet_cnt"),
            fourbet_opp: get_u64("fourbet_opp"),
            limp_cnt: get_u64("limp_cnt"),
            limp_opp: get_u64("limp_opp"),
            limp_fold_cnt: get_u64("limp_fold_cnt"),
            ats_cnt: get_u64("ats_cnt"),
            ats_opp: get_u64("ats_opp"),
            fold_bb_vs_steal_cnt: get_u64("fold_bb_vs_steal_cnt"),
            fold_bb_vs_steal_opp: get_u64("fold_bb_vs_steal_opp"),
            squeeze_cnt: get_u64("squeeze_cnt"),
            squeeze_opp: get_u64("squeeze_opp"),
            straddle_cnt: get_u64("straddle_cnt"),
            saw_flop_cnt: get_u64("saw_flop_cnt"),
            cbet_flop_cnt: get_u64("cbet_flop_cnt"),
            cbet_flop_opp: get_u64("cbet_flop_opp"),
            fold_cbet_flop_cnt: get_u64("fold_cbet_flop_cnt"),
            fold_cbet_flop_opp: get_u64("fold_cbet_flop_opp"),
            xr_flop_cnt: get_u64("xr_flop_cnt"),
            xr_flop_opp: get_u64("xr_flop_opp"),
            turn_barrel_cnt: get_u64("turn_barrel_cnt"),
            turn_barrel_opp: get_u64("turn_barrel_opp"),
            fold_turn_barrel_cnt: get_u64("fold_turn_barrel_cnt"),
            fold_turn_barrel_opp: get_u64("fold_turn_barrel_opp"),
            river_bet_cnt: get_u64("river_bet_cnt"),
            river_bet_opp: get_u64("river_bet_opp"),
            fold_river_bet_cnt: get_u64("fold_river_bet_cnt"),
            fold_river_bet_opp: get_u64("fold_river_bet_opp"),
            donk_flop_cnt: get_u64("donk_flop_cnt"),
            donk_flop_opp: get_u64("donk_flop_opp"),
            postflop_bets_raises: get_u64("postflop_bets_raises"),
            postflop_calls: get_u64("postflop_calls"),
            postflop_folds: get_u64("postflop_folds"),
            wtsd_cnt: get_u64("wtsd_cnt"),
            wsd_cnt: get_u64("wsd_cnt"),
            wwsf_cnt: get_u64("wwsf_cnt"),
            river_showdown_bluffs: get_u64("river_showdown_bluffs"),
            river_showdown_total: get_u64("river_showdown_total"),
            bet_size_small_cnt: get_u64("bet_size_small_cnt"),
            bet_size_med_cnt: get_u64("bet_size_med_cnt"),
            bet_size_large_cnt: get_u64("bet_size_large_cnt"),
            bet_size_overbet_cnt: get_u64("bet_size_overbet_cnt"),
            rit_offered_cnt: get_u64("rit_offered_cnt"),
            rit_accepted_cnt: get_u64("rit_accepted_cnt"),
            total_bb_won_x100: row.try_get::<i64, _>("total_bb_won_x100").unwrap_or(0),
            showdown_bb_won_x100: row.try_get::<i64, _>("showdown_bb_won_x100").unwrap_or(0),
            non_showdown_bb_won_x100: row
                .try_get::<i64, _>("non_showdown_bb_won_x100")
                .unwrap_or(0),
        },
    })
}

fn decode_note_row(row: &PgRow) -> PlayerNoteRecord {
    PlayerNoteRecord {
        owner_user_id: row.try_get::<i64, _>("owner_user_id").unwrap_or(0).max(0) as u64,
        target_user_id: row.try_get::<i64, _>("target_user_id").unwrap_or(0).max(0) as u64,
        color_tag: row
            .try_get("color_tag")
            .unwrap_or_else(|_| "none".to_owned()),
        note_text: row.try_get("note_text").unwrap_or_default(),
        updated_at_ms: row.try_get::<i64, _>("updated_at_ms").unwrap_or(0).max(0) as u64,
    }
}

fn decode_entitlement_row(row: &PgRow) -> StatsEntitlementRecord {
    StatsEntitlementRecord {
        user_id: row.try_get::<i64, _>("user_id").unwrap_or(0).max(0) as u64,
        tier: row.try_get("tier").unwrap_or_else(|_| "free".to_owned()),
        trial_started_at_secs: row
            .try_get::<Option<i64>, _>("trial_started_at_secs")
            .ok()
            .flatten()
            .map(|v| v.max(0) as u64),
        trial_used: row.try_get::<bool, _>("trial_used").unwrap_or(false),
        pass_expires_at_secs: row
            .try_get::<Option<i64>, _>("pass_expires_at_secs")
            .ok()
            .flatten()
            .map(|v| v.max(0) as u64),
        sub_provider: row.try_get("sub_provider").ok().flatten(),
        sub_product_id: row.try_get("sub_product_id").ok().flatten(),
        sub_original_tx_id: row.try_get("sub_original_tx_id").ok().flatten(),
        sub_expires_at_secs: row
            .try_get::<Option<i64>, _>("sub_expires_at_secs")
            .ok()
            .flatten()
            .map(|v| v.max(0) as u64),
        sub_status: row.try_get("sub_status").ok().flatten(),
        updated_at_secs: row.try_get::<i64, _>("updated_at_secs").unwrap_or(0).max(0) as u64,
    }
}

fn current_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
