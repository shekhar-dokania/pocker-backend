//! PostgreSQL persistence for active hosted tables so tables survive server restarts.

use std::collections::HashMap;

use poker_billing::TableTier;
use poker_core::{ClubId, TableConfig, TableId, UserId, Variant};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Row};

/// Persisted table record loaded on startup to restore live `TableActor` instances.
#[derive(Clone, Debug)]
pub struct PersistedTableRecord {
    /// Numeric table ID.
    pub table_id: TableId,
    /// Table display name.
    pub table_name: String,
    /// Owning club ID (`None` for standalone tables).
    pub club_id: Option<ClubId>,
    /// Owner/host user ID.
    pub owner_id: UserId,
    /// Launching user ID.
    pub launched_by: UserId,
    /// Billing tier (`Standard` or `Pro`).
    pub tier: TableTier,
    /// Region identifier.
    pub region: String,
    /// Optional 6-char standalone room code.
    pub room_code: Option<String>,
    /// Table rules and configuration.
    pub config: TableConfig,
    /// Creation timestamp in milliseconds.
    pub created_at_ms: u64,
    /// Lifecycle status (`"Active"` or `"Terminated"`).
    pub status: String,
    /// Termination timestamp in milliseconds (if terminated).
    pub terminated_at_ms: Option<u64>,
    /// Whether host/admin requested termination after the current hand finishes.
    pub pending_terminate: bool,
    /// Serialized `Vec<PendingChipRequest>` awaiting floor/host approval.
    pub pending_chip_requests_json: serde_json::Value,
    /// Next monotonic `request_id` for pending chip requests.
    pub next_chip_request_id: u64,
    /// Whether this table belongs to the shared Quick Seat matchmaking pool.
    pub is_quick_seat: bool,
    /// Cumulative virtual play chips collected into the Club Pool for this table.
    pub club_pool_collected: u64,
    /// Serialized `Vec<u64>` of delegated per-table co-host user IDs.
    pub co_host_user_ids_json: serde_json::Value,
}

/// Durable per-table player session accounting record.
#[derive(Clone, Debug)]
pub struct TableLedgerSessionRecord {
    /// Table ID.
    pub table_id: TableId,
    /// Optional club ID (`None` for standalone tables).
    pub club_id: Option<ClubId>,
    /// Player user ID.
    pub user_id: UserId,
    /// Player display name at session close (or from `users` table).
    pub display_name: String,
    /// Total chips bought in during this sit-down session.
    pub chips_in: u64,
    /// Total chips cashed out at stand-up or table termination.
    pub chips_out: u64,
    /// Net delta (`chips_out - chips_in`).
    pub net_delta: i64,
    /// Number of hands played during this session.
    pub hands_played: u32,
    /// Session close timestamp in milliseconds.
    pub closed_at_ms: u64,
}

fn default_true() -> bool {
    true
}

#[derive(Serialize, Deserialize)]
struct TableConfigDto {
    variant: String,
    max_seats: u8,
    small_blind: u64,
    big_blind: u64,
    ante: u64,
    big_blind_ante: bool,
    min_buyin: u64,
    max_buyin: u64,
    action_clock_ms: Option<u64>,
    timebank_initial_ms: u64,
    #[serde(default)]
    timebank_max_chips: Option<u8>,
    timebank_replenish_hands: u32,
    disconnect_grace_ms: u64,
    allow_utg_straddle: bool,
    allow_mississippi_straddle: bool,
    allow_run_it_twice: bool,
    #[serde(default)]
    bomb_pot_rule: Option<crate::codec::BombPotRuleDto>,
    allow_rabbit_hunt: bool,
    #[serde(default)]
    require_buyin_approval: bool,
    #[serde(default)]
    club_pool_bps: u16,
    #[serde(default)]
    club_pool_cap_chips: u64,
    #[serde(default = "default_true")]
    club_pool_no_flop_no_drop: bool,
    #[serde(default)]
    tournament_mode: bool,
}

impl From<&TableConfig> for TableConfigDto {
    fn from(c: &TableConfig) -> Self {
        Self {
            variant: match c.variant {
                Variant::Plo4 => "Plo4".to_owned(),
                Variant::Roe => "Roe".to_owned(),
                Variant::Nlh => "Nlh".to_owned(),
            },
            max_seats: c.max_seats,
            small_blind: c.small_blind,
            big_blind: c.big_blind,
            ante: c.ante,
            big_blind_ante: c.big_blind_ante,
            min_buyin: c.min_buyin,
            max_buyin: c.max_buyin,
            action_clock_ms: c.action_clock_ms,
            timebank_initial_ms: c.timebank_initial_ms,
            timebank_max_chips: Some(c.timebank_max_chips),
            timebank_replenish_hands: c.timebank_replenish_hands,
            disconnect_grace_ms: c.disconnect_grace_ms,
            allow_utg_straddle: c.allow_utg_straddle,
            allow_mississippi_straddle: c.allow_mississippi_straddle,
            allow_run_it_twice: c.allow_run_it_twice,
            bomb_pot_rule: c.bomb_pot_rule.map(|r| match r {
                poker_core::BombPotRule::Manual { ante, double_board } => {
                    crate::codec::BombPotRuleDto::Manual { ante, double_board }
                }
                poker_core::BombPotRule::EveryNHands {
                    n,
                    ante,
                    double_board,
                } => crate::codec::BombPotRuleDto::EveryNHands {
                    every_n: n,
                    ante,
                    double_board,
                },
            }),
            allow_rabbit_hunt: c.allow_rabbit_hunt,
            require_buyin_approval: c.require_buyin_approval,
            club_pool_bps: c.club_pool_bps,
            club_pool_cap_chips: c.club_pool_cap_chips,
            club_pool_no_flop_no_drop: c.club_pool_no_flop_no_drop,
            tournament_mode: c.tournament_mode,
        }
    }
}

impl From<TableConfigDto> for TableConfig {
    fn from(d: TableConfigDto) -> Self {
        let timebank_max_chips = d
            .timebank_max_chips
            .unwrap_or(if d.timebank_initial_ms > 0 { 3 } else { 0 });
        Self {
            variant: if d.variant.eq_ignore_ascii_case("plo4") {
                Variant::Plo4
            } else if d.variant.eq_ignore_ascii_case("roe") {
                Variant::Roe
            } else {
                Variant::Nlh
            },
            max_seats: d.max_seats,
            small_blind: d.small_blind,
            big_blind: d.big_blind,
            ante: d.ante,
            big_blind_ante: d.big_blind_ante,
            min_buyin: d.min_buyin,
            max_buyin: d.max_buyin,
            action_clock_ms: d.action_clock_ms,
            timebank_initial_ms: d.timebank_initial_ms,
            timebank_max_chips,
            timebank_replenish_hands: d.timebank_replenish_hands,
            disconnect_grace_ms: d.disconnect_grace_ms,
            allow_utg_straddle: d.allow_utg_straddle,
            allow_mississippi_straddle: d.allow_mississippi_straddle,
            allow_run_it_twice: d.allow_run_it_twice,
            bomb_pot_rule: d.bomb_pot_rule.map(|r| match r {
                crate::codec::BombPotRuleDto::Manual { ante, double_board } => {
                    poker_core::BombPotRule::Manual { ante, double_board }
                }
                crate::codec::BombPotRuleDto::EveryNHands {
                    every_n,
                    ante,
                    double_board,
                } => poker_core::BombPotRule::EveryNHands {
                    n: every_n,
                    ante,
                    double_board,
                },
            }),
            allow_rabbit_hunt: d.allow_rabbit_hunt,
            require_buyin_approval: d.require_buyin_approval,
            club_pool_bps: d.club_pool_bps,
            club_pool_cap_chips: d.club_pool_cap_chips,
            club_pool_no_flop_no_drop: d.club_pool_no_flop_no_drop,
            tournament_mode: d.tournament_mode,
        }
    }
}

/// Persisted table metadata paired with aggregated session stats for club table lists.
#[derive(Debug, Clone, Default)]
pub struct ClubTableStatsRow {
    /// Distinct players who bought into this table.
    pub player_count: u64,
    /// Total chips bought in across all recorded sessions.
    pub total_buy_in: u64,
    /// Total chips cashed out across all recorded sessions.
    pub total_chips_out: u64,
    /// Total hands played summed across recorded sessions.
    pub hands_played: u64,
}

/// PostgreSQL repository for durable active table metadata.
pub struct PgTableRepo {
    pool: PgPool,
}

impl PgTableRepo {
    /// Construct a new [`PgTableRepo`].
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Persist a newly launched table so it is restored automatically on server restart.
    pub async fn save_table(&self, rec: &PersistedTableRecord) -> Result<(), String> {
        let cfg_val = serde_json::to_value(TableConfigDto::from(&rec.config))
            .map_err(|e| format!("serialize table config: {e}"))?;
        let tier_str = match rec.tier {
            TableTier::Pro => "Pro",
            TableTier::Standard => "Standard",
        };
        sqlx::query(
            "INSERT INTO active_tables
             (table_id, table_name, club_id, owner_id, launched_by, tier, region, room_code, config_json, created_at_ms, is_quick_seat, co_host_user_ids_json)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
             ON CONFLICT (table_id) DO NOTHING",
        )
        .bind(rec.table_id.0 as i64)
        .bind(&rec.table_name)
        .bind(rec.club_id.map(|c| c.0 as i64))
        .bind(rec.owner_id.0 as i64)
        .bind(rec.launched_by.0 as i64)
        .bind(tier_str)
        .bind(&rec.region)
        .bind(rec.room_code.as_deref())
        .bind(cfg_val)
        .bind(rec.created_at_ms as i64)
        .bind(rec.is_quick_seat)
        .bind(&rec.co_host_user_ids_json)
        .execute(&self.pool)
        .await
        .map_err(|e| format!("pg save active_table: {e}"))?;
        Ok(())
    }

    /// List all persisted active tables ordered by creation time (used on server boot).
    pub async fn list_tables(&self) -> Result<Vec<PersistedTableRecord>, String> {
        let rows = sqlx::query(
            "SELECT table_id, table_name, club_id, owner_id, launched_by, tier, region, room_code, config_json, created_at_ms, status, terminated_at_ms, pending_terminate, pending_chip_requests_json, next_chip_request_id, is_quick_seat, club_pool_collected, co_host_user_ids_json
             FROM active_tables
             WHERE status = 'Active'
             ORDER BY created_at_ms ASC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| format!("pg list active_tables: {e}"))?;

        Self::decode_table_rows(rows)
    }

    /// List recently terminated tables ordered by termination time descending.
    pub async fn list_terminated_tables(
        &self,
        limit: i64,
    ) -> Result<Vec<PersistedTableRecord>, String> {
        let rows = sqlx::query(
            "SELECT table_id, table_name, club_id, owner_id, launched_by, tier, region, room_code, config_json, created_at_ms, status, terminated_at_ms, pending_terminate, pending_chip_requests_json, next_chip_request_id, is_quick_seat, club_pool_collected, co_host_user_ids_json
             FROM active_tables
             WHERE status = 'Terminated'
             ORDER BY COALESCE(terminated_at_ms, created_at_ms) DESC
             LIMIT $1",
        )
        .bind(limit.clamp(1, 200))
        .fetch_all(&self.pool)
        .await
        .map_err(|e| format!("pg list terminated tables: {e}"))?;

        Self::decode_table_rows(rows)
    }

    /// Fetch a single table record (active or terminated) by `table_id`.
    pub async fn get_table_record(
        &self,
        table_id: TableId,
    ) -> Result<Option<PersistedTableRecord>, String> {
        let row = sqlx::query(
            "SELECT table_id, table_name, club_id, owner_id, launched_by, tier, region, room_code, config_json, created_at_ms, status, terminated_at_ms, pending_terminate, pending_chip_requests_json, next_chip_request_id, is_quick_seat, club_pool_collected, co_host_user_ids_json
             FROM active_tables
             WHERE table_id = $1",
        )
        .bind(table_id.0 as i64)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| format!("pg get active_table: {e}"))?;

        match row {
            Some(r) => Ok(Self::decode_table_rows(vec![r])?.into_iter().next()),
            None => Ok(None),
        }
    }

    /// Batch-fetch table display names for `table_ids` (active or terminated).
    pub async fn get_table_names_by_ids(
        &self,
        table_ids: &[TableId],
    ) -> Result<HashMap<TableId, String>, String> {
        if table_ids.is_empty() {
            return Ok(HashMap::new());
        }
        let ids: Vec<i64> = table_ids.iter().map(|t| t.0 as i64).collect();
        let rows = sqlx::query(
            "SELECT table_id, table_name FROM active_tables WHERE table_id = ANY($1::BIGINT[])",
        )
        .bind(&ids)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| format!("pg get_table_names_by_ids: {e}"))?;
        let mut out = HashMap::with_capacity(rows.len());
        for row in rows {
            let tid = row
                .try_get::<i64, _>("table_id")
                .map_err(|e| format!("pg get_table_names_by_ids table_id: {e}"))?;
            let name = row
                .try_get::<String, _>("table_name")
                .map_err(|e| format!("pg get_table_names_by_ids table_name: {e}"))?;
            let trimmed = name.trim();
            if !trimmed.is_empty() {
                out.insert(TableId(tid as u64), trimmed.to_owned());
            }
        }
        Ok(out)
    }

    /// List non-quick-seat tables belonging to `club_id` with aggregated session stats,
    /// ordered live-first then newest-first.
    pub async fn list_club_tables(
        &self,
        club_id: ClubId,
        limit: i64,
    ) -> Result<Vec<(PersistedTableRecord, ClubTableStatsRow)>, String> {
        let rows = sqlx::query(
            "SELECT t.table_id, t.table_name, t.club_id, t.owner_id, t.launched_by,
                    t.tier, t.region, t.room_code, t.config_json, t.created_at_ms,
                    t.status, t.terminated_at_ms, t.pending_terminate,
                    t.pending_chip_requests_json, t.next_chip_request_id, t.is_quick_seat, t.club_pool_collected, t.co_host_user_ids_json,
                    COALESCE(s.player_count, 0)::BIGINT AS player_count,
                    COALESCE(s.total_buy_in, 0)::BIGINT AS total_buy_in,
                    COALESCE(s.total_chips_out, 0)::BIGINT AS total_chips_out,
                    COALESCE(s.hands_played, 0)::BIGINT AS hands_played
             FROM active_tables t
             LEFT JOIN (
                 SELECT table_id,
                        COUNT(DISTINCT user_id) AS player_count,
                        COALESCE(SUM(chips_in), 0)::BIGINT AS total_buy_in,
                        COALESCE(SUM(chips_out), 0)::BIGINT AS total_chips_out,
                        COALESCE(SUM(hands_played), 0)::BIGINT AS hands_played
                 FROM table_ledger_sessions
                 WHERE club_id = $1
                 GROUP BY table_id
             ) s ON s.table_id = t.table_id
             WHERE t.club_id = $1 AND t.is_quick_seat = FALSE
             ORDER BY (CASE WHEN t.status = 'Active' THEN 0 ELSE 1 END) ASC,
                      COALESCE(t.terminated_at_ms, t.created_at_ms) DESC
             LIMIT $2",
        )
        .bind(club_id.0 as i64)
        .bind(limit.clamp(1, 250))
        .fetch_all(&self.pool)
        .await
        .map_err(|e| format!("pg list_club_tables: {e}"))?;

        let mut out = Vec::with_capacity(rows.len());
        for row in &rows {
            let rec = Self::decode_table_row(row)?;
            let player_count: i64 = row.try_get("player_count").unwrap_or(0);
            let total_buy_in: i64 = row.try_get("total_buy_in").unwrap_or(0);
            let total_chips_out: i64 = row.try_get("total_chips_out").unwrap_or(0);
            let hands_played: i64 = row.try_get("hands_played").unwrap_or(0);
            out.push((
                rec,
                ClubTableStatsRow {
                    player_count: player_count.max(0) as u64,
                    total_buy_in: total_buy_in.max(0) as u64,
                    total_chips_out: total_chips_out.max(0) as u64,
                    hands_played: hands_played.max(0) as u64,
                },
            ));
        }
        Ok(out)
    }

    fn decode_table_row(row: &sqlx::postgres::PgRow) -> Result<PersistedTableRecord, String> {
        let tid: i64 = row.try_get("table_id").map_err(|e| format!("{e}"))?;
        let table_name: String = row.try_get("table_name").map_err(|e| format!("{e}"))?;
        let club_id: Option<i64> = row.try_get("club_id").map_err(|e| format!("{e}"))?;
        let owner_id: i64 = row.try_get("owner_id").map_err(|e| format!("{e}"))?;
        let launched_by: i64 = row.try_get("launched_by").map_err(|e| format!("{e}"))?;
        let tier_str: String = row.try_get("tier").map_err(|e| format!("{e}"))?;
        let region: String = row.try_get("region").map_err(|e| format!("{e}"))?;
        let room_code: Option<String> = row.try_get("room_code").map_err(|e| format!("{e}"))?;
        let cfg_val: serde_json::Value = row.try_get("config_json").map_err(|e| format!("{e}"))?;
        let created_at_ms: i64 = row.try_get("created_at_ms").map_err(|e| format!("{e}"))?;
        let status: String = row
            .try_get("status")
            .unwrap_or_else(|_| "Active".to_owned());
        let terminated_at_ms: Option<i64> = row.try_get("terminated_at_ms").ok().flatten();
        let pending_terminate: bool = row.try_get("pending_terminate").unwrap_or(false);
        let pending_chip_requests_json: serde_json::Value = row
            .try_get("pending_chip_requests_json")
            .unwrap_or_else(|_| serde_json::Value::Array(Vec::new()));
        let next_chip_request_id: i64 = row.try_get("next_chip_request_id").unwrap_or(1);
        let is_quick_seat: bool = row.try_get("is_quick_seat").unwrap_or(false);
        let club_pool_collected: i64 = row.try_get("club_pool_collected").unwrap_or(0);
        let co_host_user_ids_json: serde_json::Value = row
            .try_get("co_host_user_ids_json")
            .unwrap_or_else(|_| serde_json::Value::Array(Vec::new()));

        let cfg_dto: TableConfigDto =
            serde_json::from_value(cfg_val).map_err(|e| format!("decode config_json: {e}"))?;
        Ok(PersistedTableRecord {
            table_id: TableId(tid as u64),
            table_name,
            club_id: club_id.map(|c| ClubId(c as u64)),
            owner_id: UserId(owner_id as u64),
            launched_by: UserId(launched_by as u64),
            tier: if tier_str == "Pro" {
                TableTier::Pro
            } else {
                TableTier::Standard
            },
            region,
            room_code,
            config: cfg_dto.into(),
            created_at_ms: created_at_ms as u64,
            status,
            terminated_at_ms: terminated_at_ms.map(|v| v as u64),
            pending_terminate,
            pending_chip_requests_json,
            next_chip_request_id: next_chip_request_id.max(1) as u64,
            is_quick_seat,
            club_pool_collected: club_pool_collected.max(0) as u64,
            co_host_user_ids_json,
        })
    }

    fn decode_table_rows(
        rows: Vec<sqlx::postgres::PgRow>,
    ) -> Result<Vec<PersistedTableRecord>, String> {
        rows.iter().map(Self::decode_table_row).collect()
    }

    /// Persist updated runtime table metadata (`pending_terminate`, `pending_chip_requests`).
    pub async fn update_table_runtime_state(
        &self,
        table_id: TableId,
        pending_terminate: bool,
        pending_chip_requests_json: serde_json::Value,
        next_chip_request_id: u64,
    ) -> Result<(), String> {
        sqlx::query(
            "UPDATE active_tables
             SET pending_terminate = $2,
                 pending_chip_requests_json = $3,
                 next_chip_request_id = $4
             WHERE table_id = $1",
        )
        .bind(table_id.0 as i64)
        .bind(pending_terminate)
        .bind(pending_chip_requests_json)
        .bind(next_chip_request_id as i64)
        .execute(&self.pool)
        .await
        .map_err(|e| format!("pg update_table_runtime_state: {e}"))?;
        Ok(())
    }

    /// Persist updated cumulative Club Pool virtual chips collected for `table_id`.
    pub async fn update_club_pool_collected(
        &self,
        table_id: TableId,
        collected: u64,
    ) -> Result<(), String> {
        sqlx::query(
            "UPDATE active_tables SET club_pool_collected = $2 WHERE table_id = $1",
        )
        .bind(table_id.0 as i64)
        .bind(collected as i64)
        .execute(&self.pool)
        .await
        .map_err(|e| format!("pg update_club_pool_collected: {e}"))?;
        Ok(())
    }

    /// Persist updated delegated per-table co-host user IDs for `table_id`.
    pub async fn update_co_hosts(
        &self,
        table_id: TableId,
        co_host_user_ids_json: serde_json::Value,
    ) -> Result<(), String> {
        sqlx::query(
            "UPDATE active_tables SET co_host_user_ids_json = $2 WHERE table_id = $1",
        )
        .bind(table_id.0 as i64)
        .bind(co_host_user_ids_json)
        .execute(&self.pool)
        .await
        .map_err(|e| format!("pg update_co_hosts: {e}"))?;
        Ok(())
    }

    /// Mark a table as `Terminated` so it is not restored on boot while keeping its ledger queryable.
    pub async fn mark_table_terminated(
        &self,
        table_id: TableId,
        terminated_at_ms: u64,
    ) -> Result<(), String> {
        sqlx::query(
            "UPDATE active_tables SET status = 'Terminated', terminated_at_ms = $2 WHERE table_id = $1",
        )
        .bind(table_id.0 as i64)
        .bind(terminated_at_ms as i64)
        .execute(&self.pool)
        .await
        .map_err(|e| format!("pg mark_table_terminated: {e}"))?;
        Ok(())
    }

    /// Delete a terminated table row completely.
    pub async fn delete_table(&self, table_id: TableId) -> Result<(), String> {
        sqlx::query("DELETE FROM active_tables WHERE table_id = $1")
            .bind(table_id.0 as i64)
            .execute(&self.pool)
            .await
            .map_err(|e| format!("pg delete active_table: {e}"))?;
        Ok(())
    }

    /// Delete all persisted active tables belonging to `club_id`.
    pub async fn delete_club_tables(&self, club_id: ClubId) -> Result<(), String> {
        sqlx::query("DELETE FROM active_tables WHERE club_id = $1")
            .bind(club_id.0 as i64)
            .execute(&self.pool)
            .await
            .map_err(|e| format!("pg delete club active_tables: {e}"))?;
        Ok(())
    }

    /// Purge expired Quick Seat tables and all associated WAL, ledger, and hand history rows.
    ///
    /// Removes up to 500 tables per batch whose status is:
    /// - `'Terminated'` with `COALESCE(terminated_at_ms, created_at_ms) < terminated_cutoff_ms`, OR
    /// - `'Active'` orphaned rows with `created_at_ms < active_orphan_cutoff_ms`.
    pub async fn purge_expired_quick_seat_data(
        &self,
        terminated_cutoff_ms: u64,
        active_orphan_cutoff_ms: u64,
    ) -> Result<u64, String> {
        let rows = sqlx::query(
            "SELECT table_id
             FROM active_tables
             WHERE is_quick_seat = TRUE
               AND (
                   (status = 'Terminated' AND COALESCE(terminated_at_ms, created_at_ms) < $1)
                   OR (status = 'Active' AND created_at_ms < $2)
               )
             LIMIT 500",
        )
        .bind(terminated_cutoff_ms as i64)
        .bind(active_orphan_cutoff_ms as i64)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| format!("pg select expired quick_seat tables: {e}"))?;

        if rows.is_empty() {
            return Ok(0);
        }
        let ids: Vec<i64> = rows
            .into_iter()
            .filter_map(|r| r.try_get::<i64, _>("table_id").ok())
            .collect();
        if ids.is_empty() {
            return Ok(0);
        }

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| format!("pg begin quick_seat ttl purge: {e}"))?;

        sqlx::query("DELETE FROM wal_entries WHERE table_id = ANY($1)")
            .bind(&ids)
            .execute(&mut *tx)
            .await
            .map_err(|e| format!("pg purge wal_entries: {e}"))?;

        sqlx::query("DELETE FROM wal_snapshots WHERE table_id = ANY($1)")
            .bind(&ids)
            .execute(&mut *tx)
            .await
            .map_err(|e| format!("pg purge wal_snapshots: {e}"))?;

        sqlx::query("DELETE FROM table_ledger_sessions WHERE table_id = ANY($1)")
            .bind(&ids)
            .execute(&mut *tx)
            .await
            .map_err(|e| format!("pg purge table_ledger_sessions: {e}"))?;

        sqlx::query("DELETE FROM hand_records WHERE table_id = ANY($1)")
            .bind(&ids)
            .execute(&mut *tx)
            .await
            .map_err(|e| format!("pg purge hand_records: {e}"))?;

        let deleted = sqlx::query("DELETE FROM active_tables WHERE table_id = ANY($1)")
            .bind(&ids)
            .execute(&mut *tx)
            .await
            .map_err(|e| format!("pg purge active_tables: {e}"))?
            .rows_affected();

        tx.commit()
            .await
            .map_err(|e| format!("pg commit quick_seat ttl purge: {e}"))?;

        Ok(deleted)
    }

    /// Persist a closed player sit-down session for table-level ledger accounting.
    pub async fn record_table_session(&self, rec: &TableLedgerSessionRecord) -> Result<(), String> {
        sqlx::query(
            "INSERT INTO table_ledger_sessions
             (table_id, club_id, user_id, display_name, chips_in, chips_out, net_delta, hands_played, closed_at_ms)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(rec.table_id.0 as i64)
        .bind(rec.club_id.map(|c| c.0 as i64))
        .bind(rec.user_id.0 as i64)
        .bind(&rec.display_name)
        .bind(rec.chips_in as i64)
        .bind(rec.chips_out as i64)
        .bind(rec.net_delta)
        .bind(rec.hands_played as i32)
        .bind(rec.closed_at_ms as i64)
        .execute(&self.pool)
        .await
        .map_err(|e| format!("pg record_table_session: {e}"))?;
        Ok(())
    }

    /// List all closed player sessions recorded for `table_id`.
    pub async fn list_table_sessions(
        &self,
        table_id: TableId,
    ) -> Result<Vec<TableLedgerSessionRecord>, String> {
        let rows = sqlx::query(
            "SELECT s.table_id, s.club_id, s.user_id,
                    COALESCE(NULLIF(s.display_name, ''), u.display_name, '') AS display_name,
                    s.chips_in, s.chips_out, s.net_delta, s.hands_played, s.closed_at_ms
             FROM table_ledger_sessions s
             LEFT JOIN users u ON u.user_id = s.user_id
             WHERE s.table_id = $1
             ORDER BY s.closed_at_ms ASC",
        )
        .bind(table_id.0 as i64)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| format!("pg list_table_sessions: {e}"))?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let tid: i64 = row.try_get("table_id").map_err(|e| format!("{e}"))?;
            let cid: Option<i64> = row.try_get("club_id").map_err(|e| format!("{e}"))?;
            let uid: i64 = row.try_get("user_id").map_err(|e| format!("{e}"))?;
            let display_name: String = row.try_get("display_name").unwrap_or_default();
            let chips_in: i64 = row.try_get("chips_in").map_err(|e| format!("{e}"))?;
            let chips_out: i64 = row.try_get("chips_out").map_err(|e| format!("{e}"))?;
            let net_delta: i64 = row.try_get("net_delta").map_err(|e| format!("{e}"))?;
            let hands_played: i32 = row.try_get("hands_played").unwrap_or(0);
            let closed_at_ms: i64 = row.try_get("closed_at_ms").map_err(|e| format!("{e}"))?;
            out.push(TableLedgerSessionRecord {
                table_id: TableId(tid as u64),
                club_id: cid.map(|c| ClubId(c as u64)),
                user_id: UserId(uid as u64),
                display_name,
                chips_in: chips_in.max(0) as u64,
                chips_out: chips_out.max(0) as u64,
                net_delta,
                hands_played: hands_played.max(0) as u32,
                closed_at_ms: closed_at_ms.max(0) as u64,
            });
        }
        Ok(out)
    }

    /// Check whether `user_id` participated in any recorded session on `table_id`.
    pub async fn user_participated_in_table(
        &self,
        table_id: TableId,
        user_id: UserId,
    ) -> Result<bool, String> {
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM table_ledger_sessions WHERE table_id = $1 AND user_id = $2)",
        )
        .bind(table_id.0 as i64)
        .bind(user_id.0 as i64)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| format!("pg user_participated_in_table: {e}"))?;
        Ok(exists)
    }
}
