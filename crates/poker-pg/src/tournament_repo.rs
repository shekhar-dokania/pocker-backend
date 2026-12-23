//! PostgreSQL repository for durable Club Tournaments (MTT & SNG).

use poker_tournaments::{BlindLevel, TournamentConfig};
use serde_json::Value;
use sqlx::postgres::PgRow;
use sqlx::{PgPool, Row};

/// Persisted `club_tournaments` row.
#[derive(Clone, Debug)]
pub struct PersistedTournament {
    /// Tournament ID (`0` before insert if relying on `BIGSERIAL`).
    pub id: i64,
    /// Owning club ID.
    pub club_id: u64,
    /// Creator / host user ID (charged hosting credits for active child tables).
    pub creator_user_id: u64,
    /// Display name of the tournament.
    pub name: String,
    /// Canonical lowercase snake_case status (`registering`, `running`, `on_break`,
    /// `hand_for_hand`, `paused`, `finished`, `cancelled`).
    pub status: String,
    /// Unique 8-character uppercase shareable invite code for `/tourney/{code}` links.
    pub invite_code: String,
    /// Whether non-club members may view and register via the invite link.
    pub allow_guest_link: bool,
    /// Full tournament configuration.
    pub config: TournamentConfig,
    /// Ordered blind and break schedule.
    pub blind_levels: Vec<BlindLevel>,
    /// Materialized payout schedule array in virtual play chips (may be empty before lock).
    pub payouts: Vec<u64>,
    /// Current 0-based index into `blind_levels`.
    pub current_level_idx: u32,
    /// Remaining milliseconds in the current level or break.
    pub level_remaining_ms: u64,
    /// Whether late registration has closed.
    pub late_reg_closed: bool,
    /// Net virtual prize pool chips (excludes Club Pool and bounty pool).
    pub prize_pool_chips: u64,
    /// Club Pool virtual chips collected at entry (Owner/Manager-private).
    pub club_pool_chips: u64,
    /// Total entries purchased (including re-entries).
    pub total_entries: u32,
    /// Total rebuys purchased.
    pub total_rebuys: u32,
    /// Total add-ons purchased.
    pub total_addons: u32,
    /// Creation timestamp in Unix epoch milliseconds.
    pub created_at_ms: u64,
    /// Start timestamp in Unix epoch milliseconds.
    pub started_at_ms: Option<u64>,
    /// Completion/cancellation timestamp in Unix epoch milliseconds.
    pub ended_at_ms: Option<u64>,
    /// Last update timestamp in Unix epoch milliseconds.
    pub updated_at_ms: u64,
}

/// Persisted `tournament_entries` row.
#[derive(Clone, Debug)]
pub struct PersistedTournamentEntry {
    /// Entry row ID (`0` before insert).
    pub id: i64,
    /// Parent tournament ID.
    pub tournament_id: i64,
    /// Player user ID.
    pub user_id: u64,
    /// Display name snapshot.
    pub display_name: String,
    /// Entry status (`pending`, `registered`, `seated`, `eliminated`, `removed`, `finished`).
    pub status: String,
    /// Total entries bought (initial entry + re-entries).
    pub entry_count: u32,
    /// Total rebuys bought.
    pub rebuy_count: u32,
    /// Whether the add-on has been taken.
    pub addon_taken: bool,
    /// Assigned child table ID while seated.
    pub table_id: Option<u64>,
    /// Assigned seat index while seated.
    pub seat_idx: Option<u8>,
    /// Current tournament chip stack.
    pub stack_chips: u64,
    /// Current live head bounty in virtual play chips.
    pub current_bounty_chips: u64,
    /// Cumulative locked bounty chips earned from knockouts.
    pub bounties_won_chips: u64,
    /// Total knockouts recorded.
    pub knockouts: u32,
    /// Final placement (`1` = winner).
    pub finish_rank: Option<u32>,
    /// Final chip prize awarded from `prize_pool_chips`.
    pub payout_chips: u64,
    /// User IDs of eliminators from the final bust hand.
    pub eliminated_by: Vec<u64>,
    /// Elimination timestamp in Unix epoch milliseconds.
    pub eliminated_at_ms: Option<u64>,
    /// Creation timestamp in Unix epoch milliseconds.
    pub created_at_ms: u64,
    /// Last update timestamp in Unix epoch milliseconds.
    pub updated_at_ms: u64,
}

/// Persisted `tournament_tables` row.
#[derive(Clone, Debug)]
pub struct PersistedTournamentTable {
    /// Parent tournament ID.
    pub tournament_id: i64,
    /// Child table ID.
    pub table_id: u64,
    /// 1-based tournament table number.
    pub table_number: u32,
    /// Whether this table is the Final Table.
    pub is_final_table: bool,
    /// Table status (`active`, `broken`, `finished`).
    pub status: String,
    /// Creation timestamp in Unix epoch milliseconds.
    pub created_at_ms: u64,
    /// Break/finish timestamp in Unix epoch milliseconds.
    pub broken_at_ms: Option<u64>,
}

/// Persisted `tournament_events` row.
#[derive(Clone, Debug)]
pub struct PersistedTournamentEvent {
    /// Event row ID (`0` before insert).
    pub id: i64,
    /// Parent tournament ID.
    pub tournament_id: i64,
    /// Event kind string.
    pub kind: String,
    /// Human-readable event message.
    pub message: String,
    /// Structured JSON payload.
    pub payload_json: Value,
    /// Optional actor user ID.
    pub actor_user_id: Option<u64>,
    /// Creation timestamp in Unix epoch milliseconds.
    pub created_at_ms: u64,
}

/// PostgreSQL repository backing Club Tournaments.
#[derive(Clone)]
pub struct PgTournamentRepo {
    pool: PgPool,
}

impl PgTournamentRepo {
    /// Create a new [`PgTournamentRepo`].
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Insert a new tournament and return its generated `id`.
    pub async fn create_tournament(&self, rec: &PersistedTournament) -> Result<i64, String> {
        let config_json =
            serde_json::to_value(&rec.config).map_err(|e| format!("serialize config: {e}"))?;
        let blind_levels_json = serde_json::to_value(&rec.blind_levels)
            .map_err(|e| format!("serialize blind_levels: {e}"))?;
        let payout_json =
            serde_json::to_value(&rec.payouts).map_err(|e| format!("serialize payouts: {e}"))?;

        let row = sqlx::query(
            "INSERT INTO club_tournaments
             (club_id, creator_user_id, name, status, invite_code, allow_guest_link, config_json, blind_levels_json, payout_json,
              current_level_idx, level_remaining_ms, late_reg_closed, prize_pool_chips, club_pool_chips,
              total_entries, total_rebuys, total_addons, created_at_ms, started_at_ms, ended_at_ms, updated_at_ms)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21)
             RETURNING id",
        )
        .bind(rec.club_id as i64)
        .bind(rec.creator_user_id as i64)
        .bind(&rec.name)
        .bind(&rec.status)
        .bind(&rec.invite_code)
        .bind(rec.allow_guest_link)
        .bind(config_json)
        .bind(blind_levels_json)
        .bind(payout_json)
        .bind(rec.current_level_idx as i32)
        .bind(rec.level_remaining_ms as i64)
        .bind(rec.late_reg_closed)
        .bind(rec.prize_pool_chips as i64)
        .bind(rec.club_pool_chips as i64)
        .bind(rec.total_entries as i32)
        .bind(rec.total_rebuys as i32)
        .bind(rec.total_addons as i32)
        .bind(rec.created_at_ms as i64)
        .bind(rec.started_at_ms.map(|v| v as i64))
        .bind(rec.ended_at_ms.map(|v| v as i64))
        .bind(rec.updated_at_ms as i64)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| format!("pg create_tournament: {e}"))?;

        Ok(row.get::<i64, _>("id"))
    }

    /// Atomically upsert a tournament row.
    pub async fn save_tournament(&self, rec: &PersistedTournament) -> Result<(), String> {
        let config_json =
            serde_json::to_value(&rec.config).map_err(|e| format!("serialize config: {e}"))?;
        let blind_levels_json = serde_json::to_value(&rec.blind_levels)
            .map_err(|e| format!("serialize blind_levels: {e}"))?;
        let payout_json =
            serde_json::to_value(&rec.payouts).map_err(|e| format!("serialize payouts: {e}"))?;

        sqlx::query(
            "INSERT INTO club_tournaments
             (id, club_id, creator_user_id, name, status, invite_code, allow_guest_link, config_json, blind_levels_json, payout_json,
              current_level_idx, level_remaining_ms, late_reg_closed, prize_pool_chips, club_pool_chips,
              total_entries, total_rebuys, total_addons, created_at_ms, started_at_ms, ended_at_ms, updated_at_ms)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22)
             ON CONFLICT (id) DO UPDATE SET
              name = EXCLUDED.name,
              status = EXCLUDED.status,
              invite_code = EXCLUDED.invite_code,
              allow_guest_link = EXCLUDED.allow_guest_link,
              config_json = EXCLUDED.config_json,
              blind_levels_json = EXCLUDED.blind_levels_json,
              payout_json = EXCLUDED.payout_json,
              current_level_idx = EXCLUDED.current_level_idx,
              level_remaining_ms = EXCLUDED.level_remaining_ms,
              late_reg_closed = EXCLUDED.late_reg_closed,
              prize_pool_chips = EXCLUDED.prize_pool_chips,
              club_pool_chips = EXCLUDED.club_pool_chips,
              total_entries = EXCLUDED.total_entries,
              total_rebuys = EXCLUDED.total_rebuys,
              total_addons = EXCLUDED.total_addons,
              started_at_ms = EXCLUDED.started_at_ms,
              ended_at_ms = EXCLUDED.ended_at_ms,
              updated_at_ms = EXCLUDED.updated_at_ms",
        )
        .bind(rec.id)
        .bind(rec.club_id as i64)
        .bind(rec.creator_user_id as i64)
        .bind(&rec.name)
        .bind(&rec.status)
        .bind(&rec.invite_code)
        .bind(rec.allow_guest_link)
        .bind(config_json)
        .bind(blind_levels_json)
        .bind(payout_json)
        .bind(rec.current_level_idx as i32)
        .bind(rec.level_remaining_ms as i64)
        .bind(rec.late_reg_closed)
        .bind(rec.prize_pool_chips as i64)
        .bind(rec.club_pool_chips as i64)
        .bind(rec.total_entries as i32)
        .bind(rec.total_rebuys as i32)
        .bind(rec.total_addons as i32)
        .bind(rec.created_at_ms as i64)
        .bind(rec.started_at_ms.map(|v| v as i64))
        .bind(rec.ended_at_ms.map(|v| v as i64))
        .bind(rec.updated_at_ms as i64)
        .execute(&self.pool)
        .await
        .map_err(|e| format!("pg save_tournament: {e}"))?;

        Ok(())
    }

    /// Load a single tournament by ID.
    pub async fn get_tournament(
        &self,
        tournament_id: i64,
    ) -> Result<Option<PersistedTournament>, String> {
        let row = sqlx::query(
            "SELECT id, club_id, creator_user_id, name, status, invite_code, allow_guest_link, config_json, blind_levels_json, payout_json,
                    current_level_idx, level_remaining_ms, late_reg_closed, prize_pool_chips, club_pool_chips,
                    total_entries, total_rebuys, total_addons, created_at_ms, started_at_ms, ended_at_ms, updated_at_ms
             FROM club_tournaments WHERE id = $1",
        )
        .bind(tournament_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| format!("pg get_tournament: {e}"))?;

        row.map(decode_tournament_row).transpose()
    }

    /// Load a single tournament by its shareable invite code (case-insensitive).
    pub async fn get_tournament_by_invite_code(
        &self,
        code: &str,
    ) -> Result<Option<PersistedTournament>, String> {
        let normalized = code.trim().to_ascii_uppercase();
        if normalized.is_empty() {
            return Ok(None);
        }
        let row = sqlx::query(
            "SELECT id, club_id, creator_user_id, name, status, invite_code, allow_guest_link, config_json, blind_levels_json, payout_json,
                    current_level_idx, level_remaining_ms, late_reg_closed, prize_pool_chips, club_pool_chips,
                    total_entries, total_rebuys, total_addons, created_at_ms, started_at_ms, ended_at_ms, updated_at_ms
             FROM club_tournaments WHERE invite_code = $1",
        )
        .bind(&normalized)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| format!("pg get_tournament_by_invite_code: {e}"))?;

        row.map(decode_tournament_row).transpose()
    }

    /// List tournaments for a club ordered by newest first.
    pub async fn list_club_tournaments(
        &self,
        club_id: u64,
        limit: i64,
    ) -> Result<Vec<PersistedTournament>, String> {
        let rows = sqlx::query(
            "SELECT id, club_id, creator_user_id, name, status, invite_code, allow_guest_link, config_json, blind_levels_json, payout_json,
                    current_level_idx, level_remaining_ms, late_reg_closed, prize_pool_chips, club_pool_chips,
                    total_entries, total_rebuys, total_addons, created_at_ms, started_at_ms, ended_at_ms, updated_at_ms
             FROM club_tournaments
             WHERE club_id = $1
             ORDER BY created_at_ms DESC, id DESC
             LIMIT $2",
        )
        .bind(club_id as i64)
        .bind(limit.clamp(1, 200))
        .fetch_all(&self.pool)
        .await
        .map_err(|e| format!("pg list_club_tournaments: {e}"))?;

        rows.into_iter().map(decode_tournament_row).collect()
    }

    /// List tournaments a user has an entry in (across all clubs, including guest entries).
    pub async fn list_user_tournaments(
        &self,
        user_id: u64,
        limit: i64,
    ) -> Result<Vec<(PersistedTournament, PersistedTournamentEntry)>, String> {
        let rows = sqlx::query(
            "SELECT t.id, t.club_id, t.creator_user_id, t.name, t.status, t.invite_code, t.allow_guest_link,
                    t.config_json, t.blind_levels_json, t.payout_json, t.current_level_idx, t.level_remaining_ms,
                    t.late_reg_closed, t.prize_pool_chips, t.club_pool_chips, t.total_entries, t.total_rebuys,
                    t.total_addons, t.created_at_ms, t.started_at_ms, t.ended_at_ms, t.updated_at_ms,
                    e.id AS e_id, e.tournament_id AS e_tournament_id, e.user_id AS e_user_id,
                    e.display_name AS e_display_name, e.status AS e_status, e.entry_count AS e_entry_count,
                    e.rebuy_count AS e_rebuy_count, e.addon_taken AS e_addon_taken, e.table_id AS e_table_id,
                    e.seat_idx AS e_seat_idx, e.stack_chips AS e_stack_chips,
                    e.current_bounty_chips AS e_current_bounty_chips, e.bounties_won_chips AS e_bounties_won_chips,
                    e.knockouts AS e_knockouts, e.finish_rank AS e_finish_rank, e.payout_chips AS e_payout_chips,
                    e.eliminated_by_json AS e_eliminated_by_json, e.eliminated_at_ms AS e_eliminated_at_ms,
                    e.created_at_ms AS e_created_at_ms, e.updated_at_ms AS e_updated_at_ms
             FROM tournament_entries e
             JOIN club_tournaments t ON t.id = e.tournament_id
             WHERE e.user_id = $1 AND e.status <> 'removed'
             ORDER BY
               CASE WHEN t.status IN ('running', 'on_break', 'hand_for_hand', 'paused') THEN 0
                    WHEN t.status = 'registering' THEN 1
                    ELSE 2 END ASC,
               t.updated_at_ms DESC, t.id DESC
             LIMIT $2",
        )
        .bind(user_id as i64)
        .bind(limit.clamp(1, 50))
        .fetch_all(&self.pool)
        .await
        .map_err(|e| format!("pg list_user_tournaments: {e}"))?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let t = decode_tournament_row_ref(&r)?;
            let elim_val: Value = r.get("e_eliminated_by_json");
            let eliminated_by: Vec<u64> = serde_json::from_value(elim_val).unwrap_or_default();
            let entry = PersistedTournamentEntry {
                id: r.get::<i64, _>("e_id"),
                tournament_id: r.get::<i64, _>("e_tournament_id"),
                user_id: r.get::<i64, _>("e_user_id").max(0) as u64,
                display_name: r.get::<String, _>("e_display_name"),
                status: r.get::<String, _>("e_status"),
                entry_count: r.get::<i32, _>("e_entry_count").max(0) as u32,
                rebuy_count: r.get::<i32, _>("e_rebuy_count").max(0) as u32,
                addon_taken: r.get::<bool, _>("e_addon_taken"),
                table_id: r
                    .get::<Option<i64>, _>("e_table_id")
                    .map(|v| v.max(0) as u64),
                seat_idx: r
                    .get::<Option<i32>, _>("e_seat_idx")
                    .map(|v| v.max(0) as u8),
                stack_chips: r.get::<i64, _>("e_stack_chips").max(0) as u64,
                current_bounty_chips: r.get::<i64, _>("e_current_bounty_chips").max(0) as u64,
                bounties_won_chips: r.get::<i64, _>("e_bounties_won_chips").max(0) as u64,
                knockouts: r.get::<i32, _>("e_knockouts").max(0) as u32,
                finish_rank: r
                    .get::<Option<i32>, _>("e_finish_rank")
                    .map(|v| v.max(0) as u32),
                payout_chips: r.get::<i64, _>("e_payout_chips").max(0) as u64,
                eliminated_by,
                eliminated_at_ms: r
                    .get::<Option<i64>, _>("e_eliminated_at_ms")
                    .map(|v| v.max(0) as u64),
                created_at_ms: r.get::<i64, _>("e_created_at_ms").max(0) as u64,
                updated_at_ms: r.get::<i64, _>("e_updated_at_ms").max(0) as u64,
            };
            out.push((t, entry));
        }
        Ok(out)
    }

    /// List all non-terminal tournaments for crash recovery on server startup.
    pub async fn list_active_tournaments(&self) -> Result<Vec<PersistedTournament>, String> {
        let rows = sqlx::query(
            "SELECT id, club_id, creator_user_id, name, status, invite_code, allow_guest_link, config_json, blind_levels_json, payout_json,
                    current_level_idx, level_remaining_ms, late_reg_closed, prize_pool_chips, club_pool_chips,
                    total_entries, total_rebuys, total_addons, created_at_ms, started_at_ms, ended_at_ms, updated_at_ms
             FROM club_tournaments
             WHERE status IN ('registering', 'running', 'on_break', 'hand_for_hand', 'paused')
             ORDER BY id ASC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| format!("pg list_active_tournaments: {e}"))?;

        rows.into_iter().map(decode_tournament_row).collect()
    }

    /// Atomically upsert a tournament entry by `(tournament_id, user_id)`.
    pub async fn upsert_entry(&self, entry: &PersistedTournamentEntry) -> Result<i64, String> {
        let elim_by = serde_json::to_value(&entry.eliminated_by)
            .map_err(|e| format!("serialize eliminated_by: {e}"))?;
        let row = sqlx::query(
            "INSERT INTO tournament_entries
             (tournament_id, user_id, display_name, status, entry_count, rebuy_count, addon_taken,
              table_id, seat_idx, stack_chips, current_bounty_chips, bounties_won_chips, knockouts,
              finish_rank, payout_chips, eliminated_by_json, eliminated_at_ms, created_at_ms, updated_at_ms)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19)
             ON CONFLICT (tournament_id, user_id) DO UPDATE SET
              display_name = EXCLUDED.display_name,
              status = EXCLUDED.status,
              entry_count = EXCLUDED.entry_count,
              rebuy_count = EXCLUDED.rebuy_count,
              addon_taken = EXCLUDED.addon_taken,
              table_id = EXCLUDED.table_id,
              seat_idx = EXCLUDED.seat_idx,
              stack_chips = EXCLUDED.stack_chips,
              current_bounty_chips = EXCLUDED.current_bounty_chips,
              bounties_won_chips = EXCLUDED.bounties_won_chips,
              knockouts = EXCLUDED.knockouts,
              finish_rank = EXCLUDED.finish_rank,
              payout_chips = EXCLUDED.payout_chips,
              eliminated_by_json = EXCLUDED.eliminated_by_json,
              eliminated_at_ms = EXCLUDED.eliminated_at_ms,
              updated_at_ms = EXCLUDED.updated_at_ms
             RETURNING id",
        )
        .bind(entry.tournament_id)
        .bind(entry.user_id as i64)
        .bind(&entry.display_name)
        .bind(&entry.status)
        .bind(entry.entry_count as i32)
        .bind(entry.rebuy_count as i32)
        .bind(entry.addon_taken)
        .bind(entry.table_id.map(|v| v as i64))
        .bind(entry.seat_idx.map(i32::from))
        .bind(entry.stack_chips as i64)
        .bind(entry.current_bounty_chips as i64)
        .bind(entry.bounties_won_chips as i64)
        .bind(entry.knockouts as i32)
        .bind(entry.finish_rank.map(|v| v as i32))
        .bind(entry.payout_chips as i64)
        .bind(elim_by)
        .bind(entry.eliminated_at_ms.map(|v| v as i64))
        .bind(entry.created_at_ms as i64)
        .bind(entry.updated_at_ms as i64)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| format!("pg upsert_entry: {e}"))?;

        Ok(row.get::<i64, _>("id"))
    }

    /// Delete a tournament entry (used on pre-start withdrawal).
    pub async fn delete_entry(&self, tournament_id: i64, user_id: u64) -> Result<(), String> {
        sqlx::query("DELETE FROM tournament_entries WHERE tournament_id = $1 AND user_id = $2")
            .bind(tournament_id)
            .bind(user_id as i64)
            .execute(&self.pool)
            .await
            .map_err(|e| format!("pg delete_entry: {e}"))?;
        Ok(())
    }

    /// List all entries for a tournament.
    pub async fn list_entries(
        &self,
        tournament_id: i64,
    ) -> Result<Vec<PersistedTournamentEntry>, String> {
        let rows = sqlx::query(
            "SELECT id, tournament_id, user_id, display_name, status, entry_count, rebuy_count, addon_taken,
                    table_id, seat_idx, stack_chips, current_bounty_chips, bounties_won_chips, knockouts,
                    finish_rank, payout_chips, eliminated_by_json, eliminated_at_ms, created_at_ms, updated_at_ms
             FROM tournament_entries
             WHERE tournament_id = $1
             ORDER BY id ASC",
        )
        .bind(tournament_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| format!("pg list_entries: {e}"))?;

        rows.into_iter().map(decode_entry_row).collect()
    }

    /// Batch-fetch all entries for the given tournament IDs (`WHERE tournament_id = ANY($1)`).
    pub async fn list_entries_for_tournaments(
        &self,
        tournament_ids: &[i64],
    ) -> Result<Vec<PersistedTournamentEntry>, String> {
        if tournament_ids.is_empty() {
            return Ok(Vec::new());
        }
        let rows = sqlx::query(
            "SELECT id, tournament_id, user_id, display_name, status, entry_count, rebuy_count, addon_taken,
                    table_id, seat_idx, stack_chips, current_bounty_chips, bounties_won_chips, knockouts,
                    finish_rank, payout_chips, eliminated_by_json, eliminated_at_ms, created_at_ms, updated_at_ms
             FROM tournament_entries
             WHERE tournament_id = ANY($1)
             ORDER BY tournament_id ASC, id ASC",
        )
        .bind(tournament_ids)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| format!("pg list_entries_for_tournaments: {e}"))?;

        rows.into_iter().map(decode_entry_row).collect()
    }

    /// Atomically upsert a tournament child table record.
    pub async fn upsert_table(&self, tbl: &PersistedTournamentTable) -> Result<(), String> {
        sqlx::query(
            "INSERT INTO tournament_tables
             (tournament_id, table_id, table_number, is_final_table, status, created_at_ms, broken_at_ms)
             VALUES ($1,$2,$3,$4,$5,$6,$7)
             ON CONFLICT (table_id) DO UPDATE SET
              table_number = EXCLUDED.table_number,
              is_final_table = EXCLUDED.is_final_table,
              status = EXCLUDED.status,
              broken_at_ms = EXCLUDED.broken_at_ms",
        )
        .bind(tbl.tournament_id)
        .bind(tbl.table_id as i64)
        .bind(tbl.table_number as i32)
        .bind(tbl.is_final_table)
        .bind(&tbl.status)
        .bind(tbl.created_at_ms as i64)
        .bind(tbl.broken_at_ms.map(|v| v as i64))
        .execute(&self.pool)
        .await
        .map_err(|e| format!("pg upsert_table: {e}"))?;

        Ok(())
    }

    /// List all child tables for a tournament.
    pub async fn list_tables(
        &self,
        tournament_id: i64,
    ) -> Result<Vec<PersistedTournamentTable>, String> {
        let rows = sqlx::query(
            "SELECT tournament_id, table_id, table_number, is_final_table, status, created_at_ms, broken_at_ms
             FROM tournament_tables
             WHERE tournament_id = $1
             ORDER BY table_number ASC",
        )
        .bind(tournament_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| format!("pg list_tables: {e}"))?;

        Ok(rows
            .into_iter()
            .map(|r| PersistedTournamentTable {
                tournament_id: r.get::<i64, _>("tournament_id"),
                table_id: r.get::<i64, _>("table_id").max(0) as u64,
                table_number: r.get::<i32, _>("table_number").max(0) as u32,
                is_final_table: r.get::<bool, _>("is_final_table"),
                status: r.get::<String, _>("status"),
                created_at_ms: r.get::<i64, _>("created_at_ms").max(0) as u64,
                broken_at_ms: r
                    .get::<Option<i64>, _>("broken_at_ms")
                    .map(|v| v.max(0) as u64),
            })
            .collect())
    }

    /// Batch-fetch all child tables for the given tournament IDs (`WHERE tournament_id = ANY($1)`).
    pub async fn list_tables_for_tournaments(
        &self,
        tournament_ids: &[i64],
    ) -> Result<Vec<PersistedTournamentTable>, String> {
        if tournament_ids.is_empty() {
            return Ok(Vec::new());
        }
        let rows = sqlx::query(
            "SELECT tournament_id, table_id, table_number, is_final_table, status, created_at_ms, broken_at_ms
             FROM tournament_tables
             WHERE tournament_id = ANY($1)
             ORDER BY tournament_id ASC, table_number ASC",
        )
        .bind(tournament_ids)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| format!("pg list_tables_for_tournaments: {e}"))?;

        Ok(rows
            .into_iter()
            .map(|r| PersistedTournamentTable {
                tournament_id: r.get::<i64, _>("tournament_id"),
                table_id: r.get::<i64, _>("table_id").max(0) as u64,
                table_number: r.get::<i32, _>("table_number").max(0) as u32,
                is_final_table: r.get::<bool, _>("is_final_table"),
                status: r.get::<String, _>("status"),
                created_at_ms: r.get::<i64, _>("created_at_ms").max(0) as u64,
                broken_at_ms: r
                    .get::<Option<i64>, _>("broken_at_ms")
                    .map(|v| v.max(0) as u64),
            })
            .collect())
    }

    /// Look up the parent tournament ID for a child table ID, if any.
    pub async fn get_tournament_id_for_table(&self, table_id: u64) -> Result<Option<i64>, String> {
        let row = sqlx::query("SELECT tournament_id FROM tournament_tables WHERE table_id = $1")
            .bind(table_id as i64)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| format!("pg get_tournament_id_for_table: {e}"))?;
        Ok(row.map(|r| r.get::<i64, _>("tournament_id")))
    }

    /// Append a tournament activity log event and return its ID.
    pub async fn append_event(&self, ev: &PersistedTournamentEvent) -> Result<i64, String> {
        let row = sqlx::query(
            "INSERT INTO tournament_events
             (tournament_id, kind, message, payload_json, actor_user_id, created_at_ms)
             VALUES ($1,$2,$3,$4,$5,$6)
             RETURNING id",
        )
        .bind(ev.tournament_id)
        .bind(&ev.kind)
        .bind(&ev.message)
        .bind(&ev.payload_json)
        .bind(ev.actor_user_id.map(|v| v as i64))
        .bind(ev.created_at_ms as i64)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| format!("pg append_event: {e}"))?;

        Ok(row.get::<i64, _>("id"))
    }

    /// List recent events for a tournament ordered newest first.
    pub async fn list_events(
        &self,
        tournament_id: i64,
        limit: i64,
    ) -> Result<Vec<PersistedTournamentEvent>, String> {
        let rows = sqlx::query(
            "SELECT id, tournament_id, kind, message, payload_json, actor_user_id, created_at_ms
             FROM tournament_events
             WHERE tournament_id = $1
             ORDER BY id DESC
             LIMIT $2",
        )
        .bind(tournament_id)
        .bind(limit.clamp(1, 200))
        .fetch_all(&self.pool)
        .await
        .map_err(|e| format!("pg list_events: {e}"))?;

        Ok(rows
            .into_iter()
            .map(|r| PersistedTournamentEvent {
                id: r.get::<i64, _>("id"),
                tournament_id: r.get::<i64, _>("tournament_id"),
                kind: r.get::<String, _>("kind"),
                message: r.get::<String, _>("message"),
                payload_json: r.get::<Value, _>("payload_json"),
                actor_user_id: r
                    .get::<Option<i64>, _>("actor_user_id")
                    .map(|v| v.max(0) as u64),
                created_at_ms: r.get::<i64, _>("created_at_ms").max(0) as u64,
            })
            .collect())
    }

    /// Transactionally persist a full tournament snapshot (header + entries + child tables).
    pub async fn save_full_state(
        &self,
        rec: &PersistedTournament,
        entries: &[PersistedTournamentEntry],
        tables: &[PersistedTournamentTable],
    ) -> Result<(), String> {
        let config_json =
            serde_json::to_value(&rec.config).map_err(|e| format!("serialize config: {e}"))?;
        let blind_levels_json = serde_json::to_value(&rec.blind_levels)
            .map_err(|e| format!("serialize blind_levels: {e}"))?;
        let payout_json =
            serde_json::to_value(&rec.payouts).map_err(|e| format!("serialize payouts: {e}"))?;

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| format!("pg begin save_full_state: {e}"))?;

        sqlx::query(
            "INSERT INTO club_tournaments
             (id, club_id, creator_user_id, name, status, invite_code, allow_guest_link, config_json, blind_levels_json, payout_json,
              current_level_idx, level_remaining_ms, late_reg_closed, prize_pool_chips, club_pool_chips,
              total_entries, total_rebuys, total_addons, created_at_ms, started_at_ms, ended_at_ms, updated_at_ms)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22)
             ON CONFLICT (id) DO UPDATE SET
              name = EXCLUDED.name,
              status = EXCLUDED.status,
              invite_code = EXCLUDED.invite_code,
              allow_guest_link = EXCLUDED.allow_guest_link,
              config_json = EXCLUDED.config_json,
              blind_levels_json = EXCLUDED.blind_levels_json,
              payout_json = EXCLUDED.payout_json,
              current_level_idx = EXCLUDED.current_level_idx,
              level_remaining_ms = EXCLUDED.level_remaining_ms,
              late_reg_closed = EXCLUDED.late_reg_closed,
              prize_pool_chips = EXCLUDED.prize_pool_chips,
              club_pool_chips = EXCLUDED.club_pool_chips,
              total_entries = EXCLUDED.total_entries,
              total_rebuys = EXCLUDED.total_rebuys,
              total_addons = EXCLUDED.total_addons,
              started_at_ms = EXCLUDED.started_at_ms,
              ended_at_ms = EXCLUDED.ended_at_ms,
              updated_at_ms = EXCLUDED.updated_at_ms",
        )
        .bind(rec.id)
        .bind(rec.club_id as i64)
        .bind(rec.creator_user_id as i64)
        .bind(&rec.name)
        .bind(&rec.status)
        .bind(&rec.invite_code)
        .bind(rec.allow_guest_link)
        .bind(config_json)
        .bind(blind_levels_json)
        .bind(payout_json)
        .bind(rec.current_level_idx as i32)
        .bind(rec.level_remaining_ms as i64)
        .bind(rec.late_reg_closed)
        .bind(rec.prize_pool_chips as i64)
        .bind(rec.club_pool_chips as i64)
        .bind(rec.total_entries as i32)
        .bind(rec.total_rebuys as i32)
        .bind(rec.total_addons as i32)
        .bind(rec.created_at_ms as i64)
        .bind(rec.started_at_ms.map(|v| v as i64))
        .bind(rec.ended_at_ms.map(|v| v as i64))
        .bind(rec.updated_at_ms as i64)
        .execute(&mut *tx)
        .await
        .map_err(|e| format!("pg tx save tournament: {e}"))?;

        for entry in entries {
            let elim_by = serde_json::to_value(&entry.eliminated_by)
                .map_err(|e| format!("serialize eliminated_by: {e}"))?;
            sqlx::query(
                "INSERT INTO tournament_entries
                 (tournament_id, user_id, display_name, status, entry_count, rebuy_count, addon_taken,
                  table_id, seat_idx, stack_chips, current_bounty_chips, bounties_won_chips, knockouts,
                  finish_rank, payout_chips, eliminated_by_json, eliminated_at_ms, created_at_ms, updated_at_ms)
                 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19)
                 ON CONFLICT (tournament_id, user_id) DO UPDATE SET
                  display_name = EXCLUDED.display_name,
                  status = EXCLUDED.status,
                  entry_count = EXCLUDED.entry_count,
                  rebuy_count = EXCLUDED.rebuy_count,
                  addon_taken = EXCLUDED.addon_taken,
                  table_id = EXCLUDED.table_id,
                  seat_idx = EXCLUDED.seat_idx,
                  stack_chips = EXCLUDED.stack_chips,
                  current_bounty_chips = EXCLUDED.current_bounty_chips,
                  bounties_won_chips = EXCLUDED.bounties_won_chips,
                  knockouts = EXCLUDED.knockouts,
                  finish_rank = EXCLUDED.finish_rank,
                  payout_chips = EXCLUDED.payout_chips,
                  eliminated_by_json = EXCLUDED.eliminated_by_json,
                  eliminated_at_ms = EXCLUDED.eliminated_at_ms,
                  updated_at_ms = EXCLUDED.updated_at_ms",
            )
            .bind(entry.tournament_id)
            .bind(entry.user_id as i64)
            .bind(&entry.display_name)
            .bind(&entry.status)
            .bind(entry.entry_count as i32)
            .bind(entry.rebuy_count as i32)
            .bind(entry.addon_taken)
            .bind(entry.table_id.map(|v| v as i64))
            .bind(entry.seat_idx.map(i32::from))
            .bind(entry.stack_chips as i64)
            .bind(entry.current_bounty_chips as i64)
            .bind(entry.bounties_won_chips as i64)
            .bind(entry.knockouts as i32)
            .bind(entry.finish_rank.map(|v| v as i32))
            .bind(entry.payout_chips as i64)
            .bind(elim_by)
            .bind(entry.eliminated_at_ms.map(|v| v as i64))
            .bind(entry.created_at_ms as i64)
            .bind(entry.updated_at_ms as i64)
            .execute(&mut *tx)
            .await
            .map_err(|e| format!("pg tx upsert entry: {e}"))?;
        }

        for tbl in tables {
            sqlx::query(
                "INSERT INTO tournament_tables
                 (tournament_id, table_id, table_number, is_final_table, status, created_at_ms, broken_at_ms)
                 VALUES ($1,$2,$3,$4,$5,$6,$7)
                 ON CONFLICT (table_id) DO UPDATE SET
                  table_number = EXCLUDED.table_number,
                  is_final_table = EXCLUDED.is_final_table,
                  status = EXCLUDED.status,
                  broken_at_ms = EXCLUDED.broken_at_ms",
            )
            .bind(tbl.tournament_id)
            .bind(tbl.table_id as i64)
            .bind(tbl.table_number as i32)
            .bind(tbl.is_final_table)
            .bind(&tbl.status)
            .bind(tbl.created_at_ms as i64)
            .bind(tbl.broken_at_ms.map(|v| v as i64))
            .execute(&mut *tx)
            .await
            .map_err(|e| format!("pg tx upsert table: {e}"))?;
        }

        tx.commit()
            .await
            .map_err(|e| format!("pg commit save_full_state: {e}"))?;
        Ok(())
    }
}

fn decode_tournament_row(r: PgRow) -> Result<PersistedTournament, String> {
    decode_tournament_row_ref(&r)
}

fn decode_tournament_row_ref(r: &PgRow) -> Result<PersistedTournament, String> {
    let config_val: Value = r.get("config_json");
    let config: TournamentConfig =
        serde_json::from_value(config_val).map_err(|e| format!("decode config_json: {e}"))?;
    let levels_val: Value = r.get("blind_levels_json");
    let blind_levels: Vec<BlindLevel> =
        serde_json::from_value(levels_val).map_err(|e| format!("decode blind_levels_json: {e}"))?;
    let payouts_val: Value = r.get("payout_json");
    let payouts: Vec<u64> =
        serde_json::from_value(payouts_val).map_err(|e| format!("decode payout_json: {e}"))?;

    Ok(PersistedTournament {
        id: r.get::<i64, _>("id"),
        club_id: r.get::<i64, _>("club_id").max(0) as u64,
        creator_user_id: r.get::<i64, _>("creator_user_id").max(0) as u64,
        name: r.get::<String, _>("name"),
        status: r.get::<String, _>("status"),
        invite_code: r.get::<String, _>("invite_code"),
        allow_guest_link: r.get::<bool, _>("allow_guest_link"),
        config,
        blind_levels,
        payouts,
        current_level_idx: r.get::<i32, _>("current_level_idx").max(0) as u32,
        level_remaining_ms: r.get::<i64, _>("level_remaining_ms").max(0) as u64,
        late_reg_closed: r.get::<bool, _>("late_reg_closed"),
        prize_pool_chips: r.get::<i64, _>("prize_pool_chips").max(0) as u64,
        club_pool_chips: r.get::<i64, _>("club_pool_chips").max(0) as u64,
        total_entries: r.get::<i32, _>("total_entries").max(0) as u32,
        total_rebuys: r.get::<i32, _>("total_rebuys").max(0) as u32,
        total_addons: r.get::<i32, _>("total_addons").max(0) as u32,
        created_at_ms: r.get::<i64, _>("created_at_ms").max(0) as u64,
        started_at_ms: r
            .get::<Option<i64>, _>("started_at_ms")
            .map(|v| v.max(0) as u64),
        ended_at_ms: r
            .get::<Option<i64>, _>("ended_at_ms")
            .map(|v| v.max(0) as u64),
        updated_at_ms: r.get::<i64, _>("updated_at_ms").max(0) as u64,
    })
}

fn decode_entry_row(r: PgRow) -> Result<PersistedTournamentEntry, String> {
    let elim_val: Value = r.get("eliminated_by_json");
    let eliminated_by: Vec<u64> =
        serde_json::from_value(elim_val).unwrap_or_default();

    Ok(PersistedTournamentEntry {
        id: r.get::<i64, _>("id"),
        tournament_id: r.get::<i64, _>("tournament_id"),
        user_id: r.get::<i64, _>("user_id").max(0) as u64,
        display_name: r.get::<String, _>("display_name"),
        status: r.get::<String, _>("status"),
        entry_count: r.get::<i32, _>("entry_count").max(0) as u32,
        rebuy_count: r.get::<i32, _>("rebuy_count").max(0) as u32,
        addon_taken: r.get::<bool, _>("addon_taken"),
        table_id: r
            .get::<Option<i64>, _>("table_id")
            .map(|v| v.max(0) as u64),
        seat_idx: r.get::<Option<i32>, _>("seat_idx").map(|v| v.max(0) as u8),
        stack_chips: r.get::<i64, _>("stack_chips").max(0) as u64,
        current_bounty_chips: r.get::<i64, _>("current_bounty_chips").max(0) as u64,
        bounties_won_chips: r.get::<i64, _>("bounties_won_chips").max(0) as u64,
        knockouts: r.get::<i32, _>("knockouts").max(0) as u32,
        finish_rank: r
            .get::<Option<i32>, _>("finish_rank")
            .map(|v| v.max(0) as u32),
        payout_chips: r.get::<i64, _>("payout_chips").max(0) as u64,
        eliminated_by,
        eliminated_at_ms: r
            .get::<Option<i64>, _>("eliminated_at_ms")
            .map(|v| v.max(0) as u64),
        created_at_ms: r.get::<i64, _>("created_at_ms").max(0) as u64,
        updated_at_ms: r.get::<i64, _>("updated_at_ms").max(0) as u64,
    })
}
