//! PostgreSQL implementation of [`poker_ledger::LedgerPort`] and [`poker_ledger::LedgerExportPort`].

use std::collections::BTreeMap;

use poker_ledger::{
    export_club_period_csv, export_club_period_png, format_signed_chips_plain, AdjustmentId,
    BoxFuture, ChipRequest, ChipRequestStatus, ClubId, ClubPeriodLedger, LedgerActor, LedgerError,
    LedgerExportPort, LedgerPeriod, LedgerPort, ManualLedgerAdjustment, MemberPeriodSummary,
    PeriodId, PeriodStatus, PlayerSessionClose, SessionChipRecord, SessionId, StackAdjustment,
    StackAdjustmentRecord, SummaryCardExport, TableId, TransferId, UserId,
};
use sqlx::{PgPool, Row};

fn map_ledger_db_err(ctx: &str, err: sqlx::Error) -> LedgerError {
    if matches!(err, sqlx::Error::RowNotFound) {
        LedgerError::NotFound
    } else {
        log::error!("[poker-pg] {ctx}: {err}");
        LedgerError::Storage(format!("{ctx}: {err}"))
    }
}

/// Summary of a club settlement cycle (`Active` or `Archived`).
#[derive(Clone, Debug)]
pub struct ClubLedgerCycleSummary {
    /// Monotonic cycle / period number for this club (`1, 2, 3...`).
    pub period_id: u64,
    /// `"Active"` or `"Archived"`.
    pub status: String,
    /// Cycle start timestamp in milliseconds.
    pub opened_at_ms: u64,
    /// Cycle close timestamp in milliseconds (`None` for active cycle).
    pub closed_at_ms: Option<u64>,
    /// Number of recorded player sessions in this cycle.
    pub session_count: i64,
}

/// Per-table reconciliation summary for tables contributing sessions to a club settlement cycle.
#[derive(Clone, Debug)]
pub struct ClubCycleTableEntry {
    /// Table ID.
    pub table_id: u64,
    /// Table name (from `active_tables` or fallback `"Table #<id>"`).
    pub table_name: String,
    /// Table lifecycle status (`"Active"` or `"Terminated"`).
    pub status: String,
    /// Distinct players with settled sessions on this table in this cycle.
    pub player_count: i64,
    /// Total sessions recorded on this table in this cycle.
    pub session_count: i64,
    /// Total buy-ins settled on this table in this cycle.
    pub total_buy_in: u64,
    /// Total cash-outs settled on this table in this cycle.
    pub total_cash_out: u64,
    /// Most recent session close timestamp in ms.
    pub last_activity_ms: u64,
}

/// Selectable time window for a club leaderboard.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeaderboardWindow {
    /// Rolling last 24 hours.
    Day,
    /// Rolling last 7 days.
    Week,
    /// Rolling last 30 days.
    Month,
    /// Current active settlement cycle.
    Cycle,
    /// All settled sessions recorded in the club.
    AllTime,
}

impl LeaderboardWindow {
    /// Parse a query-string window identifier (`"24h"`, `"7d"`, `"30d"`, `"cycle"`, `"all_time"`).
    pub fn from_query(raw: Option<&str>) -> Option<Self> {
        match raw.unwrap_or("7d").trim().to_ascii_lowercase().as_str() {
            "24h" | "1d" | "day" => Some(Self::Day),
            "7d" | "week" => Some(Self::Week),
            "30d" | "month" => Some(Self::Month),
            "cycle" | "current_cycle" => Some(Self::Cycle),
            "all" | "all_time" | "alltime" => Some(Self::AllTime),
            _ => None,
        }
    }

    /// Canonical wire identifier.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Day => "24h",
            Self::Week => "7d",
            Self::Month => "30d",
            Self::Cycle => "cycle",
            Self::AllTime => "all_time",
        }
    }

    /// Compute `(window_start_ms, window_end_ms)` for rolling time windows.
    pub fn bounds_ms(self, now_ms: u64) -> (Option<u64>, u64) {
        const DAY_MS: u64 = 86_400_000;
        let start = match self {
            Self::Day => Some(now_ms.saturating_sub(DAY_MS)),
            Self::Week => Some(now_ms.saturating_sub(7 * DAY_MS)),
            Self::Month => Some(now_ms.saturating_sub(30 * DAY_MS)),
            Self::Cycle | Self::AllTime => None,
        };
        (start, now_ms)
    }
}

/// Aggregated leaderboard row for a single player in a club window.
#[derive(Clone, Debug)]
pub struct ClubLeaderboardRow {
    /// Player user ID.
    pub user_id: u64,
    /// Raw display name from `club_memberships.club_nickname` or `users.display_name`.
    pub raw_display_name: String,
    /// Avatar ID if set on `users`.
    pub avatar_id: Option<String>,
    /// Club role (`"Owner"`, `"Manager"`, `"Member"`, or `"Former Member"`).
    pub role: String,
    /// Net chip profit/loss across settled sessions in this window.
    pub net_delta: i64,
    /// Total chips bought in across settled sessions in this window.
    pub chips_in: u64,
    /// Total chips cashed out across settled sessions in this window.
    pub chips_out: u64,
    /// Total hands played across settled sessions in this window.
    pub hands_played: u64,
    /// Number of settled sessions in this window.
    pub sessions_count: u64,
    /// Largest single-session net profit/loss in this window.
    pub best_session_delta: i64,
}

/// Complete club leaderboard payload for a selected window.
#[derive(Clone, Debug)]
pub struct ClubLeaderboardSummary {
    /// Club ID.
    pub club_id: u64,
    /// Selected window.
    pub window: LeaderboardWindow,
    /// Window start timestamp in ms (if applicable).
    pub window_start_ms: Option<u64>,
    /// Window end timestamp in ms.
    pub window_end_ms: u64,
    /// Total hands across all ranked players in this window.
    pub total_hands: u64,
    /// Ranked leaderboard rows ordered by `net_delta DESC, hands_played DESC, user_id ASC`.
    pub entries: Vec<ClubLeaderboardRow>,
}

/// PostgreSQL-backed zero-fiat Club & Session virtual chip ledger repository.
pub struct PgLedgerRepo {
    pool: PgPool,
}

impl PgLedgerRepo {
    /// Construct a new [`PgLedgerRepo`].
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Query aggregated club leaderboard rankings for the requested [`LeaderboardWindow`].
    pub async fn get_club_leaderboard(
        &self,
        club_id: ClubId,
        window: LeaderboardWindow,
        now_ms: u64,
    ) -> Result<ClubLeaderboardSummary, LedgerError> {
        let (mut window_start_ms, window_end_ms) = window.bounds_ms(now_ms);
        let rows = match window {
            LeaderboardWindow::Cycle => {
                let active_period = sqlx::query(
                    "SELECT period_id, opened_at_ms FROM ledger_periods WHERE club_id = $1 AND status = 'Active'",
                )
                .bind(club_id.0 as i64)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| map_ledger_db_err("get_club_leaderboard active_period", e))?;

                let Some(period_row) = active_period else {
                    return Ok(ClubLeaderboardSummary {
                        club_id: club_id.0,
                        window,
                        window_start_ms: None,
                        window_end_ms,
                        total_hands: 0,
                        entries: Vec::new(),
                    });
                };

                let pid = period_row
                    .try_get::<i64, _>("period_id")
                    .map_err(|e| map_ledger_db_err("get_club_leaderboard period_id", e))?;
                window_start_ms = period_row
                    .try_get::<i64, _>("opened_at_ms")
                    .ok()
                    .map(|v| v.max(0) as u64);

                sqlx::query(
                    "SELECT s.user_id,
                            COALESCE(NULLIF(TRIM(cm.club_nickname), ''), NULLIF(TRIM(u.display_name), ''), '') AS raw_name,
                            u.avatar_id AS avatar_id,
                            COALESCE(cm.role, 'Former Member') AS role,
                            SUM(s.net_delta)::BIGINT AS net_delta,
                            SUM(s.chips_in)::BIGINT AS chips_in,
                            SUM(s.chips_out)::BIGINT AS chips_out,
                            SUM(s.hands_played)::BIGINT AS hands_played,
                            COUNT(*)::BIGINT AS sessions_count,
                            MAX(s.net_delta)::BIGINT AS best_session_delta
                     FROM session_chip_records s
                     LEFT JOIN users u ON u.user_id = s.user_id
                     LEFT JOIN club_memberships cm ON cm.club_id = s.club_id AND cm.user_id = s.user_id
                     WHERE s.club_id = $1 AND s.period_id = $2
                     GROUP BY s.user_id, cm.club_nickname, u.display_name, u.avatar_id, cm.role
                     ORDER BY net_delta DESC, hands_played DESC, s.user_id ASC",
                )
                .bind(club_id.0 as i64)
                .bind(pid)
                .fetch_all(&self.pool)
                .await
                .map_err(|e| map_ledger_db_err("get_club_leaderboard cycle", e))?
            }
            LeaderboardWindow::Day | LeaderboardWindow::Week | LeaderboardWindow::Month => {
                let start_ms = window_start_ms.unwrap_or(0) as i64;
                sqlx::query(
                    "SELECT s.user_id,
                            COALESCE(NULLIF(TRIM(u.display_name), ''), NULLIF(TRIM(cm.club_nickname), ''), '') AS raw_name,
                            u.avatar_id AS avatar_id,
                            COALESCE(cm.role, 'Former Member') AS role,
                            SUM(s.net_delta)::BIGINT AS net_delta,
                            SUM(s.chips_in)::BIGINT AS chips_in,
                            SUM(s.chips_out)::BIGINT AS chips_out,
                            SUM(s.hands_played)::BIGINT AS hands_played,
                            COUNT(*)::BIGINT AS sessions_count,
                            MAX(s.net_delta)::BIGINT AS best_session_delta
                     FROM session_chip_records s
                     LEFT JOIN users u ON u.user_id = s.user_id
                     LEFT JOIN club_memberships cm ON cm.club_id = s.club_id AND cm.user_id = s.user_id
                     WHERE s.club_id = $1 AND s.closed_at_ms >= $2
                     GROUP BY s.user_id, cm.club_nickname, u.display_name, u.avatar_id, cm.role
                     ORDER BY net_delta DESC, hands_played DESC, s.user_id ASC",
                )
                .bind(club_id.0 as i64)
                .bind(start_ms)
                .fetch_all(&self.pool)
                .await
                .map_err(|e| map_ledger_db_err("get_club_leaderboard window", e))?
            }
            LeaderboardWindow::AllTime => {
                sqlx::query(
                    "SELECT s.user_id,
                            COALESCE(NULLIF(TRIM(u.display_name), ''), NULLIF(TRIM(cm.club_nickname), ''), '') AS raw_name,
                            u.avatar_id AS avatar_id,
                            COALESCE(cm.role, 'Former Member') AS role,
                            SUM(s.net_delta)::BIGINT AS net_delta,
                            SUM(s.chips_in)::BIGINT AS chips_in,
                            SUM(s.chips_out)::BIGINT AS chips_out,
                            SUM(s.hands_played)::BIGINT AS hands_played,
                            COUNT(*)::BIGINT AS sessions_count,
                            MAX(s.net_delta)::BIGINT AS best_session_delta
                     FROM session_chip_records s
                     LEFT JOIN users u ON u.user_id = s.user_id
                     LEFT JOIN club_memberships cm ON cm.club_id = s.club_id AND cm.user_id = s.user_id
                     WHERE s.club_id = $1
                     GROUP BY s.user_id, cm.club_nickname, u.display_name, u.avatar_id, cm.role
                     ORDER BY net_delta DESC, hands_played DESC, s.user_id ASC",
                )
                .bind(club_id.0 as i64)
                .fetch_all(&self.pool)
                .await
                .map_err(|e| map_ledger_db_err("get_club_leaderboard all_time", e))?
            }
        };

        let mut total_hands = 0u64;
        let mut entries = Vec::with_capacity(rows.len());
        for row in rows {
            let user_id = row.try_get::<i64, _>("user_id").unwrap_or(0).max(0) as u64;
            let raw_display_name: String = row.try_get("raw_name").unwrap_or_default();
            let avatar_id: Option<String> = row.try_get("avatar_id").ok().flatten();
            let role: String = row.try_get("role").unwrap_or_else(|_| "Member".to_owned());
            let net_delta: i64 = row.try_get("net_delta").unwrap_or(0);
            let chips_in = row.try_get::<i64, _>("chips_in").unwrap_or(0).max(0) as u64;
            let chips_out = row.try_get::<i64, _>("chips_out").unwrap_or(0).max(0) as u64;
            let hands_played = row.try_get::<i64, _>("hands_played").unwrap_or(0).max(0) as u64;
            let sessions_count = row.try_get::<i64, _>("sessions_count").unwrap_or(0).max(0) as u64;
            let best_session_delta: i64 = row.try_get("best_session_delta").unwrap_or(0);
            total_hands = total_hands.saturating_add(hands_played);
            entries.push(ClubLeaderboardRow {
                user_id,
                raw_display_name,
                avatar_id,
                role,
                net_delta,
                chips_in,
                chips_out,
                hands_played,
                sessions_count,
                best_session_delta,
            });
        }

        Ok(ClubLeaderboardSummary {
            club_id: club_id.0,
            window,
            window_start_ms,
            window_end_ms,
            total_hands,
            entries,
        })
    }

    async fn ensure_active_period(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        club_id: ClubId,
        now_ms: u64,
    ) -> Result<PeriodId, LedgerError> {
        let existing = sqlx::query(
            "SELECT period_id FROM ledger_periods WHERE club_id = $1 AND status = 'Active'",
        )
        .bind(club_id.0 as i64)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|e| map_ledger_db_err("ensure_active_period select", e))?;

        if let Some(row) = existing {
            let pid: i64 = row
                .try_get("period_id")
                .map_err(|e| map_ledger_db_err("ensure_active_period period_id", e))?;
            return Ok(PeriodId::new(pid as u64));
        }

        let max_pid: i64 = sqlx::query_scalar(
            "SELECT COALESCE(MAX(period_id), 0) + 1 FROM ledger_periods WHERE club_id = $1",
        )
        .bind(club_id.0 as i64)
        .fetch_one(&mut **tx)
        .await
        .map_err(|e| map_ledger_db_err("ensure_active_period max_pid", e))?;

        sqlx::query(
            "INSERT INTO ledger_periods (period_id, club_id, status, opened_at_ms)
             VALUES ($1, $2, 'Active', $3)",
        )
        .bind(max_pid)
        .bind(club_id.0 as i64)
        .bind(now_ms as i64)
        .execute(&mut **tx)
        .await
        .map_err(|e| map_ledger_db_err("ensure_active_period insert", e))?;

        Ok(PeriodId::new(max_pid as u64))
    }

    async fn load_period_ledger(
        &self,
        actor: &LedgerActor,
        club_id: ClubId,
        period_id: Option<PeriodId>,
    ) -> Result<ClubPeriodLedger, LedgerError> {
        if !actor.can_view_full_ledger() {
            return Err(LedgerError::Unauthorized);
        }

        let row = match period_id {
            Some(pid) => sqlx::query(
                "SELECT period_id, status, opened_at_ms, closed_at_ms, retain_until_ms FROM ledger_periods
                 WHERE club_id = $1 AND period_id = $2",
            )
            .bind(club_id.0 as i64)
            .bind(pid.0 as i64)
            .fetch_optional(&self.pool)
            .await,
            None => sqlx::query(
                "SELECT period_id, status, opened_at_ms, closed_at_ms, retain_until_ms FROM ledger_periods
                 WHERE club_id = $1 AND status = 'Active'",
            )
            .bind(club_id.0 as i64)
            .fetch_optional(&self.pool)
            .await,
        }
        .map_err(|e| map_ledger_db_err("load_period_ledger period", e))?;

        let Some(row) = row else {
            if period_id.is_none() {
                let club_row = sqlx::query("SELECT created_at_secs FROM clubs WHERE club_id = $1")
                    .bind(club_id.0 as i64)
                    .fetch_optional(&self.pool)
                    .await
                    .map_err(|e| map_ledger_db_err("load_period_ledger club_row", e))?;
                if let Some(c_row) = club_row {
                    let opened_at_ms = c_row
                        .try_get::<i64, _>("created_at_secs")
                        .map(|s| (s as u64).saturating_mul(1_000))
                        .unwrap_or(0);
                    return Ok(ClubPeriodLedger {
                        period: LedgerPeriod {
                            period_id: PeriodId::new(1),
                            club_id,
                            status: PeriodStatus::Active,
                            opened_at: opened_at_ms,
                            closed_at: None,
                            retain_until: None,
                        },
                        member_summaries: Vec::new(),
                        sessions: Vec::new(),
                        manual_adjustments: Vec::new(),
                        stack_adjustments: Vec::new(),
                    });
                }
            }
            return Err(LedgerError::NotFound);
        };

        let pid = PeriodId::new(
            row.try_get::<i64, _>("period_id")
                .map_err(|e| map_ledger_db_err("load_period_ledger period_id", e))? as u64,
        );
        let status_str: String = row
            .try_get("status")
            .map_err(|e| map_ledger_db_err("load_period_ledger status", e))?;
        let opened_at_ms = row
            .try_get::<i64, _>("opened_at_ms")
            .map_err(|e| map_ledger_db_err("load_period_ledger opened_at_ms", e))? as u64;
        let closed_at_ms: Option<i64> = row.try_get("closed_at_ms").ok().flatten();
        let retain_until_ms: Option<i64> = row.try_get("retain_until_ms").ok().flatten();

        let session_rows = sqlx::query(
            "SELECT session_id, table_id, user_id, chips_in, chips_out, net_delta, hands_played, closed_at_ms
             FROM session_chip_records WHERE club_id = $1 AND period_id = $2",
        )
        .bind(club_id.0 as i64)
        .bind(pid.0 as i64)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_ledger_db_err("load_period_ledger sessions", e))?;

        let mut map: BTreeMap<UserId, MemberPeriodSummary> = BTreeMap::new();
        let mut sessions = Vec::with_capacity(session_rows.len());
        for s in session_rows {
            let sid = SessionId(
                s.try_get::<i64, _>("session_id")
                    .map_err(|e| map_ledger_db_err("load_period_ledger session_id", e))? as u64,
            );
            let tid = TableId(
                s.try_get::<i64, _>("table_id")
                    .map_err(|e| map_ledger_db_err("load_period_ledger table_id", e))? as u64,
            );
            let uid = UserId(
                s.try_get::<i64, _>("user_id")
                    .map_err(|e| map_ledger_db_err("load_period_ledger user_id", e))? as u64,
            );
            let chips_in = s
                .try_get::<i64, _>("chips_in")
                .map_err(|e| map_ledger_db_err("load_period_ledger chips_in", e))? as u64;
            let chips_out = s
                .try_get::<i64, _>("chips_out")
                .map_err(|e| map_ledger_db_err("load_period_ledger chips_out", e))? as u64;
            let net_delta = s
                .try_get::<i64, _>("net_delta")
                .map_err(|e| map_ledger_db_err("load_period_ledger net_delta", e))?;
            let hands = s
                .try_get::<i32, _>("hands_played")
                .map_err(|e| map_ledger_db_err("load_period_ledger hands_played", e))? as u32;
            let closed_at = s
                .try_get::<i64, _>("closed_at_ms")
                .map_err(|e| map_ledger_db_err("load_period_ledger closed_at_ms", e))? as u64;

            sessions.push(SessionChipRecord {
                session_id: sid,
                club_id,
                table_id: tid,
                period_id: pid,
                user_id: uid,
                chips_in,
                chips_out,
                net_delta,
                hands_played: hands,
                closed_at,
            });

            let entry = map.entry(uid).or_insert_with(|| MemberPeriodSummary {
                club_id,
                period_id: pid,
                user_id: uid,
                total_chips_in: 0,
                total_chips_out: 0,
                session_net_delta: 0,
                manual_adjustment_delta: 0,
                net_delta: 0,
                hands_played: 0,
                sessions_attended: 0,
            });
            entry.total_chips_in += chips_in;
            entry.total_chips_out += chips_out;
            entry.session_net_delta += net_delta;
            entry.net_delta += net_delta;
            entry.hands_played += u64::from(hands);
            entry.sessions_attended += 1;
        }

        let adj_rows = sqlx::query(
            "SELECT adjustment_id, transfer_id, target_user_id, actor_user_id, delta_chips, reason, created_at_ms
             FROM manual_adjustments WHERE club_id = $1 AND period_id = $2",
        )
        .bind(club_id.0 as i64)
        .bind(pid.0 as i64)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_ledger_db_err("load_period_ledger manual_adjustments", e))?;

        let mut manual_adjustments = Vec::with_capacity(adj_rows.len());
        for a in adj_rows {
            let adjustment_id = AdjustmentId::new(
                a.try_get::<i64, _>("adjustment_id")
                    .map_err(|e| map_ledger_db_err("load_period_ledger adj_id", e))? as u64,
            );
            let transfer_id = TransferId::new(
                a.try_get::<i64, _>("transfer_id")
                    .map_err(|e| map_ledger_db_err("load_period_ledger adj_transfer_id", e))?
                    as u64,
            );
            let uid = UserId(
                a.try_get::<i64, _>("target_user_id")
                    .map_err(|e| map_ledger_db_err("load_period_ledger adj_target_user_id", e))?
                    as u64,
            );
            let actor_user_id = UserId(
                a.try_get::<i64, _>("actor_user_id")
                    .map_err(|e| map_ledger_db_err("load_period_ledger adj_actor_user_id", e))?
                    as u64,
            );
            let delta: i64 = a
                .try_get("delta_chips")
                .map_err(|e| map_ledger_db_err("load_period_ledger adj_delta_chips", e))?;
            let reason: String = a
                .try_get("reason")
                .map_err(|e| map_ledger_db_err("load_period_ledger adj_reason", e))?;
            let created_at = a
                .try_get::<i64, _>("created_at_ms")
                .map_err(|e| map_ledger_db_err("load_period_ledger adj_created_at_ms", e))?
                as u64;

            manual_adjustments.push(ManualLedgerAdjustment {
                adjustment_id,
                transfer_id,
                club_id,
                period_id: pid,
                target_user_id: uid,
                actor_user_id,
                delta_chips: delta,
                reason,
                created_at,
            });

            let entry = map.entry(uid).or_insert_with(|| MemberPeriodSummary {
                club_id,
                period_id: pid,
                user_id: uid,
                total_chips_in: 0,
                total_chips_out: 0,
                session_net_delta: 0,
                manual_adjustment_delta: 0,
                net_delta: 0,
                hands_played: 0,
                sessions_attended: 0,
            });
            entry.manual_adjustment_delta += delta;
            entry.net_delta += delta;
        }

        let stack_rows = sqlx::query(
            "SELECT transfer_id, table_id, session_id, target_user_id, actor_user_id, delta_chips, reason, public_notice, adjusted_at_ms
             FROM stack_adjustments WHERE club_id = $1 AND period_id = $2",
        )
        .bind(club_id.0 as i64)
        .bind(pid.0 as i64)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_ledger_db_err("load_period_ledger stack_adjustments", e))?;

        let mut stack_adjustments = Vec::with_capacity(stack_rows.len());
        for r in stack_rows {
            stack_adjustments.push(StackAdjustmentRecord {
                transfer_id: TransferId::new(
                    r.try_get::<i64, _>("transfer_id")
                        .map_err(|e| map_ledger_db_err("load_period_ledger st_transfer_id", e))?
                        as u64,
                ),
                club_id,
                period_id: pid,
                table_id: TableId::new(
                    r.try_get::<i64, _>("table_id")
                        .map_err(|e| map_ledger_db_err("load_period_ledger st_table_id", e))?
                        as u64,
                ),
                session_id: SessionId::new(
                    r.try_get::<i64, _>("session_id")
                        .map_err(|e| map_ledger_db_err("load_period_ledger st_session_id", e))?
                        as u64,
                ),
                target_user_id: UserId(
                    r.try_get::<i64, _>("target_user_id")
                        .map_err(|e| map_ledger_db_err("load_period_ledger st_target_user_id", e))?
                        as u64,
                ),
                actor_user_id: UserId(
                    r.try_get::<i64, _>("actor_user_id")
                        .map_err(|e| map_ledger_db_err("load_period_ledger st_actor_user_id", e))?
                        as u64,
                ),
                delta_chips: r
                    .try_get("delta_chips")
                    .map_err(|e| map_ledger_db_err("load_period_ledger st_delta_chips", e))?,
                reason: r
                    .try_get("reason")
                    .map_err(|e| map_ledger_db_err("load_period_ledger st_reason", e))?,
                public_notice: r
                    .try_get("public_notice")
                    .map_err(|e| map_ledger_db_err("load_period_ledger st_public_notice", e))?,
                adjusted_at: r
                    .try_get::<i64, _>("adjusted_at_ms")
                    .map_err(|e| map_ledger_db_err("load_period_ledger st_adjusted_at_ms", e))?
                    as u64,
            });
        }

        Ok(ClubPeriodLedger {
            period: LedgerPeriod {
                period_id: pid,
                club_id,
                status: if status_str == "Archived" {
                    PeriodStatus::Archived
                } else {
                    PeriodStatus::Active
                },
                opened_at: opened_at_ms,
                closed_at: closed_at_ms.map(|v| v as u64),
                retain_until: retain_until_ms.map(|v| v as u64),
            },
            member_summaries: map.into_values().collect(),
            sessions,
            manual_adjustments,
            stack_adjustments,
        })
    }

    /// List all settlement cycles (active + archived) for `club_id`, newest first.
    pub async fn list_club_cycles(
        &self,
        club_id: ClubId,
    ) -> Result<Vec<ClubLedgerCycleSummary>, String> {
        let rows = sqlx::query(
            "SELECT p.period_id, p.status, p.opened_at_ms, p.closed_at_ms,
                    (SELECT COUNT(*) FROM session_chip_records s
                      WHERE s.club_id = p.club_id AND s.period_id = p.period_id) AS session_count
             FROM ledger_periods p
             WHERE p.club_id = $1
             ORDER BY p.period_id DESC",
        )
        .bind(club_id.0 as i64)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| format!("pg list_club_cycles: {e}"))?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let pid: i64 = row.try_get("period_id").map_err(|e| format!("{e}"))?;
            let status: String = row.try_get("status").map_err(|e| format!("{e}"))?;
            let opened_at_ms: i64 = row.try_get("opened_at_ms").map_err(|e| format!("{e}"))?;
            let closed_at_ms: Option<i64> = row.try_get("closed_at_ms").ok().flatten();
            let session_count: i64 = row.try_get("session_count").unwrap_or(0);
            out.push(ClubLedgerCycleSummary {
                period_id: pid as u64,
                status,
                opened_at_ms: opened_at_ms.max(0) as u64,
                closed_at_ms: closed_at_ms.map(|v| v.max(0) as u64),
                session_count,
            });
        }
        Ok(out)
    }

    /// Archive the current active settlement cycle for `club_id` and immediately open a fresh one.
    /// Returns `(archived_period_id, new_active_period_id)`.
    pub async fn close_and_start_new_cycle(
        &self,
        club_id: ClubId,
        now_ms: u64,
    ) -> Result<(u64, u64), String> {
        const RETENTION_90_DAYS_MS: u64 = 90 * 24 * 60 * 60 * 1000;
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| format!("pg begin cycle close: {e}"))?;

        let active_pid = Self::ensure_active_period(&mut tx, club_id, now_ms)
            .await
            .map_err(|e| format!("ensure active cycle: {e:?}"))?;

        let retain_until_ms = now_ms.saturating_add(RETENTION_90_DAYS_MS);
        sqlx::query(
            "UPDATE ledger_periods
             SET status = 'Archived', closed_at_ms = $3, retain_until_ms = $4
             WHERE club_id = $1 AND period_id = $2",
        )
        .bind(club_id.0 as i64)
        .bind(active_pid.0 as i64)
        .bind(now_ms as i64)
        .bind(retain_until_ms as i64)
        .execute(&mut *tx)
        .await
        .map_err(|e| format!("pg archive cycle: {e}"))?;

        let next_pid = active_pid.0.saturating_add(1);
        sqlx::query(
            "INSERT INTO ledger_periods (period_id, club_id, status, opened_at_ms)
             VALUES ($1, $2, 'Active', $3)",
        )
        .bind(next_pid as i64)
        .bind(club_id.0 as i64)
        .bind(now_ms as i64)
        .execute(&mut *tx)
        .await
        .map_err(|e| format!("pg open next cycle: {e}"))?;

        tx.commit()
            .await
            .map_err(|e| format!("pg commit cycle close: {e}"))?;

        Ok((active_pid.0, next_pid))
    }

    /// List all tables that contributed sessions to `club_id`'s specified (or active) cycle.
    pub async fn list_cycle_tables(
        &self,
        club_id: ClubId,
        period_id: Option<PeriodId>,
    ) -> Result<Vec<ClubCycleTableEntry>, String> {
        let resolved_pid: Option<i64> = match period_id {
            Some(pid) => Some(pid.0 as i64),
            None => sqlx::query_scalar(
                "SELECT period_id FROM ledger_periods WHERE club_id = $1 AND status = 'Active'",
            )
            .bind(club_id.0 as i64)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| format!("pg resolve active period: {e}"))?,
        };

        let Some(pid) = resolved_pid else {
            return Ok(Vec::new());
        };

        let rows = sqlx::query(
            "SELECT s.table_id,
                    COALESCE(t.table_name, 'Table #' || s.table_id::text) AS table_name,
                    COALESCE(t.status, 'Terminated') AS status,
                    COUNT(DISTINCT s.user_id) AS player_count,
                    COUNT(*) AS session_count,
                    COALESCE(SUM(s.chips_in), 0)::BIGINT AS total_buy_in,
                    COALESCE(SUM(s.chips_out), 0)::BIGINT AS total_cash_out,
                    COALESCE(MAX(s.closed_at_ms), 0)::BIGINT AS last_activity_ms
             FROM session_chip_records s
             LEFT JOIN active_tables t ON t.table_id = s.table_id
             WHERE s.club_id = $1 AND s.period_id = $2
             GROUP BY s.table_id, t.table_name, t.status
             ORDER BY last_activity_ms DESC",
        )
        .bind(club_id.0 as i64)
        .bind(pid)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| format!("pg list_cycle_tables: {e}"))?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let tid: i64 = row.try_get("table_id").map_err(|e| format!("{e}"))?;
            let table_name: String = row
                .try_get("table_name")
                .unwrap_or_else(|_| format!("Table #{tid}"));
            let status: String = row
                .try_get("status")
                .unwrap_or_else(|_| "Terminated".to_owned());
            let player_count: i64 = row.try_get("player_count").unwrap_or(0);
            let session_count: i64 = row.try_get("session_count").unwrap_or(0);
            let total_buy_in: i64 = row.try_get("total_buy_in").unwrap_or(0);
            let total_cash_out: i64 = row.try_get("total_cash_out").unwrap_or(0);
            let last_activity_ms: i64 = row.try_get("last_activity_ms").unwrap_or(0);
            out.push(ClubCycleTableEntry {
                table_id: tid as u64,
                table_name,
                status,
                player_count,
                session_count,
                total_buy_in: total_buy_in.max(0) as u64,
                total_cash_out: total_cash_out.max(0) as u64,
                last_activity_ms: last_activity_ms.max(0) as u64,
            });
        }
        Ok(out)
    }
}

impl LedgerExportPort for PgLedgerRepo {
    fn export_club_period_csv_async(
        &self,
        actor: LedgerActor,
        club_id: ClubId,
        period_id: Option<PeriodId>,
    ) -> BoxFuture<'_, Result<String, LedgerError>> {
        Box::pin(async move {
            let ledger = self.load_period_ledger(&actor, club_id, period_id).await?;
            export_club_period_csv(&ledger)
        })
    }

    fn export_club_period_png_async(
        &self,
        actor: LedgerActor,
        club_id: ClubId,
        period_id: Option<PeriodId>,
    ) -> BoxFuture<'_, Result<SummaryCardExport, LedgerError>> {
        Box::pin(async move {
            let ledger = self.load_period_ledger(&actor, club_id, period_id).await?;
            export_club_period_png(&ledger)
        })
    }
}

impl LedgerPort for PgLedgerRepo {
    fn request_chips(
        &self,
        req: ChipRequest,
    ) -> BoxFuture<'_, Result<ChipRequestStatus, LedgerError>> {
        Box::pin(async move {
            if req.amount == 0 {
                return Err(LedgerError::InvalidAmount);
            }
            let mut tx = self
                .pool
                .begin()
                .await
                .map_err(|e| map_ledger_db_err("submit_chip_request begin", e))?;

            if let Some(existing) = sqlx::query(
                "SELECT status, amount, decided_by_user_id, decided_at_ms FROM chip_requests WHERE transfer_id = $1",
            )
            .bind(req.transfer_id.0 as i64)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| map_ledger_db_err("submit_chip_request lookup", e))?
            {
                let status_str: String = existing
                    .try_get("status")
                    .map_err(|e| map_ledger_db_err("submit_chip_request status", e))?;
                let amount = existing
                    .try_get::<i64, _>("amount")
                    .map_err(|e| map_ledger_db_err("submit_chip_request amount", e))?
                    as u64;
                if amount != req.amount {
                    return Err(LedgerError::IdempotencyConflict {
                        transfer_id: req.transfer_id,
                    });
                }
                let decided_by = UserId(
                    existing
                        .try_get::<Option<i64>, _>("decided_by_user_id")
                        .ok()
                        .flatten()
                        .unwrap_or(0) as u64,
                );
                let decided_at = existing
                    .try_get::<Option<i64>, _>("decided_at_ms")
                    .ok()
                    .flatten()
                    .unwrap_or(0) as u64;
                tx.commit().await.ok();
                return Ok(match status_str.as_str() {
                    "AutoApproved" => ChipRequestStatus::AutoApproved {
                        transfer_id: req.transfer_id,
                        approved_chips: amount,
                    },
                    "Approved" => ChipRequestStatus::Approved {
                        transfer_id: req.transfer_id,
                        approved_chips: amount,
                        decided_by,
                        decided_at,
                    },
                    "Rejected" => ChipRequestStatus::Rejected {
                        transfer_id: req.transfer_id,
                        requested_chips: amount,
                        decided_by,
                        decided_at,
                    },
                    _ => ChipRequestStatus::PendingApproval {
                        transfer_id: req.transfer_id,
                        requested_chips: amount,
                    },
                });
            }

            let period_id =
                Self::ensure_active_period(&mut tx, req.club_id, req.requested_at).await?;

            let limit_row = sqlx::query(
                "SELECT limit_scope, auto_approve_limit
                 FROM member_chip_limits
                 WHERE club_id = $1 AND user_id = $2
                 FOR UPDATE",
            )
            .bind(req.club_id.0 as i64)
            .bind(req.user_id.0 as i64)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| map_ledger_db_err("submit_chip_request limit", e))?;

            let auto_approved = if let Some(row) = limit_row {
                let lim_opt: Option<i64> = row
                    .try_get("auto_approve_limit")
                    .map_err(|e| map_ledger_db_err("submit_chip_request limit col", e))?;
                let scope_str: String = row
                    .try_get("limit_scope")
                    .map_err(|e| map_ledger_db_err("submit_chip_request scope col", e))?;
                if let Some(lim) = lim_opt.filter(|&v| v >= 0) {
                    let already_approved: i64 = if scope_str == "PerSession" {
                        sqlx::query_scalar(
                            "SELECT COALESCE(SUM(amount), 0)::BIGINT
                             FROM chip_requests
                             WHERE club_id = $1
                               AND user_id = $2
                               AND period_id = $3
                               AND table_id = $4
                               AND session_id = $5
                               AND status IN ('AutoApproved', 'Approved')",
                        )
                        .bind(req.club_id.0 as i64)
                        .bind(req.user_id.0 as i64)
                        .bind(period_id.0 as i64)
                        .bind(req.table_id.0 as i64)
                        .bind(req.session_id.0 as i64)
                        .fetch_one(&mut *tx)
                        .await
                        .map_err(|e| map_ledger_db_err("submit_chip_request sum session", e))?
                    } else {
                        sqlx::query_scalar(
                            "SELECT COALESCE(SUM(amount), 0)::BIGINT
                             FROM chip_requests
                             WHERE club_id = $1
                               AND user_id = $2
                               AND period_id = $3
                               AND table_id = $4
                               AND status IN ('AutoApproved', 'Approved')",
                        )
                        .bind(req.club_id.0 as i64)
                        .bind(req.user_id.0 as i64)
                        .bind(period_id.0 as i64)
                        .bind(req.table_id.0 as i64)
                        .fetch_one(&mut *tx)
                        .await
                        .map_err(|e| map_ledger_db_err("submit_chip_request sum table", e))?
                    };
                    (already_approved.max(0) as u64)
                        .checked_add(req.amount)
                        .is_some_and(|total| total <= lim as u64)
                } else {
                    false
                }
            } else {
                false
            };
            let status_str = if auto_approved {
                "AutoApproved"
            } else {
                "PendingApproval"
            };

            sqlx::query(
                "INSERT INTO chip_requests
                 (transfer_id, club_id, period_id, table_id, session_id, user_id, amount, status, requested_at_ms, decided_at_ms)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
            )
            .bind(req.transfer_id.0 as i64)
            .bind(req.club_id.0 as i64)
            .bind(period_id.0 as i64)
            .bind(req.table_id.0 as i64)
            .bind(req.session_id.0 as i64)
            .bind(req.user_id.0 as i64)
            .bind(req.amount as i64)
            .bind(status_str)
            .bind(req.requested_at as i64)
            .bind(if auto_approved {
                Some(req.requested_at as i64)
            } else {
                None
            })
            .execute(&mut *tx)
            .await
            .map_err(|e| map_ledger_db_err("submit_chip_request insert", e))?;

            tx.commit()
                .await
                .map_err(|e| map_ledger_db_err("submit_chip_request commit", e))?;

            Ok(if auto_approved {
                ChipRequestStatus::AutoApproved {
                    transfer_id: req.transfer_id,
                    approved_chips: req.amount,
                }
            } else {
                ChipRequestStatus::PendingApproval {
                    transfer_id: req.transfer_id,
                    requested_chips: req.amount,
                }
            })
        })
    }

    fn decide_chip_request(
        &self,
        request_id: TransferId,
        actor_id: UserId,
        approve: bool,
    ) -> BoxFuture<'_, Result<ChipRequestStatus, LedgerError>> {
        Box::pin(async move {
            let new_status = if approve { "Approved" } else { "Rejected" };
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as i64)
                .unwrap_or(0);

            let row = sqlx::query(
                "UPDATE chip_requests
                 SET status = $2, decided_by_user_id = $3, decided_at_ms = $4
                 WHERE transfer_id = $1 AND status = 'PendingApproval'
                 RETURNING amount",
            )
            .bind(request_id.0 as i64)
            .bind(new_status)
            .bind(actor_id.0 as i64)
            .bind(now_ms)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| map_ledger_db_err("decide_chip_request update", e))?;

            let Some(row) = row else {
                return Err(LedgerError::RequestAlreadyDecided {
                    transfer_id: request_id,
                });
            };
            let amount = row
                .try_get::<i64, _>("amount")
                .map_err(|e| map_ledger_db_err("decide_chip_request amount", e))? as u64;

            Ok(if approve {
                ChipRequestStatus::Approved {
                    transfer_id: request_id,
                    approved_chips: amount,
                    decided_by: actor_id,
                    decided_at: now_ms as u64,
                }
            } else {
                ChipRequestStatus::Rejected {
                    transfer_id: request_id,
                    requested_chips: amount,
                    decided_by: actor_id,
                    decided_at: now_ms as u64,
                }
            })
        })
    }

    fn lookup_pending_chip_request(
        &self,
        request_id: TransferId,
    ) -> BoxFuture<'_, Result<Option<ChipRequest>, LedgerError>> {
        Box::pin(async move {
            let row = sqlx::query(
                "SELECT transfer_id, club_id, table_id, session_id, user_id, amount, requested_at_ms
                 FROM chip_requests
                 WHERE transfer_id = $1 AND status = 'PendingApproval'",
            )
            .bind(request_id.0 as i64)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| map_ledger_db_err("lookup_pending_chip_request", e))?;
            let Some(row) = row else {
                return Ok(None);
            };
            Ok(Some(ChipRequest {
                transfer_id: TransferId(row.try_get::<i64, _>("transfer_id").map_err(|e| {
                    map_ledger_db_err("lookup_pending_chip_request transfer_id", e)
                })? as u64),
                club_id: ClubId(row.try_get::<i64, _>("club_id").map_err(|e| {
                    map_ledger_db_err("lookup_pending_chip_request club_id", e)
                })? as u64),
                table_id: TableId(row.try_get::<i64, _>("table_id").map_err(|e| {
                    map_ledger_db_err("lookup_pending_chip_request table_id", e)
                })? as u64),
                session_id: SessionId(row.try_get::<i64, _>("session_id").map_err(|e| {
                    map_ledger_db_err("lookup_pending_chip_request session_id", e)
                })? as u64),
                user_id: UserId(row.try_get::<i64, _>("user_id").map_err(|e| {
                    map_ledger_db_err("lookup_pending_chip_request user_id", e)
                })? as u64),
                amount: row.try_get::<i64, _>("amount").map_err(|e| {
                    map_ledger_db_err("lookup_pending_chip_request amount", e)
                })? as u64,
                requested_at: row.try_get::<i64, _>("requested_at_ms").map_err(|e| {
                    map_ledger_db_err("lookup_pending_chip_request requested_at_ms", e)
                })? as u64,
            }))
        })
    }

    fn record_stack_adjustment(
        &self,
        adj: StackAdjustment,
    ) -> BoxFuture<'_, Result<TransferId, LedgerError>> {
        Box::pin(async move {
            if adj.delta_chips == 0 {
                return Err(LedgerError::InvalidAmount);
            }
            if adj.reason.trim().is_empty() {
                return Err(LedgerError::EmptyReason);
            }
            let mut tx = self
                .pool
                .begin()
                .await
                .map_err(|e| map_ledger_db_err("record_stack_adjustment begin", e))?;
            let period_id =
                Self::ensure_active_period(&mut tx, adj.club_id, adj.adjusted_at).await?;
            let notice = format!(
                "Table {} | User {} virtual stack adjusted by {} ({})",
                adj.table_id,
                adj.target_user_id,
                format_signed_chips_plain(adj.delta_chips),
                adj.reason.trim()
            );
            sqlx::query(
                "INSERT INTO stack_adjustments
                 (transfer_id, club_id, period_id, table_id, session_id, target_user_id, actor_user_id, delta_chips, reason, public_notice, adjusted_at_ms)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
                 ON CONFLICT (transfer_id) DO NOTHING",
            )
            .bind(adj.transfer_id.0 as i64)
            .bind(adj.club_id.0 as i64)
            .bind(period_id.0 as i64)
            .bind(adj.table_id.0 as i64)
            .bind(adj.session_id.0 as i64)
            .bind(adj.target_user_id.0 as i64)
            .bind(adj.actor_user_id.0 as i64)
            .bind(adj.delta_chips)
            .bind(adj.reason)
            .bind(notice)
            .bind(adj.adjusted_at as i64)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_ledger_db_err("record_stack_adjustment insert", e))?;

            tx.commit()
                .await
                .map_err(|e| map_ledger_db_err("record_stack_adjustment commit", e))?;
            Ok(adj.transfer_id)
        })
    }

    fn close_player_session(
        &self,
        summary: PlayerSessionClose,
    ) -> BoxFuture<'_, Result<(), LedgerError>> {
        Box::pin(async move {
            let mut tx = self
                .pool
                .begin()
                .await
                .map_err(|e| map_ledger_db_err("close_player_session begin", e))?;
            let period_id =
                Self::ensure_active_period(&mut tx, summary.club_id, summary.closed_at).await?;
            let chips_in = summary.chips_in.unwrap_or(0);
            let net_delta = i64::try_from(i128::from(summary.chips_out) - i128::from(chips_in))
                .unwrap_or(if summary.chips_out >= chips_in {
                    i64::MAX
                } else {
                    i64::MIN
                });

            sqlx::query(
                "INSERT INTO session_chip_records
                 (transfer_id, club_id, period_id, table_id, session_id, user_id, chips_in, chips_out, net_delta, hands_played, closed_at_ms)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
                 ON CONFLICT (table_id, session_id, user_id) DO NOTHING",
            )
            .bind(summary.transfer_id.0 as i64)
            .bind(summary.club_id.0 as i64)
            .bind(period_id.0 as i64)
            .bind(summary.table_id.0 as i64)
            .bind(summary.session_id.0 as i64)
            .bind(summary.user_id.0 as i64)
            .bind(chips_in as i64)
            .bind(summary.chips_out as i64)
            .bind(net_delta)
            .bind(summary.hands_played as i32)
            .bind(summary.closed_at as i64)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_ledger_db_err("close_player_session insert", e))?;

            tx.commit()
                .await
                .map_err(|e| map_ledger_db_err("close_player_session commit", e))?;
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::LeaderboardWindow;

    #[test]
    fn leaderboard_window_parsing_and_bounds() {
        assert_eq!(
            LeaderboardWindow::from_query(None),
            Some(LeaderboardWindow::Week)
        );
        assert_eq!(
            LeaderboardWindow::from_query(Some("24h")),
            Some(LeaderboardWindow::Day)
        );
        assert_eq!(
            LeaderboardWindow::from_query(Some("7D")),
            Some(LeaderboardWindow::Week)
        );
        assert_eq!(
            LeaderboardWindow::from_query(Some("30d")),
            Some(LeaderboardWindow::Month)
        );
        assert_eq!(
            LeaderboardWindow::from_query(Some("cycle")),
            Some(LeaderboardWindow::Cycle)
        );
        assert_eq!(
            LeaderboardWindow::from_query(Some("all_time")),
            Some(LeaderboardWindow::AllTime)
        );
        assert_eq!(LeaderboardWindow::from_query(Some("invalid")), None);

        let now = 10_000_000_000u64;
        assert_eq!(
            LeaderboardWindow::Day.bounds_ms(now),
            (Some(now - 86_400_000), now)
        );
        assert_eq!(
            LeaderboardWindow::Week.bounds_ms(now),
            (Some(now - 7 * 86_400_000), now)
        );
        assert_eq!(
            LeaderboardWindow::Month.bounds_ms(now),
            (Some(now - 30 * 86_400_000), now)
        );
        assert_eq!(LeaderboardWindow::Cycle.bounds_ms(now), (None, now));
        assert_eq!(LeaderboardWindow::AllTime.bounds_ms(now), (None, now));
    }
}
