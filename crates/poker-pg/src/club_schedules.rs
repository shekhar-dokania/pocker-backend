//! PostgreSQL persistence for club game schedules and player RSVPs.

use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Row};

/// Raw persisted row from `club_game_schedules`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClubGameScheduleRow {
    /// Server-assigned schedule ID.
    pub id: i64,
    /// Owning club ID.
    pub club_id: i64,
    /// User ID of the manager/owner who scheduled the game.
    pub created_by: i64,
    /// Display title of the scheduled game.
    pub title: String,
    /// Poker variant (`"NLH"`, `"PLO4"`, `"PLO5"`, or `"ROE"`).
    pub variant: String,
    /// Play Chips small blind.
    pub small_blind: i64,
    /// Play Chips big blind.
    pub big_blind: i64,
    /// Maximum seats at the table (`2..=9`).
    pub max_seats: i32,
    /// Scheduled start timestamp in epoch milliseconds.
    pub scheduled_start_ms: i64,
    /// Recurrence mode (`"once"` or `"weekly"`).
    pub recurrence: String,
    /// IANA timezone identifier (e.g. `"America/Los_Angeles"`, `"UTC"`).
    pub timezone: String,
    /// Start timestamp for which a 15-minute reminder has already been sent, if any.
    pub reminder_sent_for_ms: Option<i64>,
    /// Cancellation timestamp in epoch milliseconds, if cancelled.
    pub cancelled_at_ms: Option<i64>,
    /// Creation timestamp in epoch milliseconds.
    pub created_at_ms: i64,
    /// Shareable 8-character uppercase invite code for `/game/{invite_code}`.
    pub invite_code: String,
    /// Linked live `active_tables.table_id` if a table was launched from this schedule.
    pub launched_table_id: Option<i64>,
    /// Epoch milliseconds when the linked table was launched, if any.
    pub launched_at_ms: Option<i64>,
}

/// API projection of a scheduled club game enriched with RSVP counts and viewer metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClubGameScheduleView {
    /// Server-assigned schedule ID.
    pub id: i64,
    /// Owning club ID.
    pub club_id: i64,
    /// Display title of the scheduled game.
    pub title: String,
    /// Poker variant (`"NLH"`, `"PLO4"`, `"PLO5"`, or `"ROE"`).
    pub variant: String,
    /// Play Chips small blind.
    pub small_blind: i64,
    /// Play Chips big blind.
    pub big_blind: i64,
    /// Maximum seats at the table (`2..=9`).
    pub max_seats: i32,
    /// Scheduled start timestamp in epoch milliseconds.
    pub scheduled_start_ms: i64,
    /// Recurrence mode (`"once"` or `"weekly"`).
    pub recurrence: String,
    /// IANA timezone identifier (e.g. `"America/Los_Angeles"`, `"UTC"`).
    #[serde(default = "default_utc_tz")]
    pub timezone: String,
    /// Count of members who RSVP'd `"in"`.
    pub in_count: i64,
    /// Count of members who RSVP'd `"maybe"`.
    pub maybe_count: i64,
    /// Count of members who RSVP'd `"out"`.
    pub out_count: i64,
    /// Viewer's own RSVP status (`"in"`, `"maybe"`, `"out"`, or `null`).
    pub viewer_rsvp: Option<String>,
    /// Whether the viewer can manage (cancel) this schedule.
    pub can_manage: bool,
    /// Shareable 8-character uppercase invite code for `/game/{invite_code}`.
    pub invite_code: String,
    /// Currently live `table_id` launched from this schedule, if active.
    #[serde(default)]
    pub launched_table_id: Option<i64>,
}

/// Parameters for inserting a new club game schedule.
#[derive(Debug, Clone)]
pub struct CreateClubScheduleParams {
    /// Owning club ID.
    pub club_id: i64,
    /// User ID of the owner/manager creating the schedule.
    pub created_by: i64,
    /// Trimmed game title (`2..=80` chars).
    pub title: String,
    /// Poker variant (`"NLH"`, `"PLO4"`, `"PLO5"`, or `"ROE"`).
    pub variant: String,
    /// Play Chips small blind.
    pub small_blind: i64,
    /// Play Chips big blind.
    pub big_blind: i64,
    /// Maximum seats (`2..=9`).
    pub max_seats: i32,
    /// Scheduled start timestamp in epoch milliseconds.
    pub scheduled_start_ms: i64,
    /// Recurrence mode (`"once"` or `"weekly"`).
    pub recurrence: String,
    /// IANA timezone identifier (e.g. `"America/Los_Angeles"`, `"UTC"`).
    pub timezone: String,
    /// Creation timestamp in epoch milliseconds.
    pub created_at_ms: i64,
    /// Shareable 8-character uppercase invite code for `/game/{invite_code}`.
    pub invite_code: String,
}

/// Parameters for updating an existing active club game schedule.
#[derive(Debug, Clone)]
pub struct UpdateClubScheduleParams {
    /// Schedule ID to update.
    pub schedule_id: i64,
    /// Owning club ID (tenant guard).
    pub club_id: i64,
    /// Trimmed game title (`2..=80` chars).
    pub title: String,
    /// Poker variant (`"NLH"`, `"PLO4"`, `"PLO5"`, or `"ROE"`).
    pub variant: String,
    /// Play Chips small blind.
    pub small_blind: i64,
    /// Play Chips big blind.
    pub big_blind: i64,
    /// Maximum seats (`2..=9`).
    pub max_seats: i32,
    /// Scheduled start timestamp in epoch milliseconds.
    pub scheduled_start_ms: i64,
    /// Recurrence mode (`"once"` or `"weekly"`).
    pub recurrence: String,
    /// Canonical IANA timezone identifier.
    pub timezone: String,
}

/// Outcome of updating an active schedule, including previous time fields for change detection.
#[derive(Debug, Clone)]
pub struct UpdatedScheduleResult {
    /// Updated schedule projection enriched with existing RSVP counts.
    pub view: ClubGameScheduleView,
    /// Previous `scheduled_start_ms` prior to this update.
    pub previous_start_ms: i64,
    /// Previous canonical IANA timezone prior to this update.
    pub previous_timezone: String,
}

fn default_utc_tz() -> String {
    "UTC".to_owned()
}

/// Format a UTC offset (in seconds) as `"UTC"`, `"UTC+7"`, `"UTC-8"`, or `"UTC+5:30"`.
#[must_use]
pub fn format_utc_offset_label(offset_secs: i64) -> String {
    if offset_secs == 0 {
        return "UTC".to_owned();
    }
    let sign = if offset_secs >= 0 { '+' } else { '-' };
    let abs = offset_secs.unsigned_abs();
    let hours = abs / 3600;
    let mins = (abs % 3600) / 60;
    if mins == 0 {
        format!("UTC{sign}{hours}")
    } else {
        format!("UTC{sign}{hours}:{mins:02}")
    }
}

/// Map common IANA timezone + exact DST offset at an instant to a friendly short abbreviation.
/// Falls back to [`format_utc_offset_label`] so future DST transitions are always accurate.
#[must_use]
pub fn short_tz_label_for_offset(tz: &str, offset_secs: i64) -> String {
    let abbrev = match (tz, offset_secs) {
        ("America/Los_Angeles" | "US/Pacific", -28_800) => Some("PST"),
        ("America/Los_Angeles" | "US/Pacific", -25_200) => Some("PDT"),
        ("America/Denver" | "US/Mountain", -25_200) => Some("MST"),
        ("America/Denver" | "US/Mountain", -21_600) => Some("MDT"),
        ("America/Phoenix", -25_200) => Some("MST"),
        ("America/Chicago" | "US/Central", -21_600) => Some("CST"),
        ("America/Chicago" | "US/Central", -18_000) => Some("CDT"),
        ("America/New_York" | "US/Eastern", -18_000) => Some("EST"),
        ("America/New_York" | "US/Eastern", -14_400) => Some("EDT"),
        ("Europe/London", 0) => Some("GMT"),
        ("Europe/London", 3_600) => Some("BST"),
        ("Europe/Berlin" | "Europe/Paris" | "Europe/Amsterdam" | "Europe/Madrid", 3_600) => {
            Some("CET")
        }
        ("Europe/Berlin" | "Europe/Paris" | "Europe/Amsterdam" | "Europe/Madrid", 7_200) => {
            Some("CEST")
        }
        ("Asia/Kolkata" | "Asia/Calcutta", 19_800) => Some("IST"),
        ("Asia/Bangkok", 25_200) => Some("ICT"),
        ("Asia/Singapore", 28_800) => Some("SGT"),
        ("Asia/Tokyo", 32_400) => Some("JST"),
        ("Australia/Sydney", 36_000) => Some("AEST"),
        ("Australia/Sydney", 39_600) => Some("AEDT"),
        ("UTC" | "Etc/UTC", 0) => Some("UTC"),
        _ => None,
    };
    abbrev
        .map(str::to_owned)
        .unwrap_or_else(|| format_utc_offset_label(offset_secs))
}

/// Validate `raw_tz` against PostgreSQL's built-in `pg_timezone_names` and return the canonical IANA name.
pub async fn validate_iana_timezone(pool: &PgPool, raw_tz: &str) -> Result<String, String> {
    let trimmed = raw_tz.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err("timezone must be a valid IANA identifier".to_owned());
    }
    let found: Option<String> =
        sqlx::query_scalar("SELECT name FROM pg_timezone_names WHERE lower(name) = lower($1) LIMIT 1")
            .bind(trimmed)
            .fetch_optional(pool)
            .await
            .map_err(|e| e.to_string())?;
    found.ok_or_else(|| format!("unknown timezone '{trimmed}'"))
}

/// Format `epoch_ms` in `tz` using PostgreSQL's tzdata (accurate for future DST transitions).
pub async fn format_timestamp_in_tz(pool: &PgPool, epoch_ms: i64, tz: &str) -> Option<String> {
    let row: Option<(String, i64)> = sqlx::query_as(
        r#"
        SELECT
            to_char(ts AT TIME ZONE $2, 'Dy, Mon FMDD · FMHH12:MI AM'),
            EXTRACT(EPOCH FROM ((ts AT TIME ZONE $2) - (ts AT TIME ZONE 'UTC')))::bigint
        FROM (SELECT to_timestamp($1::double precision / 1000.0) AS ts) q
        "#,
    )
    .bind(epoch_ms)
    .bind(tz)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();
    row.map(|(local_str, offset_secs)| {
        let abbrev = short_tz_label_for_offset(tz, offset_secs);
        format!("{local_str} {abbrev}")
    })
}

/// PostgreSQL repository for `club_game_schedules` and `club_game_rsvps`.
#[derive(Clone, Debug)]
pub struct PgClubScheduleRepo {
    pool: PgPool,
}

impl PgClubScheduleRepo {
    /// Construct a new repository backed by `pool`.
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Expose the underlying [`PgPool`] for shared timezone validation/formatting helpers.
    #[must_use]
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Create a new schedule if the club has fewer than `max_active_per_club` active schedules.
    ///
    /// Locks the parent `clubs` row `FOR UPDATE` inside a transaction so concurrent creates
    /// cannot race past the per-club cap. Returns `Ok(None)` if the cap has been reached.
    pub async fn create_schedule(
        &self,
        params: &CreateClubScheduleParams,
        max_active_per_club: i64,
    ) -> Result<Option<ClubGameScheduleRow>, String> {
        let mut tx = self.pool.begin().await.map_err(|e| e.to_string())?;

        // Lock club row to serialize schedule cap enforcement.
        let locked: Option<i64> = sqlx::query_scalar("SELECT club_id FROM clubs WHERE club_id = $1 FOR UPDATE")
            .bind(params.club_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| e.to_string())?;
        if locked.is_none() {
            return Err("club not found".to_owned());
        }

        let expiry_cutoff_ms = params.created_at_ms.saturating_sub(2 * 3_600 * 1_000);
        let active_count: i64 = sqlx::query_scalar(
            r#"
            SELECT COUNT(*)
            FROM club_game_schedules s
            LEFT JOIN active_tables t ON t.table_id = s.launched_table_id
            WHERE s.club_id = $1
              AND s.cancelled_at_ms IS NULL
              AND NOT (s.recurrence = 'once' AND s.launched_table_id IS NULL AND s.scheduled_start_ms < $2)
              AND NOT (s.recurrence = 'once' AND s.launched_table_id IS NOT NULL AND (t.table_id IS NULL OR t.status <> 'Active' OR t.terminated_at_ms IS NOT NULL))
            "#,
        )
        .bind(params.club_id)
        .bind(expiry_cutoff_ms)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;

        if active_count >= max_active_per_club {
            return Ok(None);
        }

        let row = sqlx::query(
            r#"
            INSERT INTO club_game_schedules (
                club_id, created_by, title, variant, small_blind, big_blind,
                max_seats, scheduled_start_ms, recurrence, timezone, created_at_ms, invite_code
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
            RETURNING id, club_id, created_by, title, variant, small_blind, big_blind,
                      max_seats, scheduled_start_ms, recurrence, timezone, reminder_sent_for_ms,
                      cancelled_at_ms, created_at_ms, invite_code, launched_table_id, launched_at_ms
            "#,
        )
        .bind(params.club_id)
        .bind(params.created_by)
        .bind(&params.title)
        .bind(&params.variant)
        .bind(params.small_blind)
        .bind(params.big_blind)
        .bind(params.max_seats)
        .bind(params.scheduled_start_ms)
        .bind(&params.recurrence)
        .bind(&params.timezone)
        .bind(params.created_at_ms)
        .bind(&params.invite_code)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;

        tx.commit().await.map_err(|e| e.to_string())?;
        Ok(Some(row_to_schedule(&row)))
    }

    /// Update an existing active schedule belonging to `club_id`.
    ///
    /// Preserves `invite_code` and existing RSVPs, and resets `reminder_sent_for_ms` when
    /// `scheduled_start_ms` changes. Returns `Ok(None)` if missing, cancelled, or in another club.
    pub async fn update_schedule(
        &self,
        params: &UpdateClubScheduleParams,
        viewer_user_id: i64,
        can_manage: bool,
    ) -> Result<Option<UpdatedScheduleResult>, String> {
        let mut tx = self.pool.begin().await.map_err(|e| e.to_string())?;

        let prev: Option<(i64, String)> = sqlx::query_as(
            "SELECT scheduled_start_ms, timezone FROM club_game_schedules WHERE id = $1 AND club_id = $2 AND cancelled_at_ms IS NULL FOR UPDATE",
        )
        .bind(params.schedule_id)
        .bind(params.club_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;

        let Some((previous_start_ms, previous_timezone)) = prev else {
            return Ok(None);
        };

        sqlx::query(
            r#"
            UPDATE club_game_schedules
            SET title = $3,
                variant = $4,
                small_blind = $5,
                big_blind = $6,
                max_seats = $7,
                scheduled_start_ms = $8,
                recurrence = $9,
                timezone = $10,
                reminder_sent_for_ms = CASE WHEN scheduled_start_ms <> $8 THEN NULL ELSE reminder_sent_for_ms END
            WHERE id = $1 AND club_id = $2 AND cancelled_at_ms IS NULL
            "#,
        )
        .bind(params.schedule_id)
        .bind(params.club_id)
        .bind(&params.title)
        .bind(&params.variant)
        .bind(params.small_blind)
        .bind(params.big_blind)
        .bind(params.max_seats)
        .bind(params.scheduled_start_ms)
        .bind(&params.recurrence)
        .bind(&params.timezone)
        .execute(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;

        let view_row = sqlx::query(
            r#"
            SELECT
                s.id,
                s.club_id,
                s.title,
                s.variant,
                s.small_blind,
                s.big_blind,
                s.max_seats,
                s.scheduled_start_ms,
                s.recurrence,
                s.timezone,
                s.invite_code,
                CASE
                    WHEN s.launched_table_id IS NOT NULL
                     AND t.table_id IS NOT NULL
                     AND t.status = 'Active'
                     AND t.terminated_at_ms IS NULL
                    THEN s.launched_table_id
                    ELSE NULL
                END AS launched_table_id,
                COALESCE(SUM(CASE WHEN r.status = 'in' THEN 1 ELSE 0 END), 0)::BIGINT AS in_count,
                COALESCE(SUM(CASE WHEN r.status = 'maybe' THEN 1 ELSE 0 END), 0)::BIGINT AS maybe_count,
                COALESCE(SUM(CASE WHEN r.status = 'out' THEN 1 ELSE 0 END), 0)::BIGINT AS out_count,
                MAX(CASE WHEN r.user_id = $3 THEN r.status ELSE NULL END) AS viewer_rsvp
            FROM club_game_schedules s
            LEFT JOIN active_tables t ON t.table_id = s.launched_table_id
            LEFT JOIN club_game_rsvps r ON r.schedule_id = s.id
            WHERE s.id = $1 AND s.club_id = $2 AND s.cancelled_at_ms IS NULL
            GROUP BY s.id, t.table_id, t.status, t.terminated_at_ms
            "#,
        )
        .bind(params.schedule_id)
        .bind(params.club_id)
        .bind(viewer_user_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;

        tx.commit().await.map_err(|e| e.to_string())?;
        Ok(Some(UpdatedScheduleResult {
            view: row_to_view(&view_row, can_manage),
            previous_start_ms,
            previous_timezone,
        }))
    }

    /// List all active (non-cancelled, non-expired) schedules for `club_id`, ordered by `scheduled_start_ms`.
    pub async fn list_active_for_club(
        &self,
        club_id: i64,
        viewer_user_id: i64,
        can_manage: bool,
        now_ms: i64,
        expiry_grace_ms: i64,
    ) -> Result<Vec<ClubGameScheduleView>, String> {
        let expiry_cutoff_ms = now_ms.saturating_sub(expiry_grace_ms);
        let rows = sqlx::query(
            r#"
            SELECT
                s.id,
                s.club_id,
                s.title,
                s.variant,
                s.small_blind,
                s.big_blind,
                s.max_seats,
                s.scheduled_start_ms,
                s.recurrence,
                s.timezone,
                s.invite_code,
                CASE
                    WHEN s.launched_table_id IS NOT NULL
                     AND t.table_id IS NOT NULL
                     AND t.status = 'Active'
                     AND t.terminated_at_ms IS NULL
                    THEN s.launched_table_id
                    ELSE NULL
                END AS launched_table_id,
                COALESCE(SUM(CASE WHEN r.status = 'in' THEN 1 ELSE 0 END), 0)::BIGINT AS in_count,
                COALESCE(SUM(CASE WHEN r.status = 'maybe' THEN 1 ELSE 0 END), 0)::BIGINT AS maybe_count,
                COALESCE(SUM(CASE WHEN r.status = 'out' THEN 1 ELSE 0 END), 0)::BIGINT AS out_count,
                MAX(CASE WHEN r.user_id = $2 THEN r.status ELSE NULL END) AS viewer_rsvp
            FROM club_game_schedules s
            LEFT JOIN active_tables t ON t.table_id = s.launched_table_id
            LEFT JOIN club_game_rsvps r ON r.schedule_id = s.id
            WHERE s.club_id = $1
              AND s.cancelled_at_ms IS NULL
              AND NOT (s.recurrence = 'once' AND s.launched_table_id IS NULL AND s.scheduled_start_ms < $3)
              AND NOT (s.recurrence = 'once' AND s.launched_table_id IS NOT NULL AND (t.table_id IS NULL OR t.status <> 'Active' OR t.terminated_at_ms IS NOT NULL))
            GROUP BY s.id, t.table_id, t.status, t.terminated_at_ms
            ORDER BY s.scheduled_start_ms ASC, s.id ASC
            "#,
        )
        .bind(club_id)
        .bind(viewer_user_id)
        .bind(expiry_cutoff_ms)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| e.to_string())?;

        Ok(rows
            .iter()
            .map(|r| row_to_view(r, can_manage))
            .collect())
    }

    /// Fetch a single active schedule view enforcing `club_id` tenant ownership.
    pub async fn get_active_view(
        &self,
        schedule_id: i64,
        club_id: i64,
        viewer_user_id: i64,
        can_manage: bool,
    ) -> Result<Option<ClubGameScheduleView>, String> {
        let row = sqlx::query(
            r#"
            SELECT
                s.id,
                s.club_id,
                s.title,
                s.variant,
                s.small_blind,
                s.big_blind,
                s.max_seats,
                s.scheduled_start_ms,
                s.recurrence,
                s.timezone,
                s.invite_code,
                CASE
                    WHEN s.launched_table_id IS NOT NULL
                     AND t.table_id IS NOT NULL
                     AND t.status = 'Active'
                     AND t.terminated_at_ms IS NULL
                    THEN s.launched_table_id
                    ELSE NULL
                END AS launched_table_id,
                COALESCE(SUM(CASE WHEN r.status = 'in' THEN 1 ELSE 0 END), 0)::BIGINT AS in_count,
                COALESCE(SUM(CASE WHEN r.status = 'maybe' THEN 1 ELSE 0 END), 0)::BIGINT AS maybe_count,
                COALESCE(SUM(CASE WHEN r.status = 'out' THEN 1 ELSE 0 END), 0)::BIGINT AS out_count,
                MAX(CASE WHEN r.user_id = $3 THEN r.status ELSE NULL END) AS viewer_rsvp
            FROM club_game_schedules s
            LEFT JOIN active_tables t ON t.table_id = s.launched_table_id
            LEFT JOIN club_game_rsvps r ON r.schedule_id = s.id
            WHERE s.id = $1 AND s.club_id = $2 AND s.cancelled_at_ms IS NULL
            GROUP BY s.id, t.table_id, t.status, t.terminated_at_ms
            "#,
        )
        .bind(schedule_id)
        .bind(club_id)
        .bind(viewer_user_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| e.to_string())?;

        Ok(row.as_ref().map(|r| row_to_view(r, can_manage)))
    }

    /// Fetch an active (non-expired) schedule view by its uppercase `invite_code`.
    pub async fn get_active_by_invite_code(
        &self,
        invite_code: &str,
        viewer_user_id: i64,
        can_manage: bool,
        now_ms: i64,
        expiry_grace_ms: i64,
    ) -> Result<Option<ClubGameScheduleView>, String> {
        let code = invite_code.trim().to_ascii_uppercase();
        let expiry_cutoff_ms = now_ms.saturating_sub(expiry_grace_ms);
        let row = sqlx::query(
            r#"
            SELECT
                s.id,
                s.club_id,
                s.title,
                s.variant,
                s.small_blind,
                s.big_blind,
                s.max_seats,
                s.scheduled_start_ms,
                s.recurrence,
                s.timezone,
                s.invite_code,
                CASE
                    WHEN s.launched_table_id IS NOT NULL
                     AND t.table_id IS NOT NULL
                     AND t.status = 'Active'
                     AND t.terminated_at_ms IS NULL
                    THEN s.launched_table_id
                    ELSE NULL
                END AS launched_table_id,
                COALESCE(SUM(CASE WHEN r.status = 'in' THEN 1 ELSE 0 END), 0)::BIGINT AS in_count,
                COALESCE(SUM(CASE WHEN r.status = 'maybe' THEN 1 ELSE 0 END), 0)::BIGINT AS maybe_count,
                COALESCE(SUM(CASE WHEN r.status = 'out' THEN 1 ELSE 0 END), 0)::BIGINT AS out_count,
                MAX(CASE WHEN r.user_id = $2 THEN r.status ELSE NULL END) AS viewer_rsvp
            FROM club_game_schedules s
            LEFT JOIN active_tables t ON t.table_id = s.launched_table_id
            LEFT JOIN club_game_rsvps r ON r.schedule_id = s.id
            WHERE upper(s.invite_code) = $1
              AND s.cancelled_at_ms IS NULL
              AND NOT (s.recurrence = 'once' AND s.launched_table_id IS NULL AND s.scheduled_start_ms < $3)
              AND NOT (s.recurrence = 'once' AND s.launched_table_id IS NOT NULL AND (t.table_id IS NULL OR t.status <> 'Active' OR t.terminated_at_ms IS NOT NULL))
            GROUP BY s.id, t.table_id, t.status, t.terminated_at_ms
            "#,
        )
        .bind(&code)
        .bind(viewer_user_id)
        .bind(expiry_cutoff_ms)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| e.to_string())?;

        Ok(row.as_ref().map(|r| row_to_view(r, can_manage)))
    }

    /// Upsert a member's RSVP for an active schedule belonging to `club_id`.
    ///
    /// Returns `Ok(None)` if the schedule does not exist, is cancelled, or belongs to a different club.
    pub async fn upsert_rsvp(
        &self,
        schedule_id: i64,
        club_id: i64,
        user_id: i64,
        status: &str,
        updated_at_ms: i64,
        can_manage: bool,
    ) -> Result<Option<ClubGameScheduleView>, String> {
        let mut tx = self.pool.begin().await.map_err(|e| e.to_string())?;

        let exists: Option<i64> = sqlx::query_scalar(
            "SELECT id FROM club_game_schedules WHERE id = $1 AND club_id = $2 AND cancelled_at_ms IS NULL FOR UPDATE",
        )
        .bind(schedule_id)
        .bind(club_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;

        if exists.is_none() {
            return Ok(None);
        }

        sqlx::query(
            r#"
            INSERT INTO club_game_rsvps (schedule_id, user_id, status, updated_at_ms)
            VALUES ($1, $2, $3, $4)
            ON CONFLICT (schedule_id, user_id)
            DO UPDATE SET status = EXCLUDED.status, updated_at_ms = EXCLUDED.updated_at_ms
            "#,
        )
        .bind(schedule_id)
        .bind(user_id)
        .bind(status)
        .bind(updated_at_ms)
        .execute(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;

        tx.commit().await.map_err(|e| e.to_string())?;
        self.get_active_view(schedule_id, club_id, user_id, can_manage)
            .await
    }

    /// Soft-cancel an active schedule belonging to `club_id`.
    ///
    /// Returns `Ok(false)` if the schedule does not exist, is already cancelled, or belongs to another club.
    pub async fn cancel_schedule(
        &self,
        schedule_id: i64,
        club_id: i64,
        now_ms: i64,
    ) -> Result<bool, String> {
        let result = sqlx::query(
            r#"
            UPDATE club_game_schedules
            SET cancelled_at_ms = $3
            WHERE id = $1 AND club_id = $2 AND cancelled_at_ms IS NULL
            "#,
        )
        .bind(schedule_id)
        .bind(club_id)
        .bind(now_ms)
        .execute(&self.pool)
        .await
        .map_err(|e| e.to_string())?;

        Ok(result.rows_affected() > 0)
    }

    /// Fetch active schedules whose start falls inside `[now_ms, now_ms + window_ms]`
    /// and for which a reminder has not yet been sent for the current `scheduled_start_ms`.
    pub async fn list_due_reminders(
        &self,
        now_ms: i64,
        window_ms: i64,
    ) -> Result<Vec<ClubGameScheduleRow>, String> {
        let upper = now_ms.saturating_add(window_ms);
        let rows = sqlx::query(
            r#"
            SELECT id, club_id, created_by, title, variant, small_blind, big_blind,
                   max_seats, scheduled_start_ms, recurrence, timezone, reminder_sent_for_ms,
                   cancelled_at_ms, created_at_ms, invite_code, launched_table_id, launched_at_ms
            FROM club_game_schedules
            WHERE cancelled_at_ms IS NULL
              AND launched_table_id IS NULL
              AND scheduled_start_ms BETWEEN $1 AND $2
              AND reminder_sent_for_ms IS DISTINCT FROM scheduled_start_ms
            ORDER BY scheduled_start_ms ASC, id ASC
            LIMIT 200
            "#,
        )
        .bind(now_ms)
        .bind(upper)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| e.to_string())?;

        Ok(rows.iter().map(row_to_schedule).collect())
    }

    /// List user IDs who RSVP'd `"in"` or `"maybe"` for `schedule_id`.
    pub async fn list_reminder_recipient_ids(&self, schedule_id: i64) -> Result<Vec<u64>, String> {
        let rows = sqlx::query(
            r#"
            SELECT user_id
            FROM club_game_rsvps
            WHERE schedule_id = $1 AND status IN ('in', 'maybe')
            "#,
        )
        .bind(schedule_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| e.to_string())?;

        Ok(rows
            .iter()
            .filter_map(|r| {
                let uid: i64 = r.get("user_id");
                u64::try_from(uid).ok()
            })
            .collect())
    }

    /// Atomically claim and mark the reminder sent for `(schedule_id, scheduled_start_ms)`.
    ///
    /// Returns `Ok(true)` if this caller marked it, or `Ok(false)` if already sent or changed.
    pub async fn mark_reminder_sent(
        &self,
        schedule_id: i64,
        scheduled_start_ms: i64,
    ) -> Result<bool, String> {
        let res = sqlx::query(
            r#"
            UPDATE club_game_schedules
            SET reminder_sent_for_ms = $2
            WHERE id = $1
              AND scheduled_start_ms = $2
              AND cancelled_at_ms IS NULL
              AND reminder_sent_for_ms IS DISTINCT FROM $2
            "#,
        )
        .bind(schedule_id)
        .bind(scheduled_start_ms)
        .execute(&self.pool)
        .await
        .map_err(|e| e.to_string())?;

        Ok(res.rows_affected() > 0)
    }

    /// Link a launched live table to an active schedule enforcing `club_id` tenant ownership.
    ///
    /// Returns `Ok(true)` if linked, or `Ok(false)` if missing, cancelled, cross-club, or already
    /// linked to a different active table.
    pub async fn mark_table_launched(
        &self,
        schedule_id: i64,
        club_id: i64,
        table_id: i64,
        now_ms: i64,
    ) -> Result<bool, String> {
        let res = sqlx::query(
            r#"
            UPDATE club_game_schedules s
            SET launched_table_id = $3,
                launched_at_ms = $4
            WHERE s.id = $1
              AND s.club_id = $2
              AND s.cancelled_at_ms IS NULL
              AND (
                  s.launched_table_id IS NULL
                  OR NOT EXISTS (
                      SELECT 1
                      FROM active_tables t
                      WHERE t.table_id = s.launched_table_id
                        AND t.status = 'Active'
                        AND t.terminated_at_ms IS NULL
                  )
              )
            "#,
        )
        .bind(schedule_id)
        .bind(club_id)
        .bind(table_id)
        .bind(now_ms)
        .execute(&self.pool)
        .await
        .map_err(|e| e.to_string())?;
        Ok(res.rows_affected() > 0)
    }

    /// Archive unlaunched one-time (`once`) schedules past `now_ms - grace_ms`.
    pub async fn expire_past_once_schedules(
        &self,
        now_ms: i64,
        grace_ms: i64,
    ) -> Result<u64, String> {
        let cutoff = now_ms.saturating_sub(grace_ms);
        let res = sqlx::query(
            r#"
            UPDATE club_game_schedules
            SET cancelled_at_ms = $1
            WHERE cancelled_at_ms IS NULL
              AND recurrence = 'once'
              AND launched_table_id IS NULL
              AND scheduled_start_ms < $2
            "#,
        )
        .bind(now_ms)
        .bind(cutoff)
        .execute(&self.pool)
        .await
        .map_err(|e| e.to_string())?;
        Ok(res.rows_affected())
    }

    /// Complete any active schedules linked to terminated `table_id`:
    /// archives `"once"` schedules and rolls `"weekly"` schedules forward DST-safely.
    pub async fn complete_for_terminated_table(
        &self,
        table_id: i64,
        now_ms: i64,
        week_ms: i64,
    ) -> Result<u64, String> {
        let rows: Vec<(i64, i64, String, String)> = sqlx::query_as(
            r#"
            SELECT id, scheduled_start_ms, timezone, recurrence
            FROM club_game_schedules
            WHERE cancelled_at_ms IS NULL
              AND launched_table_id = $1
            "#,
        )
        .bind(table_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| e.to_string())?;

        let mut handled = 0u64;
        for (schedule_id, old_start_ms, timezone, recurrence) in rows {
            if self
                .complete_single_launched_schedule(
                    schedule_id,
                    old_start_ms,
                    &timezone,
                    &recurrence,
                    now_ms,
                    week_ms,
                )
                .await?
            {
                handled += 1;
            }
        }
        Ok(handled)
    }

    /// Reconcile active schedules whose linked table is no longer `'Active'` in `active_tables`.
    pub async fn reconcile_terminated_launched_tables(
        &self,
        now_ms: i64,
        week_ms: i64,
    ) -> Result<u64, String> {
        let rows: Vec<(i64, i64, String, String)> = sqlx::query_as(
            r#"
            SELECT s.id, s.scheduled_start_ms, s.timezone, s.recurrence
            FROM club_game_schedules s
            WHERE s.cancelled_at_ms IS NULL
              AND s.launched_table_id IS NOT NULL
              AND NOT EXISTS (
                  SELECT 1
                  FROM active_tables t
                  WHERE t.table_id = s.launched_table_id
                    AND t.status = 'Active'
                    AND t.terminated_at_ms IS NULL
              )
            ORDER BY s.id ASC
            LIMIT 200
            "#,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| e.to_string())?;

        let mut handled = 0u64;
        for (schedule_id, old_start_ms, timezone, recurrence) in rows {
            if self
                .complete_single_launched_schedule(
                    schedule_id,
                    old_start_ms,
                    &timezone,
                    &recurrence,
                    now_ms,
                    week_ms,
                )
                .await?
            {
                handled += 1;
            }
        }
        Ok(handled)
    }

    async fn complete_single_launched_schedule(
        &self,
        schedule_id: i64,
        old_start_ms: i64,
        timezone: &str,
        recurrence: &str,
        now_ms: i64,
        week_ms: i64,
    ) -> Result<bool, String> {
        if recurrence == "once" {
            let res = sqlx::query(
                r#"
                UPDATE club_game_schedules
                SET cancelled_at_ms = $2
                WHERE id = $1 AND cancelled_at_ms IS NULL AND launched_table_id IS NOT NULL
                "#,
            )
            .bind(schedule_id)
            .bind(now_ms)
            .execute(&self.pool)
            .await
            .map_err(|e| e.to_string())?;
            return Ok(res.rows_affected() > 0);
        }

        let next_start_ms = self
            .compute_next_weekly_start_ms(old_start_ms, timezone, now_ms, week_ms)
            .await?;
        let mut tx = self.pool.begin().await.map_err(|e| e.to_string())?;
        let updated = sqlx::query(
            r#"
            UPDATE club_game_schedules
            SET scheduled_start_ms = $2,
                launched_table_id = NULL,
                launched_at_ms = NULL,
                reminder_sent_for_ms = NULL
            WHERE id = $1
              AND cancelled_at_ms IS NULL
              AND launched_table_id IS NOT NULL
            "#,
        )
        .bind(schedule_id)
        .bind(next_start_ms)
        .execute(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
        if updated.rows_affected() > 0 {
            sqlx::query("DELETE FROM club_game_rsvps WHERE schedule_id = $1")
                .bind(schedule_id)
                .execute(&mut *tx)
                .await
                .map_err(|e| e.to_string())?;
            tx.commit().await.map_err(|e| e.to_string())?;
            return Ok(true);
        }
        Ok(false)
    }

    async fn compute_next_weekly_start_ms(
        &self,
        old_start_ms: i64,
        timezone: &str,
        now_ms: i64,
        week_ms: i64,
    ) -> Result<i64, String> {
        let tz = if timezone.trim().is_empty() {
            "UTC"
        } else {
            timezone.trim()
        };
        let diff = now_ms.saturating_sub(old_start_ms);
        let mut weeks = i32::try_from(diff / week_ms + 1).unwrap_or(1).max(1);
        let mut next_start_ms: i64 = sqlx::query_scalar(
            r#"
            SELECT (
                EXTRACT(EPOCH FROM (
                    ((to_timestamp($1::double precision / 1000.0) AT TIME ZONE $2)
                        + ($3::int * INTERVAL '7 days'))
                    AT TIME ZONE $2
                )) * 1000
            )::bigint
            "#,
        )
        .bind(old_start_ms)
        .bind(tz)
        .bind(weeks)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| e.to_string())?;

        if next_start_ms <= now_ms {
            weeks = weeks.saturating_add(1);
            next_start_ms = sqlx::query_scalar(
                r#"
                SELECT (
                    EXTRACT(EPOCH FROM (
                        ((to_timestamp($1::double precision / 1000.0) AT TIME ZONE $2)
                            + ($3::int * INTERVAL '7 days'))
                        AT TIME ZONE $2
                    )) * 1000
                )::bigint
                "#,
            )
            .bind(old_start_ms)
            .bind(tz)
            .bind(weeks)
            .fetch_one(&self.pool)
            .await
            .map_err(|e| e.to_string())?;
        }
        Ok(next_start_ms)
    }

    /// Roll over expired `"weekly"` schedules whose `scheduled_start_ms < now_ms - grace_ms`
    /// and which do not currently have a live linked table.
    ///
    /// Advances each in the schedule's IANA timezone using PostgreSQL calendar interval arithmetic
    /// (`+ N * INTERVAL '7 days'`) so wall-clock times stay locked across DST transitions.
    pub async fn rollover_expired_weekly(
        &self,
        now_ms: i64,
        grace_ms: i64,
        week_ms: i64,
    ) -> Result<u64, String> {
        let cutoff = now_ms.saturating_sub(grace_ms);
        let expired: Vec<(i64, i64, String)> = sqlx::query_as(
            r#"
            SELECT id, scheduled_start_ms, timezone
            FROM club_game_schedules
            WHERE cancelled_at_ms IS NULL
              AND recurrence = 'weekly'
              AND launched_table_id IS NULL
              AND scheduled_start_ms < $1
            ORDER BY id ASC
            LIMIT 200
            "#,
        )
        .bind(cutoff)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| e.to_string())?;

        let mut rolled = 0u64;
        for (schedule_id, old_start_ms, timezone) in expired {
            let next_start_ms = self
                .compute_next_weekly_start_ms(old_start_ms, &timezone, now_ms, week_ms)
                .await?;

            let mut tx = self.pool.begin().await.map_err(|e| e.to_string())?;
            let updated = sqlx::query(
                r#"
                UPDATE club_game_schedules
                SET scheduled_start_ms = $2, reminder_sent_for_ms = NULL
                WHERE id = $1
                  AND scheduled_start_ms = $3
                  AND cancelled_at_ms IS NULL
                  AND recurrence = 'weekly'
                  AND launched_table_id IS NULL
                "#,
            )
            .bind(schedule_id)
            .bind(next_start_ms)
            .bind(old_start_ms)
            .execute(&mut *tx)
            .await
            .map_err(|e| e.to_string())?;

            if updated.rows_affected() > 0 {
                sqlx::query("DELETE FROM club_game_rsvps WHERE schedule_id = $1")
                    .bind(schedule_id)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| e.to_string())?;
                tx.commit().await.map_err(|e| e.to_string())?;
                rolled += 1;
            }
        }
        Ok(rolled)
    }
}

fn row_to_schedule(row: &sqlx::postgres::PgRow) -> ClubGameScheduleRow {
    ClubGameScheduleRow {
        id: row.get("id"),
        club_id: row.get("club_id"),
        created_by: row.get("created_by"),
        title: row.get("title"),
        variant: row.get("variant"),
        small_blind: row.get("small_blind"),
        big_blind: row.get("big_blind"),
        max_seats: row.get("max_seats"),
        scheduled_start_ms: row.get("scheduled_start_ms"),
        recurrence: row.get("recurrence"),
        timezone: row.get("timezone"),
        reminder_sent_for_ms: row.get("reminder_sent_for_ms"),
        cancelled_at_ms: row.get("cancelled_at_ms"),
        created_at_ms: row.get("created_at_ms"),
        invite_code: row.get("invite_code"),
        launched_table_id: row.get("launched_table_id"),
        launched_at_ms: row.get("launched_at_ms"),
    }
}

fn row_to_view(row: &sqlx::postgres::PgRow, can_manage: bool) -> ClubGameScheduleView {
    ClubGameScheduleView {
        id: row.get("id"),
        club_id: row.get("club_id"),
        title: row.get("title"),
        variant: row.get("variant"),
        small_blind: row.get("small_blind"),
        big_blind: row.get("big_blind"),
        max_seats: row.get("max_seats"),
        scheduled_start_ms: row.get("scheduled_start_ms"),
        recurrence: row.get("recurrence"),
        timezone: row.get("timezone"),
        in_count: row.get("in_count"),
        maybe_count: row.get("maybe_count"),
        out_count: row.get("out_count"),
        viewer_rsvp: row.get("viewer_rsvp"),
        can_manage,
        invite_code: row.get("invite_code"),
        launched_table_id: row.get("launched_table_id"),
    }
}
