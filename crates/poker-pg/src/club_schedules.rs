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
    /// Poker variant (`"NLH"`, `"PLO4"`, or `"ROE"`).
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
    /// Start timestamp for which a 15-minute reminder has already been sent, if any.
    pub reminder_sent_for_ms: Option<i64>,
    /// Cancellation timestamp in epoch milliseconds, if cancelled.
    pub cancelled_at_ms: Option<i64>,
    /// Creation timestamp in epoch milliseconds.
    pub created_at_ms: i64,
    /// Shareable 8-character uppercase invite code for `/game/{invite_code}`.
    pub invite_code: String,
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
    /// Poker variant (`"NLH"`, `"PLO4"`, or `"ROE"`).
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
    /// Poker variant (`"NLH"`, `"PLO4"`, or `"ROE"`).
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
    /// Creation timestamp in epoch milliseconds.
    pub created_at_ms: i64,
    /// Shareable 8-character uppercase invite code for `/game/{invite_code}`.
    pub invite_code: String,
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

        let active_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM club_game_schedules WHERE club_id = $1 AND cancelled_at_ms IS NULL",
        )
        .bind(params.club_id)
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
                max_seats, scheduled_start_ms, recurrence, created_at_ms, invite_code
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
            RETURNING id, club_id, created_by, title, variant, small_blind, big_blind,
                      max_seats, scheduled_start_ms, recurrence, reminder_sent_for_ms,
                      cancelled_at_ms, created_at_ms, invite_code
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
        .bind(params.created_at_ms)
        .bind(&params.invite_code)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;

        tx.commit().await.map_err(|e| e.to_string())?;
        Ok(Some(row_to_schedule(&row)))
    }

    /// List all active (non-cancelled) schedules for `club_id`, ordered by `scheduled_start_ms`.
    pub async fn list_active_for_club(
        &self,
        club_id: i64,
        viewer_user_id: i64,
        can_manage: bool,
    ) -> Result<Vec<ClubGameScheduleView>, String> {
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
                s.invite_code,
                COALESCE(SUM(CASE WHEN r.status = 'in' THEN 1 ELSE 0 END), 0)::BIGINT AS in_count,
                COALESCE(SUM(CASE WHEN r.status = 'maybe' THEN 1 ELSE 0 END), 0)::BIGINT AS maybe_count,
                COALESCE(SUM(CASE WHEN r.status = 'out' THEN 1 ELSE 0 END), 0)::BIGINT AS out_count,
                MAX(CASE WHEN r.user_id = $2 THEN r.status ELSE NULL END) AS viewer_rsvp
            FROM club_game_schedules s
            LEFT JOIN club_game_rsvps r ON r.schedule_id = s.id
            WHERE s.club_id = $1 AND s.cancelled_at_ms IS NULL
            GROUP BY s.id
            ORDER BY s.scheduled_start_ms ASC, s.id ASC
            "#,
        )
        .bind(club_id)
        .bind(viewer_user_id)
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
                s.invite_code,
                COALESCE(SUM(CASE WHEN r.status = 'in' THEN 1 ELSE 0 END), 0)::BIGINT AS in_count,
                COALESCE(SUM(CASE WHEN r.status = 'maybe' THEN 1 ELSE 0 END), 0)::BIGINT AS maybe_count,
                COALESCE(SUM(CASE WHEN r.status = 'out' THEN 1 ELSE 0 END), 0)::BIGINT AS out_count,
                MAX(CASE WHEN r.user_id = $3 THEN r.status ELSE NULL END) AS viewer_rsvp
            FROM club_game_schedules s
            LEFT JOIN club_game_rsvps r ON r.schedule_id = s.id
            WHERE s.id = $1 AND s.club_id = $2 AND s.cancelled_at_ms IS NULL
            GROUP BY s.id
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

    /// Fetch an active schedule view by its uppercase `invite_code`.
    pub async fn get_active_by_invite_code(
        &self,
        invite_code: &str,
        viewer_user_id: i64,
        can_manage: bool,
    ) -> Result<Option<ClubGameScheduleView>, String> {
        let code = invite_code.trim().to_ascii_uppercase();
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
                s.invite_code,
                COALESCE(SUM(CASE WHEN r.status = 'in' THEN 1 ELSE 0 END), 0)::BIGINT AS in_count,
                COALESCE(SUM(CASE WHEN r.status = 'maybe' THEN 1 ELSE 0 END), 0)::BIGINT AS maybe_count,
                COALESCE(SUM(CASE WHEN r.status = 'out' THEN 1 ELSE 0 END), 0)::BIGINT AS out_count,
                MAX(CASE WHEN r.user_id = $2 THEN r.status ELSE NULL END) AS viewer_rsvp
            FROM club_game_schedules s
            LEFT JOIN club_game_rsvps r ON r.schedule_id = s.id
            WHERE upper(s.invite_code) = $1 AND s.cancelled_at_ms IS NULL
            GROUP BY s.id
            "#,
        )
        .bind(&code)
        .bind(viewer_user_id)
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
                   max_seats, scheduled_start_ms, recurrence, reminder_sent_for_ms,
                   cancelled_at_ms, created_at_ms, invite_code
            FROM club_game_schedules
            WHERE cancelled_at_ms IS NULL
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

    /// Roll over expired `"weekly"` schedules whose `scheduled_start_ms < now_ms - grace_ms`.
    ///
    /// Advances each by multiples of `7 * 86_400_000` until strictly in the future (`> now_ms`),
    /// clears `reminder_sent_for_ms`, and deletes its existing rows in `club_game_rsvps`.
    pub async fn rollover_expired_weekly(
        &self,
        now_ms: i64,
        grace_ms: i64,
        week_ms: i64,
    ) -> Result<u64, String> {
        let cutoff = now_ms.saturating_sub(grace_ms);
        let expired: Vec<(i64, i64)> = sqlx::query_as(
            r#"
            SELECT id, scheduled_start_ms
            FROM club_game_schedules
            WHERE cancelled_at_ms IS NULL
              AND recurrence = 'weekly'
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
        for (schedule_id, old_start_ms) in expired {
            let diff = now_ms.saturating_sub(old_start_ms);
            let weeks = diff / week_ms + 1;
            let next_start_ms = old_start_ms.saturating_add(weeks.saturating_mul(week_ms));

            let mut tx = self.pool.begin().await.map_err(|e| e.to_string())?;
            let updated = sqlx::query(
                r#"
                UPDATE club_game_schedules
                SET scheduled_start_ms = $2, reminder_sent_for_ms = NULL
                WHERE id = $1
                  AND scheduled_start_ms = $3
                  AND cancelled_at_ms IS NULL
                  AND recurrence = 'weekly'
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
        reminder_sent_for_ms: row.get("reminder_sent_for_ms"),
        cancelled_at_ms: row.get("cancelled_at_ms"),
        created_at_ms: row.get("created_at_ms"),
        invite_code: row.get("invite_code"),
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
        in_count: row.get("in_count"),
        maybe_count: row.get("maybe_count"),
        out_count: row.get("out_count"),
        viewer_rsvp: row.get("viewer_rsvp"),
        can_manage,
        invite_code: row.get("invite_code"),
    }
}
