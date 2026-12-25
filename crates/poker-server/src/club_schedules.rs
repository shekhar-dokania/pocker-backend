//! Club game scheduling, RSVPs, 15-minute reminders, and weekly recurrence rollover.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use poker_pg::{ClubGameScheduleRow, ClubGameScheduleView, CreateClubScheduleParams, PgClubScheduleRepo};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::notifications::NotificationHub;

/// Maximum number of active (non-cancelled) schedules allowed per club.
pub const MAX_ACTIVE_SCHEDULES_PER_CLUB: usize = 20;

/// Lead time (15 minutes) before `scheduled_start_ms` when reminder notifications fire.
pub const SCHEDULE_REMINDER_WINDOW_MS: i64 = 15 * 60_000;

/// Weekly recurrence interval in milliseconds (7 days).
pub const WEEKLY_INTERVAL_MS: i64 = 7 * 86_400_000;

/// Grace period (2 hours) after `scheduled_start_ms` before a weekly schedule rolls over.
pub const WEEKLY_ROLLOVER_GRACE_MS: i64 = 2 * 3_600 * 1_000;

/// Grace period (2 hours) after `scheduled_start_ms` before an unlaunched one-time schedule auto-expires.
pub const ONE_TIME_EXPIRY_GRACE_MS: i64 = 2 * 3_600 * 1_000;

/// Notification kind sent to active club members when a new game is scheduled.
pub const NOTIFICATION_KIND_SCHEDULED: &str = "CLUB_GAME_SCHEDULED";

/// Notification kind sent to `"in"` / `"maybe"` RSVPs 15 minutes before start.
pub const NOTIFICATION_KIND_REMINDER: &str = "CLUB_GAME_REMINDER";

/// Request payload for creating a scheduled club game.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct CreateClubScheduleInput {
    /// Display title (`2..=80` trimmed characters).
    pub title: String,
    /// Poker variant (`"NLH"`, `"PLO4"`, `"PLO5"`, or `"ROE"`).
    pub variant: String,
    /// Play Chips small blind (`> 0`).
    pub small_blind: i64,
    /// Play Chips big blind (`>= small_blind`).
    pub big_blind: i64,
    /// Maximum seats (`2..=9`).
    pub max_seats: i32,
    /// Scheduled start timestamp in epoch milliseconds.
    pub scheduled_start_ms: i64,
    /// Recurrence mode (`"once"` or `"weekly"`).
    pub recurrence: String,
    /// Optional IANA timezone identifier (e.g. `"America/Los_Angeles"`); defaults to `"UTC"`.
    #[serde(default)]
    pub timezone: Option<String>,
}

/// Validated fields ready for persistence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedCreateSchedule {
    /// Trimmed game title.
    pub title: String,
    /// Normalized variant (`"NLH"`, `"PLO4"`, or `"ROE"`).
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
    /// Validated IANA timezone identifier (`"UTC"` if omitted).
    pub timezone: String,
}

/// Errors produced by [`ClubScheduleService`] and its validators.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClubScheduleError {
    /// Caller supplied invalid input fields.
    Validation(String),
    /// Schedule does not exist, was cancelled, or belongs to a different club.
    NotFound,
    /// Club has already reached [`MAX_ACTIVE_SCHEDULES_PER_CLUB`].
    LimitExceeded(String),
    /// Backing store failure.
    Internal(String),
}

impl std::fmt::Display for ClubScheduleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Validation(msg) => f.write_str(msg),
            Self::NotFound => f.write_str("scheduled game not found"),
            Self::LimitExceeded(msg) => f.write_str(msg),
            Self::Internal(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for ClubScheduleError {}

/// Validate and normalize an optional IANA timezone string (`None`/blank -> `"UTC"`).
pub fn normalize_timezone_format(raw: Option<&str>) -> Result<String, String> {
    let Some(s) = raw.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok("UTC".to_owned());
    };
    if s.len() > 64
        || s.contains("..")
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'/' | b'+' | b'-'))
    {
        return Err("timezone must be a valid IANA identifier".to_owned());
    }
    Ok(s.to_owned())
}

/// Escape text per RFC 5545 for iCalendar `.ics` property values.
#[must_use]
pub fn escape_ics_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            ';' => out.push_str("\\;"),
            ',' => out.push_str("\\,"),
            '\n' => out.push_str("\\n"),
            '\r' => {}
            _ => out.push(ch),
        }
    }
    out
}

/// Format epoch milliseconds as an RFC 5545 UTC timestamp (`YYYYMMDDTHHMMSSZ`).
#[must_use]
pub fn format_ics_utc_timestamp(epoch_ms: i64) -> String {
    let secs = epoch_ms.div_euclid(1_000);
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let hour = sod / 3_600;
    let minute = (sod % 3_600) / 60;
    let second = sod % 60;

    // Howard Hinnant civil-from-days algorithm (UTC, zero dependencies).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}{m:02}{d:02}T{hour:02}{minute:02}{second:02}Z")
}

/// Render an RFC 5545 `.ics` calendar invite with optional weekly recurrence and 15-minute alarm.
#[must_use]
pub fn render_ics_calendar(
    uid: &str,
    title: &str,
    description: &str,
    start_ms: i64,
    duration_ms: i64,
    is_weekly: bool,
    invite_url: &str,
    now_ms: i64,
) -> String {
    let dtstamp = format_ics_utc_timestamp(now_ms);
    let dtstart = format_ics_utc_timestamp(start_ms);
    let dtend = format_ics_utc_timestamp(start_ms.saturating_add(duration_ms.max(15 * 60_000)));
    let summary = escape_ics_text(title);
    let desc = escape_ics_text(description);
    let mut lines = vec![
        "BEGIN:VCALENDAR".to_owned(),
        "VERSION:2.0".to_owned(),
        "PRODID:-//Ace Kicker//Club Poker//EN".to_owned(),
        "CALSCALE:GREGORIAN".to_owned(),
        "METHOD:PUBLISH".to_owned(),
        "BEGIN:VEVENT".to_owned(),
        format!("UID:{uid}"),
        format!("DTSTAMP:{dtstamp}"),
        format!("DTSTART:{dtstart}"),
        format!("DTEND:{dtend}"),
    ];
    if is_weekly {
        lines.push("RRULE:FREQ=WEEKLY".to_owned());
    }
    lines.push(format!("SUMMARY:{summary}"));
    lines.push(format!("DESCRIPTION:{desc}"));
    lines.push(format!("URL:{invite_url}"));
    lines.push("BEGIN:VALARM".to_owned());
    lines.push("TRIGGER:-PT15M".to_owned());
    lines.push("ACTION:DISPLAY".to_owned());
    lines.push(format!("DESCRIPTION:{summary} starts in 15 minutes"));
    lines.push("END:VALARM".to_owned());
    lines.push("END:VEVENT".to_owned());
    lines.push("END:VCALENDAR".to_owned());
    lines.join("\r\n") + "\r\n"
}

/// Format epoch ms as a readable UTC fallback label when Postgres is unavailable.
#[must_use]
pub fn format_utc_fallback_label(epoch_ms: i64) -> String {
    let ts = format_ics_utc_timestamp(epoch_ms);
    let year = &ts[0..4];
    let month: usize = ts[4..6].parse().unwrap_or(1);
    let day: u32 = ts[6..8].parse().unwrap_or(1);
    let hour24: u32 = ts[9..11].parse().unwrap_or(0);
    let min = &ts[11..13];
    let months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let mon = months.get(month.saturating_sub(1)).copied().unwrap_or("Jan");
    let (h12, ampm) = match hour24 {
        0 => (12, "AM"),
        1..=11 => (hour24, "AM"),
        12 => (12, "PM"),
        _ => (hour24 - 12, "PM"),
    };
    format!("{mon} {day}, {year} · {h12}:{min} {ampm} UTC")
}

/// Validate creation input against server-authoritative constraints.
pub fn validate_create_schedule(
    input: &CreateClubScheduleInput,
    now_ms: i64,
) -> Result<ValidatedCreateSchedule, ClubScheduleError> {
    let title = input.title.trim();
    let title_len = title.chars().count();
    if !(2..=80).contains(&title_len) {
        return Err(ClubScheduleError::Validation(
            "title must be between 2 and 80 characters".to_owned(),
        ));
    }

    let variant = input.variant.trim();
    if !matches!(variant, "NLH" | "PLO4" | "PLO5" | "ROE") {
        return Err(ClubScheduleError::Validation(
            "variant must be one of NLH, PLO4, PLO5, or ROE".to_owned(),
        ));
    }

    if input.small_blind <= 0 {
        return Err(ClubScheduleError::Validation(
            "small_blind must be greater than 0".to_owned(),
        ));
    }
    if input.big_blind < input.small_blind {
        return Err(ClubScheduleError::Validation(
            "big_blind must be greater than or equal to small_blind".to_owned(),
        ));
    }

    if !(2..=9).contains(&input.max_seats) {
        return Err(ClubScheduleError::Validation(
            "max_seats must be between 2 and 9".to_owned(),
        ));
    }

    if input.scheduled_start_ms <= now_ms.saturating_sub(60_000) {
        return Err(ClubScheduleError::Validation(
            "scheduled_start_ms must be in the future".to_owned(),
        ));
    }

    let recurrence = input.recurrence.trim();
    if !matches!(recurrence, "once" | "weekly") {
        return Err(ClubScheduleError::Validation(
            "recurrence must be once or weekly".to_owned(),
        ));
    }

    let timezone = normalize_timezone_format(input.timezone.as_deref())
        .map_err(ClubScheduleError::Validation)?;

    Ok(ValidatedCreateSchedule {
        title: title.to_owned(),
        variant: variant.to_owned(),
        small_blind: input.small_blind,
        big_blind: input.big_blind,
        max_seats: input.max_seats,
        scheduled_start_ms: input.scheduled_start_ms,
        recurrence: recurrence.to_owned(),
        timezone,
    })
}

/// Validate RSVP status string (`"in"`, `"maybe"`, or `"out"`).
pub fn validate_rsvp_status(status: &str) -> Result<&'static str, ClubScheduleError> {
    match status.trim() {
        "in" => Ok("in"),
        "maybe" => Ok("maybe"),
        "out" => Ok("out"),
        _ => Err(ClubScheduleError::Validation(
            "status must be one of in, maybe, or out".to_owned(),
        )),
    }
}

/// Advance a weekly `scheduled_start_ms` forward in 7-day increments until strictly `> now_ms`.
#[must_use]
pub fn advance_weekly_start_ms(current_start_ms: i64, now_ms: i64) -> i64 {
    if current_start_ms > now_ms {
        return current_start_ms;
    }
    let diff = now_ms.saturating_sub(current_start_ms);
    let weeks = diff / WEEKLY_INTERVAL_MS + 1;
    current_start_ms.saturating_add(weeks.saturating_mul(WEEKLY_INTERVAL_MS))
}

/// Generates an 8-character uppercase CSPRNG invite code avoiding ambiguous `0/O/1/I`.
#[must_use]
pub fn generate_schedule_invite_code() -> String {
    poker_clubs::generate_club_code()
}

#[derive(Default)]
struct InMemorySchedules {
    next_id: i64,
    schedules: HashMap<i64, ClubGameScheduleRow>,
    rsvps: HashMap<i64, HashMap<u64, (String, i64)>>,
}

impl InMemorySchedules {
    fn to_view(&self, row: &ClubGameScheduleRow, viewer_user_id: u64, can_manage: bool) -> ClubGameScheduleView {
        let mut in_count = 0i64;
        let mut maybe_count = 0i64;
        let mut out_count = 0i64;
        let mut viewer_rsvp = None;

        if let Some(map) = self.rsvps.get(&row.id) {
            for (uid, (status, _)) in map {
                match status.as_str() {
                    "in" => in_count += 1,
                    "maybe" => maybe_count += 1,
                    "out" => out_count += 1,
                    _ => {}
                }
                if *uid == viewer_user_id {
                    viewer_rsvp = Some(status.clone());
                }
            }
        }

        ClubGameScheduleView {
            id: row.id,
            club_id: row.club_id,
            title: row.title.clone(),
            variant: row.variant.clone(),
            small_blind: row.small_blind,
            big_blind: row.big_blind,
            max_seats: row.max_seats,
            scheduled_start_ms: row.scheduled_start_ms,
            recurrence: row.recurrence.clone(),
            timezone: row.timezone.clone(),
            in_count,
            maybe_count,
            out_count,
            viewer_rsvp,
            can_manage,
            invite_code: row.invite_code.clone(),
            launched_table_id: row.launched_table_id,
        }
    }
}

/// Service managing club game schedules in PostgreSQL or in-memory test mode.
///
/// In-memory locks are never held across `.await`.
pub struct ClubScheduleService {
    pg: Option<Arc<PgClubScheduleRepo>>,
    mem: Mutex<InMemorySchedules>,
}

impl ClubScheduleService {
    /// Create a service backed by `pg` when provided, or in-memory storage otherwise.
    #[must_use]
    pub fn new(pg: Option<Arc<PgClubScheduleRepo>>) -> Self {
        Self {
            pg,
            mem: Mutex::new(InMemorySchedules {
                next_id: 1,
                schedules: HashMap::new(),
                rsvps: HashMap::new(),
            }),
        }
    }

    /// Create an in-memory service instance suitable for unit and integration tests.
    #[must_use]
    pub fn in_memory() -> Self {
        Self::new(None)
    }

    /// List all active (non-cancelled, non-expired) schedules for `club_id` using current wall clock.
    pub async fn list_schedules(
        &self,
        club_id: i64,
        viewer_user_id: u64,
        can_manage: bool,
    ) -> Result<Vec<ClubGameScheduleView>, ClubScheduleError> {
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        self.list_schedules_at(club_id, viewer_user_id, can_manage, now_ms)
            .await
    }

    /// List all active (non-cancelled, non-expired) schedules for `club_id` relative to `now_ms`.
    pub async fn list_schedules_at(
        &self,
        club_id: i64,
        viewer_user_id: u64,
        can_manage: bool,
        now_ms: i64,
    ) -> Result<Vec<ClubGameScheduleView>, ClubScheduleError> {
        if let Some(pg) = &self.pg {
            let viewer_i64 = i64::try_from(viewer_user_id).unwrap_or(i64::MAX);
            return pg
                .list_active_for_club(
                    club_id,
                    viewer_i64,
                    can_manage,
                    now_ms,
                    ONE_TIME_EXPIRY_GRACE_MS,
                )
                .await
                .map_err(ClubScheduleError::Internal);
        }

        let expiry_cutoff = now_ms.saturating_sub(ONE_TIME_EXPIRY_GRACE_MS);
        let guard = self.mem.lock().unwrap_or_else(|e| e.into_inner());
        let mut views: Vec<ClubGameScheduleView> = guard
            .schedules
            .values()
            .filter(|s| {
                s.club_id == club_id
                    && s.cancelled_at_ms.is_none()
                    && !(s.recurrence == "once"
                        && s.launched_table_id.is_none()
                        && s.scheduled_start_ms < expiry_cutoff)
            })
            .map(|s| guard.to_view(s, viewer_user_id, can_manage))
            .collect();
        views.sort_by_key(|v| (v.scheduled_start_ms, v.id));
        Ok(views)
    }

    /// Fetch an active (non-expired) schedule view by its uppercase shareable `invite_code`.
    pub async fn get_by_invite_code(
        &self,
        invite_code: &str,
        viewer_user_id: u64,
        can_manage: bool,
    ) -> Result<Option<ClubGameScheduleView>, ClubScheduleError> {
        let code = invite_code.trim().to_ascii_uppercase();
        if code.len() < 6 || code.len() > 12 || !code.chars().all(|c| c.is_ascii_alphanumeric()) {
            return Ok(None);
        }
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        if let Some(pg) = &self.pg {
            let viewer_i64 = i64::try_from(viewer_user_id).unwrap_or(i64::MAX);
            return pg
                .get_active_by_invite_code(
                    &code,
                    viewer_i64,
                    can_manage,
                    now_ms,
                    ONE_TIME_EXPIRY_GRACE_MS,
                )
                .await
                .map_err(ClubScheduleError::Internal);
        }
        let expiry_cutoff = now_ms.saturating_sub(ONE_TIME_EXPIRY_GRACE_MS);
        let guard = self.mem.lock().unwrap_or_else(|e| e.into_inner());
        let found = guard
            .schedules
            .values()
            .find(|s| {
                s.cancelled_at_ms.is_none()
                    && s.invite_code.eq_ignore_ascii_case(&code)
                    && !(s.recurrence == "once"
                        && s.launched_table_id.is_none()
                        && s.scheduled_start_ms < expiry_cutoff)
            })
            .map(|s| guard.to_view(s, viewer_user_id, can_manage));
        Ok(found)
    }

    /// Format `epoch_ms` in `tz` using Postgres tzdata when available, or UTC fallback.
    pub async fn format_event_time_in_tz(&self, epoch_ms: i64, tz: &str) -> String {
        if let Some(pg) = &self.pg {
            if let Some(formatted) =
                poker_pg::format_timestamp_in_tz(pg.pool(), epoch_ms, tz).await
            {
                return formatted;
            }
        }
        format_utc_fallback_label(epoch_ms)
    }

    /// Validate an IANA timezone string against Postgres `pg_timezone_names` when available.
    pub async fn validate_timezone(&self, raw_tz: Option<&str>) -> Result<String, ClubScheduleError> {
        let normalized = normalize_timezone_format(raw_tz).map_err(ClubScheduleError::Validation)?;
        if let Some(pg) = &self.pg {
            return poker_pg::validate_iana_timezone(pg.pool(), &normalized)
                .await
                .map_err(ClubScheduleError::Validation);
        }
        Ok(normalized)
    }

    /// Validate and create a new scheduled game for `club_id`.
    pub async fn create_schedule(
        &self,
        club_id: i64,
        created_by: u64,
        input: &CreateClubScheduleInput,
        now_ms: i64,
    ) -> Result<ClubGameScheduleView, ClubScheduleError> {
        let mut valid = validate_create_schedule(input, now_ms)?;
        let invite_code = generate_schedule_invite_code();
        if let Some(pg) = &self.pg {
            valid.timezone = poker_pg::validate_iana_timezone(pg.pool(), &valid.timezone)
                .await
                .map_err(ClubScheduleError::Validation)?;
            let params = CreateClubScheduleParams {
                club_id,
                created_by: i64::try_from(created_by).unwrap_or(0),
                title: valid.title,
                variant: valid.variant,
                small_blind: valid.small_blind,
                big_blind: valid.big_blind,
                max_seats: valid.max_seats,
                scheduled_start_ms: valid.scheduled_start_ms,
                recurrence: valid.recurrence,
                timezone: valid.timezone,
                created_at_ms: now_ms,
                invite_code,
            };
            let Some(row) = pg
                .create_schedule(&params, MAX_ACTIVE_SCHEDULES_PER_CLUB as i64)
                .await
                .map_err(ClubScheduleError::Internal)?
            else {
                return Err(ClubScheduleError::LimitExceeded(format!(
                    "club cannot have more than {MAX_ACTIVE_SCHEDULES_PER_CLUB} active scheduled games"
                )));
            };
            return Ok(ClubGameScheduleView {
                id: row.id,
                club_id: row.club_id,
                title: row.title,
                variant: row.variant,
                small_blind: row.small_blind,
                big_blind: row.big_blind,
                max_seats: row.max_seats,
                scheduled_start_ms: row.scheduled_start_ms,
                recurrence: row.recurrence,
                timezone: row.timezone,
                in_count: 0,
                maybe_count: 0,
                out_count: 0,
                viewer_rsvp: None,
                can_manage: true,
                invite_code: row.invite_code,
                launched_table_id: row.launched_table_id,
            });
        }

        let expiry_cutoff = now_ms.saturating_sub(ONE_TIME_EXPIRY_GRACE_MS);
        let mut guard = self.mem.lock().unwrap_or_else(|e| e.into_inner());
        let active_count = guard
            .schedules
            .values()
            .filter(|s| {
                s.club_id == club_id
                    && s.cancelled_at_ms.is_none()
                    && !(s.recurrence == "once"
                        && s.launched_table_id.is_none()
                        && s.scheduled_start_ms < expiry_cutoff)
            })
            .count();
        if active_count >= MAX_ACTIVE_SCHEDULES_PER_CLUB {
            return Err(ClubScheduleError::LimitExceeded(format!(
                "club cannot have more than {MAX_ACTIVE_SCHEDULES_PER_CLUB} active scheduled games"
            )));
        }
        let id = guard.next_id;
        guard.next_id += 1;
        let row = ClubGameScheduleRow {
            id,
            club_id,
            created_by: i64::try_from(created_by).unwrap_or(0),
            title: valid.title,
            variant: valid.variant,
            small_blind: valid.small_blind,
            big_blind: valid.big_blind,
            max_seats: valid.max_seats,
            scheduled_start_ms: valid.scheduled_start_ms,
            recurrence: valid.recurrence,
            timezone: valid.timezone,
            reminder_sent_for_ms: None,
            cancelled_at_ms: None,
            created_at_ms: now_ms,
            invite_code,
            launched_table_id: None,
            launched_at_ms: None,
        };
        let view = guard.to_view(&row, created_by, true);
        guard.schedules.insert(id, row);
        Ok(view)
    }

    /// Update an existing active schedule belonging to `club_id`.
    ///
    /// Preserves `invite_code` and existing RSVPs, resets `reminder_sent_for_ms` when
    /// `scheduled_start_ms` changes, and returns `(updated_view, time_changed)`.
    pub async fn update_schedule(
        &self,
        club_id: i64,
        schedule_id: i64,
        editor_user_id: u64,
        input: &CreateClubScheduleInput,
        now_ms: i64,
    ) -> Result<(ClubGameScheduleView, bool), ClubScheduleError> {
        let mut valid = validate_create_schedule(input, now_ms)?;
        if let Some(pg) = &self.pg {
            valid.timezone = poker_pg::validate_iana_timezone(pg.pool(), &valid.timezone)
                .await
                .map_err(ClubScheduleError::Validation)?;
            let params = poker_pg::UpdateClubScheduleParams {
                schedule_id,
                club_id,
                title: valid.title,
                variant: valid.variant,
                small_blind: valid.small_blind,
                big_blind: valid.big_blind,
                max_seats: valid.max_seats,
                scheduled_start_ms: valid.scheduled_start_ms,
                recurrence: valid.recurrence,
                timezone: valid.timezone,
            };
            let editor_i64 = i64::try_from(editor_user_id).unwrap_or(i64::MAX);
            let Some(updated) = pg
                .update_schedule(&params, editor_i64, true)
                .await
                .map_err(ClubScheduleError::Internal)?
            else {
                return Err(ClubScheduleError::NotFound);
            };
            let time_changed = updated.previous_start_ms != updated.view.scheduled_start_ms
                || !updated
                    .previous_timezone
                    .eq_ignore_ascii_case(&updated.view.timezone);
            return Ok((updated.view, time_changed));
        }

        let mut guard = self.mem.lock().unwrap_or_else(|e| e.into_inner());
        let (view, time_changed) = {
            let Some(row) = guard.schedules.get_mut(&schedule_id) else {
                return Err(ClubScheduleError::NotFound);
            };
            if row.club_id != club_id || row.cancelled_at_ms.is_some() {
                return Err(ClubScheduleError::NotFound);
            }
            let start_changed = row.scheduled_start_ms != valid.scheduled_start_ms;
            let tz_changed = !row.timezone.eq_ignore_ascii_case(&valid.timezone);
            row.title = valid.title;
            row.variant = valid.variant;
            row.small_blind = valid.small_blind;
            row.big_blind = valid.big_blind;
            row.max_seats = valid.max_seats;
            row.scheduled_start_ms = valid.scheduled_start_ms;
            row.recurrence = valid.recurrence;
            row.timezone = valid.timezone;
            if start_changed {
                row.reminder_sent_for_ms = None;
            }
            let cloned = row.clone();
            (cloned, start_changed || tz_changed)
        };
        Ok((guard.to_view(&view, editor_user_id, true), time_changed))
    }

    /// List user IDs who RSVP'd `"in"` or `"maybe"` for `schedule_id`.
    pub async fn list_rsvp_recipient_ids(&self, schedule_id: i64) -> Vec<u64> {
        if let Some(pg) = &self.pg {
            return pg
                .list_reminder_recipient_ids(schedule_id)
                .await
                .unwrap_or_default();
        }
        let guard = self.mem.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .rsvps
            .get(&schedule_id)
            .map(|m| {
                m.iter()
                    .filter(|(_, (status, _))| status == "in" || status == "maybe")
                    .map(|(uid, _)| *uid)
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Upsert a member's RSVP status for an active schedule belonging to `club_id`.
    pub async fn rsvp_schedule(
        &self,
        club_id: i64,
        schedule_id: i64,
        user_id: u64,
        status: &str,
        can_manage: bool,
        now_ms: i64,
    ) -> Result<ClubGameScheduleView, ClubScheduleError> {
        let valid_status = validate_rsvp_status(status)?;
        if let Some(pg) = &self.pg {
            let user_i64 = i64::try_from(user_id).unwrap_or(i64::MAX);
            return pg
                .upsert_rsvp(schedule_id, club_id, user_i64, valid_status, now_ms, can_manage)
                .await
                .map_err(ClubScheduleError::Internal)?
                .ok_or(ClubScheduleError::NotFound);
        }

        let mut guard = self.mem.lock().unwrap_or_else(|e| e.into_inner());
        let Some(row) = guard.schedules.get(&schedule_id).cloned() else {
            return Err(ClubScheduleError::NotFound);
        };
        if row.club_id != club_id || row.cancelled_at_ms.is_some() {
            return Err(ClubScheduleError::NotFound);
        }
        guard
            .rsvps
            .entry(schedule_id)
            .or_default()
            .insert(user_id, (valid_status.to_owned(), now_ms));
        Ok(guard.to_view(&row, user_id, can_manage))
    }

    /// Soft-cancel an active schedule belonging to `club_id`.
    pub async fn cancel_schedule(
        &self,
        club_id: i64,
        schedule_id: i64,
        now_ms: i64,
    ) -> Result<(), ClubScheduleError> {
        if let Some(pg) = &self.pg {
            let cancelled = pg
                .cancel_schedule(schedule_id, club_id, now_ms)
                .await
                .map_err(ClubScheduleError::Internal)?;
            return if cancelled {
                Ok(())
            } else {
                Err(ClubScheduleError::NotFound)
            };
        }

        let mut guard = self.mem.lock().unwrap_or_else(|e| e.into_inner());
        let Some(row) = guard.schedules.get_mut(&schedule_id) else {
            return Err(ClubScheduleError::NotFound);
        };
        if row.club_id != club_id || row.cancelled_at_ms.is_some() {
            return Err(ClubScheduleError::NotFound);
        }
        row.cancelled_at_ms = Some(now_ms);
        Ok(())
    }

    /// Link a launched live table to an active schedule belonging to `club_id`.
    ///
    /// Enforces `club_id` tenant ownership so a launch in club A can never mutate club B's schedule.
    pub async fn mark_table_launched(
        &self,
        club_id: i64,
        schedule_id: i64,
        table_id: u64,
        now_ms: i64,
    ) -> Result<bool, ClubScheduleError> {
        let tid_i64 = i64::try_from(table_id).unwrap_or(i64::MAX);
        if let Some(pg) = &self.pg {
            return pg
                .mark_table_launched(schedule_id, club_id, tid_i64, now_ms)
                .await
                .map_err(ClubScheduleError::Internal);
        }
        let mut guard = self.mem.lock().unwrap_or_else(|e| e.into_inner());
        let Some(row) = guard.schedules.get_mut(&schedule_id) else {
            return Ok(false);
        };
        if row.club_id != club_id || row.cancelled_at_ms.is_some() || row.launched_table_id.is_some()
        {
            return Ok(false);
        }
        row.launched_table_id = Some(tid_i64);
        row.launched_at_ms = Some(now_ms);
        Ok(true)
    }

    /// Archive one-time schedules or roll weekly schedules forward when their linked table terminates.
    pub async fn on_table_terminated(&self, table_id: u64, now_ms: i64) -> u64 {
        let tid_i64 = i64::try_from(table_id).unwrap_or(i64::MAX);
        if let Some(pg) = &self.pg {
            match pg
                .complete_for_terminated_table(tid_i64, now_ms, WEEKLY_INTERVAL_MS)
                .await
            {
                Ok(n) => return n,
                Err(e) => {
                    tracing::warn!(table_id, error = %e, "failed to complete schedule for terminated table");
                    return 0;
                }
            }
        }
        let mut guard = self.mem.lock().unwrap_or_else(|e| e.into_inner());
        let matched: Vec<i64> = guard
            .schedules
            .values()
            .filter(|s| s.cancelled_at_ms.is_none() && s.launched_table_id == Some(tid_i64))
            .map(|s| s.id)
            .collect();
        let mut handled = 0u64;
        for id in matched {
            let mut clear_rsvps = false;
            if let Some(sched) = guard.schedules.get_mut(&id) {
                if sched.recurrence == "once" {
                    sched.cancelled_at_ms = Some(now_ms);
                } else {
                    sched.scheduled_start_ms =
                        advance_weekly_start_ms(sched.scheduled_start_ms, now_ms);
                    sched.launched_table_id = None;
                    sched.launched_at_ms = None;
                    sched.reminder_sent_for_ms = None;
                    clear_rsvps = true;
                }
                handled += 1;
            }
            if clear_rsvps {
                guard.rsvps.remove(&id);
            }
        }
        handled
    }

    /// Execute one bounded reconciliation + one-time expiry + reminder + weekly rollover tick.
    ///
    /// Returns `(reminders_sent, weekly_schedules_rolled_over)`.
    pub async fn run_reminder_and_rollover_tick(
        &self,
        hub: &NotificationHub,
        now_ms: i64,
    ) -> (usize, u64) {
        let mut reminders_sent = 0usize;

        if let Some(pg) = &self.pg {
            if let Err(e) = pg
                .reconcile_terminated_launched_tables(now_ms, WEEKLY_INTERVAL_MS)
                .await
            {
                tracing::warn!(error = %e, "failed to reconcile terminated launched schedules");
            }
            if let Err(e) = pg
                .expire_past_once_schedules(now_ms, ONE_TIME_EXPIRY_GRACE_MS)
                .await
            {
                tracing::warn!(error = %e, "failed to expire past one-time club schedules");
            }

            let due = match pg
                .list_due_reminders(now_ms, SCHEDULE_REMINDER_WINDOW_MS)
                .await
            {
                Ok(rows) => rows,
                Err(e) => {
                    tracing::warn!(error = %e, "failed to list due club game reminders");
                    Vec::new()
                }
            };

            for sched in due {
                let recipients = match pg.list_reminder_recipient_ids(sched.id).await {
                    Ok(ids) => ids,
                    Err(e) => {
                        tracing::warn!(schedule_id = sched.id, error = %e, "failed to list RSVP recipients");
                        continue;
                    }
                };
                match pg
                    .mark_reminder_sent(sched.id, sched.scheduled_start_ms)
                    .await
                {
                    Ok(true) => {}
                    Ok(false) => continue,
                    Err(e) => {
                        tracing::warn!(schedule_id = sched.id, error = %e, "failed to mark reminder sent");
                        continue;
                    }
                }
                if !recipients.is_empty() {
                    let club_id = u64::try_from(sched.club_id).ok();
                    let title = format!("Starting soon: {}", sched.title);
                    let body = format!(
                        "{} {}/{} Play Chips game starts in about 15 minutes.",
                        sched.variant, sched.small_blind, sched.big_blind
                    );
                    let payload = json!({
                        "schedule_id": sched.id,
                        "club_id": sched.club_id,
                        "scheduled_start_ms": sched.scheduled_start_ms,
                        "variant": sched.variant,
                    });
                    hub.notify_users(
                        recipients,
                        NOTIFICATION_KIND_REMINDER,
                        club_id,
                        None,
                        title,
                        body,
                        payload,
                    )
                    .await;
                    reminders_sent += 1;
                }
            }

            let rolled = match pg
                .rollover_expired_weekly(now_ms, WEEKLY_ROLLOVER_GRACE_MS, WEEKLY_INTERVAL_MS)
                .await
            {
                Ok(n) => n,
                Err(e) => {
                    tracing::warn!(error = %e, "failed to roll over expired weekly club schedules");
                    0
                }
            };
            return (reminders_sent, rolled);
        }

        // In-memory path: gather work under lock, drop lock before any `.await`.
        let (pending_notifications, rolled) = {
            let mut guard = self.mem.lock().unwrap_or_else(|e| e.into_inner());
            let upper = now_ms.saturating_add(SCHEDULE_REMINDER_WINDOW_MS);
            let mut to_notify: Vec<(ClubGameScheduleRow, Vec<u64>)> = Vec::new();
            let mut due_ids: Vec<(i64, i64)> = Vec::new();

            for sched in guard.schedules.values() {
                if sched.cancelled_at_ms.is_some() || sched.launched_table_id.is_some() {
                    continue;
                }
                if sched.scheduled_start_ms >= now_ms
                    && sched.scheduled_start_ms <= upper
                    && sched.reminder_sent_for_ms != Some(sched.scheduled_start_ms)
                {
                    due_ids.push((sched.id, sched.scheduled_start_ms));
                }
            }

            for (sched_id, start_ms) in due_ids {
                if let Some(sched) = guard.schedules.get_mut(&sched_id) {
                    sched.reminder_sent_for_ms = Some(start_ms);
                    let cloned = sched.clone();
                    let recipients = guard
                        .rsvps
                        .get(&sched_id)
                        .map(|m| {
                            m.iter()
                                .filter(|(_, (status, _))| status == "in" || status == "maybe")
                                .map(|(uid, _)| *uid)
                                .collect::<Vec<_>>()
                        })
                        .unwrap_or_default();
                    to_notify.push((cloned, recipients));
                }
            }

            let expiry_cutoff = now_ms.saturating_sub(ONE_TIME_EXPIRY_GRACE_MS);
            for sched in guard.schedules.values_mut() {
                if sched.cancelled_at_ms.is_none()
                    && sched.recurrence == "once"
                    && sched.launched_table_id.is_none()
                    && sched.scheduled_start_ms < expiry_cutoff
                {
                    sched.cancelled_at_ms = Some(now_ms);
                }
            }

            let cutoff = now_ms.saturating_sub(WEEKLY_ROLLOVER_GRACE_MS);
            let expired_ids: Vec<i64> = guard
                .schedules
                .values()
                .filter(|s| {
                    s.cancelled_at_ms.is_none()
                        && s.recurrence == "weekly"
                        && s.launched_table_id.is_none()
                        && s.scheduled_start_ms < cutoff
                })
                .map(|s| s.id)
                .collect();

            let mut rolled_count = 0u64;
            for id in expired_ids {
                if let Some(sched) = guard.schedules.get_mut(&id) {
                    sched.scheduled_start_ms =
                        advance_weekly_start_ms(sched.scheduled_start_ms, now_ms);
                    sched.reminder_sent_for_ms = None;
                    rolled_count += 1;
                }
                guard.rsvps.remove(&id);
            }

            (to_notify, rolled_count)
        };

        for (sched, recipients) in pending_notifications {
            if recipients.is_empty() {
                continue;
            }
            let club_id = u64::try_from(sched.club_id).ok();
            let title = format!("Starting soon: {}", sched.title);
            let body = format!(
                "{} {}/{} Play Chips game starts in about 15 minutes.",
                sched.variant, sched.small_blind, sched.big_blind
            );
            let payload = json!({
                "schedule_id": sched.id,
                "club_id": sched.club_id,
                "scheduled_start_ms": sched.scheduled_start_ms,
                "variant": sched.variant,
            });
            hub.notify_users(
                recipients,
                NOTIFICATION_KIND_REMINDER,
                club_id,
                None,
                title,
                body,
                payload,
            )
            .await;
            reminders_sent += 1;
        }

        (reminders_sent, rolled)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_input(start_ms: i64) -> CreateClubScheduleInput {
        CreateClubScheduleInput {
            title: "Friday Night Play Chips".to_owned(),
            variant: "NLH".to_owned(),
            small_blind: 10,
            big_blind: 20,
            max_seats: 6,
            scheduled_start_ms: start_ms,
            recurrence: "weekly".to_owned(),
            timezone: Some("America/Los_Angeles".to_owned()),
        }
    }

    #[test]
    fn validation_accepts_valid_input_and_trims_title() {
        let now = 1_700_000_000_000i64;
        let mut input = sample_input(now + 3_600_000);
        input.title = "  Sunday Deep Stack  ".to_owned();
        let valid = validate_create_schedule(&input, now).expect("should validate");
        assert_eq!(valid.title, "Sunday Deep Stack");
        assert_eq!(valid.variant, "NLH");
        assert_eq!(valid.recurrence, "weekly");
    }

    #[test]
    fn validation_rejects_bad_fields() {
        let now = 1_700_000_000_000i64;
        let base = sample_input(now + 3_600_000);

        let mut short_title = base.clone();
        short_title.title = " A ".to_owned();
        assert!(validate_create_schedule(&short_title, now).is_err());

        let mut long_title = base.clone();
        long_title.title = "x".repeat(81);
        assert!(validate_create_schedule(&long_title, now).is_err());

        let mut bad_variant = base.clone();
        bad_variant.variant = "STUD".to_owned();
        assert!(validate_create_schedule(&bad_variant, now).is_err());

        let mut bad_sb = base.clone();
        bad_sb.small_blind = 0;
        assert!(validate_create_schedule(&bad_sb, now).is_err());

        let mut bad_bb = base.clone();
        bad_bb.small_blind = 20;
        bad_bb.big_blind = 10;
        assert!(validate_create_schedule(&bad_bb, now).is_err());

        let mut bad_seats_low = base.clone();
        bad_seats_low.max_seats = 1;
        assert!(validate_create_schedule(&bad_seats_low, now).is_err());

        let mut bad_seats_high = base.clone();
        bad_seats_high.max_seats = 10;
        assert!(validate_create_schedule(&bad_seats_high, now).is_err());

        let mut past_start = base.clone();
        past_start.scheduled_start_ms = now - 60_000;
        assert!(validate_create_schedule(&past_start, now).is_err());

        let mut bad_rec = base;
        bad_rec.recurrence = "daily".to_owned();
        assert!(validate_create_schedule(&bad_rec, now).is_err());

        assert_eq!(validate_rsvp_status("in"), Ok("in"));
        assert_eq!(validate_rsvp_status("maybe"), Ok("maybe"));
        assert_eq!(validate_rsvp_status("out"), Ok("out"));
        assert!(validate_rsvp_status("going").is_err());
    }

    #[test]
    fn weekly_rollover_advances_into_future() {
        let now = 1_700_000_000_000i64;
        // 3 hours ago -> advances by 1 week
        let one_week_later = advance_weekly_start_ms(now - 3 * 3_600_000, now);
        assert_eq!(one_week_later, now - 3 * 3_600_000 + WEEKLY_INTERVAL_MS);
        assert!(one_week_later > now);

        // 2.5 weeks ago -> advances by 3 weeks
        let old = now - (2 * WEEKLY_INTERVAL_MS + WEEKLY_INTERVAL_MS / 2);
        let rolled = advance_weekly_start_ms(old, now);
        assert_eq!(rolled, old + 3 * WEEKLY_INTERVAL_MS);
        assert!(rolled > now);

        // Already in the future -> unchanged
        let future = now + 5_000;
        assert_eq!(advance_weekly_start_ms(future, now), future);
    }

    #[tokio::test]
    async fn reminder_window_and_weekly_rollover_tick_work_in_memory() {
        let svc = ClubScheduleService::in_memory();
        let hub = NotificationHub::in_memory();
        let now = 1_700_000_000_000i64;

        // Due in 10 minutes
        let created = svc
            .create_schedule(7, 1, &sample_input(now + 10 * 60_000), now)
            .await
            .expect("create due schedule");
        svc.rsvp_schedule(7, created.id, 10, "in", false, now)
            .await
            .expect("rsvp in");
        svc.rsvp_schedule(7, created.id, 11, "maybe", false, now)
            .await
            .expect("rsvp maybe");
        svc.rsvp_schedule(7, created.id, 12, "out", false, now)
            .await
            .expect("rsvp out");

        // Outside reminder window (2 hours out)
        let later = svc
            .create_schedule(7, 1, &sample_input(now + 120 * 60_000), now)
            .await
            .expect("create later schedule");
        svc.rsvp_schedule(7, later.id, 10, "in", false, now)
            .await
            .expect("rsvp later");

        let (sent, rolled) = svc.run_reminder_and_rollover_tick(&hub, now).await;
        assert_eq!(sent, 1);
        assert_eq!(rolled, 0);

        // Running tick again must not re-send for same start timestamp
        let (sent2, rolled2) = svc.run_reminder_and_rollover_tick(&hub, now).await;
        assert_eq!(sent2, 0);
        assert_eq!(rolled2, 0);

        // Advance time 3 hours past first schedule -> weekly rollover clears RSVPs
        let after_grace = now + 10 * 60_000 + WEEKLY_ROLLOVER_GRACE_MS + 1_000;
        let (_sent3, rolled3) = svc.run_reminder_and_rollover_tick(&hub, after_grace).await;
        assert_eq!(rolled3, 1);

        let list = svc.list_schedules(7, 10, false).await.expect("list");
        let rolled_sched = list.iter().find(|s| s.id == created.id).expect("found");
        assert_eq!(
            rolled_sched.scheduled_start_ms,
            created.scheduled_start_ms + WEEKLY_INTERVAL_MS
        );
        assert_eq!(rolled_sched.in_count, 0);
        assert_eq!(rolled_sched.maybe_count, 0);
        assert_eq!(rolled_sched.out_count, 0);
        assert_eq!(rolled_sched.viewer_rsvp, None);
    }

    #[tokio::test]
    async fn enforces_per_club_cap_of_20_active_schedules() {
        let svc = ClubScheduleService::in_memory();
        let now = 1_700_000_000_000i64;
        for i in 0..MAX_ACTIVE_SCHEDULES_PER_CLUB {
            svc.create_schedule(1, 1, &sample_input(now + (i as i64 + 1) * 60_000), now)
                .await
                .expect("create within cap");
        }
        let err = svc
            .create_schedule(1, 1, &sample_input(now + 999 * 60_000), now)
            .await
            .expect_err("21st should fail");
        assert!(matches!(err, ClubScheduleError::LimitExceeded(_)));
    }

    #[test]
    fn timezone_format_and_ics_rendering() {
        assert_eq!(normalize_timezone_format(None).unwrap(), "UTC");
        assert_eq!(normalize_timezone_format(Some("   ")).unwrap(), "UTC");
        assert_eq!(
            normalize_timezone_format(Some("America/Los_Angeles")).unwrap(),
            "America/Los_Angeles"
        );
        assert!(normalize_timezone_format(Some("../etc/passwd")).is_err());

        let ics = render_ics_calendar(
            "game-test@acekicker.app",
            "Friday, Play Chips",
            "Line 1\nLine 2; semi",
            1_798_261_200_000,
            2 * 3_600_000,
            true,
            "https://acekicker.app/game/ABCDEFGH",
            1_798_000_000_000,
        );
        assert!(ics.contains("BEGIN:VCALENDAR\r\n"));
        assert!(ics.contains("DTSTART:20261226T050000Z\r\n"));
        assert!(ics.contains("DTEND:20261226T070000Z\r\n"));
        assert!(ics.contains("RRULE:FREQ=WEEKLY\r\n"));
        assert!(ics.contains("SUMMARY:Friday\\, Play Chips\r\n"));
        assert!(ics.contains("DESCRIPTION:Line 1\\nLine 2\\; semi\r\n"));
        assert!(ics.contains("URL:https://acekicker.app/game/ABCDEFGH\r\n"));
        assert!(ics.contains("TRIGGER:-PT15M\r\n"));
        assert!(ics.ends_with("END:VCALENDAR\r\n"));
    }

    #[tokio::test]
    async fn update_schedule_preserves_invite_and_rsvps_resets_reminder_and_enforces_tenant() {
        let svc = ClubScheduleService::in_memory();
        let hub = NotificationHub::in_memory();
        let now = 1_700_000_000_000i64;

        // Create a schedule starting in 10 minutes so the reminder fires once.
        let created = svc
            .create_schedule(5, 1, &sample_input(now + 10 * 60_000), now)
            .await
            .expect("create");
        svc.rsvp_schedule(5, created.id, 10, "in", false, now)
            .await
            .expect("rsvp in");
        svc.rsvp_schedule(5, created.id, 11, "maybe", false, now)
            .await
            .expect("rsvp maybe");
        let (sent1, _) = svc.run_reminder_and_rollover_tick(&hub, now).await;
        assert_eq!(sent1, 1);

        // Cross-club update must return NotFound.
        let mut edit = sample_input(now + 2 * 3_600_000);
        edit.title = "Renamed Deep Stack".to_owned();
        edit.variant = "PLO4".to_owned();
        edit.small_blind = 25;
        edit.big_blind = 50;
        edit.max_seats = 8;
        edit.timezone = Some("Asia/Kolkata".to_owned());
        let wrong_club = svc.update_schedule(99, created.id, 1, &edit, now).await;
        assert!(matches!(wrong_club, Err(ClubScheduleError::NotFound)));

        // Valid update preserves invite_code and RSVPs, sets time_changed = true, resets reminder.
        let (updated, time_changed) = svc
            .update_schedule(5, created.id, 1, &edit, now)
            .await
            .expect("update");
        assert!(time_changed);
        assert_eq!(updated.invite_code, created.invite_code);
        assert_eq!(updated.title, "Renamed Deep Stack");
        assert_eq!(updated.variant, "PLO4");
        assert_eq!(updated.small_blind, 25);
        assert_eq!(updated.big_blind, 50);
        assert_eq!(updated.max_seats, 8);
        assert_eq!(updated.timezone, "Asia/Kolkata");
        assert_eq!(updated.in_count, 1);
        assert_eq!(updated.maybe_count, 1);
        assert_eq!(svc.list_rsvp_recipient_ids(created.id).await.len(), 2);

        // Title-only edit keeps time_changed = false.
        let mut title_only = edit.clone();
        title_only.title = "Renamed Again".to_owned();
        let (updated2, time_changed2) = svc
            .update_schedule(5, created.id, 1, &title_only, now)
            .await
            .expect("title-only update");
        assert!(!time_changed2);
        assert_eq!(updated2.title, "Renamed Again");

        // Reminder fires again at the newly rescheduled time.
        let (sent2, _) = svc
            .run_reminder_and_rollover_tick(&hub, updated.scheduled_start_ms - 5 * 60_000)
            .await;
        assert_eq!(sent2, 1);

        // Cancelled schedule cannot be updated.
        svc.cancel_schedule(5, created.id, now).await.expect("cancel");
        let after_cancel = svc.update_schedule(5, created.id, 1, &title_only, now).await;
        assert!(matches!(after_cancel, Err(ClubScheduleError::NotFound)));
    }

    #[tokio::test]
    async fn one_time_schedule_expires_after_2h_and_live_table_lifecycle() {
        let svc = ClubScheduleService::in_memory();
        let hub = NotificationHub::in_memory();
        let now = 1_800_000_000_000i64;

        let mut once_input = sample_input(now + 10 * 60_000);
        once_input.recurrence = "once".to_owned();
        let once_sched = svc.create_schedule(7, 1, &once_input, now).await.expect("once");
        let once_exp_sched = svc
            .create_schedule(7, 1, &once_input, now)
            .await
            .expect("once exp");
        let weekly_sched = svc
            .create_schedule(7, 1, &sample_input(now + 10 * 60_000), now)
            .await
            .expect("weekly");
        svc.rsvp_schedule(7, weekly_sched.id, 10, "in", false, now)
            .await
            .expect("rsvp");

        // Cross-club launch link must be ignored.
        assert!(!svc
            .mark_table_launched(999, once_sched.id, 501, now)
            .await
            .expect("cross club"));
        // Same-club launch links cleanly.
        assert!(svc
            .mark_table_launched(7, once_sched.id, 501, now)
            .await
            .expect("link once"));
        assert!(svc
            .mark_table_launched(7, weekly_sched.id, 502, now)
            .await
            .expect("link weekly"));

        // Reminders skip already-launched schedules.
        let (sent, rolled) = svc.run_reminder_and_rollover_tick(&hub, now).await;
        assert_eq!(sent, 0);
        assert_eq!(rolled, 0);

        // Within 2h grace: unlaunched once schedule is still visible.
        let within_grace = now + 10 * 60_000 + ONE_TIME_EXPIRY_GRACE_MS - 1_000;
        let list_within = svc.list_schedules_at(7, 10, false, within_grace).await.expect("list");
        assert!(list_within.iter().any(|s| s.id == once_exp_sched.id));
        assert!(list_within.iter().any(|s| s.id == once_sched.id && s.launched_table_id == Some(501)));

        // Past 2h grace: unlaunched once schedule disappears and expires on tick,
        // while live linked once & weekly schedules stay visible and un-rolled.
        let after_grace = now + 10 * 60_000 + ONE_TIME_EXPIRY_GRACE_MS + 1_000;
        let (_, rolled_after) = svc.run_reminder_and_rollover_tick(&hub, after_grace).await;
        assert_eq!(rolled_after, 0);
        let list_after = svc.list_schedules_at(7, 10, false, after_grace).await.expect("list");
        assert!(!list_after.iter().any(|s| s.id == once_exp_sched.id));
        assert!(list_after.iter().any(|s| s.id == once_sched.id && s.launched_table_id == Some(501)));
        assert!(list_after.iter().any(|s| s.id == weekly_sched.id && s.launched_table_id == Some(502)));

        // Terminating linked tables archives once schedule and rolls weekly schedule forward clearing RSVPs.
        assert_eq!(svc.on_table_terminated(501, after_grace).await, 1);
        assert_eq!(svc.on_table_terminated(502, after_grace).await, 1);
        let list_done = svc.list_schedules_at(7, 10, false, after_grace).await.expect("list");
        assert!(!list_done.iter().any(|s| s.id == once_sched.id));
        let rolled_weekly = list_done
            .iter()
            .find(|s| s.id == weekly_sched.id)
            .expect("weekly kept");
        assert_eq!(rolled_weekly.launched_table_id, None);
        assert_eq!(
            rolled_weekly.scheduled_start_ms,
            weekly_sched.scheduled_start_ms + WEEKLY_INTERVAL_MS
        );
        assert_eq!(rolled_weekly.in_count, 0);
    }
}
