//! India Online Gaming compliance controls: non-blocking session play-time reminders
//! and Tier-1 Grievance Redressal ticket tracking with SLA metadata.

use std::collections::HashMap;
use std::fmt;

use crate::types::{AuthError, Timestamp, UserId};

/// Configuration for non-blocking continuous session play-time reminders (default 2–3 hr).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlayTimeReminderConfig {
    /// Continuous session duration before emitting the first break reminder (default: `7200`s = 2 hr).
    pub first_reminder_secs: u64,
    /// Interval between subsequent break reminders after the first (default: `3600`s = 1 hr).
    pub repeat_interval_secs: u64,
    /// Inactivity gap after which a user's continuous session timer resets (default: `900`s = 15 min).
    pub inactivity_reset_secs: u64,
}

impl Default for PlayTimeReminderConfig {
    fn default() -> Self {
        Self {
            first_reminder_secs: 2 * 3600,
            repeat_interval_secs: 3600,
            inactivity_reset_secs: 900,
        }
    }
}

/// Non-blocking session play-time reminder state returned to clients.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlayTimeReminderStatus {
    /// Continuous active play duration in seconds for the current session.
    pub continuous_duration_secs: u64,
    /// True when a break reminder flag is active and awaiting client acknowledgement.
    pub reminder_due: bool,
    /// Human-readable reminder message when `reminder_due` is true.
    pub reminder_message: Option<String>,
    /// Total reminders emitted during the current continuous session.
    pub reminders_emitted: u32,
}

#[derive(Debug, Clone)]
struct UserSessionPlayState {
    session_started_at: Timestamp,
    last_activity_at: Timestamp,
    next_threshold_secs: u64,
    reminders_emitted: u32,
    pending_reminder: bool,
}

/// Tracks continuous gameplay duration per user and emits non-blocking break reminder flags.
pub struct SessionPlayTracker {
    config: PlayTimeReminderConfig,
    sessions: HashMap<UserId, UserSessionPlayState>,
}

impl SessionPlayTracker {
    /// Creates a new [`SessionPlayTracker`] with the given configuration.
    #[must_use]
    pub fn new(config: PlayTimeReminderConfig) -> Self {
        Self {
            config,
            sessions: HashMap::new(),
        }
    }

    /// Records active play activity at `now` and evaluates whether a reminder flag should be emitted.
    pub fn record_heartbeat(&mut self, user_id: UserId, now: Timestamp) -> PlayTimeReminderStatus {
        let first = self.config.first_reminder_secs.max(1);
        let repeat = self.config.repeat_interval_secs.max(1);
        let reset_gap = self.config.inactivity_reset_secs;

        let state = self
            .sessions
            .entry(user_id)
            .or_insert_with(|| UserSessionPlayState {
                session_started_at: now,
                last_activity_at: now,
                next_threshold_secs: first,
                reminders_emitted: 0,
                pending_reminder: false,
            });

        // Reset continuous session if user took an adequate break.
        if now.as_secs().saturating_sub(state.last_activity_at.as_secs()) >= reset_gap {
            state.session_started_at = now;
            state.next_threshold_secs = first;
            state.reminders_emitted = 0;
            state.pending_reminder = false;
        }

        state.last_activity_at = now;
        let duration = now.as_secs().saturating_sub(state.session_started_at.as_secs());

        while duration >= state.next_threshold_secs {
            state.reminders_emitted = state.reminders_emitted.saturating_add(1);
            state.pending_reminder = true;
            state.next_threshold_secs = state.next_threshold_secs.saturating_add(repeat);
        }

        let reminder_message = if state.pending_reminder {
            let hours = duration / 3600;
            let mins = (duration % 3600) / 60;
            Some(format!(
                "You have been playing continuously for {hours}h {mins}m. Consider taking a short break."
            ))
        } else {
            None
        };

        PlayTimeReminderStatus {
            continuous_duration_secs: duration,
            reminder_due: state.pending_reminder,
            reminder_message,
            reminders_emitted: state.reminders_emitted,
        }
    }

    /// Clears the active pending reminder flag once the client dismisses/acknowledges it.
    pub fn acknowledge_reminder(&mut self, user_id: UserId) {
        if let Some(state) = self.sessions.get_mut(&user_id) {
            state.pending_reminder = false;
        }
    }

    /// Ends the active play session for `user_id`.
    pub fn end_session(&mut self, user_id: UserId) {
        self.sessions.remove(&user_id);
    }
}

/// Published Grievance Officer contact metadata required under India IT & Online Gaming rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrievanceOfficerContact {
    /// Full name of the designated Grievance Officer.
    pub name: String,
    /// Official title / designation.
    pub designation: String,
    /// Dedicated grievance redressal email address.
    pub email: String,
    /// Registered Indian corporate / correspondence address.
    pub address: String,
    /// Published support working hours (e.g., `"Mon-Sat, 10:00-18:00 IST"`).
    pub working_hours: String,
}

impl Default for GrievanceOfficerContact {
    fn default() -> Self {
        Self {
            name: "Designated Grievance Officer".to_owned(),
            designation: "Tier-1 Grievance Redressal Officer".to_owned(),
            email: "grievance@clubpoker.example".to_owned(),
            address: "Level 4, BKC Business Park, Mumbai 400051, Maharashtra, India".to_owned(),
            working_hours: "Mon-Sat, 10:00-18:00 IST".to_owned(),
        }
    }
}

/// Unique Tier-1 Grievance ticket identifier.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct GrievanceTicketId(pub String);

impl GrievanceTicketId {
    /// Returns the ticket ID string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for GrievanceTicketId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Statutory grievance / user support categories.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrievanceCategory {
    /// Account login, OTP, or OIDC access issue.
    AccountAccess,
    /// 18+ age verification dispute or update request.
    AgeVerification,
    /// Player harassment, abuse, or safety escalation.
    AbuseOrSafety,
    /// Appeal against a moderation action or global suspension.
    ModerationAppeal,
    /// Data privacy, deletion, or Apple/Google account unlink request.
    PrivacyAndData,
    /// Technical fault or host Hosting Credit support issue.
    TechnicalOrBilling,
    /// Other compliance or regulatory inquiry.
    ComplianceOther,
}

/// SLA tracking status for a Tier-1 Grievance ticket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrievanceSlaStatus {
    /// Ticket submitted; acknowledgement due within 24 hours.
    Submitted,
    /// Ticket acknowledged within SLA; resolution due within 15 days.
    Acknowledged,
    /// Under active investigation by Grievance Officer / support team.
    InReview,
    /// Resolution communicated to the complainant.
    Resolved,
    /// Ticket closed after resolution.
    Closed,
}

/// Request payload for submitting a Tier-1 Grievance ticket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubmitGrievanceRequest {
    /// Authenticated user filing the grievance.
    pub user_id: UserId,
    /// Grievance category.
    pub category: GrievanceCategory,
    /// Short subject line (3..=120 chars).
    pub subject: String,
    /// Detailed grievance description (10..=4000 chars).
    pub description: String,
}

/// Persisted Tier-1 Grievance Redressal ticket record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrievanceTicket {
    /// Unique Ticket ID (e.g., `"GRV-000001"`).
    pub ticket_id: GrievanceTicketId,
    /// User who filed the grievance.
    pub user_id: UserId,
    /// Grievance category.
    pub category: GrievanceCategory,
    /// Short subject summary.
    pub subject: String,
    /// Detailed description.
    pub description: String,
    /// Current SLA lifecycle status.
    pub status: GrievanceSlaStatus,
    /// Creation timestamp.
    pub created_at: Timestamp,
    /// Timestamp when the ticket was acknowledged.
    pub acknowledged_at: Option<Timestamp>,
    /// Timestamp when the ticket was resolved.
    pub resolved_at: Option<Timestamp>,
    /// Statutory 24-hour acknowledgement SLA deadline.
    pub ack_due_at: Timestamp,
    /// Statutory 15-day resolution SLA deadline.
    pub resolution_due_at: Timestamp,
    /// Resolution summary recorded by the Grievance Officer.
    pub resolution_notes: Option<String>,
    /// Snapshot of published Grievance Officer contact details attached to the ticket.
    pub officer_contact: GrievanceOfficerContact,
}

impl GrievanceTicket {
    /// Returns `true` if the 24-hour acknowledgement SLA has been missed at `now`.
    #[must_use]
    pub fn is_ack_sla_breached(&self, now: Timestamp) -> bool {
        self.acknowledged_at.is_none()
            && matches!(self.status, GrievanceSlaStatus::Submitted)
            && now > self.ack_due_at
    }

    /// Returns `true` if the 15-day resolution SLA has been missed at `now`.
    #[must_use]
    pub fn is_resolution_sla_breached(&self, now: Timestamp) -> bool {
        self.resolved_at.is_none()
            && !matches!(
                self.status,
                GrievanceSlaStatus::Resolved | GrievanceSlaStatus::Closed
            )
            && now > self.resolution_due_at
    }
}

/// 24 hours in seconds (statutory acknowledgement SLA).
pub const GRIEVANCE_ACK_SLA_SECS: u64 = 24 * 3600;
/// 15 days in seconds (statutory resolution SLA).
pub const GRIEVANCE_RESOLUTION_SLA_SECS: u64 = 15 * 24 * 3600;

/// In-memory store managing Tier-1 Grievance Redressal tickets and officer metadata.
pub struct GrievanceRegistry {
    officer_contact: GrievanceOfficerContact,
    tickets: HashMap<GrievanceTicketId, GrievanceTicket>,
    next_seq: u64,
}

impl GrievanceRegistry {
    /// Creates a new [`GrievanceRegistry`] with the given officer contact metadata.
    #[must_use]
    pub fn new(officer_contact: GrievanceOfficerContact) -> Self {
        Self {
            officer_contact,
            tickets: HashMap::new(),
            next_seq: 0,
        }
    }

    /// Returns the published Grievance Officer contact metadata.
    #[must_use]
    pub fn officer_contact(&self) -> &GrievanceOfficerContact {
        &self.officer_contact
    }

    /// Submits a new Tier-1 Grievance ticket.
    pub fn submit(
        &mut self,
        req: SubmitGrievanceRequest,
        now: Timestamp,
    ) -> Result<GrievanceTicket, AuthError> {
        let subject = req.subject.trim();
        let desc = req.description.trim();
        if subject.chars().count() < 3 || subject.chars().count() > 120 {
            return Err(AuthError::InvalidComplianceInput(
                "grievance subject must be 3..=120 characters".to_owned(),
            ));
        }
        if desc.chars().count() < 10 || desc.chars().count() > 4000 {
            return Err(AuthError::InvalidComplianceInput(
                "grievance description must be 10..=4000 characters".to_owned(),
            ));
        }

        self.next_seq += 1;
        let ticket_id = GrievanceTicketId(format!("GRV-{:06}", self.next_seq));
        let ticket = GrievanceTicket {
            ticket_id: ticket_id.clone(),
            user_id: req.user_id,
            category: req.category,
            subject: subject.to_owned(),
            description: desc.to_owned(),
            status: GrievanceSlaStatus::Submitted,
            created_at: now,
            acknowledged_at: None,
            resolved_at: None,
            ack_due_at: now.saturating_add_secs(GRIEVANCE_ACK_SLA_SECS),
            resolution_due_at: now.saturating_add_secs(GRIEVANCE_RESOLUTION_SLA_SECS),
            resolution_notes: None,
            officer_contact: self.officer_contact.clone(),
        };
        self.tickets.insert(ticket_id, ticket.clone());
        Ok(ticket)
    }

    /// Marks a submitted grievance ticket as acknowledged.
    pub fn acknowledge(
        &mut self,
        ticket_id: &GrievanceTicketId,
        now: Timestamp,
    ) -> Result<GrievanceTicket, AuthError> {
        let ticket = self
            .tickets
            .get_mut(ticket_id)
            .ok_or_else(|| AuthError::GrievanceNotFound(ticket_id.0.clone()))?;
        match ticket.status {
            GrievanceSlaStatus::Submitted => {
                ticket.status = GrievanceSlaStatus::Acknowledged;
                ticket.acknowledged_at = Some(now);
                Ok(ticket.clone())
            }
            _ => Err(AuthError::InvalidGrievanceTransition(format!(
                "cannot acknowledge ticket in status {:?}",
                ticket.status
            ))),
        }
    }

    /// Moves an acknowledged ticket to `InReview`.
    pub fn mark_in_review(
        &mut self,
        ticket_id: &GrievanceTicketId,
    ) -> Result<GrievanceTicket, AuthError> {
        let ticket = self
            .tickets
            .get_mut(ticket_id)
            .ok_or_else(|| AuthError::GrievanceNotFound(ticket_id.0.clone()))?;
        match ticket.status {
            GrievanceSlaStatus::Acknowledged => {
                ticket.status = GrievanceSlaStatus::InReview;
                Ok(ticket.clone())
            }
            _ => Err(AuthError::InvalidGrievanceTransition(format!(
                "cannot move ticket in status {:?} to InReview",
                ticket.status
            ))),
        }
    }

    /// Resolves a grievance ticket with officer resolution notes.
    pub fn resolve(
        &mut self,
        ticket_id: &GrievanceTicketId,
        resolution_notes: &str,
        now: Timestamp,
    ) -> Result<GrievanceTicket, AuthError> {
        let notes = resolution_notes.trim();
        if notes.is_empty() {
            return Err(AuthError::InvalidComplianceInput(
                "resolution_notes cannot be empty".to_owned(),
            ));
        }
        let ticket = self
            .tickets
            .get_mut(ticket_id)
            .ok_or_else(|| AuthError::GrievanceNotFound(ticket_id.0.clone()))?;
        match ticket.status {
            GrievanceSlaStatus::Submitted
            | GrievanceSlaStatus::Acknowledged
            | GrievanceSlaStatus::InReview => {
                if ticket.acknowledged_at.is_none() {
                    ticket.acknowledged_at = Some(now);
                }
                ticket.status = GrievanceSlaStatus::Resolved;
                ticket.resolved_at = Some(now);
                ticket.resolution_notes = Some(notes.to_owned());
                Ok(ticket.clone())
            }
            _ => Err(AuthError::InvalidGrievanceTransition(format!(
                "cannot resolve ticket in status {:?}",
                ticket.status
            ))),
        }
    }

    /// Closes a resolved grievance ticket.
    pub fn close(&mut self, ticket_id: &GrievanceTicketId) -> Result<GrievanceTicket, AuthError> {
        let ticket = self
            .tickets
            .get_mut(ticket_id)
            .ok_or_else(|| AuthError::GrievanceNotFound(ticket_id.0.clone()))?;
        match ticket.status {
            GrievanceSlaStatus::Resolved => {
                ticket.status = GrievanceSlaStatus::Closed;
                Ok(ticket.clone())
            }
            _ => Err(AuthError::InvalidGrievanceTransition(format!(
                "cannot close ticket in status {:?}",
                ticket.status
            ))),
        }
    }

    /// Fetches a ticket by ID.
    #[must_use]
    pub fn get(&self, ticket_id: &GrievanceTicketId) -> Option<GrievanceTicket> {
        self.tickets.get(ticket_id).cloned()
    }

    /// Lists all grievance tickets filed by `user_id`, sorted by ticket ID.
    #[must_use]
    pub fn list_for_user(&self, user_id: UserId) -> Vec<GrievanceTicket> {
        let mut list: Vec<GrievanceTicket> = self
            .tickets
            .values()
            .filter(|t| t.user_id == user_id)
            .cloned()
            .collect();
        list.sort_by(|a, b| a.ticket_id.cmp(&b.ticket_id));
        list
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn play_time_reminder_triggers_and_resets_after_break() {
        let mut tracker = SessionPlayTracker::new(PlayTimeReminderConfig::default());
        let uid = UserId(10);
        let t0 = Timestamp::from_secs(100_000);

        // Start session and send heartbeats every 10 minutes (< 15m inactivity reset gap)
        let s0 = tracker.record_heartbeat(uid, t0);
        assert!(!s0.reminder_due);
        assert_eq!(s0.continuous_duration_secs, 0);

        for mins in (10..=110).step_by(10) {
            let s = tracker.record_heartbeat(uid, t0.saturating_add_secs(mins * 60));
            assert!(!s.reminder_due);
        }

        // 1h 59m: still no reminder
        let s1 = tracker.record_heartbeat(uid, t0.saturating_add_secs(7140));
        assert!(!s1.reminder_due);

        // 2h 00m: first reminder fires
        let s2 = tracker.record_heartbeat(uid, t0.saturating_add_secs(7200));
        assert!(s2.reminder_due);
        assert_eq!(s2.reminders_emitted, 1);
        assert!(s2.reminder_message.is_some());

        // Acknowledge clears pending flag
        tracker.acknowledge_reminder(uid);
        let s3 = tracker.record_heartbeat(uid, t0.saturating_add_secs(7260));
        assert!(!s3.reminder_due);

        // 20 min break (>= 15 min reset gap) resets continuous counter
        let s4 = tracker.record_heartbeat(uid, t0.saturating_add_secs(7260 + 1200));
        assert_eq!(s4.continuous_duration_secs, 0);
        assert_eq!(s4.reminders_emitted, 0);
    }

    #[test]
    fn grievance_lifecycle_and_sla_checks() {
        let mut reg = GrievanceRegistry::new(GrievanceOfficerContact::default());
        let t0 = Timestamp::from_secs(50_000);
        let ticket = reg
            .submit(
                SubmitGrievanceRequest {
                    user_id: UserId(1),
                    category: GrievanceCategory::AccountAccess,
                    subject: "Cannot login with +91 OTP".to_owned(),
                    description: "OTP delivery timed out twice on Airtel network.".to_owned(),
                },
                t0,
            )
            .expect("submit");

        assert_eq!(ticket.status, GrievanceSlaStatus::Submitted);
        assert!(!ticket.is_ack_sla_breached(t0.saturating_add_secs(3600)));
        assert!(ticket.is_ack_sla_breached(t0.saturating_add_secs(GRIEVANCE_ACK_SLA_SECS + 1)));

        let acked = reg
            .acknowledge(&ticket.ticket_id, t0.saturating_add_secs(600))
            .expect("ack");
        assert_eq!(acked.status, GrievanceSlaStatus::Acknowledged);
        assert!(!acked.is_ack_sla_breached(t0.saturating_add_secs(GRIEVANCE_ACK_SLA_SECS + 100)));

        let resolved = reg
            .resolve(
                &ticket.ticket_id,
                "Verified DLT route; user confirmed login success.",
                t0.saturating_add_secs(1200),
            )
            .expect("resolve");
        assert_eq!(resolved.status, GrievanceSlaStatus::Resolved);
        assert!(!resolved.is_resolution_sla_breached(t0.saturating_add_secs(GRIEVANCE_RESOLUTION_SLA_SECS + 100)));

        let closed = reg.close(&ticket.ticket_id).expect("close");
        assert_eq!(closed.status, GrievanceSlaStatus::Closed);
        assert!(reg.acknowledge(&ticket.ticket_id, t0).is_err());
    }
}
