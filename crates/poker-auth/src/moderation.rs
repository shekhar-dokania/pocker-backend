//! UGC profanity filtering, Mute/Block social safety lists, and Abuse Reporting.

use std::collections::{HashMap, HashSet};

use crate::types::{AuthError, ClubId, TableId, Timestamp, UserId};

/// Target surface where user-generated text appears, governing length and formatting rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModerationContext {
    /// Player display name / club nickname (2..=24 chars, single line).
    DisplayName,
    /// Private club name (3..=40 chars, single line).
    ClubName,
    /// Pinned club admin announcement (1..=280 chars, multi-line allowed).
    Announcement,
    /// Optional table chat message (1..=200 chars, single line).
    TableChat,
}

impl ModerationContext {
    const fn bounds(self) -> (usize, usize, bool) {
        match self {
            Self::DisplayName => (2, 24, false),
            Self::ClubName => (3, 40, false),
            Self::Announcement => (1, 280, true),
            Self::TableChat => (1, 200, false),
        }
    }
}

const DEFAULT_BLOCKED_TERMS: &[&str] = &[
    "fuck",
    "fucker",
    "fucking",
    "shit",
    "bitch",
    "asshole",
    "bastard",
    "cunt",
    "dick",
    "pussy",
    "whore",
    "slut",
    "nigger",
    "nigga",
    "faggot",
    "retard",
    "madarchod",
    "behenchod",
    "bhenchod",
    "chutiya",
    "bhosdike",
    "gandu",
    "harami",
    "kamina",
    "randi",
];

/// Configurable UGC text moderation filter applied to club names, announcements, nicknames, and chat.
#[derive(Debug, Clone)]
pub struct ModerationFilter {
    blocked_terms: HashSet<String>,
}

impl Default for ModerationFilter {
    fn default() -> Self {
        Self::new()
    }
}

impl ModerationFilter {
    /// Creates a [`ModerationFilter`] seeded with the default profanity/slur blocklist.
    #[must_use]
    pub fn new() -> Self {
        let blocked_terms = DEFAULT_BLOCKED_TERMS
            .iter()
            .map(|t| (*t).to_owned())
            .collect();
        Self { blocked_terms }
    }

    /// Creates a [`ModerationFilter`] with additional custom blocked terms (lowercased).
    #[must_use]
    pub fn with_extra_terms<I, S>(extra: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut filter = Self::new();
        for term in extra {
            let norm = term.as_ref().trim().to_ascii_lowercase();
            if !norm.is_empty() {
                filter.blocked_terms.insert(norm);
            }
        }
        filter
    }

    /// Validates `text` with [`ModerationContext::TableChat`] using the default filter.
    pub fn sanitize_or_reject_default(text: &str) -> Result<String, AuthError> {
        Self::new().sanitize_or_reject(text, ModerationContext::TableChat)
    }

    /// Validates, trims, and checks `text` against length, control-char, and profanity rules.
    ///
    /// Returns normalized clean text on success, or [`AuthError::ModerationRejected`] if the text
    /// violates UGC policy.
    pub fn sanitize_or_reject(
        &self,
        text: &str,
        context: ModerationContext,
    ) -> Result<String, AuthError> {
        let sanitized: String = text
            .chars()
            .filter(|c| !is_zero_width(*c))
            .collect::<String>()
            .trim()
            .to_owned();

        let (min_len, max_len, allow_newlines) = context.bounds();
        let char_count = sanitized.chars().count();
        if char_count < min_len {
            return Err(AuthError::ModerationRejected {
                reason: format!("text too short (min {min_len} chars)"),
            });
        }
        if char_count > max_len {
            return Err(AuthError::ModerationRejected {
                reason: format!("text too long (max {max_len} chars)"),
            });
        }

        for ch in sanitized.chars() {
            if ch == '\n' && allow_newlines {
                continue;
            }
            if ch.is_control() {
                return Err(AuthError::ModerationRejected {
                    reason: "control characters are not permitted".to_owned(),
                });
            }
        }

        if self.contains_profanity(&sanitized) {
            return Err(AuthError::ModerationRejected {
                reason: "text contains prohibited profanity or abuse".to_owned(),
            });
        }

        Ok(sanitized)
    }

    /// Returns `true` if `text` matches any blocked term after normalization and evasion checks.
    #[must_use]
    pub fn contains_profanity(&self, text: &str) -> bool {
        // 1. Word-token check with leetspeak normalization & repeated-char collapsing.
        let mut token = String::new();
        let mut single_letters = String::new();

        for ch in text.chars() {
            if let Some(norm) = normalize_alnum_or_leet(ch) {
                token.push(norm);
            } else {
                if token.len() == 1 {
                    single_letters.push_str(&token);
                } else {
                    if !single_letters.is_empty() {
                        if self.matches_term(&single_letters) {
                            return true;
                        }
                        single_letters.clear();
                    }
                    if !token.is_empty() && self.matches_term(&token) {
                        return true;
                    }
                }
                token.clear();
            }
        }

        if token.len() == 1 {
            single_letters.push_str(&token);
        } else if !token.is_empty() && self.matches_term(&token) {
            return true;
        }
        !single_letters.is_empty() && self.matches_term(&single_letters)
    }

    fn matches_term(&self, normalized_token: &str) -> bool {
        if self.blocked_terms.contains(normalized_token) {
            return true;
        }
        let collapsed = collapse_repeats(normalized_token);
        if self.blocked_terms.contains(&collapsed) {
            return true;
        }
        // Check long blocked stems inside compound tokens (only stems >= 5 chars to avoid Scunthorpe).
        self.blocked_terms
            .iter()
            .any(|term| term.len() >= 5 && (normalized_token.contains(term.as_str()) || collapsed.contains(term.as_str())))
    }
}

fn is_zero_width(ch: char) -> bool {
    matches!(
        ch,
        '\u{200B}' | '\u{200C}' | '\u{200D}' | '\u{FEFF}' | '\u{00AD}'
    )
}

fn normalize_alnum_or_leet(ch: char) -> Option<char> {
    match ch {
        '0' => Some('o'),
        '1' | '!' => Some('i'),
        '3' => Some('e'),
        '4' | '@' => Some('a'),
        '5' | '$' => Some('s'),
        '7' => Some('t'),
        c if c.is_ascii_alphanumeric() => Some(c.to_ascii_lowercase()),
        _ => None,
    }
}

fn collapse_repeats(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev: Option<char> = None;
    for ch in s.chars() {
        if Some(ch) != prev {
            out.push(ch);
            prev = Some(ch);
        }
    }
    out
}

/// Classification categories for user abuse reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbuseCategory {
    /// Targeted harassment or bullying.
    Harassment,
    /// Profanity or offensive UGC.
    Profanity,
    /// Hate speech or discriminatory abuse.
    HateSpeech,
    /// Unsolicited spam or commercial solicitation.
    Spam,
    /// Impersonation of another player, host, or staff member.
    Impersonation,
    /// Suspected underage player (< 18 years old).
    UnderageSuspicion,
    /// Any other safety or policy concern.
    Other,
}

/// Lifecycle status of an abuse report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbuseReportStatus {
    /// Newly submitted and awaiting moderator triage.
    Open,
    /// Currently being reviewed by safety operations.
    UnderReview,
    /// Moderator action (warning/mute/suspension) was taken.
    ActionTaken,
    /// Closed with no violation found.
    Dismissed,
}

/// Input payload for filing an abuse report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportAbuseRequest {
    /// User submitting the report.
    pub reporter_id: UserId,
    /// Reported user account.
    pub target_user_id: UserId,
    /// Optional table context where the incident occurred.
    pub table_id: Option<TableId>,
    /// Optional club context where the incident occurred.
    pub club_id: Option<ClubId>,
    /// Abuse classification category.
    pub category: AbuseCategory,
    /// Description provided by the reporter.
    pub description: String,
    /// Optional referenced chat/message IDs.
    pub evidence_message_ids: Vec<String>,
}

/// Recorded abuse report for safety review and auditability.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AbuseReport {
    /// Unique report identifier (e.g., `"ABR-000001"`).
    pub report_id: String,
    /// User who submitted the report.
    pub reporter_id: UserId,
    /// Reported user.
    pub target_user_id: UserId,
    /// Optional table context.
    pub table_id: Option<TableId>,
    /// Optional club context.
    pub club_id: Option<ClubId>,
    /// Abuse category.
    pub category: AbuseCategory,
    /// Reporter's description.
    pub description: String,
    /// Referenced message IDs.
    pub evidence_message_ids: Vec<String>,
    /// Current review status.
    pub status: AbuseReportStatus,
    /// Creation timestamp.
    pub created_at: Timestamp,
}

/// In-memory store for per-user mute lists and abuse reports.
#[derive(Default)]
pub struct ModerationStore {
    muted_by_user: HashMap<UserId, HashSet<UserId>>,
    reports: Vec<AbuseReport>,
    next_report_seq: u64,
}

impl ModerationStore {
    /// Creates a new [`ModerationStore`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Mutes `target_user_id` for `viewer_id`.
    pub fn mute(&mut self, viewer_id: UserId, target_user_id: UserId) -> Result<(), AuthError> {
        if viewer_id == target_user_id {
            return Err(AuthError::InvalidModerationAction(
                "cannot mute yourself".to_owned(),
            ));
        }
        self.muted_by_user
            .entry(viewer_id)
            .or_default()
            .insert(target_user_id);
        Ok(())
    }

    /// Unmutes `target_user_id` for `viewer_id`.
    pub fn unmute(&mut self, viewer_id: UserId, target_user_id: UserId) {
        if let Some(set) = self.muted_by_user.get_mut(&viewer_id) {
            set.remove(&target_user_id);
        }
    }

    /// Returns `true` if `viewer_id` has muted `target_user_id`.
    #[must_use]
    pub fn is_muted(&self, viewer_id: UserId, target_user_id: UserId) -> bool {
        self.muted_by_user
            .get(&viewer_id)
            .is_some_and(|set| set.contains(&target_user_id))
    }

    /// Returns all user IDs muted by `viewer_id`.
    #[must_use]
    pub fn muted_users(&self, viewer_id: UserId) -> Vec<UserId> {
        let mut list: Vec<UserId> = self
            .muted_by_user
            .get(&viewer_id)
            .map(|set| set.iter().copied().collect())
            .unwrap_or_default();
        list.sort_unstable();
        list
    }

    /// Files an abuse report and returns the persisted [`AbuseReport`].
    pub fn file_report(
        &mut self,
        req: ReportAbuseRequest,
        now: Timestamp,
    ) -> Result<AbuseReport, AuthError> {
        if req.reporter_id == req.target_user_id {
            return Err(AuthError::InvalidModerationAction(
                "cannot report yourself".to_owned(),
            ));
        }
        let desc = req.description.trim();
        if desc.is_empty() || desc.chars().count() > 1000 {
            return Err(AuthError::InvalidComplianceInput(
                "abuse report description must be 1..=1000 characters".to_owned(),
            ));
        }
        self.next_report_seq += 1;
        let report = AbuseReport {
            report_id: format!("ABR-{:06}", self.next_report_seq),
            reporter_id: req.reporter_id,
            target_user_id: req.target_user_id,
            table_id: req.table_id,
            club_id: req.club_id,
            category: req.category,
            description: desc.to_owned(),
            evidence_message_ids: req.evidence_message_ids,
            status: AbuseReportStatus::Open,
            created_at: now,
        };
        self.reports.push(report.clone());
        Ok(report)
    }

    /// Lists all abuse reports filed against `target_user_id`.
    #[must_use]
    pub fn reports_against(&self, target_user_id: UserId) -> Vec<AbuseReport> {
        self.reports
            .iter()
            .filter(|r| r.target_user_id == target_user_id)
            .cloned()
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profanity_filter_rejects_profanity_and_allows_clean_text() {
        let filter = ModerationFilter::new();
        assert_eq!(
            filter
                .sanitize_or_reject("  Nice hand!  ", ModerationContext::TableChat)
                .expect("clean chat"),
            "Nice hand!"
        );
        // Avoid Scunthorpe false positives
        assert!(filter
            .sanitize_or_reject("Classic Club", ModerationContext::ClubName)
            .is_ok());

        // Direct profanity
        assert!(matches!(
            filter.sanitize_or_reject("what the fuck", ModerationContext::TableChat),
            Err(AuthError::ModerationRejected { .. })
        ));
        // Leetspeak & spaced evasion
        assert!(matches!(
            filter.sanitize_or_reject("sh1t player", ModerationContext::DisplayName),
            Err(AuthError::ModerationRejected { .. })
        ));
        assert!(matches!(
            filter.sanitize_or_reject("f.u.c.k", ModerationContext::ClubName),
            Err(AuthError::ModerationRejected { .. })
        ));
        // Context length bounds
        assert!(matches!(
            filter.sanitize_or_reject("A", ModerationContext::DisplayName),
            Err(AuthError::ModerationRejected { .. })
        ));
    }
}
