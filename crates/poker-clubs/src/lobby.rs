//! Private Club Lobby read model, pinned announcements, and active table summaries.

use poker_auth::{ClubId, TableId, Timestamp, UserId};
use poker_core::Variant;

use crate::guardrails::TableTemplate;
use crate::rbac::{ClubMemberProfile, ClubRole};
use crate::types::AnnouncementId;

/// Pinned Admin announcement displayed in the Club Lobby.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClubAnnouncement {
    /// Unique announcement identifier.
    pub announcement_id: AnnouncementId,
    /// Club identifier.
    pub club_id: ClubId,
    /// Moderated announcement text (e.g., `"Friday 9 PM NLH"`).
    pub text: String,
    /// Admin who posted the announcement.
    pub posted_by: UserId,
    /// Timestamp when posted.
    pub posted_at: Timestamp,
}

/// Live summary of an active table inside a Club Lobby.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClubTableSummary {
    /// Table identifier.
    pub table_id: TableId,
    /// Human-readable table name.
    pub name: String,
    /// Poker variant (`Nlh`, `Plo4`, `Plo5`, or `Roe`).
    pub variant: Variant,
    /// Small blind in virtual chips.
    pub small_blind: u64,
    /// Big blind in virtual chips.
    pub big_blind: u64,
    /// Number of currently seated players.
    pub seated_count: u8,
    /// Maximum seats at this table (`2..=9`).
    pub max_seats: u8,
    /// Number of players on the waitlist.
    pub waitlist_count: u16,
}

/// Complete Club Lobby read model projected for an authenticated active member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClubLobbyView {
    /// Club identifier.
    pub club_id: ClubId,
    /// Club display name.
    pub club_name: String,
    /// Viewer's RBAC role in this club.
    pub viewer_role: ClubRole,
    /// Viewer's own member profile (admin alias stripped when viewer is a `Member`).
    pub viewer_profile: ClubMemberProfile,
    /// Pinned Admin announcements.
    pub pinned_announcements: Vec<ClubAnnouncement>,
    /// Active tables currently running in this club.
    pub active_tables: Vec<ClubTableSummary>,
    /// Saved table templates (populated ONLY for `Owner` and `Manager`; empty for `Member`).
    pub templates: Vec<TableTemplate>,
    /// Active member count in the club.
    pub active_member_count: usize,
    /// Pending join requests count (visible to Admins; `0` for regular Members).
    pub pending_request_count: usize,
}
