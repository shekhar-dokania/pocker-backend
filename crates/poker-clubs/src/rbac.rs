//! Club RBAC roles, Manager permission toggles, membership state, and Ban cascade events.

use poker_auth::{ClubId, Timestamp, UserId};

use crate::types::ClubError;

/// Role hierarchy inside an invite-only Club (PRD §5.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ClubRole {
    /// Primary paying customer & creator of the club (full privileges).
    Owner,
    /// Delegated floor operator appointed by the Owner with configurable toggles & spend caps.
    Manager,
    /// Invited player with access to lobby, own ledger history, tables, and replays.
    Member,
}

/// Owner-configured permission toggles and credit spend caps for a `Manager`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ManagerPermissions {
    /// Whether this Manager can approve, reject, kick, or ban Club members.
    pub can_manage_members: bool,
    /// Whether this Manager can view the full Club Period Ledger and export CSV/PNG.
    pub can_view_full_ledger: bool,
    /// Optional daily Hosting Credit spend cap for tables launched by this Manager.
    pub daily_credit_spend_cap: Option<u64>,
    /// Optional per-table Hosting Credit cap for tables launched by this Manager.
    pub per_table_credit_cap: Option<u64>,
}

/// Membership lifecycle status within a Club.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MembershipStatus {
    /// Awaiting Owner/Manager approval in the Pending Requests queue.
    Pending,
    /// Active member permitted in Club lobby and tables.
    Active,
    /// Permanently banned from this Club (lobby evicted, tables left after hand, re-entry blocked).
    Banned,
}

/// Full membership record for a user within a Club.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClubMembership {
    /// Club identifier.
    pub club_id: ClubId,
    /// Authenticated user identifier.
    pub user_id: UserId,
    /// Assigned RBAC role.
    pub role: ClubRole,
    /// Club-specific player nickname.
    pub club_nickname: String,
    /// Whether the member's club nickname is locked against self-changes.
    pub nickname_locked: bool,
    /// Private Admin alias note visible strictly to Owner/Managers (never to Members).
    pub admin_alias_note: Option<String>,
    /// Membership status (`Pending`, `Active`, or `Banned`).
    pub status: MembershipStatus,
    /// Timestamp when the membership record was created/joined.
    pub joined_at: Timestamp,
}

/// Sanitized member profile returned by `ClubPort::verify_table_join_eligible` and viewer queries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClubMemberProfile {
    /// Club identifier.
    pub club_id: ClubId,
    /// Authenticated user identifier.
    pub user_id: UserId,
    /// Assigned RBAC role.
    pub role: ClubRole,
    /// Club-specific nickname.
    pub club_nickname: String,
    /// Whether the nickname is locked.
    pub nickname_locked: bool,
    /// Private Admin alias note (present only when queried by Owner or Manager).
    pub admin_alias_note: Option<String>,
}

impl ClubMembership {
    /// Projects this membership into a [`ClubMemberProfile`], hiding `admin_alias_note` unless
    /// `include_admin_alias` is `true`.
    #[must_use]
    pub fn to_profile(&self, include_admin_alias: bool) -> ClubMemberProfile {
        ClubMemberProfile {
            club_id: self.club_id,
            user_id: self.user_id,
            role: self.role,
            club_nickname: self.club_nickname.clone(),
            nickname_locked: self.nickname_locked,
            admin_alias_note: if include_admin_alias {
                self.admin_alias_note.clone()
            } else {
                None
            },
        }
    }
}

/// Fine-grained Club & Floor capabilities governed by the PRD §5.2 RBAC matrix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FloorPermission {
    /// Purchase and fund Hosting Credits (Owner only).
    FundHostingCredits,
    /// Edit Club default rule guardrails and saved table templates (Owner only).
    EditClubRulesAndTemplates,
    /// Approve, reject, kick, or ban Club members (Owner, or Manager if `can_manage_members`).
    ManageMembers,
    /// Appoint or revoke Club Managers (Owner only).
    AppointOrRevokeManagers,
    /// Launch or close Club tables from the Owner's wallet (Owner, or Manager within caps).
    LaunchOrCloseTable,
    /// Approve table buy-ins, adjust stacks mid-session, pause/resume, force sit-out, kick (Owner or Manager).
    ManageTableFloor,
    /// View full Club Period Ledger & export CSV/PNG (Owner, or Manager if `can_view_full_ledger`).
    ViewFullLedger,
    /// Close, reset, and archive the Club Ledger Period (Owner only).
    ResetAndArchiveLedger,
    /// Post or remove pinned Club announcements (Owner or Manager).
    ManageAnnouncements,
    /// Manage invite links (Owner, or Manager if `can_manage_members`).
    ManageInvites,
}

/// Event emitted when a member is banned from a Club, consumed by active `TableActor`s.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClubMemberBanned {
    /// Club from which the user was banned.
    pub club_id: ClubId,
    /// Banned user ID.
    pub user_id: UserId,
    /// Acting Owner or Manager who applied the ban.
    pub banned_by: UserId,
    /// Reason recorded by the Admin.
    pub reason: String,
    /// Timestamp when the ban took effect.
    pub banned_at: Timestamp,
}

/// Evaluates whether an active member with `role` and optional `perms` holds `action`.
pub fn check_floor_permission(
    membership: &ClubMembership,
    manager_perms: Option<&ManagerPermissions>,
    action: FloorPermission,
) -> Result<(), ClubError> {
    if membership.status == MembershipStatus::Banned {
        return Err(ClubError::MemberBanned(membership.user_id));
    }
    if membership.status != MembershipStatus::Active {
        return Err(ClubError::MembershipPending(membership.user_id));
    }

    match membership.role {
        ClubRole::Owner => Ok(()),
        ClubRole::Manager => {
            let perms = manager_perms.ok_or_else(|| {
                ClubError::Unauthorized("missing manager permissions record".to_owned())
            })?;
            let allowed = match action {
                FloorPermission::LaunchOrCloseTable
                | FloorPermission::ManageTableFloor
                | FloorPermission::ManageAnnouncements => true,
                FloorPermission::ManageMembers | FloorPermission::ManageInvites => {
                    perms.can_manage_members
                }
                FloorPermission::ViewFullLedger => perms.can_view_full_ledger,
                FloorPermission::FundHostingCredits
                | FloorPermission::EditClubRulesAndTemplates
                | FloorPermission::AppointOrRevokeManagers
                | FloorPermission::ResetAndArchiveLedger => false,
            };
            if allowed {
                Ok(())
            } else {
                Err(ClubError::Unauthorized(format!(
                    "manager lacks permission for {action:?}"
                )))
            }
        }
        ClubRole::Member => Err(ClubError::Unauthorized(format!(
            "club member cannot perform {action:?}"
        ))),
    }
}
