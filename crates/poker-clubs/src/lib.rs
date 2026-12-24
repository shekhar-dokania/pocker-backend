//! Module 06 (`poker-clubs`): Invite-only unlisted Clubs, Invite Links & 8-char Club Codes,
//! Owner/Manager/Member RBAC, Owner-locked Club Guardrails, Reusable Table Templates,
//! Club-wide Account Bans, Nickname Lock & Private Admin Aliases, and Club Lobby read model.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod guardrails;
pub mod invite;
pub mod lobby;
pub mod rbac;
pub mod service;
pub mod types;

pub use guardrails::{ClubGuardrails, ClubLaunchPermit, TableTemplate};
pub use invite::{generate_club_code, normalize_club_code, ClubInviteLink, InviteApprovalMode};
pub use lobby::{ClubAnnouncement, ClubLobbyView, ClubTableSummary};
pub use poker_auth::{
    BoxFuture, Clock, ClubId, MockClock, SystemClock, TableId, Timestamp, UserId,
};
pub use poker_core::{BombPotRule, TableConfig, Variant};
pub use rbac::{
    check_floor_permission, ClubMemberBanned, ClubMemberProfile, ClubMembership, ClubRole,
    FloorPermission, ManagerPermissions, MembershipStatus,
};
pub use service::{
    ClubInfo, ClubPort, ClubRecruitmentSnapshot, InMemoryClubService, ScheduleMemberJoinOutcome,
};
pub use types::{AnnouncementId, ClubError, ClubLimitsConfig, InviteId, TemplateId};
