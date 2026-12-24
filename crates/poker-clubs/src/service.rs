//! `ClubPort` trait and `InMemoryClubService` implementing invite-only Club governance,
//! RBAC, invite links, guardrails, templates, bans, nickname locks, and lobby views.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use poker_auth::{
    append_name_suffix, canonical_player_name_key, is_reserved_player_name, AuthPort, BoxFuture,
    Clock, ClubId, ModerationContext, ModerationFilter, SystemClock, TableId, Timestamp, UserId,
    MAX_PLAYER_NAME_LEN,
};
use poker_core::TableConfig;

use crate::guardrails::{ClubGuardrails, ClubLaunchPermit, TableTemplate};
use crate::invite::{generate_club_code, normalize_club_code, ClubInviteLink, InviteApprovalMode};
use crate::lobby::{ClubAnnouncement, ClubLobbyView, ClubTableSummary};
use crate::rbac::{
    check_floor_permission, ClubMemberBanned, ClubMemberProfile, ClubMembership, ClubRole,
    FloorPermission, ManagerPermissions, MembershipStatus,
};
use crate::types::{AnnouncementId, ClubError, ClubLimitsConfig, InviteId, TemplateId};

/// Narrow async boundary trait consumed by `poker-runtime` for Club table launch,
/// player join eligibility, and floor command authorization.
pub trait ClubPort: Send + Sync {
    /// Authorizes launching a table in `club_id` by `actor`, validating `ClubGuardrails`,
    /// concurrent table limits, and Manager spend caps.
    fn authorize_table_launch<'a>(
        &'a self,
        club_id: ClubId,
        actor: UserId,
        template_or_cfg: &'a TableConfig,
    ) -> BoxFuture<'a, Result<ClubLaunchPermit, ClubError>>;

    /// Verifies that `user_id` is 18+ eligible (`AuthPort`) and an `Active` (non-banned)
    /// member of `club_id` before seating at a club table.
    fn verify_table_join_eligible<'a>(
        &'a self,
        club_id: ClubId,
        user_id: UserId,
    ) -> BoxFuture<'a, Result<ClubMemberProfile, ClubError>>;

    /// Verifies that `actor` holds `action` permission under `club_id`'s RBAC matrix.
    fn authorize_floor_action<'a>(
        &'a self,
        club_id: ClubId,
        actor: UserId,
        action: FloorPermission,
    ) -> BoxFuture<'a, Result<(), ClubError>>;

    /// Returns whether opponent HUD & scouting stats are enabled by `club_id`'s guardrails.
    fn is_opponent_hud_allowed<'a>(&'a self, _club_id: ClubId) -> BoxFuture<'a, bool> {
        Box::pin(async { true })
    }

    /// Returns whether non-director Active members may view the Club Ledger (`show_ledger_to_all`).
    fn is_show_ledger_to_all<'a>(&'a self, _club_id: ClubId) -> BoxFuture<'a, bool> {
        Box::pin(async { false })
    }

    /// Fetch club recruitment snapshot (name, active member count, auto-approve flag, viewer status).
    fn club_recruitment_snapshot<'a>(
        &'a self,
        _club_id: ClubId,
        _viewer_id: Option<UserId>,
    ) -> BoxFuture<'a, Result<Option<ClubRecruitmentSnapshot>, ClubError>> {
        Box::pin(async { Ok(None) })
    }

    /// Ensure a user responding `"in"` or `"maybe"` to a shareable scheduled game invite
    /// holds a club membership row respecting `guardrails.auto_approve_join_requests`.
    fn ensure_member_for_schedule_invite<'a>(
        &'a self,
        club_id: ClubId,
        _user_id: UserId,
        _requested_nick: Option<&'a str>,
    ) -> BoxFuture<'a, Result<ScheduleMemberJoinOutcome, ClubError>> {
        Box::pin(async move { Err(ClubError::ClubNotFound(club_id)) })
    }

    /// Updates `target_user_id`'s club-level nickname in `club_id` (used in in-memory mode;
    /// PostgreSQL callers use `PgClubRepo::update_club_nickname` directly).
    fn update_member_nickname<'a>(
        &'a self,
        club_id: ClubId,
        _actor: UserId,
        _target_user_id: UserId,
        _new_nickname: &'a str,
    ) -> BoxFuture<'a, Result<ClubMembership, ClubError>> {
        Box::pin(async move { Err(ClubError::ClubNotFound(club_id)) })
    }
}

/// Public metadata snapshot for club invite and scheduled game invite flows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClubRecruitmentSnapshot {
    /// Club display name.
    pub club_name: String,
    /// Number of currently active club members.
    pub active_member_count: u32,
    /// Whether join requests auto-approve as `Active` (vs queuing as `Pending`).
    pub auto_approve_join_requests: bool,
    /// Viewer's normalized membership status (`"Active"`, `"Pending"`, `"Banned"`, or `"none"`).
    pub viewer_status: String,
}

/// Outcome of ensuring club membership during a scheduled game invite RSVP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduleMemberJoinOutcome {
    /// Club display name.
    pub club_name: String,
    /// Resulting membership status (`"Active"` or `"Pending"`).
    pub membership_status: String,
    /// Effective club nickname.
    pub nickname: String,
    /// True if the user became `Active` during this call.
    pub newly_active: bool,
    /// True if a new `Pending` join request was queued during this call.
    pub newly_pending: bool,
}

/// Public snapshot of Club metadata returned after creation or lookup by an active member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClubInfo {
    /// Club identifier.
    pub club_id: ClubId,
    /// Moderated club display name.
    pub name: String,
    /// Owning user ID.
    pub owner_id: UserId,
    /// Whether approved member nicknames are locked against self-changes.
    pub nickname_lock_enabled: bool,
    /// Current club-wide table parameter guardrails.
    pub guardrails: ClubGuardrails,
    /// Creation timestamp.
    pub created_at: Timestamp,
}

struct ClubRecord {
    club_id: ClubId,
    name: String,
    owner_id: UserId,
    nickname_lock_enabled: bool,
    guardrails: ClubGuardrails,
    members: HashMap<UserId, ClubMembership>,
    manager_perms: HashMap<UserId, ManagerPermissions>,
    templates: Vec<TableTemplate>,
    active_tables: HashMap<TableId, ClubTableSummary>,
    announcements: Vec<ClubAnnouncement>,
    created_at: Timestamp,
}

impl ClubRecord {
    fn to_info(&self) -> ClubInfo {
        ClubInfo {
            club_id: self.club_id,
            name: self.name.clone(),
            owner_id: self.owner_id,
            nickname_lock_enabled: self.nickname_lock_enabled,
            guardrails: self.guardrails.clone(),
            created_at: self.created_at,
        }
    }

    fn non_banned_member_count(&self) -> usize {
        self.members
            .values()
            .filter(|m| m.status != MembershipStatus::Banned)
            .count()
    }

    fn active_member_count(&self) -> usize {
        self.members
            .values()
            .filter(|m| m.status == MembershipStatus::Active)
            .count()
    }

    fn pending_request_count(&self) -> usize {
        self.members
            .values()
            .filter(|m| m.status == MembershipStatus::Pending)
            .count()
    }

    fn check_permission(
        &self,
        actor: UserId,
        action: FloorPermission,
    ) -> Result<&ClubMembership, ClubError> {
        let membership = self
            .members
            .get(&actor)
            .ok_or(ClubError::NotAMember(actor))?;
        let perms = self.manager_perms.get(&actor);
        check_floor_permission(membership, perms, action)?;
        Ok(membership)
    }
}

struct ClubStoreState {
    next_club_id: u64,
    next_invite_id: u64,
    next_template_id: u64,
    next_announcement_id: u64,
    clubs: HashMap<ClubId, ClubRecord>,
    invites_by_id: HashMap<InviteId, ClubInviteLink>,
    code_to_invite: HashMap<String, InviteId>,
    ban_events: Vec<ClubMemberBanned>,
}

impl ClubStoreState {
    fn new() -> Self {
        Self {
            next_club_id: 1,
            next_invite_id: 1,
            next_template_id: 1,
            next_announcement_id: 1,
            clubs: HashMap::new(),
            invites_by_id: HashMap::new(),
            code_to_invite: HashMap::new(),
            ban_events: Vec::new(),
        }
    }

    fn owned_club_count(&self, owner_id: UserId) -> usize {
        self.clubs
            .values()
            .filter(|c| c.owner_id == owner_id)
            .count()
    }

    fn issue_unique_invite(
        &mut self,
        club_id: ClubId,
        actor: UserId,
        mode: InviteApprovalMode,
        now: Timestamp,
    ) -> ClubInviteLink {
        let mut code = generate_club_code();
        while self.code_to_invite.contains_key(&code) {
            code = generate_club_code();
        }
        let invite_id = InviteId(self.next_invite_id);
        self.next_invite_id += 1;
        let invite = ClubInviteLink {
            invite_id,
            club_id,
            code: code.clone(),
            mode,
            uses_count: 0,
            revoked: false,
            created_by: actor,
            created_at: now,
        };
        self.code_to_invite.insert(code, invite_id);
        self.invites_by_id.insert(invite_id, invite.clone());
        invite
    }
}

/// In-memory implementation of [`ClubPort`] and full invite-only Club management workflows.
pub struct InMemoryClubService<A> {
    auth: Arc<A>,
    clock: Arc<dyn Clock>,
    limits: ClubLimitsConfig,
    moderation: ModerationFilter,
    state: Mutex<ClubStoreState>,
}

impl<A: AuthPort> InMemoryClubService<A> {
    /// Creates a new [`InMemoryClubService`] using the system wall clock and default limits.
    #[must_use]
    pub fn new(auth: Arc<A>, limits: ClubLimitsConfig) -> Self {
        Self::with_clock(auth, Arc::new(SystemClock), limits)
    }

    /// Creates a new [`InMemoryClubService`] with an explicit [`Clock`].
    #[must_use]
    pub fn with_clock(auth: Arc<A>, clock: Arc<dyn Clock>, limits: ClubLimitsConfig) -> Self {
        Self {
            auth,
            clock,
            limits,
            moderation: ModerationFilter::new(),
            state: Mutex::new(ClubStoreState::new()),
        }
    }

    /// Creates a new unlisted invite-only Club owned by `owner_id` along with an initial
    /// default `ApprovalQueue` 8-character Club Code invite link.
    pub async fn create_club(
        &self,
        owner_id: UserId,
        club_name: &str,
        owner_nickname: &str,
    ) -> Result<(ClubInfo, ClubInviteLink), ClubError> {
        self.auth.require_gameplay_eligible(owner_id).await?;

        let clean_club_name = self
            .moderation
            .sanitize_or_reject(club_name, ModerationContext::ClubName)?;
        let clean_nick = self
            .moderation
            .sanitize_or_reject(owner_nickname, ModerationContext::DisplayName)?;

        let now = self.clock.now();
        let mut guard = self.lock_state()?;
        if guard.owned_club_count(owner_id) >= self.limits.max_owned_clubs_per_account {
            return Err(ClubError::OwnedClubLimitReached {
                limit: self.limits.max_owned_clubs_per_account,
            });
        }

        let club_id = ClubId(guard.next_club_id);
        guard.next_club_id += 1;

        let mut members = HashMap::new();
        members.insert(
            owner_id,
            ClubMembership {
                club_id,
                user_id: owner_id,
                role: ClubRole::Owner,
                club_nickname: clean_nick,
                nickname_locked: false,
                admin_alias_note: None,
                status: MembershipStatus::Active,
                joined_at: now,
            },
        );

        let record = ClubRecord {
            club_id,
            name: clean_club_name,
            owner_id,
            nickname_lock_enabled: false,
            guardrails: ClubGuardrails::default(),
            members,
            manager_perms: HashMap::new(),
            templates: Vec::new(),
            active_tables: HashMap::new(),
            announcements: Vec::new(),
            created_at: now,
        };
        let info = record.to_info();
        guard.clubs.insert(club_id, record);

        let initial_invite = guard.issue_unique_invite(
            club_id,
            owner_id,
            InviteApprovalMode::ApprovalQueue,
            now,
        );
        Ok((info, initial_invite))
    }

    /// Creates a new invite link / 8-char Club Code for `club_id`.
    pub fn create_invite_link(
        &self,
        club_id: ClubId,
        actor: UserId,
        mode: InviteApprovalMode,
    ) -> Result<ClubInviteLink, ClubError> {
        let now = self.clock.now();
        let mut guard = self.lock_state()?;
        {
            let club = guard
                .clubs
                .get(&club_id)
                .ok_or(ClubError::ClubNotFound(club_id))?;
            club.check_permission(actor, FloorPermission::ManageInvites)?;
        }
        Ok(guard.issue_unique_invite(club_id, actor, mode, now))
    }

    /// Immediately revokes a specific invite link so it can no longer be redeemed.
    pub fn revoke_invite_link(
        &self,
        club_id: ClubId,
        actor: UserId,
        invite_id: InviteId,
    ) -> Result<(), ClubError> {
        let mut guard = self.lock_state()?;
        {
            let club = guard
                .clubs
                .get(&club_id)
                .ok_or(ClubError::ClubNotFound(club_id))?;
            club.check_permission(actor, FloorPermission::ManageInvites)?;
        }
        let invite = guard
            .invites_by_id
            .get_mut(&invite_id)
            .ok_or(ClubError::InviteNotFound)?;
        if invite.club_id != club_id {
            return Err(ClubError::InviteNotFound);
        }
        invite.revoked = true;
        Ok(())
    }

    /// Revokes all active invite links for `club_id` and issues a fresh default invite code.
    pub fn rotate_club_invites(
        &self,
        club_id: ClubId,
        actor: UserId,
        mode: InviteApprovalMode,
    ) -> Result<ClubInviteLink, ClubError> {
        let now = self.clock.now();
        let mut guard = self.lock_state()?;
        {
            let club = guard
                .clubs
                .get(&club_id)
                .ok_or(ClubError::ClubNotFound(club_id))?;
            club.check_permission(actor, FloorPermission::ManageInvites)?;
        }
        for inv in guard.invites_by_id.values_mut() {
            if inv.club_id == club_id {
                inv.revoked = true;
            }
        }
        Ok(guard.issue_unique_invite(club_id, actor, mode, now))
    }

    /// Redeems an 8-character Club Code (or `/c/XXXXXXXX` path) for `user_id`.
    ///
    /// Enforces 18+ age verification (`AuthPort`), invite expiry/revocation/use limits,
    /// Club-wide Ban blocking, and the per-club member soft cap.
    pub async fn redeem_invite(
        &self,
        code_or_path: &str,
        user_id: UserId,
        requested_nickname: &str,
    ) -> Result<ClubMembership, ClubError> {
        self.auth.require_gameplay_eligible(user_id).await?;
        let code = normalize_club_code(code_or_path)?;
        let clean_nick = self
            .moderation
            .sanitize_or_reject(requested_nickname, ModerationContext::DisplayName)?;

        let now = self.clock.now();
        let mut guard = self.lock_state()?;

        let invite_id = *guard
            .code_to_invite
            .get(&code)
            .ok_or(ClubError::InviteNotFound)?;
        let (club_id, mode) = {
            let inv = guard
                .invites_by_id
                .get(&invite_id)
                .ok_or(ClubError::InviteNotFound)?;
            inv.check_redeemable(now)?;
            (inv.club_id, inv.mode.clone())
        };

        let membership = {
            let club = guard
                .clubs
                .get_mut(&club_id)
                .ok_or(ClubError::ClubNotFound(club_id))?;

            if let Some(existing) = club.members.get(&user_id) {
                return match existing.status {
                    MembershipStatus::Banned => Err(ClubError::MemberBanned(user_id)),
                    MembershipStatus::Pending => Err(ClubError::MembershipPending(user_id)),
                    MembershipStatus::Active => Err(ClubError::AlreadyMember(user_id)),
                };
            }

            if club.non_banned_member_count() >= self.limits.max_members_per_club {
                return Err(ClubError::MemberLimitReached {
                    limit: self.limits.max_members_per_club,
                });
            }

            let status = match mode {
                InviteApprovalMode::ApprovalQueue => MembershipStatus::Pending,
                InviteApprovalMode::AutoApprove { .. } => MembershipStatus::Active,
            };
            let unique_nick = resolve_unique_club_nickname_in_memory(club, user_id, &clean_nick);

            let membership = ClubMembership {
                club_id,
                user_id,
                role: ClubRole::Member,
                club_nickname: unique_nick,
                nickname_locked: status == MembershipStatus::Active && club.nickname_lock_enabled,
                admin_alias_note: None,
                status,
                joined_at: now,
            };
            club.members.insert(user_id, membership.clone());
            membership
        };

        if let Some(inv) = guard.invites_by_id.get_mut(&invite_id) {
            inv.uses_count = inv.uses_count.saturating_add(1);
        }

        Ok(membership)
    }

    /// Approves a pending member join request into `Active` status.
    pub fn approve_member(
        &self,
        club_id: ClubId,
        actor: UserId,
        target_user_id: UserId,
    ) -> Result<ClubMembership, ClubError> {
        let mut guard = self.lock_state()?;
        let club = guard
            .clubs
            .get_mut(&club_id)
            .ok_or(ClubError::ClubNotFound(club_id))?;
        club.check_permission(actor, FloorPermission::ManageMembers)?;

        let lock_nick = club.nickname_lock_enabled;
        let member = club
            .members
            .get_mut(&target_user_id)
            .ok_or(ClubError::NotAMember(target_user_id))?;
        match member.status {
            MembershipStatus::Pending => {
                member.status = MembershipStatus::Active;
                if lock_nick {
                    member.nickname_locked = true;
                }
                Ok(member.clone())
            }
            MembershipStatus::Active => Err(ClubError::AlreadyMember(target_user_id)),
            MembershipStatus::Banned => Err(ClubError::MemberBanned(target_user_id)),
        }
    }

    /// Rejects and removes a pending member join request.
    pub fn reject_member(
        &self,
        club_id: ClubId,
        actor: UserId,
        target_user_id: UserId,
    ) -> Result<(), ClubError> {
        let mut guard = self.lock_state()?;
        let club = guard
            .clubs
            .get_mut(&club_id)
            .ok_or(ClubError::ClubNotFound(club_id))?;
        club.check_permission(actor, FloorPermission::ManageMembers)?;

        let member = club
            .members
            .get(&target_user_id)
            .ok_or(ClubError::NotAMember(target_user_id))?;
        if member.status != MembershipStatus::Pending {
            return Err(ClubError::InvalidOperation(
                "can only reject pending join requests".to_owned(),
            ));
        }
        club.members.remove(&target_user_id);
        Ok(())
    }

    /// Kicks a non-Owner member from the Club (unlike banning, they may re-apply via invite).
    pub fn kick_member(
        &self,
        club_id: ClubId,
        actor: UserId,
        target_user_id: UserId,
    ) -> Result<(), ClubError> {
        let mut guard = self.lock_state()?;
        let club = guard
            .clubs
            .get_mut(&club_id)
            .ok_or(ClubError::ClubNotFound(club_id))?;
        club.check_permission(actor, FloorPermission::ManageMembers)?;

        if target_user_id == club.owner_id {
            return Err(ClubError::Unauthorized(
                "cannot kick the club owner".to_owned(),
            ));
        }
        let removed = club.members.remove(&target_user_id);
        if removed.is_none() {
            return Err(ClubError::NotAMember(target_user_id));
        }
        club.manager_perms.remove(&target_user_id);
        Ok(())
    }

    /// Applies a Club-wide Account Ban, immediately revoking lobby/table eligibility,
    /// blocking future invite redemptions, and publishing [`ClubMemberBanned`].
    pub fn ban_member(
        &self,
        club_id: ClubId,
        actor: UserId,
        target_user_id: UserId,
        reason: &str,
    ) -> Result<ClubMemberBanned, ClubError> {
        let clean_reason = reason.trim();
        if clean_reason.is_empty() {
            return Err(ClubError::InvalidOperation(
                "ban reason cannot be empty".to_owned(),
            ));
        }
        let now = self.clock.now();
        let mut guard = self.lock_state()?;
        let event = {
            let club = guard
                .clubs
                .get_mut(&club_id)
                .ok_or(ClubError::ClubNotFound(club_id))?;
            club.check_permission(actor, FloorPermission::ManageMembers)?;

            if target_user_id == club.owner_id {
                return Err(ClubError::Unauthorized(
                    "cannot ban the club owner".to_owned(),
                ));
            }

            if let Some(member) = club.members.get_mut(&target_user_id) {
                member.status = MembershipStatus::Banned;
                member.role = ClubRole::Member;
            } else {
                // Pre-emptive club ban for a known user ID.
                club.members.insert(
                    target_user_id,
                    ClubMembership {
                        club_id,
                        user_id: target_user_id,
                        role: ClubRole::Member,
                        club_nickname: format!("Banned{}", target_user_id.as_u64()),
                        nickname_locked: false,
                        admin_alias_note: None,
                        status: MembershipStatus::Banned,
                        joined_at: now,
                    },
                );
            }
            club.manager_perms.remove(&target_user_id);

            ClubMemberBanned {
                club_id,
                user_id: target_user_id,
                banned_by: actor,
                reason: clean_reason.to_owned(),
                banned_at: now,
            }
        };

        guard.ban_events.push(event.clone());
        Ok(event)
    }

    /// Removes a ban record (Owner only), allowing the user to request membership again via invite.
    pub fn unban_member(
        &self,
        club_id: ClubId,
        owner_id: UserId,
        target_user_id: UserId,
    ) -> Result<(), ClubError> {
        let mut guard = self.lock_state()?;
        let club = guard
            .clubs
            .get_mut(&club_id)
            .ok_or(ClubError::ClubNotFound(club_id))?;
        club.check_permission(owner_id, FloorPermission::AppointOrRevokeManagers)?;

        let member = club
            .members
            .get(&target_user_id)
            .ok_or(ClubError::NotAMember(target_user_id))?;
        if member.status != MembershipStatus::Banned {
            return Err(ClubError::InvalidOperation(
                "user is not banned".to_owned(),
            ));
        }
        club.members.remove(&target_user_id);
        Ok(())
    }

    /// Drains all emitted [`ClubMemberBanned`] events for `TableActor` / lobby subscribers.
    pub fn drain_ban_events(&self) -> Result<Vec<ClubMemberBanned>, ClubError> {
        let mut guard = self.lock_state()?;
        Ok(std::mem::take(&mut guard.ban_events))
    }

    /// Appoints an active member as a Club Manager with Owner-configured toggles & spend caps.
    pub fn appoint_manager(
        &self,
        club_id: ClubId,
        owner_id: UserId,
        target_user_id: UserId,
        permissions: ManagerPermissions,
    ) -> Result<ClubMembership, ClubError> {
        let mut guard = self.lock_state()?;
        let club = guard
            .clubs
            .get_mut(&club_id)
            .ok_or(ClubError::ClubNotFound(club_id))?;
        club.check_permission(owner_id, FloorPermission::AppointOrRevokeManagers)?;

        if target_user_id == club.owner_id {
            return Err(ClubError::InvalidOperation(
                "club owner already has full permissions".to_owned(),
            ));
        }

        let updated = {
            let member = club
                .members
                .get_mut(&target_user_id)
                .ok_or(ClubError::NotAMember(target_user_id))?;
            if member.status != MembershipStatus::Active {
                return Err(ClubError::InvalidOperation(
                    "only active members can be appointed manager".to_owned(),
                ));
            }
            member.role = ClubRole::Manager;
            member.clone()
        };
        club.manager_perms.insert(target_user_id, permissions);
        Ok(updated)
    }

    /// Revokes Manager role back to `ClubRole::Member` (Owner only).
    pub fn revoke_manager(
        &self,
        club_id: ClubId,
        owner_id: UserId,
        target_user_id: UserId,
    ) -> Result<ClubMembership, ClubError> {
        let mut guard = self.lock_state()?;
        let club = guard
            .clubs
            .get_mut(&club_id)
            .ok_or(ClubError::ClubNotFound(club_id))?;
        club.check_permission(owner_id, FloorPermission::AppointOrRevokeManagers)?;

        if target_user_id == club.owner_id {
            return Err(ClubError::InvalidOperation(
                "cannot revoke role of club owner".to_owned(),
            ));
        }
        let member = club
            .members
            .get_mut(&target_user_id)
            .ok_or(ClubError::NotAMember(target_user_id))?;
        member.role = ClubRole::Member;
        let snapshot = member.clone();
        club.manager_perms.remove(&target_user_id);
        Ok(snapshot)
    }

    /// Toggles the Club-wide Member Nickname Lock setting (Owner only) and updates active members.
    pub fn set_club_nickname_lock(
        &self,
        club_id: ClubId,
        owner_id: UserId,
        locked: bool,
    ) -> Result<(), ClubError> {
        let mut guard = self.lock_state()?;
        let club = guard
            .clubs
            .get_mut(&club_id)
            .ok_or(ClubError::ClubNotFound(club_id))?;
        club.check_permission(owner_id, FloorPermission::EditClubRulesAndTemplates)?;
        club.nickname_lock_enabled = locked;
        for m in club.members.values_mut() {
            if m.role == ClubRole::Member && m.status == MembershipStatus::Active {
                m.nickname_locked = locked;
            }
        }
        Ok(())
    }

    /// Updates `target_user_id`'s club nickname.
    ///
    /// Self-updates are rejected with [`ClubError::NicknameLocked`] if `nickname_locked` is true;
    /// Admins with `ManageMembers` may override a locked nickname.
    pub fn update_club_nickname(
        &self,
        club_id: ClubId,
        actor: UserId,
        target_user_id: UserId,
        new_nickname: &str,
    ) -> Result<ClubMembership, ClubError> {
        let clean = self
            .moderation
            .sanitize_or_reject(new_nickname, ModerationContext::DisplayName)?;
        if is_reserved_player_name(&clean) {
            return Err(ClubError::InvalidOperation(
                "That nickname is reserved and cannot be used.".to_owned(),
            ));
        }
        let mut guard = self.lock_state()?;
        let club = guard
            .clubs
            .get_mut(&club_id)
            .ok_or(ClubError::ClubNotFound(club_id))?;

        if actor != target_user_id {
            club.check_permission(actor, FloorPermission::ManageMembers)?;
            let actor_role = club
                .members
                .get(&actor)
                .map(|m| m.role)
                .ok_or(ClubError::NotAMember(actor))?;
            let target_role = club
                .members
                .get(&target_user_id)
                .filter(|m| matches!(m.status, MembershipStatus::Active | MembershipStatus::Pending))
                .map(|m| m.role)
                .ok_or(ClubError::NotAMember(target_user_id))?;
            if actor_role == ClubRole::Manager && target_role != ClubRole::Member {
                return Err(ClubError::Unauthorized(
                    "managers can only rename regular club members".to_owned(),
                ));
            }
        } else {
            let self_member = club
                .members
                .get(&actor)
                .ok_or(ClubError::NotAMember(actor))?;
            if self_member.status == MembershipStatus::Banned {
                return Err(ClubError::MemberBanned(actor));
            }
            if self_member.status != MembershipStatus::Active {
                return Err(ClubError::MembershipPending(actor));
            }
            if self_member.nickname_locked && self_member.role == ClubRole::Member {
                return Err(ClubError::NicknameLocked);
            }
        }

        let target_key = canonical_player_name_key(&clean);
        let taken = club.members.values().any(|m| {
            m.user_id != target_user_id
                && matches!(m.status, MembershipStatus::Active | MembershipStatus::Pending)
                && {
                    let mk = canonical_player_name_key(&m.club_nickname);
                    mk != "deleteduser" && !mk.is_empty() && mk == target_key
                }
        });
        if taken {
            return Err(ClubError::InvalidOperation(
                "That nickname is already taken in this club. Pick a different nickname."
                    .to_owned(),
            ));
        }

        let target = club
            .members
            .get_mut(&target_user_id)
            .ok_or(ClubError::NotAMember(target_user_id))?;
        target.club_nickname = clean;
        Ok(target.clone())
    }

    /// Ensures a user responding `"in"` or `"maybe"` to a shareable scheduled game invite
    /// holds a club membership row respecting `guardrails.auto_approve_join_requests`.
    ///
    /// Returns `(membership_status_str, nickname, club_name, newly_active, newly_pending)`.
    pub fn ensure_member_for_schedule(
        &self,
        club_id: ClubId,
        user_id: UserId,
        requested_nick: Option<&str>,
    ) -> Result<(String, String, String, bool, bool), ClubError> {
        let mut guard = self.lock_state()?;
        let club = guard
            .clubs
            .get_mut(&club_id)
            .ok_or(ClubError::ClubNotFound(club_id))?;
        let club_name = club.name.clone();
        let auto_approve = club.guardrails.auto_approve_join_requests;

        if let Some(existing) = club.members.get_mut(&user_id) {
            return match existing.status {
                MembershipStatus::Banned => Err(ClubError::MemberBanned(user_id)),
                MembershipStatus::Active => Ok((
                    "Active".to_owned(),
                    existing.club_nickname.clone(),
                    club_name,
                    false,
                    false,
                )),
                MembershipStatus::Pending => {
                    if auto_approve {
                        existing.status = MembershipStatus::Active;
                        Ok((
                            "Active".to_owned(),
                            existing.club_nickname.clone(),
                            club_name,
                            true,
                            false,
                        ))
                    } else {
                        Ok((
                            "Pending".to_owned(),
                            existing.club_nickname.clone(),
                            club_name,
                            false,
                            false,
                        ))
                    }
                }
            };
        }

        let base = requested_nick
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| format!("Player {}", user_id.as_u64()));
        let unique_nick = resolve_unique_club_nickname_in_memory(club, user_id, &base);
        let (status, status_str, newly_active, newly_pending) = if auto_approve {
            (MembershipStatus::Active, "Active", true, false)
        } else {
            (MembershipStatus::Pending, "Pending", false, true)
        };
        club.members.insert(
            user_id,
            ClubMembership {
                club_id,
                user_id,
                role: ClubRole::Member,
                club_nickname: unique_nick.clone(),
                nickname_locked: status == MembershipStatus::Active && club.nickname_lock_enabled,
                admin_alias_note: None,
                status,
                joined_at: Timestamp::from_secs(0),
            },
        );
        Ok((
            status_str.to_owned(),
            unique_nick,
            club_name,
            newly_active,
            newly_pending,
        ))
    }

    /// Returns the club's display name and caller's membership status (if any).
    pub fn club_name_and_status(
        &self,
        club_id: ClubId,
        user_id: Option<UserId>,
    ) -> Result<(String, Option<MembershipStatus>), ClubError> {
        let guard = self.lock_state()?;
        let club = guard
            .clubs
            .get(&club_id)
            .ok_or(ClubError::ClubNotFound(club_id))?;
        let status = user_id.and_then(|uid| club.members.get(&uid).map(|m| m.status));
        Ok((club.name.clone(), status))
    }

    /// Sets or clears a private Admin alias note on `target_user_id` (Owner/Manager only).
    pub fn set_admin_alias_note(
        &self,
        club_id: ClubId,
        actor: UserId,
        target_user_id: UserId,
        note: Option<&str>,
    ) -> Result<ClubMembership, ClubError> {
        let clean_note = match note {
            Some(raw) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    None
                } else if trimmed.chars().count() > 120 {
                    return Err(ClubError::InvalidOperation(
                        "admin alias note must be <= 120 characters".to_owned(),
                    ));
                } else {
                    Some(trimmed.to_owned())
                }
            }
            None => None,
        };

        let mut guard = self.lock_state()?;
        let club = guard
            .clubs
            .get_mut(&club_id)
            .ok_or(ClubError::ClubNotFound(club_id))?;
        // Any active Owner or Manager may attach private reconciliation aliases.
        club.check_permission(actor, FloorPermission::ManageTableFloor)?;

        let target = club
            .members
            .get_mut(&target_user_id)
            .ok_or(ClubError::NotAMember(target_user_id))?;
        target.admin_alias_note = clean_note;
        Ok(target.clone())
    }

    /// Returns a member's profile projected for `viewer_id`, stripping `admin_alias_note`
    /// whenever `viewer_id` is a regular `Member`.
    pub fn get_member_profile_for_viewer(
        &self,
        club_id: ClubId,
        viewer_id: UserId,
        target_user_id: UserId,
    ) -> Result<ClubMemberProfile, ClubError> {
        let guard = self.lock_state()?;
        let club = guard
            .clubs
            .get(&club_id)
            .ok_or(ClubError::ClubNotFound(club_id))?;

        let viewer = club
            .members
            .get(&viewer_id)
            .ok_or(ClubError::NotAMember(viewer_id))?;
        if viewer.status == MembershipStatus::Banned {
            return Err(ClubError::MemberBanned(viewer_id));
        }
        if viewer.status != MembershipStatus::Active {
            return Err(ClubError::MembershipPending(viewer_id));
        }

        let include_alias = matches!(viewer.role, ClubRole::Owner | ClubRole::Manager);
        let target = club
            .members
            .get(&target_user_id)
            .ok_or(ClubError::NotAMember(target_user_id))?;
        Ok(target.to_profile(include_alias))
    }

    /// Updates Owner-locked [`ClubGuardrails`] for `club_id` (Owner only).
    pub fn update_guardrails(
        &self,
        club_id: ClubId,
        owner_id: UserId,
        guardrails: ClubGuardrails,
    ) -> Result<(), ClubError> {
        guardrails.validate_self()?;
        let mut guard = self.lock_state()?;
        let club = guard
            .clubs
            .get_mut(&club_id)
            .ok_or(ClubError::ClubNotFound(club_id))?;
        club.check_permission(owner_id, FloorPermission::EditClubRulesAndTemplates)?;
        club.guardrails = guardrails;
        Ok(())
    }

    /// Saves a reusable [`TableTemplate`] for `club_id` (Owner only, max 5 templates,
    /// validated against [`ClubGuardrails`]).
    pub fn save_table_template(
        &self,
        club_id: ClubId,
        owner_id: UserId,
        name: &str,
        config: TableConfig,
    ) -> Result<TableTemplate, ClubError> {
        let clean_name = self
            .moderation
            .sanitize_or_reject(name, ModerationContext::ClubName)?;
        let now = self.clock.now();
        let mut guard = self.lock_state()?;
        let template_id = TemplateId(guard.next_template_id);

        let club = guard
            .clubs
            .get_mut(&club_id)
            .ok_or(ClubError::ClubNotFound(club_id))?;
        club.check_permission(owner_id, FloorPermission::EditClubRulesAndTemplates)?;
        if club.templates.len() >= self.limits.max_saved_templates_per_club {
            return Err(ClubError::TemplateLimitReached {
                limit: self.limits.max_saved_templates_per_club,
            });
        }
        club.guardrails.validate_table_config(&config)?;

        let template = TableTemplate {
            template_id,
            club_id,
            name: clean_name,
            config,
            created_by: owner_id,
            created_at: now,
        };
        club.templates.push(template.clone());
        guard.next_template_id += 1;
        Ok(template)
    }

    /// Deletes a saved [`TableTemplate`] from `club_id` (Owner only).
    pub fn delete_table_template(
        &self,
        club_id: ClubId,
        owner_id: UserId,
        template_id: TemplateId,
    ) -> Result<(), ClubError> {
        let mut guard = self.lock_state()?;
        let club = guard
            .clubs
            .get_mut(&club_id)
            .ok_or(ClubError::ClubNotFound(club_id))?;
        club.check_permission(owner_id, FloorPermission::EditClubRulesAndTemplates)?;

        let before = club.templates.len();
        club.templates.retain(|t| t.template_id != template_id);
        if club.templates.len() == before {
            return Err(ClubError::TemplateNotFound(template_id));
        }
        Ok(())
    }

    /// Authorizes launching a table from a saved `template_id` and registers it as active.
    pub fn launch_table_from_template(
        &self,
        club_id: ClubId,
        actor: UserId,
        template_id: TemplateId,
        table_id: TableId,
        table_name: Option<&str>,
    ) -> Result<ClubLaunchPermit, ClubError> {
        let mut guard = self.lock_state()?;
        let club = guard
            .clubs
            .get_mut(&club_id)
            .ok_or(ClubError::ClubNotFound(club_id))?;

        let permit = Self::authorize_launch_locked(
            club,
            actor,
            &self.limits,
            &club
                .templates
                .iter()
                .find(|t| t.template_id == template_id)
                .ok_or(ClubError::TemplateNotFound(template_id))?
                .config
                .clone(),
        )?;

        let default_name = club
            .templates
            .iter()
            .find(|t| t.template_id == template_id)
            .map(|t| t.name.clone())
            .unwrap_or_else(|| format!("Table {}", table_id.as_u64()));
        let resolved_name = match table_name {
            Some(raw) => self
                .moderation
                .sanitize_or_reject(raw, ModerationContext::ClubName)?,
            None => default_name,
        };

        club.active_tables.insert(
            table_id,
            ClubTableSummary {
                table_id,
                name: resolved_name,
                variant: permit.validated_config.variant,
                small_blind: permit.validated_config.small_blind,
                big_blind: permit.validated_config.big_blind,
                seated_count: 0,
                max_seats: permit.validated_config.max_seats,
                waitlist_count: 0,
            },
        );

        Ok(permit)
    }

    /// Registers an already-authorized active table in `club_id`'s lobby state.
    pub fn register_active_table(
        &self,
        club_id: ClubId,
        actor: UserId,
        table_id: TableId,
        name: &str,
        config: &TableConfig,
    ) -> Result<ClubLaunchPermit, ClubError> {
        let clean_name = self
            .moderation
            .sanitize_or_reject(name, ModerationContext::ClubName)?;
        let mut guard = self.lock_state()?;
        let club = guard
            .clubs
            .get_mut(&club_id)
            .ok_or(ClubError::ClubNotFound(club_id))?;

        if club.active_tables.contains_key(&table_id) {
            return Err(ClubError::InvalidOperation(format!(
                "table {table_id} is already registered in club"
            )));
        }

        let permit = Self::authorize_launch_locked(club, actor, &self.limits, config)?;
        club.active_tables.insert(
            table_id,
            ClubTableSummary {
                table_id,
                name: clean_name,
                variant: config.variant,
                small_blind: config.small_blind,
                big_blind: config.big_blind,
                seated_count: 0,
                max_seats: config.max_seats,
                waitlist_count: 0,
            },
        );
        Ok(permit)
    }

    /// Updates live seated and waitlist counts for an active table in the Club Lobby.
    pub fn update_active_table_counts(
        &self,
        club_id: ClubId,
        table_id: TableId,
        seated_count: u8,
        waitlist_count: u16,
    ) -> Result<(), ClubError> {
        let mut guard = self.lock_state()?;
        let club = guard
            .clubs
            .get_mut(&club_id)
            .ok_or(ClubError::ClubNotFound(club_id))?;
        let table = club
            .active_tables
            .get_mut(&table_id)
            .ok_or(ClubError::TableNotFound(table_id))?;
        table.seated_count = seated_count;
        table.waitlist_count = waitlist_count;
        Ok(())
    }

    /// Closes an active table and frees its concurrent table slot.
    pub fn close_active_table(
        &self,
        club_id: ClubId,
        actor: UserId,
        table_id: TableId,
    ) -> Result<(), ClubError> {
        let mut guard = self.lock_state()?;
        let club = guard
            .clubs
            .get_mut(&club_id)
            .ok_or(ClubError::ClubNotFound(club_id))?;
        club.check_permission(actor, FloorPermission::LaunchOrCloseTable)?;
        if club.active_tables.remove(&table_id).is_none() {
            return Err(ClubError::TableNotFound(table_id));
        }
        Ok(())
    }

    /// Posts a pinned announcement to the Club Lobby (Owner or Manager).
    pub fn post_announcement(
        &self,
        club_id: ClubId,
        actor: UserId,
        text: &str,
    ) -> Result<ClubAnnouncement, ClubError> {
        let clean = self
            .moderation
            .sanitize_or_reject(text, ModerationContext::Announcement)?;
        let now = self.clock.now();
        let mut guard = self.lock_state()?;
        let announcement_id = AnnouncementId(guard.next_announcement_id);

        let club = guard
            .clubs
            .get_mut(&club_id)
            .ok_or(ClubError::ClubNotFound(club_id))?;
        club.check_permission(actor, FloorPermission::ManageAnnouncements)?;

        let ann = ClubAnnouncement {
            announcement_id,
            club_id,
            text: clean,
            posted_by: actor,
            posted_at: now,
        };
        club.announcements.push(ann.clone());
        if club.announcements.len() > self.limits.max_pinned_announcements {
            let excess = club.announcements.len() - self.limits.max_pinned_announcements;
            club.announcements.drain(0..excess);
        }
        guard.next_announcement_id += 1;
        Ok(ann)
    }

    /// Returns the private [`ClubLobbyView`] read model for an active Club member.
    pub fn get_club_lobby(
        &self,
        club_id: ClubId,
        viewer_id: UserId,
    ) -> Result<ClubLobbyView, ClubError> {
        let guard = self.lock_state()?;
        let club = guard
            .clubs
            .get(&club_id)
            .ok_or(ClubError::ClubNotFound(club_id))?;

        let viewer = club
            .members
            .get(&viewer_id)
            .ok_or(ClubError::NotAMember(viewer_id))?;
        if viewer.status == MembershipStatus::Banned {
            return Err(ClubError::MemberBanned(viewer_id));
        }
        if viewer.status != MembershipStatus::Active {
            return Err(ClubError::MembershipPending(viewer_id));
        }

        let is_admin = matches!(viewer.role, ClubRole::Owner | ClubRole::Manager);
        let mut active_tables: Vec<ClubTableSummary> =
            club.active_tables.values().cloned().collect();
        active_tables.sort_by_key(|t| t.table_id);

        Ok(ClubLobbyView {
            club_id: club.club_id,
            club_name: club.name.clone(),
            viewer_role: viewer.role,
            viewer_profile: viewer.to_profile(is_admin),
            pinned_announcements: club.announcements.clone(),
            active_tables,
            templates: if is_admin {
                club.templates.clone()
            } else {
                Vec::new()
            },
            active_member_count: club.active_member_count(),
            pending_request_count: if is_admin {
                club.pending_request_count()
            } else {
                0
            },
        })
    }

    fn authorize_launch_locked(
        club: &ClubRecord,
        actor: UserId,
        limits: &ClubLimitsConfig,
        cfg: &TableConfig,
    ) -> Result<ClubLaunchPermit, ClubError> {
        let actor_member = club
            .members
            .get(&actor)
            .ok_or(ClubError::NotAMember(actor))?;
        let member_hosting_allowed = actor_member.status == MembershipStatus::Active
            && actor_member.role == ClubRole::Member
            && club.guardrails.allow_members_to_host;
        if !member_hosting_allowed {
            club.check_permission(actor, FloorPermission::LaunchOrCloseTable)?;
        }
        if club.active_tables.len() >= limits.max_concurrent_tables_per_club {
            return Err(ClubError::ConcurrentTableLimitReached {
                limit: limits.max_concurrent_tables_per_club,
            });
        }
        club.guardrails.validate_table_config(cfg)?;

        let (daily_cap, per_table_cap) = if actor_member.role == ClubRole::Manager {
            let perms = club.manager_perms.get(&actor);
            (
                perms.and_then(|p| p.daily_credit_spend_cap),
                perms.and_then(|p| p.per_table_credit_cap),
            )
        } else {
            (None, None)
        };

        let mut validated_config = cfg.clone();
        if member_hosting_allowed {
            validated_config.club_pool_bps = club.guardrails.default_club_pool_bps;
            validated_config.club_pool_cap_chips = club.guardrails.default_club_pool_cap_chips;
            validated_config.club_pool_no_flop_no_drop =
                club.guardrails.default_club_pool_no_flop_no_drop;
        }
        Ok(ClubLaunchPermit {
            club_id: club.club_id,
            launched_by: actor,
            funding_owner_id: if member_hosting_allowed {
                actor
            } else {
                club.owner_id
            },
            manager_daily_credit_cap: daily_cap,
            manager_per_table_credit_cap: per_table_cap,
            validated_config,
        })
    }

    fn lock_state(&self) -> Result<std::sync::MutexGuard<'_, ClubStoreState>, ClubError> {
        self.state
            .lock()
            .map_err(|_| ClubError::InvalidOperation("club state lock poisoned".to_owned()))
    }
}

fn resolve_unique_club_nickname_in_memory(
    club: &ClubRecord,
    user_id: UserId,
    desired: &str,
) -> String {
    let trimmed = desired.trim();
    let base: String = if trimmed.is_empty() || is_reserved_player_name(trimmed) {
        "Player".to_owned()
    } else {
        trimmed.chars().take(MAX_PLAYER_NAME_LEN).collect()
    };
    let mut candidate = base.clone();
    let is_taken = |cand: &str| {
        let key = canonical_player_name_key(cand);
        if key.is_empty() || is_reserved_player_name(cand) {
            return true;
        }
        club.members.values().any(|m| {
            m.user_id != user_id
                && matches!(m.status, MembershipStatus::Active | MembershipStatus::Pending)
                && {
                    let mk = canonical_player_name_key(&m.club_nickname);
                    mk != "deleteduser" && !mk.is_empty() && mk == key
                }
        })
    };
    if !is_taken(&candidate) {
        return candidate;
    }
    for n in 2..=999u32 {
        let suffix = format!(" {n}");
        candidate = append_name_suffix(&base, &suffix);
        if !is_taken(&candidate) {
            return candidate;
        }
    }
    format!("Player {}", user_id.as_u64())
        .chars()
        .take(MAX_PLAYER_NAME_LEN)
        .collect()
}

impl<A: AuthPort> ClubPort for InMemoryClubService<A> {
    fn authorize_table_launch<'a>(
        &'a self,
        club_id: ClubId,
        actor: UserId,
        template_or_cfg: &'a TableConfig,
    ) -> BoxFuture<'a, Result<ClubLaunchPermit, ClubError>> {
        Box::pin(async move {
            let guard = self.lock_state()?;
            let club = guard
                .clubs
                .get(&club_id)
                .ok_or(ClubError::ClubNotFound(club_id))?;
            Self::authorize_launch_locked(club, actor, &self.limits, template_or_cfg)
        })
    }

    fn verify_table_join_eligible<'a>(
        &'a self,
        club_id: ClubId,
        user_id: UserId,
    ) -> BoxFuture<'a, Result<ClubMemberProfile, ClubError>> {
        Box::pin(async move {
            self.auth.require_gameplay_eligible(user_id).await?;
            let guard = self.lock_state()?;
            let club = guard
                .clubs
                .get(&club_id)
                .ok_or(ClubError::ClubNotFound(club_id))?;
            let member = club
                .members
                .get(&user_id)
                .ok_or(ClubError::NotAMember(user_id))?;
            match member.status {
                MembershipStatus::Active => {
                    let is_admin = matches!(member.role, ClubRole::Owner | ClubRole::Manager);
                    Ok(member.to_profile(is_admin))
                }
                MembershipStatus::Pending => Err(ClubError::MembershipPending(user_id)),
                MembershipStatus::Banned => Err(ClubError::MemberBanned(user_id)),
            }
        })
    }

    fn authorize_floor_action<'a>(
        &'a self,
        club_id: ClubId,
        actor: UserId,
        action: FloorPermission,
    ) -> BoxFuture<'a, Result<(), ClubError>> {
        Box::pin(async move {
            let guard = self.lock_state()?;
            let club = guard
                .clubs
                .get(&club_id)
                .ok_or(ClubError::ClubNotFound(club_id))?;
            club.check_permission(actor, action)?;
            Ok(())
        })
    }

    fn is_opponent_hud_allowed<'a>(&'a self, club_id: ClubId) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            let Ok(guard) = self.lock_state() else {
                return true;
            };
            guard
                .clubs
                .get(&club_id)
                .is_none_or(|c| c.guardrails.allow_opponent_hud)
        })
    }

    fn is_show_ledger_to_all<'a>(&'a self, club_id: ClubId) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            let Ok(guard) = self.lock_state() else {
                return false;
            };
            guard
                .clubs
                .get(&club_id)
                .is_some_and(|c| c.guardrails.show_ledger_to_all)
        })
    }

    fn club_recruitment_snapshot<'a>(
        &'a self,
        club_id: ClubId,
        viewer_id: Option<UserId>,
    ) -> BoxFuture<'a, Result<Option<ClubRecruitmentSnapshot>, ClubError>> {
        Box::pin(async move {
            let guard = self.lock_state()?;
            let Some(club) = guard.clubs.get(&club_id) else {
                return Ok(None);
            };
            let active_member_count = club
                .members
                .values()
                .filter(|m| m.status == MembershipStatus::Active)
                .count() as u32;
            let viewer_status = match viewer_id.and_then(|uid| club.members.get(&uid)) {
                Some(m) => match m.status {
                    MembershipStatus::Active => "Active",
                    MembershipStatus::Pending => "Pending",
                    MembershipStatus::Banned => "Banned",
                },
                None => "none",
            }
            .to_owned();
            Ok(Some(ClubRecruitmentSnapshot {
                club_name: club.name.clone(),
                active_member_count,
                auto_approve_join_requests: club.guardrails.auto_approve_join_requests,
                viewer_status,
            }))
        })
    }

    fn ensure_member_for_schedule_invite<'a>(
        &'a self,
        club_id: ClubId,
        user_id: UserId,
        requested_nick: Option<&'a str>,
    ) -> BoxFuture<'a, Result<ScheduleMemberJoinOutcome, ClubError>> {
        Box::pin(async move {
            let fallback_name = if requested_nick.is_some() {
                None
            } else {
                self.auth.get_display_name(user_id).await
            };
            let nick_arg = requested_nick.or(fallback_name.as_deref());
            let (membership_status, nickname, club_name, newly_active, newly_pending) =
                self.ensure_member_for_schedule(club_id, user_id, nick_arg)?;
            Ok(ScheduleMemberJoinOutcome {
                club_name,
                membership_status,
                nickname,
                newly_active,
                newly_pending,
            })
        })
    }

    fn update_member_nickname<'a>(
        &'a self,
        club_id: ClubId,
        actor: UserId,
        target_user_id: UserId,
        new_nickname: &'a str,
    ) -> BoxFuture<'a, Result<ClubMembership, ClubError>> {
        Box::pin(async move {
            self.update_club_nickname(club_id, actor, target_user_id, new_nickname)
        })
    }
}
