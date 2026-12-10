# Module 06: `poker-clubs` — Invite-Only Clubs, RBAC & Templates

> **Dependencies:** `poker-auth` (user identity refs), `poker-core` (`TableConfig` types).
> **PRD Coverage:** §5.1–5.4 (Private Club CRUD, Invite links, RBAC Matrix, Club Lobby, Templates, Guardrails, Bans, Nickname Lock & Admin Alias)

---

## 1. Responsibilities & Boundaries

- Manages invite-only Clubs (unlisted, never publicly searchable).
- Enforces Club soft limits (configurable server-side): max `3` owned clubs/account, max `250` members/club, max `5` concurrent active tables/club, max `5` saved table templates/club.
- Handles **Invite Links & 8-char Club Codes**: Approval Queue (default), Single-Use / Time-Limited Auto-Approve tokens, and instant link revocation/rotation.
- Enforces the **Owner / Manager / Member RBAC matrix** including Owner-configurable toggles (`manager_can_ban`, `manager_can_view_full_ledger`, `manager_daily_credit_cap`).
- Enforces **Club-Wide Bans** (immediate lobby + table eviction, blocks future invite acceptance) and **Member Nickname Lock + private Admin Alias**.
- Stores **Club Rule Guardrails** (min/max blinds, clocks, allowed variants) so Managers cannot launch out-of-policy tables from templates.

---

## 2. Core Data Model & Permission Checks

```rust
pub enum ClubRole { Owner, Manager, Member }

pub struct ManagerPermissions {
    pub can_manage_members: bool,      // Approve / Kick / Ban
    pub can_view_full_ledger: bool,    // Full club period ledger + export
    pub daily_credit_spend_cap: Option<u64>,
    pub per_table_credit_cap: Option<u64>,
}

pub struct ClubMembership {
    pub club_id: ClubId,
    pub user_id: UserId,
    pub role: ClubRole,
    pub club_nickname: String,
    pub nickname_locked: bool,
    pub admin_alias_note: Option<String>, // Visible strictly to Owner/Managers
    pub status: MembershipStatus,         // Pending | Active | Banned
}

pub trait ClubPort: Send + Sync {
    async fn authorize_table_launch(&self, club_id: ClubId, actor: UserId, template_or_cfg: &TableConfig) -> Result<ClubLaunchPermit, ClubError>;
    async fn verify_table_join_eligible(&self, club_id: ClubId, user_id: UserId) -> Result<ClubMemberProfile, ClubError>;
    async fn authorize_floor_action(&self, club_id: ClubId, actor: UserId, action: FloorPermission) -> Result<(), ClubError>;
}
```

---

## 3. Key Invariants & Flows

1. **Club-Wide Ban Cascade:**
   - Banning `user_id` updates `ClubMembership.status = Banned` inside a transaction and publishes `ClubMemberBanned { club_id, user_id }`.
   - Active `TableActor`s in that club subscribe to `ClubMemberBanned`: if seated, the player is marked `LeavingAfterHand` (auto-check/fold if acting or removed at hand end) and disconnected from the Club Lobby immediately.
2. **Guardrail Validation:**
   - `authorize_table_launch` validates `TableConfig` against the Club's locked `ClubGuardrails` and checks `concurrent_tables < max_concurrent_tables (5)`.
3. **Club Lobby Read Model:**
   - Returns pinned announcements, active club tables (variant, blinds, seated count, waitlist count), saved templates (for Owners/Managers), and member's personal ledger summary.

---

## 4. Testing Requirements

- Full RBAC matrix unit tests (Owner vs. Manager with toggles on/off vs. Member).
- Invite link tests: expired single-use token rejection, revoked link rejection, approval-queue transition.
- Ban enforcement test: banned user rejected on join and blocked from re-entering via valid club code.
- Guardrail enforcement test: Manager trying to launch a table outside Owner-locked clock/variant bounds fails cleanly.
