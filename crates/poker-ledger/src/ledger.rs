//! `LedgerPort` trait and `InMemoryClubLedger` implementation.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::RwLock;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::error::LedgerError;
use crate::export::{
    export_club_period_csv, export_club_period_png, export_session_summary_csv,
    export_session_summary_png, format_signed_chips_plain, SummaryCardExport,
};
use crate::types::{
    AdjustmentId, BoxFuture, ChipRequest, ChipRequestStatus, Chips, ClosePeriodRequest,
    ClosePeriodResult, ClubId, ClubPeriodLedger, HistoricalPeriodArchive, LedgerActor,
    LedgerPeriod, LedgerRole, LimitScope, ManualAdjustmentRequest, ManualLedgerAdjustment,
    MemberChipLimit, MemberLedgerView, MemberPeriodSummary, PeriodId, PeriodStatus,
    PlayerSessionClose, SessionChipRecord, SessionId, StackAdjustment,
    StackAdjustmentRecord, TableId, Timestamp, TransferId, UserId, MIN_PERIOD_RETENTION_MS,
};

/// Asynchronous port used by `TableActor` to handle virtual chip buy-ins, stack adjustments,
/// and session accounting without coupling gameplay loops to a specific storage engine.
pub trait LedgerPort: Send + Sync {
    /// Request virtual chips for a seat. Auto-approves if within member's `auto_approve_limit`.
    fn request_chips(
        &self,
        req: ChipRequest,
    ) -> BoxFuture<'_, Result<ChipRequestStatus, LedgerError>>;

    /// Floor Admin (Owner/Manager) approves or rejects a queued chip request.
    fn decide_chip_request(
        &self,
        request_id: TransferId,
        actor_id: UserId,
        approve: bool,
    ) -> BoxFuture<'_, Result<ChipRequestStatus, LedgerError>>;

    /// Look up an authentic `PendingApproval` chip request by `request_id` (SEC-02).
    fn lookup_pending_chip_request(
        &self,
        _request_id: TransferId,
    ) -> BoxFuture<'_, Result<Option<ChipRequest>, LedgerError>> {
        Box::pin(async { Ok(None) })
    }

    /// Record a mid-session stack adjustment approved by Owner/Manager.
    fn record_stack_adjustment(
        &self,
        adj: StackAdjustment,
    ) -> BoxFuture<'_, Result<TransferId, LedgerError>>;

    /// Finalize a player's session when standing up or closing a table.
    fn close_player_session(
        &self,
        summary: PlayerSessionClose,
    ) -> BoxFuture<'_, Result<(), LedgerError>>;
}

/// Asynchronous port for exporting Club Period Ledgers (CSV & PNG summary cards).
pub trait LedgerExportPort: Send + Sync {
    /// Export a Club Period Ledger (active or archived) as a Zero-Fiat CSV string.
    fn export_club_period_csv_async(
        &self,
        actor: LedgerActor,
        club_id: ClubId,
        period_id: Option<PeriodId>,
    ) -> BoxFuture<'_, Result<String, LedgerError>>;

    /// Export a Club Period Ledger (active or archived) as a PNG summary card.
    fn export_club_period_png_async(
        &self,
        actor: LedgerActor,
        club_id: ClubId,
        period_id: Option<PeriodId>,
    ) -> BoxFuture<'_, Result<SummaryCardExport, LedgerError>>;
}

#[derive(Debug, Clone)]
struct StoredChipRequest {
    request: ChipRequest,
    status: ChipRequestStatus,
    period_id: PeriodId,
}

#[derive(Debug, Clone)]
struct StoredSessionClose {
    explicit_chips_in: Option<Chips>,
    record: SessionChipRecord,
}

#[derive(Debug, Clone)]
struct ActivePeriodData {
    period: LedgerPeriod,
    sessions: Vec<SessionChipRecord>,
    manual_adjustments: Vec<ManualLedgerAdjustment>,
    stack_adjustments: Vec<StackAdjustmentRecord>,
}

#[derive(Debug)]
struct LedgerState {
    next_period_id: u64,
    next_adjustment_id: u64,
    clock_override_ms: Option<Timestamp>,
    roles: HashMap<(ClubId, UserId), LedgerRole>,
    member_limits: HashMap<(ClubId, UserId), MemberChipLimit>,
    chip_requests: HashMap<TransferId, StoredChipRequest>,
    request_order: Vec<TransferId>,
    stack_adjustments_by_transfer: HashMap<TransferId, StackAdjustmentRecord>,
    manual_adjustments_by_transfer: HashMap<TransferId, ManualLedgerAdjustment>,
    closed_sessions_by_key: HashMap<(TableId, SessionId, UserId), StoredSessionClose>,
    closed_sessions_by_transfer: HashMap<TransferId, (TableId, SessionId, UserId)>,
    active_tables: BTreeSet<(ClubId, TableId)>,
    active_periods: HashMap<ClubId, ActivePeriodData>,
    archived_periods: HashMap<(ClubId, PeriodId), HistoricalPeriodArchive>,
    club_archive_order: HashMap<ClubId, Vec<PeriodId>>,
}

impl Default for LedgerState {
    fn default() -> Self {
        Self {
            next_period_id: 1,
            next_adjustment_id: 1,
            clock_override_ms: None,
            roles: HashMap::new(),
            member_limits: HashMap::new(),
            chip_requests: HashMap::new(),
            request_order: Vec::new(),
            stack_adjustments_by_transfer: HashMap::new(),
            manual_adjustments_by_transfer: HashMap::new(),
            closed_sessions_by_key: HashMap::new(),
            closed_sessions_by_transfer: HashMap::new(),
            active_tables: BTreeSet::new(),
            active_periods: HashMap::new(),
            archived_periods: HashMap::new(),
            club_archive_order: HashMap::new(),
        }
    }
}

/// Thread-safe, in-memory implementation of [`LedgerPort`] and full Club Period Ledger
/// accounting for headless testing, simulation, and local integration.
#[derive(Debug, Default)]
pub struct InMemoryClubLedger {
    state: RwLock<LedgerState>,
}

impl InMemoryClubLedger {
    /// Creates an empty [`InMemoryClubLedger`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets a deterministic clock timestamp (in Unix milliseconds) used when decisions
    /// do not carry an explicit timestamp (such as [`LedgerPort::decide_chip_request`]).
    pub fn set_clock_ms(&self, now_ms: Timestamp) {
        let mut state = self.state.write().expect("ledger rwlock poisoned");
        state.clock_override_ms = Some(now_ms);
    }

    /// Clears the deterministic clock override so system time is used.
    pub fn clear_clock_override(&self) {
        let mut state = self.state.write().expect("ledger rwlock poisoned");
        state.clock_override_ms = None;
    }

    /// Registers or updates a user's [`LedgerRole`] inside a club.
    pub fn set_member_role(&self, club_id: ClubId, user_id: UserId, role: LedgerRole) {
        let mut state = self.state.write().expect("ledger rwlock poisoned");
        state.roles.insert((club_id, user_id), role);
    }

    /// Returns a user's registered [`LedgerRole`] in a club, if configured.
    #[must_use]
    pub fn get_member_role(&self, club_id: ClubId, user_id: UserId) -> Option<LedgerRole> {
        let state = self.state.read().expect("ledger rwlock poisoned");
        state.roles.get(&(club_id, user_id)).copied()
    }

    /// Configures or updates a member's pre-approved virtual chip limit inside a club.
    pub fn set_member_chip_limit(&self, limit: MemberChipLimit) {
        let mut state = self.state.write().expect("ledger rwlock poisoned");
        state
            .member_limits
            .insert((limit.club_id, limit.user_id), limit);
    }

    /// Retrieves a member's configured [`MemberChipLimit`], if any.
    #[must_use]
    pub fn get_member_chip_limit(
        &self,
        club_id: ClubId,
        user_id: UserId,
    ) -> Option<MemberChipLimit> {
        let state = self.state.read().expect("ledger rwlock poisoned");
        state.member_limits.get(&(club_id, user_id)).copied()
    }

    /// Marks a club table as active/open for period-close table checks.
    pub fn mark_table_active(&self, club_id: ClubId, table_id: TableId) {
        let mut state = self.state.write().expect("ledger rwlock poisoned");
        state.active_tables.insert((club_id, table_id));
    }

    /// Marks a club table as closed.
    pub fn mark_table_closed(&self, club_id: ClubId, table_id: TableId) {
        let mut state = self.state.write().expect("ledger rwlock poisoned");
        state.active_tables.remove(&(club_id, table_id));
    }

    /// Explicitly opens an active ledger period for `club_id` if none is currently open,
    /// returning the active [`LedgerPeriod`].
    pub fn ensure_active_period(&self, club_id: ClubId, opened_at: Timestamp) -> LedgerPeriod {
        let mut state = self.state.write().expect("ledger rwlock poisoned");
        ensure_active_period_locked(&mut state, club_id, opened_at)
            .period
            .clone()
    }

    /// Floor Admin (Owner or Manager) approves or rejects a queued chip request with an explicit timestamp.
    pub fn decide_chip_request_at(
        &self,
        request_id: TransferId,
        actor_id: UserId,
        approve: bool,
        decided_at: Timestamp,
    ) -> Result<ChipRequestStatus, LedgerError> {
        let mut state = self.state.write().expect("ledger rwlock poisoned");
        decide_chip_request_locked(&mut state, request_id, actor_id, approve, decided_at)
    }

    /// Lists all pending chip requests awaiting floor admin approval for a club.
    pub fn pending_chip_requests(
        &self,
        actor: &LedgerActor,
        club_id: ClubId,
    ) -> Result<Vec<ChipRequest>, LedgerError> {
        let state = self.state.read().expect("ledger rwlock poisoned");
        verify_actor_claim(&state, club_id, actor)?;
        if !actor.can_manage_floor() {
            return Err(LedgerError::Unauthorized);
        }

        let mut pending = Vec::new();
        for tid in &state.request_order {
            if let Some(stored) = state.chip_requests.get(tid) {
                if stored.request.club_id == club_id
                    && matches!(stored.status, ChipRequestStatus::PendingApproval { .. })
                {
                    pending.push(stored.request.clone());
                }
            }
        }
        Ok(pending)
    }

    /// Records a manual virtual chip adjustment on a club's active ledger period.
    ///
    /// Only Club Owners are authorized. Requires a non-zero `delta_chips` and a non-empty `reason`.
    /// Idempotent via `req.transfer_id`.
    pub fn record_manual_adjustment(
        &self,
        req: ManualAdjustmentRequest,
    ) -> Result<ManualLedgerAdjustment, LedgerError> {
        if req.delta_chips == 0 {
            return Err(LedgerError::InvalidAmount);
        }
        if req.reason.trim().is_empty() {
            return Err(LedgerError::EmptyReason);
        }

        let mut state = self.state.write().expect("ledger rwlock poisoned");
        require_owner_role(&state, req.club_id, req.actor_user_id)?;

        if let Some(existing) = state.manual_adjustments_by_transfer.get(&req.transfer_id) {
            if existing.club_id == req.club_id
                && existing.target_user_id == req.target_user_id
                && existing.actor_user_id == req.actor_user_id
                && existing.delta_chips == req.delta_chips
                && existing.reason == req.reason
            {
                return Ok(existing.clone());
            }
            return Err(LedgerError::IdempotencyConflict {
                transfer_id: req.transfer_id,
            });
        }

        let adjustment_id = AdjustmentId::new(state.next_adjustment_id);
        state.next_adjustment_id = state
            .next_adjustment_id
            .checked_add(1)
            .ok_or(LedgerError::ArithmeticOverflow)?;

        let active = ensure_active_period_locked(&mut state, req.club_id, req.created_at);
        let period_id = active.period.period_id;

        let record = ManualLedgerAdjustment {
            adjustment_id,
            transfer_id: req.transfer_id,
            club_id: req.club_id,
            period_id,
            target_user_id: req.target_user_id,
            actor_user_id: req.actor_user_id,
            delta_chips: req.delta_chips,
            reason: req.reason,
            created_at: req.created_at,
        };

        active.manual_adjustments.push(record.clone());
        state
            .manual_adjustments_by_transfer
            .insert(req.transfer_id, record.clone());
        Ok(record)
    }

    /// Queries a single member's ledger view for the active period (`period_id = None`) or a
    /// specific archived/active `period_id`.
    ///
    /// Enforces visibility split: a `Member` (or restricted `Manager`) may query only their own
    /// `user_id`; querying another member requires `Owner` or `Manager { can_view_full_ledger: true }`.
    pub fn get_member_period_ledger(
        &self,
        actor: &LedgerActor,
        club_id: ClubId,
        period_id: Option<PeriodId>,
        target_user_id: UserId,
    ) -> Result<MemberLedgerView, LedgerError> {
        let state = self.state.read().expect("ledger rwlock poisoned");
        verify_actor_claim(&state, club_id, actor)?;

        if actor.user_id != target_user_id && !actor.can_view_full_ledger() {
            return Err(LedgerError::Unauthorized);
        }

        let snapshot = resolve_period_snapshot(&state, club_id, period_id)?;
        let sessions: Vec<SessionChipRecord> = snapshot
            .sessions
            .iter()
            .filter(|s| s.user_id == target_user_id)
            .cloned()
            .collect();
        let manual_adjustments: Vec<ManualLedgerAdjustment> = snapshot
            .manual_adjustments
            .iter()
            .filter(|a| a.target_user_id == target_user_id)
            .cloned()
            .collect();
        let summary = snapshot
            .member_summaries
            .into_iter()
            .find(|m| m.user_id == target_user_id)
            .unwrap_or(MemberPeriodSummary {
                club_id,
                period_id: snapshot.period.period_id,
                user_id: target_user_id,
                total_chips_in: 0,
                total_chips_out: 0,
                session_net_delta: 0,
                manual_adjustment_delta: 0,
                net_delta: 0,
                hands_played: 0,
                sessions_attended: 0,
            });

        Ok(MemberLedgerView {
            period: snapshot.period,
            summary,
            sessions,
            manual_adjustments,
        })
    }

    /// Queries the full cumulative Club Period Ledger for the active period (`period_id = None`)
    /// or a specific archived/active `period_id`.
    ///
    /// Restricted to `Owner` and `Manager { can_view_full_ledger: true }`.
    pub fn get_club_period_ledger(
        &self,
        actor: &LedgerActor,
        club_id: ClubId,
        period_id: Option<PeriodId>,
    ) -> Result<ClubPeriodLedger, LedgerError> {
        let state = self.state.read().expect("ledger rwlock poisoned");
        verify_actor_claim(&state, club_id, actor)?;
        if !actor.can_view_full_ledger() {
            return Err(LedgerError::Unauthorized);
        }

        resolve_period_snapshot(&state, club_id, period_id)
    }

    /// Closes the club's current active period into an immutable [`HistoricalPeriodArchive`]
    /// retained for at least 90 days, and opens a fresh active period with zeroed counters.
    ///
    /// Only Club Owners are authorized.
    pub fn close_and_reset_period(
        &self,
        req: ClosePeriodRequest,
    ) -> Result<ClosePeriodResult, LedgerError> {
        let mut state = self.state.write().expect("ledger rwlock poisoned");
        require_owner_role(&state, req.club_id, req.actor_user_id)?;

        if req.require_zero_active_tables {
            let active_count = count_active_tables(&state, req.club_id);
            if active_count > 0 {
                return Err(LedgerError::ActiveTablesOpen {
                    count: active_count,
                });
            }
        }

        let min_retain = req
            .closed_at
            .checked_add(MIN_PERIOD_RETENTION_MS)
            .ok_or(LedgerError::ArithmeticOverflow)?;
        let retain_until = match req.retain_until {
            Some(explicit) => {
                if explicit < min_retain {
                    return Err(LedgerError::InvalidRetentionPeriod);
                }
                explicit
            }
            None => min_retain,
        };

        let active_data = state
            .active_periods
            .remove(&req.club_id)
            .ok_or(LedgerError::NotFound)?;

        let mut archived_period = active_data.period;
        archived_period.status = PeriodStatus::Archived;
        archived_period.closed_at = Some(req.closed_at);
        archived_period.retain_until = Some(retain_until);

        let member_summaries = build_member_summaries(
            req.club_id,
            archived_period.period_id,
            &active_data.sessions,
            &active_data.manual_adjustments,
        )?;

        let archive = HistoricalPeriodArchive {
            period: archived_period.clone(),
            member_summaries,
            sessions: active_data.sessions,
            manual_adjustments: active_data.manual_adjustments,
            stack_adjustments: active_data.stack_adjustments,
        };

        let archived_id = archived_period.period_id;
        state
            .archived_periods
            .insert((req.club_id, archived_id), archive.clone());
        state
            .club_archive_order
            .entry(req.club_id)
            .or_default()
            .push(archived_id);

        let new_period_id = PeriodId::new(state.next_period_id);
        state.next_period_id = state
            .next_period_id
            .checked_add(1)
            .ok_or(LedgerError::ArithmeticOverflow)?;

        let new_period = LedgerPeriod {
            period_id: new_period_id,
            club_id: req.club_id,
            status: PeriodStatus::Active,
            opened_at: req.closed_at,
            closed_at: None,
            retain_until: None,
        };

        state.active_periods.insert(
            req.club_id,
            ActivePeriodData {
                period: new_period.clone(),
                sessions: Vec::new(),
                manual_adjustments: Vec::new(),
                stack_adjustments: Vec::new(),
            },
        );

        Ok(ClosePeriodResult {
            archived_period: archive,
            new_active_period: new_period,
        })
    }

    /// Lists all immutable historical period archives for a club (Admin-only).
    pub fn list_archived_periods(
        &self,
        actor: &LedgerActor,
        club_id: ClubId,
    ) -> Result<Vec<HistoricalPeriodArchive>, LedgerError> {
        let state = self.state.read().expect("ledger rwlock poisoned");
        verify_actor_claim(&state, club_id, actor)?;
        if !actor.can_view_full_ledger() {
            return Err(LedgerError::Unauthorized);
        }

        let mut result = Vec::new();
        if let Some(ids) = state.club_archive_order.get(&club_id) {
            for &pid in ids {
                if let Some(archive) = state.archived_periods.get(&(club_id, pid)) {
                    result.push(archive.clone());
                }
            }
        }
        Ok(result)
    }

    /// Purges archived periods whose `retain_until` retention deadline has strictly expired
    /// (`now > retain_until`). Archives within their 90d+ retention window are never removed.
    pub fn purge_expired_archives(&self, now: Timestamp) -> usize {
        let mut state = self.state.write().expect("ledger rwlock poisoned");
        let mut expired_keys = Vec::new();
        for (&key, archive) in &state.archived_periods {
            if let Some(retain_until) = archive.period.retain_until {
                if now > retain_until {
                    expired_keys.push(key);
                }
            }
        }
        let count = expired_keys.len();
        for (club_id, period_id) in expired_keys {
            state.archived_periods.remove(&(club_id, period_id));
            if let Some(order) = state.club_archive_order.get_mut(&club_id) {
                order.retain(|&pid| pid != period_id);
            }
        }
        count
    }

    /// Rejects any attempt to append or mutate an already-archived period.
    pub fn assert_period_mutable(
        &self,
        club_id: ClubId,
        period_id: PeriodId,
    ) -> Result<(), LedgerError> {
        let state = self.state.read().expect("ledger rwlock poisoned");
        if state.archived_periods.contains_key(&(club_id, period_id)) {
            return Err(LedgerError::PeriodArchived { period_id });
        }
        match state.active_periods.get(&club_id) {
            Some(active) if active.period.period_id == period_id => Ok(()),
            _ => Err(LedgerError::NotFound),
        }
    }

    /// Exports a full Club Period Ledger (active or archived) as a Zero-Fiat CSV string.
    ///
    /// Restricted to `Owner` and `Manager { can_view_full_ledger: true }`.
    pub fn export_club_period_csv(
        &self,
        actor: &LedgerActor,
        club_id: ClubId,
        period_id: Option<PeriodId>,
    ) -> Result<String, LedgerError> {
        let ledger = self.get_club_period_ledger(actor, club_id, period_id)?;
        export_club_period_csv(&ledger)
    }

    /// Exports a full Club Period Ledger (active or archived) as a pure-Rust PNG summary card.
    ///
    /// Restricted to `Owner` and `Manager { can_view_full_ledger: true }`.
    pub fn export_club_period_png(
        &self,
        actor: &LedgerActor,
        club_id: ClubId,
        period_id: Option<PeriodId>,
    ) -> Result<SummaryCardExport, LedgerError> {
        let ledger = self.get_club_period_ledger(actor, club_id, period_id)?;
        export_club_period_png(&ledger)
    }

    /// Exports a specific closed session summary as a Zero-Fiat CSV string.
    ///
    /// Restricted to `Owner` and `Manager { can_view_full_ledger: true }`.
    pub fn export_session_summary_csv(
        &self,
        actor: &LedgerActor,
        club_id: ClubId,
        table_id: TableId,
        session_id: SessionId,
        user_id: UserId,
    ) -> Result<String, LedgerError> {
        let record = self.get_session_for_export(actor, club_id, table_id, session_id, user_id)?;
        export_session_summary_csv(&record)
    }

    /// Exports a specific closed session summary as a pure-Rust PNG summary card.
    ///
    /// Restricted to `Owner` and `Manager { can_view_full_ledger: true }`.
    pub fn export_session_summary_png(
        &self,
        actor: &LedgerActor,
        club_id: ClubId,
        table_id: TableId,
        session_id: SessionId,
        user_id: UserId,
    ) -> Result<SummaryCardExport, LedgerError> {
        let record = self.get_session_for_export(actor, club_id, table_id, session_id, user_id)?;
        export_session_summary_png(&record)
    }

    fn get_session_for_export(
        &self,
        actor: &LedgerActor,
        club_id: ClubId,
        table_id: TableId,
        session_id: SessionId,
        user_id: UserId,
    ) -> Result<SessionChipRecord, LedgerError> {
        let state = self.state.read().expect("ledger rwlock poisoned");
        verify_actor_claim(&state, club_id, actor)?;
        if !actor.can_view_full_ledger() {
            return Err(LedgerError::Unauthorized);
        }
        let stored = state
            .closed_sessions_by_key
            .get(&(table_id, session_id, user_id))
            .ok_or(LedgerError::NotFound)?;
        if stored.record.club_id != club_id {
            return Err(LedgerError::NotFound);
        }
        Ok(stored.record.clone())
    }
}

impl LedgerExportPort for InMemoryClubLedger {
    fn export_club_period_csv_async(
        &self,
        actor: LedgerActor,
        club_id: ClubId,
        period_id: Option<PeriodId>,
    ) -> BoxFuture<'_, Result<String, LedgerError>> {
        Box::pin(async move { self.export_club_period_csv(&actor, club_id, period_id) })
    }

    fn export_club_period_png_async(
        &self,
        actor: LedgerActor,
        club_id: ClubId,
        period_id: Option<PeriodId>,
    ) -> BoxFuture<'_, Result<SummaryCardExport, LedgerError>> {
        Box::pin(async move { self.export_club_period_png(&actor, club_id, period_id) })
    }
}

impl LedgerPort for InMemoryClubLedger {
    fn request_chips(
        &self,
        req: ChipRequest,
    ) -> BoxFuture<'_, Result<ChipRequestStatus, LedgerError>> {
        Box::pin(async move {
            if req.amount == 0 {
                return Err(LedgerError::InvalidAmount);
            }

            let mut state = self.state.write().expect("ledger rwlock poisoned");

            if let Some(existing) = state.chip_requests.get(&req.transfer_id) {
                if existing.request == req {
                    return Ok(existing.status.clone());
                }
                return Err(LedgerError::IdempotencyConflict {
                    transfer_id: req.transfer_id,
                });
            }

            let active = ensure_active_period_locked(&mut state, req.club_id, req.requested_at);
            let period_id = active.period.period_id;

            let should_auto_approve = match state.member_limits.get(&(req.club_id, req.user_id)) {
                Some(MemberChipLimit {
                    auto_approve_limit: Some(limit),
                    scope,
                    ..
                }) => {
                    let already_approved = sum_approved_chips_for_scope(
                        &state,
                        req.club_id,
                        req.table_id,
                        req.session_id,
                        req.user_id,
                        period_id,
                        *scope,
                    )?;
                    already_approved
                        .checked_add(req.amount)
                        .ok_or(LedgerError::ArithmeticOverflow)?
                        <= *limit
                }
                _ => false,
            };

            let status = if should_auto_approve {
                ChipRequestStatus::AutoApproved {
                    transfer_id: req.transfer_id,
                    approved_chips: req.amount,
                }
            } else {
                ChipRequestStatus::PendingApproval {
                    transfer_id: req.transfer_id,
                    requested_chips: req.amount,
                }
            };

            let tid = req.transfer_id;
            state.chip_requests.insert(
                tid,
                StoredChipRequest {
                    request: req,
                    status: status.clone(),
                    period_id,
                },
            );
            state.request_order.push(tid);

            Ok(status)
        })
    }

    fn decide_chip_request(
        &self,
        request_id: TransferId,
        actor_id: UserId,
        approve: bool,
    ) -> BoxFuture<'_, Result<ChipRequestStatus, LedgerError>> {
        Box::pin(async move {
            let mut state = self.state.write().expect("ledger rwlock poisoned");
            let decided_at = current_time_ms(&state);
            decide_chip_request_locked(&mut state, request_id, actor_id, approve, decided_at)
        })
    }

    fn lookup_pending_chip_request(
        &self,
        request_id: TransferId,
    ) -> BoxFuture<'_, Result<Option<ChipRequest>, LedgerError>> {
        Box::pin(async move {
            let state = self.state.read().expect("ledger rwlock poisoned");
            Ok(state.chip_requests.get(&request_id).and_then(|stored| {
                if matches!(stored.status, ChipRequestStatus::PendingApproval { .. }) {
                    Some(stored.request.clone())
                } else {
                    None
                }
            }))
        })
    }

    fn record_stack_adjustment(
        &self,
        adj: StackAdjustment,
    ) -> BoxFuture<'_, Result<TransferId, LedgerError>> {
        Box::pin(async move {
            if adj.delta_chips == 0 {
                return Err(LedgerError::InvalidAmount);
            }
            if adj.reason.trim().is_empty() {
                return Err(LedgerError::EmptyReason);
            }

            let mut state = self.state.write().expect("ledger rwlock poisoned");
            require_floor_role(&state, adj.club_id, adj.actor_user_id)?;

            if let Some(existing) = state.stack_adjustments_by_transfer.get(&adj.transfer_id) {
                if existing.club_id == adj.club_id
                    && existing.table_id == adj.table_id
                    && existing.session_id == adj.session_id
                    && existing.target_user_id == adj.target_user_id
                    && existing.actor_user_id == adj.actor_user_id
                    && existing.delta_chips == adj.delta_chips
                    && existing.reason == adj.reason
                {
                    return Ok(adj.transfer_id);
                }
                return Err(LedgerError::IdempotencyConflict {
                    transfer_id: adj.transfer_id,
                });
            }

            let active = ensure_active_period_locked(&mut state, adj.club_id, adj.adjusted_at);
            let period_id = active.period.period_id;

            let public_notice = format!(
                "Table {} | User {} virtual stack adjusted by {} ({})",
                adj.table_id,
                adj.target_user_id,
                format_signed_chips_plain(adj.delta_chips),
                adj.reason.trim()
            );

            let record = StackAdjustmentRecord {
                transfer_id: adj.transfer_id,
                club_id: adj.club_id,
                period_id,
                table_id: adj.table_id,
                session_id: adj.session_id,
                target_user_id: adj.target_user_id,
                actor_user_id: adj.actor_user_id,
                delta_chips: adj.delta_chips,
                reason: adj.reason,
                public_notice,
                adjusted_at: adj.adjusted_at,
            };

            active.stack_adjustments.push(record.clone());
            state
                .stack_adjustments_by_transfer
                .insert(adj.transfer_id, record);

            Ok(adj.transfer_id)
        })
    }

    fn close_player_session(
        &self,
        summary: PlayerSessionClose,
    ) -> BoxFuture<'_, Result<(), LedgerError>> {
        Box::pin(async move {
            let mut state = self.state.write().expect("ledger rwlock poisoned");

            let resolved_chips_in = match summary.chips_in {
                Some(explicit) => explicit,
                None => compute_session_chips_in(
                    &state,
                    summary.club_id,
                    summary.table_id,
                    summary.session_id,
                    summary.user_id,
                )?,
            };

            let session_key = (summary.table_id, summary.session_id, summary.user_id);

            if let Some(&existing_key) = state.closed_sessions_by_transfer.get(&summary.transfer_id)
            {
                let stored = state
                    .closed_sessions_by_key
                    .get(&existing_key)
                    .ok_or(LedgerError::NotFound)?;
                if existing_key == session_key
                    && stored.record.club_id == summary.club_id
                    && stored.explicit_chips_in == summary.chips_in
                    && stored.record.chips_in == resolved_chips_in
                    && stored.record.chips_out == summary.chips_out
                    && stored.record.hands_played == summary.hands_played
                {
                    return Ok(());
                }
                return Err(LedgerError::IdempotencyConflict {
                    transfer_id: summary.transfer_id,
                });
            }

            if let Some(stored) = state.closed_sessions_by_key.get(&session_key) {
                if stored.record.club_id == summary.club_id
                    && stored.record.chips_in == resolved_chips_in
                    && stored.record.chips_out == summary.chips_out
                    && stored.record.hands_played == summary.hands_played
                {
                    return Ok(());
                }
                return Err(LedgerError::SessionAlreadyClosed {
                    table_id: summary.table_id,
                    session_id: summary.session_id,
                });
            }

            let out_signed =
                i64::try_from(summary.chips_out).map_err(|_| LedgerError::ArithmeticOverflow)?;
            let in_signed =
                i64::try_from(resolved_chips_in).map_err(|_| LedgerError::ArithmeticOverflow)?;
            let net_delta = out_signed
                .checked_sub(in_signed)
                .ok_or(LedgerError::ArithmeticOverflow)?;

            let active = ensure_active_period_locked(&mut state, summary.club_id, summary.closed_at);
            let period_id = active.period.period_id;

            let record = SessionChipRecord {
                session_id: summary.session_id,
                club_id: summary.club_id,
                table_id: summary.table_id,
                period_id,
                user_id: summary.user_id,
                chips_in: resolved_chips_in,
                chips_out: summary.chips_out,
                net_delta,
                hands_played: summary.hands_played,
                closed_at: summary.closed_at,
            };

            active.sessions.push(record.clone());
            state.closed_sessions_by_key.insert(
                session_key,
                StoredSessionClose {
                    explicit_chips_in: summary.chips_in,
                    record,
                },
            );
            state
                .closed_sessions_by_transfer
                .insert(summary.transfer_id, session_key);

            Ok(())
        })
    }
}

fn current_time_ms(state: &LedgerState) -> Timestamp {
    if let Some(ts) = state.clock_override_ms {
        return ts;
    }
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn verify_actor_claim(
    state: &LedgerState,
    club_id: ClubId,
    actor: &LedgerActor,
) -> Result<(), LedgerError> {
    if let Some(&registered) = state.roles.get(&(club_id, actor.user_id)) {
        if registered != actor.role {
            return Err(LedgerError::Unauthorized);
        }
    }
    Ok(())
}

fn require_floor_role(
    state: &LedgerState,
    club_id: ClubId,
    actor_id: UserId,
) -> Result<(), LedgerError> {
    match state.roles.get(&(club_id, actor_id)) {
        Some(LedgerRole::Owner | LedgerRole::Manager { .. }) => Ok(()),
        _ => Err(LedgerError::Unauthorized),
    }
}

fn require_owner_role(
    state: &LedgerState,
    club_id: ClubId,
    actor_id: UserId,
) -> Result<(), LedgerError> {
    match state.roles.get(&(club_id, actor_id)) {
        Some(LedgerRole::Owner) => Ok(()),
        _ => Err(LedgerError::Unauthorized),
    }
}

fn ensure_active_period_locked(
    state: &mut LedgerState,
    club_id: ClubId,
    opened_at: Timestamp,
) -> &mut ActivePeriodData {
    if !state.active_periods.contains_key(&club_id) {
        let period_id = PeriodId::new(state.next_period_id);
        state.next_period_id += 1;
        state.active_periods.insert(
            club_id,
            ActivePeriodData {
                period: LedgerPeriod {
                    period_id,
                    club_id,
                    status: PeriodStatus::Active,
                    opened_at,
                    closed_at: None,
                    retain_until: None,
                },
                sessions: Vec::new(),
                manual_adjustments: Vec::new(),
                stack_adjustments: Vec::new(),
            },
        );
    }
    state
        .active_periods
        .get_mut(&club_id)
        .expect("active period inserted")
}

fn decide_chip_request_locked(
    state: &mut LedgerState,
    request_id: TransferId,
    actor_id: UserId,
    approve: bool,
    decided_at: Timestamp,
) -> Result<ChipRequestStatus, LedgerError> {
    let club_id = state
        .chip_requests
        .get(&request_id)
        .ok_or(LedgerError::NotFound)?
        .request
        .club_id;
    require_floor_role(state, club_id, actor_id)?;

    let stored = state
        .chip_requests
        .get_mut(&request_id)
        .ok_or(LedgerError::NotFound)?;

    match &stored.status {
        ChipRequestStatus::PendingApproval {
            transfer_id,
            requested_chips,
        } => {
            let new_status = if approve {
                ChipRequestStatus::Approved {
                    transfer_id: *transfer_id,
                    approved_chips: *requested_chips,
                    decided_by: actor_id,
                    decided_at,
                }
            } else {
                ChipRequestStatus::Rejected {
                    transfer_id: *transfer_id,
                    requested_chips: *requested_chips,
                    decided_by: actor_id,
                    decided_at,
                }
            };
            stored.status = new_status.clone();
            Ok(new_status)
        }
        ChipRequestStatus::Approved { decided_by, .. } if approve && *decided_by == actor_id => {
            Ok(stored.status.clone())
        }
        ChipRequestStatus::Rejected { decided_by, .. } if !approve && *decided_by == actor_id => {
            Ok(stored.status.clone())
        }
        _ => Err(LedgerError::RequestAlreadyDecided {
            transfer_id: request_id,
        }),
    }
}

fn sum_approved_chips_for_scope(
    state: &LedgerState,
    club_id: ClubId,
    table_id: TableId,
    session_id: SessionId,
    user_id: UserId,
    period_id: PeriodId,
    scope: LimitScope,
) -> Result<Chips, LedgerError> {
    let mut total: Chips = 0;
    for stored in state.chip_requests.values() {
        if stored.request.club_id != club_id
            || stored.request.user_id != user_id
            || stored.period_id != period_id
        {
            continue;
        }
        let scope_matches = match scope {
            LimitScope::PerTable => stored.request.table_id == table_id,
            LimitScope::PerSession => {
                stored.request.table_id == table_id && stored.request.session_id == session_id
            }
        };
        if !scope_matches {
            continue;
        }
        let approved = match stored.status {
            ChipRequestStatus::AutoApproved { approved_chips, .. }
            | ChipRequestStatus::Approved { approved_chips, .. } => approved_chips,
            ChipRequestStatus::PendingApproval { .. } | ChipRequestStatus::Rejected { .. } => 0,
        };
        total = total
            .checked_add(approved)
            .ok_or(LedgerError::ArithmeticOverflow)?;
    }
    Ok(total)
}

fn compute_session_chips_in(
    state: &LedgerState,
    club_id: ClubId,
    table_id: TableId,
    session_id: SessionId,
    user_id: UserId,
) -> Result<Chips, LedgerError> {
    let mut net_in: i128 = 0;

    for stored in state.chip_requests.values() {
        if stored.request.club_id == club_id
            && stored.request.table_id == table_id
            && stored.request.session_id == session_id
            && stored.request.user_id == user_id
        {
            let approved = match stored.status {
                ChipRequestStatus::AutoApproved { approved_chips, .. }
                | ChipRequestStatus::Approved { approved_chips, .. } => i128::from(approved_chips),
                ChipRequestStatus::PendingApproval { .. } | ChipRequestStatus::Rejected { .. } => 0,
            };
            net_in += approved;
        }
    }

    for adj in state.stack_adjustments_by_transfer.values() {
        if adj.club_id == club_id
            && adj.table_id == table_id
            && adj.session_id == session_id
            && adj.target_user_id == user_id
        {
            net_in += i128::from(adj.delta_chips);
        }
    }

    if net_in < 0 {
        return Err(LedgerError::InvalidAmount);
    }
    u64::try_from(net_in).map_err(|_| LedgerError::ArithmeticOverflow)
}

fn count_active_tables(state: &LedgerState, club_id: ClubId) -> usize {
    let mut open_tables: BTreeSet<TableId> = state
        .active_tables
        .iter()
        .filter(|&&(cid, _)| cid == club_id)
        .map(|&(_, tid)| tid)
        .collect();

    for stored in state.chip_requests.values() {
        if stored.request.club_id != club_id {
            continue;
        }
        let is_approved = matches!(
            stored.status,
            ChipRequestStatus::AutoApproved { .. } | ChipRequestStatus::Approved { .. }
        );
        if is_approved
            && !state.closed_sessions_by_key.contains_key(&(
                stored.request.table_id,
                stored.request.session_id,
                stored.request.user_id,
            ))
        {
            open_tables.insert(stored.request.table_id);
        }
    }

    open_tables.len()
}

fn resolve_period_snapshot(
    state: &LedgerState,
    club_id: ClubId,
    period_id: Option<PeriodId>,
) -> Result<ClubPeriodLedger, LedgerError> {
    match period_id {
        None => {
            let active = state
                .active_periods
                .get(&club_id)
                .ok_or(LedgerError::NotFound)?;
            let member_summaries = build_member_summaries(
                club_id,
                active.period.period_id,
                &active.sessions,
                &active.manual_adjustments,
            )?;
            Ok(ClubPeriodLedger {
                period: active.period.clone(),
                member_summaries,
                sessions: active.sessions.clone(),
                manual_adjustments: active.manual_adjustments.clone(),
                stack_adjustments: active.stack_adjustments.clone(),
            })
        }
        Some(pid) => {
            if let Some(active) = state.active_periods.get(&club_id) {
                if active.period.period_id == pid {
                    let member_summaries = build_member_summaries(
                        club_id,
                        active.period.period_id,
                        &active.sessions,
                        &active.manual_adjustments,
                    )?;
                    return Ok(ClubPeriodLedger {
                        period: active.period.clone(),
                        member_summaries,
                        sessions: active.sessions.clone(),
                        manual_adjustments: active.manual_adjustments.clone(),
                        stack_adjustments: active.stack_adjustments.clone(),
                    });
                }
            }
            if let Some(archive) = state.archived_periods.get(&(club_id, pid)) {
                return Ok(ClubPeriodLedger {
                    period: archive.period.clone(),
                    member_summaries: archive.member_summaries.clone(),
                    sessions: archive.sessions.clone(),
                    manual_adjustments: archive.manual_adjustments.clone(),
                    stack_adjustments: archive.stack_adjustments.clone(),
                });
            }
            Err(LedgerError::NotFound)
        }
    }
}

fn build_member_summaries(
    club_id: ClubId,
    period_id: PeriodId,
    sessions: &[SessionChipRecord],
    manual_adjustments: &[ManualLedgerAdjustment],
) -> Result<Vec<MemberPeriodSummary>, LedgerError> {
    let mut map: BTreeMap<UserId, MemberPeriodSummary> = BTreeMap::new();

    for s in sessions {
        let entry = map.entry(s.user_id).or_insert(MemberPeriodSummary {
            club_id,
            period_id,
            user_id: s.user_id,
            total_chips_in: 0,
            total_chips_out: 0,
            session_net_delta: 0,
            manual_adjustment_delta: 0,
            net_delta: 0,
            hands_played: 0,
            sessions_attended: 0,
        });
        entry.total_chips_in = entry
            .total_chips_in
            .checked_add(s.chips_in)
            .ok_or(LedgerError::ArithmeticOverflow)?;
        entry.total_chips_out = entry
            .total_chips_out
            .checked_add(s.chips_out)
            .ok_or(LedgerError::ArithmeticOverflow)?;
        entry.session_net_delta = entry
            .session_net_delta
            .checked_add(s.net_delta)
            .ok_or(LedgerError::ArithmeticOverflow)?;
        entry.net_delta = entry
            .session_net_delta
            .checked_add(entry.manual_adjustment_delta)
            .ok_or(LedgerError::ArithmeticOverflow)?;
        entry.hands_played = entry
            .hands_played
            .checked_add(u64::from(s.hands_played))
            .ok_or(LedgerError::ArithmeticOverflow)?;
        entry.sessions_attended = entry
            .sessions_attended
            .checked_add(1)
            .ok_or(LedgerError::ArithmeticOverflow)?;
    }

    for adj in manual_adjustments {
        let entry = map.entry(adj.target_user_id).or_insert(MemberPeriodSummary {
            club_id,
            period_id,
            user_id: adj.target_user_id,
            total_chips_in: 0,
            total_chips_out: 0,
            session_net_delta: 0,
            manual_adjustment_delta: 0,
            net_delta: 0,
            hands_played: 0,
            sessions_attended: 0,
        });
        entry.manual_adjustment_delta = entry
            .manual_adjustment_delta
            .checked_add(adj.delta_chips)
            .ok_or(LedgerError::ArithmeticOverflow)?;
        entry.net_delta = entry
            .session_net_delta
            .checked_add(entry.manual_adjustment_delta)
            .ok_or(LedgerError::ArithmeticOverflow)?;
    }

    Ok(map.into_values().collect())
}
