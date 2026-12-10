//! In-memory and mock implementations of [`BillingPort`] and [`ReceiptVerifier`].

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Mutex};

use crate::port::{BillingPort, BoxFuture, ReceiptVerifier};
use crate::types::{
    day_index_from_secs, should_start_billing, BillingApproval, BillingError, BillingNotification,
    CentiCredits, ChargeTickRequest, ClubId, CreditPack, LaunchBillingCheck, ManagerCapKind,
    ManagerSpendCapConfig, OwnerWalletSnapshot, PauseReason, RawReceipt, ReceiptGrantOutcome,
    ReceiptProvider, RegionId, RunwayEstimate, RunwayWarning, TableBillingInfo, TableBillingStatus,
    TableId, TablePauseMarker, TableTier, TickOutcome, UserId, VerifiedReceipt,
    IDLE_AUTO_PAUSE_SECS, LOW_BALANCE_WARNING_15M_SECS, LOW_BALANCE_WARNING_5M_SECS,
    STARTER_GRANT_CENTI_CREDITS, ZERO_BALANCE_GRACE_WINDOW_MS,
};

/// In-memory mock verifier for Apple IAP, Google Play Billing, Web Checkout, and Starter Grants.
#[derive(Debug)]
pub struct MockReceiptVerifier {
    state: Mutex<VerifierState>,
}

#[derive(Debug)]
struct VerifierState {
    sku_credits: HashMap<String, CentiCredits>,
    rejected_tokens: HashSet<String>,
    explicit_receipts: HashMap<(ReceiptProvider, String), Result<CentiCredits, String>>,
}

impl Default for MockReceiptVerifier {
    fn default() -> Self {
        Self::new()
    }
}

impl MockReceiptVerifier {
    /// Creates a new [`MockReceiptVerifier`] pre-seeded with the MVP credit pack SKUs and starter grant SKU.
    pub fn new() -> Self {
        let mut sku_credits = HashMap::new();
        for pack in CreditPack::mvp_catalog() {
            sku_credits.insert(pack.sku, pack.centi_credits);
        }
        sku_credits.insert(
            "starter_grant_4".to_owned(),
            STARTER_GRANT_CENTI_CREDITS,
        );

        Self {
            state: Mutex::new(VerifierState {
                sku_credits,
                rejected_tokens: HashSet::new(),
                explicit_receipts: HashMap::new(),
            }),
        }
    }

    /// Registers or updates an accepted product SKU and its [`CentiCredits`] value.
    pub fn register_sku(&self, sku: impl Into<String>, centi_credits: CentiCredits) {
        if let Ok(mut guard) = self.state.lock() {
            guard.sku_credits.insert(sku.into(), centi_credits);
        }
    }

    /// Marks a specific `payload_token` as rejected during verification.
    pub fn reject_token(&self, token: impl Into<String>) {
        if let Ok(mut guard) = self.state.lock() {
            guard.rejected_tokens.insert(token.into());
        }
    }

    /// Overrides verification behavior for an exact `(provider, external_tx_id)` pair.
    pub fn set_explicit_result(
        &self,
        provider: ReceiptProvider,
        external_tx_id: impl Into<String>,
        result: Result<CentiCredits, String>,
    ) {
        if let Ok(mut guard) = self.state.lock() {
            guard
                .explicit_receipts
                .insert((provider, external_tx_id.into()), result);
        }
    }
}

impl ReceiptVerifier for MockReceiptVerifier {
    fn verify_receipt(
        &self,
        raw: RawReceipt,
    ) -> BoxFuture<'_, Result<VerifiedReceipt, BillingError>> {
        Box::pin(async move {
            if raw.external_tx_id.trim().is_empty() {
                return Err(BillingError::InvalidReceipt {
                    provider: raw.provider,
                    reason: "external_tx_id cannot be empty".to_owned(),
                });
            }
            if raw.owner_id.as_str().trim().is_empty() {
                return Err(BillingError::InvalidReceipt {
                    provider: raw.provider,
                    reason: "owner_id cannot be empty".to_owned(),
                });
            }
            if raw.payload_token.trim().is_empty() || raw.payload_token.starts_with("invalid:") {
                return Err(BillingError::InvalidReceipt {
                    provider: raw.provider,
                    reason: "invalid store payload token".to_owned(),
                });
            }

            let guard = self.state.lock().map_err(|_| BillingError::InternalError {
                reason: "mock receipt verifier lock poisoned".to_owned(),
            })?;

            if guard.rejected_tokens.contains(&raw.payload_token) {
                return Err(BillingError::InvalidReceipt {
                    provider: raw.provider,
                    reason: "payload token explicitly rejected".to_owned(),
                });
            }

            let centi_credits = if let Some(explicit) = guard
                .explicit_receipts
                .get(&(raw.provider, raw.external_tx_id.clone()))
            {
                match explicit {
                    Ok(amount) => *amount,
                    Err(reason) => {
                        return Err(BillingError::InvalidReceipt {
                            provider: raw.provider,
                            reason: reason.clone(),
                        });
                    }
                }
            } else {
                *guard
                    .sku_credits
                    .get(&raw.product_sku)
                    .ok_or_else(|| BillingError::InvalidReceipt {
                        provider: raw.provider,
                        reason: format!("unknown product SKU: {}", raw.product_sku),
                    })?
            };

            if raw.provider == ReceiptProvider::StarterGrant
                && centi_credits != STARTER_GRANT_CENTI_CREDITS
            {
                return Err(BillingError::InvalidReceipt {
                    provider: raw.provider,
                    reason: format!(
                        "starter grant must equal {STARTER_GRANT_CENTI_CREDITS} centi-credits"
                    ),
                });
            }

            Ok(VerifiedReceipt {
                provider: raw.provider,
                external_tx_id: raw.external_tx_id,
                owner_id: raw.owner_id,
                centi_credits,
                product_sku: Some(raw.product_sku),
                verified_at_secs: raw.issued_at_secs,
            })
        })
    }
}

#[derive(Debug, Clone, Default)]
struct WalletRecord {
    balance: CentiCredits,
    starter_grant_claimed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ManagerCapKey {
    owner_id: UserId,
    club_id: Option<ClubId>,
    manager_id: UserId,
}

#[derive(Debug, Clone, Copy, Default)]
struct ManagerCaps {
    daily_cap: Option<CentiCredits>,
    per_table_cap: Option<CentiCredits>,
}

#[derive(Debug, Clone)]
struct TableRecord {
    owner_id: UserId,
    launched_by: UserId,
    club_id: Option<ClubId>,
    tier: TableTier,
    region: Option<RegionId>,
    status: TableBillingStatus,
}

#[derive(Debug, Clone)]
struct ChargedTickRecord {
    table_id: TableId,
    tick_index: u64,
    amount_charged: CentiCredits,
    remaining_balance_after: CentiCredits,
    newly_emitted_warning: Option<RunwayWarning>,
}

#[derive(Debug, Default)]
struct BillingState {
    wallets: HashMap<UserId, WalletRecord>,
    receipts: HashMap<(ReceiptProvider, String), VerifiedReceipt>,
    charged_ticks: HashMap<(TableId, u64), ChargedTickRecord>,
    manager_caps: HashMap<ManagerCapKey, ManagerCaps>,
    manager_daily_spend: HashMap<(ManagerCapKey, u64), CentiCredits>,
    manager_table_spend: HashMap<(ManagerCapKey, TableId), CentiCredits>,
    tables: HashMap<TableId, TableRecord>,
    last_warning_level: HashMap<UserId, RunwayWarning>,
    notifications: Vec<BillingNotification>,
}

/// Thread-safe in-memory implementation of [`BillingPort`].
///
/// Models atomic Shared Owner Wallet tick deductions, `(table_id, tick_index)` idempotency,
/// Manager daily and per-table spend caps, aggregate runway warnings, graceful zero-balance
/// pausing, idle auto-pause, and idempotent Apple/Google/Web/Starter receipt grants.
pub struct InMemoryBillingService {
    state: Mutex<BillingState>,
    verifier: Arc<dyn ReceiptVerifier>,
}

impl std::fmt::Debug for InMemoryBillingService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InMemoryBillingService")
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

impl Default for InMemoryBillingService {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryBillingService {
    /// Creates a new [`InMemoryBillingService`] backed by a default [`MockReceiptVerifier`].
    pub fn new() -> Self {
        Self::with_verifier(Arc::new(MockReceiptVerifier::new()))
    }

    /// Creates a new [`InMemoryBillingService`] with a custom [`ReceiptVerifier`].
    pub fn with_verifier(verifier: Arc<dyn ReceiptVerifier>) -> Self {
        Self {
            state: Mutex::new(BillingState::default()),
            verifier,
        }
    }

    /// Seeds an Owner's wallet balance directly (useful for test setup).
    pub fn seed_balance(&self, owner_id: impl Into<UserId>, balance: CentiCredits) {
        if let Ok(mut guard) = self.state.lock() {
            let entry = guard.wallets.entry(owner_id.into()).or_default();
            entry.balance = balance;
        }
    }

    /// Returns all notifications emitted so far.
    pub fn notifications(&self) -> Vec<BillingNotification> {
        self.state
            .lock()
            .map(|guard| guard.notifications.clone())
            .unwrap_or_default()
    }

    /// Returns the current [`TableBillingStatus`] for a table, if registered.
    pub fn table_status(&self, table_id: &TableId) -> Option<TableBillingStatus> {
        self.state
            .lock()
            .ok()
            .and_then(|guard| guard.tables.get(table_id).map(|t| t.status.clone()))
    }

    /// Returns a full [`TableBillingInfo`] snapshot for a registered table.
    pub fn table_info(&self, table_id: &TableId) -> Option<TableBillingInfo> {
        self.state.lock().ok().and_then(|guard| {
            guard.tables.get(table_id).map(|t| TableBillingInfo {
                table_id: table_id.clone(),
                owner_id: t.owner_id.clone(),
                launched_by: t.launched_by.clone(),
                club_id: t.club_id.clone(),
                tier: t.tier,
                region: t.region.clone(),
                status: t.status.clone(),
            })
        })
    }

    /// Returns how many [`CentiCredits`] a Manager has spent on a given UTC day index.
    pub fn manager_daily_spent(
        &self,
        owner_id: &UserId,
        club_id: Option<&ClubId>,
        manager_id: &UserId,
        day_index: u64,
    ) -> CentiCredits {
        let Ok(guard) = self.state.lock() else {
            return 0;
        };
        let key = resolve_manager_cap_key(&guard, owner_id, club_id, manager_id);
        guard
            .manager_daily_spend
            .get(&(key, day_index))
            .copied()
            .unwrap_or(0)
    }

    /// Returns how many [`CentiCredits`] a Manager has spent on a given table.
    pub fn manager_table_spent(
        &self,
        owner_id: &UserId,
        club_id: Option<&ClubId>,
        manager_id: &UserId,
        table_id: &TableId,
    ) -> CentiCredits {
        let Ok(guard) = self.state.lock() else {
            return 0;
        };
        let key = resolve_manager_cap_key(&guard, owner_id, club_id, manager_id);
        guard
            .manager_table_spend
            .get(&(key, table_id.clone()))
            .copied()
            .unwrap_or(0)
    }
}

fn lock_state(state: &Mutex<BillingState>) -> Result<std::sync::MutexGuard<'_, BillingState>, BillingError> {
    state.lock().map_err(|_| BillingError::InternalError {
        reason: "billing state lock poisoned".to_owned(),
    })
}

fn resolve_manager_cap_key(
    state: &BillingState,
    owner_id: &UserId,
    club_id: Option<&ClubId>,
    manager_id: &UserId,
) -> ManagerCapKey {
    if let Some(cid) = club_id {
        let club_key = ManagerCapKey {
            owner_id: owner_id.clone(),
            club_id: Some(cid.clone()),
            manager_id: manager_id.clone(),
        };
        if state.manager_caps.contains_key(&club_key) {
            return club_key;
        }
    }
    let owner_key = ManagerCapKey {
        owner_id: owner_id.clone(),
        club_id: None,
        manager_id: manager_id.clone(),
    };
    if state.manager_caps.contains_key(&owner_key) {
        return owner_key;
    }
    ManagerCapKey {
        owner_id: owner_id.clone(),
        club_id: club_id.cloned(),
        manager_id: manager_id.clone(),
    }
}

fn compute_runway(state: &BillingState, owner_id: &UserId) -> RunwayEstimate {
    let balance = state
        .wallets
        .get(owner_id)
        .map(|w| w.balance)
        .unwrap_or(0);

    let mut active_table_count = 0usize;
    let mut total_hourly_burn: CentiCredits = 0;
    let mut total_tick_burn: CentiCredits = 0;
    let mut recipients_set = BTreeSet::new();
    recipients_set.insert(owner_id.clone());

    for table in state.tables.values() {
        if &table.owner_id == owner_id && matches!(table.status, TableBillingStatus::Active) {
            active_table_count += 1;
            total_hourly_burn = total_hourly_burn.saturating_add(table.tier.hourly_cost());
            total_tick_burn = total_tick_burn.saturating_add(table.tier.tick_cost());
            recipients_set.insert(table.launched_by.clone());
        }
    }

    let (remaining_seconds, remaining_minutes, warning) = if total_hourly_burn == 0 {
        (None, None, RunwayWarning::None)
    } else {
        let secs_u128 = (u128::from(balance) * 3_600) / u128::from(total_hourly_burn);
        let secs = u64::try_from(secs_u128).unwrap_or(u64::MAX);
        let mins = secs / 60;
        let warning = if balance == 0 {
            RunwayWarning::Exhausted
        } else if secs <= LOW_BALANCE_WARNING_5M_SECS {
            RunwayWarning::FiveMinutes
        } else if secs <= LOW_BALANCE_WARNING_15M_SECS {
            RunwayWarning::FifteenMinutes
        } else {
            RunwayWarning::None
        };
        (Some(secs), Some(mins), warning)
    };

    RunwayEstimate {
        owner_id: owner_id.clone(),
        balance,
        active_table_count,
        total_hourly_burn,
        total_tick_burn,
        remaining_seconds,
        remaining_minutes,
        warning,
        recipients: recipients_set.into_iter().collect(),
    }
}

fn apply_verified_receipt_locked(
    state: &mut BillingState,
    receipt: VerifiedReceipt,
) -> Result<ReceiptGrantOutcome, BillingError> {
    if receipt.external_tx_id.trim().is_empty() {
        return Err(BillingError::InvalidReceipt {
            provider: receipt.provider,
            reason: "external_tx_id cannot be empty".to_owned(),
        });
    }
    if receipt.owner_id.as_str().trim().is_empty() {
        return Err(BillingError::InvalidReceipt {
            provider: receipt.provider,
            reason: "owner_id cannot be empty".to_owned(),
        });
    }
    if receipt.centi_credits == 0 {
        return Err(BillingError::InvalidReceipt {
            provider: receipt.provider,
            reason: "receipt centi_credits must be greater than zero".to_owned(),
        });
    }
    if receipt.provider == ReceiptProvider::StarterGrant
        && receipt.centi_credits != STARTER_GRANT_CENTI_CREDITS
    {
        return Err(BillingError::InvalidReceipt {
            provider: receipt.provider,
            reason: format!(
                "starter grant must be exactly {STARTER_GRANT_CENTI_CREDITS} centi-credits"
            ),
        });
    }

    let key = (receipt.provider, receipt.external_tx_id.clone());
    if let Some(existing) = state.receipts.get(&key) {
        if existing.owner_id != receipt.owner_id
            || existing.centi_credits != receipt.centi_credits
            || existing.product_sku != receipt.product_sku
        {
            return Err(BillingError::ReceiptConflict {
                provider: receipt.provider,
                external_tx_id: receipt.external_tx_id,
                reason: "duplicate external_tx_id does not match previously recorded receipt"
                    .to_owned(),
            });
        }

        let current_balance = state
            .wallets
            .get(&receipt.owner_id)
            .map(|w| w.balance)
            .unwrap_or(0);
        return Ok(ReceiptGrantOutcome {
            new_balance: current_balance,
            credited_amount: 0,
            already_processed: true,
        });
    }

    if receipt.provider == ReceiptProvider::StarterGrant {
        let already_claimed = state
            .wallets
            .get(&receipt.owner_id)
            .is_some_and(|w| w.starter_grant_claimed);
        if already_claimed {
            return Err(BillingError::StarterGrantAlreadyClaimed {
                owner_id: receipt.owner_id,
            });
        }
    }

    let owner_id = receipt.owner_id.clone();
    let amount = receipt.centi_credits;
    let new_balance = {
        let wallet = state.wallets.entry(owner_id.clone()).or_default();
        let next_balance = wallet
            .balance
            .checked_add(amount)
            .ok_or_else(|| BillingError::InvalidInput {
                reason: "wallet balance overflow".to_owned(),
            })?;
        wallet.balance = next_balance;
        if receipt.provider == ReceiptProvider::StarterGrant {
            wallet.starter_grant_claimed = true;
        }
        next_balance
    };

    state.receipts.insert(key, receipt);

    let runway = compute_runway(state, &owner_id);
    state.last_warning_level.insert(owner_id, runway.warning);

    Ok(ReceiptGrantOutcome {
        new_balance,
        credited_amount: amount,
        already_processed: false,
    })
}

fn table_recipients(owner_id: &UserId, launched_by: &UserId) -> Vec<UserId> {
    let mut set = BTreeSet::new();
    set.insert(owner_id.clone());
    set.insert(launched_by.clone());
    set.into_iter().collect()
}

impl BillingPort for InMemoryBillingService {
    fn preflight_table_launch(
        &self,
        req: LaunchBillingCheck,
    ) -> BoxFuture<'_, Result<BillingApproval, BillingError>> {
        Box::pin(async move {
            if req.owner_id.as_str().trim().is_empty() || req.table_id.as_str().trim().is_empty() {
                return Err(BillingError::InvalidInput {
                    reason: "owner_id and table_id must be non-empty".to_owned(),
                });
            }

            let mut guard = lock_state(&self.state)?;
            let balance = guard
                .wallets
                .get(&req.owner_id)
                .map(|w| w.balance)
                .unwrap_or(0);

            let required_balance = req.tier.preflight_required_credits();
            if balance < required_balance {
                return Err(BillingError::InsufficientCredits {
                    required: required_balance,
                    available: balance,
                });
            }

            let tick_cost = req.tier.tick_cost();
            let day_index = day_index_from_secs(req.timestamp_secs);
            let mut manager_daily_remaining = None;
            let mut manager_table_remaining = None;

            if req.launched_by != req.owner_id {
                let cap_key = resolve_manager_cap_key(
                    &guard,
                    &req.owner_id,
                    req.club_id.as_ref(),
                    &req.launched_by,
                );
                if let Some(caps) = guard.manager_caps.get(&cap_key).copied() {
                    if let Some(daily_cap) = caps.daily_cap {
                        let spent_today = guard
                            .manager_daily_spend
                            .get(&(cap_key.clone(), day_index))
                            .copied()
                            .unwrap_or(0);
                        if spent_today.saturating_add(tick_cost) > daily_cap {
                            return Err(BillingError::ManagerDailyCapExceeded {
                                manager_id: req.launched_by,
                                cap: daily_cap,
                                spent: spent_today,
                                required: tick_cost,
                            });
                        }
                        manager_daily_remaining = Some(daily_cap.saturating_sub(spent_today));
                    }

                    if let Some(per_table_cap) = caps.per_table_cap {
                        let spent_table = guard
                            .manager_table_spend
                            .get(&(cap_key, req.table_id.clone()))
                            .copied()
                            .unwrap_or(0);
                        if spent_table.saturating_add(tick_cost) > per_table_cap {
                            return Err(BillingError::ManagerPerTableCapExceeded {
                                manager_id: req.launched_by,
                                table_id: req.table_id,
                                cap: per_table_cap,
                                spent: spent_table,
                                required: tick_cost,
                            });
                        }
                        manager_table_remaining = Some(per_table_cap.saturating_sub(spent_table));
                    }
                }
            }

            guard.tables.entry(req.table_id.clone()).or_insert_with(|| TableRecord {
                owner_id: req.owner_id.clone(),
                launched_by: req.launched_by.clone(),
                club_id: req.club_id.clone(),
                tier: req.tier,
                region: req.region.clone(),
                status: TableBillingStatus::PendingFirstHand,
            });

            Ok(BillingApproval {
                table_id: req.table_id,
                owner_id: req.owner_id,
                tier: req.tier,
                tick_cost,
                owner_balance: balance,
                manager_daily_remaining,
                manager_table_remaining,
            })
        })
    }

    fn charge_tick(
        &self,
        req: ChargeTickRequest,
    ) -> BoxFuture<'_, Result<TickOutcome, BillingError>> {
        Box::pin(async move {
            if req.owner_id.as_str().trim().is_empty() || req.table_id.as_str().trim().is_empty() {
                return Err(BillingError::InvalidInput {
                    reason: "owner_id and table_id must be non-empty".to_owned(),
                });
            }

            let mut guard = lock_state(&self.state)?;

            // Idempotency check on (table_id, tick_index).
            let tick_key = (req.table_id.clone(), req.tick_index);
            if let Some(recorded) = guard.charged_ticks.get(&tick_key).cloned() {
                let runway = compute_runway(&guard, &req.owner_id);
                return Ok(TickOutcome::Charged {
                    table_id: recorded.table_id,
                    tick_index: recorded.tick_index,
                    amount_charged: recorded.amount_charged,
                    remaining_balance: recorded.remaining_balance_after,
                    idempotent_replay: true,
                    runway,
                    newly_emitted_warning: recorded.newly_emitted_warning,
                });
            }

            if let Some(existing_table) = guard.tables.get(&req.table_id) {
                if matches!(existing_table.status, TableBillingStatus::Closed) {
                    return Err(BillingError::InvalidInput {
                        reason: format!("table {} is already closed", req.table_id),
                    });
                }
                if existing_table.owner_id != req.owner_id {
                    return Err(BillingError::InvalidInput {
                        reason: format!(
                            "table {} belongs to owner {}, not {}",
                            req.table_id, existing_table.owner_id, req.owner_id
                        ),
                    });
                }
                if let TableBillingStatus::Paused(ref marker) = existing_table.status {
                    if let Some(grace_ms) = marker.grace_window_ms {
                        let elapsed_ms = req
                            .timestamp_secs
                            .saturating_sub(marker.paused_at_secs)
                            .saturating_mul(1_000);
                        if elapsed_ms > grace_ms {
                            return Err(BillingError::GraceWindowExpired {
                                table_id: req.table_id,
                                elapsed_ms,
                                grace_window_ms: grace_ms,
                            });
                        }
                    }
                }
            }

            let tick_cost = req.tier.tick_cost();
            let day_index = day_index_from_secs(req.timestamp_secs);
            let is_manager = req.launched_by != req.owner_id;
            let cap_key = resolve_manager_cap_key(
                &guard,
                &req.owner_id,
                req.club_id.as_ref(),
                &req.launched_by,
            );

            if is_manager {
                if let Some(caps) = guard.manager_caps.get(&cap_key).copied() {
                    if let Some(daily_cap) = caps.daily_cap {
                        let spent_today = guard
                            .manager_daily_spend
                            .get(&(cap_key.clone(), day_index))
                            .copied()
                            .unwrap_or(0);
                        if spent_today.saturating_add(tick_cost) > daily_cap {
                            let pause_marker = TablePauseMarker {
                                table_id: req.table_id.clone(),
                                reason: PauseReason::ManagerSpendCapReached {
                                    kind: ManagerCapKind::Daily,
                                },
                                grace_window_ms: None,
                                paused_at_secs: req.timestamp_secs,
                            };
                            let table_entry =
                                guard.tables.entry(req.table_id.clone()).or_insert_with(|| {
                                    TableRecord {
                                        owner_id: req.owner_id.clone(),
                                        launched_by: req.launched_by.clone(),
                                        club_id: req.club_id.clone(),
                                        tier: req.tier,
                                        region: req.region.clone(),
                                        status: TableBillingStatus::Paused(pause_marker.clone()),
                                    }
                                });
                            table_entry.status = TableBillingStatus::Paused(pause_marker.clone());
                            guard.notifications.push(BillingNotification::TablePaused {
                                owner_id: req.owner_id.clone(),
                                recipients: table_recipients(&req.owner_id, &req.launched_by),
                                pause_marker: pause_marker.clone(),
                            });
                            return Ok(TickOutcome::ManagerCapExceeded {
                                table_id: req.table_id,
                                tick_index: req.tick_index,
                                kind: ManagerCapKind::Daily,
                                cap: daily_cap,
                                spent: spent_today,
                                required: tick_cost,
                                pause_marker,
                            });
                        }
                    }

                    if let Some(per_table_cap) = caps.per_table_cap {
                        let spent_table = guard
                            .manager_table_spend
                            .get(&(cap_key.clone(), req.table_id.clone()))
                            .copied()
                            .unwrap_or(0);
                        if spent_table.saturating_add(tick_cost) > per_table_cap {
                            let pause_marker = TablePauseMarker {
                                table_id: req.table_id.clone(),
                                reason: PauseReason::ManagerSpendCapReached {
                                    kind: ManagerCapKind::PerTable,
                                },
                                grace_window_ms: None,
                                paused_at_secs: req.timestamp_secs,
                            };
                            let table_entry =
                                guard.tables.entry(req.table_id.clone()).or_insert_with(|| {
                                    TableRecord {
                                        owner_id: req.owner_id.clone(),
                                        launched_by: req.launched_by.clone(),
                                        club_id: req.club_id.clone(),
                                        tier: req.tier,
                                        region: req.region.clone(),
                                        status: TableBillingStatus::Paused(pause_marker.clone()),
                                    }
                                });
                            table_entry.status = TableBillingStatus::Paused(pause_marker.clone());
                            guard.notifications.push(BillingNotification::TablePaused {
                                owner_id: req.owner_id.clone(),
                                recipients: table_recipients(&req.owner_id, &req.launched_by),
                                pause_marker: pause_marker.clone(),
                            });
                            return Ok(TickOutcome::ManagerCapExceeded {
                                table_id: req.table_id,
                                tick_index: req.tick_index,
                                kind: ManagerCapKind::PerTable,
                                cap: per_table_cap,
                                spent: spent_table,
                                required: tick_cost,
                                pause_marker,
                            });
                        }
                    }
                }
            }

            let available = guard
                .wallets
                .get(&req.owner_id)
                .map(|w| w.balance)
                .unwrap_or(0);

            if available < tick_cost {
                let pause_marker = TablePauseMarker {
                    table_id: req.table_id.clone(),
                    reason: PauseReason::HostingCreditsDepleted,
                    grace_window_ms: Some(ZERO_BALANCE_GRACE_WINDOW_MS),
                    paused_at_secs: req.timestamp_secs,
                };
                let table_entry = guard.tables.entry(req.table_id.clone()).or_insert_with(|| {
                    TableRecord {
                        owner_id: req.owner_id.clone(),
                        launched_by: req.launched_by.clone(),
                        club_id: req.club_id.clone(),
                        tier: req.tier,
                        region: req.region.clone(),
                        status: TableBillingStatus::Paused(pause_marker.clone()),
                    }
                });
                table_entry.status = TableBillingStatus::Paused(pause_marker.clone());
                guard.notifications.push(BillingNotification::TablePaused {
                    owner_id: req.owner_id.clone(),
                    recipients: table_recipients(&req.owner_id, &req.launched_by),
                    pause_marker: pause_marker.clone(),
                });

                return Ok(TickOutcome::BalanceExhausted {
                    table_id: req.table_id,
                    tick_index: req.tick_index,
                    required: tick_cost,
                    remaining_balance: available,
                    pause_marker,
                });
            }

            // Atomic wallet deduction + Manager counter increment + table activation.
            let remaining_balance = {
                let wallet = guard.wallets.entry(req.owner_id.clone()).or_default();
                wallet.balance -= tick_cost;
                wallet.balance
            };

            if is_manager {
                let daily_entry = guard
                    .manager_daily_spend
                    .entry((cap_key.clone(), day_index))
                    .or_insert(0);
                *daily_entry = daily_entry.saturating_add(tick_cost);

                let table_spend_entry = guard
                    .manager_table_spend
                    .entry((cap_key, req.table_id.clone()))
                    .or_insert(0);
                *table_spend_entry = table_spend_entry.saturating_add(tick_cost);
            }

            let table_entry = guard.tables.entry(req.table_id.clone()).or_insert_with(|| TableRecord {
                owner_id: req.owner_id.clone(),
                launched_by: req.launched_by.clone(),
                club_id: req.club_id.clone(),
                tier: req.tier,
                region: req.region.clone(),
                status: TableBillingStatus::Active,
            });
            table_entry.status = TableBillingStatus::Active;

            let runway = compute_runway(&guard, &req.owner_id);
            let prev_warning = guard
                .last_warning_level
                .get(&req.owner_id)
                .copied()
                .unwrap_or(RunwayWarning::None);

            let newly_emitted_warning = if runway.warning > prev_warning {
                guard
                    .last_warning_level
                    .insert(req.owner_id.clone(), runway.warning);
                guard
                    .notifications
                    .push(BillingNotification::LowBalanceWarning {
                        owner_id: req.owner_id.clone(),
                        recipients: runway.recipients.clone(),
                        level: runway.warning,
                        remaining_seconds: runway.remaining_seconds.unwrap_or(0),
                        timestamp_secs: req.timestamp_secs,
                    });
                Some(runway.warning)
            } else {
                None
            };

            guard.charged_ticks.insert(
                tick_key,
                ChargedTickRecord {
                    table_id: req.table_id.clone(),
                    tick_index: req.tick_index,
                    amount_charged: tick_cost,
                    remaining_balance_after: remaining_balance,
                    newly_emitted_warning,
                },
            );

            Ok(TickOutcome::Charged {
                table_id: req.table_id,
                tick_index: req.tick_index,
                amount_charged: tick_cost,
                remaining_balance,
                idempotent_replay: false,
                runway,
                newly_emitted_warning,
            })
        })
    }

    fn check_runway(&self, owner_id: UserId) -> BoxFuture<'_, Result<RunwayEstimate, BillingError>> {
        Box::pin(async move {
            let guard = lock_state(&self.state)?;
            Ok(compute_runway(&guard, &owner_id))
        })
    }

    fn grant_credits_from_receipt(
        &self,
        receipt: VerifiedReceipt,
    ) -> BoxFuture<'_, Result<CentiCredits, BillingError>> {
        Box::pin(async move {
            let mut guard = lock_state(&self.state)?;
            let outcome = apply_verified_receipt_locked(&mut guard, receipt)?;
            Ok(outcome.new_balance)
        })
    }

    fn verify_and_grant_receipt(
        &self,
        raw: RawReceipt,
    ) -> BoxFuture<'_, Result<ReceiptGrantOutcome, BillingError>> {
        Box::pin(async move {
            let verified = self.verifier.verify_receipt(raw).await?;
            let mut guard = lock_state(&self.state)?;
            apply_verified_receipt_locked(&mut guard, verified)
        })
    }

    fn grant_starter_credits(
        &self,
        owner_id: UserId,
        timestamp_secs: u64,
    ) -> BoxFuture<'_, Result<CentiCredits, BillingError>> {
        Box::pin(async move {
            let receipt = VerifiedReceipt {
                provider: ReceiptProvider::StarterGrant,
                external_tx_id: format!("starter-grant-{}", owner_id.as_str()),
                owner_id: owner_id.clone(),
                centi_credits: STARTER_GRANT_CENTI_CREDITS,
                product_sku: Some("starter_grant_4".to_owned()),
                verified_at_secs: timestamp_secs,
            };

            let mut guard = lock_state(&self.state)?;
            if guard
                .wallets
                .get(&owner_id)
                .is_some_and(|w| w.starter_grant_claimed)
            {
                return Err(BillingError::StarterGrantAlreadyClaimed { owner_id });
            }
            let outcome = apply_verified_receipt_locked(&mut guard, receipt)?;
            Ok(outcome.new_balance)
        })
    }

    fn set_manager_spend_cap(
        &self,
        config: ManagerSpendCapConfig,
    ) -> BoxFuture<'_, Result<(), BillingError>> {
        Box::pin(async move {
            if config.owner_id.as_str().trim().is_empty()
                || config.manager_id.as_str().trim().is_empty()
            {
                return Err(BillingError::InvalidInput {
                    reason: "owner_id and manager_id must be non-empty".to_owned(),
                });
            }
            let mut guard = lock_state(&self.state)?;
            let key = ManagerCapKey {
                owner_id: config.owner_id,
                club_id: config.club_id,
                manager_id: config.manager_id,
            };
            guard.manager_caps.insert(
                key,
                ManagerCaps {
                    daily_cap: config.daily_cap,
                    per_table_cap: config.per_table_cap,
                },
            );
            Ok(())
        })
    }

    fn activate_table_billing(
        &self,
        table_id: TableId,
        seated_funded_players: usize,
        first_hand_dealt: bool,
    ) -> BoxFuture<'_, Result<TableBillingStatus, BillingError>> {
        Box::pin(async move {
            let mut guard = lock_state(&self.state)?;
            let table = guard
                .tables
                .get_mut(&table_id)
                .ok_or_else(|| BillingError::TableNotFound {
                    table_id: table_id.clone(),
                })?;

            if matches!(table.status, TableBillingStatus::Closed) {
                return Err(BillingError::InvalidInput {
                    reason: format!("cannot activate closed table {table_id}"),
                });
            }

            if should_start_billing(seated_funded_players, first_hand_dealt) {
                table.status = TableBillingStatus::Active;
            }
            Ok(table.status.clone())
        })
    }

    fn evaluate_idle_timeout(
        &self,
        table_id: TableId,
        active_players: usize,
        idle_duration_secs: u64,
        now_secs: u64,
    ) -> BoxFuture<'_, Result<Option<TablePauseMarker>, BillingError>> {
        Box::pin(async move {
            let mut guard = lock_state(&self.state)?;
            let (owner_id, launched_by, should_pause) = {
                let table =
                    guard
                        .tables
                        .get_mut(&table_id)
                        .ok_or_else(|| BillingError::TableNotFound {
                            table_id: table_id.clone(),
                        })?;

                if active_players < 2
                    && idle_duration_secs >= IDLE_AUTO_PAUSE_SECS
                    && !matches!(table.status, TableBillingStatus::Closed)
                {
                    let marker = TablePauseMarker {
                        table_id: table_id.clone(),
                        reason: PauseReason::IdleInsufficientPlayers,
                        grace_window_ms: None,
                        paused_at_secs: now_secs,
                    };
                    table.status = TableBillingStatus::Paused(marker.clone());
                    (table.owner_id.clone(), table.launched_by.clone(), Some(marker))
                } else {
                    (table.owner_id.clone(), table.launched_by.clone(), None)
                }
            };

            if let Some(ref marker) = should_pause {
                guard.notifications.push(BillingNotification::TablePaused {
                    owner_id: owner_id.clone(),
                    recipients: table_recipients(&owner_id, &launched_by),
                    pause_marker: marker.clone(),
                });
            }

            Ok(should_pause)
        })
    }

    fn resume_table_after_topup(
        &self,
        table_id: TableId,
        now_secs: u64,
    ) -> BoxFuture<'_, Result<TableBillingStatus, BillingError>> {
        Box::pin(async move {
            let mut guard = lock_state(&self.state)?;
            let (owner_id, required, grace_check) = {
                let table =
                    guard
                        .tables
                        .get(&table_id)
                        .ok_or_else(|| BillingError::TableNotFound {
                            table_id: table_id.clone(),
                        })?;

                match &table.status {
                    TableBillingStatus::Closed => {
                        return Err(BillingError::InvalidInput {
                            reason: format!("cannot resume closed table {table_id}"),
                        });
                    }
                    TableBillingStatus::Paused(marker) => {
                        let check = marker.grace_window_ms.map(|grace_ms| {
                            let elapsed_ms = now_secs
                                .saturating_sub(marker.paused_at_secs)
                                .saturating_mul(1_000);
                            (elapsed_ms, grace_ms)
                        });
                        (table.owner_id.clone(), table.tier.tick_cost(), check)
                    }
                    other => return Ok(other.clone()),
                }
            };

            if let Some((elapsed_ms, grace_ms)) = grace_check {
                if elapsed_ms > grace_ms {
                    return Err(BillingError::GraceWindowExpired {
                        table_id,
                        elapsed_ms,
                        grace_window_ms: grace_ms,
                    });
                }
            }

            let available = guard
                .wallets
                .get(&owner_id)
                .map(|w| w.balance)
                .unwrap_or(0);
            if available < required {
                return Err(BillingError::InsufficientCredits {
                    required,
                    available,
                });
            }

            if let Some(table) = guard.tables.get_mut(&table_id) {
                table.status = TableBillingStatus::Active;
            }
            Ok(TableBillingStatus::Active)
        })
    }

    fn close_table_billing(&self, table_id: TableId) -> BoxFuture<'_, Result<(), BillingError>> {
        Box::pin(async move {
            let mut guard = lock_state(&self.state)?;
            let table = guard
                .tables
                .get_mut(&table_id)
                .ok_or(BillingError::TableNotFound { table_id })?;
            table.status = TableBillingStatus::Closed;
            Ok(())
        })
    }

    fn get_wallet(
        &self,
        owner_id: UserId,
    ) -> BoxFuture<'_, Result<OwnerWalletSnapshot, BillingError>> {
        Box::pin(async move {
            let guard = lock_state(&self.state)?;
            let wallet = guard.wallets.get(&owner_id).cloned().unwrap_or_default();
            let active_tables = guard
                .tables
                .iter()
                .filter(|(_, t)| {
                    t.owner_id == owner_id && matches!(t.status, TableBillingStatus::Active)
                })
                .map(|(id, _)| id.clone())
                .collect();

            Ok(OwnerWalletSnapshot {
                owner_id,
                balance: wallet.balance,
                starter_grant_claimed: wallet.starter_grant_claimed,
                active_tables,
            })
        })
    }
}

/// Test-friendly mock wrapper around [`InMemoryBillingService`] supporting fault injection.
#[derive(Debug)]
pub struct MockBillingPort {
    inner: InMemoryBillingService,
    injected_error: Mutex<Option<BillingError>>,
}

impl Default for MockBillingPort {
    fn default() -> Self {
        Self::new()
    }
}

impl MockBillingPort {
    /// Creates a new [`MockBillingPort`] with default in-memory state.
    pub fn new() -> Self {
        Self {
            inner: InMemoryBillingService::new(),
            injected_error: Mutex::new(None),
        }
    }

    /// Creates a new [`MockBillingPort`] using a custom [`ReceiptVerifier`].
    pub fn with_verifier(verifier: Arc<dyn ReceiptVerifier>) -> Self {
        Self {
            inner: InMemoryBillingService::with_verifier(verifier),
            injected_error: Mutex::new(None),
        }
    }

    /// Returns a reference to the underlying [`InMemoryBillingService`].
    pub fn service(&self) -> &InMemoryBillingService {
        &self.inner
    }

    /// Seeds an Owner's wallet balance directly.
    pub fn seed_balance(&self, owner_id: impl Into<UserId>, balance: CentiCredits) {
        self.inner.seed_balance(owner_id, balance);
    }

    /// Injects a one-shot error to be returned by the next [`BillingPort`] call.
    pub fn inject_next_error(&self, err: BillingError) {
        if let Ok(mut guard) = self.injected_error.lock() {
            *guard = Some(err);
        }
    }

    fn take_injected_error(&self) -> Option<BillingError> {
        self.injected_error
            .lock()
            .ok()
            .and_then(|mut guard| guard.take())
    }
}

impl BillingPort for MockBillingPort {
    fn preflight_table_launch(
        &self,
        req: LaunchBillingCheck,
    ) -> BoxFuture<'_, Result<BillingApproval, BillingError>> {
        if let Some(err) = self.take_injected_error() {
            return Box::pin(async move { Err(err) });
        }
        self.inner.preflight_table_launch(req)
    }

    fn charge_tick(
        &self,
        req: ChargeTickRequest,
    ) -> BoxFuture<'_, Result<TickOutcome, BillingError>> {
        if let Some(err) = self.take_injected_error() {
            return Box::pin(async move { Err(err) });
        }
        self.inner.charge_tick(req)
    }

    fn check_runway(&self, owner_id: UserId) -> BoxFuture<'_, Result<RunwayEstimate, BillingError>> {
        if let Some(err) = self.take_injected_error() {
            return Box::pin(async move { Err(err) });
        }
        self.inner.check_runway(owner_id)
    }

    fn grant_credits_from_receipt(
        &self,
        receipt: VerifiedReceipt,
    ) -> BoxFuture<'_, Result<CentiCredits, BillingError>> {
        if let Some(err) = self.take_injected_error() {
            return Box::pin(async move { Err(err) });
        }
        self.inner.grant_credits_from_receipt(receipt)
    }

    fn verify_and_grant_receipt(
        &self,
        raw: RawReceipt,
    ) -> BoxFuture<'_, Result<ReceiptGrantOutcome, BillingError>> {
        if let Some(err) = self.take_injected_error() {
            return Box::pin(async move { Err(err) });
        }
        self.inner.verify_and_grant_receipt(raw)
    }

    fn grant_starter_credits(
        &self,
        owner_id: UserId,
        timestamp_secs: u64,
    ) -> BoxFuture<'_, Result<CentiCredits, BillingError>> {
        if let Some(err) = self.take_injected_error() {
            return Box::pin(async move { Err(err) });
        }
        self.inner.grant_starter_credits(owner_id, timestamp_secs)
    }

    fn set_manager_spend_cap(
        &self,
        config: ManagerSpendCapConfig,
    ) -> BoxFuture<'_, Result<(), BillingError>> {
        if let Some(err) = self.take_injected_error() {
            return Box::pin(async move { Err(err) });
        }
        self.inner.set_manager_spend_cap(config)
    }

    fn activate_table_billing(
        &self,
        table_id: TableId,
        seated_funded_players: usize,
        first_hand_dealt: bool,
    ) -> BoxFuture<'_, Result<TableBillingStatus, BillingError>> {
        if let Some(err) = self.take_injected_error() {
            return Box::pin(async move { Err(err) });
        }
        self.inner
            .activate_table_billing(table_id, seated_funded_players, first_hand_dealt)
    }

    fn evaluate_idle_timeout(
        &self,
        table_id: TableId,
        active_players: usize,
        idle_duration_secs: u64,
        now_secs: u64,
    ) -> BoxFuture<'_, Result<Option<TablePauseMarker>, BillingError>> {
        if let Some(err) = self.take_injected_error() {
            return Box::pin(async move { Err(err) });
        }
        self.inner
            .evaluate_idle_timeout(table_id, active_players, idle_duration_secs, now_secs)
    }

    fn resume_table_after_topup(
        &self,
        table_id: TableId,
        now_secs: u64,
    ) -> BoxFuture<'_, Result<TableBillingStatus, BillingError>> {
        if let Some(err) = self.take_injected_error() {
            return Box::pin(async move { Err(err) });
        }
        self.inner.resume_table_after_topup(table_id, now_secs)
    }

    fn close_table_billing(&self, table_id: TableId) -> BoxFuture<'_, Result<(), BillingError>> {
        if let Some(err) = self.take_injected_error() {
            return Box::pin(async move { Err(err) });
        }
        self.inner.close_table_billing(table_id)
    }

    fn get_wallet(
        &self,
        owner_id: UserId,
    ) -> BoxFuture<'_, Result<OwnerWalletSnapshot, BillingError>> {
        if let Some(err) = self.take_injected_error() {
            return Box::pin(async move { Err(err) });
        }
        self.inner.get_wallet(owner_id)
    }
}
