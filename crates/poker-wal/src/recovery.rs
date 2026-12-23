//! Deterministic WAL crash recovery (`rehydrate`) and live table WAL session management.

use std::collections::BTreeSet;

use poker_core::{
    apply, ClubId, EngineCommand, EngineError, EngineEvent, TableConfig, TableId, TableState,
};

use crate::codec::{
    decode_sealed_snapshot, decode_snapshot, encode_sealed_snapshot, encode_snapshot,
    WalSnapshotData,
};
use crate::crypto::{
    fill_csprng_nonce, is_sealed_envelope, plaintext_fallback_allowed, WalCipher,
};
use crate::store::WalStore;
use crate::types::{
    RecoveredTable, RecoveryBundle, SnapshotPolicy, TransferId, WalEntry, WalError, WalPayload,
};

/// Reconstructs an exact [`TableState`] from a [`RecoveryBundle`] at recovery time `now_ms`.
///
/// Replays the latest snapshot (if present) followed by all subsequent WAL entries,
/// enforces idempotent tracking of [`WalPayload::BillingTick`] and [`WalPayload::LedgerGrant`],
/// and shifts all active turn, disconnect-grace, RIT-offer, and waitlist-claim deadlines
/// forward by `downtime_ms = now_ms.saturating_sub(last_wal_timestamp_ms)`.
pub fn rehydrate(bundle: &RecoveryBundle, now_ms: u64) -> Result<RecoveredTable, WalError> {
    rehydrate_inner(bundle, now_ms, None, false).map(|(recovered, _, _)| recovered)
}

/// Reconstructs an exact [`TableState`] from a [`RecoveryBundle`] whose snapshot was
/// encrypted at rest with `cipher`.
pub fn rehydrate_encrypted(
    bundle: &RecoveryBundle,
    now_ms: u64,
    cipher: &dyn WalCipher,
) -> Result<RecoveredTable, WalError> {
    rehydrate_encrypted_with_fallback(bundle, now_ms, cipher, plaintext_fallback_allowed())
}

/// Reconstructs an exact [`TableState`] from a [`RecoveryBundle`] with explicit plaintext
/// fallback policy when `cipher` is enabled.
pub fn rehydrate_encrypted_with_fallback(
    bundle: &RecoveryBundle,
    now_ms: u64,
    cipher: &dyn WalCipher,
    allow_plaintext_fallback: bool,
) -> Result<RecoveredTable, WalError> {
    rehydrate_inner(bundle, now_ms, Some(cipher), allow_plaintext_fallback)
        .map(|(recovered, _, _)| recovered)
}

fn rehydrate_inner(
    bundle: &RecoveryBundle,
    now_ms: u64,
    cipher: Option<&dyn WalCipher>,
    allow_plaintext_fallback: bool,
) -> Result<(RecoveredTable, TableState, Vec<EngineCommand>), WalError> {
    let mut state_opt: Option<TableState> = None;
    let mut pre_hand_state: Option<TableState> = None;
    let mut hand_commands: Vec<EngineCommand> = Vec::new();
    let mut wal_seq: u64 = 0;
    let mut last_ts: u64 = 0;
    let mut has_snapshot = false;
    let mut applied_billing_ticks = BTreeSet::new();
    let mut applied_ledger_grants = BTreeSet::new();
    let mut seed_proofs = std::collections::BTreeMap::new();

    if let Some(snap) = &bundle.snapshot {
        let snap_data = match cipher {
            Some(c) => {
                if is_sealed_envelope(&snap.data) {
                    decode_sealed_snapshot(snap.table_id, snap.wal_seq, &snap.data, c)?
                } else if allow_plaintext_fallback {
                    let data = decode_snapshot(&snap.data)?;
                    static WARNED_PLAINTEXT_FALLBACK: std::sync::atomic::AtomicBool =
                        std::sync::atomic::AtomicBool::new(false);
                    if !WARNED_PLAINTEXT_FALLBACK.swap(true, std::sync::atomic::Ordering::Relaxed) {
                        eprintln!(
                            "[poker-wal] WARN: recovering legacy plaintext snapshot (table_id={}, wal_seq={}) with POKER_WAL_ALLOW_PLAINTEXT_FALLBACK=true; subsequent snapshots will be sealed",
                            snap.table_id.0, snap.wal_seq
                        );
                    }
                    data
                } else {
                    return Err(WalError::Encryption(format!(
                        "plaintext snapshot rejected because WAL cipher is enabled (table_id={}, wal_seq={}; set POKER_WAL_ALLOW_PLAINTEXT_FALLBACK=true only for one-time migration)",
                        snap.table_id.0, snap.wal_seq
                    )));
                }
            }
            None => decode_snapshot(&snap.data)?,
        };
        let materialized = snap_data.materialize_state()?;
        pre_hand_state = Some(snap_data.base_state);
        hand_commands = snap_data.hand_commands;
        applied_billing_ticks = snap_data.applied_billing_ticks;
        applied_ledger_grants = snap_data.applied_ledger_grants;
        seed_proofs = snap_data.seed_proofs;
        wal_seq = snap.wal_seq;
        // Trust the snapshot payload's authoritative WAL timestamp rather than the outer
        // store record timestamp (which PG/NATS populate with wall-clock `saved_at_ms`),
        // so repeated crash recoveries do not lose prior deadline extensions.
        last_ts = snap_data.timestamp_ms;
        has_snapshot = true;
        state_opt = Some(materialized);
    }

    for entry in &bundle.entries {
        if entry.wal_seq <= wal_seq {
            continue;
        }
        if entry.wal_seq != wal_seq + 1 {
            return Err(WalError::NonContiguousSeq {
                expected: wal_seq + 1,
                actual: entry.wal_seq,
            });
        }
        wal_seq = entry.wal_seq;
        last_ts = last_ts.max(entry.timestamp_ms);

        match &entry.payload {
            WalPayload::TableCreated { club_id, config } => {
                if state_opt.is_none() {
                    let s = TableState::new(bundle.table_id, *club_id, config.clone())?;
                    pre_hand_state = Some(s.clone());
                    state_opt = Some(s);
                }
            }
            WalPayload::CommandWithSeed(cmd) => {
                let state = state_opt.as_mut().ok_or(WalError::MissingBaseState)?;
                let is_start_hand = matches!(cmd, EngineCommand::StartHand { .. });
                let prev_for_hand = if is_start_hand {
                    let mut p = state.clone();
                    p.last_hand = None;
                    Some(p)
                } else {
                    None
                };

                apply(state, cmd.clone())?;

                if let Some(p) = prev_for_hand {
                    pre_hand_state = Some(p);
                    hand_commands.clear();
                    hand_commands.push(cmd.clone());
                } else if state.hand.is_some() || state.last_hand.is_some() {
                    hand_commands.push(cmd.clone());
                } else {
                    pre_hand_state = Some(state.clone());
                    hand_commands.clear();
                }
            }
            WalPayload::BillingTick(tick_idx) => {
                applied_billing_ticks.insert(*tick_idx);
            }
            WalPayload::LedgerGrant(tx_id) => {
                applied_ledger_grants.insert(*tx_id);
            }
            WalPayload::SeedCeremonyInputs { hand_id, proof } => {
                seed_proofs.insert(*hand_id, proof.clone());
                let min_keep = hand_id.0.saturating_sub(1);
                seed_proofs.retain(|id, _| id.0 >= min_keep);
            }
            WalPayload::Scrubbed => {
                return Err(WalError::CorruptedPayload(format!(
                    "encountered scrubbed entry at active tail seq {}",
                    entry.wal_seq
                )));
            }
        }
    }

    let mut state = state_opt.ok_or(WalError::MissingBaseState)?;
    let pre_hand = pre_hand_state.ok_or(WalError::MissingBaseState)?;
    let last_wal_timestamp_ms = if has_snapshot {
        last_ts
    } else {
        last_ts.max(bundle.last_wal_timestamp_ms)
    };
    let downtime_ms = now_ms.saturating_sub(last_wal_timestamp_ms);
    state.shift_deadlines(downtime_ms);

    let recovered = RecoveredTable {
        state,
        wal_seq,
        last_wal_timestamp_ms,
        downtime_ms,
        applied_billing_ticks,
        applied_ledger_grants,
        seed_proofs,
    };

    Ok((recovered, pre_hand, hand_commands))
}

/// Coordinates a live [`TableState`] with a [`WalStore`], tracking periodic snapshots,
/// encrypted-at-rest sealing, scrubbing, and idempotent billing/ledger checkpoints.
pub struct WalTableSession<S: WalStore> {
    store: S,
    state: TableState,
    pre_hand_state: TableState,
    current_hand_commands: Vec<EngineCommand>,
    wal_seq: u64,
    last_wal_timestamp_ms: u64,
    last_snapshot_seq: u64,
    last_snapshot_ts_ms: u64,
    hands_since_snapshot: u64,
    policy: SnapshotPolicy,
    applied_billing_ticks: BTreeSet<u64>,
    applied_ledger_grants: BTreeSet<TransferId>,
    seed_proofs: std::collections::BTreeMap<poker_core::HandId, poker_core::HandSeedProof>,
    /// Tracks `(shift_ms, recovered_at_ms)` when `self.state` carries a deadline shift not yet
    /// reflected in un-shifted `pre_hand_state`/`current_hand_commands`.
    unpersisted_deadline_shift: Option<(u64, u64)>,
}

impl<S: WalStore> WalTableSession<S> {
    /// Initializes a new table, persists `WalPayload::TableCreated` at `wal_seq = 1`,
    /// and returns the live session.
    pub async fn create(
        store: S,
        table_id: TableId,
        club_id: Option<ClubId>,
        config: TableConfig,
        now_ms: u64,
        policy: SnapshotPolicy,
    ) -> Result<Self, WalError> {
        let state = TableState::new(table_id, club_id, config.clone())?;
        let entry = WalEntry {
            table_id,
            wal_seq: 1,
            timestamp_ms: now_ms,
            payload: WalPayload::TableCreated { club_id, config },
        };
        store.append(entry).await?;

        Ok(Self {
            store,
            pre_hand_state: state.clone(),
            state,
            current_hand_commands: Vec::new(),
            wal_seq: 1,
            last_wal_timestamp_ms: now_ms,
            last_snapshot_seq: 0,
            last_snapshot_ts_ms: now_ms,
            hands_since_snapshot: 0,
            policy,
            applied_billing_ticks: BTreeSet::new(),
            applied_ledger_grants: BTreeSet::new(),
            seed_proofs: std::collections::BTreeMap::new(),
            unpersisted_deadline_shift: None,
        })
    }

    /// Recovers a session from `store` at `now_ms`, applying deterministic deadline shifting.
    pub async fn recover(
        store: S,
        table_id: TableId,
        now_ms: u64,
        policy: SnapshotPolicy,
        cipher: Option<&dyn WalCipher>,
    ) -> Result<(Self, u64), WalError> {
        let bundle = store.load_recovery_stream(table_id).await?;
        let snap_seq = bundle.snapshot.as_ref().map_or(0, |s| s.wal_seq);
        let snap_ts = bundle.snapshot.as_ref().map_or(0, |s| s.timestamp_ms);
        let (recovered, pre_hand_state, current_hand_commands) =
            rehydrate_inner(&bundle, now_ms, cipher, plaintext_fallback_allowed())?;
        let downtime_ms = recovered.downtime_ms;

        let session = Self {
            store,
            state: recovered.state,
            pre_hand_state,
            current_hand_commands,
            wal_seq: recovered.wal_seq,
            last_wal_timestamp_ms: recovered.last_wal_timestamp_ms,
            last_snapshot_seq: snap_seq,
            last_snapshot_ts_ms: snap_ts.max(recovered.last_wal_timestamp_ms),
            hands_since_snapshot: 0,
            policy,
            applied_billing_ticks: recovered.applied_billing_ticks,
            applied_ledger_grants: recovered.applied_ledger_grants,
            seed_proofs: recovered.seed_proofs,
            unpersisted_deadline_shift: (downtime_ms > 0).then_some((downtime_ms, now_ms)),
        };
        Ok((session, downtime_ms))
    }

    /// Returns a reference to the live [`TableState`].
    #[inline]
    pub const fn state(&self) -> &TableState {
        &self.state
    }

    /// Returns a reference to the underlying [`WalStore`].
    #[inline]
    pub const fn store(&self) -> &S {
        &self.store
    }

    /// Current highest WAL sequence number.
    #[inline]
    pub const fn wal_seq(&self) -> u64 {
        self.wal_seq
    }

    /// Idempotent set of already-recorded billing tick indices.
    #[inline]
    pub const fn applied_billing_ticks(&self) -> &BTreeSet<u64> {
        &self.applied_billing_ticks
    }

    /// Idempotent set of already-recorded ledger grants.
    #[inline]
    pub const fn applied_ledger_grants(&self) -> &BTreeSet<TransferId> {
        &self.applied_ledger_grants
    }

    /// Rehydrated commit-reveal seed proofs keyed by `HandId`.
    #[inline]
    pub const fn seed_proofs(
        &self,
    ) -> &std::collections::BTreeMap<poker_core::HandId, poker_core::HandSeedProof> {
        &self.seed_proofs
    }

    /// Returns the `wal_seq` of the most recent durable snapshot saved in this session.
    pub const fn last_snapshot_seq(&self) -> u64 {
        self.last_snapshot_seq
    }

    /// Stores the server-computed SHA-256 runout commitment hash on the active hand state.
    pub fn set_active_fairness_hash(&mut self, hash: String) {
        self.state.set_active_fairness_hash(hash);
    }

    /// Backfills `fairness_hash` and `seed_proof` on `last_hand.record` so post-hand
    /// `ShowCards` re-enqueues preserve full provably-fair metadata.
    pub fn enrich_last_hand_fairness(
        &mut self,
        fairness_hash: Option<String>,
        seed_proof: Option<poker_core::HandSeedProof>,
    ) {
        self.state
            .enrich_last_hand_fairness(fairness_hash, seed_proof);
    }

    /// Records the pre-deal multi-party commit-reveal seed ceremony inputs into the WAL.
    pub async fn record_seed_ceremony(
        &mut self,
        hand_id: poker_core::HandId,
        proof: poker_core::HandSeedProof,
        timestamp_ms: u64,
    ) -> Result<(), WalError> {
        let next_seq = self.wal_seq + 1;
        let entry = WalEntry {
            table_id: self.state.table_id,
            wal_seq: next_seq,
            timestamp_ms,
            payload: WalPayload::SeedCeremonyInputs {
                hand_id,
                proof: proof.clone(),
            },
        };
        self.store.append(entry).await?;
        self.wal_seq = next_seq;
        self.last_wal_timestamp_ms = self.last_wal_timestamp_ms.max(timestamp_ms);
        self.seed_proofs.insert(hand_id, proof);
        let min_keep = hand_id.0.saturating_sub(1);
        self.seed_proofs.retain(|id, _| id.0 >= min_keep);
        Ok(())
    }

    /// Applies an [`EngineCommand`] deterministically, appends it to the WAL on success,
    /// and triggers a periodic snapshot if configured thresholds are reached.
    pub async fn apply_command(
        &mut self,
        cmd: EngineCommand,
        timestamp_ms: u64,
    ) -> Result<Vec<EngineEvent>, WalError> {
        self.apply_command_with_cipher(cmd, timestamp_ms, None).await
    }

    /// Applies an [`EngineCommand`] with optional snapshot sealing via `cipher`.
    pub async fn apply_command_with_cipher(
        &mut self,
        cmd: EngineCommand,
        timestamp_ms: u64,
        cipher: Option<&dyn WalCipher>,
    ) -> Result<Vec<EngineEvent>, WalError> {
        let mut candidate = self.state.clone();
        let events = apply(&mut candidate, cmd.clone())?;

        if matches!(cmd, EngineCommand::Tick { .. }) && events.is_empty() && candidate == self.state
        {
            return Ok(events);
        }

        let next_seq = self.wal_seq + 1;
        let entry = WalEntry {
            table_id: self.state.table_id,
            wal_seq: next_seq,
            timestamp_ms,
            payload: WalPayload::CommandWithSeed(cmd.clone()),
        };
        self.store.append(entry).await?;

        self.wal_seq = next_seq;
        self.last_wal_timestamp_ms = self.last_wal_timestamp_ms.max(timestamp_ms);

        if matches!(cmd, EngineCommand::StartHand { .. }) {
            let mut pre = self.state.clone();
            pre.last_hand = None;
            self.pre_hand_state = pre;
            self.current_hand_commands.clear();
            self.current_hand_commands.push(cmd);
            self.unpersisted_deadline_shift = None;
        } else if candidate.hand.is_some() || candidate.last_hand.is_some() {
            self.current_hand_commands.push(cmd);
        } else {
            self.pre_hand_state = candidate.clone();
            self.current_hand_commands.clear();
            self.unpersisted_deadline_shift = None;
        }

        self.state = candidate;

        if events
            .iter()
            .any(|ev| matches!(ev, EngineEvent::HandCompleted(_)))
        {
            self.hands_since_snapshot += 1;
        }

        if self.should_snapshot(timestamp_ms) {
            self.save_snapshot(timestamp_ms, cipher).await?;
        }

        Ok(events)
    }

    /// Records a 15-minute billing tick idempotently (`Ok(true)` if newly recorded, `Ok(false)` if duplicate).
    pub async fn record_billing_tick(
        &mut self,
        tick_index: u64,
        timestamp_ms: u64,
    ) -> Result<bool, WalError> {
        if self.applied_billing_ticks.contains(&tick_index) {
            return Ok(false);
        }
        let next_seq = self.wal_seq + 1;
        let entry = WalEntry {
            table_id: self.state.table_id,
            wal_seq: next_seq,
            timestamp_ms,
            payload: WalPayload::BillingTick(tick_index),
        };
        self.store.append(entry).await?;
        self.wal_seq = next_seq;
        self.last_wal_timestamp_ms = self.last_wal_timestamp_ms.max(timestamp_ms);
        self.applied_billing_ticks.insert(tick_index);
        Ok(true)
    }

    /// Records a ledger grant checkpoint idempotently (`Ok(true)` if newly recorded, `Ok(false)` if duplicate).
    pub async fn record_ledger_grant(
        &mut self,
        transfer_id: TransferId,
        timestamp_ms: u64,
    ) -> Result<bool, WalError> {
        if self.applied_ledger_grants.contains(&transfer_id) {
            return Ok(false);
        }
        let next_seq = self.wal_seq + 1;
        let entry = WalEntry {
            table_id: self.state.table_id,
            wal_seq: next_seq,
            timestamp_ms,
            payload: WalPayload::LedgerGrant(transfer_id),
        };
        self.store.append(entry).await?;
        self.wal_seq = next_seq;
        self.last_wal_timestamp_ms = self.last_wal_timestamp_ms.max(timestamp_ms);
        self.applied_ledger_grants.insert(transfer_id);
        Ok(true)
    }

    /// Persists a compressed (and optionally encrypted) snapshot at the current `wal_seq`.
    ///
    /// Adjusts [`WalSnapshotData::timestamp_ms`] backward by any unpersisted post-recovery
    /// deadline shift (when `timestamp_ms >= recovered_at_ms`) so the snapshot timestamp stays
    /// aligned with its un-shifted `base_state`/`hand_commands` and subsequent crash recoveries
    /// preserve prior deadline extensions, while live non-recovered sessions retain `timestamp_ms`.
    pub async fn save_snapshot(
        &mut self,
        timestamp_ms: u64,
        cipher: Option<&dyn WalCipher>,
    ) -> Result<(), WalError> {
        let snapshot_timestamp_ms = match self.unpersisted_deadline_shift {
            Some((shift_ms, recovered_at_ms)) if timestamp_ms >= recovered_at_ms => {
                timestamp_ms.saturating_sub(shift_ms)
            }
            _ => timestamp_ms,
        };
        let data = WalSnapshotData {
            wal_seq: self.wal_seq,
            timestamp_ms: snapshot_timestamp_ms,
            base_state: self.pre_hand_state.clone(),
            hand_commands: self.current_hand_commands.clone(),
            applied_billing_ticks: self.applied_billing_ticks.clone(),
            applied_ledger_grants: self.applied_ledger_grants.clone(),
            seed_proofs: self.seed_proofs.clone(),
        };
        let bytes = match cipher {
            Some(c) => {
                let nonce = fill_csprng_nonce()?;
                encode_sealed_snapshot(&data, c, nonce)?
            }
            None => encode_snapshot(&data)?,
        };
        self.store
            .save_snapshot(self.state.table_id, self.wal_seq, &bytes)
            .await?;
        self.last_snapshot_seq = self.wal_seq;
        self.last_snapshot_ts_ms = timestamp_ms;
        self.hands_since_snapshot = 0;
        Ok(())
    }

    /// Scrubs sensitive seed payloads in WAL entries already covered by the latest durable snapshot.
    pub async fn scrub_superseded_entries(&self) -> Result<usize, WalError> {
        if self.last_snapshot_seq == 0 {
            return Ok(0);
        }
        self.store
            .scrub_expired_entries(self.state.table_id, self.last_snapshot_seq)
            .await
    }

    fn should_snapshot(&self, now_ms: u64) -> bool {
        if self.wal_seq == self.last_snapshot_seq {
            return false;
        }
        let by_hands = self.policy.every_n_hands > 0
            && self.hands_since_snapshot >= self.policy.every_n_hands;
        let by_time = self.policy.interval_ms > 0
            && now_ms.saturating_sub(self.last_snapshot_ts_ms) >= self.policy.interval_ms;
        by_hands || by_time
    }
}

/// Validates that a recovered state satisfies [`TableState::is_chip_conserved`] and returns [`EngineError`] if violated.
pub fn assert_recovered_conservation(state: &TableState) -> Result<(), WalError> {
    if state.is_chip_conserved() {
        Ok(())
    } else {
        Err(WalError::Engine(EngineError::InvalidAmount(
            "chip conservation violated after recovery",
        )))
    }
}
