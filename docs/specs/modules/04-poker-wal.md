# Module 04: `poker-wal` — Write-Ahead Log, Snapshots & Crash Recovery

> **Dependencies:** `poker-core` (snapshot & command/event schemas).
> **PRD Coverage:** §2 (99.95% active hands completed without forced abort), §11 (Mid-hand failover within a few seconds without voiding pots or exposing hole cards)

---

## 1. Responsibilities & Boundaries

- Persists every deterministic table transition (`EngineCommand` + `rng_seed` or `EngineEvent` batch) to a regional append-only WAL keyed by `(table_id, wal_seq)`.
- Periodically persists full `TableState` snapshots (e.g., every `10` hands or `5` minutes) to cap replay length on failover.
- Reconstructs exact `TableState` on standby engine nodes after worker crashes without exposing hidden hole cards in logs/projections.
- Records idempotent `BillingTickRecord` checkpoints so node failover never double-bills hosting credits.

Does **not** manage WebSocket sockets or cross-region routing (owned by `poker-runtime`).

---

## 2. `WalStore` Trait Contract

```rust
pub struct WalEntry {
    pub table_id: TableId,
    pub wal_seq: u64,
    pub timestamp_ms: u64,
    pub payload: WalPayload, // CommandWithSeed(EngineCommand) | BillingTick(u64) | LedgerGrant(TransferId)
}

pub trait WalStore: Send + Sync {
    /// Enqueue or commit an entry depending on durability mode.
    async fn append(&self, entry: WalEntry) -> Result<u64, WalError>;

    /// Persist a periodic compressed TableState snapshot at `wal_seq`.
    async fn save_snapshot(&self, table_id: TableId, wal_seq: u64, snapshot: &[u8]) -> Result<(), WalError>;

    /// Load the latest snapshot + all WAL entries strictly after `snapshot.wal_seq`.
    async fn load_recovery_stream(&self, table_id: TableId) -> Result<RecoveryBundle, WalError>;
}
```

---

## 3. Recovery & Performance Semantics

1. **Off-Hot-Path Async Pipeline:**
   - During a hand, `TableActor` pushes `WalEntry` to a bounded per-table flusher task (`< 1ms` in-memory handoff) backed by regional replicated storage (e.g., NATS JetStream or Postgres partitioned WAL).
   - At `HAND_COMPLETE` and `BuyIn/CashOut` boundaries, the actor awaits flush acknowledgment so committed hand results and chip totals are durable before the next hand deals.
2. **Confidentiality at Rest:**
   - WAL payloads and snapshots containing active hole cards / deck seeds are encrypted at rest (envelope encryption / KMS data key) and automatically purged or scrubbed past the active-recovery window.
3. **Fair Timer Extension on Failover:**
   - During `rehydrate(bundle, now_ms)`:
     - Let `downtime_ms = now_ms.saturating_sub(last_wal_timestamp_ms)`.
     - Shift `hand.action_deadline_ms += downtime_ms` and `hand.disconnect_grace_deadline_ms += downtime_ms` so players are never auto-folded because a server crashed.
     - Exclude `downtime_ms` from `SessionMeter` active billing time.

---

## 4. Testing Requirements

- `InMemoryWalStore` + `FaultInjectingWalStore` (simulating partial tail writes and crashes at every street: Preflop, Flop, Turn, RIT Offer, Showdown).
- Verify: `TableState` before simulated crash == `TableState` after `load_recovery_stream` + `rehydrate` (with `turn_deadline_ms` shifted cleanly by `downtime_ms`).
