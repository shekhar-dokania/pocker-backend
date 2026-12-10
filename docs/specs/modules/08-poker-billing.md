# Module 08: `poker-billing` — Hosting Credits, Shared Owner Wallet & IAP

> **Dependencies:** Independent service module (Postgres, Store Verification HTTP ports).
> **PRD Coverage:** §7.1–7.3 (Dual-currency separation, Standard vs. Pro tiers, 4-credit starter grant, 15-min ticks, Shared Owner Wallet, Manager spend caps, INR IAP packs + Web sync, low-balance warnings, graceful mid-hand completion, idle auto-pause)

---

## 1. Responsibilities & Boundaries

- Manages **Hosting Credits** (paid SaaS utility currency) in strict isolation from virtual Table Chips (`poker-ledger`).
- Enforces **stake-independent pricing**: billing inputs contain only `TableTier` (`Standard` vs. `Pro`), `active_tick_count`, and optional `region`—never blind sizes or pot amounts.
- Implements the **Shared Owner Wallet** model: multiple concurrent Club tables draw independently on their own 15-minute billing ticks from the Club Owner's single credit balance (no per-table escrow/reservation locking).
- Enforces **Manager Spend Caps** (daily and per-table limits).
- Verifies and grants consumable credit packs idempotently across **Google Play Billing**, **Apple IAP**, and **Web Checkout**.

---

## 2. Integer Sub-Units & Pricing Tiers

To eliminate floating-point rounding while supporting `0.25` and `0.50` credit ticks, store all balances as **`CentiCredits = u64`** (`1 Credit = 100 CentiCredits`):

| Tier | Rate / Hour | 15-Min Tick Cost | Capabilities |
| :--- | :--- | :--- | :--- |
| **Standard** | `100` (`1.00 Cr`) | `25` (`0.25 Cr`) | 2–6 seats, NLH, standard clocks, disconnect protection, Ledger, Hand History & Visual Replayer |
| **Pro** | `200` (`2.00 Cr`) | `50` (`0.50 Cr`) | 2–9 seats, NLH + PLO4, Straddles, Bomb Pots (Single/Double Board), Run It Twice, Rabbit Hunt, Ledger, Replayer |
| **Starter Grant** | `400` (`4.00 Cr`) | — | One-time free credit grant per verified new account |

---

## 3. `BillingPort` & Shared Wallet Mechanics

```rust
pub trait BillingPort: Send + Sync {
    /// Pre-flight check before opening a table: requires >= 1 hour of credits for the tier
    /// AND verifies Manager daily/per-table spend caps if launched by a Manager.
    async fn preflight_table_launch(&self, req: LaunchBillingCheck) -> Result<BillingApproval, BillingError>;

    /// Atomically deduct 15-min tick from Shared Owner Wallet (and Manager spend counter).
    /// Idempotent via `(table_id, tick_index)`.
    async fn charge_tick(&self, req: ChargeTickRequest) -> Result<TickOutcome, BillingError>;

    /// Estimate remaining runway across ALL currently active tables funded by `owner_id`.
    async fn check_runway(&self, owner_id: UserId) -> Result<RunwayEstimate, BillingError>;

    /// Idempotent credit grant from Apple / Google / Web / Starter Grant.
    async fn grant_credits_from_receipt(&self, receipt: VerifiedReceipt) -> Result<u64, BillingError>;
}
```

### Tick & Edge-Case Rules
1. **Billing Start Condition:** First 15-minute tick begins only once `>= 2` funded players are seated and the **first hand is dealt**.
2. **Low-Balance Warnings:** Using `check_runway` across all active concurrent tables of `owner_id`, emit warnings to Owner + active table Managers when aggregate runway drops to **15 minutes** and **5 minutes**.
3. **Graceful Hand Completion on Zero Balance:**
   - If `charge_tick` fails with `InsufficientCredits` (or balance hits `0` mid-hand), `TickOutcome::BalanceExhausted` is returned.
   - `TableActor` **never aborts an active hand**. It completes the current hand through showdown/award, then transitions to `Paused { reason: HostingCreditsDepleted, grace_window_ms: 600_000 }` (up to **10 minutes** for Owner top-up while preserving seats, stacks, and button).
4. **Idle Table Auto-Pause:** If `< 2` active players remain seated for `15 consecutive minutes`, `TableActor` stops emitting billing ticks, pauses billing, and notifies the host.
5. **Store Receipt Idempotency:** Unique DB constraint on `(provider, external_tx_id)` guarantees duplicate Play/Apple/Stripe webhooks grant credits exactly once.

---

## 4. Testing Requirements

- `MockBillingPort` & Postgres integration tests:
  - Concurrent table contention test: 5 simultaneous tables drawing ticks from 1 Owner wallet with exact serializable/atomic balance decrement (no negative balance drift).
  - Manager daily/per-table spend cap enforcement test.
  - Zero-balance mid-hand test: verify active hand finishes cleanly, table pauses for 10 min, top-up resumes immediately.
  - Idempotent `(table_id, tick_index)` replay test (simulating WAL failover).
