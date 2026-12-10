# Module 07: `poker-ledger` — Persistent Club & Session Virtual Chip Ledger

> **Dependencies:** Independent service module (Postgres + Object/Blob storage for exports).
> **PRD Coverage:** §6.1–6.2 (Automatic session aggregation, Cumulative Period Ledger, visibility split, Period Reset/Archive 90d+, auto-approve limits, manual adjustments, PNG/CSV export, zero fiat copy), §8.3 (Mid-session stack adjustments)

---

## 1. Responsibilities & Boundaries

- Tracks virtual **Table & Club Chips** exclusively (`Chips = u64`, `SignedChips = i64`) with **zero fiat terminology** across schemas, error messages, APIs, and exports.
- Implements `LedgerPort` so `TableActor` handles buy-ins, pre-approved chip limits, mid-session stack adjustments, and session cash-outs idempotently.
- Aggregates per-session records (`Chips In`, `Chips Out`, `Net Delta`) into each Club's active **Ledger Period**.
- Enforces **Ledger Visibility Split**: Members see only their own session & period history; Owners (and permitted Managers) see full Club Period Ledgers and export tools.
- Supports **Close & Reset Period** into immutable **Historical Period Archives** retained for at least `90 days`.
- Records **Manual Club Ledger Adjustments** with mandatory reason note, acting Admin ID, and timestamp visible in the affected member's history.
- Generates formatted **CSV** and **PNG summary card** exports.

*(Note: Keeping `LedgerPort` as an async trait preserves clean isolation if future v2 products introduce separate ledger backends.)*

---

## 2. `LedgerPort` & Core Schemas

```rust
pub trait LedgerPort: Send + Sync {
    /// Request virtual chips for a seat. Auto-approves if within member's `auto_approve_limit`.
    async fn request_chips(&self, req: ChipRequest) -> Result<ChipRequestStatus, LedgerError>;

    /// Floor Admin (Owner/Manager) approves or rejects a queued chip request.
    async fn decide_chip_request(&self, request_id: TransferId, actor_id: UserId, approve: bool) -> Result<ChipRequestStatus, LedgerError>;

    /// Record a mid-session stack adjustment approved by Owner/Manager.
    async fn record_stack_adjustment(&self, adj: StackAdjustment) -> Result<TransferId, LedgerError>;

    /// Finalize a player's session when standing up or closing a table.
    async fn close_player_session(&self, summary: PlayerSessionClose) -> Result<(), LedgerError>;
}
```

### Key Ledger Entities
- **`MemberChipLimit`:** Per-club, per-member `auto_approve_limit: Option<u64>` (per table or per session). Requests `<= limit` commit immediately; requests `> limit` enter `PendingApproval`.
- **`SessionChipRecord`:** `(session_id, club_id, table_id, period_id, user_id, chips_in, chips_out, net_delta, hands_played, closed_at)`.
- **`LedgerPeriod`:** `(period_id, club_id, status: Active | Archived, opened_at, closed_at, retain_until)` (`retain_until >= closed_at + 90 days`).
- **`ManualLedgerAdjustment`:** `(adjustment_id, club_id, period_id, target_user_id, actor_user_id, delta_chips, reason, created_at)`.

---

## 3. Compliance & Export Guardrails

1. **Zero-Fiat Copy Policy:**
   - Automated lint/test check on `poker-ledger` export templates (CSV headers, PNG card renderer): **forbidden** tokens include `₹`, `$`, `€`, `£`, `INR`, `USD`, `rake`, `debt`, `owe`, `payout`, `settlement`, `withdraw`, `deposit`.
   - Permitted terms: `Chips In`, `Chips Out`, `Net Delta`, `Session Summary`, `Club Ledger`, `Period Archive`.
2. **Idempotent Accounting:**
   - Every chip grant, adjustment, and `close_player_session` call uses an idempotency key (`TransferId` / `(table_id, seat_session_id)`) so network retries or WAL replays never double-count a player's `Chips In` or `Chips Out`.
3. **Period Close Atomicity:**
   - Closing a period requires zero open/active tables OR snapshots settled sessions into the closing period while new sessions bind to the newly opened `period_id` inside a single SQL transaction.

---

## 4. Testing Requirements

- Unit tests for auto-approve threshold (`<= 5000` auto vs `5001` pending), cumulative multi-table session aggregation, and period reset archiving.
- Visibility authorization tests ensuring a `Member` cannot query another member's delta or export full Club CSV.
- Export verification test checking generated CSV and PNG card text against the forbidden-fiat-word list.
