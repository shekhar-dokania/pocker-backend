# Technical Module Architecture (MVP v1.4 — Club Poker / TableFuel)

> **Source PRD:** [00-mvp-prd.md](./00-mvp-prd.md) *(Frozen v1.4)*
> **Backend Stack:** Rust (`tokio` workspace, PostgreSQL, Redis/NATS JetStream, Protobuf over WebSockets)
> **Launch Topology:** India-First (`ap-south-1` Mumbai primary + Hyderabad/Delhi DR), globally extensible

---

## 1. Module Dependency Graph

The platform is decomposed into **10 independent technical modules** arranged in strict dependency layers (no circular dependencies). Pure domain modules have zero I/O; service modules expose narrow async `Port` traits so `poker-runtime` wires them together without tight coupling.

```mermaid
flowchart TD
    M01["01 poker-eval (Pure NLH/PLO4 Eval)"]
    M02["02 poker-core (Pure Table FSM & Redaction)"]
    M03["03 poker-proto (Binary Wire & Delta Sync)"]
    M04["04 poker-wal (Event Log & Crash Recovery)"]
    M05["05 poker-auth (OTP/OAuth, 18+ Gate, Moderation)"]
    M06["06 poker-clubs (Clubs, RBAC, Templates, Bans)"]
    M07["07 poker-ledger (Club/Session Virtual Chip Ledger)"]
    M08["08 poker-billing (Shared Owner Credit Wallet & IAP)"]
    M09["09 poker-history (Async Hand History & Web Replay)"]
    M10["10 poker-runtime & poker-sim (Actors, Edge WS, Chaos CLI)"]

    M02 --> M01
    M04 --> M02
    M06 --> M05
    M06 --> M02
    M09 --> M02
    M10 --> M02
    M10 --> M03
    M10 --> M04
    M10 --> M05
    M10 --> M06
    M10 --> M07
    M10 --> M08
    M10 --> M09
```

---

## 2. Module Index & Ownership Boundaries

| # | Module | Spec Doc | Core Responsibility | External I/O? |
| :--- | :--- | :--- | :--- | :--- |
| **01** | `poker-eval` | [01-poker-eval.md](./modules/01-poker-eval.md) | 5/7-card NLH eval, exact 2-of-4 PLO4 eval, PLO pot-limit bet math | None (Pure) |
| **02** | `poker-core` | [02-poker-core.md](./modules/02-poker-core.md) | Deterministic table FSM (NLH/PLO4, straddles, bomb pots, RIT, rabbit hunt, side pots, grace timers, `PlayerView` redaction) | None (Pure) |
| **03** | `poker-proto` | [03-poker-proto.md](./modules/03-poker-proto.md) | Protobuf schemas, binary framing, `server_seq` delta replay, action idempotency, RTT/signal telemetry | None (Pure codecs) |
| **04** | `poker-wal` | [04-poker-wal.md](./modules/04-poker-wal.md) | Append-only per-table WAL, periodic snapshots, mid-hand failover reconstruction & timer shifting | WAL / Object Store |
| **05** | `poker-auth` | [05-poker-auth.md](./modules/05-poker-auth.md) | Phone OTP (`+91` DLT), Google/Apple Sign-In, 18+ gate, deep links, seat takeover, UGC moderation & grievance | Postgres, Redis, SMS/OAuth |
| **06** | `poker-clubs` | [06-poker-clubs.md](./modules/06-poker-clubs.md) | Invite-only Clubs, Owner/Manager/Member RBAC, invite links, templates (5), guardrails, bans, nickname lock | Postgres |
| **07** | `poker-ledger` | [07-poker-ledger.md](./modules/07-poker-ledger.md) | `LedgerPort`, session & period virtual chip ledger, auto-approve limits, 90d period archive, PNG/CSV export (zero fiat copy) | Postgres, Object Store |
| **08** | `poker-billing` | [08-poker-billing.md](./modules/08-poker-billing.md) | `BillingPort`, Shared Owner Wallet, 15-min ticks, Manager spend caps, 4-credit starter grant, Google/Apple/Web IAP | Postgres, Store APIs |
| **09** | `poker-history` | [09-poker-history.md](./modules/09-poker-history.md) | Async hand persistence (`< 2s`), confidentiality projection, bookmarks/filters, public share links (`/h/XXXXXXXX`), 30d retention | Postgres / S3 |
| **10** | `poker-runtime` & `poker-sim` | [10-poker-runtime-and-sim.md](./modules/10-poker-runtime-and-sim.md) | Single-writer `TableActor`, Edge WS Gateway, Mumbai/DR lease routing, Standalone tables, CLI & poor-network chaos simulator | Network / Runtime |

---

## 3. Cross-Module Design Contracts

1. **Pure Core Isolation:** `poker-eval` and `poker-core` never import `tokio`, `sqlx`, `reqwest`, system time, or OS randomness. Every production issue is deterministically replayable.
2. **Zero DB / HTTP Calls on the Betting Hot Path:** Active gameplay runs strictly inside the single-writer `TableActor` memory; WAL writes, ledger checkpoints, billing ticks, and hand-history indexing happen asynchronously off the turn loop.
3. **Hard Confidentiality Boundary:** Opponent hole cards and undealt deck order exist only inside `poker-core`'s `TableState` in `TableActor` memory; `poker-core::project_view()` strips hidden cards before any frame reaches `poker-proto` or `poker-history`.
4. **Zero-Fiat & Zero-Rake Compliance Boundary:** `poker-ledger` uses pure integer virtual chip counts (`Chips = u64`) with zero fiat symbols or debt/payout/rake language; `poker-billing` charges hosts strictly by table tier (`Standard` vs `Pro`) and active 15-minute runtime ticks—never by blind size or pot size.
5. **Independent Testability:** Every module ships its own unit tests and in-memory mock port implementations so modules 01–09 pass full verification before `poker-runtime` or any mobile UI exists.
