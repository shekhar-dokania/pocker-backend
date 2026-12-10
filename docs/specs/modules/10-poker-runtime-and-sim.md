# Module 10: `poker-runtime` (`poker-server` + `poker-sim`) — Actors, Regional Routing & Chaos CLI

> **Dependencies:** Composes Modules 01–09 via their traits (`WalStore`, `AuthPort`, `ClubPort`, `LedgerPort`, `BillingPort`, `HistorySink`, `poker-proto`).
> **PRD Coverage:** §2 (Latency < 50ms domestic, < 2s recovery, < 30s launch), §3.4 (Standalone 6-char room codes), §10 (Disconnect grace, seamless hydration, multi-device takeover), §11 (Mumbai primary `ap-south-1` + DR failover, globally extensible routing), plus headless testing without a frontend.

---

## 1. `poker-server` Responsibilities & Boundaries

1. **Single-Writer `TableActor`:**
   - Runs as a dedicated `tokio` task per active table (Club or Standalone).
   - Owns the live `TableState` (`poker-core`), per-table outbound delta ring buffer (`N = 128`), `SessionMeter` tick timer, and `TurnTimer` (`ActionClock` / `Timebank` / `DisconnectGrace`).
   - Executes zero DB/HTTP calls inside turn handling; interacts with `LedgerPort`, `BillingPort`, `WalStore`, and `HistorySink` asynchronously.
2. **Standalone Host Flow:**
   - Supports ad-hoc tables without creating a Club (`6-char room code`, deep-link `app.domain/t/XXXXXX`, mandatory authenticated players, single-session ledger summary export, funded by Host's Hosting Credits).
3. **India-First, Globally Extensible Topology:**
   - **Region Directory:** Maps `table_id` -> `home_region` (default `ap-south-1` Mumbai; extensible to `ap-southeast-1`, `eu-central-1`, `us-east-1`) + active `EngineNode` lease.
   - **Edge WS Gateway:** Terminates TLS close to users, verifies JWT (`AuthPort`), routes frames to the table's Home Region Engine Node, enforces bounded socket backpressure, and computes RTT/signal quality.
   - **Mid-Hand Failover (`ap-south-1` -> standby / DR node):** On lease expiry (`10s` TTL / `3s` heartbeat), standby node acquires `table_id`, replays `WalStore::load_recovery_stream`, shifts active deadlines by `recovery_elapsed_ms`, and Edge Gateways rebind streams with seamless `TableSnapshot`/`TableDelta` hydration.

---

## 2. `poker-sim` — Headless CLI & Poor-Network Chaos Suite

Enables end-to-end verification of gameplay, billing, clubs, ledgers, hand replays, and network resilience **before any Android/iOS UI exists**:

1. **Interactive Terminal Client (`poker-sim play`):**
   - Authenticates via test OTP/JWT, creates/joins Clubs or Standalone 6-char tables, requests chips, and renders a live ASCII table (seats, stacks, pot, double boards, turn clock, signal icon, last-hand replay) over real binary Protobuf WebSockets (`poker-proto`).
2. **Automated NLH + PLO4 Bot Arena (`poker-sim bench`):**
   - Spawns `1,000+` concurrent tables with bots exercising straddles, bomb pots, RIT, rabbit hunting, and buy-in approvals while measuring p50/p99 action latency and memory per table.
3. **Indian Cellular Chaos Proxy (`poker-sim chaos`):**
   - Wraps bot WebSocket streams with programmable fault injection:
     - `15%–25%` packet drop, `300–500ms` RTT + jitter spikes.
     - Forced TCP drops triggering `DisconnectGraceTimer` (`20–30s`) followed by `JoinOrResume` delta replay.
     - Duplicate `PlayerAction` packet bursts testing `(hand_id, turn_token)` deduplication.
     - Mid-hand `Device Takeover` from a second simulated connection.
     - Mid-hand `SIGKILL` of a `poker-server` worker node verifying `< 5s` WAL failover without pot corruption, hole-card leakage, or double billing.

---

## 3. End-to-End Acceptance Checklist (Headless Verification Gate)

- [ ] Club Owner creates Club -> invites Member -> launches Pro PLO4 Bomb Pot table from template -> plays full hand -> exports Club Period CSV & shareable replay link `/h/XXXXXXXX` via `poker-sim` alone.
- [ ] `poker-sim chaos` completes `10,000` hands under 20% packet loss + random mid-hand server kills with `0` chip conservation errors and `0` leaked hidden hole cards.
- [ ] Domestic loop p99 server processing latency `< 5ms`; 9-max table capacity `>= 5,000` tables per 8-vCPU node.
