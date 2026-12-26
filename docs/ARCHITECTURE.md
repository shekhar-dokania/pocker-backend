# Club Poker Backend — Technical Architecture

> **Scope:** Authoritative engineering architecture for the Club Poker backend workspace (`commit 2e3f6c4`), covering the 13-crate Rust codebase (~65k LOC), 15 PostgreSQL migrations, binary Protobuf WebSocket engine, provably fair shuffling, NATS JetStream WAL failover, zero-fiat club chip ledger, Hosting Credits billing, push notifications, and free-tier Fly.io production deployment.

---

## 1. Executive Overview & Design Principles

Club Poker is a real-time multiplayer home-game poker backend supporting No-Limit Hold'em (`NLH`), 4-Card Pot-Limit Omaha (`PLO4`), 5-Card Pot-Limit Omaha (`PLO5`), and Round of Each (`ROE`), built around invite-only clubs, zero-fiat virtual chip accounting, and server-authoritative gameplay.

### Core Architectural Invariants

1. **Workspace Memory Safety (`unsafe_code = "forbid"`):** Enforced globally in [Cargo.toml](file:///Users/shekhar/workspace/poker-backend/Cargo.toml#L30-L32). All crates compile with `missing_docs = "warn"` as well.
2. **Pure, Dependency-Free Domain & Wire Crates:** The core game evaluator ([poker-eval](file:///Users/shekhar/workspace/poker-backend/crates/poker-eval/Cargo.toml)), deterministic table FSM ([poker-core](file:///Users/shekhar/workspace/poker-backend/crates/poker-core/Cargo.toml)), wire protocol ([poker-proto](file:///Users/shekhar/workspace/poker-backend/crates/poker-proto/Cargo.toml)), and WAL codecs ([poker-wal](file:///Users/shekhar/workspace/poker-backend/crates/poker-wal/Cargo.toml)) depend only on the Rust standard library and sibling pure crates—zero networking, async runtime, or database dependencies.
3. **Single-Writer Actor-Per-Table:** Every active poker table runs as an isolated single-writer `TableActor` Tokio task ([actor.rs](file:///Users/shekhar/workspace/poker-backend/crates/poker-server/src/actor.rs)). All mutations (player actions, timers, floor commands, billing ticks) serialize deterministically without cross-table locks.
4. **Strict Server-Side Zero-Leak Redaction:** Undealt deck state and other players' unrevealed hole cards never leave the server process; `project_view` and `materialize_delta_for_viewer` produce strictly viewer-scoped projections.
5. **Cryptographic Provable Fairness:** Per-hand deals combine `/dev/urandom` entropy (fail-closed) with a multi-party commit-reveal ceremony (`CP_SEED_V1`), ChaCha20 + Lemire unbiased rejection sampling ([rng.rs](file:///Users/shekhar/workspace/poker-backend/crates/poker-eval/src/rng.rs#L56-L68)), and post-hand independent verification ([fairness.rs](file:///Users/shekhar/workspace/poker-backend/crates/poker-server/src/fairness.rs)).
6. **Zero-Fiat Compliance Separation:** Hosting Credits ([poker-billing](file:///Users/shekhar/workspace/poker-backend/crates/poker-billing/Cargo.toml)) pay strictly for stake-independent table runtime (1 Credit/hour in `CentiCredits`), isolated from club virtual chip ledgers ([poker-ledger](file:///Users/shekhar/workspace/poker-backend/crates/poker-ledger/Cargo.toml)).

### Diagram 1: System Context & Fly.io Production Topology

```mermaid
flowchart TD
    Clients["iOS, Android, and Web Clients (HTTPS REST + WSS Protobuf)"]
    Edge["Fly Proxy Edge (TLS Termination, Health Checks, Fly-Replay Routing)"]

    subgraph FlySin["Fly.io Primary Region: sin (Singapore)"]
        Backend["club-poker-backend (shared-cpu-2x, 1 GB RAM, 512 MB Swap, :8443)"]
        PG["club-poker-pg (Postgres Flex 18.1, shared-cpu-1x, 512 MB RAM, 1 GB Vol)"]
        Infra["club-poker-infra (shared-cpu-1x, 256 MB RAM: NATS JetStream + Redis)"]
    end

    subgraph External["External Identity, Billing, Push & Telemetry"]
        OIDC["Google, Apple, Facebook OIDC JWKS + Token Endpoints"]
        Stores["Apple App Store Server API & Google Play Developer API / Pub/Sub"]
        Push["APNs HTTP/2 (ES256 JWT) & FCM HTTP v1 (RS256 OAuth2)"]
        Metrics["Prometheus Scraper (/metrics)"]
    end

    Clients -->|HTTPS & WSS| Edge
    Edge -->|HTTP/1.1 Proxy / Fly-Replay| Backend
    Backend -->|sqlx PgPool max=12| PG
    Backend -->|POKER_WAL + poker_snapshots| Infra
    Backend -->|Lua Leases + Rate Limits| Infra
    Backend -->|JWKS / OAuth Exchange| OIDC
    Backend -->|Receipt & RTDN Verification| Stores
    Backend -->|Async Push Dispatch| Push
    Metrics -->|GET /metrics| Backend
```

---

## 2. Workspace Modularity & Hexagonal Architecture

The repository is organized as a 13-crate Cargo workspace (~65,143 lines across `crates/*/src/**/*.rs`). Domain crates define synchronous or `Pin<Box<dyn Future>>` trait ports (`Send + Sync`) with in-memory implementations for deterministic testing, while [poker-pg](file:///Users/shekhar/workspace/poker-backend/crates/poker-pg/Cargo.toml) and [poker-infra](file:///Users/shekhar/workspace/poker-backend/crates/poker-infra/Cargo.toml) supply production adapters wired in [poker-serverd.rs](file:///Users/shekhar/workspace/poker-backend/crates/poker-server/src/bin/poker-serverd.rs).

| Crate | Purity Tier | Primary Responsibility | Key Modules |
|---|---|---|---|
| `poker-eval` | Pure (`std` only) | 5/7-card NLH, 60-combo PLO4 & 100-combo PLO5 hand evaluator, ChaCha20 RNG, Lemire shuffle, pot-limit math, equity Monte Carlo | [eval.rs](file:///Users/shekhar/workspace/poker-backend/crates/poker-eval/src/eval.rs), [rng.rs](file:///Users/shekhar/workspace/poker-backend/crates/poker-eval/src/rng.rs), [fairness.rs](file:///Users/shekhar/workspace/poker-backend/crates/poker-eval/src/fairness.rs), [equity.rs](file:///Users/shekhar/workspace/poker-backend/crates/poker-eval/src/equity.rs) |
| `poker-core` | Pure (`std` only) | Deterministic table/hand FSM, side pots, odd chips, straddles, bomb pots, RIT, rabbit hunt, `PlayerView` redaction | [engine.rs](file:///Users/shekhar/workspace/poker-backend/crates/poker-core/src/engine.rs), [state.rs](file:///Users/shekhar/workspace/poker-backend/crates/poker-core/src/state.rs), [pots.rs](file:///Users/shekhar/workspace/poker-backend/crates/poker-core/src/pots.rs), [types.rs](file:///Users/shekhar/workspace/poker-backend/crates/poker-core/src/types.rs) |
| `poker-proto` | Pure (`std` only) | Custom zero-dep Protobuf v3 encoder/decoder matching `poker.proto` | [wire.rs](file:///Users/shekhar/workspace/poker-backend/crates/poker-proto/src/wire.rs), [schema.rs](file:///Users/shekhar/workspace/poker-backend/crates/poker-proto/src/schema.rs), [poker.proto](file:///Users/shekhar/workspace/poker-backend/crates/poker-proto/proto/poker.proto) |
| `poker-wal` | Pure (`std` only) | Binary WAL & snapshot codecs (`PWF1/2/3`, `PWS1`–`PWS8`), CRC32, `ChaCha20HmacCipher`, crash recovery & scrubbing | [codec.rs](file:///Users/shekhar/workspace/poker-backend/crates/poker-wal/src/codec.rs), [crypto.rs](file:///Users/shekhar/workspace/poker-backend/crates/poker-wal/src/crypto.rs), [recovery.rs](file:///Users/shekhar/workspace/poker-backend/crates/poker-wal/src/recovery.rs) |
| `poker-auth` | Pure (`std` only) | Identity accounts, OIDC linking, Phone OTP (+91 DLT), JWT/refresh sessions, 18+ age gate, moderation & grievances | [service.rs](file:///Users/shekhar/workspace/poker-backend/crates/poker-auth/src/service.rs), [jwt.rs](file:///Users/shekhar/workspace/poker-backend/crates/poker-auth/src/jwt.rs), [compliance.rs](file:///Users/shekhar/workspace/poker-backend/crates/poker-auth/src/compliance.rs) |
| `poker-clubs` | Pure (`poker-auth`, `poker-core`) | Invite-only clubs, Owner/Manager/Member RBAC, table guardrails (`ROE`), invite codes, nickname lock, bans | [rbac.rs](file:///Users/shekhar/workspace/poker-backend/crates/poker-clubs/src/rbac.rs), [guardrails.rs](file:///Users/shekhar/workspace/poker-backend/crates/poker-clubs/src/guardrails.rs), [service.rs](file:///Users/shekhar/workspace/poker-backend/crates/poker-clubs/src/service.rs) |
| `poker-ledger` | Pure (`std` only) | Zero-fiat virtual chip periods, auto-approve buy-in limits, session tracking, CSV & pure-Rust PNG export | [ledger.rs](file:///Users/shekhar/workspace/poker-backend/crates/poker-ledger/src/ledger.rs), [export.rs](file:///Users/shekhar/workspace/poker-backend/crates/poker-ledger/src/export.rs) |
| `poker-billing` | Pure (`std` only) | `CentiCredits` wallet, 15-min table metering ticks, Manager caps, IAP verification state machine | [memory.rs](file:///Users/shekhar/workspace/poker-backend/crates/poker-billing/src/memory.rs), [types.rs](file:///Users/shekhar/workspace/poker-backend/crates/poker-billing/src/types.rs) |
| `poker-history` | Pure (`poker-core`) | Confidential hand projection, async ingestion queue, 30d/500-hand eviction, bookmarks, `/h/{slug}` sharing | [projection.rs](file:///Users/shekhar/workspace/poker-backend/crates/poker-history/src/projection.rs), [store.rs](file:///Users/shekhar/workspace/poker-backend/crates/poker-history/src/store.rs) |
| `poker-pg` | Adapter (`sqlx` + `tokio`) | PostgreSQL repositories and 15 embedded SQLx migrations | [pool.rs](file:///Users/shekhar/workspace/poker-backend/crates/poker-pg/src/pool.rs), `*_repo.rs`, [wal_repo.rs](file:///Users/shekhar/workspace/poker-backend/crates/poker-pg/src/wal_repo.rs) |
| `poker-infra` | Adapter (`async-nats`, `redis`, `reqwest`, `ring`) | JetStream WAL, Redis leases & rate limits, OIDC JWKS, Apple/Google IAP verifiers, APNs/FCM push | [nats_wal.rs](file:///Users/shekhar/workspace/poker-backend/crates/poker-infra/src/nats_wal.rs), [redis_coord.rs](file:///Users/shekhar/workspace/poker-backend/crates/poker-infra/src/redis_coord.rs), [providers.rs](file:///Users/shekhar/workspace/poker-backend/crates/poker-infra/src/providers.rs), [push.rs](file:///Users/shekhar/workspace/poker-backend/crates/poker-infra/src/push.rs) |
| `poker-server` | Runtime (`axum`, `tokio`, `ring`, `rustls`) | Single-writer `TableActor`, HTTP REST & WS gateway, notifications hub, session awards recap, seed verification, `poker-serverd` | [actor.rs](file:///Users/shekhar/workspace/poker-backend/crates/poker-server/src/actor.rs), [http_api.rs](file:///Users/shekhar/workspace/poker-backend/crates/poker-server/src/http_api.rs), [session_awards.rs](file:///Users/shekhar/workspace/poker-backend/crates/poker-server/src/session_awards.rs), [server.rs](file:///Users/shekhar/workspace/poker-backend/crates/poker-server/src/server.rs) |
| `poker-sim` | Tooling (`dev`/`cli`) | Headless bot arena, RFC 6455 test WS client, ChaosProxy packet fault injector | [arena.rs](file:///Users/shekhar/workspace/poker-backend/crates/poker-sim/src/arena.rs), [chaos.rs](file:///Users/shekhar/workspace/poker-backend/crates/poker-sim/src/chaos.rs) |

### Diagram 2: 13-Crate Workspace Dependency & Layering Graph

```mermaid
flowchart TD
    subgraph PureEval["Layer 0: Zero-Dep Primitives"]
        Eval["poker-eval"]
        Proto["poker-proto"]
        Auth["poker-auth"]
        Ledger["poker-ledger"]
        Billing["poker-billing"]
    end

    subgraph PureDomain["Layer 1: Pure Domain Engines & Codecs"]
        Core["poker-core"]
        Clubs["poker-clubs"]
        Wal["poker-wal"]
        History["poker-history"]
    end

    subgraph Adapters["Layer 2: External Infrastructure Adapters"]
        PG["poker-pg (sqlx Postgres)"]
        Infra["poker-infra (NATS, Redis, OIDC, IAP, Push)"]
    end

    subgraph Runtime["Layer 3: Server Runtime & Simulation"]
        Server["poker-server & poker-serverd"]
        Sim["poker-sim"]
    end

    Eval --> Core
    Auth --> Clubs
    Core --> Clubs
    Core --> Wal
    Core --> History

    Core --> PG
    Wal --> PG
    Auth --> PG
    Clubs --> PG
    Ledger --> PG
    Billing --> PG
    History --> PG

    Core --> Infra
    Wal --> Infra
    Auth --> Infra
    Billing --> Infra

    Eval --> Server
    Core --> Server
    Proto --> Server
    Wal --> Server
    Auth --> Server
    Clubs --> Server
    Ledger --> Server
    Billing --> Server
    History --> Server
    PG --> Server
    Infra --> Server

    Auth --> Sim
    Billing --> Sim
    Clubs --> Sim
    Core --> Sim
    Eval --> Sim
    History --> Sim
    Ledger --> Sim
    Proto --> Sim
    Wal --> Sim
    Server -.->|dev-dependency| Sim
```

### Diagram 3: Hexagonal Ports & Production / In-Memory Adapters

```mermaid
classDiagram
    class ServerServices {
        +Arc auth
        +Arc clubs
        +Arc ledger
        +Arc billing
        +SharedWalStore wal
        +Arc history_sink
        +Arc history_query
        +Arc directory
    }

    class AuthPort {
        <<interface>>
        +require_gameplay_eligible()
        +verify_token()
    }
    class ClubPort {
        <<interface>>
        +verify_table_join_eligible()
        +authorize_floor_action()
    }
    class LedgerPort {
        <<interface>>
        +request_or_approve_buyin()
        +close_player_session()
    }
    class BillingPort {
        <<interface>>
        +charge_tick()
        +evaluate_idle_timeout()
    }
    class WalStore {
        <<interface>>
        +append()
        +save_snapshot()
        +load_recovery_stream()
    }
    class HistorySink {
        <<interface>>
        +record_hand()
    }
    class NotificationStore {
        <<interface>>
        +insert_notification()
        +list_device_tokens()
    }
    class PushDispatcher {
        <<interface>>
        +dispatch()
    }

    ServerServices --> AuthPort
    ServerServices --> ClubPort
    ServerServices --> LedgerPort
    ServerServices --> BillingPort
    ServerServices --> WalStore
    ServerServices --> HistorySink

    AuthPort <|.. InMemoryAuthService
    AuthPort <|.. PgAuthRepo
    ClubPort <|.. InMemoryClubService
    ClubPort <|.. PgClubRepo
    LedgerPort <|.. InMemoryClubLedger
    LedgerPort <|.. PgLedgerRepo
    BillingPort <|.. InMemoryBillingService
    BillingPort <|.. PgBillingRepo
    WalStore <|.. InMemoryWalStore
    WalStore <|.. PgWalStore
    WalStore <|.. NatsWalStore
    HistorySink <|.. InMemoryHistoryStore
    HistorySink <|.. PgHistoryRepo
    NotificationStore <|.. InMemoryNotificationStore
    NotificationStore <|.. PgNotificationStore
    PushDispatcher <|.. NoopPushDispatcher
    PushDispatcher <|.. ApnsFcmPushDispatcher
```

---

## 3. Real-Time Concurrency Model: Single-Writer `TableActor`

Each active table is managed by one long-lived Tokio task spawned by [`spawn_actor_loop`](file:///Users/shekhar/workspace/poker-backend/crates/poker-server/src/actor.rs#L736-L828) and addressed through `TableActorHandle` over an unbounded `mpsc` command channel (`ActorInput`). Because all reads and mutations of `WalTableSession`, connected client sockets, `pending_runout`, `pending_seed_ceremony`, `delta_ring`, and `SessionMeter` happen sequentially inside that single task, gameplay requires zero `Mutex`/`RwLock` synchronization inside a hand.

### Key Optimization Details
- **Deadline-Driven Scheduler:** Instead of waking every `50ms` and cloning `TableState` inside a no-op `Tick`, the loop calls [`next_timer_wake_ms`](file:///Users/shekhar/workspace/poker-backend/crates/poker-server/src/actor.rs#L4323-L4365), which takes the minimum timestamp across `pending_runout.next_step_at_ms`, `pending_seed_ceremony.deadline_ms`, [`TableState::next_tick_deadline_ms`](file:///Users/shekhar/workspace/poker-backend/crates/poker-core/src/state.rs#L306-L333), `auto_deal_deadline_ms`, `post_hand_cleanup_deadline_ms`, `terminate_deadline_ms`, `inactivity_pause_ms`, and the `3,000ms` lease/billing heartbeat cap. A `15ms` spin floor prevents busy loops on simultaneous timer expirations.
- **Native Async `oneshot` Replies:** HTTP handlers calling [`apply_command_async`](file:///Users/shekhar/workspace/poker-backend/crates/poker-server/src/actor.rs#L490-L503) and [`project_view_async`](file:///Users/shekhar/workspace/poker-backend/crates/poker-server/src/actor.rs#L543-L551) send `EngineCmdAsync` / `ProjectViewAsync` with a `tokio::sync::oneshot::Sender` instead of spawning blocking OS threads.
- **Per-Client Bounded Backpressure:** Each WebSocket client receives envelopes via `BoundedWsOutbound` (128-frame FIFO queue); if a stalled socket overflows, the actor sends `NeedsSnapshotResync` and disconnects cleanly without blocking other players at the table.

### Diagram 4: `TableActor` Event Loop, State Ownership & Backpressure

```mermaid
flowchart LR
    HTTP["HTTP API Handlers (oneshot EngineCmdAsync / ProjectViewAsync)"]
    WS["WebSocket Readers (ClientJoin / ClientEnvelope / ClientDisconnected)"]
    Chan["Unbounded ActorInput Queue (tx -> rx)"]

    subgraph ActorTask["Single-Writer TableActor Tokio Task"]
        Select["tokio::select! biased (rx.recv vs tokio::time::sleep)"]
        WakeCalc["next_timer_wake_ms (Runout, Seed, FSM Tick, AutoDeal, Terminate, Inactivity, 3s Lease)"]
        State["Owned State: WalTableSession, pending_runout, pending_seed_ceremony, SessionMeter"]
        Ring["delta_ring (Per-Table BufferedDelta Ring + Per-Viewer Hole Cards)"]
        Dir["RegionDirectory Lease Renew (Every 3,000 ms)"]
    end

    Out1["Client 1 BoundedWsOutbound (cap 128)"]
    Out2["Client N BoundedWsOutbound (cap 128)"]
    Hist["PgHistoryRepo mpsc Worker"]
    Notify["NotificationHub Async Spawn"]

    HTTP --> Chan
    WS --> Chan
    Chan --> Select
    WakeCalc --> Select
    Select --> State
    State --> Ring
    Select --> Dir
    Ring --> Out1
    Ring --> Out2
    State -->|HandCompleted| Hist
    State -->|TableNotificationEvent| Notify
```

---

## 4. Deterministic Poker Engine (`poker-core` & `poker-eval`)

### Pure Transition Kernel
All game rules execute inside [`poker_core::apply(&mut TableState, EngineCommand)`](file:///Users/shekhar/workspace/poker-backend/crates/poker-core/src/engine.rs). Every call validates configuration, turn ownership, stack constraints, and `turn_token` idempotency, advances pots/boards, and emits `Vec<EngineEvent>` while verifying `TableState::is_chip_conserved()`.

### Supported Variants & Table Mechanics
- **Game Variants (`Variant`):** `Nlh` (2 hole cards, uncapped bets), `Plo4` (4 hole cards, exact 2-of-4 + 3-of-5 board rule, pot-limit raise caps), `Plo5` (5 hole cards, exact 2-of-5 + 3-of-5 board rule, pot-limit raise caps; Bomb Pots on PLO5 tables deal 4-card Double-Board PLO4 to preserve 9-max deck safety), and `Roe` (alternates `Nlh` and `Plo4` every complete dealer orbit anchored by `roe_orbit_anchor_seat`).
- **Pre-Flop Forced Bets & Straddles:** Small blind, big blind, optional ante or `big_blind_ante` (`dead_pot`), UTG straddle (`2 * big_blind`), Mississippi button straddle (with priority override rules), and opt-in `straddle_enabled` toggles per seat.
- **Bomb Pots:** `BombPotRule::Manual` or `BombPotRule::EveryNHands`, collecting equal antes from all active seats and dealing straight to the flop on either 1 or 2 independent boards (`is_double_board`).
- **Pre-Actions & Turn Timers:** Seats waiting to act can arm `CheckOrFold`, `Check`, `Call { expected_bet }`, `CallAny`, or `Fold` (`pre_action`), automatically invalidated (`PreActionCleared`) on bet escalation or street change. Active turns track regular `action_deadline_ms`, `grace_deadline_ms` (on clocked tables activated only if the normal action clock expires while still disconnected, capped at 2 activations per rolling 15-minute window in `TableState::disconnect_grace_history`, default `30s`), and discrete `timebank_chips` / `timebank_ms` (`ActivateTimebank`). Players continuously offline for `2m` unpaused (`OFFLINE_AUTO_SITOUT_MS`) auto-sit-out; tournament players who are `sitting_out` immediately auto-check/fold on their turn while still posting blinds; cash players sitting out for `15m` unpaused (`CASH_SITOUT_AUTO_STANDUP_MS`) auto-stand-up when not in an active hand.
- **Inactivity Protection:** Relaxed multi-hand inactivity checks track `consecutive_timeouts` (`3` missed actions sit out a player; `MAX_CONSECUTIVE_AFK_HANDS = 3` table-wide AFK hands or `POKER_INACTIVITY_PAUSE_SECS = 300` pauses the table).

### Zero-Allocation Evaluator & Side-Pot Engine
- **`poker-eval`:** Computes monotonic `HandRank(u32)` scores (`category << 20 | payload`) across 5-card hands, 21 5-card combinations for 7-card Hold'em, strict 60 `(2 hole × 3 board)` combinations for PLO4, and strict 100 `(2 hole × 3 board)` combinations for PLO5, with `no_std`-compatible zero-heap arrays ([eval.rs](file:///Users/shekhar/workspace/poker-backend/crates/poker-eval/src/eval.rs)).
- **`compute_all_in_equity_bps`:** Evaluates all-in win/tie equity in basis points (`0..=10000`) via exact enumeration or ChaCha20 Monte Carlo sampling for broadcast overlays during staged all-in runouts.
- **`pots.rs`:** Computes layered main and side pots by sorting committed chip tiers, filtering folded seats from eligibility, awarding single-board or split double-board/RIT pots, and distributing indivisible odd chips strictly clockwise from `dealer_seat + 1` ([pots.rs](file:///Users/shekhar/workspace/poker-backend/crates/poker-core/src/pots.rs)).
- **Table Chip Unit (`TableConfig::chip_unit()`):** Computes `gcd(small_blind, big_blind, ante_if_nonzero)` (`10` for `10/20`, `5` for `5/10`, `25` for `25/50`, `1` for `1/2`). Used to round Club Pool deductions down, split pots and RIT halves in clean denomination increments (preserving any legacy sub-unit remainder on the first clockwise winner), and round Quick-Seat bot bets/raises so stacks stay free of odd single-chip numbers (while keeping engine `Bet`/`RaiseTo` validation permissive for backward compatibility).

### Diagram 5: Table & Hand Finite State Machine

```mermaid
stateDiagram-v2
    [*] --> WaitingForHand: TableState::new

    WaitingForHand --> Betting: StartHand (Seed Ceremony Complete)
    BetweenHands --> Betting: StartHand (Next Hand Auto-Deal / ROE Check)
    BetweenHands --> WaitingForHand: ClearFinishedHand

    state Betting {
        [*] --> Preflop
        Preflop --> Flop: Betting Round Closed & >= 2 Contenders
        Flop --> Turn: Betting Round Closed
        Turn --> River: Betting Round Closed
        River --> [*]: Showdown Settlement
        Preflop --> [*]: Uncontested Fold Win
        Flop --> [*]: Uncontested Fold Win
        Turn --> [*]: Uncontested Fold Win
    }

    Betting --> BetweenHands: Fold Win / Showdown / Staged Runout Complete
    Betting --> AwaitingRitConsent: All-In Pre-River & allow_run_it_twice & >= 2 Contenders

    AwaitingRitConsent --> BetweenHands: All Contenders Responded or rit_offer.deadline_ms Expired

    WaitingForHand --> Paused: PauseTable / Inactivity / Billing Pause
    Betting --> Paused: PauseTable (Timers Snapshot Saved)
    AwaitingRitConsent --> Paused: PauseTable (RIT Remaining Saved)
    BetweenHands --> Paused: PauseTable

    Paused --> WaitingForHand: ResumeTable
    Paused --> Betting: ResumeTable (Deadlines Shifted)
    Paused --> AwaitingRitConsent: ResumeTable (RIT Restored)
    Paused --> BetweenHands: ResumeTable
```

### Diagram 6: Staged All-In Runout ("Sweat Mode"), Side-Pot & Settlement Pipeline

```mermaid
flowchart TD
    Bet["Final Betting Action Leaves <= 1 Non-All-In Contender"]
    CheckRIT{"allow_run_it_twice and All-In Before River?"}
    RIT["Transition to AwaitingRitConsent (Contenders Vote Accept/Decline)"]
    Plan["Actor Builds PendingAllInRunout Plan on Cloned Hand"]
    EvalStep["Staged Reveal Loop: compute_all_in_equity_bps per Remaining Street"]
    RevealStreet["Broadcast DealEvent Street-by-Street (Flop 1.6s, Turn 1.9s, River 2.4s)"]
    Pots["Build Main & Side Pots via pots.rs (Sorted Contribution Tiers)"]
    Showdown["Evaluate Board A (and Board B / RIT Run 2) via poker-eval"]
    OddChip["Award Ties & Distribute Odd Chips Clockwise from Button"]
    Finalize["Commit Authoritative Single-Run Execution to Real WalTableSession"]
    Record["Emit DoubleBoardAwardEvent, Record HandHistory, Arm Auto-Deal"]

    Bet --> CheckRIT
    CheckRIT -->|Yes| RIT
    RIT -->|Resolved| Plan
    CheckRIT -->|No| Plan
    Plan --> EvalStep
    EvalStep --> RevealStreet
    RevealStreet -->|More Streets| EvalStep
    RevealStreet -->|All Streets Revealed| Finalize
    Finalize --> Pots
    Pots --> Showdown
    Showdown --> OddChip
    OddChip --> Record
```

---

## 5. Provable Fairness & Cryptographic Shuffling

No single party—neither the server operator nor any individual player—unilaterally controls the deck order:

1. **Fail-Closed OS Server Entropy:** `TableActor` reads 32 bytes from `/dev/urandom`. If `/dev/urandom` fails or returns fewer than 32 bytes, hand start aborts rather than falling back to clock-based seeds ([actor.rs](file:///Users/shekhar/workspace/poker-backend/crates/poker-server/src/actor.rs#L1028-L1038)).
2. **Pre-Deal Commit-Reveal Seed Ceremony:** Before `StartHand`, connected non-sitting-out players submit 32-byte `client_commit = SHA-256(client_secret)` (`SeedCommitCmd`), receive all seat commitments + `server_commit = SHA-256(server_seed)`, and reveal `client_secret` (`SeedRevealCmd`) with ~2-second phase timeouts (`DEFAULT_SEED_CEREMONY_TIMEOUT_MS = 2_000`) so slow/disconnected players never stall the table.
3. **Final Seed Derivation:** Verified contributions sorted ascending by seat feed `ring::digest::SHA256`:
   `final_seed = SHA-256("CP_SEED_V1" || server_seed || client_secret_1 || ... || client_secret_n)` ([fairness.rs](file:///Users/shekhar/workspace/poker-backend/crates/poker-server/src/fairness.rs#L46-L48)).
4. **Unbiased ChaCha20 + Lemire Shuffle:** `Deck::new_shuffled(final_seed)` runs RFC 8439 ChaCha20 (`"expand 32-byte k"`, 20 rounds) with Fisher–Yates using `gen_range_u32(bound)` threshold rejection sampling (`threshold = bound.wrapping_neg() % bound`, rejecting 32-bit products below threshold) to guarantee zero modulo bias across all `52!` permutations ([rng.rs](file:///Users/shekhar/workspace/poker-backend/crates/poker-eval/src/rng.rs#L56-L68)).
5. **Runout Commitment & Post-Hand Verification:** Before any street action begins, `fairness_hash = SHA-256("v1:runout=<top10cards>:salt=<64hex>")` is published in snapshots, where `fairness_salt` is deterministically derived from `final_seed`. After the hand completes, `server_seed` and all `client_commits`/`client_secrets` are revealed in `CompletedHandRecord.seed_proof`, and [`verify_completed_hand_deal`](file:///Users/shekhar/workspace/poker-backend/crates/poker-server/src/fairness.rs#L95-L120) validates commits, recomputes `final_seed`, rebuilds the shuffled deck, and verifies every dealt hole card and board card.

### Diagram 7: Multi-Party Commit–Reveal Seed Ceremony & Verification Sequence

```mermaid
sequenceDiagram
    participant S as TableActor (Server)
    participant P0 as Player Seat 0
    participant P1 as Player Seat 1
    participant W as WAL & Hand History

    Note over S: Read 32B server_seed from /dev/urandom (fail-closed)
    Note over S: server_commit = SHA-256(server_seed)
    S-->>P0: SeedCeremonyEvent (COMMIT, server_commit)
    S-->>P1: SeedCeremonyEvent (COMMIT, server_commit)

    P0->>S: SeedCommitCmd (SHA-256(secret_0))
    P1->>S: SeedCommitCmd (SHA-256(secret_1))
    Note over S: Wait until all commits in or 2000 ms timeout

    S-->>P0: SeedCeremonyEvent (REVEAL, server_commit, client_commits[])
    S-->>P1: SeedCeremonyEvent (REVEAL, server_commit, client_commits[])

    P0->>S: SeedRevealCmd (secret_0)
    P1->>S: SeedRevealCmd (secret_1)
    Note over S: Verify SHA-256(secret_i) == commit_i (exclude mismatches)
    Note over S: final_seed = SHA-256("CP_SEED_V1" || server_seed || verified secrets by seat)

    S->>W: WalPayload::SeedCeremonyInputs + StartHand(final_seed)
    S-->>P0: DealEvent (Seat 0 cards only + fairness_hash)
    S-->>P1: DealEvent (Seat 1 cards only + fairness_hash)

    Note over S,W: Hand completes -> reveal server_seed + salt + commits in replay
    P0->>S: GET /v1/hands/{hand_id}/replay
    S-->>P0: Replay + SeedDealVerification (verified: true)
```

---

## 6. Binary WebSocket Wire Protocol & Poor-Network Resilience (`poker-proto` + `poker-server`)

The WebSocket transport (`/ws`, upgraded via Axum or standalone RFC 6455 listener) speaks pure binary Protobuf v3 ([poker.proto](file:///Users/shekhar/workspace/poker-backend/crates/poker-proto/proto/poker.proto)), encoded/decoded without `prost` codegen overhead in [wire.rs](file:///Users/shekhar/workspace/poker-backend/crates/poker-proto/src/wire.rs).

### Wire Mechanics & Resiliency
- **Compact Envelopes:** `ServerEnvelope` wraps a monotonic per-table `server_seq`, authoritative `server_time_ms`, and `oneof payload` (`TableSnapshot`, `TableDelta`, `ActionAck`, `Pong`, `SignalMapUpdate`, `SessionNotice`, `SeedCeremonyEvent`). Typical `ActionApplied` deltas fit in under 50 bytes.
- **Delta-Replay Buffer (`delta_ring`):** On `JoinOrResume { last_seen_server_seq }`, if `last_seen_server_seq` is still inside the table's buffered delta ring, the actor streams only missed deltas (`materialize_delta_for_viewer`, injecting `viewer_hole_cards` solely for that socket's `UserId`); if too far behind or initial join (`0`), it sends a redacted `TableSnapshot`.
- **Idempotency & Concurrency Guards:**
  - Every turn has a monotonic `turn_token`; duplicate `(turn_token, player_id, action)` submissions emit `ActionAck { duplicate: true }` without double-applying, while stale turns return `ACTION_REJECT_STALE_TURN`.
  - Connecting from a second device with `take_over: true` replaces the prior `ConnId` in `user_conns`, emits `TakenOverByNewDevice`, and closes the displaced socket cleanly without triggering a disconnect grace timer.
- **Signal Quality Telemetry:** Clients send `Ping { client_ts_ms }`; the server responds with `Pong` and broadcasts rolling `SignalQuality` (`Good < 120ms`, `Fair 120-300ms`, `Poor > 300ms` or packet jitter) to all table seats.

### Diagram 8: WebSocket Join, Delta-Replay Resync & Multi-Device Takeover

```mermaid
sequenceDiagram
    participant C1 as Mobile Client A
    participant C2 as Mobile Client B
    participant WS as /ws Gateway
    participant TA as TableActor

    C1->>WS: WSS Upgrade + JoinOrResume(auth_jwt, last_seen_seq=0)
    WS->>TA: ActorInput::ClientJoin
    TA-->>C1: TableSnapshot (server_seq=42, Viewer Cards Only)

    C1->>TA: PlayerAction(hand_id, turn_token=7, CALL)
    TA-->>C1: ActionAck(accepted=true)
    TA-->>C1: TableDelta::ActionApplied(server_seq=43)

    Note over C1: Cellular drop on subway (misses seq 44..47)
    C1->>WS: Reconnect JoinOrResume(last_seen_seq=43)
    WS->>TA: ActorInput::ClientJoin
    alt seq 43 still in delta_ring
        TA-->>C1: Stream Deltas 44..47 (Per-Viewer Redacted)
    else seq 43 evicted from delta_ring
        TA-->>C1: Fresh TableSnapshot (server_seq=47)
    end

    C2->>WS: JoinOrResume(same user, take_over=true)
    WS->>TA: ActorInput::ClientJoin
    TA-->>C1: SessionNotice::TakenOverByNewDevice + Close Socket
    TA-->>C2: TableSnapshot (Active Session Transferred)
```

---

## 7. Durability, WAL Compaction & Multi-Node Failover (`poker-wal` + `poker-infra`)

### Encrypted Binary WAL & Snapshot Format (`poker-wal`)
- **Frames (`PWF1`/`PWF2`):** Each `WalEntry` (`TableCreated`, `CommandWithSeed`, `BillingTick`, `LedgerGrant`, `Scrubbed`, `SeedCeremonyInputs`) is binary-serialized, compressed, and protected with CRC32 ([codec.rs](file:///Users/shekhar/workspace/poker-backend/crates/poker-wal/src/codec.rs)).
- **Snapshots (`PWS1`/`PWS2`/`PWS3`):** `WalSnapshotData` captures the pre-hand `base_state` (with `hand = None`), the current/last hand's command log (`hand_commands`) so the opaque `Deck` shuffle reconstructs deterministically via `apply`, idempotent checkpoint sets, and `seed_proofs` for active/recent hands. Snapshots trigger every `10` hands or `5` minutes.
- **At-Rest Envelope Encryption (`PWE1`):** `ChaCha20HmacCipher` ([crypto.rs](file:///Users/shekhar/workspace/poker-backend/crates/poker-wal/src/crypto.rs)) seals both snapshots and `wal_entries.frame_bytes` (in `PgWalStore` and `NatsWalStore`) using fresh 96-bit OS `/dev/urandom` nonces, key-ID headers (`KmsKeyProvider` backed by `POKER_WAL_KEYRING_HEX` rotation or `POKER_WAL_MASTER_KEY_HEX` via `EnvMasterKeyProvider`, zeroized on drop), and HMAC-SHA256 Encrypt-then-MAC verification bound to `(table_id, wal_seq)` AAD. Recovery fails closed on plaintext snapshots/entries when a cipher is enabled unless `POKER_WAL_ALLOW_PLAINTEXT_FALLBACK=true` is explicitly set for one-time migration. `TableActor` calls `scrub_superseded_entries` after snapshot saves, and `PgHistoryRepo` strips raw `server_seed`/`final_seed` from persisted `hand_records.record_json`.

### Dual Durable Backends & Compaction
1. **NATS JetStream (`NatsWalStore`, Primary when `NATS_URL` set):**
   - Stream `POKER_WAL` (`subjects: ["poker.wal.*"]`, `allow_direct: true`, `max_bytes: 64 MiB`, `max_messages_per_subject: 2,000`, `max_age: 7d`) + JetStream KV bucket `poker_snapshots` (`history: 2`, cached handle via `tokio::sync::OnceCell`).
   - Appends enforce optimistic subject concurrency using `expected_last_subject_sequence` tracked per table in `last_stream_seq`.
   - `save_snapshot` puts the encrypted snapshot in KV and runs `stream.purge().filter(subject).keep(1)` so stale entries never accumulate on the 256 MB infrastructure VM while preserving the latest stream sequence fence.
   - `load_recovery_stream` uses O(K) per-subject `direct_get_next_for_subject` rather than scanning unrelated tables and hydrates `last_stream_seq` for immediate post-recovery appends.
2. **PostgreSQL (`PgWalStore`, Fallback when `NATS_URL` absent):**
   - Single-CTE `append` checks `MAX(wal_seq) + 1` atomically inside `wal_entries`; single-CTE `save_snapshot` upserts `wal_snapshots` and deletes `wal_entries` with `wal_seq < snapshot.wal_seq`.

### Lease Fencing & Deadline Shifting
- `RedisLeaseCoordinator` ([redis_coord.rs](file:///Users/shekhar/workspace/poker-backend/crates/poker-infra/src/redis_coord.rs)) maintains per-table ownership keys (`poker:lease:{table_id}`, 15s TTL renewed every 3s) and monotonic fencing epochs (`poker:lease_epoch:{table_id}`) using atomic Lua scripts (`acquire_lease`, `renew_lease`).
- On failover recovery (`WalTableSession::recover`), [`TableState::shift_deadlines(downtime_ms)`](file:///Users/shekhar/workspace/poker-backend/crates/poker-core/src/state.rs#L363) shifts active action, grace, RIT, and waitlist deadlines forward by the measured outage duration so no player is unfairly timed out because a server node restarted.

### Diagram 9: WAL Framing, Encryption, Snapshot Compaction & Storage Pipeline

```mermaid
flowchart LR
    Mut["TableActor Mutates State (EngineCommand / SeedProof / BillingTick)"]
    Codec["poker-wal Codec (PWF2 Binary + Compression + CRC32)"]
    Cipher["ChaCha20HmacCipher (PWE1 Header + KeyId + Nonce + HMAC-SHA256)"]
    WalStore{"WalStore Adapter"}
    NATS["NatsWalStore: POKER_WAL Stream + KV Cache"]
    Purge["On Snapshot Every 10 Hands / 5m: KV Put + stream.purge(filter, keep=1)"]
    PG["PgWalStore: Atomic CTE wal_entries + wal_snapshots Prune"]

    Mut --> Codec
    Codec --> Cipher
    Cipher --> WalStore
    WalStore -->|NATS_URL set| NATS
    NATS --> Purge
    WalStore -->|Fallback| PG
```

### Diagram 10: Worker Crash, Lease Fencing, O(K) Recovery & `Fly-Replay`

```mermaid
sequenceDiagram
    participant C as Client HTTP/WS Request
    participant N1 as Node 1 (Crashed / Old)
    participant R as Redis (Lease Coordinator)
    participant N2 as Node 2 (Standby / New)
    participant JS as NATS JetStream (POKER_WAL + KV)
    participant Edge as Fly Proxy

    Note over N1: Node 1 crashes or restarts (lease TTL expires after 15s)
    C->>N1: HTTP/WS /v1/tables/{id} (if old machine lacks table)
    N1->>R: Lookup owner / room_code
    R-->>N1: Owner = N2
    N1-->>Edge: Response Header: Fly-Replay: instance=N2
    Edge->>N2: Replay Original Request Transparently

    Note over N2: On table recovery or startup restore
    N2->>R: Lua LUA_ACQUIRE(poker:lease:tid, N2)
    R-->>N2: Granted monotonic epoch = E+1
    N2->>JS: KV get("table-{tid}") via cached OnceCell
    JS-->>N2: Encrypted Snapshot (PWS3, wal_seq=S)
    N2->>JS: direct_get_next_for_subject("poker.wal.{tid}")
    JS-->>N2: Tail Entries > S (Hydrate last_stream_seq)
    Note over N2: Rehydrate TableState + shift_deadlines(downtime_ms)
    N2-->>C: Authoritative Snapshot / Action Response
```

---

## 8. HTTP REST Gateway & Security Pipeline (`http_api.rs`)

Built on Axum in [http_api.rs](file:///Users/shekhar/workspace/poker-backend/crates/poker-server/src/http_api.rs), the router exposes ~65 REST, landing, export, webhook, telemetry, and WebSocket endpoints behind a layered middleware stack.

### Middleware Execution Order (Outermost -> Innermost)
1. **`TraceLayer`:** Request/response structured logging spans.
2. **`CompressionLayer::new()`:** Dynamic gzip encoding (`Accept-Encoding: gzip`) on eligible HTTP responses while bypassing WebSocket `101` upgrades and already-compressed binaries.
3. **`CorsLayer`:** Configured via `POKER_CORS_ORIGINS` supporting `Authorization`, `Content-Type`, and `X-Admin-Secret`.
4. **`rate_limit_middleware` & Concurrency Guards:** Extracts real client IP (respecting `Fly-Client-IP` / `X-Forwarded-For` in `TlsMode::Proxy`), skips `/healthz`, `/health`, `/readyz`, `/metrics`, and enforces `IpRateLimiter` (`POKER_RATE_LIMIT_RPM`). `/ws` enforces `1000` global / `10` per-IP concurrent connection caps (`429 ws_connection_limit_exceeded` pre-upgrade); PNG ledger exports are zlib-compressed, row-capped (`200`), and guarded by `Semaphore(2)`.
5. **Handler-Level Auth, Gate & Replay:** `authenticate_bearer` (HS256 JWT + `revoked_sessions` check), `require_gameplay_eligible` (18+ age verification + non-suspended), and `maybe_fly_replay` (cross-node instance replay protection via `fly-replay-src` guard).

### Complete HTTP Route Inventory

| Domain | Endpoints |
|---|---|
| **Health & Telemetry** | `GET /healthz`, `GET /health`, `GET /readyz`, `GET /metrics` |
| **Public Web & Deep Links** | `GET /`, `GET /privacy`, `GET /data-deletion`, `GET /h/{slug}`, `GET /t/{room_code}`, `GET /join/{club_code}` |
| **WebSocket** | `GET /ws` |
| **Auth & Profile** | `GET /v1/auth/providers`, `POST /v1/auth/google`, `GET /v1/auth/google/callback`, `POST /v1/auth/apple`, `GET/POST /v1/auth/apple/callback`, `POST /v1/auth/apple/revocation`, `POST /v1/auth/facebook`, `GET /v1/auth/facebook/callback`, `POST /v1/auth/dev`, `POST /v1/auth/refresh`, `POST /v1/auth/logout`, `POST /v1/auth/age/confirm`, `GET /v1/users/me`, `PUT /v1/users/me/avatar`, `PUT /v1/users/me/profile`, `POST /v1/compliance/grievances` |
| **Clubs & RBAC** | `POST/GET /v1/clubs`, `POST /v1/clubs/join-by-code`, `DELETE /v1/clubs/{club_id}`, `POST /v1/clubs/{club_id}/join`, `POST /v1/clubs/{club_id}/invites`, `GET /v1/clubs/{club_id}/members`, `DELETE /v1/clubs/{club_id}/members/{user_id}`, `PUT/DELETE /v1/clubs/{club_id}/managers/{user_id}`, `POST /v1/clubs/{club_id}/requests/{user_id}/approve`, `POST /v1/clubs/{club_id}/requests/{user_id}/reject` |
| **Club Ledger & Exports** | `GET /clubs/{club_id}/ledger.csv`, `GET /clubs/{club_id}/ledger.png`, `GET /v1/clubs/{club_id}/ledger/export.csv`, `GET /v1/clubs/{club_id}/ledger/export.png`, `GET /v1/clubs/{club_id}/ledger/cycles`, `POST /v1/clubs/{club_id}/ledger/cycles/close`, `GET /v1/clubs/{club_id}/ledger/tables` |
| **Tables, Seats & Floor** | `GET /tables/{id_or_code}`, `GET /v1/tables/active`, `GET /v1/tables/terminated`, `POST /v1/tables/club`, `POST /v1/tables/standalone`, `GET/DELETE /v1/tables/{id_or_code}`, `GET /v1/tables/{id_or_code}/ledger`, `GET /v1/tables/{id_or_code}/awards`, `POST /v1/tables/{id_or_code}/rematch`, `POST /v1/tables/{id_or_code}/seat`, `POST /v1/tables/{id_or_code}/stand`, `POST /v1/tables/{id_or_code}/topup`, `GET /v1/tables/{id_or_code}/buyin-requests`, `GET /v1/tables/{id_or_code}/reload-requests`, `POST /v1/tables/{id_or_code}/buyin-requests/{request_id}/decision`, `POST /v1/tables/{id_or_code}/reload-requests/{request_id}/decision`, `POST /v1/tables/{id_or_code}/sit-out`, `POST /v1/tables/{id_or_code}/start-hand` |
| **Hand History & Replay** | `GET /v1/tables/{id_or_code}/hands`, `GET /v1/hands/{hand_id}/replay`, `POST /v1/hands/{hand_id}/share`, `GET /v1/hands/shared/{slug}/replay` |
| **Billing & Webhooks** | `GET /v1/billing/wallet`, `GET /v1/billing/runway`, `GET /v1/billing/catalog`, `POST /v1/billing/redeem`, `POST /v1/billing/purchase`, `POST /v1/billing/receipts`, `GET /v1/billing/history`, `POST /v1/billing/promo-codes`, `POST /v1/webhooks/apple`, `POST /v1/webhooks/google` |
| **Notifications & Push** | `GET /v1/notifications`, `POST /v1/notifications/read`, `GET/PUT /v1/notifications/preferences`, `POST/DELETE /v1/devices/push-token` |

### Diagram 11: HTTP Gateway Middleware Pipeline & Domain Route Dispatch

```mermaid
flowchart LR
    Req["Incoming Request via Fly Proxy"]
    Trace["TraceLayer (Structured JSON Span)"]
    Gzip["CompressionLayer (Dynamic gzip)"]
    Cors["CorsLayer (Origins + Auth Headers)"]
    Rate["rate_limit_middleware (IpRateLimiter 600 RPM)"]

    Probes["Health & Metrics (/healthz, /readyz, /metrics)"]
    Public["Public Pages & Deep Links (/h, /t, /join, /privacy)"]
    AuthR["Auth & Social Callbacks (/v1/auth/*, /v1/users/me)"]
    Protected["Protected API Routes (authenticate_bearer + age_18_plus)"]
    TableRoute["Table Handlers (maybe_fly_replay + TableActorHandle)"]
    RepoRoute["Repo Handlers (Clubs, Ledger, History, Billing, Notifications)"]

    Req --> Trace --> Gzip --> Cors --> Rate
    Rate --> Probes
    Rate --> Public
    Rate --> AuthR
    Rate --> Protected
    Protected --> TableRoute
    Protected --> RepoRoute
```

---

## 9. Identity, Social OIDC Auth, Sessions & Compliance (`poker-auth`)

### Multi-Provider Authentication & Account Linking
- **Social OIDC (`JwksOidcVerifier`):** Validates Google (RS256 JWKS, multiple web/iOS/Android client IDs), Apple (RS256 JWKS + `is_private_relay` handling + server-to-server `/v1/auth/apple/revocation`), and Facebook OAuth tokens ([providers.rs](file:///Users/shekhar/workspace/poker-backend/crates/poker-infra/src/providers.rs)).
- **Verified-Email Account Linking & Tombstones:** Migration `0014` (`idx_auth_bindings_verified_email`) links non-private-relay verified emails strictly across `google` and `apple` onto the same `users.user_id` ([auth_repo.rs](file:///Users/shekhar/workspace/poker-backend/crates/poker-pg/src/auth_repo.rs)); Facebook always forces `email_verified = false` and never auto-links. On `DELETE /v1/users/me`, keyed HMAC-SHA256 identity digests are stored in `deleted_identity_tombstones` (migration `0032`) so recreated identities have `users.identity_tombstoned = TRUE` and cannot re-claim starter credits, promos, or free Stats Pro trials.
- **Club Game Schedules & RSVPs (UX Delight Wave 3):** Migration `0033` adds `club_game_schedules` and `club_game_rsvps` (repo: `crates/poker-pg/src/club_schedules.rs`, service: `crates/poker-server/src/club_schedules.rs`). Endpoints `GET/POST /v1/clubs/{club_id}/schedules`, `PUT/DELETE /v1/clubs/{club_id}/schedules/{schedule_id}`, and `POST /v1/clubs/{club_id}/schedules/{schedule_id}/rsvp` enforce active-member vs Owner/Manager RBAC and strict `schedule.club_id == club_id` tenant guards, emit `CLUB_GAME_SCHEDULED` (including rescheduled notices to `in`/`maybe` RSVPs when start time or timezone changes) / `CLUB_GAME_REMINDER` notifications, and cap active schedules at 20 per club. `PUT` preserves `invite_code` and RSVPs and resets `reminder_sent_for_ms` when `scheduled_start_ms` changes.
- **Phone OTP & Dev Login:** Optional India DLT-compliant SMS OTP (`+91`) with per-IP/phone OTP throttling and local/beta `POST /v1/auth/dev` gated by `POKER_ALLOW_DEV_LOGIN`.

### Session Security & Compliance
- **HS256 Access JWT + Refresh Family Rotation:** Short-lived access tokens (`POKER_JWT_ACCESS_TTL_SECS = 900`, 15m) pair with SHA-256-hashed 30-day refresh tokens (`POKER_JWT_REFRESH_TTL_SECS = 2592000`) grouped by `session_id`. Reusing a previously consumed (`used = TRUE`) refresh token triggers whole-session revocation in `revoked_sessions`, immediately invalidating both refresh and active access tokens for that session.
- **Compliance & Safety:** Server-enforced 18+ age verification (`age_verified_18_plus` before any club/gameplay call returns `403 age_verification_required`), user blocking (`user_blocks`), abuse reports (`abuse_reports`), chat profanity moderation ([moderation.rs](file:///Users/shekhar/workspace/poker-backend/crates/poker-auth/src/moderation.rs)), and SLA-tracked Tier-1 grievance redressal (`grievance_tickets` with `ack_deadline_secs` and `resolve_deadline_secs`).

### Diagram 12: Social OIDC Sign-In, Verified-Email Linking & Refresh Token Rotation

```mermaid
sequenceDiagram
    participant App as Mobile App
    participant API as HTTP Gateway
    participant Verifier as JwksOidcVerifier
    participant AuthDB as PgAuthRepo (Postgres)

    App->>API: POST /v1/auth/google (id_token / auth_code)
    API->>Verifier: Verify RS256 Signature against Google JWKS
    Verifier-->>API: OidcClaims (sub, email, email_verified)
    API->>AuthDB: Lookup auth_bindings(provider, sub)
    alt Exact Binding Found
        AuthDB-->>API: Existing user_id
    else Verified Non-Relay Email Matches
        AuthDB->>AuthDB: Link new provider binding to existing user_id
        AuthDB-->>API: Linked user_id
    else Brand New User
        AuthDB->>AuthDB: Insert users + auth_bindings + starter credit grant hook
    end
    AuthDB->>AuthDB: Store SHA-256(refresh_token) under session_id
    API-->>App: access_jwt (15m) + refresh_token (30d) + age_verified flag

    Note over App,AuthDB: Token Refresh & Reuse Theft Detection
    App->>API: POST /v1/auth/refresh (refresh_token)
    API->>AuthDB: Check refresh_tokens + revoked_sessions
    alt First Valid Use (used=false, revoked=false)
        AuthDB->>AuthDB: Mark old token used=true, issue rotated token in same session_id
        API-->>App: New access_jwt + New refresh_token
    else Token Already Used (Replay/Theft Detected)
        AuthDB->>AuthDB: Revoke entire session_id in revoked_sessions & refresh_tokens
        API-->>App: 401 refresh_token_reused
    end
```

---

## 10. Invite-Only Clubs, RBAC, Buy-In Approvals & Zero-Fiat Ledger (`poker-clubs` + `poker-ledger`)

### Club RBAC & Guardrails (`poker-clubs`)
- **Roles ([rbac.rs](file:///Users/shekhar/workspace/poker-backend/crates/poker-clubs/src/rbac.rs)):**
  - `Owner`: All 10 `FloorPermission`s (fund credits, edit guardrails/templates, appoint/revoke managers, reset/archive ledger periods, full member/table floor powers).
  - `Manager`: Fixed floor control (`ManageTableFloor`, `LaunchOrCloseTable` within credit caps, `ManageAnnouncements`), plus owner-toggled `can_manage_members` and `can_view_full_ledger`.
  - `Member`: Active lobby/table participation and self ledger views. Private `admin_alias_note` fields are redacted from `Member` projections.
- **Guardrails ([guardrails.rs](file:///Users/shekhar/workspace/poker-backend/crates/poker-clubs/src/guardrails.rs)):** Clubs enforce allowed variants (supporting `NLH`, `PLO4`, `PLO5`, and `ROE`), stake ranges, buy-in bounds, action clock limits, and RIT/straddle/bomb-pot permissions whenever `POST /v1/tables/club` validates a launch.
- **Invites & Membership Approval:** 8-char shareable club codes (`club_invites`) support `ApprovalQueue`, `AutoApproveSingleUse`, and `AutoApproveTimed` modes; club bans (`MembershipStatus::Banned`) emit `ClubMemberBanned` events causing active tables to stand the banned player up cleanly.

### Buy-In Approval & Virtual Chip Ledger (`poker-ledger`)
- **Table Buy-In & Reload Approval:** When `TableConfig.require_buyin_approval` is enabled (and not overridden by `member_chip_limits.auto_approve_limit`), `/seat` and `/topup` enqueue a `PendingChipRequest` inside `TableActor`, notify club admins (`TABLE_BUYIN_REQUEST`), and credit chips atomically upon host/manager approval (`decide_chip_request_async`).
- **Period Accounting:** Each club maintains a single `Active` period (`idx_ledger_one_active_period`). Every closed seat session records a deterministic `TransferId` row in `session_chip_records` (`chips_in`, `chips_out`, `net_delta`, `hands_played`) and `table_ledger_sessions` ([0008_table_ledger.sql](file:///Users/shekhar/workspace/poker-backend/migrations/0008_table_ledger.sql)), alongside mid-hand/manual floor adjustments (`stack_adjustments`, `manual_adjustments`).
- **Zero-Fiat Exports:** Both CSV and pure-Rust uncompressed PNG reports ([export.rs](file:///Users/shekhar/workspace/poker-backend/crates/poker-ledger/src/export.rs)) render non-monetary disclaimers (`VIRTUAL CHIPS ONLY — ZERO MONETARY VALUE`) for club hosts settling friend games offline.

### Diagram 13: Club RBAC, Buy-In Approval & Virtual Chip Ledger Flow

```mermaid
flowchart TD
    Launch["Owner or Manager: POST /v1/tables/club"]
    Perm["authorize_floor_action + Check Manager Spend Caps"]
    Guard["Validate Variant (NLH/PLO4/PLO5/ROE) & Stakes vs club.guardrails_json"]
    Preflight["Billing Preflight Check (>= 1h Runway in Owner Wallet)"]
    Actor["Spawn TableActor + Persist active_tables Row"]

    Seat["Member Requests /seat or /topup"]
    AutoCheck{"require_buyin_approval or Exceeds auto_approve_limit?"}
    Pending["Queue PendingChipRequest in TableActor + Push TABLE_BUYIN_REQUEST"]
    Decision["Host / Manager Approves Request"]
    ApplySeat["SeatPlayer / ApplyStackGrant in WalTableSession"]

    Stand["Player Stands Up or Table Terminates"]
    CloseLedger["Record session_chip_records & table_ledger_sessions under Active Period"]
    Export["Owner Exports CSV / PNG or Closes & Archives Period (90d+ Retention)"]

    Launch --> Perm --> Guard --> Preflight --> Actor
    Actor --> Seat --> AutoCheck
    AutoCheck -->|Needs Approval| Pending --> Decision --> ApplySeat
    AutoCheck -->|Auto Approved| ApplySeat
    ApplySeat --> Stand --> CloseLedger --> Export
```

---

## 11. Hosting Credits Billing Engine & Store IAP Webhooks (`poker-billing` + `poker-infra`)

Hosting Credits decouple server infrastructure monetization from table stakes:

- **Unit & Pricing ([types.rs](file:///Users/shekhar/workspace/poker-backend/crates/poker-billing/src/types.rs)):** `1 Credit = 100 CentiCredits`. New verified users receive a one-time `400` `CentiCredits` starter grant (`4.00 Credits`). Both `Standard` and `Pro` tables charge a flat `25 CentiCredits` per 15-minute active tick (`900_000 ms`, `1.00 Credit / hour`) only when `seated_funded_players >= 2` and the first hand has been dealt.
- **Metering & Auto-Pause:** `TableActor::SessionMeter` tracks unpaused `active_elapsed_ms`; each crossed 15-minute boundary executes an idempotent tick keyed by `(table_id, tick_index)` against `billing_tick_charges`. Exhausted wallets enter a 10-minute `PausedZeroBalance` grace period; tables remaining `< 2` funded players for 15 minutes (`IDLE_AUTO_PAUSE_SECS = 900`) auto-pause as `PausedIdle`.
- **Manager Spend Caps:** Tables launched by a club `Manager` attempt preflight against the `Manager`'s own `credit_wallets` row first and fall back to the club `Owner`'s `credit_wallets` row (enforcing `manager_spend_caps`: `per_table_cap_centi` and UTC-day `daily_cap_centi`) only when the `Manager` has insufficient credits. Open-hosting `Member` launches always debit the launching `Member`'s own wallet and never fall back to the `Owner`.
- **IAP Verification & Chargeback Revocation:**
  - `POST /v1/billing/receipts` verifies Apple receipts via ES256 JWS `x5c` certificate chains pinned to Apple Root CA (`ring::signature`) and Google Play purchases via RSA-signed service-account OAuth2 API calls ([providers.rs](file:///Users/shekhar/workspace/poker-backend/crates/poker-infra/src/providers.rs)), deduplicated by `(provider, external_tx_id)` and `token_hash` in `iap_receipts`.
  - Promo vouchers (`promo_codes` + `promo_redemptions`) are guarded by `RedeemRateLimiter`.
  - Server webhooks `POST /v1/webhooks/apple` and `POST /v1/webhooks/google` (Google Cloud Pub/Sub OIDC JWT verified against Google JWKS) process refunds/voided purchases (`REFUND`, `REVOKE`, `VoidedPurchase`) and mark wallets `delinquent` if balance drops below zero on clawback.

### Diagram 14: Hosting Credits Metering, IAP Verification & Webhook Revocation

```mermaid
sequenceDiagram
    participant App as Host App
    participant API as Billing API & Webhooks
    participant Verifier as Apple / Google Verifier
    participant DB as PgBillingRepo
    participant TA as TableActor (SessionMeter)

    App->>API: POST /v1/billing/receipts (Store Receipt / Token)
    API->>Verifier: Verify Apple x5c JWS or Google Play API
    Verifier-->>API: Valid Purchase (external_tx_id, sku, credits)
    API->>DB: Idempotent Insert iap_receipts + Credit wallet + Ledger entry
    API-->>App: Updated Balance

    Note over TA,DB: Every 15 minutes with >= 2 funded players
    TA->>DB: charge_tick(table_id, tick_index, owner_id, launched_by)
    alt Balance >= 25 CentiCredits & Within Manager Caps
        DB-->>TA: TickOutcome::Charged(25, remaining_balance)
    else Runway <= 15m or 5m
        TA-->>App: SessionNotice::LowCreditsWarning
    else Balance == 0 or Cap Exceeded
        DB-->>TA: TickOutcome::BalanceExhausted
        TA->>TA: PauseTable("Hosting credits depleted")
    end

    Note over Verifier,DB: Later Chargeback / Refund Event
    Verifier->>API: POST /v1/webhooks/google (Pub/Sub OIDC + VoidedPurchase)
    API->>DB: Verify OIDC JWT -> Mark iap_receipts Revoked & Debit Wallet
```

---

## 12. Hand History Pipeline, Confidentiality Projection & Deep-Link Sharing (`poker-history`)

Completed hands never block the real-time actor loop:

1. **Off-Path Async Ingestion:** On `HandCompleted(record)`, `TableActor` pushes the `CompletedHandRecord` (enriched with `fairness_hash` and `seed_proof`) onto an unbounded Tokio `mpsc` channel inside [`PgHistoryRepo`](file:///Users/shekhar/workspace/poker-backend/crates/poker-pg/src/history_repo.rs).
2. **Single-Round-Trip Persistence:** The background writer executes one `WITH upserted ... CROSS JOIN UNNEST(...)` SQL statement inserting/updating `hand_records` (assigning a globally unique `hand_id` from `hand_records_global_id_seq` alongside per-table `table_hand_number`) and batch-inserting all rows into `hand_participants`.
3. **6-Hour Rolling Eviction:** A background task spawned in [poker-serverd.rs](file:///Users/shekhar/workspace/poker-backend/crates/poker-server/src/bin/poker-serverd.rs#L162-L176) runs `run_retention_cleanup` every 6 hours, enforcing 30-day age limits and the 500-unpinned-hand cap while preserving any hand starred in `hand_bookmarks`.
4. **Confidentiality Projection, Bookmarks & Public Shares:**
   - Authenticated replay (`GET /v1/hands/{hand_id}/replay`) uses `project_hand(record, Some(viewer))`, exposing mucked hole cards only to their original owner while showing showdown/voluntarily-revealed cards to all participants, and includes `"bookmarked": bool` (public share replays emit `"bookmarked": false`).
   - Global hand bookmarks (`GET /v1/hands/bookmarks`, `POST /v1/hands/{hand_id}/bookmark`, `DELETE /v1/hands/{hand_id}/bookmark`) reuse `hand_bookmarks(user_id, hand_id, created_at_ms)` with zero extra migrations. `PgHistoryRepo::bookmark_hand` serializes concurrent saves per user via `pg_advisory_xact_lock(1112231243, user_id & 0x7FFFFFFF)` to enforce `MAX_BOOKMARKS_PER_USER = 50`; `list_bookmarked_hands` enriches results with batched `active_tables` / `clubs` name lookups (no N+1 queries).
   - `POST /v1/hands/{hand_id}/share` applies `anonymize_replay` (`Seat 1`, `Seat 2` labels when anonymized, strict hole-card masking unless `include_viewer_hole_cards` was chosen by the owner), saves an 8-char alphanumeric slug in `hand_share_links`, and powers both the universal HTML landing `/h/{slug}` and JSON replay `/v1/hands/shared/{slug}/replay`. Similarly `/t/{room_code}` and `/join/{club_code}` provide HTML/app deep-link landing pages.
5. **Per-Table Host & Co-Host Delegation (`0034_table_co_hosts.sql`):**
   - `active_tables.co_host_user_ids_json` persists up to `MAX_TABLE_CO_HOSTS = 8` delegated co-host user IDs per table across restarts (`POST /v1/tables/{id}/co-hosts`, `DELETE /v1/tables/{id}/co-hosts/{user_id}`), broadcasting a `ModerationNotice` so connected clients refresh `GET /v1/tables/{id}` (`can_manage_floor`, `can_manage_co_hosts`, `co_host_user_ids`) live.
6. **Unified Global Player Name (`0035_club_nickname_uniqueness.sql`, `0041_unify_global_player_name.sql`):**
   - Adds `canonical_name_key(TEXT)` / `is_reserved_name_key(TEXT)` (mirrored in `poker-auth::names`), `users.last_display_name_change_at_secs`, and `users.free_rename_available`. Unique partial index enforces global uniqueness strictly on `users.display_name` (excluding GDPR `'Deleted User'` and empty strings) with a unified `2..=24` char limit. Per-club nickname overrides are removed; migration `0041` backfills and unconditionally propagates `users.display_name` into `club_memberships.club_nickname` (expand-and-contract for `N-1`/`N-2`). Adds `GET /v1/users/me/display-name/check` (debounced client check with 3 available suggestions) and seated-table guard on `PUT /v1/users/me/profile`.
   - **Quick Seat is free:** `launch_quick_seat_table_async` and `TableActor` perform zero credit preflight, metering, or balance charges for Quick Seat tables (still gated by `POKER_MAX_QUICK_SEAT_TABLES`, idle expiry, and 18+ eligibility).
7. **Shareable Universal Deep-Linked Scheduled Game Invites (`0036_schedule_invite_codes.sql`):**
   - Adds CSPRNG 8-char `club_game_schedules.invite_code`, AASA `/game/*` universal link entry, public crawler-safe OG HTML landing `GET /game/{invite_code}` (with smart iOS App Store / Android Play `intent://` fallback shared across `/game/*`, `/tourney/*`, `/join/*`, and `/t/*`), and authenticated `GET /v1/schedules/invite/{invite_code}` + `POST /v1/schedules/invite/{invite_code}/rsvp` (respecting `guardrails.auto_approve_join_requests` to auto-join as `Active` or queue as `Pending` + notify admins via `CLUB_JOIN_REQUEST`).
8. **Smart Timezone-Aware Game Schedules & Tournaments (`0039_schedule_timezone.sql`):**
   - Stores IANA `timezone TEXT NOT NULL DEFAULT 'UTC'` on `club_game_schedules` and optional `timezone` on `club_tournaments.config_json` (`TournamentConfig`). Validates names against Postgres `pg_timezone_names`, performs DST-safe weekly rollovers via Postgres `AT TIME ZONE` + `INTERVAL '7 days'`, emits explicit host-zone start times on `CLUB_GAME_SCHEDULED` / `TOURNAMENT_CREATED` push notifications (keeping 15-min reminders relative), and exposes RFC 5545 `GET /game/{invite_code}/calendar.ics` and `GET /tourney/{invite_code}/calendar.ics` endpoints alongside `Temporal.Instant` / `Intl.DateTimeFormat` smart rendering on invite pages.

### Diagram 15: Asynchronous Hand History Ingestion, Redaction & Share-Link Pipeline

```mermaid
flowchart LR
    HC["TableActor HandCompleted Event"]
    Q["Unbounded mpsc Ingestion Channel"]
    SQL["Single-CTE INSERT hand_records + UNNEST hand_participants"]
    Clean["6-Hour Cron: run_retention_cleanup (Preserves hand_bookmarks)"]

    ReplayReq["GET /v1/hands/{id}/replay"]
    Proj["project_hand(record, viewer) + verify_completed_hand_deal"]
    ShareReq["POST /v1/hands/{id}/share"]
    Anon["anonymize_replay + Generate 8-Char Slug in hand_share_links"]
    Public["GET /h/{slug} & /v1/hands/shared/{slug}/replay"]

    HC --> Q --> SQL --> Clean
    SQL --> ReplayReq --> Proj
    SQL --> ShareReq --> Anon --> Public
```

---

## 13. Notifications Inbox & Native Push Delivery (`notifications.rs` + `push.rs`)

[NotificationHub](file:///Users/shekhar/workspace/poker-backend/crates/poker-server/src/notifications.rs) coordinates persistent in-app inbox notifications and out-of-band mobile push delivery across iOS and Android:

- **Event Triggers:** Table hooks emit `TABLE_RESUMED` (fanned out to active club members excluding the actor), `TABLE_BUYIN_REQUEST` (to club owners/admins), club join/membership updates, and ledger alerts.
- **Preference Filtering:** Before persisting to `user_notifications` or sending pushes, `NotificationHub` checks `user_notification_prefs` toggles (`club_table_started`, `club_join_requests`, `membership_updates`, `ledger_updates`, `table_alerts`) and `muted_club_ids`.
- **Dual-Platform Push Dispatch ([push.rs](file:///Users/shekhar/workspace/poker-backend/crates/poker-infra/src/push.rs)):**
  - **APNs (iOS):** Signs short-lived ES256 JWTs (`apns_key_id`, `apns_team_id`, `.p8` key) via `ring` and posts over HTTP/2 (`api.push.apple.com` or `api.sandbox.push.apple.com` per device registration).
  - **FCM (Android):** Mints RS256 Google service-account OAuth2 access tokens (cached under a Tokio `Mutex` until expiry) and posts to FCM HTTP v1.
  - **Self-Healing Token Hygiene:** Unregistered/invalid responses (`BadDeviceToken`, `Unregistered`, `410`) trigger automatic cleanup via `delete_device_token`.

### Diagram 16: Notification Hub Filtering & APNs/FCM Push Pipeline

```mermaid
flowchart LR
    Event["TableNotificationEvent / Club & Ledger Event"]
    Hub["NotificationHub::notify_users"]
    Expand["Resolve Recipients (Active Members / Admins / Exclusions)"]
    Prefs["Filter by user_notification_prefs & muted_club_ids"]
    Inbox["Persist to user_notifications (PgNotificationRepo)"]
    Tokens["Fetch user_device_tokens (iOS / Android)"]
    APNs["APNs HTTP/2 Dispatcher (ES256 JWT)"]
    FCM["FCM HTTP v1 Dispatcher (RS256 OAuth2)"]
    Prune["Auto-Delete Unregistered / Bad Device Tokens"]

    Event --> Hub --> Expand --> Prefs
    Prefs --> Inbox
    Prefs --> Tokens
    Tokens -->|platform = ios| APNs --> Prune
    Tokens -->|platform = android| FCM --> Prune
```

---

## 14. PostgreSQL Data Architecture (15 Migrations)

On startup (`POKER_RUN_MIGRATIONS = true`), [`connect_and_migrate`](file:///Users/shekhar/workspace/poker-backend/crates/poker-pg/src/pool.rs#L52-L64) applies all 15 embedded SQL migrations ([0001_auth.sql](file:///Users/shekhar/workspace/poker-backend/migrations/0001_auth.sql) through [0015_notifications.sql](file:///Users/shekhar/workspace/poker-backend/migrations/0015_notifications.sql)).

### Diagram 17: ER Diagram Part A — Identity, Clubs, Active Tables & Notifications

```mermaid
erDiagram
    users ||--o{ auth_bindings : owns
    users ||--o{ refresh_tokens : holds
    users ||--o{ revoked_sessions : revokes
    users ||--o{ user_blocks : blocks
    users ||--o{ abuse_reports : files
    users ||--o{ grievance_tickets : submits
    users ||--o{ clubs : owns
    users ||--o{ club_memberships : joins
    users ||--o| user_notification_prefs : configures
    users ||--o{ user_device_tokens : registers
    users ||--o{ user_notifications : receives

    clubs ||--o{ club_memberships : has
    clubs ||--o{ club_invites : generates
    clubs ||--o{ club_announcements : pins
    clubs ||--o{ club_table_templates : saves
    clubs ||--o{ active_tables : hosts

    users {
        bigint user_id PK
        text display_name
        text avatar_id
        boolean age_verified_18_plus
        boolean globally_suspended
    }
    auth_bindings {
        bigserial id PK
        bigint user_id FK
        text provider
        text provider_subject
        text email
        boolean email_verified
        boolean is_private_relay
    }
    refresh_tokens {
        bytea token_hash PK
        bigint user_id FK
        text session_id
        boolean used
        boolean revoked
    }
    clubs {
        bigint club_id PK
        text name
        bigint owner_id FK
        boolean nickname_lock_enabled
        jsonb guardrails_json
    }
    club_memberships {
        bigint club_id PK
        bigint user_id PK
        text role
        text status
        jsonb manager_perms_json
    }
    active_tables {
        bigint table_id PK
        bigint club_id FK
        text room_code
        text status
        jsonb config_json
    }
```

### Diagram 18: ER Diagram Part B — Chip Ledger, Billing, Hand History & WAL

```mermaid
erDiagram
    clubs ||--o{ ledger_periods : tracks
    clubs ||--o{ member_chip_limits : caps
    clubs ||--o{ chip_requests : audits
    clubs ||--o{ session_chip_records : records
    clubs ||--o{ stack_adjustments : adjusts
    clubs ||--o{ manual_adjustments : logs

    credit_wallets ||--o{ credit_ledger_entries : records
    credit_wallets ||--o{ iap_receipts : funds
    credit_wallets ||--o{ billing_tables : pays_for
    credit_wallets ||--o{ promo_redemptions : redeems
    promo_codes ||--o{ promo_redemptions : tracks
    billing_tables ||--o{ billing_tick_charges : meters

    hand_records ||--o{ hand_participants : indexes
    hand_records ||--o{ hand_bookmarks : pins
    hand_records ||--o{ hand_share_links : publishes

    wal_snapshots ||--o{ wal_entries : compacts

    credit_wallets {
        text owner_id PK
        bigint balance_centi
        boolean starter_granted
        boolean delinquent
    }
    iap_receipts {
        text provider PK
        text external_tx_id PK
        text token_hash
        bigint amount_centi
        text status
    }
    billing_tick_charges {
        text table_id PK
        bigint tick_index PK
        bigint charged_centi
    }
    hand_records {
        bigint hand_id PK
        bigint table_id
        bigint table_hand_number
        jsonb record_json
    }
    wal_entries {
        bigint table_id PK
        bigint wal_seq PK
        bytea frame_bytes
    }
    wal_snapshots {
        bigint table_id PK
        bigint wal_seq
        bytea snapshot_bytes
    }
```

---

## 15. Observability, Chaos Testing (`poker-sim`), Free-Tier Optimization & Scaling

### Observability (`telemetry.rs`)
- **Prometheus Endpoint (`GET /metrics`):** Exports `poker_tables_active` (gauge), `poker_hands_completed_total{variant}` (counter), `poker_billing_tick_failures_total` (counter), and latency histograms `poker_action_latency_ms`, `poker_ws_reconnect_duration_ms`, and `poker_wal_flush_ms` ([telemetry.rs](file:///Users/shekhar/workspace/poker-backend/crates/poker-server/src/telemetry.rs)).
- **Structured Logging:** Compact or JSON `tracing_subscriber` formatting controlled via `POKER_LOG_JSON` and `RUST_LOG=warn,poker_server=info,poker_serverd=info,poker_infra=info`.

### Chaos & Verification Harness (`poker-sim`)
- `poker-sim` provides deterministic bot arenas ([arena.rs](file:///Users/shekhar/workspace/poker-backend/crates/poker-sim/src/arena.rs)), a standalone RFC 6455 WS client ([ws.rs](file:///Users/shekhar/workspace/poker-backend/crates/poker-sim/src/ws.rs)), and `ChaosProxy` ([chaos.rs](file:///Users/shekhar/workspace/poker-backend/crates/poker-sim/src/chaos.rs)), simulating cellular packet drops, duplicate command bursts, forced mid-hand disconnects, and fault-injected WAL worker failovers while asserting strict chip conservation and zero hole-card leaks.

### Free-Tier Fly.io Optimization Summary & Capacity Profile
Following the `2e3f6c4` optimizations within Fly.io's free tier (`club-poker-backend` `shared-cpu-2x / 1 GB RAM + 512 MB swap`, `club-poker-pg` `shared-cpu-1x / 512 MB RAM + 1 GB disk`, `club-poker-infra` `shared-cpu-1x / 256 MB RAM`):
- Eliminated 20×/sec `TableState` deep clones per active table via deadline-driven `tokio::time::sleep` + `TableState::next_tick_deadline_ms`.
- Replaced global O(N) `POKER_WAL` recovery scans (`2m16s` observed before) with O(K) `direct_get_next_for_subject` + snapshot `purge().keep(1)` (~90 ms total server startup observed live).
- Cut `GET /v1/tables/active` O(T) SQL N+1 loops down to O(1) preloaded club checks, collapsed Postgres WAL/hand writes into single-round-trip CTEs, capped pool size (`12`), enabled 6-hour hand-history retention cleanup, and enabled HTTP gzip compression.

### Diagram 19: Free-Tier Optimization Impact (Operations per Cycle — Lower is Better)

```mermaid
xychart-beta
    title "Hot-Path Operations Reduced by Free-Tier Optimizations"
    x-axis ["Tick Clones/sec", "Lobby SQL (20 Tables)", "Hand Persist Queries", "PgPool Max Conns", "Recovery NATS RPCs"]
    y-axis "Count (Before vs After)" 0 --> 35
    bar [20, 22, 13, 32, 25]
    bar [0, 2, 1, 12, 2]
```

> [!NOTE]
> The rightmost category (`Recovery NATS RPCs`) illustrates a bounded per-table tail (`~2` direct-get RPCs vs scanning accumulated stream entries); in live production before optimization, full stream scanning grew unboundedly across tables (`~2m16s` for 1 table).

### Horizontal Multi-Node Scaling Path
When traffic exceeds a single VM:
1. Scale `club-poker-backend` horizontally behind Fly Proxy; shared `RedisLeaseCoordinator` + `RegionDirectory` assign each `TableId` to one authoritative `TableActor` node.
2. Any HTTP or WebSocket request landing on a non-owner instance triggers `maybe_fly_replay`, returning `Fly-Replay: instance=<owner>` so Fly Proxy transparently routes the player directly to the node hosting that table.
3. Move `NATS JetStream` to a 3-node clustered stream (`NatsWalConfig::replicas = 3`) with persistent volumes and promote `club-poker-pg` to read-replica or higher RAM tier without any application code changes.
