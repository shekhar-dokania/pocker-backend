# Module 02: `poker-core` — Deterministic Table Engine FSM

> **Dependencies:** `poker-eval` only. Zero async runtime, zero wall clock, zero OS RNG, zero I/O.
> **PRD Coverage:** §8.1–8.3 (NLH/PLO4, Straddles, Bomb Pots, Run It Twice, Rabbit Hunt, Clocks, Floor Controls, Waitlist), §9.2 & §9.4 (Hand Record extraction & confidentiality)

---

## 1. Responsibilities & Boundaries

- Pure finite state machine: `apply(state: &mut TableState, cmd: EngineCommand) -> Result<Vec<EngineEvent>, EngineError>`.
- Supports **NLH** (2 hole cards) and **PLO4** (4 hole cards, pot-limit raise cap) across **2–9 seats**.
- Implements all Pro Action Modifiers: **UTG / Mississippi Straddles**, **Bomb Pots** (Single & Double Board), **Run It Twice** (mutual all-in consent), and **Rabbit Hunting** (post-hand peek).
- Computes exact multi-way **side pots**, **odd-chip splits**, **short all-in non-reopen** rules, and **forward-moving button** / heads-up blind inversions.
- Manages dual-timer state (`ActionClock` + `Timebank` + `DisconnectGraceTimer`), pre-actions, waitlist queue, and `Show One / Show Both / Muck`.
- Provides `project_view(&TableState, viewer: Option<UserId>) -> PlayerView` enforcing absolute hole-card confidentiality (no Admin backdoor).

---

## 2. Core State & Command/Event Contract

```rust
pub enum Variant { Nlh, Plo4 }

pub struct TableConfig {
    pub variant: Variant,
    pub max_seats: u8,                     // 2..=9
    pub small_blind: u64,
    pub big_blind: u64,
    pub ante: u64,
    pub big_blind_ante: bool,
    pub min_buyin: u64,
    pub max_buyin: u64,
    pub action_clock_ms: Option<u64>,      // 10s, 15s, 20s, 30s, or None (Unlimited)
    pub timebank_initial_ms: u64,          // 30s..=60s
    pub timebank_replenish_hands: u32,
    pub disconnect_grace_ms: u64,          // 20s..=30s
    pub allow_utg_straddle: bool,
    pub allow_mississippi_straddle: bool,
    pub allow_run_it_twice: bool,
    pub bomb_pot_rule: Option<BombPotRule>,// Manual or EveryNHands { n, ante, double_board }
    pub allow_rabbit_hunt: bool,
}
```

### Inputs (`EngineCommand`)
All commands carry `now_ms: u64`:
- `SeatPlayer`, `StandUp`, `JoinWaitlist`, `ClaimWaitlistSeat`
- `ApplyStackGrant { player_id, amount, grant_id }` (queued as `pending_topup` if mid-hand)
- `AdjustStack { seat, delta, reason }` (applied between hands with public feed event)
- `StartHand { rng_seed: [u8; 32], force_bomb_pot: bool }`
- `PlayerAction { player_id, turn_token, action: BetAction }` (`Fold | Check | Call | Bet(u64) | RaiseTo(u64)`)
- `SetPreAction { player_id, pre_action }` (auto-clears if `current_bet` escalates)
- `RespondRunItTwice { player_id, accept: bool }`
- `ShowCards { player_id, mask: ShowMask }` (`None | First | Second | Both | Custom(u8)`)
- `RequestRabbitHunt { player_id }`
- `SetConnectionState { player_id, connected: bool }` (triggers/cancels `DisconnectGraceTimer`)
- `PauseTable { reason }`, `ResumeTable`, `UpdateRules { next_config }` (applied at next hand boundary)
- `Tick { now_ms }` (fires expired ActionClock / Timebank / DisconnectGrace / Waitlist / RIT Offer timers)

---

## 3. Pro Modifiers & Edge-Case Rules

### A. Straddles (UTG & Mississippi)
- **UTG Straddle:** Left of `bb_seat` may post `2 * big_blind`; preflop action starts left of straddler and straddler gets last option preflop.
- **Mississippi Straddle:** `dealer_seat` posts `2 * big_blind` (requires `>= 3` players); preflop action starts left of `bb_seat` (or `sb_seat` depending on standard clockwise order after BB—specifically left of BB around to BTN last!).
- Minimum raise preflop becomes `straddle_amount` (`2 * big_blind`).

### B. Bomb Pots (Single & Double Board)
- Triggered manually by Host/Manager (`queue_bomb_pot`) or every `N` hands.
- All active funded seats post `bomb_pot_ante` directly into the main pot; **skip Preflop betting** and deal the Flop immediately (with action starting left of `dealer_seat`).
- **Double Board:** Deals two independent 5-card boards (`board_a`, `board_b`). At showdown, every pot (main + side pots) is split `50% / 50%`:
  - `board_a` winners split `pot / 2` (+ odd chip from `pot % 2` awarded to `board_a` or odd-chip clockwise from BTN per board).
  - If someone folds everyone out before showdown, they win 100% of both halves uncontested.

### C. Run It Twice (RIT)
- Eligible when all remaining non-folded players are all-in (or at most 1 non-all-in player cannot bet further) and `board.len() < 5`.
- Server enters `AwaitingRitConsent` with a short deadline (e.g., `8_000ms`).
- **Only if ALL active all-in contenders accept**, deal two independent runouts (`run_1`, `run_2`) from the remaining deck and split each contested pot 50/50 across the two boards. If any contender declines or times out, run once normally.

### D. Rabbit Hunting
- Available only after a hand ends **before the River** without a showdown, if `allow_rabbit_hunt` is enabled.
- Reveals the next undealt street cards as `EngineEvent::RabbitHuntRevealed { cards }` strictly marked `not_dealt: true`.

### E. Disconnect Grace Timer
- While `acting_seat` is marked `connected == false`:
  - Standard `action_clock` pauses and `DisconnectGraceTimer` (`disconnect_grace_ms`, e.g. 25s) runs instead.
  - On reconnect (`connected == true`), grace timer stops and normal `action_clock` resumes with remaining time.
  - On grace expiry: auto-`Check` if legal, else auto-`Fold`.

---

## 4. Confidentiality & Conservation Invariants

1. **Chip Conservation:** At every step, `sum(stacks) + sum(pending_topups) + sum(pots) + sum(street_bets) == total_in - total_out`.
2. **Redaction (`project_view`):**
   - `viewer == Some(player)`: sees own `hole_cards` always.
   - Other seats: `hole_cards` is `None` unless revealed at `Showdown` or via `ShowCards`.
   - `deck`: never included in `PlayerView`.
3. **Verification Target:** `100,000+` randomized `proptest` hands covering NLH + PLO4 + Double-Board Bomb Pots + RIT + Short All-Ins + Mid-hand Disconnects with zero panics and zero invariant violations.
