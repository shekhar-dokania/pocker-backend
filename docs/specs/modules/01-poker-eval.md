# Module 01: `poker-eval` — Pure Hand Evaluator & PLO4 Bet Math

> **Dependencies:** None (`no_std`-compatible pure Rust, zero heap allocations on hot path)
> **PRD Coverage:** §8.1 (NLH, PLO4), §8.2 (Exact PLO pot-limit bounds), §9.3 (Winning hand rank description for Visual Replayer)

---

## 1. Responsibilities & Boundaries

- Compact 1-byte `Card` encoding and deterministic 52-card `Deck` shuffling from an injected 256-bit seed.
- Sub-50ns 5-card and 7-card Hold'em hand evaluation via static lookup tables.
- Exact **Pot-Limit Omaha 4-Card (PLO4)** evaluation enforcing the strict **2-from-hand + 3-from-board** rule.
- Exact **Pot-Limit Max Wager** calculation.
- Human-readable hand category & kickers metadata (`HandDescription`) for the Visual Replayer (e.g., *Full House, Aces full of Tens*).

Does **not** manage seats, betting rounds, side pots, or timers.

---

## 2. Public Interfaces

```rust
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Card(pub u8); // 0..52 (rank = c % 13 [2..A], suit = c / 13 [C,D,H,S])

#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd)]
pub struct HandRank(pub u32); // Monotonic 32-bit score (higher beats lower)

pub struct EvaluatedHand {
    pub rank: HandRank,
    pub best_five: [Card; 5],
    pub category: HandCategory, // HighCard..StraightFlush
}

pub fn eval_5(cards: [Card; 5]) -> HandRank;
pub fn eval_nlh_7(hole: [Card; 2], board: &[Card]) -> EvaluatedHand;   // 3..=5 board cards
pub fn eval_plo4(hole: [Card; 4], board: [Card; 5]) -> EvaluatedHand;  // Exact 60 combos: C(4,2)*C(5,3)

/// Exact PLO4 pot-limit ceiling expressed as the maximum `street_bet` a player may raise/bet to.
pub fn plo_max_street_bet(
    current_bet: u64,
    player_street_bet: u64,
    total_pot_including_street_bets: u64,
) -> u64;
```

### Exact PLO Pot-Limit Formula
Let `call_amount = current_bet.saturating_sub(player_street_bet)`.
Then `pot_after_call = total_pot_including_street_bets + call_amount`.
Maximum raise increment is `pot_after_call`, so:
```text
max_street_bet = current_bet + pot_after_call
```
*(Clamped downstream by `poker-core` to `player_street_bet + player.stack` for all-in.)*

---

## 3. Performance & Testing Requirements

- **Latency Target:** `< 50 ns` for `eval_nlh_7`; `< 1.5 µs` for `eval_plo4` (`60` 5-card lookups).
- **Zero Heap Allocations:** All evaluators operate strictly on stack arrays and `static` lookup tables.
- **Unit & Property Tests:**
  - Verify all `2,598,960` 5-card hands match exact poker hand frequency distribution (`130,254` flushes, `10,200` straights, `4` royal flushes, etc.).
  - Verify PLO4 **counter-examples** where 4 cards on board have a flush/straight but player holds 0 or 1 matching card (must **not** play the board or use 1 hole card).
  - Verify PLO pot-limit ceiling across preflop limped/raised pots and postflop facing bets.
