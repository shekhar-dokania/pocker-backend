# Module 09: `poker-history` — Async Hand History, Replayer & Web Share Links

> **Dependencies:** `poker-core` (hand record & confidentiality projection types).
> **PRD Coverage:** §2 (< 2s replay availability), §9.1–9.5 (In-table drawer, structured records, visual replayer data, strict card confidentiality, Rabbit Hunt tagging, shareable read-only web links `/h/XXXXXXXX` with privacy toggles, 30d/500-hand retention & 50 bookmarks), §11 (Off-path persistence)

---

## 1. Responsibilities & Boundaries

- Asynchronously ingests completed `HandRecord` payloads emitted by `TableActor` off the hot betting path (`< 2s` target availability).
- Enforces **strict per-viewer card confidentiality** at read time (zero Admin backdoor into opponent folded/mucked hole cards).
- Powers fast session drawers (`"Last Hand"`, scrollable session list), cross-session history queries, filters (**Bookmarked**, **Largest Pots**, **Won/Lost**, **Showdowns**), and up to `50` pinned bookmarks per user.
- Generates and serves unauthenticated, read-only **Shareable Web Replay Links** (`app.domain/h/XXXXXXXX`) with sharer-controlled privacy toggles.
- Runs rolling retention eviction (`30 days` or `500 hands` per player/club, preserving pinned bookmarks).

---

## 2. `HistorySink` & Read Query Contracts

```rust
pub trait HistorySink: Send + Sync {
    /// Non-blocking handoff from TableActor at HAND_COMPLETE.
    fn enqueue_hand_record(&self, record: CompletedHandRecord);
}

pub struct ShareOptions {
    pub show_sharer_hole_cards: bool, // Defaults to true; other hidden cards NEVER shown
    pub anonymize_names: bool,        // Replaces nicknames with Hero / Seat 2 / Seat 5
}

pub trait HistoryQueryPort: Send + Sync {
    async fn list_session_hands(&self, table_id: TableId, viewer: UserId, cursor: Option<u64>) -> Result<Vec<HandSummary>, HistoryError>;
    async fn get_hand_replay(&self, hand_id: HandId, viewer: UserId) -> Result<RedactedHandReplay, HistoryError>;
    async fn create_share_link(&self, hand_id: HandId, sharer: UserId, opts: ShareOptions) -> Result<ShareSlug, HistoryError>;
    async fn get_public_share_replay(&self, slug: &str) -> Result<RedactedHandReplay, HistoryError>; // No auth required
}
```

---

## 3. Confidentiality & Data Structure Rules

1. **Authoritative Stored Record (`CompletedHandRecord`):**
   - Metadata: `hand_id`, `timestamp`, `table_id`, `table_name`, `club_id`, `variant` (`NLH`/`PLO4`), `blinds`, `ante`, `straddle_flags`, `bomb_pot_flags`, `dealer_seat`.
   - Participants: `seat`, `user_id`, `display_name`, `starting_stack`, `ending_stack`, `net_delta`, `dealt_hole_cards`, `revealed_mask` (updated if player clicks `Show One / Show Both` or goes to Showdown).
   - Timeline: Ordered street-by-street actions (`PostBlind`, `Straddle`, `Bet`, `Raise`, `Call`, `Fold`, `DisconnectAutoAction`, `SidePotFormed`, `RitConsent`, `BoardDealt { board_idx }`, `ShowdownEval { category, best_five }`, `PotAward`, `RabbitHuntPeek { not_dealt: true }`).
2. **Confidentiality Projection (`project_hand(record, viewer)`):**
   - For participant `p`:
     - If `Some(p.user_id) == viewer` -> include `p.dealt_hole_cards` (even if folded preflop or mucked).
     - Else -> include **only** the subset of `p.dealt_hole_cards` marked visible in `p.revealed_mask` (Showdown or `Show One/Both`). All other cards returned as `None` (`??`).
   - **Club Owners and Managers receive zero elevated visibility**—`project_hand` checks only `viewer == participant` or `revealed_mask`.
3. **Share Link Freezing:**
   - Creating `app.domain/h/XXXXXXXX` verifies `sharer` was a participant in `hand_id`, applies `project_hand(record, Some(sharer))` respecting `show_sharer_hole_cards`, and optionally strips `user_id`s / `display_name`s into `Hero` / `Seat N`.

---

## 4. Testing Requirements

- **Confidentiality Audit Tests:** Verify neither Club Owner nor Club Manager can read a folded/mucked opponent's cards via `get_hand_replay` or `get_public_share_replay`.
- **Dual-Board & Rabbit Hunt Tests:** Verify RIT / Double-Board hand records deserialize with independent board awards and Rabbit Hunt cards tagged `not_dealt: true`.
- **Retention & Bookmark Eviction Test:** Insert 600 hands with 10 starred bookmarks; run eviction job; verify 500 unpinned + 10 pinned remain.
