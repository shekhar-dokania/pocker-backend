//! Async hand ingestion queue, query port, bookmarks, share links, and rolling eviction.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::{Mutex, RwLock};

use poker_core::{ClubId, CompletedHandRecord, HandId, TableId, UserId};

use crate::projection::{anonymize_replay, compute_total_pot, has_showdown, project_hand};
use crate::types::{
    BoxFuture, EvictionReport, HandSummary, HistoryError, HistoryFilter, RedactedHandReplay,
    RetentionPolicy, ShareOptions, ShareSlug, MAX_BOOKMARKS_PER_USER,
};

/// Non-blocking ingestion sink called by `TableActor` at `HAND_COMPLETE`.
pub trait HistorySink: Send + Sync {
    /// Enqueues a completed authoritative hand record off the hot betting path.
    fn enqueue_hand_record(&self, record: CompletedHandRecord);
}

/// Asynchronous read/share query contract for table drawers, history tabs, and web share links.
pub trait HistoryQueryPort: Send + Sync {
    /// Lists hands from `table_id` (newest first) with optional `cursor` (`HandId` value) pagination.
    fn list_session_hands(
        &self,
        table_id: TableId,
        viewer: UserId,
        cursor: Option<u64>,
    ) -> BoxFuture<'_, Result<Vec<HandSummary>, HistoryError>>;

    /// Returns a strictly redacted replay of `hand_id` projected for `viewer`.
    fn get_hand_replay(
        &self,
        hand_id: HandId,
        viewer: UserId,
    ) -> BoxFuture<'_, Result<RedactedHandReplay, HistoryError>>;

    /// Freezes a redacted (and optionally anonymized) public replay link (`/h/XXXXXXXX`).
    fn create_share_link(
        &self,
        hand_id: HandId,
        sharer: UserId,
        opts: ShareOptions,
    ) -> BoxFuture<'_, Result<ShareSlug, HistoryError>>;

    /// Fetches a frozen public share replay by slug or `/h/XXXXXXXX` path without authentication.
    fn get_public_share_replay(
        &self,
        slug: &str,
    ) -> BoxFuture<'_, Result<RedactedHandReplay, HistoryError>>;

    /// Bookmarks `hand_id` for `user_id` (enforcing [`MAX_BOOKMARKS_PER_USER`] = 50).
    /// Callers must enforce viewer authorization before calling.
    fn bookmark_hand(
        &self,
        hand_id: HandId,
        user_id: UserId,
    ) -> BoxFuture<'_, Result<(), HistoryError>>;

    /// Removes a bookmark for `user_id` on `hand_id` (idempotent).
    fn unbookmark_hand(
        &self,
        hand_id: HandId,
        user_id: UserId,
    ) -> BoxFuture<'_, Result<(), HistoryError>>;

    /// Lists up to [`MAX_BOOKMARKS_PER_USER`] hands bookmarked by `viewer`, newest bookmark first.
    fn list_bookmarked_hands(
        &self,
        viewer: UserId,
    ) -> BoxFuture<'_, Result<Vec<HandSummary>, HistoryError>>;

    /// Returns whether `user_id` has bookmarked `hand_id`.
    fn is_hand_bookmarked(
        &self,
        hand_id: HandId,
        user_id: UserId,
    ) -> BoxFuture<'_, Result<bool, HistoryError>>;

    /// Flushes any buffered async ingestion queue before reading (no-op for synchronous/DB stores).
    fn flush_pending(&self) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }
}

#[derive(Debug, Default)]
struct StoreInner {
    hands: HashMap<HandId, CompletedHandRecord>,
    bookmarks_by_user: HashMap<UserId, BTreeSet<HandId>>,
    bookmark_order: HashMap<(UserId, HandId), u64>,
    next_bookmark_seq: u64,
    bookmark_counts: HashMap<HandId, usize>,
    share_links: HashMap<String, RedactedHandReplay>,
    next_share_seq: u64,
}

/// Thread-safe in-memory hand history store with non-blocking ingestion queue,
/// strict per-viewer projection, 50-bookmark cap, public share links, and 30d/500-hand eviction.
#[derive(Debug)]
pub struct InMemoryHistoryStore {
    pending_queue: Mutex<VecDeque<CompletedHandRecord>>,
    inner: RwLock<StoreInner>,
    retention_policy: RetentionPolicy,
}

impl Default for InMemoryHistoryStore {
    fn default() -> Self {
        Self::new(RetentionPolicy::default())
    }
}

impl InMemoryHistoryStore {
    /// Creates an empty [`InMemoryHistoryStore`] configured with `retention_policy`.
    #[must_use]
    pub fn new(retention_policy: RetentionPolicy) -> Self {
        Self {
            pending_queue: Mutex::new(VecDeque::new()),
            inner: RwLock::new(StoreInner::default()),
            retention_policy,
        }
    }

    /// Returns the number of records waiting in the non-blocking ingestion queue.
    #[must_use]
    pub fn pending_count(&self) -> usize {
        self.pending_queue
            .lock()
            .expect("pending queue mutex poisoned")
            .len()
    }

    /// Drains all queued hand records into the indexed store, returning the number flushed.
    pub fn flush(&self) -> usize {
        let drained: Vec<CompletedHandRecord> = {
            let mut queue = self
                .pending_queue
                .lock()
                .expect("pending queue mutex poisoned");
            queue.drain(..).collect()
        };
        let count = drained.len();
        if count > 0 {
            let mut inner = self.inner.write().expect("history rwlock poisoned");
            for record in drained {
                inner.hands.insert(record.hand_id, record);
            }
        }
        count
    }

    /// Returns the total number of currently indexed hands (after flushing pending records).
    #[must_use]
    pub fn stored_hand_count(&self) -> usize {
        self.flush();
        self.inner
            .read()
            .expect("history rwlock poisoned")
            .hands
            .len()
    }

    /// Returns the most recent hand played at `table_id`, projected for `viewer` (`"Last Hand"`).
    pub fn last_hand_for_table(
        &self,
        table_id: TableId,
        viewer: UserId,
    ) -> Result<Option<RedactedHandReplay>, HistoryError> {
        self.flush();
        let inner = self.inner.read().expect("history rwlock poisoned");
        let latest = inner
            .hands
            .values()
            .filter(|h| h.table_id == table_id)
            .max_by_key(|h| (h.timestamp_ms, h.hand_id.0));
        Ok(latest.map(|r| project_hand(r, Some(viewer))))
    }

    /// Queries a user's participated hand history using [`HistoryFilter`], optional club filter,
    /// and optional result limit.
    pub fn query_user_hands(
        &self,
        viewer: UserId,
        filter: HistoryFilter,
        club_id: Option<ClubId>,
        limit: Option<usize>,
    ) -> Result<Vec<HandSummary>, HistoryError> {
        self.flush();
        let inner = self.inner.read().expect("history rwlock poisoned");
        let user_bookmarks = inner.bookmarks_by_user.get(&viewer);

        let mut items: Vec<(u64, u64, HandSummary)> = inner
            .hands
            .values()
            .filter(|record| {
                if let Some(cid) = club_id {
                    if record.club_id != Some(cid) {
                        return false;
                    }
                }
                let Some(participant) = record.participants.iter().find(|p| p.player_id == viewer)
                else {
                    return false;
                };
                let is_bookmarked = user_bookmarks.is_some_and(|b| b.contains(&record.hand_id));
                match filter {
                    HistoryFilter::All | HistoryFilter::LargestPots => true,
                    HistoryFilter::Bookmarked => is_bookmarked,
                    HistoryFilter::Won => participant.net_delta > 0,
                    HistoryFilter::Lost => participant.net_delta < 0,
                    HistoryFilter::Showdowns => has_showdown(&record.timeline),
                }
            })
            .map(|record| {
                let is_bookmarked = user_bookmarks.is_some_and(|b| b.contains(&record.hand_id));
                let summary = build_summary(record, viewer, is_bookmarked);
                (record.timestamp_ms, record.hand_id.0, summary)
            })
            .collect();

        match filter {
            HistoryFilter::LargestPots => {
                items.sort_by(|a, b| {
                    b.2.total_pot
                        .cmp(&a.2.total_pot)
                        .then_with(|| b.0.cmp(&a.0))
                        .then_with(|| b.1.cmp(&a.1))
                });
            }
            _ => {
                items.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
            }
        }

        let mut summaries: Vec<HandSummary> = items.into_iter().map(|(_, _, s)| s).collect();
        if let Some(max) = limit {
            summaries.truncate(max);
        }
        Ok(summaries)
    }

    /// Pins/bookmarks `hand_id` for `user_id` (up to [`MAX_BOOKMARKS_PER_USER`] = 50),
    /// protecting it from rolling eviction.
    pub fn bookmark_hand(&self, user_id: UserId, hand_id: HandId) -> Result<(), HistoryError> {
        self.bookmark_hand_inner(user_id, hand_id, true)
    }

    fn bookmark_hand_inner(
        &self,
        user_id: UserId,
        hand_id: HandId,
        require_participant: bool,
    ) -> Result<(), HistoryError> {
        self.flush();
        let mut inner = self.inner.write().expect("history rwlock poisoned");
        let record = inner.hands.get(&hand_id).ok_or(HistoryError::NotFound)?;
        if require_participant && !record.participants.iter().any(|p| p.player_id == user_id) {
            return Err(HistoryError::NotParticipant);
        }

        let already_bookmarked = inner
            .bookmarks_by_user
            .get(&user_id)
            .is_some_and(|set| set.contains(&hand_id));
        if already_bookmarked {
            return Ok(());
        }

        let current_count = inner
            .bookmarks_by_user
            .get(&user_id)
            .map_or(0, BTreeSet::len);
        if current_count >= MAX_BOOKMARKS_PER_USER {
            return Err(HistoryError::BookmarkLimitReached {
                limit: MAX_BOOKMARKS_PER_USER,
            });
        }

        inner.next_bookmark_seq += 1;
        let seq = inner.next_bookmark_seq;
        inner
            .bookmarks_by_user
            .entry(user_id)
            .or_default()
            .insert(hand_id);
        inner.bookmark_order.insert((user_id, hand_id), seq);
        *inner.bookmark_counts.entry(hand_id).or_insert(0) += 1;
        Ok(())
    }

    /// Removes a pinned bookmark for `user_id` on `hand_id`.
    pub fn unbookmark_hand(&self, user_id: UserId, hand_id: HandId) -> Result<(), HistoryError> {
        self.flush();
        let mut inner = self.inner.write().expect("history rwlock poisoned");
        let removed = inner
            .bookmarks_by_user
            .get_mut(&user_id)
            .is_some_and(|set| set.remove(&hand_id));
        if removed {
            inner.bookmark_order.remove(&(user_id, hand_id));
            if let Some(count) = inner.bookmark_counts.get_mut(&hand_id) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    inner.bookmark_counts.remove(&hand_id);
                }
            }
        }
        Ok(())
    }

    /// Lists all hand IDs currently bookmarked by `user_id`.
    #[must_use]
    pub fn bookmarked_hand_ids(&self, user_id: UserId) -> Vec<HandId> {
        self.flush();
        let inner = self.inner.read().expect("history rwlock poisoned");
        inner
            .bookmarks_by_user
            .get(&user_id)
            .map(|s| s.iter().copied().collect())
            .unwrap_or_default()
    }

    /// Runs rolling retention eviction using the configured [`RetentionPolicy`] (30 days or 500
    /// unpinned hands per club/player scope), always preserving pinned bookmarked hands.
    pub fn run_eviction(&self, now_ms: u64) -> EvictionReport {
        self.flush();
        let mut inner = self.inner.write().expect("history rwlock poisoned");

        let mut pinned_ids = HashSet::new();
        let mut unpinned: Vec<(u64, u64, HandId)> = Vec::new();

        for (&hand_id, record) in &inner.hands {
            let is_pinned = inner.bookmark_counts.get(&hand_id).copied().unwrap_or(0) > 0;
            if is_pinned {
                pinned_ids.insert(hand_id);
            } else {
                unpinned.push((record.timestamp_ms, hand_id.0, hand_id));
            }
        }

        // First evict unpinned hands older than max_age_ms.
        let mut to_evict = HashSet::new();
        let mut non_expired_unpinned = Vec::new();
        for (ts, raw_id, hand_id) in unpinned {
            if now_ms.saturating_sub(ts) > self.retention_policy.max_age_ms {
                to_evict.insert(hand_id);
            } else {
                non_expired_unpinned.push((ts, raw_id, hand_id));
            }
        }

        // Next enforce max_unpinned_hands per club/standalone scope AND per participant:
        // keep a hand if it falls inside the newest N unpinned hands of its club scope OR any participant.
        non_expired_unpinned.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));

        let cap = self.retention_policy.max_unpinned_hands;
        let mut club_counts: HashMap<Option<ClubId>, usize> = HashMap::new();
        let mut player_counts: HashMap<UserId, usize> = HashMap::new();

        for &(_, _, hand_id) in &non_expired_unpinned {
            let record = &inner.hands[&hand_id];
            let club_rank = club_counts.entry(record.club_id).or_insert(0);
            let within_club_cap = *club_rank < cap;
            *club_rank += 1;

            let mut within_any_player_cap = false;
            for p in &record.participants {
                let p_rank = player_counts.entry(p.player_id).or_insert(0);
                if *p_rank < cap {
                    within_any_player_cap = true;
                }
                *p_rank += 1;
            }

            if !within_club_cap && !within_any_player_cap {
                to_evict.insert(hand_id);
            }
        }

        let evicted_unpinned = to_evict.len();
        for hand_id in to_evict {
            inner.hands.remove(&hand_id);
        }

        let preserved_pinned = pinned_ids.len();
        let remaining_unpinned = inner.hands.len().saturating_sub(preserved_pinned);

        EvictionReport {
            evicted_unpinned,
            remaining_unpinned,
            preserved_pinned,
        }
    }
}

impl HistorySink for InMemoryHistoryStore {
    fn enqueue_hand_record(&self, record: CompletedHandRecord) {
        let mut queue = self
            .pending_queue
            .lock()
            .expect("pending queue mutex poisoned");
        queue.push_back(record);
    }
}

impl HistoryQueryPort for InMemoryHistoryStore {
    fn list_session_hands(
        &self,
        table_id: TableId,
        viewer: UserId,
        cursor: Option<u64>,
    ) -> BoxFuture<'_, Result<Vec<HandSummary>, HistoryError>> {
        Box::pin(async move {
            self.flush();
            let inner = self.inner.read().expect("history rwlock poisoned");
            let user_bookmarks = inner.bookmarks_by_user.get(&viewer);

            let mut table_hands: Vec<&CompletedHandRecord> = inner
                .hands
                .values()
                .filter(|r| r.table_id == table_id)
                .collect();
            table_hands.sort_by(|a, b| {
                b.timestamp_ms
                    .cmp(&a.timestamp_ms)
                    .then_with(|| b.hand_id.0.cmp(&a.hand_id.0))
            });

            let start_idx = match cursor {
                None => 0,
                Some(cursor_id) => {
                    if let Some(pos) = table_hands.iter().position(|r| r.hand_id.0 == cursor_id) {
                        pos + 1
                    } else {
                        table_hands
                            .iter()
                            .position(|r| r.hand_id.0 < cursor_id)
                            .unwrap_or(table_hands.len())
                    }
                }
            };

            let summaries = table_hands[start_idx..]
                .iter()
                .map(|r| {
                    let is_bookmarked = user_bookmarks.is_some_and(|b| b.contains(&r.hand_id));
                    build_summary(r, viewer, is_bookmarked)
                })
                .collect();

            Ok(summaries)
        })
    }

    fn get_hand_replay(
        &self,
        hand_id: HandId,
        viewer: UserId,
    ) -> BoxFuture<'_, Result<RedactedHandReplay, HistoryError>> {
        Box::pin(async move {
            self.flush();
            let inner = self.inner.read().expect("history rwlock poisoned");
            let record = inner.hands.get(&hand_id).ok_or(HistoryError::NotFound)?;
            Ok(project_hand(record, Some(viewer)))
        })
    }

    fn create_share_link(
        &self,
        hand_id: HandId,
        sharer: UserId,
        opts: ShareOptions,
    ) -> BoxFuture<'_, Result<ShareSlug, HistoryError>> {
        Box::pin(async move {
            self.flush();
            let mut inner = self.inner.write().expect("history rwlock poisoned");
            let record = inner.hands.get(&hand_id).ok_or(HistoryError::NotFound)?;

            if !record.participants.iter().any(|p| p.player_id == sharer) {
                return Err(HistoryError::NotParticipant);
            }

            let viewer = if opts.show_sharer_hole_cards {
                Some(sharer)
            } else {
                None
            };
            let mut projected = project_hand(record, viewer);
            if opts.anonymize_names {
                projected = anonymize_replay(projected, sharer);
            }
            projected.seed_proof = None;
            let board_b_complete = !projected.is_double_board && !projected.is_run_it_twice
                || projected.board_b.as_ref().is_some_and(|b| b.len() >= 5);
            let runout_revealed = (projected.board_a.len() >= 5 && board_b_complete)
                || !projected.rabbit_hunt_cards.is_empty();
            if !runout_revealed {
                projected.fairness_salt = None;
                projected.fairness_runout.clear();
            }

            inner.next_share_seq += 1;
            let seq = inner.next_share_seq;
            let code = generate_share_code(seq, hand_id.0);
            inner.share_links.insert(code.clone(), projected);

            Ok(ShareSlug(code))
        })
    }

    fn get_public_share_replay(
        &self,
        slug: &str,
    ) -> BoxFuture<'_, Result<RedactedHandReplay, HistoryError>> {
        let slug_owned = slug.to_owned();
        Box::pin(async move {
            let code = normalize_share_code(&slug_owned)?;
            let inner = self.inner.read().expect("history rwlock poisoned");
            inner
                .share_links
                .get(code)
                .cloned()
                .ok_or(HistoryError::NotFound)
        })
    }

    fn bookmark_hand(
        &self,
        hand_id: HandId,
        user_id: UserId,
    ) -> BoxFuture<'_, Result<(), HistoryError>> {
        Box::pin(async move { self.bookmark_hand_inner(user_id, hand_id, false) })
    }

    fn unbookmark_hand(
        &self,
        hand_id: HandId,
        user_id: UserId,
    ) -> BoxFuture<'_, Result<(), HistoryError>> {
        Box::pin(async move { self.unbookmark_hand(user_id, hand_id) })
    }

    fn list_bookmarked_hands(
        &self,
        viewer: UserId,
    ) -> BoxFuture<'_, Result<Vec<HandSummary>, HistoryError>> {
        Box::pin(async move {
            self.flush();
            let inner = self.inner.read().expect("history rwlock poisoned");
            let Some(bookmarked_ids) = inner.bookmarks_by_user.get(&viewer) else {
                return Ok(Vec::new());
            };
            let mut items: Vec<(u64, u64, HandSummary)> = bookmarked_ids
                .iter()
                .filter_map(|hand_id| {
                    let record = inner.hands.get(hand_id)?;
                    let order = inner
                        .bookmark_order
                        .get(&(viewer, *hand_id))
                        .copied()
                        .unwrap_or(0);
                    Some((order, hand_id.0, build_summary(record, viewer, true)))
                })
                .collect();
            items.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
            items.truncate(MAX_BOOKMARKS_PER_USER);
            Ok(items.into_iter().map(|(_, _, s)| s).collect())
        })
    }

    fn is_hand_bookmarked(
        &self,
        hand_id: HandId,
        user_id: UserId,
    ) -> BoxFuture<'_, Result<bool, HistoryError>> {
        Box::pin(async move {
            self.flush();
            let inner = self.inner.read().expect("history rwlock poisoned");
            Ok(inner
                .bookmarks_by_user
                .get(&user_id)
                .is_some_and(|set| set.contains(&hand_id)))
        })
    }

    fn flush_pending(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let _ = self.flush();
        })
    }
}

fn build_summary(
    record: &CompletedHandRecord,
    viewer: UserId,
    bookmarked: bool,
) -> HandSummary {
    let projected = project_hand(record, Some(viewer));
    let participant = projected
        .participants
        .iter()
        .find(|p| p.user_id == Some(viewer));
    let (winner_names, winning_hand) = crate::projection::summarize_hand_outcome(&projected);

    HandSummary {
        hand_id: record.hand_id,
        hand_number: record.hand_id.0,
        timestamp_ms: record.timestamp_ms,
        table_id: record.table_id,
        club_id: record.club_id,
        variant: record.variant,
        small_blind: record.small_blind,
        big_blind: record.big_blind,
        total_pot: compute_total_pot(&record.timeline),
        is_double_board: record.is_double_board,
        is_run_it_twice: record.is_run_it_twice,
        went_to_showdown: has_showdown(&record.timeline),
        has_rabbit_hunt: projected.rabbit_hunt_not_dealt,
        viewer_net_delta: participant.map(|p| p.net_delta),
        viewer_hole_cards: participant.map(|p| p.hole_cards.clone()).unwrap_or_default(),
        winner_names,
        winning_hand,
        board_a: projected.board_a.clone(),
        bookmarked,
    }
}

fn generate_share_code(seq: u64, hand_id: u64) -> String {
    const ALPHABET: &[u8; 32] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
    let mut mixed = seq
        .wrapping_mul(0x9E37_79B9_7F4A_7C15)
        ^ hand_id.wrapping_mul(0xBF58_476D_1CE4_E5B9)
        ^ 0x94D0_49BB_1331_11EB;
    let mut code = String::with_capacity(8);
    for _ in 0..8 {
        let idx = (mixed & 31) as usize;
        code.push(char::from(ALPHABET[idx]));
        mixed = (mixed >> 5) ^ (seq.wrapping_add(0x517C_C1B7_2722_0A95));
    }
    code
}

fn normalize_share_code(input: &str) -> Result<&str, HistoryError> {
    let trimmed = input.trim().trim_end_matches('/');
    let code = if let Some((_, tail)) = trimmed.rsplit_once("/h/") {
        tail
    } else {
        trimmed
    };
    if code.len() != 8 || !code.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(HistoryError::InvalidShareSlug);
    }
    Ok(code)
}
