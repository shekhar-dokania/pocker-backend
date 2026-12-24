//! PostgreSQL implementation of [`poker_history::HistorySink`] and [`poker_history::HistoryQueryPort`].

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use poker_core::{CompletedHandRecord, HandId, TableId, TimelineEventKind, UserId, Variant};
use poker_history::{
    anonymize_replay, project_hand, BoxFuture, HandSummary, HistoryError, HistoryQueryPort,
    HistorySink, RedactedHandReplay, RetentionPolicy, ShareOptions, ShareSlug,
    MAX_BOOKMARKS_PER_USER,
};
use sqlx::{PgPool, Row};
use tokio::sync::{mpsc, Notify};

use crate::codec::{CompletedHandDto, RedactedReplayDto};
use crate::stats_repo::PgStatsRepo;

fn map_history_db_err(ctx: &str, err: sqlx::Error) -> HistoryError {
    if matches!(err, sqlx::Error::RowNotFound) {
        HistoryError::NotFound
    } else {
        log::error!("[poker-pg] {ctx}: {err}");
        HistoryError::Storage(format!("{ctx}: {err}"))
    }
}

fn map_history_storage_err(ctx: &str, err: impl std::fmt::Display) -> HistoryError {
    log::error!("[poker-pg] {ctx}: {err}");
    HistoryError::Storage(format!("{ctx}: {err}"))
}

const HISTORY_QUEUE_CAPACITY: usize = 1024;

/// PostgreSQL-backed asynchronous hand history store with off-path batch writer
/// and rolling 30-day / 500-hand eviction preserving starred bookmarks.
pub struct PgHistoryRepo {
    pool: PgPool,
    tx: mpsc::Sender<CompletedHandRecord>,
    retention: RetentionPolicy,
    pending: Arc<AtomicUsize>,
    drained_notify: Arc<Notify>,
}

impl PgHistoryRepo {
    /// Construct [`PgHistoryRepo`] and spawn its background Tokio ingestion worker.
    pub fn new(pool: PgPool, retention: RetentionPolicy) -> Self {
        Self::build(pool, retention, None)
    }

    /// Construct [`PgHistoryRepo`] wired with a [`PgStatsRepo`] so every persisted hand
    /// asynchronously feeds idempotent Player & Opponent Stats ingestion off the gameplay path.
    pub fn with_stats(
        pool: PgPool,
        retention: RetentionPolicy,
        stats_repo: Arc<PgStatsRepo>,
    ) -> Self {
        Self::build(pool, retention, Some(stats_repo))
    }

    fn build(
        pool: PgPool,
        retention: RetentionPolicy,
        stats_repo: Option<Arc<PgStatsRepo>>,
    ) -> Self {
        let (tx, mut rx) = mpsc::channel::<CompletedHandRecord>(HISTORY_QUEUE_CAPACITY);
        let writer_pool = pool.clone();
        let pending = Arc::new(AtomicUsize::new(0));
        let drained_notify = Arc::new(Notify::new());
        let pending_worker = Arc::clone(&pending);
        let notify_worker = Arc::clone(&drained_notify);

        tokio::spawn(async move {
            while let Some(record) = rx.recv().await {
                match Self::persist_hand_returning_id(&writer_pool, &record).await {
                    Ok(global_hand_id) => {
                        if let Some(stats) = &stats_repo {
                            let mut global_record = record.clone();
                            global_record.hand_id = HandId(global_hand_id as u64);
                            let format = stats.resolve_hand_format(global_record.table_id.0).await;
                            if let Err(err) = stats.ingest_hand_record(&global_record, &format).await
                            {
                                log::warn!("player stats ingestion failed for hand {global_hand_id}: {err}");
                            }
                        }
                    }
                    Err(err) => {
                        log::warn!("failed to persist hand record: {err}");
                    }
                }
                if pending_worker.fetch_sub(1, Ordering::SeqCst) == 1 {
                    notify_worker.notify_waiters();
                }
            }
        });

        Self {
            pool,
            tx,
            retention,
            pending,
            drained_notify,
        }
    }

    /// Persist a single [`CompletedHandRecord`] synchronously (used by background worker & tests).
    pub async fn persist_hand(
        pool: &PgPool,
        record: &CompletedHandRecord,
    ) -> Result<(), HistoryError> {
        let _ = Self::persist_hand_returning_id(pool, record).await?;
        Ok(())
    }

    /// Persist a single [`CompletedHandRecord`] and return its authoritative global `hand_id`.
    pub async fn persist_hand_returning_id(
        pool: &PgPool,
        record: &CompletedHandRecord,
    ) -> Result<i64, HistoryError> {
        let dto = CompletedHandDto::from(record);
        let mut record_val = serde_json::to_value(&dto)
            .map_err(|e| map_history_storage_err("serialize CompletedHandDto", e))?;
        // SEC-09: Never persist raw secret RNG seeds in hand_records.record_json.
        if let Some(proof) = record_val
            .get_mut("seed_proof")
            .and_then(serde_json::Value::as_object_mut)
        {
            proof.insert("server_seed".to_owned(), serde_json::Value::String(String::new()));
            proof.insert("final_seed".to_owned(), serde_json::Value::String(String::new()));
        }
        let projected = project_hand(record, None);
        let total_pot = projected.total_pot as i64;
        let showdown = record
            .timeline
            .iter()
            .any(|e| matches!(e.kind, TimelineEventKind::ShowdownEval { .. }));
        let has_rabbit = projected.rabbit_hunt_not_dealt || !projected.rabbit_hunt_cards.is_empty();
        let variant_s = match record.variant {
            Variant::Nlh => "Nlh",
            Variant::Plo4 => "Plo4",
            Variant::Roe => "Roe",
        };
        let table_hand_number = record.hand_id.0 as i64;
        let user_ids: Vec<i64> = record
            .participants
            .iter()
            .map(|p| p.player_id.0 as i64)
            .collect();
        let seats: Vec<i16> = record
            .participants
            .iter()
            .map(|p| i16::from(p.seat))
            .collect();
        let net_deltas: Vec<i64> = record.participants.iter().map(|p| p.net_delta).collect();

        let row = sqlx::query(
            "WITH upserted AS (
                 INSERT INTO hand_records
                  (hand_id, table_id, table_hand_number, club_id, timestamp_ms, variant, small_blind, big_blind, total_pot,
                   is_double_board, is_run_it_twice, went_to_showdown, has_rabbit_hunt, record_json, created_at_ms)
                 VALUES (nextval('hand_records_global_id_seq'), $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
                 ON CONFLICT (table_id, table_hand_number) DO UPDATE
                 SET has_rabbit_hunt = EXCLUDED.has_rabbit_hunt,
                     record_json = EXCLUDED.record_json
                 RETURNING hand_id
             ),
             inserted_participants AS (
                 INSERT INTO hand_participants (hand_id, user_id, seat, net_delta)
                 SELECT upserted.hand_id, u.user_id, u.seat, u.net_delta
                 FROM upserted
                 CROSS JOIN UNNEST($15::BIGINT[], $16::SMALLINT[], $17::BIGINT[]) AS u(user_id, seat, net_delta)
                 ON CONFLICT (hand_id, user_id) DO NOTHING
             )
             SELECT hand_id FROM upserted",
        )
        .bind(record.table_id.0 as i64)
        .bind(table_hand_number)
        .bind(record.club_id.map(|c| c.0 as i64))
        .bind(record.timestamp_ms as i64)
        .bind(variant_s)
        .bind(record.small_blind as i64)
        .bind(record.big_blind as i64)
        .bind(total_pot)
        .bind(record.is_double_board)
        .bind(record.is_run_it_twice)
        .bind(showdown)
        .bind(has_rabbit)
        .bind(record_val)
        .bind(record.timestamp_ms as i64)
        .bind(&user_ids)
        .bind(&seats)
        .bind(&net_deltas)
        .fetch_one(pool)
        .await
        .map_err(|e| map_history_db_err("persist_hand_returning_id insert", e))?;

        row.try_get::<i64, _>("hand_id")
            .map_err(|e| map_history_db_err("persist_hand_returning_id hand_id", e))
    }

    /// Run rolling 30-day / 500-unpinned-hand retention cleanup while preserving bookmarked hands.
    pub async fn run_retention_cleanup(&self, now_ms: u64) -> Result<u64, HistoryError> {
        let cutoff = now_ms.saturating_sub(self.retention.max_age_ms) as i64;
        let max_unpinned = self.retention.max_unpinned_hands as i64;

        let res = sqlx::query(
            "DELETE FROM hand_records h
             WHERE NOT EXISTS (SELECT 1 FROM hand_bookmarks b WHERE b.hand_id = h.hand_id)
               AND (
                   h.timestamp_ms < $1
                   OR h.hand_id NOT IN (
                       SELECT h2.hand_id FROM hand_records h2
                       WHERE NOT EXISTS (SELECT 1 FROM hand_bookmarks b2 WHERE b2.hand_id = h2.hand_id)
                       ORDER BY h2.timestamp_ms DESC, h2.hand_id DESC
                       LIMIT $2
                   )
               )",
        )
        .bind(cutoff)
        .bind(max_unpinned)
        .execute(&self.pool)
        .await
        .map_err(|e| map_history_db_err("run_retention_cleanup", e))?;

        Ok(res.rows_affected())
    }
}

impl HistorySink for PgHistoryRepo {
    fn enqueue_hand_record(&self, record: CompletedHandRecord) {
        self.pending.fetch_add(1, Ordering::SeqCst);
        match self.tx.try_send(record) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(rec)) => {
                if self.pending.fetch_sub(1, Ordering::SeqCst) == 1 {
                    self.drained_notify.notify_waiters();
                }
                log::warn!(
                    "[poker-pg] history ingestion queue full ({HISTORY_QUEUE_CAPACITY}); dropping hand {} for table {}",
                    rec.hand_id.0,
                    rec.table_id.0
                );
            }
            Err(mpsc::error::TrySendError::Closed(rec)) => {
                if self.pending.fetch_sub(1, Ordering::SeqCst) == 1 {
                    self.drained_notify.notify_waiters();
                }
                log::warn!(
                    "[poker-pg] history ingestion queue closed; dropping hand {} for table {}",
                    rec.hand_id.0,
                    rec.table_id.0
                );
            }
        }
    }
}

fn decode_hand_summary_row(
    row: &sqlx::postgres::PgRow,
    viewer: UserId,
    forced_bookmarked: Option<bool>,
    ctx: &str,
) -> Result<HandSummary, HistoryError> {
    let row_hand_id = row
        .try_get::<i64, _>("hand_id")
        .map_err(|e| map_history_db_err(&format!("{ctx} hand_id"), e))? as u64;
    let val: serde_json::Value = row
        .try_get("record_json")
        .map_err(|e| map_history_db_err(&format!("{ctx} record_json"), e))?;
    let dto: CompletedHandDto = serde_json::from_value(val)
        .map_err(|e| map_history_storage_err(&format!("{ctx} decode dto"), e))?;
    let record = dto.into_record();
    let projected = project_hand(&record, Some(viewer));
    let participant = projected
        .participants
        .iter()
        .find(|p| p.user_id == Some(viewer));
    let (winner_names, winning_hand) = poker_history::summarize_hand_outcome(&projected);
    let total_pot = row.try_get::<i64, _>("total_pot").unwrap_or(0) as u64;
    let went_to_showdown = row.try_get::<bool, _>("went_to_showdown").unwrap_or(false);
    let has_rabbit_hunt = row.try_get::<bool, _>("has_rabbit_hunt").unwrap_or(false);
    let bookmarked = match forced_bookmarked {
        Some(v) => v,
        None => row.try_get::<bool, _>("bookmarked").unwrap_or(false),
    };

    Ok(HandSummary {
        hand_id: HandId(row_hand_id),
        hand_number: record.hand_id.0,
        timestamp_ms: record.timestamp_ms,
        table_id: record.table_id,
        club_id: record.club_id,
        variant: record.variant,
        small_blind: record.small_blind,
        big_blind: record.big_blind,
        total_pot,
        is_double_board: record.is_double_board,
        is_run_it_twice: record.is_run_it_twice,
        went_to_showdown,
        has_rabbit_hunt,
        viewer_net_delta: participant.map(|p| p.net_delta),
        viewer_hole_cards: participant
            .map(|p| p.hole_cards.clone())
            .unwrap_or_default(),
        winner_names,
        winning_hand,
        board_a: projected.board_a.clone(),
        bookmarked,
    })
}

impl HistoryQueryPort for PgHistoryRepo {
    fn list_session_hands(
        &self,
        table_id: TableId,
        viewer: UserId,
        cursor: Option<u64>,
    ) -> BoxFuture<'_, Result<Vec<HandSummary>, HistoryError>> {
        Box::pin(async move {
            let cursor_val = cursor.unwrap_or(i64::MAX as u64).min(i64::MAX as u64) as i64;
            let rows = sqlx::query(
                "SELECT h.hand_id, h.record_json, h.total_pot, h.went_to_showdown, h.has_rabbit_hunt,
                        EXISTS(SELECT 1 FROM hand_bookmarks b WHERE b.user_id = $3 AND b.hand_id = h.hand_id) AS bookmarked
                 FROM hand_records h
                 WHERE h.table_id = $1 AND h.hand_id < $2
                 ORDER BY h.hand_id DESC
                 LIMIT 50",
            )
            .bind(table_id.0 as i64)
            .bind(cursor_val)
            .bind(viewer.0 as i64)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| map_history_db_err("list_session_hands", e))?;

            let mut out = Vec::with_capacity(rows.len());
            for row in &rows {
                out.push(decode_hand_summary_row(
                    row,
                    viewer,
                    None,
                    "list_session_hands",
                )?);
            }
            Ok(out)
        })
    }

    fn get_hand_replay(
        &self,
        hand_id: HandId,
        viewer: UserId,
    ) -> BoxFuture<'_, Result<RedactedHandReplay, HistoryError>> {
        Box::pin(async move {
            let row = sqlx::query("SELECT record_json FROM hand_records WHERE hand_id = $1")
                .bind(hand_id.0 as i64)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| map_history_db_err("get_hand_replay", e))?
                .ok_or(HistoryError::NotFound)?;

            let val: serde_json::Value = row
                .try_get("record_json")
                .map_err(|e| map_history_db_err("get_hand_replay record_json", e))?;
            let dto: CompletedHandDto = serde_json::from_value(val)
                .map_err(|e| map_history_storage_err("get_hand_replay decode dto", e))?;
            let mut record = dto.into_record();
            let table_hand_number = record.hand_id.0;
            record.hand_id = hand_id;
            Ok(poker_history::project_hand_with_number(
                &record,
                Some(viewer),
                table_hand_number,
            ))
        })
    }

    fn create_share_link(
        &self,
        hand_id: HandId,
        sharer: UserId,
        opts: ShareOptions,
    ) -> BoxFuture<'_, Result<ShareSlug, HistoryError>> {
        Box::pin(async move {
            let row = sqlx::query("SELECT record_json FROM hand_records WHERE hand_id = $1")
                .bind(hand_id.0 as i64)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| map_history_db_err("create_share_link load hand", e))?
                .ok_or(HistoryError::NotFound)?;

            let val: serde_json::Value = row
                .try_get("record_json")
                .map_err(|e| map_history_db_err("create_share_link record_json", e))?;
            let dto: CompletedHandDto = serde_json::from_value(val)
                .map_err(|e| map_history_storage_err("create_share_link decode dto", e))?;
            let mut record = dto.into_record();
            let table_hand_number = record.hand_id.0;
            record.hand_id = hand_id;

            if !record.participants.iter().any(|p| p.player_id == sharer) {
                return Err(HistoryError::NotParticipant);
            }

            let viewer = if opts.show_sharer_hole_cards {
                Some(sharer)
            } else {
                None
            };
            let mut projected =
                poker_history::project_hand_with_number(&record, viewer, table_hand_number);
            if opts.anonymize_names {
                projected = anonymize_replay(projected, sharer);
            }
            // Defense-in-depth: never persist raw deck seeds or unrevealed runout cards inside
            // public share link snapshots.
            projected.seed_proof = None;
            let board_b_complete = !projected.is_double_board && !projected.is_run_it_twice
                || projected.board_b.as_ref().is_some_and(|b| b.len() >= 5);
            let runout_revealed = (projected.board_a.len() >= 5 && board_b_complete)
                || !projected.rabbit_hunt_cards.is_empty();
            if !runout_revealed {
                projected.fairness_salt = None;
                projected.fairness_runout.clear();
            }

            let replay_val = serde_json::to_value(RedactedReplayDto::from(&projected))
                .map_err(|e| map_history_storage_err("create_share_link serialize replay", e))?;
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as i64)
                .unwrap_or(0);

            // Slugs are bearer capabilities for a public, unauthenticated endpoint, so they must
            // be unguessable: draw them from the OS CSPRNG (never derive them from hand/user ids).
            let mut inserted_slug: Option<String> = None;
            for _ in 0..5 {
                let candidate = generate_share_code()?;
                let res = sqlx::query(
                    "INSERT INTO hand_share_links (slug, hand_id, sharer_user_id, replay_json, created_at_ms)
                     VALUES ($1, $2, $3, $4, $5)
                     ON CONFLICT (slug) DO NOTHING",
                )
                .bind(&candidate)
                .bind(hand_id.0 as i64)
                .bind(sharer.0 as i64)
                .bind(replay_val.clone())
                .bind(now_ms)
                .execute(&self.pool)
                .await
                .map_err(|e| map_history_db_err("create_share_link insert", e))?;
                if res.rows_affected() == 1 {
                    inserted_slug = Some(candidate);
                    break;
                }
            }
            let slug = inserted_slug.ok_or_else(|| {
                map_history_storage_err("create_share_link", "failed to allocate unique share slug")
            })?;

            Ok(ShareSlug(slug))
        })
    }

    fn get_public_share_replay(
        &self,
        slug: &str,
    ) -> BoxFuture<'_, Result<RedactedHandReplay, HistoryError>> {
        let slug_owned = slug.to_owned();
        Box::pin(async move {
            let trimmed = slug_owned.trim().trim_end_matches('/');
            let code = trimmed.rsplit_once("/h/").map_or(trimmed, |(_, t)| t);
            if code.len() != 8 || !code.bytes().all(|b| b.is_ascii_alphanumeric()) {
                return Err(HistoryError::InvalidShareSlug);
            }
            let row = sqlx::query(
                "SELECT l.replay_json, h.record_json
                 FROM hand_share_links l
                 LEFT JOIN hand_records h ON h.hand_id = l.hand_id
                 WHERE l.slug = $1",
            )
            .bind(code)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| map_history_db_err("get_public_share_replay", e))?
            .ok_or(HistoryError::NotFound)?;

            let val: serde_json::Value = row
                .try_get("replay_json")
                .map_err(|e| map_history_db_err("get_public_share_replay replay_json", e))?;
            let dto: RedactedReplayDto = serde_json::from_value(val)
                .map_err(|e| map_history_storage_err("get_public_share_replay decode dto", e))?;
            let mut replay = dto.into_replay();
            // Backfill timeline for legacy share links persisted before `RedactedReplayDto`
            // serialized `timeline`.
            if replay.timeline.is_empty() {
                if let Ok(Some(record_val)) =
                    row.try_get::<Option<serde_json::Value>, _>("record_json")
                {
                    if let Ok(record_dto) = serde_json::from_value::<CompletedHandDto>(record_val) {
                        replay.timeline = record_dto.into_record().timeline;
                    }
                }
            }
            Ok(replay)
        })
    }

    fn bookmark_hand(
        &self,
        hand_id: HandId,
        user_id: UserId,
    ) -> BoxFuture<'_, Result<(), HistoryError>> {
        Box::pin(async move {
            let mut tx = self
                .pool
                .begin()
                .await
                .map_err(|e| map_history_db_err("bookmark_hand begin", e))?;
            // Per-user transaction advisory lock prevents concurrent requests bypassing the 50-bookmark cap.
            let lock_key = (user_id.0 & 0x7FFF_FFFF) as i32;
            sqlx::query("SELECT pg_advisory_xact_lock(1112231243, $1)")
                .bind(lock_key)
                .execute(&mut *tx)
                .await
                .map_err(|e| map_history_db_err("bookmark_hand advisory lock", e))?;

            let hand_exists: bool =
                sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM hand_records WHERE hand_id = $1)")
                    .bind(hand_id.0 as i64)
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(|e| map_history_db_err("bookmark_hand hand exists", e))?;
            if !hand_exists {
                return Err(HistoryError::NotFound);
            }

            let already_bookmarked: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM hand_bookmarks WHERE user_id = $1 AND hand_id = $2)",
            )
            .bind(user_id.0 as i64)
            .bind(hand_id.0 as i64)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| map_history_db_err("bookmark_hand already exists", e))?;
            if already_bookmarked {
                tx.commit()
                    .await
                    .map_err(|e| map_history_db_err("bookmark_hand commit noop", e))?;
                return Ok(());
            }

            let current_count: i64 = sqlx::query_scalar(
                "SELECT COUNT(*)::BIGINT FROM hand_bookmarks WHERE user_id = $1",
            )
            .bind(user_id.0 as i64)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| map_history_db_err("bookmark_hand count", e))?;
            if current_count >= MAX_BOOKMARKS_PER_USER as i64 {
                return Err(HistoryError::BookmarkLimitReached {
                    limit: MAX_BOOKMARKS_PER_USER,
                });
            }

            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as i64)
                .unwrap_or(0);
            sqlx::query(
                "INSERT INTO hand_bookmarks (user_id, hand_id, created_at_ms)
                 VALUES ($1, $2, $3)
                 ON CONFLICT (user_id, hand_id) DO NOTHING",
            )
            .bind(user_id.0 as i64)
            .bind(hand_id.0 as i64)
            .bind(now_ms)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_history_db_err("bookmark_hand insert", e))?;

            tx.commit()
                .await
                .map_err(|e| map_history_db_err("bookmark_hand commit", e))?;
            Ok(())
        })
    }

    fn unbookmark_hand(
        &self,
        hand_id: HandId,
        user_id: UserId,
    ) -> BoxFuture<'_, Result<(), HistoryError>> {
        Box::pin(async move {
            sqlx::query("DELETE FROM hand_bookmarks WHERE user_id = $1 AND hand_id = $2")
                .bind(user_id.0 as i64)
                .bind(hand_id.0 as i64)
                .execute(&self.pool)
                .await
                .map_err(|e| map_history_db_err("unbookmark_hand", e))?;
            Ok(())
        })
    }

    fn list_bookmarked_hands(
        &self,
        viewer: UserId,
    ) -> BoxFuture<'_, Result<Vec<HandSummary>, HistoryError>> {
        Box::pin(async move {
            let rows = sqlx::query(
                "SELECT h.hand_id, h.record_json, h.total_pot, h.went_to_showdown, h.has_rabbit_hunt
                 FROM hand_bookmarks b
                 JOIN hand_records h ON h.hand_id = b.hand_id
                 WHERE b.user_id = $1
                 ORDER BY b.created_at_ms DESC, b.hand_id DESC
                 LIMIT 50",
            )
            .bind(viewer.0 as i64)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| map_history_db_err("list_bookmarked_hands", e))?;

            let mut out = Vec::with_capacity(rows.len());
            for row in &rows {
                out.push(decode_hand_summary_row(
                    row,
                    viewer,
                    Some(true),
                    "list_bookmarked_hands",
                )?);
            }
            Ok(out)
        })
    }

    fn is_hand_bookmarked(
        &self,
        hand_id: HandId,
        user_id: UserId,
    ) -> BoxFuture<'_, Result<bool, HistoryError>> {
        Box::pin(async move {
            let exists: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM hand_bookmarks WHERE user_id = $1 AND hand_id = $2)",
            )
            .bind(user_id.0 as i64)
            .bind(hand_id.0 as i64)
            .fetch_one(&self.pool)
            .await
            .map_err(|e| map_history_db_err("is_hand_bookmarked", e))?;
            Ok(exists)
        })
    }

    fn flush_pending(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            loop {
                let notified = self.drained_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if self.pending.load(Ordering::SeqCst) == 0 {
                    return;
                }
                notified.await;
            }
        })
    }
}

/// Generate an unguessable 8-character share slug (40 bits) from the OS CSPRNG.
fn generate_share_code() -> Result<String, HistoryError> {
    use std::io::Read;
    // 32 symbols, so `byte & 31` maps uniformly (no modulo bias).
    const ALPHABET: &[u8; 32] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
    let mut buf = [0u8; 8];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut buf))
        .map_err(|e| map_history_storage_err("generate_share_code /dev/urandom", e))?;
    Ok(buf
        .iter()
        .map(|b| char::from(ALPHABET[usize::from(*b & 31)]))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::generate_share_code;

    #[test]
    fn share_codes_are_random_well_formed_and_not_derived_from_inputs() {
        let mut seen = std::collections::HashSet::new();
        for _ in 0..2_000 {
            let code = generate_share_code().expect("os rng available");
            assert_eq!(code.len(), 8);
            assert!(code
                .bytes()
                .all(|b| b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ".contains(&b)));
            seen.insert(code);
        }
        // 40 bits of entropy: 2_000 draws colliding is ~2e-6, so any dup means weak randomness.
        assert_eq!(seen.len(), 2_000);
    }
}
