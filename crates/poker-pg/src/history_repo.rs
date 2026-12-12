//! PostgreSQL implementation of [`poker_history::HistorySink`] and [`poker_history::HistoryQueryPort`].

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use poker_core::{CompletedHandRecord, HandId, TableId, TimelineEventKind, UserId, Variant};
use poker_history::{
    anonymize_replay, project_hand, BoxFuture, HandSummary, HistoryError, HistoryQueryPort,
    HistorySink, RedactedHandReplay, RetentionPolicy, ShareOptions, ShareSlug,
};
use sqlx::{PgPool, Row};
use tokio::sync::{mpsc, Notify};

use crate::codec::{CompletedHandDto, RedactedReplayDto};

/// PostgreSQL-backed asynchronous hand history store with off-path batch writer
/// and rolling 30-day / 500-hand eviction preserving starred bookmarks.
pub struct PgHistoryRepo {
    pool: PgPool,
    tx: mpsc::UnboundedSender<CompletedHandRecord>,
    retention: RetentionPolicy,
    pending: Arc<AtomicUsize>,
    drained_notify: Arc<Notify>,
}

impl PgHistoryRepo {
    /// Construct [`PgHistoryRepo`] and spawn its background Tokio ingestion worker.
    pub fn new(pool: PgPool, retention: RetentionPolicy) -> Self {
        let (tx, mut rx) = mpsc::unbounded_channel::<CompletedHandRecord>();
        let writer_pool = pool.clone();
        let pending = Arc::new(AtomicUsize::new(0));
        let drained_notify = Arc::new(Notify::new());
        let pending_worker = Arc::clone(&pending);
        let notify_worker = Arc::clone(&drained_notify);

        tokio::spawn(async move {
            while let Some(record) = rx.recv().await {
                let _ = Self::persist_hand(&writer_pool, &record).await;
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
        let dto = CompletedHandDto::from(record);
        let record_val = serde_json::to_value(&dto).map_err(|_| HistoryError::NotFound)?;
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

        let mut tx = pool.begin().await.map_err(|_| HistoryError::NotFound)?;

        let storage_hand_id: i64 =
            sqlx::query_scalar("SELECT nextval('hand_records_global_id_seq')")
                .fetch_one(&mut *tx)
                .await
                .map_err(|_| HistoryError::NotFound)?;

        let inserted = sqlx::query(
            "INSERT INTO hand_records
             (hand_id, table_id, table_hand_number, club_id, timestamp_ms, variant, small_blind, big_blind, total_pot,
              is_double_board, is_run_it_twice, went_to_showdown, has_rabbit_hunt, record_json, created_at_ms)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
             ON CONFLICT (table_id, table_hand_number) DO UPDATE
             SET has_rabbit_hunt = EXCLUDED.has_rabbit_hunt,
                 record_json = EXCLUDED.record_json
             RETURNING hand_id",
        )
        .bind(storage_hand_id)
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
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| HistoryError::NotFound)?;

        if let Some(row) = inserted {
            let persisted_hand_id: i64 = row.try_get("hand_id").map_err(|_| HistoryError::NotFound)?;
            for p in &record.participants {
                sqlx::query(
                    "INSERT INTO hand_participants (hand_id, user_id, seat, net_delta)
                     VALUES ($1, $2, $3, $4)
                     ON CONFLICT (hand_id, user_id) DO NOTHING",
                )
                .bind(persisted_hand_id)
                .bind(p.player_id.0 as i64)
                .bind(i16::from(p.seat))
                .bind(p.net_delta)
                .execute(&mut *tx)
                .await
                .map_err(|_| HistoryError::NotFound)?;
            }
        }

        tx.commit().await.map_err(|_| HistoryError::NotFound)?;
        Ok(())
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
        .map_err(|_| HistoryError::NotFound)?;

        Ok(res.rows_affected())
    }
}

impl HistorySink for PgHistoryRepo {
    fn enqueue_hand_record(&self, record: CompletedHandRecord) {
        self.pending.fetch_add(1, Ordering::SeqCst);
        if self.tx.send(record).is_err() {
            self.pending.fetch_sub(1, Ordering::SeqCst);
            self.drained_notify.notify_waiters();
        }
    }
}

impl HistoryQueryPort for PgHistoryRepo {
    fn list_session_hands(
        &self,
        table_id: TableId,
        viewer: UserId,
        cursor: Option<u64>,
    ) -> BoxFuture<'_, Result<Vec<HandSummary>, HistoryError>> {
        Box::pin(async move {
            let cursor_val = cursor
                .unwrap_or(i64::MAX as u64)
                .min(i64::MAX as u64) as i64;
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
            .map_err(|_| HistoryError::NotFound)?;

            let mut out = Vec::with_capacity(rows.len());
            for row in rows {
                let row_hand_id = row
                    .try_get::<i64, _>("hand_id")
                    .map_err(|_| HistoryError::NotFound)? as u64;
                let val: serde_json::Value = row
                    .try_get("record_json")
                    .map_err(|_| HistoryError::NotFound)?;
                let dto: CompletedHandDto =
                    serde_json::from_value(val).map_err(|_| HistoryError::NotFound)?;
                let record = dto.into_record();
                let projected = project_hand(&record, Some(viewer));
                let participant = projected
                    .participants
                    .iter()
                    .find(|p| p.user_id == Some(viewer));
                let total_pot = row.try_get::<i64, _>("total_pot").unwrap_or(0) as u64;
                let went_to_showdown = row.try_get::<bool, _>("went_to_showdown").unwrap_or(false);
                let has_rabbit_hunt = row.try_get::<bool, _>("has_rabbit_hunt").unwrap_or(false);
                let bookmarked = row.try_get::<bool, _>("bookmarked").unwrap_or(false);

                out.push(HandSummary {
                    hand_id: HandId(row_hand_id),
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
                    bookmarked,
                });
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
                .map_err(|_| HistoryError::NotFound)?
                .ok_or(HistoryError::NotFound)?;

            let val: serde_json::Value = row
                .try_get("record_json")
                .map_err(|_| HistoryError::NotFound)?;
            let dto: CompletedHandDto =
                serde_json::from_value(val).map_err(|_| HistoryError::NotFound)?;
            let mut record = dto.into_record();
            record.hand_id = hand_id;
            Ok(project_hand(&record, Some(viewer)))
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
                .map_err(|_| HistoryError::NotFound)?
                .ok_or(HistoryError::NotFound)?;

            let val: serde_json::Value = row
                .try_get("record_json")
                .map_err(|_| HistoryError::NotFound)?;
            let dto: CompletedHandDto =
                serde_json::from_value(val).map_err(|_| HistoryError::NotFound)?;
            let mut record = dto.into_record();
            record.hand_id = hand_id;

            if !record.participants.iter().any(|p| p.player_id == sharer) {
                return Err(HistoryError::NotParticipant);
            }

            let viewer = if opts.show_sharer_hole_cards {
                Some(sharer)
            } else {
                None
            };
            let mut projected = project_hand(&record, viewer);
            if opts.anonymize_names {
                projected = anonymize_replay(projected, sharer);
            }

            let slug = generate_share_code(hand_id.0, sharer.0);
            let replay_val = serde_json::to_value(RedactedReplayDto::from(&projected))
                .map_err(|_| HistoryError::NotFound)?;
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as i64)
                .unwrap_or(0);

            sqlx::query(
                "INSERT INTO hand_share_links (slug, hand_id, sharer_user_id, replay_json, created_at_ms)
                 VALUES ($1, $2, $3, $4, $5)
                 ON CONFLICT (slug) DO NOTHING",
            )
            .bind(&slug)
            .bind(hand_id.0 as i64)
            .bind(sharer.0 as i64)
            .bind(replay_val)
            .bind(now_ms)
            .execute(&self.pool)
            .await
            .map_err(|_| HistoryError::NotFound)?;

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
            let row = sqlx::query("SELECT replay_json FROM hand_share_links WHERE slug = $1")
                .bind(code)
                .fetch_optional(&self.pool)
                .await
                .map_err(|_| HistoryError::NotFound)?
                .ok_or(HistoryError::NotFound)?;

            let val: serde_json::Value = row
                .try_get("replay_json")
                .map_err(|_| HistoryError::NotFound)?;
            let dto: RedactedReplayDto =
                serde_json::from_value(val).map_err(|_| HistoryError::NotFound)?;
            Ok(dto.into_replay())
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

fn generate_share_code(hand_id: u64, sharer_id: u64) -> String {
    const ALPHABET: &[u8; 32] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
    let mut mixed = hand_id.wrapping_mul(0x9E37_79B9_7F4A_7C15)
        ^ sharer_id.wrapping_mul(0xBF58_476D_1CE4_E5B9)
        ^ 0x94D0_49BB_1331_11EB;
    let mut code = String::with_capacity(8);
    for _ in 0..8 {
        let idx = (mixed & 31) as usize;
        code.push(char::from(ALPHABET[idx]));
        mixed = (mixed >> 5) ^ (hand_id.wrapping_add(0x517C_C1B7_2722_0A95));
    }
    code
}
