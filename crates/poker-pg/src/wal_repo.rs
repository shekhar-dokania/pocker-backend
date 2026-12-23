//! PostgreSQL-backed implementation of [`poker_wal::WalStore`] for durable
//! mid-hand crash and restart recovery without requiring a separate NATS cluster.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use poker_core::TableId;
use poker_wal::{
    decode_wal_frames, encode_wal_frame, open_wal_frame, plaintext_fallback_allowed, scrub_entry,
    seal_wal_frame, BoxFuture, RecoveryBundle, WalCipher, WalEntry, WalError, WalSnapshotRecord,
    WalStore,
};
use sqlx::{PgPool, Row};

/// Durable PostgreSQL [`WalStore`] storing framed WAL entries and snapshots.
#[derive(Clone)]
pub struct PgWalStore {
    pool: PgPool,
    cipher: Option<Arc<dyn WalCipher>>,
}

impl PgWalStore {
    /// Construct a new [`PgWalStore`] backed by `pool`.
    pub fn new(pool: PgPool) -> Self {
        Self { pool, cipher: None }
    }

    /// Attach an optional [`WalCipher`] to seal/authenticate all `wal_entries` frames (SEC-09).
    pub fn with_cipher_opt(mut self, cipher: Option<Arc<dyn WalCipher>>) -> Self {
        self.cipher = cipher;
        self
    }
}

fn current_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

impl WalStore for PgWalStore {
    fn append(&self, entry: WalEntry) -> BoxFuture<'_, Result<u64, WalError>> {
        Box::pin(async move {
            let tid = entry.table_id.0 as i64;
            let seq = entry.wal_seq as i64;
            let ts = entry.timestamp_ms as i64;
            let raw_frame = encode_wal_frame(&entry);
            let frame = match &self.cipher {
                Some(c) => seal_wal_frame(entry.table_id, entry.wal_seq, &raw_frame, c.as_ref())?,
                None => raw_frame,
            };

            let row = sqlx::query(
                "WITH last AS (
                     SELECT COALESCE(MAX(wal_seq), 0) AS max_seq
                     FROM wal_entries
                     WHERE table_id = $1
                 ),
                 ins AS (
                     INSERT INTO wal_entries (table_id, wal_seq, timestamp_ms, frame_bytes)
                     SELECT $1, $2, $3, $4
                     FROM last
                     WHERE $2 = last.max_seq + 1
                     RETURNING wal_seq
                 )
                 SELECT
                     (SELECT max_seq FROM last) AS max_seq,
                     (SELECT wal_seq FROM ins) AS inserted_seq",
            )
            .bind(tid)
            .bind(seq)
            .bind(ts)
            .bind(frame)
            .fetch_one(&self.pool)
            .await
            .map_err(|e| WalError::CorruptedPayload(format!("pg wal append: {e}")))?;

            let inserted: Option<i64> = row.try_get("inserted_seq").unwrap_or(None);
            if inserted.is_some() {
                Ok(entry.wal_seq)
            } else {
                let max_seq: i64 = row.try_get("max_seq").unwrap_or(0);
                Err(WalError::NonContiguousSeq {
                    expected: (max_seq.max(0) as u64).saturating_add(1),
                    actual: entry.wal_seq,
                })
            }
        })
    }

    fn save_snapshot(
        &self,
        table_id: TableId,
        wal_seq: u64,
        snapshot: &[u8],
    ) -> BoxFuture<'_, Result<(), WalError>> {
        let data = snapshot.to_vec();
        Box::pin(async move {
            sqlx::query(
                "WITH upserted AS (
                     INSERT INTO wal_snapshots (table_id, wal_seq, snapshot_bytes, saved_at_ms)
                     VALUES ($1, $2, $3, $4)
                     ON CONFLICT (table_id) DO UPDATE
                     SET wal_seq = EXCLUDED.wal_seq,
                         snapshot_bytes = EXCLUDED.snapshot_bytes,
                         saved_at_ms = EXCLUDED.saved_at_ms
                     RETURNING table_id, wal_seq
                 )
                 DELETE FROM wal_entries
                 WHERE table_id = (SELECT table_id FROM upserted)
                   AND wal_seq < (SELECT wal_seq FROM upserted)",
            )
            .bind(table_id.0 as i64)
            .bind(wal_seq as i64)
            .bind(data)
            .bind(current_epoch_ms())
            .execute(&self.pool)
            .await
            .map_err(|e| WalError::CorruptedPayload(format!("pg wal save_snapshot: {e}")))?;
            Ok(())
        })
    }

    fn load_recovery_stream(
        &self,
        table_id: TableId,
    ) -> BoxFuture<'_, Result<RecoveryBundle, WalError>> {
        Box::pin(async move {
            let tid = table_id.0 as i64;
            let snap_row = sqlx::query(
                "SELECT wal_seq, snapshot_bytes, saved_at_ms FROM wal_snapshots WHERE table_id = $1",
            )
            .bind(tid)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| WalError::CorruptedPayload(format!("pg wal load snapshot: {e}")))?;

            let snapshot = match snap_row {
                Some(row) => {
                    let wal_seq: i64 = row
                        .try_get("wal_seq")
                        .map_err(|e| WalError::CorruptedPayload(format!("pg wal snap seq: {e}")))?;
                    let data: Vec<u8> = row.try_get("snapshot_bytes").map_err(|e| {
                        WalError::CorruptedPayload(format!("pg wal snap bytes: {e}"))
                    })?;
                    let saved_at_ms: i64 = row.try_get("saved_at_ms").unwrap_or(0);
                    Some(WalSnapshotRecord {
                        table_id,
                        wal_seq: wal_seq as u64,
                        timestamp_ms: saved_at_ms.max(0) as u64,
                        data,
                    })
                }
                None => None,
            };

            let after_seq = snapshot.as_ref().map_or(0i64, |s| s.wal_seq as i64);
            let entry_rows = sqlx::query(
                "SELECT wal_seq, frame_bytes FROM wal_entries
                 WHERE table_id = $1 AND wal_seq > $2
                 ORDER BY wal_seq ASC",
            )
            .bind(tid)
            .bind(after_seq)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| WalError::CorruptedPayload(format!("pg wal load entries: {e}")))?;

            let mut entries = Vec::with_capacity(entry_rows.len());
            for row in entry_rows {
                let row_seq: i64 = row
                    .try_get("wal_seq")
                    .map_err(|e| WalError::CorruptedPayload(format!("pg wal entry seq: {e}")))?;
                let stored: Vec<u8> = row
                    .try_get("frame_bytes")
                    .map_err(|e| WalError::CorruptedPayload(format!("pg wal entry bytes: {e}")))?;
                let frame = match &self.cipher {
                    Some(c) => open_wal_frame(
                        table_id,
                        row_seq.max(0) as u64,
                        &stored,
                        c.as_ref(),
                        plaintext_fallback_allowed(),
                    )?,
                    None => stored,
                };
                let mut decoded = decode_wal_frames(&frame, true)?;
                entries.append(&mut decoded);
            }

            if snapshot.is_none() && entries.is_empty() {
                return Err(WalError::TableNotFound(table_id));
            }

            let last_ts: i64 = sqlx::query_scalar(
                "SELECT COALESCE(MAX(timestamp_ms), 0) FROM wal_entries WHERE table_id = $1",
            )
            .bind(tid)
            .fetch_one(&self.pool)
            .await
            .map_err(|e| WalError::CorruptedPayload(format!("pg wal last ts: {e}")))?;

            let snap_ts = snapshot.as_ref().map_or(0, |s| s.timestamp_ms);
            Ok(RecoveryBundle {
                table_id,
                snapshot,
                entries,
                last_wal_timestamp_ms: (last_ts.max(0) as u64).max(snap_ts),
            })
        })
    }

    fn scrub_expired_entries(
        &self,
        table_id: TableId,
        up_to_seq: u64,
    ) -> BoxFuture<'_, Result<usize, WalError>> {
        Box::pin(async move {
            let tid = table_id.0 as i64;
            let rows = sqlx::query(
                "SELECT wal_seq, frame_bytes FROM wal_entries
                 WHERE table_id = $1 AND wal_seq <= $2
                 ORDER BY wal_seq ASC",
            )
            .bind(tid)
            .bind(up_to_seq as i64)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| WalError::CorruptedPayload(format!("pg wal scrub select: {e}")))?;

            let mut scrubbed_count = 0usize;
            for row in rows {
                let wal_seq: i64 = row
                    .try_get("wal_seq")
                    .map_err(|e| WalError::CorruptedPayload(format!("pg wal scrub seq: {e}")))?;
                let stored: Vec<u8> = row
                    .try_get("frame_bytes")
                    .map_err(|e| WalError::CorruptedPayload(format!("pg wal scrub bytes: {e}")))?;
                let frame = match &self.cipher {
                    Some(c) => match open_wal_frame(
                        table_id,
                        wal_seq.max(0) as u64,
                        &stored,
                        c.as_ref(),
                        plaintext_fallback_allowed(),
                    ) {
                        Ok(f) => f,
                        Err(_) => continue,
                    },
                    None => stored,
                };
                if let Ok(mut decoded) = decode_wal_frames(&frame, true) {
                    if let Some(entry) = decoded.first_mut() {
                        if scrub_entry(entry) {
                            let plain_frame = encode_wal_frame(entry);
                            let new_frame = match &self.cipher {
                                Some(c) => seal_wal_frame(
                                    table_id,
                                    wal_seq.max(0) as u64,
                                    &plain_frame,
                                    c.as_ref(),
                                )?,
                                None => plain_frame,
                            };
                            sqlx::query(
                                "UPDATE wal_entries SET frame_bytes = $3
                                 WHERE table_id = $1 AND wal_seq = $2",
                            )
                            .bind(tid)
                            .bind(wal_seq)
                            .bind(new_frame)
                            .execute(&self.pool)
                            .await
                            .map_err(|e| {
                                WalError::CorruptedPayload(format!("pg wal scrub update: {e}"))
                            })?;
                            scrubbed_count += 1;
                        }
                    }
                }
            }
            Ok(scrubbed_count)
        })
    }
}
