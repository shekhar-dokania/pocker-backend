//! `WalStore` trait, `InMemoryWalStore`, and `FaultInjectingWalStore` implementations.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use poker_core::TableId;

use crate::codec::{decode_wal_frames, encode_wal_frame};
use crate::crypto::scrub_entry;
use crate::types::{BoxFuture, RecoveryBundle, WalEntry, WalError, WalSnapshotRecord};

/// Asynchronous persistence boundary for regional append-only WAL and snapshots.
pub trait WalStore: Send + Sync {
    /// Commits a [`WalEntry`] sequentially for `entry.table_id`, returning its `wal_seq`.
    fn append(&self, entry: WalEntry) -> BoxFuture<'_, Result<u64, WalError>>;

    /// Persists a periodic compressed (and optionally encrypted) `TableState` snapshot at `wal_seq`.
    fn save_snapshot(
        &self,
        table_id: TableId,
        wal_seq: u64,
        snapshot: &[u8],
    ) -> BoxFuture<'_, Result<(), WalError>>;

    /// Loads the latest snapshot plus all WAL entries strictly after `snapshot.wal_seq`.
    fn load_recovery_stream(
        &self,
        table_id: TableId,
    ) -> BoxFuture<'_, Result<RecoveryBundle, WalError>>;

    /// Scrubs sensitive seed/card payloads from entries with `wal_seq <= up_to_seq`
    /// after a durable snapshot supersedes them, returning the count of scrubbed entries.
    fn scrub_expired_entries(
        &self,
        table_id: TableId,
        up_to_seq: u64,
    ) -> BoxFuture<'_, Result<usize, WalError>>;
}

#[derive(Default, Clone)]
struct TableWalBucket {
    raw_frames: Vec<u8>,
    last_seq: u64,
    last_timestamp_ms: u64,
    snapshot: Option<WalSnapshotRecord>,
}

/// Thread-safe, framed in-memory [`WalStore`] supporting CRC32 validation,
/// partial-tail truncation during crash recovery, and confidentiality scrubbing.
#[derive(Clone, Default)]
pub struct InMemoryWalStore {
    inner: Arc<Mutex<HashMap<TableId, TableWalBucket>>>,
}

impl InMemoryWalStore {
    /// Creates an empty [`InMemoryWalStore`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Simulates a partial tail write by appending an incomplete slice of `entry`'s encoded frame
    /// without advancing `last_seq`.
    pub fn write_partial_tail(&self, entry: &WalEntry, keep_bytes: usize) -> Result<(), WalError> {
        let mut guard = self.inner.lock().expect("wal mutex poisoned");
        let bucket = guard.entry(entry.table_id).or_default();
        let frame = encode_wal_frame(entry);
        let len = keep_bytes.min(frame.len().saturating_sub(1)).max(1);
        bucket.raw_frames.extend_from_slice(&frame[..len]);
        Ok(())
    }

    /// Returns the raw framed bytes stored for `table_id` (for inspection in tests).
    pub fn raw_bytes(&self, table_id: TableId) -> Option<Vec<u8>> {
        let guard = self.inner.lock().expect("wal mutex poisoned");
        guard.get(&table_id).map(|b| b.raw_frames.clone())
    }

    /// Returns all currently stored entries (including scrubbed markers) for `table_id`.
    pub fn all_entries(&self, table_id: TableId) -> Result<Vec<WalEntry>, WalError> {
        let guard = self.inner.lock().expect("wal mutex poisoned");
        let bucket = guard.get(&table_id).ok_or(WalError::TableNotFound(table_id))?;
        decode_wal_frames(&bucket.raw_frames, true)
    }
}

impl WalStore for InMemoryWalStore {
    fn append(&self, entry: WalEntry) -> BoxFuture<'_, Result<u64, WalError>> {
        Box::pin(async move {
            let mut guard = self.inner.lock().expect("wal mutex poisoned");
            let bucket = guard.entry(entry.table_id).or_default();
            let expected = bucket.last_seq + 1;
            if entry.wal_seq != expected {
                return Err(WalError::NonContiguousSeq {
                    expected,
                    actual: entry.wal_seq,
                });
            }
            // If an earlier crash left an uncommitted partial tail, truncate back to the last valid frame.
            if !bucket.raw_frames.is_empty() {
                let valid = decode_wal_frames(&bucket.raw_frames, true)?;
                if valid.len() as u64 == bucket.last_seq {
                    let mut clean = Vec::new();
                    for e in &valid {
                        clean.extend_from_slice(&encode_wal_frame(e));
                    }
                    bucket.raw_frames = clean;
                }
            }

            let frame = encode_wal_frame(&entry);
            bucket.raw_frames.extend_from_slice(&frame);
            bucket.last_seq = entry.wal_seq;
            bucket.last_timestamp_ms = bucket.last_timestamp_ms.max(entry.timestamp_ms);
            Ok(entry.wal_seq)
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
            let mut guard = self.inner.lock().expect("wal mutex poisoned");
            let bucket = guard.entry(table_id).or_default();
            let ts = bucket.last_timestamp_ms;
            bucket.snapshot = Some(WalSnapshotRecord {
                table_id,
                wal_seq,
                timestamp_ms: ts,
                data,
            });
            Ok(())
        })
    }

    fn load_recovery_stream(
        &self,
        table_id: TableId,
    ) -> BoxFuture<'_, Result<RecoveryBundle, WalError>> {
        Box::pin(async move {
            let guard = self.inner.lock().expect("wal mutex poisoned");
            let bucket = guard.get(&table_id).ok_or(WalError::TableNotFound(table_id))?;

            let all = decode_wal_frames(&bucket.raw_frames, true)?;
            let snapshot = bucket.snapshot.clone();
            let snap_seq = snapshot.as_ref().map_or(0, |s| s.wal_seq);
            let snap_ts = snapshot.as_ref().map_or(0, |s| s.timestamp_ms);

            let entries: Vec<WalEntry> = all
                .into_iter()
                .filter(|e| e.wal_seq > snap_seq)
                .collect();

            let mut last_ts = snap_ts;
            for e in &entries {
                last_ts = last_ts.max(e.timestamp_ms);
            }
            if last_ts == 0 {
                last_ts = bucket.last_timestamp_ms;
            }

            Ok(RecoveryBundle {
                table_id,
                snapshot,
                entries,
                last_wal_timestamp_ms: last_ts,
            })
        })
    }

    fn scrub_expired_entries(
        &self,
        table_id: TableId,
        up_to_seq: u64,
    ) -> BoxFuture<'_, Result<usize, WalError>> {
        Box::pin(async move {
            let mut guard = self.inner.lock().expect("wal mutex poisoned");
            let bucket = guard.get_mut(&table_id).ok_or(WalError::TableNotFound(table_id))?;
            let mut entries = decode_wal_frames(&bucket.raw_frames, true)?;
            let mut scrubbed = 0usize;
            for entry in &mut entries {
                if entry.wal_seq <= up_to_seq && scrub_entry(entry) {
                    scrubbed += 1;
                }
            }
            let mut rebuilt = Vec::new();
            for entry in &entries {
                rebuilt.extend_from_slice(&encode_wal_frame(entry));
            }
            bucket.raw_frames.fill(0);
            bucket.raw_frames = rebuilt;
            Ok(scrubbed)
        })
    }
}

/// Fault injection mode for [`FaultInjectingWalStore`].
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum WalFault {
    /// Fail the very next `append` call before writing anything.
    FailNextAppend,
    /// Allow `remaining` appends to succeed, then fail on the next `append`.
    FailAfterAppends(usize),
    /// Write a truncated partial tail frame on the next `append` and fail.
    PartialTailWriteNext {
        /// Number of leading frame bytes to persist before simulating a crash.
        keep_bytes: usize,
    },
    /// Allow `remaining` appends, then write a partial tail frame and fail.
    PartialTailAfterAppends {
        /// Successful appends before the partial tail crash.
        remaining: usize,
        /// Number of leading frame bytes to persist before simulating a crash.
        keep_bytes: usize,
    },
    /// Fail the very next `save_snapshot` call.
    FailNextSnapshot,
}

#[derive(Default)]
struct FaultState {
    armed: Option<WalFault>,
    append_count: usize,
}

/// Wrapper around [`InMemoryWalStore`] that injects deterministic crash and partial-tail faults.
#[derive(Clone, Default)]
pub struct FaultInjectingWalStore {
    inner: InMemoryWalStore,
    faults: Arc<Mutex<FaultState>>,
}

impl FaultInjectingWalStore {
    /// Creates a new [`FaultInjectingWalStore`] wrapping an empty [`InMemoryWalStore`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a [`FaultInjectingWalStore`] wrapping an existing [`InMemoryWalStore`].
    pub fn wrap(inner: InMemoryWalStore) -> Self {
        Self {
            inner,
            faults: Arc::new(Mutex::new(FaultState::default())),
        }
    }

    /// Arms a fault to trigger on a future WAL operation.
    pub fn arm_fault(&self, fault: WalFault) {
        let mut guard = self.faults.lock().expect("fault mutex poisoned");
        guard.armed = Some(fault);
    }

    /// Clears any armed fault.
    pub fn clear_fault(&self) {
        let mut guard = self.faults.lock().expect("fault mutex poisoned");
        guard.armed = None;
    }

    /// Returns a reference to the underlying [`InMemoryWalStore`].
    pub const fn inner(&self) -> &InMemoryWalStore {
        &self.inner
    }

    /// Total successful appends recorded by this wrapper.
    pub fn append_count(&self) -> usize {
        self.faults.lock().expect("fault mutex poisoned").append_count
    }
}

impl WalStore for FaultInjectingWalStore {
    fn append(&self, entry: WalEntry) -> BoxFuture<'_, Result<u64, WalError>> {
        enum Action {
            Proceed,
            FailNow,
            PartialTail(usize),
        }

        let action = {
            let mut guard = self.faults.lock().expect("fault mutex poisoned");
            match guard.armed {
                Some(WalFault::FailNextAppend) => {
                    guard.armed = None;
                    Action::FailNow
                }
                Some(WalFault::FailAfterAppends(0)) => {
                    guard.armed = None;
                    Action::FailNow
                }
                Some(WalFault::FailAfterAppends(rem)) => {
                    guard.armed = Some(WalFault::FailAfterAppends(rem - 1));
                    guard.append_count += 1;
                    Action::Proceed
                }
                Some(WalFault::PartialTailWriteNext { keep_bytes }) => {
                    guard.armed = None;
                    Action::PartialTail(keep_bytes)
                }
                Some(WalFault::PartialTailAfterAppends {
                    remaining: 0,
                    keep_bytes,
                }) => {
                    guard.armed = None;
                    Action::PartialTail(keep_bytes)
                }
                Some(WalFault::PartialTailAfterAppends {
                    remaining,
                    keep_bytes,
                }) => {
                    guard.armed = Some(WalFault::PartialTailAfterAppends {
                        remaining: remaining - 1,
                        keep_bytes,
                    });
                    guard.append_count += 1;
                    Action::Proceed
                }
                _ => {
                    guard.append_count += 1;
                    Action::Proceed
                }
            }
        };

        Box::pin(async move {
            match action {
                Action::Proceed => self.inner.append(entry).await,
                Action::FailNow => Err(WalError::FaultInjected("simulated WAL append crash")),
                Action::PartialTail(keep_bytes) => {
                    self.inner.write_partial_tail(&entry, keep_bytes)?;
                    Err(WalError::FaultInjected("simulated partial tail write crash"))
                }
            }
        })
    }

    fn save_snapshot(
        &self,
        table_id: TableId,
        wal_seq: u64,
        snapshot: &[u8],
    ) -> BoxFuture<'_, Result<(), WalError>> {
        let should_fail = {
            let mut guard = self.faults.lock().expect("fault mutex poisoned");
            if matches!(guard.armed, Some(WalFault::FailNextSnapshot)) {
                guard.armed = None;
                true
            } else {
                false
            }
        };

        if should_fail {
            Box::pin(async { Err(WalError::FaultInjected("simulated snapshot write crash")) })
        } else {
            self.inner.save_snapshot(table_id, wal_seq, snapshot)
        }
    }

    fn load_recovery_stream(
        &self,
        table_id: TableId,
    ) -> BoxFuture<'_, Result<RecoveryBundle, WalError>> {
        self.inner.load_recovery_stream(table_id)
    }

    fn scrub_expired_entries(
        &self,
        table_id: TableId,
        up_to_seq: u64,
    ) -> BoxFuture<'_, Result<usize, WalError>> {
        self.inner.scrub_expired_entries(table_id, up_to_seq)
    }
}
