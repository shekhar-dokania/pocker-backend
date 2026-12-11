//! NATS JetStream durable regional [`poker_wal::WalStore`] and envelope [`poker_wal::KeyProvider`].

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use async_nats::jetstream::context::Publish;
use async_nats::jetstream::kv;
use async_nats::jetstream::stream::{Config as StreamConfig, RetentionPolicy, StorageType};
use async_nats::jetstream::Context as JetStreamContext;
use poker_core::TableId;
use poker_wal::{
    decode_wal_frames, encode_wal_frame, BoxFuture, KeyId, KmsKeyProvider, RecoveryBundle,
    WalEntry, WalError, WalSnapshotRecord, WalStore,
};

/// Configuration for [`NatsWalStore`].
#[derive(Clone, Debug)]
pub struct NatsWalConfig {
    /// NATS JetStream stream name for WAL entries (`"POKER_WAL"`).
    pub stream_name: String,
    /// JetStream Key-Value bucket name for table snapshots (`"poker_snapshots"`).
    pub snapshot_bucket: String,
    /// Subject prefix for table WAL streams (`"poker.wal"`).
    pub subject_prefix: String,
    /// Number of JetStream replicas (`1` for single-node local dev, `3` for prod cluster).
    pub replicas: usize,
}

impl Default for NatsWalConfig {
    fn default() -> Self {
        Self {
            stream_name: "POKER_WAL".to_owned(),
            snapshot_bucket: "poker_snapshots".to_owned(),
            subject_prefix: "poker.wal".to_owned(),
            replicas: 1,
        }
    }
}

/// Durable regional WAL backed by NATS JetStream streams + KV snapshot bucket.
#[derive(Clone)]
pub struct NatsWalStore {
    js: JetStreamContext,
    cfg: NatsWalConfig,
    /// Tracks the latest JetStream stream sequence (`ack.sequence`) per table subject
    /// so `Nats-Expected-Last-Subject-Sequence` uses the true stream sequence instead of
    /// per-table `wal_seq`.
    last_stream_seq: Arc<Mutex<HashMap<TableId, u64>>>,
}

impl NatsWalStore {
    /// Connect to `nats_url`, create/update JetStream stream & snapshot bucket, and return [`NatsWalStore`].
    pub async fn connect(nats_url: &str, cfg: NatsWalConfig) -> Result<Self, WalError> {
        let client = async_nats::connect(nats_url)
            .await
            .map_err(|e| WalError::CorruptedPayload(format!("nats connect: {e}")))?;
        let js = async_nats::jetstream::new(client);
        let store = Self {
            js,
            cfg,
            last_stream_seq: Arc::new(Mutex::new(HashMap::new())),
        };
        store.ensure_topology().await?;
        Ok(store)
    }

    /// Wrap an existing [`JetStreamContext`].
    pub fn from_jetstream(js: JetStreamContext, cfg: NatsWalConfig) -> Self {
        Self {
            js,
            cfg,
            last_stream_seq: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Ensure the JetStream stream and KV snapshot bucket exist.
    pub async fn ensure_topology(&self) -> Result<(), WalError> {
        let subject_wildcard = format!("{}.*", self.cfg.subject_prefix);
        self.js
            .get_or_create_stream(StreamConfig {
                name: self.cfg.stream_name.clone(),
                subjects: vec![subject_wildcard],
                retention: RetentionPolicy::Limits,
                storage: StorageType::File,
                num_replicas: self.cfg.replicas,
                ..Default::default()
            })
            .await
            .map_err(|e| WalError::CorruptedPayload(format!("jetstream create stream: {e}")))?;

        self.js
            .create_key_value(kv::Config {
                bucket: self.cfg.snapshot_bucket.clone(),
                history: 2,
                storage: StorageType::File,
                num_replicas: self.cfg.replicas,
                ..Default::default()
            })
            .await
            .map_err(|e| WalError::CorruptedPayload(format!("jetstream create kv: {e}")))?;

        Ok(())
    }

    fn table_subject(&self, table_id: TableId) -> String {
        format!("{}.{}", self.cfg.subject_prefix, table_id.0)
    }

    fn snapshot_key(table_id: TableId) -> String {
        format!("table-{}", table_id.0)
    }
}

impl WalStore for NatsWalStore {
    fn append(&self, entry: WalEntry) -> BoxFuture<'_, Result<u64, WalError>> {
        Box::pin(async move {
            let subject = self.table_subject(entry.table_id);
            let frame = encode_wal_frame(&entry);
            let mut pub_req = Publish::build().payload(frame.into());
            let expected_stream_seq = self
                .last_stream_seq
                .lock()
                .ok()
                .and_then(|g| g.get(&entry.table_id).copied());
            if let Some(prev_seq) = expected_stream_seq {
                pub_req = pub_req.expected_last_subject_sequence(prev_seq);
            }
            let ack = self
                .js
                .send_publish(subject, pub_req)
                .await
                .map_err(|e| WalError::CorruptedPayload(format!("jetstream publish: {e}")))?
                .await
                .map_err(|e| WalError::CorruptedPayload(format!("jetstream ack: {e}")))?;
            if let Ok(mut g) = self.last_stream_seq.lock() {
                g.insert(entry.table_id, ack.sequence);
            }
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
            let kv = self
                .js
                .get_key_value(&self.cfg.snapshot_bucket)
                .await
                .map_err(|e| WalError::CorruptedPayload(format!("jetstream get kv: {e}")))?;
            let now_ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0);
            let mut blob = Vec::with_capacity(16 + data.len());
            blob.extend_from_slice(&wal_seq.to_le_bytes());
            blob.extend_from_slice(&now_ms.to_le_bytes());
            blob.extend_from_slice(&data);

            kv.put(Self::snapshot_key(table_id), blob.into())
                .await
                .map_err(|e| WalError::CorruptedPayload(format!("jetstream kv put: {e}")))?;
            Ok(())
        })
    }

    fn load_recovery_stream(
        &self,
        table_id: TableId,
    ) -> BoxFuture<'_, Result<RecoveryBundle, WalError>> {
        Box::pin(async move {
            let kv = self
                .js
                .get_key_value(&self.cfg.snapshot_bucket)
                .await
                .map_err(|e| WalError::CorruptedPayload(format!("jetstream get kv: {e}")))?;

            let snapshot = match kv
                .get(Self::snapshot_key(table_id))
                .await
                .map_err(|e| WalError::CorruptedPayload(format!("jetstream kv get: {e}")))?
            {
                Some(bytes) if bytes.len() >= 16 => {
                    let wal_seq = u64::from_le_bytes(bytes[..8].try_into().unwrap_or([0; 8]));
                    let timestamp_ms =
                        u64::from_le_bytes(bytes[8..16].try_into().unwrap_or([0; 8]));
                    Some(WalSnapshotRecord {
                        table_id,
                        wal_seq,
                        timestamp_ms,
                        data: bytes[16..].to_vec(),
                    })
                }
                _ => None,
            };

            let mut stream = self
                .js
                .get_stream(&self.cfg.stream_name)
                .await
                .map_err(|e| WalError::CorruptedPayload(format!("jetstream get stream: {e}")))?;

            let subject = self.table_subject(table_id);
            let info = stream
                .info()
                .await
                .map_err(|e| WalError::CorruptedPayload(format!("jetstream stream info: {e}")))?;
            let last_seq = info.state.last_sequence;
            let mut entries = Vec::new();
            let mut last_ts = snapshot.as_ref().map_or(0, |s| s.timestamp_ms);

            if last_seq > 0 {
                let mut stream_seq = info.state.first_sequence.max(1);
                while stream_seq <= last_seq {
                    if let Ok(raw_msg) = stream.get_raw_message(stream_seq).await {
                        if raw_msg.subject.as_str() == subject {
                            let decoded = decode_wal_frames(&raw_msg.payload, false)?;
                            for e in decoded {
                                last_ts = last_ts.max(e.timestamp_ms);
                                if snapshot.as_ref().is_none_or(|s| e.wal_seq > s.wal_seq) {
                                    entries.push(e);
                                }
                            }
                        }
                    }
                    stream_seq += 1;
                }
            }

            entries.sort_by_key(|e| e.wal_seq);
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
            let mut stream = self
                .js
                .get_stream(&self.cfg.stream_name)
                .await
                .map_err(|e| WalError::CorruptedPayload(format!("jetstream get stream: {e}")))?;
            let subject = self.table_subject(table_id);
            let info = stream
                .info()
                .await
                .map_err(|e| WalError::CorruptedPayload(format!("jetstream stream info: {e}")))?;

            let mut deleted = 0usize;
            let mut stream_seq = info.state.first_sequence.max(1);
            let last_seq = info.state.last_sequence;
            while stream_seq <= last_seq {
                if let Ok(raw_msg) = stream.get_raw_message(stream_seq).await {
                    if raw_msg.subject.as_str() == subject {
                        if let Ok(decoded) = decode_wal_frames(&raw_msg.payload, false) {
                            if decoded.iter().all(|e| e.wal_seq <= up_to_seq)
                                && stream.delete_message(stream_seq).await.is_ok()
                            {
                                deleted += 1;
                            }
                        }
                    }
                }
                stream_seq += 1;
            }
            Ok(deleted)
        })
    }
}

/// Environment/secret-injected 256-bit WAL encryption key provider.
///
/// Supports multiple rotated key versions (`KeyId`) loaded from configuration or an external
/// KMS secret injector without tying `poker-wal` to a specific cloud SDK.
#[derive(Clone, Debug)]
pub struct EnvMasterKeyProvider {
    active: KeyId,
    keys: HashMap<KeyId, [u8; 32]>,
}

impl EnvMasterKeyProvider {
    /// Construct from an explicit `KeyId` and 32-byte key.
    pub fn new(active: KeyId, key: [u8; 32]) -> Self {
        let mut keys = HashMap::new();
        keys.insert(active, key);
        Self { active, keys }
    }

    /// Parse a 64-character hex string into a 256-bit master key.
    pub fn from_hex(active: KeyId, hex_str: &str) -> Result<Self, WalError> {
        let trimmed = hex_str.trim();
        if trimmed.len() != 64 {
            return Err(WalError::Encryption(
                "WAL master key hex must be 64 hex chars (256-bit)".to_owned(),
            ));
        }
        let mut key = [0u8; 32];
        for (i, slot) in key.iter_mut().enumerate() {
            let byte = u8::from_str_radix(&trimmed[i * 2..i * 2 + 2], 16).map_err(|_| {
                WalError::Encryption("invalid hex byte in WAL master key".to_owned())
            })?;
            *slot = byte;
        }
        Ok(Self::new(active, key))
    }

    /// Add a rotated historical or new key version.
    pub fn add_key(&mut self, id: KeyId, key: [u8; 32]) {
        self.keys.insert(id, key);
    }
}

impl KmsKeyProvider for EnvMasterKeyProvider {
    fn active_key(&self) -> Result<(KeyId, [u8; 32]), WalError> {
        let key = self.get_key(self.active)?;
        Ok((self.active, key))
    }

    fn get_key(&self, key_id: KeyId) -> Result<[u8; 32], WalError> {
        self.keys
            .get(&key_id)
            .copied()
            .ok_or_else(|| WalError::Encryption(format!("missing KMS key id {}", key_id.0)))
    }
}
