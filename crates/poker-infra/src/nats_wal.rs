//! NATS JetStream durable regional [`poker_wal::WalStore`] and envelope [`poker_wal::KeyProvider`].

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_nats::jetstream::context::Publish;
use async_nats::jetstream::kv;
use async_nats::jetstream::message::StreamMessage;
use async_nats::jetstream::stream::{
    Config as StreamConfig, DirectGetErrorKind, RetentionPolicy, StorageType,
};
use async_nats::jetstream::Context as JetStreamContext;
use poker_core::TableId;
use poker_wal::{
    decode_wal_frames, encode_wal_frame, is_sealed_envelope, open_wal_frame,
    plaintext_fallback_allowed, scrub_entry, seal_wal_frame, BoxFuture, KeyId, KmsKeyProvider,
    RecoveryBundle, WalCipher, WalEntry, WalError, WalSnapshotRecord, WalStore,
};
use tokio::sync::OnceCell;
use zeroize::Zeroize;

const WAL_SEQ_HEADER: &str = "Poker-Wal-Seq";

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
    /// Maximum total stream size in bytes before oldest messages are evicted (`64 MiB` default).
    pub max_bytes: i64,
    /// Maximum WAL entries retained per table subject (`2000` default).
    pub max_messages_per_subject: i64,
    /// Maximum age of WAL entries in the stream (`7 days` default).
    pub max_age: Duration,
}

impl Default for NatsWalConfig {
    fn default() -> Self {
        Self {
            stream_name: "POKER_WAL".to_owned(),
            snapshot_bucket: "poker_snapshots".to_owned(),
            subject_prefix: "poker.wal".to_owned(),
            replicas: 1,
            max_bytes: 64 * 1024 * 1024,
            max_messages_per_subject: 2_000,
            max_age: Duration::from_secs(7 * 24 * 3600),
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
    /// Cached JetStream Key-Value snapshot store handle to avoid a lookup RPC per snapshot.
    kv: Arc<OnceCell<kv::Store>>,
    /// Optional at-rest envelope cipher for sealing/opening `wal_entries` frames (SEC-09).
    cipher: Option<Arc<dyn WalCipher>>,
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
            kv: Arc::new(OnceCell::new()),
            cipher: None,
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
            kv: Arc::new(OnceCell::new()),
            cipher: None,
        }
    }

    /// Attach an optional [`WalCipher`] to encrypt/authenticate all WAL entry frames at rest.
    pub fn with_cipher_opt(mut self, cipher: Option<Arc<dyn WalCipher>>) -> Self {
        self.cipher = cipher;
        self
    }

    async fn snapshot_kv(&self) -> Result<&kv::Store, WalError> {
        self.kv
            .get_or_try_init(|| async {
                self.js
                    .get_key_value(&self.cfg.snapshot_bucket)
                    .await
                    .map_err(|e| WalError::CorruptedPayload(format!("jetstream get kv: {e}")))
            })
            .await
    }

    /// Ensure the JetStream stream and KV snapshot bucket exist with bounded limits and direct gets.
    pub async fn ensure_topology(&self) -> Result<(), WalError> {
        let subject_wildcard = format!("{}.*", self.cfg.subject_prefix);
        let stream_cfg = StreamConfig {
            name: self.cfg.stream_name.clone(),
            subjects: vec![subject_wildcard],
            retention: RetentionPolicy::Limits,
            storage: StorageType::File,
            num_replicas: self.cfg.replicas,
            allow_direct: true,
            max_bytes: self.cfg.max_bytes,
            max_messages_per_subject: self.cfg.max_messages_per_subject,
            max_age: self.cfg.max_age,
            ..Default::default()
        };
        self.js
            .get_or_create_stream(stream_cfg.clone())
            .await
            .map_err(|e| WalError::CorruptedPayload(format!("jetstream create stream: {e}")))?;
        if let Err(e) = self.js.update_stream(stream_cfg).await {
            tracing::warn!(
                stream = %self.cfg.stream_name,
                error = %e,
                "failed to update existing JetStream WAL stream config"
            );
        }

        let kv_store = self
            .js
            .create_key_value(kv::Config {
                bucket: self.cfg.snapshot_bucket.clone(),
                history: 2,
                storage: StorageType::File,
                num_replicas: self.cfg.replicas,
                ..Default::default()
            })
            .await
            .map_err(|e| WalError::CorruptedPayload(format!("jetstream create kv: {e}")))?;
        let _ = self.kv.set(kv_store);

        Ok(())
    }

    fn table_subject(&self, table_id: TableId) -> String {
        format!("{}.{}", self.cfg.subject_prefix, table_id.0)
    }

    fn snapshot_key(table_id: TableId) -> String {
        format!("table-{}", table_id.0)
    }

    /// Evict cached JetStream stream sequence tracking for a terminated table.
    pub fn evict_table(&self, table_id: TableId) {
        if let Ok(mut g) = self.last_stream_seq.lock() {
            g.remove(&table_id);
        }
    }
}

impl WalStore for NatsWalStore {
    fn append(&self, entry: WalEntry) -> BoxFuture<'_, Result<u64, WalError>> {
        Box::pin(async move {
            let subject = self.table_subject(entry.table_id);
            let frame = encode_wal_frame(&entry);
            let payload = match &self.cipher {
                Some(c) => seal_wal_frame(entry.table_id, entry.wal_seq, &frame, c.as_ref())?,
                None => frame,
            };
            let mut hdrs = async_nats::HeaderMap::new();
            hdrs.insert(WAL_SEQ_HEADER, entry.wal_seq.to_string());
            let mut pub_req = Publish::build().headers(hdrs).payload(payload.into());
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
            let kv = self.snapshot_kv().await?;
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

            // Reclaim superseded WAL messages for this table while keeping the latest 1 message
            // so `expected_last_subject_sequence` continues to match on future appends.
            if let Ok(stream) = self.js.get_stream(&self.cfg.stream_name).await {
                let subject = self.table_subject(table_id);
                let _ = stream.purge().filter(subject).keep(1).await;
            }
            Ok(())
        })
    }

    fn load_recovery_stream(
        &self,
        table_id: TableId,
    ) -> BoxFuture<'_, Result<RecoveryBundle, WalError>> {
        Box::pin(async move {
            let kv = self.snapshot_kv().await?;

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

            let stream = self
                .js
                .get_stream(&self.cfg.stream_name)
                .await
                .map_err(|e| WalError::CorruptedPayload(format!("jetstream get stream: {e}")))?;

            let subject = self.table_subject(table_id);
            let mut entries = Vec::new();
            let mut last_ts = snapshot.as_ref().map_or(0, |s| s.timestamp_ms);
            let mut next_seq: u64 = 1;
            let mut max_stream_seq: Option<u64> = None;

            loop {
                match stream
                    .direct_get_next_for_subject(&subject, Some(next_seq))
                    .await
                {
                    Ok(raw) => {
                        let stream_msg = StreamMessage::try_from(raw.message).map_err(|e| {
                            WalError::CorruptedPayload(format!("jetstream stream msg decode: {e}"))
                        })?;
                        max_stream_seq = Some(stream_msg.sequence);
                        next_seq = stream_msg.sequence.saturating_add(1);
                        let header_wal_seq = stream_msg
                            .headers
                            .get(WAL_SEQ_HEADER)
                            .and_then(|v| v.as_str().parse::<u64>().ok());
                        let raw_frame = match &self.cipher {
                            Some(c) => {
                                let seq = if is_sealed_envelope(&stream_msg.payload) {
                                    header_wal_seq.ok_or_else(|| {
                                        WalError::Encryption(
                                            "sealed NATS WAL entry missing Poker-Wal-Seq header"
                                                .to_owned(),
                                        )
                                    })?
                                } else {
                                    header_wal_seq.unwrap_or(0)
                                };
                                open_wal_frame(
                                    table_id,
                                    seq,
                                    &stream_msg.payload,
                                    c.as_ref(),
                                    plaintext_fallback_allowed(),
                                )?
                            }
                            None => stream_msg.payload.to_vec(),
                        };
                        let decoded = decode_wal_frames(&raw_frame, false)?;
                        for e in decoded {
                            last_ts = last_ts.max(e.timestamp_ms);
                            if snapshot.as_ref().is_none_or(|s| e.wal_seq > s.wal_seq) {
                                entries.push(e);
                            }
                        }
                    }
                    Err(err) if err.kind() == DirectGetErrorKind::NotFound => break,
                    Err(err) => {
                        return Err(WalError::CorruptedPayload(format!(
                            "jetstream direct get: {err}"
                        )));
                    }
                }
            }

            if let Some(seq) = max_stream_seq {
                if let Ok(mut g) = self.last_stream_seq.lock() {
                    g.insert(table_id, seq);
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
            let stream = self
                .js
                .get_stream(&self.cfg.stream_name)
                .await
                .map_err(|e| WalError::CorruptedPayload(format!("jetstream get stream: {e}")))?;
            let subject = self.table_subject(table_id);

            let mut deleted = 0usize;
            let mut next_seq: u64 = 1;
            loop {
                match stream
                    .direct_get_next_for_subject(&subject, Some(next_seq))
                    .await
                {
                    Ok(raw) => {
                        let stream_msg = StreamMessage::try_from(raw.message).map_err(|e| {
                            WalError::CorruptedPayload(format!("jetstream stream msg decode: {e}"))
                        })?;
                        let seq = stream_msg.sequence;
                        next_seq = seq.saturating_add(1);
                        let header_wal_seq = stream_msg
                            .headers
                            .get(WAL_SEQ_HEADER)
                            .and_then(|v| v.as_str().parse::<u64>().ok());
                        let raw_frame = match &self.cipher {
                            Some(c) => {
                                let seq = header_wal_seq.unwrap_or(0);
                                match open_wal_frame(
                                    table_id,
                                    seq,
                                    &stream_msg.payload,
                                    c.as_ref(),
                                    plaintext_fallback_allowed(),
                                ) {
                                    Ok(f) => f,
                                    Err(_) => continue,
                                }
                            }
                            None => stream_msg.payload.to_vec(),
                        };
                        if let Ok(mut decoded) = decode_wal_frames(&raw_frame, false) {
                            if decoded.iter().all(|e| e.wal_seq <= up_to_seq) {
                                let had_sensitive = decoded.iter_mut().any(scrub_entry);
                                if (had_sensitive || !decoded.is_empty())
                                    && stream.delete_message(seq).await.is_ok()
                                {
                                    deleted += 1;
                                }
                            }
                        }
                    }
                    Err(err) if err.kind() == DirectGetErrorKind::NotFound => break,
                    Err(err) => {
                        return Err(WalError::CorruptedPayload(format!(
                            "jetstream scrub direct get: {err}"
                        )));
                    }
                }
            }
            Ok(deleted)
        })
    }
}

/// Environment/secret-injected 256-bit WAL encryption key provider.
///
/// Supports multiple rotated key versions (`KeyId`) loaded from configuration or an external
/// KMS secret injector without tying `poker-wal` to a specific cloud SDK. Zeroizes all stored
/// key bytes on drop.
#[derive(Clone, Debug)]
pub struct EnvMasterKeyProvider {
    active: KeyId,
    keys: HashMap<KeyId, [u8; 32]>,
}

impl Drop for EnvMasterKeyProvider {
    fn drop(&mut self) {
        for key in self.keys.values_mut() {
            key.zeroize();
        }
    }
}

impl EnvMasterKeyProvider {
    /// Construct from an explicit `KeyId` and 32-byte key.
    pub fn new(active: KeyId, key: [u8; 32]) -> Self {
        let mut keys = HashMap::new();
        keys.insert(active, key);
        Self { active, keys }
    }

    fn parse_key_hex(hex_str: &str) -> Result<[u8; 32], WalError> {
        let trimmed = hex_str.trim();
        if trimmed.len() != 64 {
            return Err(WalError::Encryption(
                "WAL master key hex must be 64 hex chars (256-bit)".to_owned(),
            ));
        }
        let mut key = [0u8; 32];
        for i in 0..32 {
            let Ok(byte) = u8::from_str_radix(&trimmed[i * 2..i * 2 + 2], 16) else {
                key.zeroize();
                return Err(WalError::Encryption(
                    "invalid hex byte in WAL master key".to_owned(),
                ));
            };
            key[i] = byte;
        }
        Ok(key)
    }

    /// Parse a 64-character hex string into a 256-bit master key.
    pub fn from_hex(active: KeyId, hex_str: &str) -> Result<Self, WalError> {
        let key = Self::parse_key_hex(hex_str)?;
        Ok(Self::new(active, key))
    }

    /// Parse a comma-separated keyring of `<key_id>:<64-hex>` entries (SEC-09).
    /// The first entry becomes the active sealing key; all remaining entries remain available
    /// for decryption during rotation.
    pub fn from_keyring_str(spec: &str) -> Result<Self, WalError> {
        let mut active: Option<KeyId> = None;
        let mut keys: HashMap<KeyId, [u8; 32]> = HashMap::new();
        for raw_entry in spec.split(',') {
            let entry = raw_entry.trim();
            if entry.is_empty() {
                continue;
            }
            let (id_str, hex_str) = entry.split_once(':').ok_or_else(|| {
                for k in keys.values_mut() {
                    k.zeroize();
                }
                WalError::Encryption(
                    "WAL keyring entries must be formatted as '<key_id>:<64-hex>'".to_owned(),
                )
            })?;
            let id_val = id_str.trim().parse::<u32>().map_err(|_| {
                for k in keys.values_mut() {
                    k.zeroize();
                }
                WalError::Encryption("WAL keyring key_id must be a valid u32".to_owned())
            })?;
            let key_id = KeyId(id_val);
            if keys.contains_key(&key_id) {
                for k in keys.values_mut() {
                    k.zeroize();
                }
                return Err(WalError::Encryption(format!(
                    "duplicate WAL keyring key_id {}",
                    key_id.0
                )));
            }
            let key = match Self::parse_key_hex(hex_str) {
                Ok(k) => k,
                Err(e) => {
                    for k in keys.values_mut() {
                        k.zeroize();
                    }
                    return Err(e);
                }
            };
            if active.is_none() {
                active = Some(key_id);
            }
            keys.insert(key_id, key);
        }
        let active = active.ok_or_else(|| {
            WalError::Encryption("WAL keyring must contain at least one key entry".to_owned())
        })?;
        Ok(Self { active, keys })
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

#[cfg(test)]
mod sec09_keyring_tests {
    use super::*;
    use poker_wal::ChaCha20HmacCipher;

    #[test]
    fn keyring_rotation_seals_with_first_key_and_opens_legacy_keys() {
        let k1 = "11".repeat(32);
        let k2 = "22".repeat(32);
        let old_provider = EnvMasterKeyProvider::from_hex(KeyId(1), &k1).unwrap();
        let old_cipher = ChaCha20HmacCipher::new(old_provider);
        let old_sealed = old_cipher
            .seal(b"aad", [0x01; 12], b"legacy-frame")
            .unwrap();

        let ring = EnvMasterKeyProvider::from_keyring_str(&format!("2:{k2}, 1:{k1}")).unwrap();
        assert_eq!(ring.active_key().unwrap().0, KeyId(2));
        let ring_cipher = ChaCha20HmacCipher::new(ring);

        // Old envelope encrypted under key 1 still opens cleanly.
        assert_eq!(
            ring_cipher.open(b"aad", &old_sealed).unwrap().as_slice(),
            b"legacy-frame"
        );
        // New envelopes seal under active key 2.
        let new_sealed = ring_cipher.seal(b"aad", [0x02; 12], b"new-frame").unwrap();
        assert_eq!(&new_sealed[4..8], &2u32.to_le_bytes());
        assert!(old_cipher.open(b"aad", &new_sealed).is_err());

        // Malformed entries fail closed.
        assert!(EnvMasterKeyProvider::from_keyring_str("bad-entry").is_err());
        assert!(EnvMasterKeyProvider::from_keyring_str(&format!("1:{k1},1:{k2}")).is_err());
        assert!(EnvMasterKeyProvider::from_keyring_str("").is_err());
    }
}
