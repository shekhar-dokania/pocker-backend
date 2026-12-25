//! Pure-Rust binary serialization, CRC32 framing, and lossless compression for WAL entries and snapshots.

use std::collections::{BTreeSet, HashSet, VecDeque};

use poker_core::{
    apply, BetAction, BombPotRule, Card, ClubId, EngineCommand, GrantId, PendingBlinds, PreAction,
    QueuedBombPot, SeatState, ShowMask, TableConfig, TableId, TablePhase, TableState, UserId,
    Variant, WaitlistEntry,
};

use crate::crypto::WalCipher;
use crate::types::{TransferId, WalEntry, WalError, WalPayload};

const SNAPSHOT_MAGIC_V1: [u8; 4] = *b"PWS1";
const SNAPSHOT_MAGIC_V2: [u8; 4] = *b"PWS2";
const SNAPSHOT_MAGIC_V3: [u8; 4] = *b"PWS3";
const SNAPSHOT_MAGIC_V4: [u8; 4] = *b"PWS4";
const SNAPSHOT_MAGIC_V5: [u8; 4] = *b"PWS5";
const SNAPSHOT_MAGIC_V6: [u8; 4] = *b"PWS6";
const SNAPSHOT_MAGIC_V7: [u8; 4] = *b"PWS7";
const SNAPSHOT_MAGIC_V8: [u8; 4] = *b"PWS8";
const WAL_FRAME_MAGIC_V1: [u8; 4] = *b"PWF1";
const WAL_FRAME_MAGIC_V2: [u8; 4] = *b"PWF2";
const WAL_FRAME_MAGIC_V3: [u8; 4] = *b"PWF3";
const MAX_SNAPSHOT_UNCOMPRESSED_LEN: usize = 16 * 1024 * 1024;
const MAX_COLLECTION_LEN: usize = 65_536;

/// Self-contained snapshot payload capable of reconstructing an exact [`TableState`]
/// (including opaque `Deck` permutations) at any street or hand boundary.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WalSnapshotData {
    /// WAL sequence number this snapshot represents.
    pub wal_seq: u64,
    /// Authoritative timestamp when the snapshot was captured.
    pub timestamp_ms: u64,
    /// Table state captured right before the current/last hand's `StartHand` (with `hand = None`, `last_hand = None`).
    pub base_state: TableState,
    /// Commands of the single active or most-recently-completed hand (`[StartHand, ...]`).
    pub hand_commands: Vec<EngineCommand>,
    /// Cumulative idempotent billing tick checkpoints at `wal_seq`.
    pub applied_billing_ticks: BTreeSet<u64>,
    /// Cumulative idempotent ledger grant checkpoints at `wal_seq`.
    pub applied_ledger_grants: BTreeSet<TransferId>,
    /// Retained commit-reveal seed proofs for active/recent hands (survives WAL scrubbing).
    pub seed_proofs: std::collections::BTreeMap<poker_core::HandId, poker_core::HandSeedProof>,
}

impl WalSnapshotData {
    /// Reconstructs the exact [`TableState`] represented by this snapshot.
    pub fn materialize_state(&self) -> Result<TableState, WalError> {
        let mut state = self.base_state.clone();
        for cmd in &self.hand_commands {
            apply(&mut state, cmd.clone())?;
        }
        Ok(state)
    }
}

/// Serializes, compresses, and CRC32-protects a [`WalSnapshotData`].
pub fn encode_snapshot(data: &WalSnapshotData) -> Result<Vec<u8>, WalError> {
    if data.base_state.hand.is_some() || data.base_state.last_hand.is_some() {
        return Err(WalError::CorruptedPayload(
            "snapshot base_state must not hold an active or last hand directly".into(),
        ));
    }
    let mut raw = Vec::new();
    raw.extend_from_slice(&SNAPSHOT_MAGIC_V8);
    write_u64(&mut raw, data.wal_seq);
    write_u64(&mut raw, data.timestamp_ms);
    write_table_state_base(&mut raw, &data.base_state);
    write_u32(&mut raw, data.hand_commands.len() as u32);
    for cmd in &data.hand_commands {
        write_engine_command(&mut raw, cmd);
    }
    write_u32(&mut raw, data.applied_billing_ticks.len() as u32);
    for &tick in &data.applied_billing_ticks {
        write_u64(&mut raw, tick);
    }
    write_u32(&mut raw, data.applied_ledger_grants.len() as u32);
    for &tx in &data.applied_ledger_grants {
        write_u64(&mut raw, tx.0);
    }
    write_u32(&mut raw, data.seed_proofs.len() as u32);
    for (hand_id, proof) in &data.seed_proofs {
        write_u64(&mut raw, hand_id.0);
        write_hand_seed_proof(&mut raw, proof);
    }

    let mut out = compress_bytes(&raw);
    let crc = crc32(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    Ok(out)
}

/// Verifies CRC32, decompresses, and decodes a [`WalSnapshotData`] produced by [`encode_snapshot`].
pub fn decode_snapshot(bytes: &[u8]) -> Result<WalSnapshotData, WalError> {
    if bytes.len() < 4 {
        return Err(WalError::CorruptedPayload("snapshot truncated before CRC".into()));
    }
    let (body, crc_bytes) = bytes.split_at(bytes.len() - 4);
    let expected_crc = u32::from_le_bytes([crc_bytes[0], crc_bytes[1], crc_bytes[2], crc_bytes[3]]);
    if crc32(body) != expected_crc {
        return Err(WalError::CorruptedPayload("snapshot CRC32 mismatch".into()));
    }
    let raw = decompress_bytes(body)?;
    let mut cur = Cursor::new(&raw);
    let magic = cur.read_fixed::<4>()?;
    let version = if magic == SNAPSHOT_MAGIC_V8 {
        8
    } else if magic == SNAPSHOT_MAGIC_V7 {
        7
    } else if magic == SNAPSHOT_MAGIC_V6 {
        6
    } else if magic == SNAPSHOT_MAGIC_V5 {
        5
    } else if magic == SNAPSHOT_MAGIC_V4 {
        4
    } else if magic == SNAPSHOT_MAGIC_V3 {
        3
    } else if magic == SNAPSHOT_MAGIC_V2 {
        2
    } else if magic == SNAPSHOT_MAGIC_V1 {
        1
    } else {
        return Err(WalError::CorruptedPayload("invalid snapshot magic".into()));
    };
    let wal_seq = cur.read_u64()?;
    let timestamp_ms = cur.read_u64()?;
    let base_state = read_table_state_base(&mut cur, version)?;
    let cmd_len = cur.read_len()?;
    let mut hand_commands = Vec::with_capacity(cmd_len);
    for _ in 0..cmd_len {
        hand_commands.push(read_engine_command(&mut cur, version)?);
    }
    let ticks_len = cur.read_len()?;
    let mut applied_billing_ticks = BTreeSet::new();
    for _ in 0..ticks_len {
        applied_billing_ticks.insert(cur.read_u64()?);
    }
    let grants_len = cur.read_len()?;
    let mut applied_ledger_grants = BTreeSet::new();
    for _ in 0..grants_len {
        applied_ledger_grants.insert(TransferId(cur.read_u64()?));
    }
    let mut seed_proofs = std::collections::BTreeMap::new();
    if !cur.is_empty() {
        let proofs_len = cur.read_len()?;
        for _ in 0..proofs_len {
            let hand_id = poker_core::HandId(cur.read_u64()?);
            let proof = read_hand_seed_proof(&mut cur)?;
            seed_proofs.insert(hand_id, proof);
        }
    }
    if !cur.is_empty() {
        return Err(WalError::CorruptedPayload("trailing bytes in snapshot".into()));
    }
    Ok(WalSnapshotData {
        wal_seq,
        timestamp_ms,
        base_state,
        hand_commands,
        applied_billing_ticks,
        applied_ledger_grants,
        seed_proofs,
    })
}

/// Encodes, compresses, and seals a snapshot under `cipher` with AAD bound to `(table_id, wal_seq)`.
pub fn encode_sealed_snapshot(
    data: &WalSnapshotData,
    cipher: &dyn WalCipher,
    nonce: [u8; 12],
) -> Result<Vec<u8>, WalError> {
    let encoded = encode_snapshot(data)?;
    let aad = snapshot_aad(data.base_state.table_id, data.wal_seq);
    cipher.seal(&aad, nonce, &encoded)
}

/// Opens and decodes an encrypted snapshot produced by [`encode_sealed_snapshot`].
pub fn decode_sealed_snapshot(
    table_id: TableId,
    wal_seq: u64,
    bytes: &[u8],
    cipher: &dyn WalCipher,
) -> Result<WalSnapshotData, WalError> {
    let aad = snapshot_aad(table_id, wal_seq);
    let plaintext = cipher.open(&aad, bytes)?;
    decode_snapshot(&plaintext)
}

fn snapshot_aad(table_id: TableId, wal_seq: u64) -> [u8; 16] {
    let mut aad = [0u8; 16];
    aad[..8].copy_from_slice(&table_id.0.to_le_bytes());
    aad[8..].copy_from_slice(&wal_seq.to_le_bytes());
    aad
}

/// Encodes a single [`WalEntry`] into a length-prefixed, CRC32-protected frame.
pub fn encode_wal_frame(entry: &WalEntry) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(&WAL_FRAME_MAGIC_V3);
    write_u64(&mut payload, entry.table_id.0);
    write_u64(&mut payload, entry.wal_seq);
    write_u64(&mut payload, entry.timestamp_ms);
    write_wal_payload(&mut payload, &entry.payload);

    let mut frame = Vec::with_capacity(4 + payload.len() + 4);
    frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    frame.extend_from_slice(&payload);
    let crc = crc32(&payload);
    frame.extend_from_slice(&crc.to_le_bytes());
    frame
}

/// Decodes a sequence of framed [`WalEntry`] records from `bytes`.
///
/// If `truncate_partial_tail` is `true`, an incomplete or CRC-mismatched trailing frame
/// (such as from an interrupted crash write) is cleanly discarded; otherwise an error is returned.
pub fn decode_wal_frames(
    bytes: &[u8],
    truncate_partial_tail: bool,
) -> Result<Vec<WalEntry>, WalError> {
    let mut out = Vec::new();
    let mut offset = 0usize;
    while offset < bytes.len() {
        if bytes.len() - offset < 8 {
            if truncate_partial_tail {
                break;
            }
            return Err(WalError::CorruptedPayload("truncated WAL frame header".into()));
        }
        let len = u32::from_le_bytes([
            bytes[offset],
            bytes[offset + 1],
            bytes[offset + 2],
            bytes[offset + 3],
        ]) as usize;
        let payload_start = offset + 4;
        let Some(crc_start) = payload_start.checked_add(len) else {
            if truncate_partial_tail {
                break;
            }
            return Err(WalError::CorruptedPayload("WAL frame length overflow".into()));
        };
        let Some(frame_end) = crc_start.checked_add(4) else {
            if truncate_partial_tail {
                break;
            }
            return Err(WalError::CorruptedPayload("WAL frame length overflow".into()));
        };
        if frame_end > bytes.len() {
            if truncate_partial_tail {
                break;
            }
            return Err(WalError::CorruptedPayload("truncated WAL frame body".into()));
        }

        let payload = &bytes[payload_start..crc_start];
        let crc = u32::from_le_bytes([
            bytes[crc_start],
            bytes[crc_start + 1],
            bytes[crc_start + 2],
            bytes[crc_start + 3],
        ]);
        if crc32(payload) != crc {
            if truncate_partial_tail {
                break;
            }
            return Err(WalError::CorruptedPayload("WAL frame CRC32 mismatch".into()));
        }

        match decode_wal_entry_body(payload) {
            Ok(entry) => out.push(entry),
            Err(err) => {
                if truncate_partial_tail {
                    break;
                }
                return Err(err);
            }
        }
        offset = frame_end;
    }
    Ok(out)
}

fn decode_wal_entry_body(payload: &[u8]) -> Result<WalEntry, WalError> {
    let mut cur = Cursor::new(payload);
    let magic = cur.read_fixed::<4>()?;
    let version = if magic == WAL_FRAME_MAGIC_V3 {
        6
    } else if magic == WAL_FRAME_MAGIC_V2 {
        2
    } else if magic == WAL_FRAME_MAGIC_V1 {
        1
    } else {
        return Err(WalError::CorruptedPayload("invalid WAL frame magic".into()));
    };
    let table_id = TableId(cur.read_u64()?);
    let wal_seq = cur.read_u64()?;
    let timestamp_ms = cur.read_u64()?;
    let payload = read_wal_payload(&mut cur, version)?;
    if !cur.is_empty() {
        return Err(WalError::CorruptedPayload("trailing bytes in WAL entry".into()));
    }
    Ok(WalEntry {
        table_id,
        wal_seq,
        timestamp_ms,
        payload,
    })
}

// ============================================================================
// Pure-Rust Lossless Compression (LZ77 literal-run + backreference) & CRC32
// ============================================================================

/// Compresses `input` with a compact pure-Rust LZ77 stream (falling back to raw if no savings).
pub fn compress_bytes(input: &[u8]) -> Vec<u8> {
    let compressed = lz77_compress(input);
    if compressed.len() < input.len() {
        let mut out = Vec::with_capacity(5 + compressed.len());
        out.push(1);
        out.extend_from_slice(&(input.len() as u32).to_le_bytes());
        out.extend_from_slice(&compressed);
        out
    } else {
        let mut out = Vec::with_capacity(5 + input.len());
        out.push(0);
        out.extend_from_slice(&(input.len() as u32).to_le_bytes());
        out.extend_from_slice(input);
        out
    }
}

/// Decompresses bytes produced by [`compress_bytes`].
pub fn decompress_bytes(input: &[u8]) -> Result<Vec<u8>, WalError> {
    if input.len() < 5 {
        return Err(WalError::CorruptedPayload("compressed header too short".into()));
    }
    let mode = input[0];
    let orig_len = u32::from_le_bytes([input[1], input[2], input[3], input[4]]) as usize;
    if orig_len > MAX_SNAPSHOT_UNCOMPRESSED_LEN {
        return Err(WalError::CorruptedPayload(
            "snapshot exceeds maximum uncompressed size".into(),
        ));
    }
    let body = &input[5..];
    match mode {
        0 => {
            if body.len() != orig_len {
                return Err(WalError::CorruptedPayload("raw snapshot length mismatch".into()));
            }
            Ok(body.to_vec())
        }
        1 => lz77_decompress(body, orig_len),
        _ => Err(WalError::CorruptedPayload("unknown compression mode".into())),
    }
}

fn lz77_compress(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut literals = Vec::new();
    let mut i = 0usize;
    while i < input.len() {
        let mut best_dist = 0usize;
        let mut best_len = 0usize;
        let max_dist = i.min(u16::MAX as usize);
        let max_len = (input.len() - i).min(130);
        if max_len >= 3 {
            let mut d = 1usize;
            while d <= max_dist {
                if input[i - d] == input[i] && input[i - d + 1] == input[i + 1] {
                    let mut len = 2usize;
                    while len < max_len && input[i - d + len] == input[i + len] {
                        len += 1;
                    }
                    if len > best_len {
                        best_len = len;
                        best_dist = d;
                        if best_len == 130 {
                            break;
                        }
                    }
                }
                d += 1;
            }
        }

        if best_len >= 3 {
            flush_literals(&mut literals, &mut out);
            out.push(0x80 | ((best_len - 3) as u8));
            out.extend_from_slice(&(best_dist as u16).to_le_bytes());
            i += best_len;
        } else {
            literals.push(input[i]);
            if literals.len() == 128 {
                flush_literals(&mut literals, &mut out);
            }
            i += 1;
        }
    }
    flush_literals(&mut literals, &mut out);
    out
}

fn flush_literals(literals: &mut Vec<u8>, out: &mut Vec<u8>) {
    if !literals.is_empty() {
        out.push((literals.len() - 1) as u8);
        out.extend_from_slice(literals);
        literals.clear();
    }
}

fn lz77_decompress(body: &[u8], orig_len: usize) -> Result<Vec<u8>, WalError> {
    let mut out = Vec::with_capacity(orig_len);
    let mut idx = 0usize;
    while idx < body.len() {
        let token = body[idx];
        idx += 1;
        if (token & 0x80) == 0 {
            let run = (token as usize) + 1;
            if idx + run > body.len() || out.len() + run > orig_len {
                return Err(WalError::CorruptedPayload("corrupted literal run".into()));
            }
            out.extend_from_slice(&body[idx..idx + run]);
            idx += run;
        } else {
            let len = ((token & 0x7F) as usize) + 3;
            if idx + 2 > body.len() {
                return Err(WalError::CorruptedPayload("truncated match distance".into()));
            }
            let dist = u16::from_le_bytes([body[idx], body[idx + 1]]) as usize;
            idx += 2;
            if dist == 0 || dist > out.len() || out.len() + len > orig_len {
                return Err(WalError::CorruptedPayload("invalid match backreference".into()));
            }
            for _ in 0..len {
                let b = out[out.len() - dist];
                out.push(b);
            }
        }
    }
    if out.len() != orig_len {
        return Err(WalError::CorruptedPayload("decompressed length mismatch".into()));
    }
    Ok(out)
}

/// Computes standard IEEE 802.3 CRC32 checksum.
pub fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

// ============================================================================
// Primitive Binary Readers & Writers
// ============================================================================

struct Cursor<'a> {
    buf: &'a [u8],
}

impl<'a> Cursor<'a> {
    const fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }

    const fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    fn read_fixed<const N: usize>(&mut self) -> Result<[u8; N], WalError> {
        if self.buf.len() < N {
            return Err(WalError::CorruptedPayload("unexpected EOF".into()));
        }
        let (head, tail) = self.buf.split_at(N);
        self.buf = tail;
        let mut out = [0u8; N];
        out.copy_from_slice(head);
        Ok(out)
    }

    fn read_u8(&mut self) -> Result<u8, WalError> {
        Ok(self.read_fixed::<1>()?[0])
    }

    fn read_bool(&mut self) -> Result<bool, WalError> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(WalError::CorruptedPayload(format!("invalid bool byte {other}"))),
        }
    }

    fn read_u16(&mut self) -> Result<u16, WalError> {
        Ok(u16::from_le_bytes(self.read_fixed::<2>()?))
    }

    fn read_u32(&mut self) -> Result<u32, WalError> {
        Ok(u32::from_le_bytes(self.read_fixed::<4>()?))
    }

    fn read_u64(&mut self) -> Result<u64, WalError> {
        Ok(u64::from_le_bytes(self.read_fixed::<8>()?))
    }

    fn read_i64(&mut self) -> Result<i64, WalError> {
        Ok(i64::from_le_bytes(self.read_fixed::<8>()?))
    }

    fn read_len(&mut self) -> Result<usize, WalError> {
        let n = self.read_u32()? as usize;
        if n > MAX_COLLECTION_LEN {
            return Err(WalError::CorruptedPayload(format!(
                "collection length {n} exceeds limit"
            )));
        }
        Ok(n)
    }

    fn read_string(&mut self) -> Result<String, WalError> {
        let len = self.read_len()?;
        if self.buf.len() < len {
            return Err(WalError::CorruptedPayload("truncated string".into()));
        }
        let (head, tail) = self.buf.split_at(len);
        self.buf = tail;
        std::str::from_utf8(head)
            .map(str::to_owned)
            .map_err(|_| WalError::CorruptedPayload("invalid UTF-8 string".into()))
    }
}

fn write_u8(buf: &mut Vec<u8>, v: u8) {
    buf.push(v);
}

fn write_bool(buf: &mut Vec<u8>, v: bool) {
    buf.push(u8::from(v));
}

fn write_u16(buf: &mut Vec<u8>, v: u16) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn write_u32(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn write_u64(buf: &mut Vec<u8>, v: u64) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn write_i64(buf: &mut Vec<u8>, v: i64) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn write_string(buf: &mut Vec<u8>, s: &str) {
    write_u32(buf, s.len() as u32);
    buf.extend_from_slice(s.as_bytes());
}

fn write_opt<T, F: FnOnce(&mut Vec<u8>, &T)>(buf: &mut Vec<u8>, opt: Option<&T>, write_fn: F) {
    match opt {
        Some(v) => {
            write_bool(buf, true);
            write_fn(buf, v);
        }
        None => write_bool(buf, false),
    }
}

fn read_opt<'a, T, F: FnOnce(&mut Cursor<'a>) -> Result<T, WalError>>(
    cur: &mut Cursor<'a>,
    read_fn: F,
) -> Result<Option<T>, WalError> {
    if cur.read_bool()? {
        Ok(Some(read_fn(cur)?))
    } else {
        Ok(None)
    }
}

// ============================================================================
// Domain Struct Codecs
// ============================================================================

fn write_wal_payload(buf: &mut Vec<u8>, payload: &WalPayload) {
    match payload {
        WalPayload::TableCreated { club_id, config } => {
            write_u8(buf, 0);
            write_opt(buf, club_id.as_ref(), |b, id| write_u64(b, id.0));
            write_table_config(buf, config);
        }
        WalPayload::CommandWithSeed(cmd) => {
            write_u8(buf, 1);
            write_engine_command(buf, cmd);
        }
        WalPayload::BillingTick(tick_idx) => {
            write_u8(buf, 2);
            write_u64(buf, *tick_idx);
        }
        WalPayload::LedgerGrant(tx_id) => {
            write_u8(buf, 3);
            write_u64(buf, tx_id.0);
        }
        WalPayload::Scrubbed => {
            write_u8(buf, 4);
        }
        WalPayload::SeedCeremonyInputs { hand_id, proof } => {
            write_u8(buf, 5);
            write_u64(buf, hand_id.0);
            write_hand_seed_proof(buf, proof);
        }
    }
}

fn write_hand_seed_proof(buf: &mut Vec<u8>, proof: &poker_core::HandSeedProof) {
    write_string(buf, &proof.server_seed);
    write_string(buf, &proof.server_commit);
    write_string(buf, &proof.final_seed);
    write_u32(buf, proof.contributions.len() as u32);
    for c in &proof.contributions {
        write_u64(buf, c.player_id.0);
        write_u8(buf, c.seat);
        write_string(buf, &c.client_commit);
        write_opt(buf, c.client_secret.as_ref(), |b, s| write_string(b, s));
        write_bool(buf, c.verified);
    }
}

fn read_hand_seed_proof(cur: &mut Cursor<'_>) -> Result<poker_core::HandSeedProof, WalError> {
    let server_seed = cur.read_string()?;
    let server_commit = cur.read_string()?;
    let final_seed = cur.read_string()?;
    let count = cur.read_len()?;
    let mut contributions = Vec::with_capacity(count);
    for _ in 0..count {
        let player_id = poker_core::UserId(cur.read_u64()?);
        let seat = cur.read_u8()?;
        let client_commit = cur.read_string()?;
        let client_secret = read_opt(cur, Cursor::read_string)?;
        let verified = cur.read_bool()?;
        contributions.push(poker_core::SeedContribution {
            player_id,
            seat,
            client_commit,
            client_secret,
            verified,
        });
    }
    Ok(poker_core::HandSeedProof {
        server_seed,
        server_commit,
        final_seed,
        contributions,
    })
}

fn read_wal_payload(cur: &mut Cursor<'_>, version: u8) -> Result<WalPayload, WalError> {
    match cur.read_u8()? {
        0 => {
            let club_id = read_opt(cur, |c| Ok(ClubId(c.read_u64()?)))?;
            let config = read_table_config(cur, version)?;
            Ok(WalPayload::TableCreated { club_id, config })
        }
        1 => Ok(WalPayload::CommandWithSeed(read_engine_command(
            cur, version,
        )?)),
        2 => Ok(WalPayload::BillingTick(cur.read_u64()?)),
        3 => Ok(WalPayload::LedgerGrant(TransferId(cur.read_u64()?))),
        4 => Ok(WalPayload::Scrubbed),
        5 => {
            let hand_id = poker_core::HandId(cur.read_u64()?);
            let proof = read_hand_seed_proof(cur)?;
            Ok(WalPayload::SeedCeremonyInputs { hand_id, proof })
        }
        other => Err(WalError::CorruptedPayload(format!(
            "unknown WalPayload tag {other}"
        ))),
    }
}

fn variant_to_u8(v: Variant) -> u8 {
    match v {
        Variant::Nlh => 0,
        Variant::Plo4 => 1,
        Variant::Roe => 2,
        Variant::Plo5 => 3,
    }
}

fn variant_from_u8(v: u8) -> Result<Variant, WalError> {
    match v {
        0 => Ok(Variant::Nlh),
        1 => Ok(Variant::Plo4),
        2 => Ok(Variant::Roe),
        3 => Ok(Variant::Plo5),
        other => Err(WalError::CorruptedPayload(format!("invalid variant {other}"))),
    }
}

fn write_table_config(buf: &mut Vec<u8>, cfg: &TableConfig) {
    write_u8(buf, variant_to_u8(cfg.variant));
    write_u8(buf, cfg.max_seats);
    write_u64(buf, cfg.small_blind);
    write_u64(buf, cfg.big_blind);
    write_u64(buf, cfg.ante);
    write_bool(buf, cfg.big_blind_ante);
    write_u64(buf, cfg.min_buyin);
    write_u64(buf, cfg.max_buyin);
    write_opt(buf, cfg.action_clock_ms.as_ref(), |b, v| write_u64(b, *v));
    write_u64(buf, cfg.timebank_initial_ms);
    write_u32(buf, cfg.timebank_replenish_hands);
    write_u64(buf, cfg.disconnect_grace_ms);
    write_bool(buf, cfg.allow_utg_straddle);
    write_bool(buf, cfg.allow_mississippi_straddle);
    write_bool(buf, cfg.allow_run_it_twice);
    write_opt(buf, cfg.bomb_pot_rule.as_ref(), |b, rule| match rule {
        BombPotRule::Manual { ante, double_board } => {
            write_u8(b, 0);
            write_u64(b, *ante);
            write_bool(b, *double_board);
        }
        BombPotRule::EveryNHands {
            n,
            ante,
            double_board,
        } => {
            write_u8(b, 1);
            write_u32(b, *n);
            write_u64(b, *ante);
            write_bool(b, *double_board);
        }
    });
    write_bool(buf, cfg.allow_rabbit_hunt);
    write_bool(buf, cfg.require_buyin_approval);
    write_u8(buf, cfg.timebank_max_chips);
    write_u16(buf, cfg.club_pool_bps);
    write_u64(buf, cfg.club_pool_cap_chips);
    write_bool(buf, cfg.club_pool_no_flop_no_drop);
    write_bool(buf, cfg.tournament_mode);
}

fn read_table_config(cur: &mut Cursor<'_>, version: u8) -> Result<TableConfig, WalError> {
    let variant = variant_from_u8(cur.read_u8()?)?;
    let max_seats = cur.read_u8()?;
    let small_blind = cur.read_u64()?;
    let big_blind = cur.read_u64()?;
    let ante = cur.read_u64()?;
    let big_blind_ante = cur.read_bool()?;
    let min_buyin = cur.read_u64()?;
    let max_buyin = cur.read_u64()?;
    let action_clock_ms = read_opt(cur, Cursor::read_u64)?;
    let timebank_initial_ms = cur.read_u64()?;
    let timebank_replenish_hands = cur.read_u32()?;
    let disconnect_grace_ms = cur.read_u64()?;
    let allow_utg_straddle = cur.read_bool()?;
    let allow_mississippi_straddle = cur.read_bool()?;
    let allow_run_it_twice = cur.read_bool()?;
    let bomb_pot_rule = read_opt(cur, |c| match c.read_u8()? {
        0 => Ok(BombPotRule::Manual {
            ante: c.read_u64()?,
            double_board: c.read_bool()?,
        }),
        1 => Ok(BombPotRule::EveryNHands {
            n: c.read_u32()?,
            ante: c.read_u64()?,
            double_board: c.read_bool()?,
        }),
        other => Err(WalError::CorruptedPayload(format!(
            "invalid bomb pot rule tag {other}"
        ))),
    })?;
    let allow_rabbit_hunt = cur.read_bool()?;
    let (require_buyin_approval, timebank_max_chips) = if version >= 2 {
        (cur.read_bool()?, cur.read_u8()?)
    } else {
        (false, if timebank_initial_ms > 0 { 3 } else { 0 })
    };
    let (club_pool_bps, club_pool_cap_chips, club_pool_no_flop_no_drop) = if version >= 5 {
        (cur.read_u16()?, cur.read_u64()?, cur.read_bool()?)
    } else {
        (0, 0, true)
    };
    let tournament_mode = if version >= 6 { cur.read_bool()? } else { false };

    Ok(TableConfig {
        variant,
        max_seats,
        small_blind,
        big_blind,
        ante,
        big_blind_ante,
        min_buyin,
        max_buyin,
        action_clock_ms,
        timebank_initial_ms,
        timebank_max_chips,
        timebank_replenish_hands,
        disconnect_grace_ms,
        allow_utg_straddle,
        allow_mississippi_straddle,
        allow_run_it_twice,
        bomb_pot_rule,
        allow_rabbit_hunt,
        require_buyin_approval,
        club_pool_bps,
        club_pool_cap_chips,
        club_pool_no_flop_no_drop,
        tournament_mode,
    })
}

fn write_bet_action(buf: &mut Vec<u8>, action: &BetAction) {
    match action {
        BetAction::Fold => write_u8(buf, 0),
        BetAction::Check => write_u8(buf, 1),
        BetAction::Call => write_u8(buf, 2),
        BetAction::Bet(amt) => {
            write_u8(buf, 3);
            write_u64(buf, *amt);
        }
        BetAction::RaiseTo(amt) => {
            write_u8(buf, 4);
            write_u64(buf, *amt);
        }
    }
}

fn read_bet_action(cur: &mut Cursor<'_>) -> Result<BetAction, WalError> {
    match cur.read_u8()? {
        0 => Ok(BetAction::Fold),
        1 => Ok(BetAction::Check),
        2 => Ok(BetAction::Call),
        3 => Ok(BetAction::Bet(cur.read_u64()?)),
        4 => Ok(BetAction::RaiseTo(cur.read_u64()?)),
        other => Err(WalError::CorruptedPayload(format!(
            "invalid BetAction tag {other}"
        ))),
    }
}

fn write_pre_action(buf: &mut Vec<u8>, pa: &PreAction) {
    match pa {
        PreAction::None => write_u8(buf, 0),
        PreAction::CheckOrFold => write_u8(buf, 1),
        PreAction::Check => write_u8(buf, 2),
        PreAction::Call { expected_bet } => {
            write_u8(buf, 3);
            write_u64(buf, *expected_bet);
        }
        PreAction::Fold => write_u8(buf, 4),
        PreAction::CallAny => write_u8(buf, 5),
    }
}

fn read_pre_action(cur: &mut Cursor<'_>) -> Result<PreAction, WalError> {
    match cur.read_u8()? {
        0 => Ok(PreAction::None),
        1 => Ok(PreAction::CheckOrFold),
        2 => Ok(PreAction::Check),
        3 => Ok(PreAction::Call {
            expected_bet: cur.read_u64()?,
        }),
        4 => Ok(PreAction::Fold),
        5 => Ok(PreAction::CallAny),
        other => Err(WalError::CorruptedPayload(format!(
            "invalid PreAction tag {other}"
        ))),
    }
}

fn write_show_mask(buf: &mut Vec<u8>, mask: &ShowMask) {
    match mask {
        ShowMask::None => write_u8(buf, 0),
        ShowMask::First => write_u8(buf, 1),
        ShowMask::Second => write_u8(buf, 2),
        ShowMask::Both => write_u8(buf, 3),
        ShowMask::Custom(bits) => {
            write_u8(buf, 4);
            write_u8(buf, *bits);
        }
    }
}

fn read_show_mask(cur: &mut Cursor<'_>) -> Result<ShowMask, WalError> {
    match cur.read_u8()? {
        0 => Ok(ShowMask::None),
        1 => Ok(ShowMask::First),
        2 => Ok(ShowMask::Second),
        3 => Ok(ShowMask::Both),
        4 => Ok(ShowMask::Custom(cur.read_u8()?)),
        other => Err(WalError::CorruptedPayload(format!(
            "invalid ShowMask tag {other}"
        ))),
    }
}

fn write_engine_command(buf: &mut Vec<u8>, cmd: &EngineCommand) {
    match cmd {
        EngineCommand::SeatPlayer {
            player_id,
            display_name,
            seat,
            buyin,
            now_ms,
        } => {
            write_u8(buf, 0);
            write_u64(buf, player_id.0);
            write_string(buf, display_name);
            write_u8(buf, *seat);
            write_u64(buf, *buyin);
            write_u64(buf, *now_ms);
        }
        EngineCommand::StandUp { player_id, now_ms } => {
            write_u8(buf, 1);
            write_u64(buf, player_id.0);
            write_u64(buf, *now_ms);
        }
        EngineCommand::SetSitOut {
            player_id,
            sitting_out,
            now_ms,
        } => {
            write_u8(buf, 2);
            write_u64(buf, player_id.0);
            write_bool(buf, *sitting_out);
            write_u64(buf, *now_ms);
        }
        EngineCommand::SetStraddle {
            player_id,
            enabled,
            now_ms,
        } => {
            write_u8(buf, 3);
            write_u64(buf, player_id.0);
            write_bool(buf, *enabled);
            write_u64(buf, *now_ms);
        }
        EngineCommand::QueueBombPot {
            ante,
            double_board,
            now_ms,
        } => {
            write_u8(buf, 4);
            write_opt(buf, ante.as_ref(), |b, v| write_u64(b, *v));
            write_opt(buf, double_board.as_ref(), |b, v| write_bool(b, *v));
            write_u64(buf, *now_ms);
        }
        EngineCommand::JoinWaitlist {
            player_id,
            display_name,
            now_ms,
        } => {
            write_u8(buf, 5);
            write_u64(buf, player_id.0);
            write_string(buf, display_name);
            write_u64(buf, *now_ms);
        }
        EngineCommand::ClaimWaitlistSeat {
            player_id,
            seat,
            buyin,
            now_ms,
        } => {
            write_u8(buf, 6);
            write_u64(buf, player_id.0);
            write_u8(buf, *seat);
            write_u64(buf, *buyin);
            write_u64(buf, *now_ms);
        }
        EngineCommand::ApplyStackGrant {
            player_id,
            amount,
            grant_id,
            source,
            now_ms,
        } => {
            if *source == poker_core::StackGrantSource::External {
                write_u8(buf, 7);
                write_u64(buf, player_id.0);
                write_u64(buf, *amount);
                write_u64(buf, grant_id.0);
                write_u64(buf, *now_ms);
            } else {
                write_u8(buf, 25);
                write_u64(buf, player_id.0);
                write_u64(buf, *amount);
                write_u64(buf, grant_id.0);
                write_u8(buf, 1);
                write_u64(buf, *now_ms);
            }
        }
        EngineCommand::AdjustStack {
            seat,
            delta,
            reason,
            now_ms,
        } => {
            write_u8(buf, 8);
            write_u8(buf, *seat);
            write_i64(buf, *delta);
            write_string(buf, reason);
            write_u64(buf, *now_ms);
        }
        EngineCommand::StartHand {
            rng_seed,
            force_bomb_pot,
            now_ms,
        } => {
            write_u8(buf, 9);
            buf.extend_from_slice(rng_seed);
            write_bool(buf, *force_bomb_pot);
            write_u64(buf, *now_ms);
        }
        EngineCommand::PlayerAction {
            player_id,
            turn_token,
            action,
            now_ms,
        } => {
            write_u8(buf, 10);
            write_u64(buf, player_id.0);
            write_u64(buf, *turn_token);
            write_bet_action(buf, action);
            write_u64(buf, *now_ms);
        }
        EngineCommand::SetPreAction {
            player_id,
            pre_action,
            now_ms,
        } => {
            write_u8(buf, 11);
            write_u64(buf, player_id.0);
            write_pre_action(buf, pre_action);
            write_u64(buf, *now_ms);
        }
        EngineCommand::RespondRunItTwice {
            player_id,
            accept,
            now_ms,
        } => {
            write_u8(buf, 12);
            write_u64(buf, player_id.0);
            write_bool(buf, *accept);
            write_u64(buf, *now_ms);
        }
        EngineCommand::ShowCards {
            player_id,
            mask,
            now_ms,
        } => {
            write_u8(buf, 13);
            write_u64(buf, player_id.0);
            write_show_mask(buf, mask);
            write_u64(buf, *now_ms);
        }
        EngineCommand::RequestRabbitHunt { player_id, now_ms } => {
            write_u8(buf, 14);
            write_u64(buf, player_id.0);
            write_u64(buf, *now_ms);
        }
        EngineCommand::SetConnectionState {
            player_id,
            connected,
            now_ms,
        } => {
            write_u8(buf, 15);
            write_u64(buf, player_id.0);
            write_bool(buf, *connected);
            write_u64(buf, *now_ms);
        }
        EngineCommand::PauseTable { reason, now_ms } => {
            write_u8(buf, 16);
            write_string(buf, reason);
            write_u64(buf, *now_ms);
        }
        EngineCommand::ResumeTable { now_ms } => {
            write_u8(buf, 17);
            write_u64(buf, *now_ms);
        }
        EngineCommand::UpdateRules {
            next_config,
            now_ms,
        } => {
            write_u8(buf, 18);
            write_table_config(buf, next_config);
            write_u64(buf, *now_ms);
        }
        EngineCommand::Tick { now_ms } => {
            write_u8(buf, 19);
            write_u64(buf, *now_ms);
        }
        EngineCommand::ManagerKick {
            player_id,
            expected_seat,
            now_ms,
        } => {
            write_u8(buf, 20);
            write_u64(buf, player_id.0);
            write_opt(buf, expected_seat.as_ref(), |b, v| write_u8(b, *v));
            write_u64(buf, *now_ms);
        }
        EngineCommand::ActivateTimebank {
            player_id,
            hand_id,
            turn_token,
            now_ms,
        } => {
            write_u8(buf, 21);
            write_u64(buf, player_id.0);
            write_u64(buf, *hand_id);
            write_u64(buf, *turn_token);
            write_u64(buf, *now_ms);
        }
        EngineCommand::ClearFinishedHand { now_ms } => {
            write_u8(buf, 22);
            write_u64(buf, *now_ms);
        }
        EngineCommand::UpdateBlinds {
            small_blind,
            big_blind,
            ante,
            big_blind_ante,
            now_ms,
        } => {
            write_u8(buf, 23);
            write_u64(buf, *small_blind);
            write_u64(buf, *big_blind);
            write_u64(buf, *ante);
            write_bool(buf, *big_blind_ante);
            write_u64(buf, *now_ms);
        }
        EngineCommand::SetPauseAfterHand { paused, now_ms } => {
            write_u8(buf, 24);
            write_bool(buf, *paused);
            write_u64(buf, *now_ms);
        }
    }
}

fn read_engine_command(cur: &mut Cursor<'_>, version: u8) -> Result<EngineCommand, WalError> {
    match cur.read_u8()? {
        0 => Ok(EngineCommand::SeatPlayer {
            player_id: UserId(cur.read_u64()?),
            display_name: cur.read_string()?,
            seat: cur.read_u8()?,
            buyin: cur.read_u64()?,
            now_ms: cur.read_u64()?,
        }),
        1 => Ok(EngineCommand::StandUp {
            player_id: UserId(cur.read_u64()?),
            now_ms: cur.read_u64()?,
        }),
        2 => Ok(EngineCommand::SetSitOut {
            player_id: UserId(cur.read_u64()?),
            sitting_out: cur.read_bool()?,
            now_ms: cur.read_u64()?,
        }),
        3 => Ok(EngineCommand::SetStraddle {
            player_id: UserId(cur.read_u64()?),
            enabled: cur.read_bool()?,
            now_ms: cur.read_u64()?,
        }),
        4 => Ok(EngineCommand::QueueBombPot {
            ante: read_opt(cur, Cursor::read_u64)?,
            double_board: read_opt(cur, Cursor::read_bool)?,
            now_ms: cur.read_u64()?,
        }),
        5 => Ok(EngineCommand::JoinWaitlist {
            player_id: UserId(cur.read_u64()?),
            display_name: cur.read_string()?,
            now_ms: cur.read_u64()?,
        }),
        6 => Ok(EngineCommand::ClaimWaitlistSeat {
            player_id: UserId(cur.read_u64()?),
            seat: cur.read_u8()?,
            buyin: cur.read_u64()?,
            now_ms: cur.read_u64()?,
        }),
        7 => Ok(EngineCommand::ApplyStackGrant {
            player_id: UserId(cur.read_u64()?),
            amount: cur.read_u64()?,
            grant_id: GrantId(cur.read_u64()?),
            source: poker_core::StackGrantSource::External,
            now_ms: cur.read_u64()?,
        }),
        8 => Ok(EngineCommand::AdjustStack {
            seat: cur.read_u8()?,
            delta: cur.read_i64()?,
            reason: cur.read_string()?,
            now_ms: cur.read_u64()?,
        }),
        9 => Ok(EngineCommand::StartHand {
            rng_seed: cur.read_fixed::<32>()?,
            force_bomb_pot: cur.read_bool()?,
            now_ms: cur.read_u64()?,
        }),
        10 => Ok(EngineCommand::PlayerAction {
            player_id: UserId(cur.read_u64()?),
            turn_token: cur.read_u64()?,
            action: read_bet_action(cur)?,
            now_ms: cur.read_u64()?,
        }),
        11 => Ok(EngineCommand::SetPreAction {
            player_id: UserId(cur.read_u64()?),
            pre_action: read_pre_action(cur)?,
            now_ms: cur.read_u64()?,
        }),
        12 => Ok(EngineCommand::RespondRunItTwice {
            player_id: UserId(cur.read_u64()?),
            accept: cur.read_bool()?,
            now_ms: cur.read_u64()?,
        }),
        13 => Ok(EngineCommand::ShowCards {
            player_id: UserId(cur.read_u64()?),
            mask: read_show_mask(cur)?,
            now_ms: cur.read_u64()?,
        }),
        14 => Ok(EngineCommand::RequestRabbitHunt {
            player_id: UserId(cur.read_u64()?),
            now_ms: cur.read_u64()?,
        }),
        15 => Ok(EngineCommand::SetConnectionState {
            player_id: UserId(cur.read_u64()?),
            connected: cur.read_bool()?,
            now_ms: cur.read_u64()?,
        }),
        16 => Ok(EngineCommand::PauseTable {
            reason: cur.read_string()?,
            now_ms: cur.read_u64()?,
        }),
        17 => Ok(EngineCommand::ResumeTable {
            now_ms: cur.read_u64()?,
        }),
        18 => Ok(EngineCommand::UpdateRules {
            next_config: read_table_config(cur, version)?,
            now_ms: cur.read_u64()?,
        }),
        19 => Ok(EngineCommand::Tick {
            now_ms: cur.read_u64()?,
        }),
        20 => Ok(EngineCommand::ManagerKick {
            player_id: UserId(cur.read_u64()?),
            expected_seat: read_opt(cur, Cursor::read_u8)?,
            now_ms: cur.read_u64()?,
        }),
        21 => Ok(EngineCommand::ActivateTimebank {
            player_id: UserId(cur.read_u64()?),
            hand_id: cur.read_u64()?,
            turn_token: cur.read_u64()?,
            now_ms: cur.read_u64()?,
        }),
        22 => Ok(EngineCommand::ClearFinishedHand {
            now_ms: cur.read_u64()?,
        }),
        23 => Ok(EngineCommand::UpdateBlinds {
            small_blind: cur.read_u64()?,
            big_blind: cur.read_u64()?,
            ante: cur.read_u64()?,
            big_blind_ante: cur.read_bool()?,
            now_ms: cur.read_u64()?,
        }),
        24 => Ok(EngineCommand::SetPauseAfterHand {
            paused: cur.read_bool()?,
            now_ms: cur.read_u64()?,
        }),
        25 => {
            let player_id = UserId(cur.read_u64()?);
            let amount = cur.read_u64()?;
            let grant_id = GrantId(cur.read_u64()?);
            let source = match cur.read_u8()? {
                0 => poker_core::StackGrantSource::External,
                1 => poker_core::StackGrantSource::TournamentInternal,
                other => {
                    return Err(WalError::CorruptedPayload(format!(
                        "invalid StackGrantSource tag {other}"
                    )));
                }
            };
            let now_ms = cur.read_u64()?;
            Ok(EngineCommand::ApplyStackGrant {
                player_id,
                amount,
                grant_id,
                source,
                now_ms,
            })
        }
        other => Err(WalError::CorruptedPayload(format!(
            "invalid EngineCommand tag {other}"
        ))),
    }
}

fn write_table_state_base(buf: &mut Vec<u8>, state: &TableState) {
    write_u64(buf, state.table_id.0);
    write_opt(buf, state.club_id.as_ref(), |b, id| write_u64(b, id.0));
    write_table_config(buf, &state.config);
    write_opt(buf, state.pending_config.as_ref(), write_table_config);
    write_u8(
        buf,
        match state.phase {
            TablePhase::WaitingForHand => 0,
            TablePhase::Betting => 1,
            TablePhase::AwaitingRitConsent => 2,
            TablePhase::BetweenHands => 3,
        },
    );
    write_bool(buf, state.paused);
    write_opt(buf, state.pause_reason.as_ref(), |b, s| write_string(b, s));
    write_u32(buf, state.seats.len() as u32);
    for slot in &state.seats {
        write_opt(buf, slot.as_ref(), write_seat_state);
    }
    write_u32(buf, state.waitlist.len() as u32);
    for entry in &state.waitlist {
        write_waitlist_entry(buf, entry);
    }
    write_opt(buf, state.dealer_seat.as_ref(), |b, s| write_u8(b, *s));
    write_u64(buf, state.hand_counter);
    write_u64(buf, state.next_turn_token);
    write_opt(buf, state.queued_bomb_pot.as_ref(), |b, q| {
        write_u64(b, q.ante);
        write_bool(b, q.double_board);
    });
    let mut grants: Vec<u64> = state.applied_grants.iter().map(|g| g.0).collect();
    grants.sort_unstable();
    write_u32(buf, grants.len() as u32);
    for g in grants {
        write_u64(buf, g);
    }
    write_u64(buf, state.total_in);
    write_u64(buf, state.total_out);
    write_u64(buf, state.rit_offer_timeout_ms);
    write_u64(buf, state.waitlist_claim_timeout_ms);
    write_u8(buf, variant_to_u8(state.roe_current_variant));
    write_opt(buf, state.roe_orbit_anchor_seat.as_ref(), |b, s| {
        write_u8(b, *s)
    });
    write_u64(buf, state.rathole_cooldown_ms);
    write_u32(buf, state.rathole_records.len() as u32);
    for (&uid, rec) in &state.rathole_records {
        write_u64(buf, uid.0);
        write_u64(buf, rec.required_min_buyin);
        write_u64(buf, rec.expires_at_ms);
    }
    write_u32(buf, state.table_player_net.len() as u32);
    for (&uid, &net) in &state.table_player_net {
        write_u64(buf, uid.0);
        write_i64(buf, net);
    }
    write_u64(buf, state.club_pool_collected);
    write_opt(buf, state.pending_blinds.as_ref(), |b, pb| {
        write_u64(b, pb.small_blind);
        write_u64(b, pb.big_blind);
        write_u64(b, pb.ante);
        write_bool(b, pb.big_blind_ante);
    });
    write_bool(buf, state.pause_after_hand);
    write_u32(buf, state.saved_timebanks.len() as u32);
    for (&uid, &(chips, ms)) in &state.saved_timebanks {
        write_u64(buf, uid.0);
        write_u8(buf, chips);
        write_u64(buf, ms);
    }
    write_u32(buf, state.disconnect_grace_history.len() as u32);
    for (&uid, timestamps) in &state.disconnect_grace_history {
        write_u64(buf, uid.0);
        write_u32(buf, timestamps.len() as u32);
        for &ts in timestamps {
            write_u64(buf, ts);
        }
    }
    write_opt(buf, state.paused_at_ms.as_ref(), |b, v| write_u64(b, *v));
}

fn read_table_state_base(cur: &mut Cursor<'_>, version: u8) -> Result<TableState, WalError> {
    let table_id = TableId(cur.read_u64()?);
    let club_id = read_opt(cur, |c| Ok(ClubId(c.read_u64()?)))?;
    let config = read_table_config(cur, version)?;
    let pending_config = read_opt(cur, |c| read_table_config(c, version))?;
    let phase = match cur.read_u8()? {
        0 => TablePhase::WaitingForHand,
        1 => TablePhase::Betting,
        2 => TablePhase::AwaitingRitConsent,
        3 => TablePhase::BetweenHands,
        other => return Err(WalError::CorruptedPayload(format!("invalid TablePhase {other}"))),
    };
    let paused = cur.read_bool()?;
    let pause_reason = read_opt(cur, Cursor::read_string)?;
    let seat_len = cur.read_len()?;
    let mut seats = Vec::with_capacity(seat_len);
    for _ in 0..seat_len {
        seats.push(read_opt(cur, |c| read_seat_state(c, version, &config))?);
    }
    let waitlist_len = cur.read_len()?;
    let mut waitlist = VecDeque::with_capacity(waitlist_len);
    for _ in 0..waitlist_len {
        waitlist.push_back(read_waitlist_entry(cur)?);
    }
    let dealer_seat = read_opt(cur, Cursor::read_u8)?;
    let hand_counter = cur.read_u64()?;
    let next_turn_token = cur.read_u64()?;
    let queued_bomb_pot = read_opt(cur, |c| {
        Ok(QueuedBombPot {
            ante: c.read_u64()?,
            double_board: c.read_bool()?,
        })
    })?;
    let grant_len = cur.read_len()?;
    let mut applied_grants = HashSet::with_capacity(grant_len);
    for _ in 0..grant_len {
        applied_grants.insert(GrantId(cur.read_u64()?));
    }
    let total_in = cur.read_u64()?;
    let total_out = cur.read_u64()?;
    let rit_offer_timeout_ms = cur.read_u64()?;
    let waitlist_claim_timeout_ms = cur.read_u64()?;
    let (roe_current_variant, roe_orbit_anchor_seat) = if version >= 2 {
        (
            variant_from_u8(cur.read_u8()?)?,
            read_opt(cur, Cursor::read_u8)?,
        )
    } else {
        (
            if config.variant.is_roe() {
                Variant::Nlh
            } else {
                config.variant
            },
            None,
        )
    };

    let (rathole_cooldown_ms, rathole_records, table_player_net) = if version >= 4 {
        let cooldown = cur.read_u64()?;
        let rec_len = cur.read_len()?;
        let mut records = std::collections::BTreeMap::new();
        for _ in 0..rec_len {
            let uid = UserId(cur.read_u64()?);
            let required_min_buyin = cur.read_u64()?;
            let expires_at_ms = cur.read_u64()?;
            records.insert(
                uid,
                poker_core::state::RatholeRecord {
                    required_min_buyin,
                    expires_at_ms,
                },
            );
        }
        let net_len = cur.read_len()?;
        let mut net_map = std::collections::BTreeMap::new();
        for _ in 0..net_len {
            let uid = UserId(cur.read_u64()?);
            let net = cur.read_i64()?;
            net_map.insert(uid, net);
        }
        (cooldown, records, net_map)
    } else {
        (
            poker_core::types::DEFAULT_RATHOLE_COOLDOWN_MS,
            std::collections::BTreeMap::new(),
            std::collections::BTreeMap::new(),
        )
    };

    let club_pool_collected = if version >= 5 { cur.read_u64()? } else { 0 };
    let (pending_blinds, pause_after_hand) = if version >= 6 {
        let pb = read_opt(cur, |c| {
            Ok(PendingBlinds {
                small_blind: c.read_u64()?,
                big_blind: c.read_u64()?,
                ante: c.read_u64()?,
                big_blind_ante: c.read_bool()?,
            })
        })?;
        let pah = cur.read_bool()?;
        (pb, pah)
    } else {
        (None, false)
    };

    let saved_timebanks = if version >= 7 {
        let len = cur.read_len()?;
        let mut map = std::collections::BTreeMap::new();
        for _ in 0..len {
            let uid = UserId(cur.read_u64()?);
            let chips = cur.read_u8()?;
            let ms = cur.read_u64()?;
            map.insert(uid, (chips, ms));
        }
        map
    } else {
        std::collections::BTreeMap::new()
    };

    let (disconnect_grace_history, paused_at_ms) = if version >= 8 {
        let len = cur.read_len()?;
        let mut map = std::collections::BTreeMap::new();
        for _ in 0..len {
            let uid = UserId(cur.read_u64()?);
            let ts_len = cur.read_len()?;
            let mut timestamps = Vec::with_capacity(ts_len);
            for _ in 0..ts_len {
                timestamps.push(cur.read_u64()?);
            }
            map.insert(uid, timestamps);
        }
        let paused_at = read_opt(cur, Cursor::read_u64)?;
        (map, paused_at)
    } else {
        (std::collections::BTreeMap::new(), None)
    };

    Ok(TableState {
        table_id,
        club_id,
        config,
        roe_current_variant,
        roe_orbit_anchor_seat,
        pending_config,
        pending_blinds,
        pause_after_hand,
        hand_starting_stacks: std::collections::BTreeMap::new(),
        phase,
        paused,
        pause_reason,
        seats,
        waitlist,
        dealer_seat,
        hand_counter,
        next_turn_token,
        hand: None,
        queued_bomb_pot,
        last_hand: None,
        applied_grants,
        total_in,
        total_out,
        rit_offer_timeout_ms,
        waitlist_claim_timeout_ms,
        rathole_cooldown_ms,
        rathole_records,
        table_player_net,
        club_pool_collected,
        saved_timebanks,
        paused_at_ms,
        disconnect_grace_history,
    })
}

fn write_seat_state(buf: &mut Vec<u8>, s: &SeatState) {
    write_u64(buf, s.player_id.0);
    write_string(buf, &s.display_name);
    write_u64(buf, s.stack);
    write_u64(buf, s.pending_topup);
    write_u64(buf, s.street_bet);
    write_u64(buf, s.total_committed);
    write_bool(buf, s.sitting_out);
    write_bool(buf, s.leaving_after_hand);
    write_bool(buf, s.straddle_enabled);
    write_bool(buf, s.connected);
    write_u64(buf, s.timebank_ms);
    write_bool(buf, s.in_hand);
    write_u64(buf, s.hand_starting_stack);
    write_bool(buf, s.folded);
    write_bool(buf, s.all_in);
    write_bool(buf, s.acted_this_round);
    write_bool(buf, s.acted_on_full_raise);
    write_u32(buf, s.hole_cards.len() as u32);
    for &c in &s.hole_cards {
        write_u8(buf, c.0);
    }
    write_u8(buf, s.revealed_mask);
    write_opt(buf, s.pre_action.as_ref(), write_pre_action);
    write_u8(buf, s.timebank_chips);
    write_u8(buf, s.consecutive_timeouts);
    write_u8(buf, s.offline_hands_missed);
    write_opt(buf, s.disconnected_since_ms.as_ref(), |b, v| write_u64(b, *v));
    write_opt(buf, s.sitting_out_since_ms.as_ref(), |b, v| write_u64(b, *v));
    write_u64(buf, s.session_chips_in);
    write_u64(buf, s.session_chips_out_offset);
    write_u32(buf, s.session_hands_played);
}

fn read_seat_state(
    cur: &mut Cursor<'_>,
    version: u8,
    config: &TableConfig,
) -> Result<SeatState, WalError> {
    let player_id = UserId(cur.read_u64()?);
    let display_name = cur.read_string()?;
    let stack = cur.read_u64()?;
    let pending_topup = cur.read_u64()?;
    let street_bet = cur.read_u64()?;
    let total_committed = cur.read_u64()?;
    let sitting_out = cur.read_bool()?;
    let leaving_after_hand = cur.read_bool()?;
    let straddle_enabled = cur.read_bool()?;
    let connected = cur.read_bool()?;
    let timebank_ms = cur.read_u64()?;
    let in_hand = cur.read_bool()?;
    let hand_starting_stack = cur.read_u64()?;
    let folded = cur.read_bool()?;
    let all_in = cur.read_bool()?;
    let acted_this_round = cur.read_bool()?;
    let acted_on_full_raise = cur.read_bool()?;
    let card_len = cur.read_len()?;
    let mut hole_cards = Vec::with_capacity(card_len);
    for _ in 0..card_len {
        let raw = cur.read_u8()?;
        let card = Card::from_u8(raw)
            .map_err(|e| WalError::CorruptedPayload(format!("invalid card byte: {e}")))?;
        hole_cards.push(card);
    }
    let revealed_mask = cur.read_u8()?;
    let pre_action = read_opt(cur, read_pre_action)?;
    let timebank_chips = if version >= 2 {
        cur.read_u8()?
    } else if config.timebank_initial_ms > 0 && timebank_ms > 0 {
        timebank_ms
            .div_ceil(config.timebank_initial_ms)
            .min(u64::from(config.timebank_max_chips)) as u8
    } else {
        0
    };
    let (consecutive_timeouts, offline_hands_missed) = if version >= 3 {
        (cur.read_u8()?, cur.read_u8()?)
    } else {
        (0, 0)
    };
    let (disconnected_since_ms, sitting_out_since_ms) = if version >= 8 {
        (
            read_opt(cur, Cursor::read_u64)?,
            read_opt(cur, Cursor::read_u64)?,
        )
    } else {
        (None, None)
    };
    let (session_chips_in, session_chips_out_offset, session_hands_played) = if version >= 4 {
        (cur.read_u64()?, cur.read_u64()?, cur.read_u32()?)
    } else {
        (stack.saturating_add(pending_topup), 0, 0)
    };

    Ok(SeatState {
        player_id,
        display_name,
        stack,
        pending_topup,
        street_bet,
        total_committed,
        sitting_out,
        leaving_after_hand,
        straddle_enabled,
        connected,
        timebank_ms,
        timebank_chips,
        in_hand,
        hand_starting_stack,
        folded,
        all_in,
        acted_this_round,
        acted_on_full_raise,
        hole_cards,
        revealed_mask,
        pre_action,
        consecutive_timeouts,
        offline_hands_missed,
        disconnected_since_ms,
        sitting_out_since_ms,
        session_chips_in,
        session_chips_out_offset,
        session_hands_played,
    })
}

fn write_waitlist_entry(buf: &mut Vec<u8>, w: &WaitlistEntry) {
    write_u64(buf, w.player_id.0);
    write_string(buf, &w.display_name);
    write_u64(buf, w.joined_at_ms);
    write_opt(buf, w.offered_at_ms.as_ref(), |b, v| write_u64(b, *v));
    write_opt(buf, w.claim_deadline_ms.as_ref(), |b, v| write_u64(b, *v));
}

fn read_waitlist_entry(cur: &mut Cursor<'_>) -> Result<WaitlistEntry, WalError> {
    Ok(WaitlistEntry {
        player_id: UserId(cur.read_u64()?),
        display_name: cur.read_string()?,
        joined_at_ms: cur.read_u64()?,
        offered_at_ms: read_opt(cur, Cursor::read_u64)?,
        claim_deadline_ms: read_opt(cur, Cursor::read_u64)?,
    })
}

#[cfg(test)]
mod v4_ledger_snapshot_tests {
    use super::*;

    #[test]
    fn v4_snapshot_preserves_session_ledger_and_rathole_state() {
        let cfg = TableConfig {
            variant: Variant::Nlh,
            max_seats: 6,
            small_blind: 10,
            big_blind: 20,
            ante: 0,
            big_blind_ante: false,
            min_buyin: 400,
            max_buyin: 2_000,
            action_clock_ms: Some(15_000),
            timebank_initial_ms: 15_000,
            timebank_max_chips: 4,
            timebank_replenish_hands: 10,
            disconnect_grace_ms: 30_000,
            allow_utg_straddle: false,
            allow_mississippi_straddle: false,
            allow_run_it_twice: true,
            allow_rabbit_hunt: true,
            bomb_pot_rule: None,
            require_buyin_approval: false,
            club_pool_bps: 0,
            club_pool_cap_chips: 0,
            club_pool_no_flop_no_drop: true,
            tournament_mode: false,
        };
        let mut state = TableState::new(TableId(99), None, cfg).expect("table");
        let p1 = UserId(1);
        let p2 = UserId(2);
        apply(
            &mut state,
            EngineCommand::SeatPlayer {
                player_id: p1,
                display_name: "Winner".into(),
                seat: 0,
                buyin: 1_000,
                now_ms: 1_000,
            },
        )
        .expect("seat p1");
        apply(
            &mut state,
            EngineCommand::SeatPlayer {
                player_id: p2,
                display_name: "Loser".into(),
                seat: 1,
                buyin: 1_000,
                now_ms: 1_001,
            },
        )
        .expect("seat p2");
        apply(
            &mut state,
            EngineCommand::StartHand {
                rng_seed: [9u8; 32],
                force_bomb_pot: false,
                now_ms: 2_000,
            },
        )
        .expect("start hand");
        let acting_seat = state.hand.as_ref().unwrap().acting_seat.unwrap();
        let acting_uid = state.seats[acting_seat as usize].as_ref().unwrap().player_id;
        let turn_token = state.hand.as_ref().unwrap().turn_token;
        apply(
            &mut state,
            EngineCommand::PlayerAction {
                player_id: acting_uid,
                turn_token,
                action: BetAction::Fold,
                now_ms: 2_500,
            },
        )
        .expect("fold");
        apply(
            &mut state,
            EngineCommand::StandUp {
                player_id: p2,
                now_ms: 3_000,
            },
        )
        .expect("p2 stand");
        // Snapshot base_state must have hand = None, last_hand = None.
        state.last_hand = None;

        let seat0_before = state.seats[0].as_ref().unwrap().clone();
        let snap = WalSnapshotData {
            wal_seq: 10,
            timestamp_ms: 3_500,
            base_state: state.clone(),
            hand_commands: Vec::new(),
            applied_billing_ticks: BTreeSet::new(),
            applied_ledger_grants: BTreeSet::new(),
            seed_proofs: std::collections::BTreeMap::new(),
        };
        let encoded = encode_snapshot(&snap).expect("encode");
        let decoded = decode_snapshot(&encoded).expect("decode");
        let seat0_after = decoded.base_state.seats[0].as_ref().unwrap();

        assert_eq!(seat0_after.session_chips_in, seat0_before.session_chips_in);
        assert_eq!(
            seat0_after.session_chips_out_offset,
            seat0_before.session_chips_out_offset
        );
        assert_eq!(
            seat0_after.session_hands_played,
            seat0_before.session_hands_played
        );
        assert_eq!(seat0_after.stack, seat0_before.stack);
        assert_ne!(
            seat0_after.stack, seat0_after.session_chips_in,
            "stack should differ from original buy-in after winning/losing blinds"
        );
        assert_eq!(decoded.base_state.rathole_records, state.rathole_records);
    }
}
