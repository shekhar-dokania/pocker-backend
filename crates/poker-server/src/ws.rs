//! Pure-Rust RFC 6455 binary WebSocket server framing, HTTP parser, and bounded outbound queue.

use std::collections::{HashMap, VecDeque};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Condvar, Mutex};

use poker_proto::{
    NeedsSnapshotResync, ProtoMessage, ServerEnvelope, ServerPayload, SessionNotice,
    SessionNoticeKind, OUTBOUND_SOCKET_QUEUE_BOUND,
};
use serde::{Deserialize, Serialize};
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt,
};
use tokio::sync::Notify;

const WS_MAGIC_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// Maximum accepted WebSocket payload size (`1 MiB`).
pub const MAX_WS_PAYLOAD_BYTES: usize = 1024 * 1024;

/// Default server-initiated WebSocket Ping keepalive interval (`8s`), well below
/// Fly.io's 60s proxy idle timeout and fast enough to detect half-open mobile drops.
pub const DEFAULT_WS_KEEPALIVE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(8);

/// Resolve the active WebSocket Ping keepalive interval (defaults to [`DEFAULT_WS_KEEPALIVE_INTERVAL`]).
///
/// Honors `POKER_WS_PING_INTERVAL_MS` (minimum `50ms`, maximum `30_000ms`) for tuning/tests.
pub fn ws_keepalive_interval() -> std::time::Duration {
    std::env::var("POKER_WS_PING_INTERVAL_MS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(|ms| std::time::Duration::from_millis(ms.clamp(50, 30_000)))
        .unwrap_or(DEFAULT_WS_KEEPALIVE_INTERVAL)
}

/// Parsed HTTP/1.1 request head + optional body.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HttpRequest {
    /// HTTP method (`GET`, `POST`, etc.).
    pub method: String,
    /// Raw request target including query string.
    pub target: String,
    /// Path component without query string.
    pub path: String,
    /// Query string (without leading `?`).
    pub query: String,
    /// Lowercase header map.
    pub headers: HashMap<String, String>,
    /// Optional request body bytes.
    pub body: Vec<u8>,
}

/// Read an HTTP/1.1 request from `stream`. Returns `Ok(None)` on clean EOF before headers.
pub fn read_http_request<R: Read>(reader: &mut BufReader<R>) -> io::Result<Option<HttpRequest>> {
    let mut request_line = String::new();
    let n = reader.read_line(&mut request_line)?;
    if n == 0 {
        return Ok(None);
    }
    let trimmed = request_line.trim_end_matches(['\r', '\n']);
    if trimmed.is_empty() {
        return Ok(None);
    }
    let mut parts = trimmed.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HTTP method"))?
        .to_ascii_uppercase();
    let target = parts
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HTTP target"))?
        .to_owned();

    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_owned(), q.to_owned()),
        None => (target.clone(), String::new()),
    };

    let mut headers = HashMap::new();
    loop {
        let mut line = String::new();
        let bytes_read = reader.read_line(&mut line)?;
        if bytes_read == 0 {
            break;
        }
        let line_trim = line.trim_end_matches(['\r', '\n']);
        if line_trim.is_empty() {
            break;
        }
        if let Some((k, v)) = line_trim.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }

    let content_len = headers
        .get("content-length")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(0)
        .min(MAX_WS_PAYLOAD_BYTES);

    let mut body = vec![0u8; content_len];
    if content_len > 0 {
        reader.read_exact(&mut body)?;
    }

    Ok(Some(HttpRequest {
        method,
        target,
        path,
        query,
        headers,
        body,
    }))
}

/// Write a complete HTTP/1.1 response.
pub fn write_http_response<W: Write>(
    writer: &mut W,
    status: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
) -> io::Result<()> {
    write!(
        writer,
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )?;
    writer.write_all(body)?;
    writer.flush()
}

/// Returns `true` if the HTTP request is an RFC 6455 WebSocket upgrade request.
pub fn is_ws_upgrade(req: &HttpRequest) -> bool {
    req.headers
        .get("upgrade")
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
        && req.headers.contains_key("sec-websocket-key")
}

/// Compute `Sec-WebSocket-Accept` from the client's `Sec-WebSocket-Key`.
pub fn compute_ws_accept_key(client_key: &str) -> String {
    let mut input = Vec::with_capacity(client_key.len() + WS_MAGIC_GUID.len());
    input.extend_from_slice(client_key.trim().as_bytes());
    input.extend_from_slice(WS_MAGIC_GUID.as_bytes());
    let digest = sha1(&input);
    base64_encode(&digest)
}

/// Complete the RFC 6455 HTTP 101 Switching Protocols handshake.
pub fn send_ws_handshake<W: Write>(writer: &mut W, req: &HttpRequest) -> io::Result<()> {
    let key = req
        .headers
        .get("sec-websocket-key")
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing Sec-WebSocket-Key"))?;
    let accept = compute_ws_accept_key(key);
    write!(
        writer,
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    )?;
    writer.flush()
}

/// RFC 6455 frame opcodes.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum WsOpcode {
    /// Continuation frame (`0x0`).
    Continuation = 0x0,
    /// UTF-8 text frame (`0x1`).
    Text = 0x1,
    /// Binary payload frame (`0x2`).
    Binary = 0x2,
    /// Connection close frame (`0x8`).
    Close = 0x8,
    /// Heartbeat ping frame (`0x9`).
    Ping = 0x9,
    /// Heartbeat pong frame (`0xA`).
    Pong = 0xA,
}

impl WsOpcode {
    fn from_u8(v: u8) -> io::Result<Self> {
        match v {
            0x0 => Ok(Self::Continuation),
            0x1 => Ok(Self::Text),
            0x2 => Ok(Self::Binary),
            0x8 => Ok(Self::Close),
            0x9 => Ok(Self::Ping),
            0xA => Ok(Self::Pong),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported WS opcode {other:#x}"),
            )),
        }
    }
}

/// Decoded RFC 6455 WebSocket message (reassembled across continuation frames if fragmented).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WsMessage {
    /// Message opcode (`Binary`, `Text`, `Close`, `Ping`, `Pong`).
    pub opcode: WsOpcode,
    /// Unmasked message payload bytes.
    pub payload: Vec<u8>,
}

/// Read one complete RFC 6455 WebSocket message (handling masking and fragmentation).
///
/// Returns `Ok(None)` on clean EOF.
pub fn read_ws_message<R: Read>(reader: &mut R) -> io::Result<Option<WsMessage>> {
    let mut fragmented_opcode: Option<WsOpcode> = None;
    let mut buf: Vec<u8> = Vec::new();

    loop {
        let mut head = [0u8; 2];
        match reader.read_exact(&mut head) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof && fragmented_opcode.is_none() => {
                return Ok(None);
            }
            Err(e) => return Err(e),
        }

        let fin = (head[0] & 0x80) != 0;
        let opcode = WsOpcode::from_u8(head[0] & 0x0F)?;
        let masked = (head[1] & 0x80) != 0;
        let mut len = u64::from(head[1] & 0x7F);

        if len == 126 {
            let mut ext = [0u8; 2];
            reader.read_exact(&mut ext)?;
            len = u64::from(u16::from_be_bytes(ext));
        } else if len == 127 {
            let mut ext = [0u8; 8];
            reader.read_exact(&mut ext)?;
            len = u64::from_be_bytes(ext);
        }

        if len as usize > MAX_WS_PAYLOAD_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "WS frame exceeds MAX_WS_PAYLOAD_BYTES",
            ));
        }

        let mut mask_key = [0u8; 4];
        if masked {
            reader.read_exact(&mut mask_key)?;
        }

        let mut payload = vec![0u8; len as usize];
        if !payload.is_empty() {
            reader.read_exact(&mut payload)?;
            if masked {
                for (i, b) in payload.iter_mut().enumerate() {
                    *b ^= mask_key[i % 4];
                }
            }
        }

        // Control frames may be interleaved between fragmented data frames.
        if matches!(opcode, WsOpcode::Close | WsOpcode::Ping | WsOpcode::Pong) {
            return Ok(Some(WsMessage { opcode, payload }));
        }

        if opcode == WsOpcode::Continuation {
            if fragmented_opcode.is_none() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected WS continuation frame",
                ));
            }
            if buf.len() + payload.len() > MAX_WS_PAYLOAD_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "fragmented WS message exceeds limit",
                ));
            }
            buf.extend_from_slice(&payload);
            if fin {
                let op = fragmented_opcode.take().unwrap_or(WsOpcode::Binary);
                return Ok(Some(WsMessage {
                    opcode: op,
                    payload: buf,
                }));
            }
        } else if fin {
            return Ok(Some(WsMessage { opcode, payload }));
        } else {
            fragmented_opcode = Some(opcode);
            buf.extend_from_slice(&payload);
        }
    }
}

/// Encode and write a server-to-client (unmasked) RFC 6455 WebSocket frame.
pub fn write_ws_frame<W: Write>(
    writer: &mut W,
    opcode: WsOpcode,
    payload: &[u8],
) -> io::Result<()> {
    let mut header = Vec::with_capacity(10);
    header.push(0x80 | (opcode as u8));
    let len = payload.len();
    if len < 126 {
        header.push(len as u8);
    } else if len <= u16::MAX as usize {
        header.push(126);
        header.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        header.push(127);
        header.extend_from_slice(&(len as u64).to_be_bytes());
    }
    writer.write_all(&header)?;
    if !payload.is_empty() {
        writer.write_all(payload)?;
    }
    writer.flush()
}

/// Encode a server-to-client WebSocket binary frame into bytes without writing directly to a socket.
pub fn encode_ws_binary_frame(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(10 + payload.len());
    out.push(0x80 | (WsOpcode::Binary as u8));
    let len = payload.len();
    if len < 126 {
        out.push(len as u8);
    } else if len <= u16::MAX as usize {
        out.push(126);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }
    out.extend_from_slice(payload);
    out
}

/// Outbound item delivered to a WebSocket writer thread.
#[derive(Clone, Debug)]
pub enum OutboundItem {
    /// Raw WebSocket frame (`opcode`, `payload`).
    Frame(WsOpcode, Vec<u8>),
    /// Gracefully close the socket after writing any preceding frames.
    Close,
}

#[derive(Default)]
struct OutboundInner {
    queue: VecDeque<OutboundItem>,
    closed: bool,
    needs_resync: bool,
}

/// Bounded per-socket outbound queue (`OUTBOUND_SOCKET_QUEUE_BOUND = 32` frames).
///
/// Ensures slow/stalled clients never block the single-writer `TableActor`.
/// On queue overflow, clears stale queued deltas and pushes a `NeedsSnapshotResync` notice.
#[derive(Clone)]
pub struct BoundedWsOutbound {
    inner: Arc<(Mutex<OutboundInner>, Condvar)>,
    notify: Arc<Notify>,
    bound: usize,
}

impl BoundedWsOutbound {
    /// Create a bounded outbound queue with capacity `OUTBOUND_SOCKET_QUEUE_BOUND` (`32`).
    pub fn new() -> Self {
        Self::with_bound(OUTBOUND_SOCKET_QUEUE_BOUND)
    }

    /// Create a bounded outbound queue with a custom capacity (for backpressure testing).
    pub fn with_bound(bound: usize) -> Self {
        Self {
            inner: Arc::new((Mutex::new(OutboundInner::default()), Condvar::new())),
            notify: Arc::new(Notify::new()),
            bound: bound.max(1),
        }
    }

    /// Non-blocking enqueue of a [`ServerEnvelope`].
    ///
    /// Returns `true` if queued normally, or `false` if the queue overflowed and was switched
    /// to `NeedsSnapshotResync`.
    pub fn push_envelope(&self, env: &ServerEnvelope) -> bool {
        let bytes = env.encode_to_vec();
        let (lock, cv) = &*self.inner;
        let mut guard = lock.lock().expect("outbound mutex poisoned");
        if guard.closed {
            return false;
        }
        if guard.queue.len() >= self.bound {
            // Backpressure triggered: drop queued stale deltas and signal NeedsSnapshotResync.
            guard.queue.clear();
            guard.needs_resync = true;
            let notice = ServerEnvelope::new(
                env.server_seq,
                env.server_time_ms,
                ServerPayload::Notice(SessionNotice {
                    notice: Some(SessionNoticeKind::NeedsSnapshotResync(
                        NeedsSnapshotResync {
                            expected_seq: env.server_seq,
                        },
                    )),
                }),
            );
            guard.queue.push_back(OutboundItem::Frame(
                WsOpcode::Binary,
                notice.encode_to_vec(),
            ));
            cv.notify_one();
            self.notify.notify_one();
            return false;
        }
        guard
            .queue
            .push_back(OutboundItem::Frame(WsOpcode::Binary, bytes));
        cv.notify_one();
        self.notify.notify_one();
        true
    }

    /// Non-blocking enqueue of a UTF-8 JSON text frame (used for Club Tournament events).
    ///
    /// Never triggers `NeedsSnapshotResync` overflow clearing of binary table deltas.
    /// When `critical` is `true`, allows a small headroom beyond `bound` so important events
    /// such as `TournamentTableMoved` or `TournamentFinished` are not dropped under burst traffic.
    pub fn push_text(&self, text: &str, critical: bool) -> bool {
        let (lock, cv) = &*self.inner;
        let mut guard = lock.lock().expect("outbound mutex poisoned");
        if guard.closed {
            return false;
        }
        let max_len = if critical {
            self.bound.saturating_add(16)
        } else {
            self.bound
        };
        if guard.queue.len() >= max_len {
            return false;
        }
        guard
            .queue
            .push_back(OutboundItem::Frame(WsOpcode::Text, text.as_bytes().to_vec()));
        cv.notify_one();
        self.notify.notify_one();
        true
    }

    /// Non-blocking enqueue of a control frame (e.g. Pong).
    pub fn push_control(&self, opcode: WsOpcode, payload: Vec<u8>) {
        let (lock, cv) = &*self.inner;
        let mut guard = lock.lock().expect("outbound mutex poisoned");
        if guard.closed {
            return;
        }
        if guard.queue.len() >= self.bound {
            guard.queue.pop_front();
        }
        guard.queue.push_back(OutboundItem::Frame(opcode, payload));
        cv.notify_one();
        self.notify.notify_one();
    }

    /// Signal socket close after draining currently queued frames.
    pub fn close(&self) {
        let (lock, cv) = &*self.inner;
        let mut guard = lock.lock().expect("outbound mutex poisoned");
        guard.closed = true;
        guard.queue.push_back(OutboundItem::Close);
        cv.notify_all();
        self.notify.notify_waiters();
    }

    /// Check whether this connection experienced queue overflow and needs snapshot resync.
    pub fn take_needs_resync(&self) -> bool {
        let (lock, _) = &*self.inner;
        let mut guard = lock.lock().expect("outbound mutex poisoned");
        let v = guard.needs_resync;
        guard.needs_resync = false;
        v
    }

    /// Current number of queued items.
    pub fn len(&self) -> usize {
        let (lock, _) = &*self.inner;
        lock.lock().expect("outbound mutex poisoned").queue.len()
    }

    /// Returns `true` if the outbound queue is empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Pop the next outbound item, blocking until one is available.
    pub fn pop_blocking(&self) -> OutboundItem {
        let (lock, cv) = &*self.inner;
        let mut guard = lock.lock().expect("outbound mutex poisoned");
        loop {
            if let Some(item) = guard.queue.pop_front() {
                return item;
            }
            if guard.closed {
                return OutboundItem::Close;
            }
            guard = cv.wait(guard).expect("outbound mutex poisoned");
        }
    }

    /// Pop the next outbound item asynchronously for Tokio writer tasks.
    pub async fn pop_async(&self) -> OutboundItem {
        loop {
            let notified = self.notify.notified();
            {
                let (lock, _) = &*self.inner;
                let mut guard = lock.lock().expect("outbound mutex poisoned");
                if let Some(item) = guard.queue.pop_front() {
                    return item;
                }
                if guard.closed {
                    return OutboundItem::Close;
                }
            }
            notified.await;
        }
    }
}

/// Async version of [`read_http_request`] over any Tokio buffered reader.
pub async fn read_http_request_async<R: AsyncBufRead + Unpin>(
    reader: &mut R,
) -> io::Result<Option<HttpRequest>> {
    let mut request_line = String::new();
    let n = reader.read_line(&mut request_line).await?;
    if n == 0 {
        return Ok(None);
    }
    let trimmed = request_line.trim_end_matches(['\r', '\n']);
    if trimmed.is_empty() {
        return Ok(None);
    }
    let mut parts = trimmed.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HTTP method"))?
        .to_ascii_uppercase();
    let target = parts
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HTTP target"))?
        .to_owned();

    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_owned(), q.to_owned()),
        None => (target.clone(), String::new()),
    };

    let mut headers = HashMap::new();
    loop {
        let mut line = String::new();
        let bytes_read = reader.read_line(&mut line).await?;
        if bytes_read == 0 {
            break;
        }
        let line_trim = line.trim_end_matches(['\r', '\n']);
        if line_trim.is_empty() {
            break;
        }
        if let Some((k, v)) = line_trim.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }

    let content_len = headers
        .get("content-length")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(0)
        .min(MAX_WS_PAYLOAD_BYTES);

    let mut body = vec![0u8; content_len];
    if content_len > 0 {
        reader.read_exact(&mut body).await?;
    }

    Ok(Some(HttpRequest {
        method,
        target,
        path,
        query,
        headers,
        body,
    }))
}

/// Async version of [`write_http_response`].
pub async fn write_http_response_async<W: AsyncWrite + Unpin>(
    writer: &mut W,
    status: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
) -> io::Result<()> {
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    writer.write_all(head.as_bytes()).await?;
    if !body.is_empty() {
        writer.write_all(body).await?;
    }
    writer.flush().await
}

/// Async RFC 6455 HTTP 101 Switching Protocols handshake.
pub async fn send_ws_handshake_async<W: AsyncWrite + Unpin>(
    writer: &mut W,
    req: &HttpRequest,
) -> io::Result<()> {
    let key = req
        .headers
        .get("sec-websocket-key")
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing Sec-WebSocket-Key"))?;
    let accept = compute_ws_accept_key(key);
    let head = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    writer.write_all(head.as_bytes()).await?;
    writer.flush().await
}

/// Async version of [`read_ws_message`].
pub async fn read_ws_message_async<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> io::Result<Option<WsMessage>> {
    let mut fragmented_opcode: Option<WsOpcode> = None;
    let mut buf: Vec<u8> = Vec::new();

    loop {
        let mut head = [0u8; 2];
        match reader.read_exact(&mut head).await {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof && fragmented_opcode.is_none() => {
                return Ok(None);
            }
            Err(e) => return Err(e),
        }

        let fin = (head[0] & 0x80) != 0;
        let opcode = WsOpcode::from_u8(head[0] & 0x0F)?;
        let masked = (head[1] & 0x80) != 0;
        let mut len = u64::from(head[1] & 0x7F);

        if len == 126 {
            let mut ext = [0u8; 2];
            reader.read_exact(&mut ext).await?;
            len = u64::from(u16::from_be_bytes(ext));
        } else if len == 127 {
            let mut ext = [0u8; 8];
            reader.read_exact(&mut ext).await?;
            len = u64::from_be_bytes(ext);
        }

        if len as usize > MAX_WS_PAYLOAD_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "WS frame exceeds MAX_WS_PAYLOAD_BYTES",
            ));
        }

        let mut mask_key = [0u8; 4];
        if masked {
            reader.read_exact(&mut mask_key).await?;
        }

        let mut payload = vec![0u8; len as usize];
        if !payload.is_empty() {
            reader.read_exact(&mut payload).await?;
            if masked {
                for (i, b) in payload.iter_mut().enumerate() {
                    *b ^= mask_key[i % 4];
                }
            }
        }

        if matches!(opcode, WsOpcode::Close | WsOpcode::Ping | WsOpcode::Pong) {
            return Ok(Some(WsMessage { opcode, payload }));
        }

        if opcode == WsOpcode::Continuation {
            if fragmented_opcode.is_none() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected WS continuation frame",
                ));
            }
            if buf.len() + payload.len() > MAX_WS_PAYLOAD_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "fragmented WS message exceeds limit",
                ));
            }
            buf.extend_from_slice(&payload);
            if fin {
                let op = fragmented_opcode.take().unwrap_or(WsOpcode::Binary);
                return Ok(Some(WsMessage {
                    opcode: op,
                    payload: buf,
                }));
            }
        } else if fin {
            return Ok(Some(WsMessage { opcode, payload }));
        } else {
            fragmented_opcode = Some(opcode);
            buf.extend_from_slice(&payload);
        }
    }
}

/// Async version of [`write_ws_frame`].
pub async fn write_ws_frame_async<W: AsyncWrite + Unpin>(
    writer: &mut W,
    opcode: WsOpcode,
    payload: &[u8],
) -> io::Result<()> {
    let mut header = Vec::with_capacity(10);
    header.push(0x80 | (opcode as u8));
    let len = payload.len();
    if len < 126 {
        header.push(len as u8);
    } else if len <= u16::MAX as usize {
        header.push(126);
        header.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        header.push(127);
        header.extend_from_slice(&(len as u64).to_be_bytes());
    }
    writer.write_all(&header).await?;
    if !payload.is_empty() {
        writer.write_all(payload).await?;
    }
    writer.flush().await
}

/// Spawn an async Tokio writer loop for `writer` reading from `outbound`.
pub fn spawn_ws_writer_async<W: AsyncWrite + Unpin + Send + 'static>(
    mut writer: W,
    outbound: BoundedWsOutbound,
) -> tokio::task::JoinHandle<()> {
    crate::executor::spawn_task(async move {
        loop {
            match outbound.pop_async().await {
                OutboundItem::Frame(opcode, payload) => {
                    if write_ws_frame_async(&mut writer, opcode, &payload)
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                OutboundItem::Close => {
                    let _ = write_ws_frame_async(&mut writer, WsOpcode::Close, &[]).await;
                    let _ = writer.shutdown().await;
                    break;
                }
            }
        }
    })
}

impl Default for BoundedWsOutbound {
    fn default() -> Self {
        Self::new()
    }
}

/// Spawn a dedicated writer loop for `stream` reading from `outbound`.
pub fn spawn_ws_writer(
    mut stream: TcpStream,
    outbound: BoundedWsOutbound,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || loop {
        match outbound.pop_blocking() {
            OutboundItem::Frame(opcode, payload) => {
                if write_ws_frame(&mut stream, opcode, &payload).is_err() {
                    break;
                }
            }
            OutboundItem::Close => {
                let _ = write_ws_frame(&mut stream, WsOpcode::Close, &[]);
                let _ = stream.shutdown(std::net::Shutdown::Both);
                break;
            }
        }
    })
}

/// Pure-Rust SHA-1 digest (used exclusively for RFC 6455 `Sec-WebSocket-Accept`).
pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDCu32),
                _ => (b ^ c ^ d, 0xCA62_C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }

        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

/// Standard Base64 encoder with `=` padding.
pub fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// JSON WebSocket text envelope for Club Tournament real-time events.
///
/// Mirrors [`ServerEnvelope`]'s `server_seq` + `server_time_ms` + tagged payload layout
/// while traveling over `WsOpcode::Text` so existing binary protobuf table clients remain
/// unaffected.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TournamentWsEnvelope {
    /// Monotonic tournament event sequence number.
    pub server_seq: u64,
    /// Server UTC timestamp in Unix epoch milliseconds.
    pub server_time_ms: u64,
    /// Owning tournament ID.
    pub tournament_id: u64,
    /// Tagged tournament event (`type` + `payload`).
    #[serde(flatten)]
    pub event: TournamentWsEvent,
}

impl TournamentWsEnvelope {
    /// Construct a new [`TournamentWsEnvelope`].
    #[must_use]
    pub const fn new(
        server_seq: u64,
        server_time_ms: u64,
        tournament_id: u64,
        event: TournamentWsEvent,
    ) -> Self {
        Self {
            server_seq,
            server_time_ms,
            tournament_id,
            event,
        }
    }

    /// Encode this envelope as a compact JSON string.
    #[must_use]
    pub fn to_json_string(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| "{}".to_owned())
    }
}

/// Tagged tournament WebSocket server event variants.
///
/// **Privacy invariant:** Club Pool fields (`club_pool_chips`, `club_pool_entry_bps`,
/// `total_buyin_collected`) are NEVER included in broadcast WS payloads.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "payload")]
pub enum TournamentWsEvent {
    /// Periodic or state-change tournament HUD clock/blind/field update.
    TournamentHudUpdate {
        /// Tournament status (`registering`, `running`, `on_break`, `hand_for_hand`, `paused`, `finished`, `cancelled`).
        status: String,
        /// Current 1-based playing level number.
        current_level: u32,
        /// Current 0-based index into `blind_levels`.
        current_level_idx: u32,
        /// Whether the current level is a break.
        is_break: bool,
        /// Current small blind (`0` on break).
        small_blind: u64,
        /// Current big blind (`0` on break).
        big_blind: u64,
        /// Current ante (`0` if none).
        ante: u64,
        /// Whether Big Blind Ante applies.
        big_blind_ante: bool,
        /// Next playing small blind (if available).
        next_small_blind: Option<u64>,
        /// Next playing big blind (if available).
        next_big_blind: Option<u64>,
        /// Next playing ante (if available).
        next_ante: Option<u64>,
        /// Next playing BBA flag (if available).
        next_big_blind_ante: Option<bool>,
        /// Remaining milliseconds in the current level or break.
        level_remaining_ms: u64,
        /// Number of currently seated (active) players.
        players_remaining: u32,
        /// Total entries purchased (including re-entries).
        total_entries: u32,
        /// Number of currently active child tables.
        active_tables: u32,
        /// Average chip stack across remaining players.
        avg_stack: u64,
        /// Net virtual prize pool chips (excludes Club Pool and bounty pool).
        prize_pool_chips: u64,
        /// Whether late registration is closed.
        late_reg_closed: bool,
        /// Whether the tournament is currently on the bubble in Hand-for-Hand mode.
        hand_for_hand: bool,
        /// Paid position count.
        paid_places: u32,
        /// Number of entries currently pending director approval.
        #[serde(default)]
        pending_entries: u32,
    },
    /// Player was moved to a new table/seat during balancing or table break.
    TournamentTableMoved {
        /// Moved player user ID.
        user_id: u64,
        /// Source child table ID.
        from_table_id: u64,
        /// Source seat index.
        from_seat: u8,
        /// Destination child table ID.
        to_table_id: u64,
        /// Destination table number (1-based).
        to_table_number: u32,
        /// Destination seat index.
        to_seat: u8,
        /// Current tournament stack preserved across the move.
        stack_chips: u64,
        /// Whether the destination table is the Final Table.
        is_final_table: bool,
        /// Human-readable reason (`balance`, `table_break`, `final_table`).
        reason: String,
    },
    /// Synchronized tournament break has started.
    TournamentBreakStarted {
        /// Break duration in seconds.
        duration_secs: u64,
        /// Remaining break time in milliseconds.
        remaining_ms: u64,
        /// Whether this break was manually called by a director.
        manual: bool,
        /// Message displayed to players.
        message: String,
    },
    /// Synchronized tournament break has ended and play resumed.
    TournamentBreakEnded {
        /// Resumed 1-based level number.
        current_level: u32,
        /// Small blind for the resumed level.
        small_blind: u64,
        /// Big blind for the resumed level.
        big_blind: u64,
        /// Ante for the resumed level.
        ante: u64,
        /// Big Blind Ante flag for the resumed level.
        big_blind_ante: bool,
    },
    /// Director broadcast announcement (max 160 chars).
    TournamentAnnouncement {
        /// Announcement text.
        message: String,
        /// Actor user ID of the Club Owner/Manager who sent the announcement.
        actor_user_id: u64,
    },
    /// A player was eliminated (Out) from the tournament.
    TournamentEliminated {
        /// Eliminated player user ID.
        user_id: u64,
        /// Eliminated player display name.
        display_name: String,
        /// Child table ID where elimination occurred.
        table_id: u64,
        /// Seat vacated.
        seat: u8,
        /// Tentative or final placement (`1` = winner).
        finish_rank: Option<u32>,
        /// Sorted user IDs of eliminators.
        eliminated_by: Vec<u64>,
        /// Total locked bounty chips awarded across eliminators on this knockout.
        bounty_locked_chips: u64,
        /// Total progressive head bounty added across eliminators on this knockout.
        bounty_head_added_chips: u64,
        /// Remaining seated players after this elimination.
        players_remaining: u32,
        /// Whether the eliminated player is still eligible to re-enter.
        can_reenter: bool,
    },
    /// Tournament finished and final payouts are locked.
    TournamentFinished {
        /// Winner user ID.
        winner_user_id: u64,
        /// Winner display name.
        winner_display_name: String,
        /// Winner chip prize from the virtual prize pool.
        winner_payout_chips: u64,
        /// Winner cumulative bounties won (including own retained head bounty).
        winner_bounties_won_chips: u64,
        /// Net virtual prize pool chips distributed.
        prize_pool_chips: u64,
        /// Total entries purchased (including re-entries).
        total_entries: u32,
    },
}
