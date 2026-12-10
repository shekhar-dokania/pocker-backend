//! Pure-Rust RFC 6455 WebSocket client/frame codec and minimal HTTP/1.1 helper.
//!
//! Built strictly on `std::net` with zero external crates.io dependencies and
//! `#![forbid(unsafe_code)]`.

use std::fmt;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::time::Duration;

use poker_proto::{ClientEnvelope, ProtoError, ProtoMessage, ServerEnvelope};

/// RFC 6455 WebSocket handshake GUID appended to `Sec-WebSocket-Key`.
pub const WS_HANDSHAKE_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// RFC 6455 WebSocket frame opcode.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[repr(u8)]
pub enum WsOpcode {
    /// Continuation frame (`0x0`).
    Continuation = 0x0,
    /// UTF-8 text frame (`0x1`).
    Text = 0x1,
    /// Binary frame (`0x2`).
    Binary = 0x2,
    /// Connection close control frame (`0x8`).
    Close = 0x8,
    /// Heartbeat ping control frame (`0x9`).
    Ping = 0x9,
    /// Heartbeat pong control frame (`0xA`).
    Pong = 0xA,
}

impl WsOpcode {
    /// Converts a raw 4-bit opcode nibble into [`WsOpcode`].
    pub const fn from_u8(byte: u8) -> Option<Self> {
        match byte & 0x0F {
            0x0 => Some(Self::Continuation),
            0x1 => Some(Self::Text),
            0x2 => Some(Self::Binary),
            0x8 => Some(Self::Close),
            0x9 => Some(Self::Ping),
            0xA => Some(Self::Pong),
            _ => None,
        }
    }
}

/// Decoded RFC 6455 WebSocket frame.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WsFrame {
    /// Whether this is the final fragment of a message.
    pub fin: bool,
    /// Frame opcode.
    pub opcode: WsOpcode,
    /// Unmasked payload bytes.
    pub payload: Vec<u8>,
}

impl WsFrame {
    /// Constructs a final binary frame.
    pub fn binary(payload: Vec<u8>) -> Self {
        Self {
            fin: true,
            opcode: WsOpcode::Binary,
            payload,
        }
    }

    /// Constructs a final ping control frame.
    pub fn ping(payload: Vec<u8>) -> Self {
        Self {
            fin: true,
            opcode: WsOpcode::Ping,
            payload,
        }
    }

    /// Constructs a final pong control frame.
    pub fn pong(payload: Vec<u8>) -> Self {
        Self {
            fin: true,
            opcode: WsOpcode::Pong,
            payload,
        }
    }

    /// Constructs a close control frame.
    pub fn close() -> Self {
        Self {
            fin: true,
            opcode: WsOpcode::Close,
            payload: Vec::new(),
        }
    }
}

/// Errors produced by WebSocket or HTTP transport operations.
#[derive(Debug)]
pub enum WsError {
    /// Underlying socket or I/O error.
    Io(io::Error),
    /// Invalid HTTP or RFC 6455 handshake response.
    HandshakeFailed(String),
    /// Malformed WebSocket frame.
    Protocol(String),
    /// Protobuf wire decode error.
    Proto(ProtoError),
    /// Peer sent a Close frame.
    Closed,
}

impl fmt::Display for WsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "transport I/O error: {err}"),
            Self::HandshakeFailed(msg) => write!(f, "websocket handshake failed: {msg}"),
            Self::Protocol(msg) => write!(f, "websocket protocol error: {msg}"),
            Self::Proto(err) => write!(f, "protobuf codec error: {err}"),
            Self::Closed => f.write_str("websocket closed by peer"),
        }
    }
}

impl std::error::Error for WsError {}

impl From<io::Error> for WsError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<ProtoError> for WsError {
    fn from(err: ProtoError) -> Self {
        Self::Proto(err)
    }
}

/// Computes the 20-byte SHA-1 digest of `input` (FIPS 180-4) in pure safe Rust.
pub fn sha1(input: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut padded = input.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for (i, word_bytes) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word_bytes);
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

/// Encodes `input` bytes using standard Base64 with `=` padding.
pub fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = if chunk.len() > 1 { chunk[1] } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] } else { 0 };

        let n = ((b0 as u32) << 16) | ((b1 as u32) << 8) | (b2 as u32);
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Computes the expected `Sec-WebSocket-Accept` header value for a `Sec-WebSocket-Key`.
pub fn compute_ws_accept(sec_websocket_key: &str) -> String {
    let mut combined = String::with_capacity(sec_websocket_key.len() + WS_HANDSHAKE_GUID.len());
    combined.push_str(sec_websocket_key.trim());
    combined.push_str(WS_HANDSHAKE_GUID);
    base64_encode(&sha1(combined.as_bytes()))
}

/// Encodes an RFC 6455 [`WsFrame`] into wire bytes (masked for client->server, unmasked for server->client).
pub fn encode_ws_frame(frame: &WsFrame, masked: bool, mask_key: [u8; 4]) -> Vec<u8> {
    let fin_bit = if frame.fin { 0x80 } else { 0x00 };
    let first_byte = fin_bit | (frame.opcode as u8);
    let mask_bit = if masked { 0x80 } else { 0x00 };
    let len = frame.payload.len();

    let mut buf = Vec::with_capacity(len + 14);
    buf.push(first_byte);
    if len < 126 {
        buf.push(mask_bit | (len as u8));
    } else if len <= u16::MAX as usize {
        buf.push(mask_bit | 126);
        buf.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        buf.push(mask_bit | 127);
        buf.extend_from_slice(&(len as u64).to_be_bytes());
    }

    if masked {
        buf.extend_from_slice(&mask_key);
        for (idx, &byte) in frame.payload.iter().enumerate() {
            buf.push(byte ^ mask_key[idx % 4]);
        }
    } else {
        buf.extend_from_slice(&frame.payload);
    }
    buf
}

/// Reads and decodes a single RFC 6455 [`WsFrame`] from `reader`.
pub fn read_ws_frame<R: Read>(reader: &mut R, require_masked: bool) -> Result<WsFrame, WsError> {
    let mut header = [0u8; 2];
    reader.read_exact(&mut header)?;

    let fin = (header[0] & 0x80) != 0;
    let opcode = WsOpcode::from_u8(header[0] & 0x0F)
        .ok_or_else(|| WsError::Protocol(format!("unsupported opcode byte {:#x}", header[0])))?;
    let masked = (header[1] & 0x80) != 0;
    if require_masked && !masked {
        return Err(WsError::Protocol(
            "expected masked client frame per RFC 6455".to_owned(),
        ));
    }

    let len_code = header[1] & 0x7F;
    let payload_len: usize = match len_code {
        0..=125 => usize::from(len_code),
        126 => {
            let mut ext = [0u8; 2];
            reader.read_exact(&mut ext)?;
            usize::from(u16::from_be_bytes(ext))
        }
        127 => {
            let mut ext = [0u8; 8];
            reader.read_exact(&mut ext)?;
            let raw = u64::from_be_bytes(ext);
            usize::try_from(raw)
                .map_err(|_| WsError::Protocol("frame payload length overflows usize".to_owned()))?
        }
        _ => unreachable!(),
    };

    if payload_len > 16 * 1024 * 1024 {
        return Err(WsError::Protocol(format!(
            "frame payload too large: {payload_len} bytes"
        )));
    }

    let mask_key = if masked {
        let mut key = [0u8; 4];
        reader.read_exact(&mut key)?;
        Some(key)
    } else {
        None
    };

    let mut payload = vec![0u8; payload_len];
    reader.read_exact(&mut payload)?;
    if let Some(key) = mask_key {
        for (idx, byte) in payload.iter_mut().enumerate() {
            *byte ^= key[idx % 4];
        }
    }

    Ok(WsFrame {
        fin,
        opcode,
        payload,
    })
}

/// Pure-Rust RFC 6455 WebSocket client over `TcpStream`.
#[derive(Debug)]
pub struct WsClient {
    stream: TcpStream,
    next_mask_seed: u32,
}

impl WsClient {
    /// Opens a TCP connection to `addr` and performs an RFC 6455 WebSocket upgrade on `path`.
    pub fn connect(addr: SocketAddr, path: &str, host_header: &str) -> Result<Self, WsError> {
        let stream = TcpStream::connect(addr)?;
        stream.set_nodelay(true)?;
        Self::upgrade_stream(stream, path, host_header, 0x51A0_9911)
    }

    /// Performs an RFC 6455 client handshake over an already-connected [`TcpStream`].
    pub fn upgrade_stream(
        mut stream: TcpStream,
        path: &str,
        host_header: &str,
        key_seed: u64,
    ) -> Result<Self, WsError> {
        let mut raw_key = [0u8; 16];
        raw_key[0..8].copy_from_slice(&key_seed.to_le_bytes());
        raw_key[8..16].copy_from_slice(&key_seed.wrapping_mul(0x9E37_79B9_7F4A_7C15).to_le_bytes());
        let ws_key = base64_encode(&raw_key);
        let expected_accept = compute_ws_accept(&ws_key);

        let normalized_path = if path.starts_with('/') {
            path.to_owned()
        } else {
            format!("/{path}")
        };

        let request = format!(
            "GET {normalized_path} HTTP/1.1\r\n\
             Host: {host_header}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: {ws_key}\r\n\
             Sec-WebSocket-Version: 13\r\n\r\n"
        );
        stream.write_all(request.as_bytes())?;
        stream.flush()?;

        // Read HTTP response headers line-by-line without over-reading binary WS frames after `\r\n\r\n`.
        let mut reader = BufReader::new(stream.try_clone()?);
        let mut status_line = String::new();
        reader.read_line(&mut status_line)?;
        if !status_line.starts_with("HTTP/1.1 101") && !status_line.starts_with("HTTP/1.0 101") {
            return Err(WsError::HandshakeFailed(format!(
                "expected 101 Switching Protocols, got: {}",
                status_line.trim()
            )));
        }

        let mut accept_header: Option<String> = None;
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line)?;
            if n == 0 {
                return Err(WsError::HandshakeFailed(
                    "unexpected EOF during handshake headers".to_owned(),
                ));
            }
            let trimmed = line.trim_end_matches(['\r', '\n']);
            if trimmed.is_empty() {
                break;
            }
            if let Some((name, val)) = trimmed.split_once(':') {
                if name.trim().eq_ignore_ascii_case("Sec-WebSocket-Accept") {
                    accept_header = Some(val.trim().to_owned());
                }
            }
        }

        // BufReader must not hold unconsumed WS bytes; verify buffer empty or extract.
        let buffered = reader.buffer();
        if !buffered.is_empty() {
            // If server pipelined bytes immediately with the 101 response, fail cleanly if unexpected,
            // though standard WS handshakes finish before server sends frames.
            return Err(WsError::HandshakeFailed(
                "server pipelined bytes inside handshake read buffer".to_owned(),
            ));
        }

        match accept_header {
            Some(actual) if actual == expected_accept => Ok(Self {
                stream,
                next_mask_seed: (key_seed as u32) ^ 0xA5A5_5A5A,
            }),
            Some(actual) => Err(WsError::HandshakeFailed(format!(
                "Sec-WebSocket-Accept mismatch: expected {expected_accept}, got {actual}"
            ))),
            None => Err(WsError::HandshakeFailed(
                "missing Sec-WebSocket-Accept header".to_owned(),
            )),
        }
    }

    /// Sets socket read timeout.
    pub fn set_read_timeout(&self, timeout: Option<Duration>) -> Result<(), WsError> {
        self.stream.set_read_timeout(timeout)?;
        Ok(())
    }

    /// Sets socket write timeout.
    pub fn set_write_timeout(&self, timeout: Option<Duration>) -> Result<(), WsError> {
        self.stream.set_write_timeout(timeout)?;
        Ok(())
    }

    fn next_mask_key(&mut self) -> [u8; 4] {
        self.next_mask_seed = self
            .next_mask_seed
            .wrapping_mul(1_664_525)
            .wrapping_add(1_013_904_223);
        self.next_mask_seed.to_be_bytes()
    }

    /// Sends a raw [`WsFrame`] masked per RFC 6455 client requirements.
    pub fn send_frame(&mut self, frame: &WsFrame) -> Result<(), WsError> {
        let mask_key = self.next_mask_key();
        let bytes = encode_ws_frame(frame, true, mask_key);
        self.stream.write_all(&bytes)?;
        self.stream.flush()?;
        Ok(())
    }

    /// Sends a binary WebSocket frame.
    pub fn send_binary(&mut self, payload: Vec<u8>) -> Result<(), WsError> {
        self.send_frame(&WsFrame::binary(payload))
    }

    /// Encodes and sends a [`ClientEnvelope`] in a binary WebSocket frame.
    pub fn send_envelope(&mut self, env: &ClientEnvelope) -> Result<(), WsError> {
        self.send_binary(env.encode_to_vec())
    }

    /// Sends a WebSocket Ping frame.
    pub fn send_ping(&mut self, payload: Vec<u8>) -> Result<(), WsError> {
        self.send_frame(&WsFrame::ping(payload))
    }

    /// Reads the next WebSocket frame, automatically replying to server Ping frames with Pong.
    pub fn recv_frame(&mut self) -> Result<WsFrame, WsError> {
        loop {
            let frame = read_ws_frame(&mut self.stream, false)?;
            match frame.opcode {
                WsOpcode::Ping => {
                    let _ = self.send_frame(&WsFrame::pong(frame.payload));
                }
                WsOpcode::Pong => {
                    return Ok(frame);
                }
                WsOpcode::Close => {
                    return Err(WsError::Closed);
                }
                _ => return Ok(frame),
            }
        }
    }

    /// Reads the next binary frame and decodes it as a [`ServerEnvelope`].
    pub fn recv_envelope(&mut self) -> Result<ServerEnvelope, WsError> {
        loop {
            let frame = self.recv_frame()?;
            match frame.opcode {
                WsOpcode::Binary => return Ok(ServerEnvelope::decode(&frame.payload)?),
                WsOpcode::Pong => continue,
                WsOpcode::Text | WsOpcode::Continuation => continue,
                WsOpcode::Close => return Err(WsError::Closed),
                WsOpcode::Ping => continue,
            }
        }
    }

    /// Sends a Close frame and shuts down the underlying TCP socket.
    pub fn close(&mut self) -> Result<(), WsError> {
        let _ = self.send_frame(&WsFrame::close());
        self.stream.shutdown(Shutdown::Both)?;
        Ok(())
    }

    /// Abruptly shuts down the underlying TCP socket without sending a Close frame (simulates cellular drop).
    pub fn drop_tcp(&self) -> Result<(), WsError> {
        self.stream.shutdown(Shutdown::Both)?;
        Ok(())
    }
}

/// Minimal HTTP/1.1 response returned by [`http_request`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HttpResponse {
    /// Numeric HTTP status code (e.g. `200`, `404`).
    pub status_code: u16,
    /// Raw status line.
    pub status_line: String,
    /// Lowercased response header pairs.
    pub headers: Vec<(String, String)>,
    /// Response body bytes.
    pub body: Vec<u8>,
}

impl HttpResponse {
    /// Returns the first header value matching `name` case-insensitively.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Returns the response body decoded as UTF-8 lossily.
    pub fn body_text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

/// Performs a simple synchronous HTTP/1.1 request against `addr` (`Connection: close`).
pub fn http_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
) -> Result<HttpResponse, WsError> {
    let mut stream = TcpStream::connect(addr)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;

    let normalized_path = if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("/{path}")
    };

    let body_bytes = body.unwrap_or(&[]);
    let mut req = format!(
        "{method} {normalized_path} HTTP/1.1\r\n\
         Host: {addr}\r\n\
         Connection: close\r\n"
    );
    if !body_bytes.is_empty() {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body_bytes.len()
        ));
    }
    req.push_str("\r\n");

    stream.write_all(req.as_bytes())?;
    if !body_bytes.is_empty() {
        stream.write_all(body_bytes)?;
    }
    stream.flush()?;

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw)?;

    let split_pos = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| WsError::Protocol("malformed HTTP response without header terminator".to_owned()))?;

    let header_text = String::from_utf8_lossy(&raw[..split_pos]);
    let body_slice = raw[split_pos + 4..].to_vec();

    let mut lines = header_text.lines();
    let status_line = lines
        .next()
        .ok_or_else(|| WsError::Protocol("empty HTTP response".to_owned()))?
        .trim_end_matches('\r')
        .to_owned();

    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| WsError::Protocol(format!("invalid HTTP status line: {status_line}")))?;

    let mut headers = Vec::new();
    for line in lines {
        let trimmed = line.trim_end_matches('\r');
        if let Some((k, v)) = trimmed.split_once(':') {
            headers.push((k.trim().to_ascii_lowercase(), v.trim().to_owned()));
        }
    }

    Ok(HttpResponse {
        status_code,
        status_line,
        headers,
        body: body_slice,
    })
}
