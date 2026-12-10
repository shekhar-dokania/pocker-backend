//! Indian Cellular Chaos Proxy and resilient `JoinOrResume` WebSocket client.
//!
//! Injects configurable packet drop, RTT + jitter delays, forced TCP disconnects,
//! and duplicate `PlayerAction` bursts over real RFC 6455 WebSocket streams.

use std::io::Read;
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use poker_proto::{
    ClientEnvelope, ClientPayload, JoinOrResume, ProtoMessage, ServerEnvelope,
};

use crate::bot::ClientTableMirror;
use crate::ws::{encode_ws_frame, read_ws_frame, WsClient, WsError, WsFrame, WsOpcode};

/// Programmable network fault-injection configuration for [`ChaosProxy`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChaosConfig {
    /// Probability (`0..=100`) of dropping a binary WebSocket frame.
    pub packet_drop_pct: u8,
    /// Minimum simulated round-trip time in milliseconds.
    pub min_rtt_ms: u64,
    /// Maximum simulated round-trip time in milliseconds.
    pub max_rtt_ms: u64,
    /// Additional symmetric jitter amplitude in milliseconds.
    pub jitter_ms: u64,
    /// Number of extra duplicate `PlayerAction` copies to inject per action frame.
    pub duplicate_action_burst: u8,
    /// When `Some(n)`, forcibly drops the TCP socket after every `n` forwarded frames.
    pub force_disconnect_every_n_frames: Option<u64>,
    /// Deterministic PRNG seed controlling drops and jitter.
    pub seed: u64,
}

impl Default for ChaosConfig {
    fn default() -> Self {
        Self {
            packet_drop_pct: 20,
            min_rtt_ms: 300,
            max_rtt_ms: 500,
            jitter_ms: 50,
            duplicate_action_burst: 1,
            force_disconnect_every_n_frames: None,
            seed: 0xC4A0_551D_0000_0001,
        }
    }
}

/// Telemetry counters recorded by [`ChaosProxy`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ChaosStats {
    /// Frames forwarded client -> upstream.
    pub frames_forwarded_up: u64,
    /// Frames forwarded upstream -> client.
    pub frames_forwarded_down: u64,
    /// Frames dropped client -> upstream.
    pub frames_dropped_up: u64,
    /// Frames dropped upstream -> client.
    pub frames_dropped_down: u64,
    /// Extra duplicate `PlayerAction` frames injected.
    pub duplicate_actions_injected: u64,
    /// Number of forced TCP disconnects triggered.
    pub forced_disconnects: u64,
    /// Cumulative simulated one-way latency applied in milliseconds.
    pub total_delay_ms_applied: u64,
}

/// Deterministic fault-decision engine shared by frame-level and TCP-level chaos tests.
#[derive(Debug)]
pub struct ChaosEngine {
    config: ChaosConfig,
    prng_state: u64,
    total_frames_seen: u64,
    stats: ChaosStats,
}

impl ChaosEngine {
    /// Creates a new [`ChaosEngine`] with the given [`ChaosConfig`].
    pub fn new(config: ChaosConfig) -> Self {
        let seed = if config.seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            config.seed
        };
        Self {
            config,
            prng_state: seed,
            total_frames_seen: 0,
            stats: ChaosStats::default(),
        }
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.prng_state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.prng_state = x;
        x
    }

    /// Computes a deterministic one-way delay in milliseconds from configured RTT + jitter.
    pub fn sample_one_way_delay_ms(&mut self) -> u64 {
        let min_one_way = self.config.min_rtt_ms / 2;
        let max_one_way = (self.config.max_rtt_ms / 2).max(min_one_way);
        let span = max_one_way.saturating_sub(min_one_way);
        let base = if span == 0 {
            min_one_way
        } else {
            min_one_way + (self.next_u64() % (span + 1))
        };
        let jitter = if self.config.jitter_ms == 0 {
            0
        } else {
            self.next_u64() % (self.config.jitter_ms + 1)
        };
        base.saturating_add(jitter)
    }

    /// Evaluates fault actions for a single frame (`is_uplink`: client->server).
    pub fn evaluate_frame(&mut self, frame: &WsFrame, is_uplink: bool) -> ChaosAction {
        self.total_frames_seen = self.total_frames_seen.saturating_add(1);
        if let Some(every_n) = self.config.force_disconnect_every_n_frames {
            if every_n > 0 && self.total_frames_seen.is_multiple_of(every_n) {
                self.stats.forced_disconnects += 1;
                return ChaosAction::Disconnect;
            }
        }

        if matches!(frame.opcode, WsOpcode::Binary) && self.config.packet_drop_pct > 0 {
            let roll = (self.next_u64() % 100) as u8;
            if roll < self.config.packet_drop_pct {
                if is_uplink {
                    self.stats.frames_dropped_up += 1;
                } else {
                    self.stats.frames_dropped_down += 1;
                }
                return ChaosAction::Drop;
            }
        }

        let delay_ms = self.sample_one_way_delay_ms();
        self.stats.total_delay_ms_applied =
            self.stats.total_delay_ms_applied.saturating_add(delay_ms);

        let mut copies = 1usize;
        if is_uplink
            && matches!(frame.opcode, WsOpcode::Binary)
            && self.config.duplicate_action_burst > 0
        {
            if let Ok(env) = ClientEnvelope::decode(&frame.payload) {
                if matches!(env.payload, Some(ClientPayload::Action(_))) {
                    let extra = usize::from(self.config.duplicate_action_burst);
                    copies = copies.saturating_add(extra);
                    self.stats.duplicate_actions_injected += extra as u64;
                }
            }
        }

        if is_uplink {
            self.stats.frames_forwarded_up += 1;
        } else {
            self.stats.frames_forwarded_down += 1;
        }

        ChaosAction::Forward { delay_ms, copies }
    }

    /// Returns a snapshot of accumulated [`ChaosStats`].
    pub fn stats(&self) -> ChaosStats {
        self.stats.clone()
    }
}

/// Fault-injection decision for a single WebSocket frame.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum ChaosAction {
    /// Forward the frame `copies` times after waiting `delay_ms`.
    Forward {
        /// One-way simulated latency in milliseconds.
        delay_ms: u64,
        /// Number of copies to transmit (`> 1` for duplicate `PlayerAction` bursts).
        copies: usize,
    },
    /// Silently drop the frame.
    Drop,
    /// Forcibly terminate the TCP connection.
    Disconnect,
}

/// Running TCP-level WebSocket [`ChaosProxy`] handle.
#[derive(Debug)]
pub struct ChaosProxy {
    local_addr: SocketAddr,
    stop: Arc<AtomicBool>,
    engine: Arc<Mutex<ChaosEngine>>,
    active_sockets: Arc<Mutex<Vec<TcpStream>>>,
    accept_thread: Option<JoinHandle<()>>,
}

impl ChaosProxy {
    /// Binds a local TCP listener on `127.0.0.1:0` forwarding WebSocket connections to `upstream`.
    pub fn start(upstream: SocketAddr, config: ChaosConfig) -> Result<Self, WsError> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let local_addr = listener.local_addr()?;

        let stop = Arc::new(AtomicBool::new(false));
        let engine = Arc::new(Mutex::new(ChaosEngine::new(config)));
        let active_sockets = Arc::new(Mutex::new(Vec::new()));

        let stop_c = Arc::clone(&stop);
        let engine_c = Arc::clone(&engine);
        let sockets_c = Arc::clone(&active_sockets);

        let accept_thread = thread::spawn(move || {
            while !stop_c.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((client_stream, _)) => {
                        let stop_conn = Arc::clone(&stop_c);
                        let eng_conn = Arc::clone(&engine_c);
                        let socks_conn = Arc::clone(&sockets_c);
                        thread::spawn(move || {
                            let _ = handle_proxy_connection(
                                client_stream,
                                upstream,
                                stop_conn,
                                eng_conn,
                                socks_conn,
                            );
                        });
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Ok(Self {
            local_addr,
            stop,
            engine,
            active_sockets,
            accept_thread: Some(accept_thread),
        })
    }

    /// Returns the proxy's local listening socket address.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns current [`ChaosStats`] recorded across all proxied connections.
    pub fn stats(&self) -> ChaosStats {
        self.engine
            .lock()
            .map(|g| g.stats())
            .unwrap_or_default()
    }

    /// Forcibly terminates all active proxied TCP connections (simulating mid-hand cellular loss).
    pub fn force_drop_active_connections(&self) {
        if let Ok(mut guard) = self.active_sockets.lock() {
            for sock in guard.drain(..) {
                let _ = sock.shutdown(Shutdown::Both);
            }
        }
        if let Ok(mut guard) = self.engine.lock() {
            guard.stats.forced_disconnects += 1;
        }
    }

    /// Stops the proxy listener and closes active proxied sockets.
    pub fn shutdown(mut self) {
        self.stop.store(true, Ordering::Relaxed);
        self.force_drop_active_connections();
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for ChaosProxy {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Ok(mut guard) = self.active_sockets.lock() {
            for sock in guard.drain(..) {
                let _ = sock.shutdown(Shutdown::Both);
            }
        }
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
    }
}

fn read_http_header_block(stream: &mut TcpStream) -> Result<Vec<u8>, WsError> {
    let mut buf = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    while buf.len() < 16 * 1024 {
        let n = stream.read(&mut byte)?;
        if n == 0 {
            return Err(WsError::HandshakeFailed(
                "EOF while reading proxy HTTP header".to_owned(),
            ));
        }
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n\r\n") {
            return Ok(buf);
        }
    }
    Err(WsError::HandshakeFailed(
        "HTTP header exceeded 16 KiB".to_owned(),
    ))
}

fn handle_proxy_connection(
    mut client_stream: TcpStream,
    upstream_addr: SocketAddr,
    stop: Arc<AtomicBool>,
    engine: Arc<Mutex<ChaosEngine>>,
    active_sockets: Arc<Mutex<Vec<TcpStream>>>,
) -> Result<(), WsError> {
    client_stream.set_nonblocking(false)?;
    client_stream.set_nodelay(true)?;
    let mut upstream_stream = TcpStream::connect(upstream_addr)?;
    upstream_stream.set_nodelay(true)?;

    if let Ok(mut guard) = active_sockets.lock() {
        if let Ok(c) = client_stream.try_clone() {
            guard.push(c);
        }
        if let Ok(u) = upstream_stream.try_clone() {
            guard.push(u);
        }
    }

    // Forward HTTP Upgrade request and 101 response cleanly without over-reading WS bytes.
    use std::io::Write as _;
    let req_headers = read_http_header_block(&mut client_stream)?;
    upstream_stream.write_all(&req_headers)?;
    upstream_stream.flush()?;

    let resp_headers = read_http_header_block(&mut upstream_stream)?;
    client_stream.write_all(&resp_headers)?;
    client_stream.flush()?;

    let mut client_reader = client_stream.try_clone()?;
    let mut upstream_writer = upstream_stream.try_clone()?;
    let stop_up = Arc::clone(&stop);
    let eng_up = Arc::clone(&engine);

    let up_handle = thread::spawn(move || {
        let mut mask_seed = 0x1357_2468u32;
        while !stop_up.load(Ordering::Relaxed) {
            let Ok(frame) = read_ws_frame(&mut client_reader, true) else {
                break;
            };
            let action = match eng_up.lock() {
                Ok(mut g) => g.evaluate_frame(&frame, true),
                Err(_) => break,
            };
            match action {
                ChaosAction::Disconnect => {
                    let _ = client_reader.shutdown(Shutdown::Both);
                    let _ = upstream_writer.shutdown(Shutdown::Both);
                    break;
                }
                ChaosAction::Drop => continue,
                ChaosAction::Forward { delay_ms, copies } => {
                    if delay_ms > 0 {
                        thread::sleep(Duration::from_millis(delay_ms));
                    }
                    for _ in 0..copies {
                        mask_seed = mask_seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                        let bytes = encode_ws_frame(&frame, true, mask_seed.to_be_bytes());
                        if upstream_writer.write_all(&bytes).is_err() {
                            return;
                        }
                    }
                    let _ = upstream_writer.flush();
                }
            }
        }
    });

    while !stop.load(Ordering::Relaxed) {
        let Ok(frame) = read_ws_frame(&mut upstream_stream, false) else {
            break;
        };
        let action = match engine.lock() {
            Ok(mut g) => g.evaluate_frame(&frame, false),
            Err(_) => break,
        };
        match action {
            ChaosAction::Disconnect => {
                let _ = upstream_stream.shutdown(Shutdown::Both);
                let _ = client_stream.shutdown(Shutdown::Both);
                break;
            }
            ChaosAction::Drop => continue,
            ChaosAction::Forward { delay_ms, copies } => {
                if delay_ms > 0 {
                    thread::sleep(Duration::from_millis(delay_ms));
                }
                for _ in 0..copies {
                    let bytes = encode_ws_frame(&frame, false, [0; 4]);
                    if client_stream.write_all(&bytes).is_err() {
                        break;
                    }
                }
                let _ = client_stream.flush();
            }
        }
    }

    let _ = client_stream.shutdown(Shutdown::Both);
    let _ = upstream_stream.shutdown(Shutdown::Both);
    let _ = up_handle.join();
    Ok(())
}

/// Resilient WebSocket client pairing [`WsClient`] with [`ClientTableMirror`] and `JoinOrResume` recovery.
#[derive(Debug)]
pub struct ResilientWsClient {
    addr: SocketAddr,
    path: String,
    host_header: String,
    table_id: String,
    auth_jwt: String,
    next_msg_id: u64,
    ws: WsClient,
    /// Local table state mirror tracking `last_seen_server_seq`.
    pub mirror: ClientTableMirror,
}

impl ResilientWsClient {
    /// Connects to `addr`, performs WebSocket handshake, and sends initial `JoinOrResume`.
    pub fn connect_and_join(
        addr: SocketAddr,
        path: &str,
        host_header: &str,
        user_id: u64,
        table_id: impl Into<String>,
        auth_jwt: impl Into<String>,
        take_over: bool,
    ) -> Result<Self, WsError> {
        let table_id = table_id.into();
        let auth_jwt = auth_jwt.into();
        let mut ws = WsClient::connect(addr, path, host_header)?;
        let join = ClientEnvelope::new(
            1,
            ClientPayload::Join(JoinOrResume {
                table_id: table_id.clone(),
                auth_jwt: auth_jwt.clone(),
                last_seen_server_seq: 0,
                take_over,
                client_protocol_version: 1,
            }),
        );
        ws.send_envelope(&join)?;
        Ok(Self {
            addr,
            path: path.to_owned(),
            host_header: host_header.to_owned(),
            table_id,
            auth_jwt,
            next_msg_id: 2,
            ws,
            mirror: ClientTableMirror::new(user_id),
        })
    }

    /// Reconnects over a fresh TCP/WebSocket stream using `JoinOrResume { last_seen_server_seq }`.
    pub fn reconnect_and_resume(&mut self, take_over: bool) -> Result<(), WsError> {
        let mut ws = WsClient::connect(self.addr, &self.path, &self.host_header)?;
        let msg_id = self.next_msg_id;
        self.next_msg_id += 1;
        let resume = ClientEnvelope::new(
            msg_id,
            ClientPayload::Join(JoinOrResume {
                table_id: self.table_id.clone(),
                auth_jwt: self.auth_jwt.clone(),
                last_seen_server_seq: self.mirror.last_seen_server_seq,
                take_over,
                client_protocol_version: 1,
            }),
        );
        ws.send_envelope(&resume)?;
        self.ws = ws;
        Ok(())
    }

    /// Sends a [`ClientPayload`] wrapped in a monotonically numbered [`ClientEnvelope`].
    pub fn send_payload(&mut self, payload: ClientPayload) -> Result<u64, WsError> {
        let msg_id = self.next_msg_id;
        self.next_msg_id += 1;
        let env = ClientEnvelope::new(msg_id, payload);
        self.ws.send_envelope(&env)?;
        Ok(msg_id)
    }

    /// Receives one [`ServerEnvelope`] and applies it to [`Self::mirror`].
    pub fn recv_and_apply(&mut self) -> Result<ServerEnvelope, WsError> {
        let env = self.ws.recv_envelope()?;
        self.mirror.apply_server_envelope(&env);
        Ok(env)
    }

    /// Sets read timeout on the active WebSocket stream.
    pub fn set_read_timeout(&self, timeout: Option<Duration>) -> Result<(), WsError> {
        self.ws.set_read_timeout(timeout)
    }

    /// Abruptly drops the TCP connection without closing cleanly.
    pub fn drop_tcp(&self) -> Result<(), WsError> {
        self.ws.drop_tcp()
    }

    /// Closes the WebSocket cleanly.
    pub fn close(&mut self) -> Result<(), WsError> {
        self.ws.close()
    }
}
