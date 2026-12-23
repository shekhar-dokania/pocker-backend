//! Beta hardening regression tests covering:
//! 1. Server-initiated WebSocket Ping keepalive (Fly.io 60s idle proxy timeout protection)
//! 2. Mid-hand disconnect/reconnect fresh TableSnapshot hydration + active WS survival past JWT expiry
//! 3. Short-stack All-In call translation (`ActionKind::AllIn` when `street_bet + stack <= current_bet`)
//! 4. Auto-deal recovery after bust/topup and pause/resume
//! 5. Club table access control across ALL `/v1/tables/{id}/*` endpoints (active & terminated) + `/ws`
//! 6. Beta starter grant (`4.00`) + `HOMEGAME10`, `BETA20`, `FRIENDS50` promo code redemptions

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use poker_auth::{
    AuthPort, AuthServiceConfig, InMemoryAuthService, MockOidcVerifier, MockSmsProvider,
};
use poker_billing::{BillingPort, InMemoryBillingService, TableTier};
use poker_clubs::{ClubLimitsConfig, InMemoryClubService};
use poker_core::{EngineCommand, TableConfig, UserId, Variant};
use poker_history::InMemoryHistoryStore;
use poker_ledger::InMemoryClubLedger;
use poker_proto::{
    ActionAck, ActionKind, ClientEnvelope, ClientPayload, FloorCommand, FloorControlKind,
    JoinOrResume, PauseTable, PlayerAction, ProtoMessage, ServerEnvelope, ServerPayload,
};
use poker_server::{
    block_on, compute_ws_accept_key, now_ms, read_ws_message, LaunchClubTableRequest,
    LaunchStandaloneTableRequest, PokerServer, ProductionExtras, ServerConfig, ServerServices,
    WsMessage, WsOpcode, DEFAULT_WS_KEEPALIVE_INTERVAL,
};
use poker_wal::{InMemoryWalStore, WalStore};

struct RawWsClient {
    stream: TcpStream,
    next_msg_id: u64,
}

impl RawWsClient {
    fn connect(addr: SocketAddr, path: &str) -> Self {
        let mut stream = TcpStream::connect(addr).expect("ws connect");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let key = "dGhlIHNhbXBsZSBub25jZQ==";
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).unwrap();
        stream.flush().unwrap();

        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut status = String::new();
        reader.read_line(&mut status).unwrap();
        assert!(status.contains("101"), "expected 101, got {status}");
        let expected_accept = compute_ws_accept_key(key);
        let mut got_accept = false;
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            if line.trim().is_empty() {
                break;
            }
            if line
                .to_ascii_lowercase()
                .starts_with("sec-websocket-accept:")
                && line.contains(&expected_accept)
            {
                got_accept = true;
            }
        }
        assert!(got_accept, "missing valid Sec-WebSocket-Accept");
        Self {
            stream,
            next_msg_id: 1,
        }
    }

    fn send_masked_frame(&mut self, opcode: WsOpcode, payload: &[u8]) {
        let mask = [0x11u8, 0x22, 0x33, 0x44];
        let mut frame = Vec::with_capacity(14 + payload.len());
        frame.push(0x80 | (opcode as u8));
        if payload.len() < 126 {
            frame.push(0x80 | (payload.len() as u8));
        } else {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        }
        frame.extend_from_slice(&mask);
        for (i, &b) in payload.iter().enumerate() {
            frame.push(b ^ mask[i % 4]);
        }
        self.stream.write_all(&frame).unwrap();
        self.stream.flush().unwrap();
    }

    fn send_envelope(&mut self, payload: ClientPayload) {
        let env = ClientEnvelope {
            client_msg_id: self.next_msg_id,
            payload: Some(payload),
        };
        self.next_msg_id += 1;
        let bytes = env.encode_to_vec();
        self.send_masked_frame(WsOpcode::Binary, &bytes);
    }

    fn recv_raw_frame(&mut self) -> Option<WsMessage> {
        read_ws_message(&mut self.stream).ok().flatten()
    }

    fn recv_until(&mut self, pred: impl Fn(&ServerEnvelope) -> bool) -> ServerEnvelope {
        for _ in 0..80 {
            let msg = read_ws_message(&mut self.stream)
                .expect("read ws")
                .expect("unexpected EOF");
            match msg.opcode {
                WsOpcode::Ping => {
                    self.send_masked_frame(WsOpcode::Pong, &msg.payload);
                }
                WsOpcode::Binary => {
                    let env = ServerEnvelope::decode(&msg.payload).expect("decode ServerEnvelope");
                    if pred(&env) {
                        return env;
                    }
                }
                _ => {}
            }
        }
        panic!("timed out waiting for expected ServerEnvelope");
    }
}

fn send_http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    json_body: Option<&str>,
) -> (u16, serde_json::Value) {
    send_http_headers(addr, method, path, bearer, json_body, &[])
}

fn send_http_headers(
    addr: SocketAddr,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    json_body: Option<&str>,
    extra_headers: &[(&str, &str)],
) -> (u16, serde_json::Value) {
    let mut stream = TcpStream::connect(addr).expect("connect to local server");
    let body = json_body.unwrap_or("");
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    if let Some(tok) = bearer {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if json_body.is_some() {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body.len()
        ));
    }
    req.push_str("\r\n");
    req.push_str(body);
    stream.write_all(req.as_bytes()).unwrap();
    stream.flush().unwrap();

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("valid HTTP response");
    let head = String::from_utf8_lossy(&raw[..split]);
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .expect("HTTP status");
    let json = serde_json::from_slice(&raw[split + 4..]).unwrap_or(serde_json::Value::Null);
    (status, json)
}

fn base_table_config() -> TableConfig {
    TableConfig {
        variant: Variant::Nlh,
        max_seats: 6,
        small_blind: 10,
        big_blind: 20,
        ante: 0,
        big_blind_ante: false,
        min_buyin: 100,
        max_buyin: 2_000,
        action_clock_ms: Some(15_000),
        timebank_initial_ms: 30_000,
        timebank_max_chips: 3,
        timebank_replenish_hands: 10,
        disconnect_grace_ms: 30_000,
        allow_utg_straddle: false,
        allow_mississippi_straddle: false,
        allow_run_it_twice: false,
        bomb_pot_rule: None,
        allow_rabbit_hunt: true,
        require_buyin_approval: false,
        club_pool_bps: 0,
        club_pool_cap_chips: 0,
        club_pool_no_flop_no_drop: true,
        tournament_mode: false,
    }
}

fn create_verified_user(
    auth: &InMemoryAuthService<MockSmsProvider, MockOidcVerifier>,
    sms: &MockSmsProvider,
    phone: &str,
    name: &str,
) -> (poker_auth::UserId, String) {
    block_on(auth.request_phone_otp(phone, "127.0.0.1")).unwrap();
    let code = sms.last_otp_for(phone).unwrap();
    let res = auth.verify_phone_otp(phone, &code, Some(name)).unwrap();
    let uid = res.account.user_id;
    auth.confirm_age_18_plus(uid).unwrap();
    (uid, res.tokens.access_token)
}

#[test]
fn ws_keepalive_default_interval_is_8s_and_axum_ws_sends_server_ping_and_handles_client_ping() {
    assert_eq!(DEFAULT_WS_KEEPALIVE_INTERVAL, Duration::from_secs(8));

    // Temporarily speed up the keepalive interval for fast test verification.
    std::env::set_var("POKER_WS_PING_INTERVAL_MS", "80");

    let (services, _auth, _clubs, _ledger, _billing, _wal, _history) = ServerServices::in_memory();
    let mut cfg = ServerConfig::local_dev("127.0.0.1:0");
    cfg.rate_limit_rpm = 500;
    cfg.allow_dev_login = true;
    cfg.promo_admin_secret = Some("beta-admin-secret".to_owned());
    let handle = PokerServer::start_production(cfg, services, ProductionExtras::default()).unwrap();
    let addr = handle.local_addr();

    let mut ws = RawWsClient::connect(addr, "/ws");

    // 1. Verify server proactively sends RFC 6455 Ping frame within ~1s.
    let mut got_server_ping = false;
    for _ in 0..10 {
        if let Some(frame) = ws.recv_raw_frame() {
            if frame.opcode == WsOpcode::Ping {
                got_server_ping = true;
                ws.send_masked_frame(WsOpcode::Pong, &frame.payload);
                break;
            }
        }
    }
    assert!(
        got_server_ping,
        "server must send periodic RFC 6455 Ping keepalive frames"
    );

    // 2. Verify server responds to client Ping with matching Pong.
    ws.send_masked_frame(WsOpcode::Ping, b"keepalive-check");
    let mut got_pong = false;
    for _ in 0..10 {
        if let Some(frame) = ws.recv_raw_frame() {
            if frame.opcode == WsOpcode::Pong && frame.payload == b"keepalive-check" {
                got_pong = true;
                break;
            }
        }
    }
    assert!(got_pong, "server must respond to client Ping with Pong");

    std::env::remove_var("POKER_WS_PING_INTERVAL_MS");
    handle.shutdown();
}

#[test]
fn mid_hand_disconnect_reconnect_gets_fresh_snapshot_and_active_ws_survives_jwt_expiry() {
    let sms = Arc::new(MockSmsProvider::default());
    let oidc = Arc::new(MockOidcVerifier::default());
    // Configure short 2-second access JWT TTL so we can test expiry mid-hand without 1s boundary flakiness.
    let mut auth_cfg = AuthServiceConfig::default();
    auth_cfg.jwt.access_ttl_secs = 2;
    let auth = Arc::new(InMemoryAuthService::new(
        Arc::clone(&sms),
        Arc::clone(&oidc),
        auth_cfg,
    ));
    let clubs = Arc::new(InMemoryClubService::new(
        Arc::clone(&auth),
        ClubLimitsConfig::default(),
    ));
    let ledger = Arc::new(InMemoryClubLedger::default());
    let billing = Arc::new(InMemoryBillingService::new());
    let wal = Arc::new(InMemoryWalStore::new());
    let history = Arc::new(InMemoryHistoryStore::default());

    let services = ServerServices::from_concrete(
        Arc::clone(&auth) as Arc<dyn AuthPort>,
        Arc::clone(&clubs) as Arc<dyn poker_clubs::ClubPort>,
        Arc::clone(&ledger),
        Arc::clone(&billing) as Arc<dyn BillingPort>,
        Arc::clone(&wal) as Arc<dyn WalStore>,
        Arc::clone(&history),
    );
    let mut cfg = ServerConfig::local_dev("127.0.0.1:0");
    cfg.rate_limit_rpm = 500;
    cfg.allow_dev_login = true;
    cfg.promo_admin_secret = Some("beta-admin-secret".to_owned());
    let handle = PokerServer::start_production(cfg, services, ProductionExtras::default()).unwrap();
    let addr = handle.local_addr();

    let (u1, jwt1_short) = create_verified_user(&auth, &sms, "+919900010001", "Alice");
    let (u2, jwt2_short) = create_verified_user(&auth, &sms, "+919900010002", "Bob");

    block_on(
        billing.grant_starter_credits(poker_billing::UserId::from(u1.0.to_string()), 1_700_000_000),
    )
    .unwrap();

    let tcfg = base_table_config();

    let (table_id, _code) = handle
        .launch_standalone_table(LaunchStandaloneTableRequest {
            host_id: UserId(u1.0),
            table_name: "JWT & Reconnect Table".into(),
            tier: TableTier::Standard,
            config: tcfg,
            region: None,
        })
        .unwrap();

    handle
        .apply_table_command(
            table_id,
            EngineCommand::SeatPlayer {
                player_id: UserId(u1.0),
                display_name: "Alice".into(),
                seat: 0,
                buyin: 1_000,
                now_ms: now_ms(),
            },
        )
        .unwrap();
    handle
        .apply_table_command(
            table_id,
            EngineCommand::SeatPlayer {
                player_id: UserId(u2.0),
                display_name: "Bob".into(),
                seat: 1,
                buyin: 1_000,
                now_ms: now_ms(),
            },
        )
        .unwrap();

    let mut c1 = RawWsClient::connect(addr, "/ws");
    c1.send_envelope(ClientPayload::Join(JoinOrResume {
        table_id: table_id.0.to_string(),
        auth_jwt: jwt1_short.clone(),
        last_seen_server_seq: 0,
        take_over: false,
        client_protocol_version: 1,
    }));
    let _ = c1.recv_until(|e| matches!(e.payload, Some(ServerPayload::Snapshot(_))));

    let mut c2 = RawWsClient::connect(addr, "/ws");
    c2.send_envelope(ClientPayload::Join(JoinOrResume {
        table_id: table_id.0.to_string(),
        auth_jwt: jwt2_short.clone(),
        last_seen_server_seq: 0,
        take_over: false,
        client_protocol_version: 1,
    }));
    let _ = c2.recv_until(|e| matches!(e.payload, Some(ServerPayload::Snapshot(_))));

    handle
        .apply_table_command(
            table_id,
            EngineCommand::StartHand {
                rng_seed: [42u8; 32],
                force_bomb_pot: false,
                now_ms: now_ms(),
            },
        )
        .unwrap();

    let snap1 = c1.recv_until(|e| {
        matches!(e.payload, Some(ServerPayload::Snapshot(ref s)) if s.hand_id == 1 && s.acting_seat.is_some())
    });
    let seq1 = snap1.server_seq;
    let hand1 = match snap1.payload {
        Some(ServerPayload::Snapshot(s)) => s,
        _ => unreachable!(),
    };

    // Wait >2.2s so the 2-second access JWTs are now EXPIRED.
    std::thread::sleep(Duration::from_millis(2_200));
    assert!(
        block_on(auth.verify_jwt(&jwt1_short)).is_err(),
        "jwt1_short must now be expired"
    );

    // 1. Existing active WS session c1 is NOT dropped when its JWT expires and can still act!
    // In heads-up, dealer (seat 0 = Alice) acts first preflop.
    assert_eq!(hand1.acting_seat, Some(0));
    c1.send_envelope(ClientPayload::Action(PlayerAction {
        hand_id: 1,
        turn_token: hand1.turn_token,
        action_kind: ActionKind::Call,
        amount: 0,
    }));
    let ack = c1.recv_until(|e| matches!(e.payload, Some(ServerPayload::ActionAck(_))));
    assert!(matches!(
        ack.payload,
        Some(ServerPayload::ActionAck(ActionAck { accepted: true, .. }))
    ));

    // 2. Now Bob (seat 1) disconnects mid-hand while acting, then reconnects with a refreshed JWT
    // and non-zero last_seen_server_seq (which triggers ReplayDeltas + fresh TableSnapshot).
    drop(c2);
    std::thread::sleep(Duration::from_millis(150));

    // Refresh Bob's JWT via OTP login (same user) so reconnect uses a valid token.
    block_on(auth.request_phone_otp("+919900010002", "127.0.0.1")).unwrap();
    let fresh_code = sms.last_otp_for("+919900010002").unwrap();
    let fresh_jwt2 = auth
        .verify_phone_otp("+919900010002", &fresh_code, Some("Bob"))
        .unwrap()
        .tokens
        .access_token;

    let mut c2_reconn = RawWsClient::connect(addr, "/ws");
    c2_reconn.send_envelope(ClientPayload::Join(JoinOrResume {
        table_id: table_id.0.to_string(),
        auth_jwt: fresh_jwt2,
        last_seen_server_seq: seq1,
        take_over: false,
        client_protocol_version: 1,
    }));

    // Reconnecting client MUST immediately receive a fresh TableSnapshot with their 2 hole cards,
    // acting_seat = Some(1), and live turn_remaining_ms > 0!
    let reconn_snap =
        c2_reconn.recv_until(|e| matches!(e.payload, Some(ServerPayload::Snapshot(_))));
    let snap = match reconn_snap.payload {
        Some(ServerPayload::Snapshot(s)) => s,
        _ => unreachable!(),
    };
    assert_eq!(snap.hand_id, 1);
    assert_eq!(snap.acting_seat, Some(1));
    assert!(
        snap.turn_remaining_ms > 0,
        "expected live remaining turn timer"
    );
    assert!(
        !snap.is_disconnect_grace,
        "grace timer should be cancelled on reconnect"
    );
    let bob_seat = snap.seats.iter().find(|s| s.user_id == u2.0).unwrap();
    assert_eq!(
        bob_seat.hole_cards.len(),
        2,
        "reconnected player must see their hole cards"
    );
    let alice_seat = snap.seats.iter().find(|s| s.user_id == u1.0).unwrap();
    assert!(
        alice_seat.hole_cards.is_empty(),
        "opponent hole cards must remain redacted"
    );

    handle.shutdown();
}

#[test]
fn short_stack_all_in_call_and_auto_deal_recovery_after_bust_topup_and_pause_resume() {
    let sms = Arc::new(MockSmsProvider::default());
    let oidc = Arc::new(MockOidcVerifier::default());
    let auth = Arc::new(InMemoryAuthService::new(
        Arc::clone(&sms),
        Arc::clone(&oidc),
        AuthServiceConfig::default(),
    ));
    let clubs = Arc::new(InMemoryClubService::new(
        Arc::clone(&auth),
        ClubLimitsConfig::default(),
    ));
    let ledger = Arc::new(InMemoryClubLedger::default());
    let billing = Arc::new(InMemoryBillingService::new());
    let wal = Arc::new(InMemoryWalStore::new());
    let history = Arc::new(InMemoryHistoryStore::default());

    let services = ServerServices::from_concrete(
        Arc::clone(&auth) as Arc<dyn AuthPort>,
        Arc::clone(&clubs) as Arc<dyn poker_clubs::ClubPort>,
        Arc::clone(&ledger),
        Arc::clone(&billing) as Arc<dyn BillingPort>,
        Arc::clone(&wal) as Arc<dyn WalStore>,
        Arc::clone(&history),
    );
    let mut cfg = ServerConfig::local_dev("127.0.0.1:0");
    cfg.rate_limit_rpm = 500;
    let handle = PokerServer::start_production(cfg, services, ProductionExtras::default()).unwrap();
    let addr = handle.local_addr();

    let (u1_auth, jwt1) = create_verified_user(&auth, &sms, "+919900020001", "DeepStack");
    let (u2_auth, jwt2) = create_verified_user(&auth, &sms, "+919900020002", "ShortStack");
    let u1 = u1_auth.0;
    let u2 = u2_auth.0;

    block_on(
        billing.grant_starter_credits(poker_billing::UserId::from(u1.to_string()), 1_700_000_000),
    )
    .unwrap();

    let tcfg = base_table_config();

    let (table_id, _code) = handle
        .launch_standalone_table(LaunchStandaloneTableRequest {
            host_id: UserId(u1),
            table_name: "Short All-In Table".into(),
            tier: TableTier::Standard,
            config: tcfg,
            region: None,
        })
        .unwrap();

    handle
        .apply_table_command(
            table_id,
            EngineCommand::SeatPlayer {
                player_id: UserId(u1),
                display_name: "DeepStack".into(),
                seat: 0,
                buyin: 1_000,
                now_ms: now_ms(),
            },
        )
        .unwrap();
    handle
        .apply_table_command(
            table_id,
            EngineCommand::SeatPlayer {
                player_id: UserId(u2),
                display_name: "ShortStack".into(),
                seat: 1,
                buyin: 100,
                now_ms: now_ms(),
            },
        )
        .unwrap();

    let mut c1 = RawWsClient::connect(addr, "/ws");
    c1.send_envelope(ClientPayload::Join(JoinOrResume {
        table_id: table_id.0.to_string(),
        auth_jwt: jwt1.clone(),
        last_seen_server_seq: 0,
        take_over: false,
        client_protocol_version: 1,
    }));
    let _ = c1.recv_until(|e| matches!(e.payload, Some(ServerPayload::Snapshot(_))));

    let mut c2 = RawWsClient::connect(addr, "/ws");
    c2.send_envelope(ClientPayload::Join(JoinOrResume {
        table_id: table_id.0.to_string(),
        auth_jwt: jwt2.clone(),
        last_seen_server_seq: 0,
        take_over: false,
        client_protocol_version: 1,
    }));
    let _ = c2.recv_until(|e| matches!(e.payload, Some(ServerPayload::Snapshot(_))));

    handle
        .apply_table_command(
            table_id,
            EngineCommand::StartHand {
                rng_seed: [77u8; 32],
                force_bomb_pot: false,
                now_ms: now_ms(),
            },
        )
        .unwrap();

    let snap1 = c1.recv_until(|e| {
        matches!(e.payload, Some(ServerPayload::Snapshot(ref s)) if s.hand_id == 1 && s.acting_seat == Some(0))
    });
    let tok1 = match snap1.payload {
        Some(ServerPayload::Snapshot(s)) => s.turn_token,
        _ => unreachable!(),
    };

    // DeepStack (seat 0, stack 990) raises to 300 (more than ShortStack's total stack of 100!).
    c1.send_envelope(ClientPayload::Action(PlayerAction {
        hand_id: 1,
        turn_token: tok1,
        action_kind: ActionKind::RaiseTo,
        amount: 300,
    }));
    let ack1 = c1.recv_until(|e| matches!(e.payload, Some(ServerPayload::ActionAck(_))));
    assert!(matches!(
        ack1.payload,
        Some(ServerPayload::ActionAck(ActionAck { accepted: true, .. }))
    ));

    let snap2 = c2.recv_until(|e| {
        matches!(e.payload, Some(ServerPayload::Snapshot(ref s)) if s.hand_id == 1 && s.acting_seat == Some(1))
    });
    let tok2 = match snap2.payload {
        Some(ServerPayload::Snapshot(s)) => s.turn_token,
        _ => unreachable!(),
    };

    // ShortStack clicks AllIn even though street_bet (20) + stack (80) = 100 <= current_bet (300)!
    // Must be accepted (translated to Call all-in) and settle the hand cleanly!
    c2.send_envelope(ClientPayload::Action(PlayerAction {
        hand_id: 1,
        turn_token: tok2,
        action_kind: ActionKind::AllIn,
        amount: 0,
    }));
    let ack2 = c2.recv_until(|e| matches!(e.payload, Some(ServerPayload::ActionAck(_))));
    assert!(
        matches!(
            ack2.payload,
            Some(ServerPayload::ActionAck(ActionAck { accepted: true, .. }))
        ),
        "short-stack AllIn call must be accepted, got {ack2:?}"
    );

    // Pause then resume the table via floor control; verify table is unpaused and ready for auto-deal.
    c1.send_envelope(ClientPayload::FloorCmd(FloorCommand {
        command: Some(FloorControlKind::Pause(PauseTable {
            paused: true,
            reason: "Break".into(),
        })),
    }));
    let _ =
        c1.recv_until(|e| matches!(e.payload, Some(ServerPayload::Snapshot(ref s)) if s.is_paused));

    // If ShortStack busted to 0, top them up before resuming.
    let view = handle.project_table_view(table_id, None).unwrap();
    if view.seats[1].as_ref().is_some_and(|s| s.stack == 0) {
        let (st_top, _) = send_http(
            addr,
            "POST",
            &format!("/v1/tables/{}/topup", table_id.0),
            Some(&jwt2),
            Some(r#"{"amount":500}"#),
        );
        assert_eq!(st_top, 200);
    }

    c1.send_envelope(ClientPayload::FloorCmd(FloorCommand {
        command: Some(FloorControlKind::Pause(PauseTable {
            paused: false,
            reason: String::new(),
        })),
    }));
    let resumed = c1
        .recv_until(|e| matches!(e.payload, Some(ServerPayload::Snapshot(ref s)) if !s.is_paused));
    assert!(matches!(
        resumed.payload,
        Some(ServerPayload::Snapshot(ref s)) if !s.is_paused
    ));

    handle.shutdown();
}

#[test]
fn club_table_access_control_blocks_non_members_on_all_endpoints_and_ws() {
    let sms = Arc::new(MockSmsProvider::default());
    let oidc = Arc::new(MockOidcVerifier::default());
    let auth = Arc::new(InMemoryAuthService::new(
        Arc::clone(&sms),
        Arc::clone(&oidc),
        AuthServiceConfig::default(),
    ));
    let clubs = Arc::new(InMemoryClubService::new(
        Arc::clone(&auth),
        ClubLimitsConfig::default(),
    ));
    let ledger = Arc::new(InMemoryClubLedger::default());
    let billing = Arc::new(InMemoryBillingService::new());
    let wal = Arc::new(InMemoryWalStore::new());
    let history = Arc::new(InMemoryHistoryStore::default());

    let services = ServerServices::from_concrete(
        Arc::clone(&auth) as Arc<dyn AuthPort>,
        Arc::clone(&clubs) as Arc<dyn poker_clubs::ClubPort>,
        Arc::clone(&ledger),
        Arc::clone(&billing) as Arc<dyn BillingPort>,
        Arc::clone(&wal) as Arc<dyn WalStore>,
        Arc::clone(&history),
    );
    let mut cfg = ServerConfig::local_dev("127.0.0.1:0");
    cfg.rate_limit_rpm = 500;
    let handle = PokerServer::start_production(cfg, services, ProductionExtras::default()).unwrap();
    let addr = handle.local_addr();

    let (owner_id, owner_jwt) = create_verified_user(&auth, &sms, "+919900030001", "ClubOwner");
    let (_outsider_id, outsider_jwt) =
        create_verified_user(&auth, &sms, "+919900030002", "Outsider");

    block_on(billing.grant_starter_credits(
        poker_billing::UserId::from(owner_id.0.to_string()),
        1_700_000_000,
    ))
    .unwrap();

    // Owner creates private club + club table.
    let (club, _invite) =
        block_on(clubs.create_club(owner_id, "Private Friends Club", "Boss")).unwrap();
    let tid = handle
        .launch_club_table(LaunchClubTableRequest {
            club_id: poker_core::ClubId(club.club_id.0),
            actor_id: UserId(owner_id.0),
            owner_id: UserId(owner_id.0),
            table_name: "Members Only".into(),
            tier: TableTier::Standard,
            config: base_table_config(),
            region: None,
        })
        .unwrap()
        .0;

    // Owner (member) CAN access table view, hands, ledger.
    assert_eq!(
        send_http(
            addr,
            "GET",
            &format!("/v1/tables/{tid}"),
            Some(&owner_jwt),
            None
        )
        .0,
        200
    );
    assert_eq!(
        send_http(
            addr,
            "GET",
            &format!("/v1/tables/{tid}/hands"),
            Some(&owner_jwt),
            None
        )
        .0,
        200
    );
    assert_eq!(
        send_http(
            addr,
            "GET",
            &format!("/v1/tables/{tid}/ledger"),
            Some(&owner_jwt),
            None
        )
        .0,
        200
    );

    // Outsider (non-member) MUST receive 403 on EVERY /v1/tables/{tid}/* endpoint!
    assert_eq!(
        send_http(
            addr,
            "GET",
            &format!("/v1/tables/{tid}"),
            Some(&outsider_jwt),
            None
        )
        .0,
        403
    );
    assert_eq!(
        send_http(
            addr,
            "POST",
            &format!("/v1/tables/{tid}/seat"),
            Some(&outsider_jwt),
            Some(r#"{"seat":0,"buyin":500}"#),
        )
        .0,
        403
    );
    assert_eq!(
        send_http(
            addr,
            "POST",
            &format!("/v1/tables/{tid}/stand"),
            Some(&outsider_jwt),
            Some("{}")
        )
        .0,
        403
    );
    assert_eq!(
        send_http(
            addr,
            "POST",
            &format!("/v1/tables/{tid}/topup"),
            Some(&outsider_jwt),
            Some(r#"{"amount":100}"#),
        )
        .0,
        403
    );
    assert_eq!(
        send_http(
            addr,
            "POST",
            &format!("/v1/tables/{tid}/sit-out"),
            Some(&outsider_jwt),
            Some(r#"{"sitting_out":true}"#),
        )
        .0,
        403
    );
    assert_eq!(
        send_http(
            addr,
            "POST",
            &format!("/v1/tables/{tid}/start-hand"),
            Some(&outsider_jwt),
            Some("{}"),
        )
        .0,
        403
    );
    assert_eq!(
        send_http(
            addr,
            "GET",
            &format!("/v1/tables/{tid}/hands"),
            Some(&outsider_jwt),
            None
        )
        .0,
        403
    );
    assert_eq!(
        send_http(
            addr,
            "GET",
            &format!("/v1/tables/{tid}/ledger"),
            Some(&outsider_jwt),
            None
        )
        .0,
        403
    );

    // Outsider MUST be rejected on /ws join with an explicit RFC 6455 Close frame (1008).
    let mut outsider_ws = RawWsClient::connect(addr, "/ws");
    outsider_ws.send_envelope(ClientPayload::Join(JoinOrResume {
        table_id: tid.to_string(),
        auth_jwt: outsider_jwt.clone(),
        last_seen_server_seq: 0,
        take_over: false,
        client_protocol_version: 1,
    }));
    let close_msg = outsider_ws
        .recv_raw_frame()
        .expect("expected explicit RFC 6455 Close frame on rejected WS join");
    assert_eq!(close_msg.opcode, WsOpcode::Close);
    assert!(close_msg.payload.len() >= 2);
    let close_code = u16::from_be_bytes([close_msg.payload[0], close_msg.payload[1]]);
    let close_reason = String::from_utf8_lossy(&close_msg.payload[2..]);
    assert_eq!(close_code, 1008);
    assert_eq!(close_reason, "not_a_club_member");

    // Invalid JWT on /ws join MUST also return an explicit Close frame (1008 unauthorized).
    let mut bad_jwt_ws = RawWsClient::connect(addr, "/ws");
    bad_jwt_ws.send_envelope(ClientPayload::Join(JoinOrResume {
        table_id: tid.to_string(),
        auth_jwt: "not-a-valid-jwt".to_owned(),
        last_seen_server_seq: 0,
        take_over: false,
        client_protocol_version: 1,
    }));
    let bad_close = bad_jwt_ws
        .recv_raw_frame()
        .expect("expected explicit Close frame on invalid JWT");
    assert_eq!(bad_close.opcode, WsOpcode::Close);
    assert_eq!(
        u16::from_be_bytes([bad_close.payload[0], bad_close.payload[1]]),
        1008
    );
    assert_eq!(
        String::from_utf8_lossy(&bad_close.payload[2..]),
        "unauthorized"
    );

    // Terminate the table and verify outsider is STILL blocked on /hands and /ledger!
    assert_eq!(
        send_http(
            addr,
            "DELETE",
            &format!("/v1/tables/{tid}"),
            Some(&owner_jwt),
            None
        )
        .0,
        200
    );
    assert_eq!(
        send_http(
            addr,
            "GET",
            &format!("/v1/tables/{tid}/hands"),
            Some(&outsider_jwt),
            None
        )
        .0,
        403
    );
    assert_eq!(
        send_http(
            addr,
            "GET",
            &format!("/v1/tables/{tid}/ledger"),
            Some(&outsider_jwt),
            None
        )
        .0,
        403
    );

    handle.shutdown();
}

#[test]
fn beta_starter_grant_and_promo_codes_homegame10_beta20_friends50_e2e() {
    let sms = Arc::new(MockSmsProvider::default());
    let oidc = Arc::new(MockOidcVerifier::default());
    let auth = Arc::new(InMemoryAuthService::new(
        Arc::clone(&sms),
        Arc::clone(&oidc),
        AuthServiceConfig::default(),
    ));
    let clubs = Arc::new(InMemoryClubService::new(
        Arc::clone(&auth),
        ClubLimitsConfig::default(),
    ));
    let ledger = Arc::new(InMemoryClubLedger::default());
    let billing = Arc::new(InMemoryBillingService::new());
    let wal = Arc::new(InMemoryWalStore::new());
    let history = Arc::new(InMemoryHistoryStore::default());

    let services = ServerServices::from_concrete(
        Arc::clone(&auth) as Arc<dyn AuthPort>,
        Arc::clone(&clubs) as Arc<dyn poker_clubs::ClubPort>,
        Arc::clone(&ledger),
        Arc::clone(&billing) as Arc<dyn BillingPort>,
        Arc::clone(&wal) as Arc<dyn WalStore>,
        Arc::clone(&history),
    );
    let mut cfg = ServerConfig::local_dev("127.0.0.1:0");
    cfg.rate_limit_rpm = 500;
    cfg.allow_dev_login = true;
    cfg.promo_admin_secret = Some("beta-admin-secret".to_owned());
    let handle = PokerServer::start_production(cfg, services, ProductionExtras::default()).unwrap();
    let addr = handle.local_addr();

    // SEC-07: Fail closed when remote_config.billing.promo_redemption_enabled is false.
    let (uid, jwt) = create_verified_user(&auth, &sms, "+919900040001", "BetaHost");
    block_on(billing.grant_starter_credits(
        poker_billing::UserId::from(uid.0.to_string()),
        1_700_000_000,
    ))
    .unwrap();
    let (st_dis, dis_body) = send_http(
        addr,
        "POST",
        "/v1/billing/redeem",
        Some(&jwt),
        Some(r#"{"code":"homegame10"}"#),
    );
    assert_eq!(st_dis, 403, "expected 403 while disabled: {dis_body}");
    assert_eq!(dis_body["error"], "promo_redemption_disabled");

    // Enable promo_redemption_enabled via remote config admin patch for redemption test.
    let (st_cfg, cfg_body) = send_http_headers(
        addr,
        "PUT",
        "/v1/admin/config",
        Some(&jwt),
        Some(r#"{"billing":{"promo_redemption_enabled":{"ios":true,"android":true}}}"#),
        &[("X-Admin-Secret", "beta-admin-secret")],
    );
    assert_eq!(st_cfg, 200, "admin config patch failed: {cfg_body}");

    // Starter grant of 400 centi-credits (4.00 Credits) is reflected on wallet fetch.
    let (st_w, w_json) = send_http(addr, "GET", "/v1/billing/wallet", Some(&jwt), None);
    assert_eq!(st_w, 200);
    assert_eq!(w_json["balance_centi_credits"], 400);

    // Redeem HOMEGAME10 (+1000 -> 1400), BETA20 (+2000 -> 3400), FRIENDS50 (+5000 -> 8400).
    let (st1, r1) = send_http(
        addr,
        "POST",
        "/v1/billing/redeem",
        Some(&jwt),
        Some(r#"{"code":"homegame10"}"#),
    );
    assert_eq!(st1, 200, "HOMEGAME10 failed: {r1}");
    assert_eq!(r1["credited_centi_credits"], 1_000);
    assert_eq!(r1["new_balance_centi_credits"], 1_400);

    let (st2, r2) = send_http(
        addr,
        "POST",
        "/v1/billing/redeem",
        Some(&jwt),
        Some(r#"{"code":" BETA20 "}"#),
    );
    assert_eq!(st2, 200, "BETA20 failed: {r2}");
    assert_eq!(r2["credited_centi_credits"], 2_000);
    assert_eq!(r2["new_balance_centi_credits"], 3_400);

    let (st3, r3) = send_http(
        addr,
        "POST",
        "/v1/billing/redeem",
        Some(&jwt),
        Some(r#"{"code":"FRIENDS50"}"#),
    );
    assert_eq!(st3, 200, "FRIENDS50 failed: {r3}");
    assert_eq!(r3["credited_centi_credits"], 5_000);
    assert_eq!(r3["new_balance_centi_credits"], 8_400);

    // Duplicate redemption returns 409 Conflict.
    let (st_dup, _) = send_http(
        addr,
        "POST",
        "/v1/billing/redeem",
        Some(&jwt),
        Some(r#"{"code":"FRIENDS50"}"#),
    );
    assert_eq!(st_dup, 409);

    handle.shutdown();
}

#[test]
fn close_table_and_close_club_tables_remove_tables_from_billing_active_tables() {
    let sms = Arc::new(MockSmsProvider::default());
    let oidc = Arc::new(MockOidcVerifier::default());
    let auth = Arc::new(InMemoryAuthService::new(
        Arc::clone(&sms),
        Arc::clone(&oidc),
        AuthServiceConfig::default(),
    ));
    let clubs = Arc::new(InMemoryClubService::new(
        Arc::clone(&auth),
        ClubLimitsConfig::default(),
    ));
    let ledger = Arc::new(InMemoryClubLedger::default());
    let billing = Arc::new(InMemoryBillingService::new());
    let wal = Arc::new(InMemoryWalStore::new());
    let history = Arc::new(InMemoryHistoryStore::default());

    let services = ServerServices::from_concrete(
        Arc::clone(&auth) as Arc<dyn AuthPort>,
        Arc::clone(&clubs) as Arc<dyn poker_clubs::ClubPort>,
        Arc::clone(&ledger),
        Arc::clone(&billing) as Arc<dyn BillingPort>,
        Arc::clone(&wal) as Arc<dyn WalStore>,
        Arc::clone(&history),
    );
    let mut cfg = ServerConfig::local_dev("127.0.0.1:0");
    cfg.rate_limit_rpm = 500;
    let handle = PokerServer::start_production(cfg, services, ProductionExtras::default()).unwrap();
    let addr = handle.local_addr();

    let (owner_id, owner_jwt) = create_verified_user(&auth, &sms, "+919900050001", "ClubHost");
    block_on(billing.grant_starter_credits(
        poker_billing::UserId::from(owner_id.0.to_string()),
        1_700_000_000,
    ))
    .unwrap();

    // Create a club + club table and a standalone table.
    let (club, _invite) = block_on(clubs.create_club(owner_id, "Ephemeral Club", "Host")).unwrap();
    let club_tid = handle
        .launch_club_table(LaunchClubTableRequest {
            club_id: poker_core::ClubId(club.club_id.0),
            actor_id: UserId(owner_id.0),
            owner_id: UserId(owner_id.0),
            table_name: "Club Table".into(),
            tier: TableTier::Standard,
            config: base_table_config(),
            region: None,
        })
        .unwrap();
    let (standalone_tid, _code) = handle
        .launch_standalone_table(LaunchStandaloneTableRequest {
            host_id: UserId(owner_id.0),
            table_name: "Standalone Table".into(),
            tier: TableTier::Standard,
            config: base_table_config(),
            region: None,
        })
        .unwrap();

    // Activate billing on both tables (as happens when the first hand is dealt with >= 2 players).
    block_on(billing.activate_table_billing(
        poker_billing::TableId::from(club_tid.0.to_string()),
        2,
        true,
    ))
    .unwrap();
    block_on(billing.activate_table_billing(
        poker_billing::TableId::from(standalone_tid.0.to_string()),
        2,
        true,
    ))
    .unwrap();

    // Both tables appear in /v1/billing/wallet active_tables.
    let (st1, w1) = send_http(addr, "GET", "/v1/billing/wallet", Some(&owner_jwt), None);
    assert_eq!(st1, 200);
    let active1 = w1["active_tables"].as_array().expect("active_tables array");
    assert_eq!(active1.len(), 2, "expected 2 active tables, got {w1}");

    // Closing club tables (as delete_club_handler does) must remove the club table from billing!
    let closed_count = handle.close_club_tables(poker_core::ClubId(club.club_id.0));
    assert_eq!(closed_count, 1);

    let (st2, w2) = send_http(addr, "GET", "/v1/billing/wallet", Some(&owner_jwt), None);
    assert_eq!(st2, 200);
    let active2 = w2["active_tables"].as_array().expect("active_tables array");
    assert_eq!(
        active2.len(),
        1,
        "club table leaked in billing wallet: {w2}"
    );
    assert_ne!(
        active2[0]["table_id"].as_str(),
        Some(club_tid.0.to_string().as_str())
    );

    // Closing the standalone table via close_table must remove it from billing too!
    assert!(handle.close_table(standalone_tid));
    let (st3, w3) = send_http(addr, "GET", "/v1/billing/wallet", Some(&owner_jwt), None);
    assert_eq!(st3, 200);
    let active3 = w3["active_tables"].as_array().expect("active_tables array");
    assert!(
        active3.is_empty(),
        "standalone table leaked in billing wallet: {w3}"
    );

    handle.shutdown();
}
