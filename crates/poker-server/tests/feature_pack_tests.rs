//! End-to-end integration tests for ROE tables, buy-in/reload approvals, multi-chip
//! timebank snapshots, room deep links, resume notifications, auto table names, and
//! shared hand replay links.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use poker_auth::{
    AuthPort, AuthServiceConfig, InMemoryAuthService, MockOidcVerifier, MockSmsProvider,
};
use poker_billing::{BillingPort, InMemoryBillingService};
use poker_clubs::{ClubLimitsConfig, ClubPort, InMemoryClubService};
use poker_core::{EngineCommand, TableId, UserId};
use poker_history::InMemoryHistoryStore;
use poker_ledger::InMemoryClubLedger;
use poker_pg::NotificationPreferences;
use poker_proto::{
    ActionKind, ClientEnvelope, ClientPayload, FloorCommand, FloorControlKind, GameVariant,
    JoinOrResume, PauseTable, PlayerAction, PreActionKind, ProtoMessage, SeatStatus,
    ServerEnvelope, ServerPayload, SessionNotice, SessionNoticeKind, SetPreActionCmd, Street,
    TableDeltaKind,
};
use poker_server::{
    block_on, channel_id_for_kind, compute_ws_accept_key, now_ms, read_ws_message,
    should_deliver_notification, PokerServer, ProductionExtras, ServerConfig, ServerServices,
    TableNotificationEvent, WsOpcode,
};
use poker_wal::{InMemoryWalStore, WalStore};

fn send_http_raw(
    addr: SocketAddr,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    accept: Option<&str>,
    json_body: Option<&str>,
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect to local server");
    let body = json_body.unwrap_or("");
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    if let Some(tok) = bearer {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    if let Some(acc) = accept {
        req.push_str(&format!("Accept: {acc}\r\n"));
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
    let body_str = String::from_utf8_lossy(&raw[split + 4..]).to_string();
    (status, body_str)
}

fn send_http_json(
    addr: SocketAddr,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    json_body: Option<&str>,
) -> (u16, serde_json::Value) {
    let (status, body) = send_http_raw(addr, method, path, bearer, None, json_body);
    let val = serde_json::from_str(&body).unwrap_or(serde_json::Value::Null);
    (status, val)
}

fn create_verified_user(
    auth: &InMemoryAuthService<MockSmsProvider, MockOidcVerifier>,
    sms: &MockSmsProvider,
    phone: &str,
    name: &str,
) -> (poker_auth::UserId, String) {
    let ip = format!(
        "10.0.{}.{}",
        phone.bytes().rev().nth(1).unwrap_or(1),
        phone.bytes().last().unwrap_or(1)
    );
    block_on(auth.request_phone_otp(phone, &ip)).unwrap();
    let code = sms.last_otp_for(phone).unwrap();
    let res = auth.verify_phone_otp(phone, &code, Some(name)).unwrap();
    let uid = res.account.user_id;
    auth.confirm_age_18_plus(uid).unwrap();
    (uid, res.tokens.access_token)
}

struct WsClient {
    stream: TcpStream,
    next_msg_id: u64,
}

impl WsClient {
    fn connect(addr: SocketAddr) -> Self {
        let mut stream = TcpStream::connect(addr).expect("ws connect");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let key = "dGhlIHNhbXBsZSBub25jZQ==";
        let req = format!(
            "GET /ws HTTP/1.1\r\nHost: {addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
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
        assert!(got_accept);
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

    fn recv_until<F>(&mut self, mut pred: F) -> ServerEnvelope
    where
        F: FnMut(&ServerEnvelope) -> bool,
    {
        for _ in 0..80 {
            let msg = read_ws_message(&mut self.stream)
                .expect("read ws")
                .expect("unexpected EOF");
            match msg.opcode {
                WsOpcode::Ping => {
                    self.send_masked_frame(WsOpcode::Pong, &msg.payload);
                }
                WsOpcode::Binary => {
                    let env = ServerEnvelope::decode(&msg.payload).unwrap();
                    if pred(&env) {
                        return env;
                    }
                }
                _ => {}
            }
        }
        panic!("did not receive matching ServerEnvelope");
    }

    fn drain_frames(&mut self, wait: Duration) -> Vec<ServerEnvelope> {
        let mut out = Vec::new();
        self.stream.set_read_timeout(Some(wait)).unwrap();
        loop {
            match read_ws_message(&mut self.stream) {
                Ok(Some(msg)) => match msg.opcode {
                    WsOpcode::Ping => {
                        self.send_masked_frame(WsOpcode::Pong, &msg.payload);
                    }
                    WsOpcode::Binary => {
                        out.push(ServerEnvelope::decode(&msg.payload).unwrap());
                    }
                    _ => {}
                },
                Ok(None) => break,
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut =>
                {
                    break;
                }
                Err(e) => panic!("unexpected ws read error: {e}"),
            }
        }
        self.stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        out
    }

    fn expect_no_frame(&mut self, wait: Duration) {
        let frames = self.drain_frames(wait);
        assert!(
            frames.is_empty(),
            "expected zero frames, got {} frames: {frames:?}",
            frames.len()
        );
    }
}

#[allow(clippy::type_complexity)]
fn setup_env() -> (
    Arc<InMemoryAuthService<MockSmsProvider, MockOidcVerifier>>,
    Arc<MockSmsProvider>,
    Arc<InMemoryClubService<InMemoryAuthService<MockSmsProvider, MockOidcVerifier>>>,
    Arc<InMemoryBillingService>,
    Arc<Mutex<Vec<TableNotificationEvent>>>,
    poker_server::ServerHandle,
) {
    let sms = Arc::new(MockSmsProvider::default());
    let oidc = Arc::new(MockOidcVerifier::default());
    let auth = Arc::new(InMemoryAuthService::new(
        Arc::clone(&sms),
        oidc,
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
    let captured: Arc<Mutex<Vec<TableNotificationEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let captured_ref = Arc::clone(&captured);

    let mut services = ServerServices::from_concrete(
        Arc::clone(&auth) as Arc<dyn AuthPort>,
        Arc::clone(&clubs) as Arc<dyn ClubPort>,
        ledger,
        Arc::clone(&billing) as Arc<dyn BillingPort>,
        wal as Arc<dyn WalStore>,
        history,
    );
    services.on_notify = Some(Arc::new(move |ev| {
        captured_ref.lock().unwrap().push(ev);
    }));

    let mut cfg = ServerConfig::local_dev("127.0.0.1:0");
    cfg.rate_limit_rpm = 1_000;
    let handle = PokerServer::start_production(cfg, services, ProductionExtras::default()).unwrap();
    (auth, sms, clubs, billing, captured, handle)
}

#[test]
fn auto_table_name_generation_and_roe_variant_over_http_and_ws() {
    let (auth, sms, clubs, billing, _notifs, handle) = setup_env();
    let addr = handle.local_addr();
    let (host_uid, host_jwt) = create_verified_user(&auth, &sms, "+15550008101", "Host");
    let (p2_uid, p2_jwt) = create_verified_user(&auth, &sms, "+15550008102", "P2");
    billing.seed_balance(poker_billing::UserId::from(host_uid.0.to_string()), 5_000);

    // 1. Launch standalone ROE table with omitted table_name -> readable `"<Weekday> <TimeOfDay> Mixed"`
    let (st, created) = send_http_json(
        addr,
        "POST",
        "/v1/tables/standalone",
        Some(&host_jwt),
        Some(
            r#"{
                "variant": "roe",
                "max_seats": 2,
                "small_blind": 10,
                "big_blind": 20,
                "min_buyin": 100,
                "max_buyin": 5000,
                "action_clock_ms": 15000,
                "timebank_initial_ms": 15000,
                "timebank_max_chips": 4,
                "require_reload_approval": true
            }"#,
        ),
    );
    assert_eq!(st, 201, "create standalone ROE failed: {created}");
    let tid = TableId(created["table_id"].as_u64().unwrap());
    let room_code = created["room_code"].as_str().unwrap().to_owned();

    // Check GET /v1/tables/{id} returns ROE, auto-generated name, and config fields.
    let (st_v, meta_json) = send_http_json(
        addr,
        "GET",
        &format!("/v1/tables/{}", tid.0),
        Some(&host_jwt),
        None,
    );
    assert_eq!(st_v, 200);
    let tname = meta_json["table_name"].as_str().unwrap();
    let tparts: Vec<&str> = tname.split(' ').collect();
    assert_eq!(tparts.len(), 3, "got table_name: {tname}");
    assert!(
        ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"]
            .contains(&tparts[0]),
        "got table_name: {tname}"
    );
    assert!(
        ["Morning", "Afternoon", "Evening", "Night"].contains(&tparts[1]),
        "got table_name: {tname}"
    );
    assert_eq!(tparts[2], "Mixed", "got table_name: {tname}");
    assert_eq!(meta_json["variant"], "ROE");
    assert_eq!(meta_json["is_roe"], true);
    assert_eq!(meta_json["require_buyin_approval"], true);
    assert_eq!(meta_json["timebank_initial_ms"], 15_000);
    assert_eq!(meta_json["timebank_max_chips"], 4);

    // Check public room deep link GET /t/{room_code}
    let (st_dl, html_dl) = send_http_raw(
        addr,
        "GET",
        &format!("/t/{}", room_code.to_ascii_lowercase()),
        None,
        None,
        None,
    );
    assert_eq!(st_dl, 200);
    assert!(
        html_dl.contains(&format!(
            "<a class=\"btn\" href=\"clubpoker://t/{room_code}\">Open in Ace Kicker</a>"
        )),
        "deep link HTML mismatch: {html_dl}"
    );

    // 2. Club table with blank table_name -> readable `"<Weekday> <TimeOfDay> Omaha"`; explicit name preserved
    let (club, _) = block_on(clubs.create_club(host_uid, "ROE Club", "Host")).unwrap();
    let (st_c1, club_tbl1) = send_http_json(
        addr,
        "POST",
        "/v1/tables/club",
        Some(&host_jwt),
        Some(&format!(
            r#"{{
                "club_id": {},
                "table_name": "   ",
                "variant": "plo4",
                "max_seats": 6,
                "small_blind": 25,
                "big_blind": 50,
                "min_buyin": 500,
                "max_buyin": 5000,
                "action_clock_ms": 15000,
                "timebank_initial_ms": 0
            }}"#,
            club.club_id.0
        )),
    );
    assert_eq!(st_c1, 201);
    let (_, club_view1) = send_http_json(
        addr,
        "GET",
        &format!("/v1/tables/{}", club_tbl1["table_id"].as_u64().unwrap()),
        Some(&host_jwt),
        None,
    );
    let cname1 = club_view1["table_name"].as_str().unwrap();
    let cparts1: Vec<&str> = cname1.split(' ').collect();
    assert_eq!(cparts1.len(), 3, "got table_name: {cname1}");
    assert!(
        ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"]
            .contains(&cparts1[0]),
        "got table_name: {cname1}"
    );
    assert!(
        ["Morning", "Afternoon", "Evening", "Night"].contains(&cparts1[1]),
        "got table_name: {cname1}"
    );
    assert_eq!(cparts1[2], "Omaha", "got table_name: {cname1}");
    assert_eq!(club_view1["variant"], "PLO4");
    assert_eq!(club_view1["timebank_max_chips"], 0);

    let (st_c2, club_tbl2) = send_http_json(
        addr,
        "POST",
        "/v1/tables/club",
        Some(&host_jwt),
        Some(&format!(
            r#"{{
                "club_id": {},
                "table_name": "Friday Night Holdem",
                "variant": "nlh",
                "max_seats": 6,
                "small_blind": 10,
                "big_blind": 20,
                "min_buyin": 200,
                "max_buyin": 2000,
                "action_clock_ms": 15000
            }}"#,
            club.club_id.0
        )),
    );
    assert_eq!(st_c2, 201);
    let (_, club_view2) = send_http_json(
        addr,
        "GET",
        &format!("/v1/tables/{}", club_tbl2["table_id"].as_u64().unwrap()),
        Some(&host_jwt),
        None,
    );
    assert_eq!(club_view2["table_name"], "Friday Night Holdem");
    assert_eq!(club_view2["variant"], "NLH");
    assert_eq!(club_view2["timebank_max_chips"], 3);

    // 3. Verify ROE WS TableSnapshot starts NLH and rotates to PLO4 on orbit 2!
    let (st_s1, seat1_resp) = send_http_json(
        addr,
        "POST",
        &format!("/v1/tables/{room_code}/seat"),
        Some(&host_jwt),
        Some(r#"{"seat": 0, "buyin": 1000}"#),
    );
    assert_eq!(st_s1, 200);
    assert_eq!(seat1_resp["pending_approval"], false); // host auto-approved

    // Seat P2 directly via engine for speed so we test WS ROE orbit rotation cleanly.
    handle
        .apply_table_command(
            tid,
            EngineCommand::SeatPlayer {
                player_id: UserId(p2_uid.0),
                display_name: "P2".into(),
                seat: 1,
                buyin: 1_000,
                now_ms: now_ms(),
            },
        )
        .unwrap();

    let mut ws = WsClient::connect(addr);
    ws.send_envelope(ClientPayload::Join(JoinOrResume {
        table_id: tid.0.to_string(),
        auth_jwt: host_jwt,
        last_seen_server_seq: 0,
        take_over: false,
        client_protocol_version: 1,
    }));
    let snap0 = ws.recv_until(|e| matches!(e.payload, Some(ServerPayload::Snapshot(_))));
    let ServerPayload::Snapshot(s0) = snap0.payload.unwrap() else {
        unreachable!();
    };
    assert!(s0.is_roe);
    assert_eq!(s0.variant, GameVariant::Nlh);
    assert_eq!(s0.timebank_chip_ms, 15_000);
    assert_eq!(s0.seats[0].timebank_chips, 4);

    let mut ws2 = WsClient::connect(addr);
    ws2.send_envelope(ClientPayload::Join(JoinOrResume {
        table_id: tid.0.to_string(),
        auth_jwt: p2_jwt,
        last_seen_server_seq: 0,
        take_over: false,
        client_protocol_version: 1,
    }));
    let _ = ws2.recv_until(|e| matches!(e.payload, Some(ServerPayload::Snapshot(_))));

    // Play 2 quick hands (heads-up orbit = 2 hands) -> Hand 3 rotates to PLO4!
    for h in 0..3 {
        handle
            .apply_table_command(
                tid,
                EngineCommand::StartHand {
                    rng_seed: [h as u8 + 1; 32],
                    force_bomb_pot: false,
                    now_ms: now_ms(),
                },
            )
            .unwrap();
        if h < 2 {
            let v = handle.project_table_view(tid, None).unwrap();
            let acting_seat = v.acting_seat.unwrap();
            let acting_uid = v.seats[acting_seat as usize].as_ref().unwrap().player_id;
            let acting_tok = v.turn_token.unwrap();
            let cli = if acting_uid.0 == host_uid.0 {
                &mut ws
            } else {
                &mut ws2
            };
            cli.send_envelope(ClientPayload::Action(PlayerAction {
                hand_id: v.current_hand_id.unwrap().0,
                turn_token: acting_tok,
                action_kind: ActionKind::Fold,
                amount: 0,
            }));
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    let snap_plo = ws.recv_until(|e| {
        matches!(
            e.payload,
            Some(ServerPayload::Snapshot(ref s)) if s.hand_id == 3 && s.variant == GameVariant::Plo4
        )
    });
    let ServerPayload::Snapshot(s_plo) = snap_plo.payload.unwrap() else {
        unreachable!();
    };
    assert!(s_plo.is_roe);
    assert_eq!(s_plo.variant, GameVariant::Plo4);
    assert_eq!(s_plo.seats[0].hole_card_count, 4);

    handle.shutdown();
}

#[test]
fn buyin_reload_approval_notifications_and_table_resumed_e2e() {
    let (auth, sms, _clubs, billing, notifs, handle) = setup_env();
    let addr = handle.local_addr();
    let (host_uid, host_jwt) = create_verified_user(&auth, &sms, "+15550008201", "Host");
    let (p2_uid, p2_jwt) = create_verified_user(&auth, &sms, "+15550008202", "Alice");
    billing.seed_balance(poker_billing::UserId::from(host_uid.0.to_string()), 5_000);

    let (st, created) = send_http_json(
        addr,
        "POST",
        "/v1/tables/standalone",
        Some(&host_jwt),
        Some(
            r#"{
                "table_name": "Approval Room",
                "variant": "NLH",
                "max_seats": 6,
                "small_blind": 10,
                "big_blind": 20,
                "min_buyin": 100,
                "max_buyin": 2000,
                "require_buyin_approval": true
            }"#,
        ),
    );
    assert_eq!(st, 201);
    let tid = TableId(created["table_id"].as_u64().unwrap());
    let code = created["room_code"].as_str().unwrap().to_owned();

    // Host connects WS to observe pending_buyin_request_count & pause/resume
    let mut host_ws = WsClient::connect(addr);
    host_ws.send_envelope(ClientPayload::Join(JoinOrResume {
        table_id: tid.0.to_string(),
        auth_jwt: host_jwt.clone(),
        last_seen_server_seq: 0,
        take_over: false,
        client_protocol_version: 1,
    }));
    let init_snap = host_ws.recv_until(|e| matches!(e.payload, Some(ServerPayload::Snapshot(_))));
    let ServerPayload::Snapshot(s0) = init_snap.payload.unwrap() else {
        unreachable!();
    };
    assert!(s0.require_buyin_approval);
    assert_eq!(s0.pending_buyin_request_count, 0);

    // P2 requests seat -> pending_approval: true
    let (st_seat, seat_json) = send_http_json(
        addr,
        "POST",
        &format!("/v1/tables/{code}/seat"),
        Some(&p2_jwt),
        Some(r#"{"seat": 1, "buyin": 500}"#),
    );
    assert_eq!(st_seat, 200);
    assert_eq!(seat_json["pending_approval"], true);
    let req_id_1 = seat_json["request_id"].as_u64().unwrap();

    // Host receives WS snapshot with pending_buyin_request_count == 1
    let badge_snap = host_ws.recv_until(|e| {
        matches!(
            e.payload,
            Some(ServerPayload::Snapshot(ref s)) if s.pending_buyin_request_count == 1
        )
    });
    assert!(matches!(
        badge_snap.payload,
        Some(ServerPayload::Snapshot(_))
    ));

    // TABLE_BUYIN_REQUEST notification emitted to host
    assert!(notifs.lock().unwrap().iter().any(|n| {
        n.kind == "TABLE_BUYIN_REQUEST"
            && n.recipient_user_ids.contains(&host_uid.0)
            && n.table_id == Some(tid.0)
    }));

    // Non-host forbidden from listing requests
    let (st_forbid, _) = send_http_json(
        addr,
        "GET",
        &format!("/v1/tables/{code}/buyin-requests"),
        Some(&p2_jwt),
        None,
    );
    assert_eq!(st_forbid, 403);

    // Host lists via alias /reload-requests
    let (st_list, list_json) = send_http_json(
        addr,
        "GET",
        &format!("/v1/tables/{code}/reload-requests"),
        Some(&host_jwt),
        None,
    );
    assert_eq!(st_list, 200);
    let reqs = list_json["requests"].as_array().unwrap();
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0]["request_id"], req_id_1);
    assert_eq!(reqs[0]["kind"], "buy_in");
    assert_eq!(reqs[0]["user_id"], p2_uid.0);
    assert_eq!(reqs[0]["seat"], 1);
    assert_eq!(reqs[0]["amount"], 500);

    // Connect P2 WS so we also verify WS ModerationNotice on decision
    let mut p2_ws = WsClient::connect(addr);
    p2_ws.send_envelope(ClientPayload::Join(JoinOrResume {
        table_id: tid.0.to_string(),
        auth_jwt: p2_jwt.clone(),
        last_seen_server_seq: 0,
        take_over: false,
        client_protocol_version: 1,
    }));
    let _ = p2_ws.recv_until(|e| matches!(e.payload, Some(ServerPayload::Snapshot(_))));

    // Host approves buy-in
    let (st_dec, dec_json) = send_http_json(
        addr,
        "POST",
        &format!("/v1/tables/{code}/buyin-requests/{req_id_1}/decision"),
        Some(&host_jwt),
        Some(r#"{"approve": true}"#),
    );
    assert_eq!(st_dec, 200);
    assert_eq!(dec_json["request_id"], req_id_1);
    assert_eq!(dec_json["approved"], true);
    assert_eq!(dec_json["kind"], "buy_in");
    assert_eq!(dec_json["user_id"], p2_uid.0);
    assert_eq!(dec_json["amount"], 500);

    // P2 gets WS ModerationNotice + seated + TABLE_BUYIN_DECISION notification
    let notice = p2_ws.recv_until(|e| {
        matches!(
            e.payload,
            Some(ServerPayload::Notice(SessionNotice {
                notice: Some(SessionNoticeKind::Moderation(_))
            }))
        )
    });
    assert!(matches!(notice.payload, Some(ServerPayload::Notice(_))));
    assert!(notifs
        .lock()
        .unwrap()
        .iter()
        .any(|n| { n.kind == "TABLE_BUYIN_DECISION" && n.recipient_user_ids == vec![p2_uid.0] }));

    // P2 requests reload -> pending_approval: true
    let (st_top, top_json) = send_http_json(
        addr,
        "POST",
        &format!("/v1/tables/{code}/topup"),
        Some(&p2_jwt),
        Some(r#"{"amount": 400}"#),
    );
    assert_eq!(st_top, 200);
    assert_eq!(top_json["pending_approval"], true);
    let req_id_2 = top_json["request_id"].as_u64().unwrap();

    // Host declines reload via /reload-requests/{id}/decision
    let (st_dec2, dec_json2) = send_http_json(
        addr,
        "POST",
        &format!("/v1/tables/{code}/reload-requests/{req_id_2}/decision"),
        Some(&host_jwt),
        Some(r#"{"approve": false}"#),
    );
    assert_eq!(st_dec2, 200);
    assert_eq!(dec_json2["approved"], false);
    assert_eq!(dec_json2["kind"], "reload");

    // P2 submits another reload, then stands up -> pending reload request auto-pruned!
    let (st_top2, top_json2) = send_http_json(
        addr,
        "POST",
        &format!("/v1/tables/{code}/topup"),
        Some(&p2_jwt),
        Some(r#"{"amount": 300}"#),
    );
    assert_eq!(st_top2, 200);
    assert_eq!(top_json2["pending_approval"], true);

    let (st_stand, _) = send_http_json(
        addr,
        "POST",
        &format!("/v1/tables/{code}/stand"),
        Some(&p2_jwt),
        None,
    );
    assert_eq!(st_stand, 200);
    let (_, list_after_stand) = send_http_json(
        addr,
        "GET",
        &format!("/v1/tables/{code}/buyin-requests"),
        Some(&host_jwt),
        None,
    );
    assert_eq!(list_after_stand["requests"].as_array().unwrap().len(), 0);

    // Seat P2 again via host-approved path so we test TABLE_RESUMED notification when host resumes paused table!
    let _ = send_http_json(
        addr,
        "POST",
        &format!("/v1/tables/{code}/seat"),
        Some(&host_jwt),
        Some(r#"{"seat": 0, "buyin": 1000}"#),
    );
    handle
        .apply_table_command(
            tid,
            EngineCommand::SeatPlayer {
                player_id: UserId(p2_uid.0),
                display_name: "Alice".into(),
                seat: 1,
                buyin: 500,
                now_ms: now_ms(),
            },
        )
        .unwrap();

    notifs.lock().unwrap().clear();
    host_ws.send_envelope(ClientPayload::FloorCmd(FloorCommand {
        command: Some(FloorControlKind::Pause(PauseTable {
            paused: true,
            reason: "Break".into(),
        })),
    }));
    let _ = host_ws
        .recv_until(|e| matches!(e.payload, Some(ServerPayload::Snapshot(ref s)) if s.is_paused));
    host_ws.send_envelope(ClientPayload::FloorCmd(FloorCommand {
        command: Some(FloorControlKind::Pause(PauseTable {
            paused: false,
            reason: String::new(),
        })),
    }));
    let _ = host_ws
        .recv_until(|e| matches!(e.payload, Some(ServerPayload::Snapshot(ref s)) if !s.is_paused));
    std::thread::sleep(Duration::from_millis(60));
    let resumed_evs: Vec<_> = notifs
        .lock()
        .unwrap()
        .iter()
        .filter(|n| n.kind == "TABLE_RESUMED")
        .cloned()
        .collect();
    assert_eq!(resumed_evs.len(), 1);
    assert_eq!(resumed_evs[0].title, "Table Resumed");
    assert_eq!(resumed_evs[0].body, "Approval Room is back live!");
    assert_eq!(resumed_evs[0].exclude_user_id, Some(host_uid.0));
    assert!(resumed_evs[0].recipient_user_ids.contains(&p2_uid.0));
    assert!(!resumed_evs[0].recipient_user_ids.contains(&host_uid.0));

    // Verify notification channel & preference routing for new kinds
    assert_eq!(channel_id_for_kind("TABLE_RESUMED"), "club_games");
    assert_eq!(channel_id_for_kind("TABLE_BUYIN_REQUEST"), "club_requests");
    assert_eq!(channel_id_for_kind("TABLE_BUYIN_DECISION"), "club_requests");
    let prefs = NotificationPreferences::default();
    assert!(should_deliver_notification(
        &prefs,
        "TABLE_RESUMED",
        Some(1)
    ));
    assert!(should_deliver_notification(
        &prefs,
        "TABLE_BUYIN_REQUEST",
        None
    ));
    assert!(should_deliver_notification(
        &prefs,
        "TABLE_BUYIN_DECISION",
        None
    ));

    handle.shutdown();
}

#[test]
fn hand_replay_is_restricted_to_participants_and_does_not_leak_seeds() {
    let (auth, sms, _clubs, billing, _notifs, handle) = setup_env();
    let addr = handle.local_addr();
    let (u1, jwt1) = create_verified_user(&auth, &sms, "+15550008401", "Hero");
    let (_u2, jwt2) = create_verified_user(&auth, &sms, "+15550008402", "Villain");
    let (_u3, jwt3) = create_verified_user(&auth, &sms, "+15550008403", "Outsider");
    billing.seed_balance(poker_billing::UserId::from(u1.0.to_string()), 5_000);

    let (st, created) = send_http_json(
        addr,
        "POST",
        "/v1/tables/standalone",
        Some(&jwt1),
        Some(
            r#"{
                "table_name": "Replay Authz",
                "variant": "NLH",
                "max_seats": 2,
                "small_blind": 10,
                "big_blind": 20,
                "min_buyin": 100,
                "max_buyin": 2000
            }"#,
        ),
    );
    assert_eq!(st, 201);
    let tid = TableId(created["table_id"].as_u64().unwrap());
    for (jwt, seat) in [(&jwt1, 0), (&jwt2, 1)] {
        send_http_json(
            addr,
            "POST",
            &format!("/v1/tables/{}/seat", tid.0),
            Some(jwt),
            Some(&format!(r#"{{"seat": {seat}, "buyin": 1000}}"#)),
        );
    }
    handle
        .apply_table_command(
            tid,
            EngineCommand::StartHand {
                rng_seed: [0x55; 32],
                force_bomb_pot: false,
                now_ms: now_ms(),
            },
        )
        .unwrap();
    let v = handle.project_table_view(tid, None).unwrap();
    let acting_seat = v.acting_seat.unwrap();
    let acting_uid = v.seats[acting_seat as usize].as_ref().unwrap().player_id;
    let tok = v.turn_token.unwrap();
    handle
        .apply_table_command(
            tid,
            EngineCommand::PlayerAction {
                player_id: acting_uid,
                turn_token: tok,
                action: poker_core::BetAction::Fold,
                now_ms: now_ms(),
            },
        )
        .unwrap();

    let (st_hands, hands_json) = send_http_json(
        addr,
        "GET",
        &format!("/v1/tables/{}/hands", tid.0),
        Some(&jwt1),
        None,
    );
    assert_eq!(st_hands, 200);
    let hand_id = hands_json["hands"][0]["hand_id"].as_u64().unwrap();
    let path = format!("/v1/hands/{hand_id}/replay");

    // Participants can read the replay, and it never carries seed material.
    for jwt in [&jwt1, &jwt2] {
        let (st, body) = send_http_json(addr, "GET", &path, Some(jwt), None);
        assert_eq!(
            st, 200,
            "participant must be able to read their hand: {body}"
        );
        let raw = body.to_string();
        for forbidden in ["\"server_seed\":", "\"final_seed\":", "\"client_secret\":"] {
            assert!(!raw.contains(forbidden), "`{forbidden}` leaked: {raw}");
        }
    }

    // A logged-in user who did not play the hand (standalone table, so no club access) gets a
    // plain 404, indistinguishable from a hand id that does not exist.
    let (st_out, _) = send_http_json(addr, "GET", &path, Some(&jwt3), None);
    assert_eq!(
        st_out, 404,
        "non-participant must not read another table's hand"
    );
    let (st_missing, _) = send_http_json(
        addr,
        "GET",
        &format!("/v1/hands/{}/replay", hand_id + 10_000),
        Some(&jwt3),
        None,
    );
    assert_eq!(st_missing, 404);

    // Unauthenticated callers are rejected outright.
    let (st_anon, _) = send_http_json(addr, "GET", &path, None, None);
    assert_eq!(st_anon, 401);
}

#[test]
fn shared_hand_html_landing_and_public_replay_endpoint() {
    let (auth, sms, _clubs, billing, _notifs, handle) = setup_env();
    let addr = handle.local_addr();
    let (u1, jwt1) = create_verified_user(&auth, &sms, "+15550008301", "Hero");
    let (_u2, jwt2) = create_verified_user(&auth, &sms, "+15550008302", "Villain");
    billing.seed_balance(poker_billing::UserId::from(u1.0.to_string()), 5_000);

    let (st, created) = send_http_json(
        addr,
        "POST",
        "/v1/tables/standalone",
        Some(&jwt1),
        Some(
            r#"{
                "table_name": "Share Test",
                "variant": "NLH",
                "max_seats": 2,
                "small_blind": 10,
                "big_blind": 20,
                "min_buyin": 100,
                "max_buyin": 2000
            }"#,
        ),
    );
    assert_eq!(st, 201);
    let tid = TableId(created["table_id"].as_u64().unwrap());

    send_http_json(
        addr,
        "POST",
        &format!("/v1/tables/{}/seat", tid.0),
        Some(&jwt1),
        Some(r#"{"seat": 0, "buyin": 1000}"#),
    );
    send_http_json(
        addr,
        "POST",
        &format!("/v1/tables/{}/seat", tid.0),
        Some(&jwt2),
        Some(r#"{"seat": 1, "buyin": 1000}"#),
    );

    handle
        .apply_table_command(
            tid,
            EngineCommand::StartHand {
                rng_seed: [0x77; 32],
                force_bomb_pot: false,
                now_ms: now_ms(),
            },
        )
        .unwrap();
    let v = handle.project_table_view(tid, None).unwrap();
    let acting_seat = v.acting_seat.unwrap();
    let acting_uid = v.seats[acting_seat as usize].as_ref().unwrap().player_id;
    let tok = v.turn_token.unwrap();
    handle
        .apply_table_command(
            tid,
            EngineCommand::PlayerAction {
                player_id: acting_uid,
                turn_token: tok,
                action: poker_core::BetAction::Fold,
                now_ms: now_ms(),
            },
        )
        .unwrap();

    // Wait briefly for async history sink flush
    let (st_hands, hands_json) = send_http_json(
        addr,
        "GET",
        &format!("/v1/tables/{}/hands", tid.0),
        Some(&jwt1),
        None,
    );
    assert_eq!(st_hands, 200);
    let hand_id = hands_json["hands"][0]["hand_id"].as_u64().unwrap();

    // Share the hand
    let (st_share, share_json) = send_http_json(
        addr,
        "POST",
        &format!("/v1/hands/{hand_id}/share"),
        Some(&jwt1),
        Some(r#"{"anonymize": false}"#),
    );
    assert_eq!(st_share, 201);
    let slug = share_json["slug"].as_str().unwrap().to_owned();

    // 1. GET /h/{slug} without Accept: text/html returns JSON
    let (st_json, h_json) = send_http_json(addr, "GET", &format!("/h/{slug}"), None, None);
    assert_eq!(st_json, 200);
    assert_eq!(h_json["hand_id"], hand_id);
    assert_eq!(h_json["small_blind"], 10);
    assert_eq!(h_json["big_blind"], 20);
    assert!(h_json["text_summary"].as_str().is_some());

    // 2. GET /h/{slug} with Accept: text/html returns branded HTML with deep link
    let (st_html, html_body) = send_http_raw(
        addr,
        "GET",
        &format!("/h/{slug}"),
        None,
        Some("text/html,application/xhtml+xml"),
        None,
    );
    assert_eq!(st_html, 200);
    assert!(html_body.contains("NLH • 10/20 • Pot "));
    assert!(html_body.contains(&format!("clubpoker://h/{slug}")));
    assert!(html_body.contains("Open Hand Replay in Ace Kicker"));

    // 3. GET /v1/hands/shared/{slug}/replay (unauthenticated) matches GET /v1/hands/{hand_id}/replay
    let (st_auth_replay, auth_replay) = send_http_json(
        addr,
        "GET",
        &format!("/v1/hands/{hand_id}/replay"),
        Some(&jwt1),
        None,
    );
    assert_eq!(st_auth_replay, 200);

    let (st_pub_replay, pub_replay) = send_http_json(
        addr,
        "GET",
        &format!("/v1/hands/shared/{slug}/replay"),
        None,
        None,
    );
    assert_eq!(st_pub_replay, 200);
    assert_eq!(pub_replay["hand_id"], auth_replay["hand_id"]);
    assert_eq!(pub_replay["table_id"], auth_replay["table_id"]);
    assert_eq!(pub_replay["total_pot"], auth_replay["total_pot"]);
    assert_eq!(pub_replay["winning_hand"], auth_replay["winning_hand"]);
    assert_eq!(pub_replay["timeline"], auth_replay["timeline"]);
    assert_eq!(pub_replay["text_summary"], auth_replay["text_summary"]);

    handle.shutdown();
}

#[test]
fn pre_actions_owner_redaction_zero_leak_auto_clear_and_call_any_over_ws() {
    let (auth, sms, _clubs, billing, _notifs, handle) = setup_env();
    let addr = handle.local_addr();
    let (p1_uid, jwt1) = create_verified_user(&auth, &sms, "+15550008401", "P1");
    let (p2_uid, jwt2) = create_verified_user(&auth, &sms, "+15550008402", "P2");
    let (p3_uid, jwt3) = create_verified_user(&auth, &sms, "+15550008403", "P3");
    let (_spec_uid, jwt_spec) = create_verified_user(&auth, &sms, "+15550008404", "Spec");
    billing.seed_balance(poker_billing::UserId::from(p1_uid.0.to_string()), 5_000);

    let (st, created) = send_http_json(
        addr,
        "POST",
        "/v1/tables/standalone",
        Some(&jwt1),
        Some(
            r#"{
                "table_name": "PreAction WS Test",
                "variant": "NLH",
                "max_seats": 6,
                "small_blind": 10,
                "big_blind": 20,
                "min_buyin": 100,
                "max_buyin": 5000
            }"#,
        ),
    );
    assert_eq!(st, 201);
    let tid = TableId(created["table_id"].as_u64().unwrap());

    for (jwt, seat) in [(&jwt1, 0), (&jwt2, 1), (&jwt3, 2)] {
        let (seat_st, _) = send_http_json(
            addr,
            "POST",
            &format!("/v1/tables/{}/seat", tid.0),
            Some(jwt),
            Some(&format!(r#"{{"seat": {seat}, "buyin": 1000}}"#)),
        );
        assert_eq!(seat_st, 200);
    }

    let mut ws1 = WsClient::connect(addr);
    let mut ws2 = WsClient::connect(addr);
    let mut ws3 = WsClient::connect(addr);
    let mut ws_spec = WsClient::connect(addr);
    for (ws, jwt) in [
        (&mut ws1, &jwt1),
        (&mut ws2, &jwt2),
        (&mut ws3, &jwt3),
        (&mut ws_spec, &jwt_spec),
    ] {
        ws.send_envelope(ClientPayload::Join(JoinOrResume {
            table_id: tid.0.to_string(),
            auth_jwt: jwt.clone(),
            last_seen_server_seq: 0,
            take_over: false,
            client_protocol_version: 1,
        }));
        let _ = ws.recv_until(|e| matches!(e.payload, Some(ServerPayload::Snapshot(_))));
    }

    handle
        .apply_table_command(
            tid,
            EngineCommand::StartHand {
                rng_seed: [0x42; 32],
                force_bomb_pot: false,
                now_ms: now_ms(),
            },
        )
        .unwrap();

    // Receive initial dealt snapshots on all 4 clients.
    let snap1 = match ws1
        .recv_until(|e| matches!(e.payload, Some(ServerPayload::Snapshot(ref s)) if s.hand_id > 0))
        .payload
        .unwrap()
    {
        ServerPayload::Snapshot(s) => s,
        _ => unreachable!(),
    };
    let hand_id = snap1.hand_id;
    let tok1 = snap1.turn_token;
    assert_eq!(snap1.acting_seat, Some(0));
    let _ = ws2.recv_until(
        |e| matches!(e.payload, Some(ServerPayload::Snapshot(ref s)) if s.hand_id == hand_id),
    );
    let _ = ws3.recv_until(
        |e| matches!(e.payload, Some(ServerPayload::Snapshot(ref s)) if s.hand_id == hand_id),
    );
    let _ = ws_spec.recv_until(
        |e| matches!(e.payload, Some(ServerPayload::Snapshot(ref s)) if s.hand_id == hand_id),
    );
    for ws in [&mut ws1, &mut ws2, &mut ws3, &mut ws_spec] {
        let _ = ws.drain_frames(Duration::from_millis(40));
    }

    // 1. P3 (BB, seat 2) sets PreActionCheck -> ONLY P3 gets Snapshot; P1, P2, Spec get ZERO messages!
    ws3.send_envelope(ClientPayload::SetPreAction(SetPreActionCmd {
        hand_id,
        kind: PreActionKind::PreActionCheck,
        expected_bet: 0,
    }));
    let p3_snap = match ws3
        .recv_until(|e| matches!(e.payload, Some(ServerPayload::Snapshot(_))))
        .payload
        .unwrap()
    {
        ServerPayload::Snapshot(s) => s,
        _ => unreachable!(),
    };
    assert_eq!(p3_snap.viewer_pre_action, PreActionKind::PreActionCheck);
    assert_eq!(p3_snap.viewer_pre_action_amount, 0);
    ws1.expect_no_frame(Duration::from_millis(120));
    ws2.expect_no_frame(Duration::from_millis(120));
    ws_spec.expect_no_frame(Duration::from_millis(120));

    // 2. P1 (BTN, seat 0) raises to 60 -> P3's Check auto-clears and P3 immediately gets Snapshot with PreActionNone!
    ws1.send_envelope(ClientPayload::Action(PlayerAction {
        hand_id,
        turn_token: tok1,
        action_kind: ActionKind::RaiseTo,
        amount: 60,
    }));
    let p3_cleared_snap = match ws3
        .recv_until(|e| {
            matches!(
                e.payload,
                Some(ServerPayload::Snapshot(ref s))
                    if s.current_bet == 60 && s.viewer_pre_action == PreActionKind::PreActionNone
            )
        })
        .payload
        .unwrap()
    {
        ServerPayload::Snapshot(s) => s,
        _ => unreachable!(),
    };
    assert_eq!(
        p3_cleared_snap.viewer_pre_action,
        PreActionKind::PreActionNone
    );
    assert_eq!(p3_cleared_snap.viewer_pre_action_amount, 0);
    assert_eq!(p3_cleared_snap.acting_seat, Some(1));
    let p2_after_raise = match ws2
        .recv_until(
            |e| matches!(e.payload, Some(ServerPayload::Snapshot(ref s)) if s.current_bet == 60),
        )
        .payload
        .unwrap()
    {
        ServerPayload::Snapshot(s) => s,
        _ => unreachable!(),
    };
    assert_eq!(
        p2_after_raise.viewer_pre_action,
        PreActionKind::PreActionNone
    );
    let _ = ws1.recv_until(
        |e| matches!(e.payload, Some(ServerPayload::Snapshot(ref s)) if s.current_bet == 60),
    );
    let spec_after_raise = match ws_spec
        .recv_until(
            |e| matches!(e.payload, Some(ServerPayload::Snapshot(ref s)) if s.current_bet == 60),
        )
        .payload
        .unwrap()
    {
        ServerPayload::Snapshot(s) => s,
        _ => unreachable!(),
    };
    assert_eq!(
        spec_after_raise.viewer_pre_action,
        PreActionKind::PreActionNone
    );
    for ws in [&mut ws1, &mut ws2, &mut ws3, &mut ws_spec] {
        let _ = ws.drain_frames(Duration::from_millis(40));
    }

    // 3. Stale/invalid SetPreAction attempts snap requester back to PreActionNone with zero opponent frames.
    // 3a. P3 tries PreActionCheck while facing bet 60 -> rejected.
    ws3.send_envelope(ClientPayload::SetPreAction(SetPreActionCmd {
        hand_id,
        kind: PreActionKind::PreActionCheck,
        expected_bet: 0,
    }));
    let p3_rej1 = match ws3
        .recv_until(|e| matches!(e.payload, Some(ServerPayload::Snapshot(_))))
        .payload
        .unwrap()
    {
        ServerPayload::Snapshot(s) => s,
        _ => unreachable!(),
    };
    assert_eq!(p3_rej1.viewer_pre_action, PreActionKind::PreActionNone);
    ws1.expect_no_frame(Duration::from_millis(100));
    ws2.expect_no_frame(Duration::from_millis(100));
    ws_spec.expect_no_frame(Duration::from_millis(100));

    // 3b. P3 tries PreActionCall with stale expected_bet=20 (< current_bet 60) -> rejected.
    ws3.send_envelope(ClientPayload::SetPreAction(SetPreActionCmd {
        hand_id,
        kind: PreActionKind::PreActionCall,
        expected_bet: 20,
    }));
    let p3_rej2 = match ws3
        .recv_until(|e| matches!(e.payload, Some(ServerPayload::Snapshot(_))))
        .payload
        .unwrap()
    {
        ServerPayload::Snapshot(s) => s,
        _ => unreachable!(),
    };
    assert_eq!(p3_rej2.viewer_pre_action, PreActionKind::PreActionNone);

    // 3c. P2 tries SetPreAction on own turn (acting_seat == 1) -> rejected.
    ws2.send_envelope(ClientPayload::SetPreAction(SetPreActionCmd {
        hand_id,
        kind: PreActionKind::PreActionFold,
        expected_bet: 0,
    }));
    let p2_rej = match ws2
        .recv_until(|e| matches!(e.payload, Some(ServerPayload::Snapshot(_))))
        .payload
        .unwrap()
    {
        ServerPayload::Snapshot(s) => s,
        _ => unreachable!(),
    };
    assert_eq!(p2_rej.viewer_pre_action, PreActionKind::PreActionNone);
    ws1.expect_no_frame(Duration::from_millis(100));
    ws3.expect_no_frame(Duration::from_millis(100));

    // 4. P3 sets PreActionCall with valid expected_bet=60 -> owner sees it, opponents see zero messages.
    ws3.send_envelope(ClientPayload::SetPreAction(SetPreActionCmd {
        hand_id,
        kind: PreActionKind::PreActionCall,
        expected_bet: 60,
    }));
    let p3_call_snap = match ws3
        .recv_until(|e| matches!(e.payload, Some(ServerPayload::Snapshot(_))))
        .payload
        .unwrap()
    {
        ServerPayload::Snapshot(s) => s,
        _ => unreachable!(),
    };
    assert_eq!(p3_call_snap.viewer_pre_action, PreActionKind::PreActionCall);
    assert_eq!(p3_call_snap.viewer_pre_action_amount, 60);

    // Then P3 switches to PreActionCallAny; P2 raises to 120 -> CallAny executes Call automatically!
    ws3.send_envelope(ClientPayload::SetPreAction(SetPreActionCmd {
        hand_id,
        kind: PreActionKind::PreActionCallAny,
        expected_bet: 0,
    }));
    let p3_call_any_snap = match ws3
        .recv_until(|e| matches!(e.payload, Some(ServerPayload::Snapshot(_))))
        .payload
        .unwrap()
    {
        ServerPayload::Snapshot(s) => s,
        _ => unreachable!(),
    };
    assert_eq!(
        p3_call_any_snap.viewer_pre_action,
        PreActionKind::PreActionCallAny
    );
    ws1.expect_no_frame(Duration::from_millis(100));
    ws2.expect_no_frame(Duration::from_millis(100));
    ws_spec.expect_no_frame(Duration::from_millis(100));

    ws2.send_envelope(ClientPayload::Action(PlayerAction {
        hand_id,
        turn_token: p2_after_raise.turn_token,
        action_kind: ActionKind::RaiseTo,
        amount: 120,
    }));
    // Wait for P3's auto-Call delta + snapshot where acting_seat returns to P1 (seat 0).
    let p3_auto_call_delta = ws3.recv_until(|e| {
        matches!(
            e.payload,
            Some(ServerPayload::Delta(ref d))
                if matches!(
                    d.kind,
                    Some(TableDeltaKind::ActionApplied(ref a))
                        if a.seat == 2 && a.action_kind == ActionKind::Call && a.is_auto_action
                )
        )
    });
    assert!(matches!(
        p3_auto_call_delta.payload,
        Some(ServerPayload::Delta(_))
    ));
    let p3_post_auto = match ws3
        .recv_until(|e| {
            matches!(
                e.payload,
                Some(ServerPayload::Snapshot(ref s)) if s.acting_seat == Some(0) && s.current_bet == 120
            )
        })
        .payload
        .unwrap()
    {
        ServerPayload::Snapshot(s) => s,
        _ => unreachable!(),
    };
    assert_eq!(p3_post_auto.viewer_pre_action, PreActionKind::PreActionNone);
    assert_eq!(p3_post_auto.seats[2].street_bet, 120);
    assert_eq!(p3_post_auto.seats[2].status, SeatStatus::Active);

    // P3 must NOT have received any timeout sit-out notice.
    let p3_extra = ws3.drain_frames(Duration::from_millis(120));
    assert!(
        !p3_extra.iter().any(|e| matches!(
            e.payload,
            Some(ServerPayload::Notice(SessionNotice {
                notice: Some(SessionNoticeKind::Moderation(ref m))
            })) if m.message.contains("timed out")
        )),
        "unexpected timeout notice after CallAny execution: {p3_extra:?}"
    );
    // Also P1 and Spec snapshots never expose P3's pre-action.
    let p1_check = match ws1
        .recv_until(|e| matches!(e.payload, Some(ServerPayload::Snapshot(ref s)) if s.acting_seat == Some(0) && s.current_bet == 120))
        .payload
        .unwrap()
    {
        ServerPayload::Snapshot(s) => s,
        _ => unreachable!(),
    };
    assert_eq!(p1_check.viewer_pre_action, PreActionKind::PreActionNone);
    assert_eq!(p1_check.viewer_pre_action_amount, 0);

    // P1 calls 120 -> Flop dealt, P2 acts first (`street == Flop`).
    ws1.send_envelope(ClientPayload::Action(PlayerAction {
        hand_id,
        turn_token: p1_check.turn_token,
        action_kind: ActionKind::Call,
        amount: 60,
    }));
    let p3_flop = match ws3
        .recv_until(|e| matches!(e.payload, Some(ServerPayload::Snapshot(ref s)) if s.street == Street::Flop))
        .payload
        .unwrap()
    {
        ServerPayload::Snapshot(s) => s,
        _ => unreachable!(),
    };
    assert_eq!(p3_flop.acting_seat, Some(1));
    let p2_flop = match ws2
        .recv_until(|e| matches!(e.payload, Some(ServerPayload::Snapshot(ref s)) if s.street == Street::Flop))
        .payload
        .unwrap()
    {
        ServerPayload::Snapshot(s) => s,
        _ => unreachable!(),
    };
    let _ = ws1.drain_frames(Duration::from_millis(40));
    let _ = ws3.drain_frames(Duration::from_millis(40));

    // On Flop (to_call == 0), P3 sets CallAny -> P2 checks -> P3 auto-checks!
    ws3.send_envelope(ClientPayload::SetPreAction(SetPreActionCmd {
        hand_id,
        kind: PreActionKind::PreActionCallAny,
        expected_bet: 0,
    }));
    let _ = ws3.recv_until(|e| {
        matches!(
            e.payload,
            Some(ServerPayload::Snapshot(ref s)) if s.viewer_pre_action == PreActionKind::PreActionCallAny
        )
    });
    ws2.send_envelope(ClientPayload::Action(PlayerAction {
        hand_id,
        turn_token: p2_flop.turn_token,
        action_kind: ActionKind::Check,
        amount: 0,
    }));
    let _ = ws3.recv_until(|e| {
        matches!(
            e.payload,
            Some(ServerPayload::Delta(ref d))
                if matches!(
                    d.kind,
                    Some(TableDeltaKind::ActionApplied(ref a))
                        if a.seat == 2 && a.action_kind == ActionKind::Check && a.is_auto_action
                )
        )
    });
    assert!(p2_uid.0 != p3_uid.0);

    handle.shutdown();
}

#[test]
fn executed_pre_action_never_triggers_timeout_sitout_notice_even_with_sitout_next_hand() {
    let (auth, sms, _clubs, billing, _notifs, handle) = setup_env();
    let addr = handle.local_addr();
    let (p1_uid, jwt1) = create_verified_user(&auth, &sms, "+15550008501", "P1");
    let (_p2_uid, jwt2) = create_verified_user(&auth, &sms, "+15550008502", "P2");
    let (p3_uid, jwt3) = create_verified_user(&auth, &sms, "+15550008503", "P3");
    billing.seed_balance(poker_billing::UserId::from(p1_uid.0.to_string()), 5_000);

    let (st, created) = send_http_json(
        addr,
        "POST",
        "/v1/tables/standalone",
        Some(&jwt1),
        Some(
            r#"{
                "table_name": "SitOut PreAction Test",
                "variant": "NLH",
                "max_seats": 6,
                "small_blind": 10,
                "big_blind": 20,
                "min_buyin": 100,
                "max_buyin": 5000
            }"#,
        ),
    );
    assert_eq!(st, 201);
    let tid = TableId(created["table_id"].as_u64().unwrap());

    for (jwt, seat) in [(&jwt1, 0), (&jwt2, 1), (&jwt3, 2)] {
        send_http_json(
            addr,
            "POST",
            &format!("/v1/tables/{}/seat", tid.0),
            Some(jwt),
            Some(&format!(r#"{{"seat": {seat}, "buyin": 1000}}"#)),
        );
    }

    let mut ws1 = WsClient::connect(addr);
    let mut ws2 = WsClient::connect(addr);
    let mut ws3 = WsClient::connect(addr);
    for (ws, jwt) in [(&mut ws1, &jwt1), (&mut ws2, &jwt2), (&mut ws3, &jwt3)] {
        ws.send_envelope(ClientPayload::Join(JoinOrResume {
            table_id: tid.0.to_string(),
            auth_jwt: jwt.clone(),
            last_seen_server_seq: 0,
            take_over: false,
            client_protocol_version: 1,
        }));
        let _ = ws.recv_until(|e| matches!(e.payload, Some(ServerPayload::Snapshot(_))));
    }

    handle
        .apply_table_command(
            tid,
            EngineCommand::StartHand {
                rng_seed: [0x55; 32],
                force_bomb_pot: false,
                now_ms: now_ms(),
            },
        )
        .unwrap();

    let snap1 = match ws1
        .recv_until(|e| matches!(e.payload, Some(ServerPayload::Snapshot(ref s)) if s.hand_id > 0))
        .payload
        .unwrap()
    {
        ServerPayload::Snapshot(s) => s,
        _ => unreachable!(),
    };
    let hand_id = snap1.hand_id;
    let _ = ws2.recv_until(
        |e| matches!(e.payload, Some(ServerPayload::Snapshot(ref s)) if s.hand_id == hand_id),
    );
    let _ = ws3.recv_until(
        |e| matches!(e.payload, Some(ServerPayload::Snapshot(ref s)) if s.hand_id == hand_id),
    );
    let _ = ws3.drain_frames(Duration::from_millis(40));

    // P3 queues PreActionFold AND then opts into Sit Out Next Hand mid-hand!
    ws3.send_envelope(ClientPayload::SetPreAction(SetPreActionCmd {
        hand_id,
        kind: PreActionKind::PreActionFold,
        expected_bet: 0,
    }));
    let snap3 = match ws3
        .recv_until(|e| matches!(e.payload, Some(ServerPayload::Snapshot(_))))
        .payload
        .unwrap()
    {
        ServerPayload::Snapshot(s) => s,
        _ => unreachable!(),
    };
    assert_eq!(snap3.viewer_pre_action, PreActionKind::PreActionFold);

    handle
        .apply_table_command(
            tid,
            EngineCommand::SetSitOut {
                player_id: UserId(p3_uid.0),
                sitting_out: true,
                now_ms: now_ms(),
            },
        )
        .unwrap();

    // P1 calls 20, P2 calls 20 -> P3's turn arrives and PreActionFold executes auto-fold!
    ws1.send_envelope(ClientPayload::Action(PlayerAction {
        hand_id,
        turn_token: snap1.turn_token,
        action_kind: ActionKind::Call,
        amount: 20,
    }));
    let snap2 = match ws2
        .recv_until(|e| matches!(e.payload, Some(ServerPayload::Snapshot(ref s)) if s.acting_seat == Some(1)))
        .payload
        .unwrap()
    {
        ServerPayload::Snapshot(s) => s,
        _ => unreachable!(),
    };
    ws2.send_envelope(ClientPayload::Action(PlayerAction {
        hand_id,
        turn_token: snap2.turn_token,
        action_kind: ActionKind::Call,
        amount: 20,
    }));

    // Wait for P3's auto-fold delta and inspect every frame received by P3.
    let mut saw_p3_auto_fold = false;
    let mut saw_timeout_notice = false;
    for _ in 0..30 {
        let frames = ws3.drain_frames(Duration::from_millis(80));
        for env in frames {
            match env.payload {
                Some(ServerPayload::Delta(ref d)) => {
                    if matches!(
                        d.kind,
                        Some(TableDeltaKind::ActionApplied(ref a))
                            if a.seat == 2 && a.action_kind == ActionKind::Fold && a.is_auto_action
                    ) {
                        saw_p3_auto_fold = true;
                    }
                }
                Some(ServerPayload::Notice(SessionNotice {
                    notice: Some(SessionNoticeKind::Moderation(ref m)),
                })) if m.message.contains("timed out") => {
                    saw_timeout_notice = true;
                }
                _ => {}
            }
        }
        if saw_p3_auto_fold {
            break;
        }
    }
    assert!(saw_p3_auto_fold, "expected P3 pre-action fold to execute");
    // Drain briefly more to ensure no delayed timeout notice arrives.
    let trailing = ws3.drain_frames(Duration::from_millis(120));
    for env in trailing {
        if let Some(ServerPayload::Notice(SessionNotice {
            notice: Some(SessionNoticeKind::Moderation(ref m)),
        })) = env.payload
        {
            if m.message.contains("timed out") {
                saw_timeout_notice = true;
            }
        }
    }
    assert!(
        !saw_timeout_notice,
        "executed pre-action must NEVER emit a false timeout sit-out notice"
    );

    handle.shutdown();
}

#[test]
fn pre_action_short_stack_all_in_and_showdown_rejection_over_ws() {
    let (auth, sms, _clubs, billing, _notifs, handle) = setup_env();
    let addr = handle.local_addr();
    let (p1_uid, jwt1) = create_verified_user(&auth, &sms, "+15550008601", "P1");
    let (_p2_uid, jwt2) = create_verified_user(&auth, &sms, "+15550008602", "P2");
    let (_p3_uid, jwt3) = create_verified_user(&auth, &sms, "+15550008603", "P3");
    billing.seed_balance(poker_billing::UserId::from(p1_uid.0.to_string()), 5_000);

    let (st, created) = send_http_json(
        addr,
        "POST",
        "/v1/tables/standalone",
        Some(&jwt1),
        Some(
            r#"{
                "table_name": "ShortStack PreAction WS",
                "variant": "NLH",
                "max_seats": 6,
                "small_blind": 10,
                "big_blind": 20,
                "min_buyin": 50,
                "max_buyin": 5000
            }"#,
        ),
    );
    assert_eq!(st, 201);
    let tid = TableId(created["table_id"].as_u64().unwrap());

    for (jwt, seat, buyin) in [(&jwt1, 0, 1000), (&jwt2, 1, 1000), (&jwt3, 2, 50)] {
        let (seat_st, _) = send_http_json(
            addr,
            "POST",
            &format!("/v1/tables/{}/seat", tid.0),
            Some(jwt),
            Some(&format!(r#"{{"seat": {seat}, "buyin": {buyin}}}"#)),
        );
        assert_eq!(seat_st, 200);
    }

    let mut ws1 = WsClient::connect(addr);
    let mut ws2 = WsClient::connect(addr);
    let mut ws3 = WsClient::connect(addr);
    for (ws, jwt) in [(&mut ws1, &jwt1), (&mut ws2, &jwt2), (&mut ws3, &jwt3)] {
        ws.send_envelope(ClientPayload::Join(JoinOrResume {
            table_id: tid.0.to_string(),
            auth_jwt: jwt.clone(),
            last_seen_server_seq: 0,
            take_over: false,
            client_protocol_version: 1,
        }));
        let _ = ws.recv_until(|e| matches!(e.payload, Some(ServerPayload::Snapshot(_))));
    }

    handle
        .apply_table_command(
            tid,
            EngineCommand::StartHand {
                rng_seed: [0x66; 32],
                force_bomb_pot: false,
                now_ms: now_ms(),
            },
        )
        .unwrap();

    let snap1 = match ws1
        .recv_until(|e| matches!(e.payload, Some(ServerPayload::Snapshot(ref s)) if s.hand_id > 0))
        .payload
        .unwrap()
    {
        ServerPayload::Snapshot(s) => s,
        _ => unreachable!(),
    };
    let hand_id = snap1.hand_id;
    let _ = ws2.recv_until(
        |e| matches!(e.payload, Some(ServerPayload::Snapshot(ref s)) if s.hand_id == hand_id),
    );
    let _ = ws3.recv_until(
        |e| matches!(e.payload, Some(ServerPayload::Snapshot(ref s)) if s.hand_id == hand_id),
    );

    // P1 raises to 80. P3 (BB) has street_bet=20, stack=30 (to_call=60 > 30).
    ws1.send_envelope(ClientPayload::Action(PlayerAction {
        hand_id,
        turn_token: snap1.turn_token,
        action_kind: ActionKind::RaiseTo,
        amount: 80,
    }));
    let snap2 = match ws2
        .recv_until(|e| matches!(e.payload, Some(ServerPayload::Snapshot(ref s)) if s.acting_seat == Some(1) && s.current_bet == 80))
        .payload
        .unwrap()
    {
        ServerPayload::Snapshot(s) => s,
        _ => unreachable!(),
    };
    let _ = ws3.recv_until(
        |e| matches!(e.payload, Some(ServerPayload::Snapshot(ref s)) if s.current_bet == 80),
    );
    let _ = ws1.drain_frames(Duration::from_millis(40));
    let _ = ws2.drain_frames(Duration::from_millis(40));
    let _ = ws3.drain_frames(Duration::from_millis(40));

    // P3 queues PreActionCall with expected_bet = current_bet (80) despite stack (30) < to_call (60).
    ws3.send_envelope(ClientPayload::SetPreAction(SetPreActionCmd {
        hand_id,
        kind: PreActionKind::PreActionCall,
        expected_bet: 80,
    }));
    let p3_snap = match ws3
        .recv_until(|e| matches!(e.payload, Some(ServerPayload::Snapshot(_))))
        .payload
        .unwrap()
    {
        ServerPayload::Snapshot(s) => s,
        _ => unreachable!(),
    };
    assert_eq!(p3_snap.viewer_pre_action, PreActionKind::PreActionCall);
    assert_eq!(p3_snap.viewer_pre_action_amount, 80);
    ws1.expect_no_frame(Duration::from_millis(80));
    ws2.expect_no_frame(Duration::from_millis(80));

    // P2 folds -> P3 auto-calls all-in for 30!
    ws2.send_envelope(ClientPayload::Action(PlayerAction {
        hand_id,
        turn_token: snap2.turn_token,
        action_kind: ActionKind::Fold,
        amount: 0,
    }));
    let p3_allin_delta = ws3.recv_until(|e| {
        matches!(
            e.payload,
            Some(ServerPayload::Delta(ref d))
                if matches!(
                    d.kind,
                    Some(TableDeltaKind::ActionApplied(ref a))
                        if a.seat == 2 && a.action_kind == ActionKind::AllIn && a.amount == 30 && a.new_stack == 0 && a.is_auto_action
                )
        )
    });
    assert!(matches!(
        p3_allin_delta.payload,
        Some(ServerPayload::Delta(_))
    ));

    // Hand reaches Showdown/BetweenHands (all-in runout). Wait for Showdown snapshot.
    let p1_showdown = match ws1
        .recv_until(|e| matches!(e.payload, Some(ServerPayload::Snapshot(ref s)) if s.street == Street::Showdown))
        .payload
        .unwrap()
    {
        ServerPayload::Snapshot(s) => s,
        _ => unreachable!(),
    };
    let _ = ws2.recv_until(|e| matches!(e.payload, Some(ServerPayload::Snapshot(ref s)) if s.street == Street::Showdown));
    let _ = ws3.recv_until(|e| matches!(e.payload, Some(ServerPayload::Snapshot(ref s)) if s.street == Street::Showdown));
    let _ = ws1.drain_frames(Duration::from_millis(40));
    let _ = ws2.drain_frames(Duration::from_millis(40));

    // Sending non-None SetPreAction during Showdown must be rejected -> owner-only PreActionNone snapshot, zero opponent frames.
    ws1.send_envelope(ClientPayload::SetPreAction(SetPreActionCmd {
        hand_id: p1_showdown.hand_id,
        kind: PreActionKind::PreActionCallAny,
        expected_bet: 0,
    }));
    let p1_rej = match ws1
        .recv_until(|e| matches!(e.payload, Some(ServerPayload::Snapshot(_))))
        .payload
        .unwrap()
    {
        ServerPayload::Snapshot(s) => s,
        _ => unreachable!(),
    };
    assert_eq!(p1_rej.viewer_pre_action, PreActionKind::PreActionNone);
    ws2.expect_no_frame(Duration::from_millis(80));

    handle.shutdown();
}

fn make_completed_hand(
    hand_id: u64,
    table_id: TableId,
    club_id: Option<poker_core::ClubId>,
    alice: UserId,
    bob: UserId,
) -> poker_core::CompletedHandRecord {
    use poker_core::{HandId, HandParticipantRecord, HandTimelineEntry, TimelineEventKind, Variant};
    let c0 = poker_eval::Card(0);
    let c1 = poker_eval::Card(1);
    let c2 = poker_eval::Card(2);
    let c3 = poker_eval::Card(3);
    poker_core::CompletedHandRecord {
        hand_id: HandId(hand_id),
        timestamp_ms: 1_700_000_000_000 + hand_id * 1_000,
        table_id,
        club_id,
        variant: Variant::Nlh,
        small_blind: 10,
        big_blind: 20,
        ante: 0,
        big_blind_ante: false,
        straddle: None,
        is_bomb_pot: false,
        is_double_board: false,
        is_run_it_twice: false,
        dealer_seat: 0,
        board_a: vec![
            poker_eval::Card(10),
            poker_eval::Card(20),
            poker_eval::Card(30),
            poker_eval::Card(40),
            poker_eval::Card(50),
        ],
        board_b: None,
        participants: vec![
            HandParticipantRecord {
                seat: 0,
                player_id: alice,
                display_name: "Alice".to_owned(),
                starting_stack: 1_000,
                ending_stack: 1_040,
                net_delta: 40,
                dealt_hole_cards: vec![c0, c1],
                revealed_mask: 0b11,
            },
            HandParticipantRecord {
                seat: 1,
                player_id: bob,
                display_name: "Bob".to_owned(),
                starting_stack: 1_000,
                ending_stack: 960,
                net_delta: -40,
                dealt_hole_cards: vec![c2, c3],
                revealed_mask: 0b11,
            },
        ],
        timeline: vec![HandTimelineEntry {
            street: poker_core::Street::River,
            kind: TimelineEventKind::PotAward {
                board_index: 0,
                pot_index: 0,
                seat: 0,
                amount: 80,
            },
        }],
        fairness_hash: None,
        fairness_runout: Vec::new(),
        fairness_salt: None,
        seed_proof: None,
    }
}

#[test]
fn hand_bookmarks_end_to_end_auth_and_50_cap() {
    let (auth, sms, clubs, billing, _notifs, handle) = setup_env();
    let addr = handle.local_addr();
    let (alice_uid, alice_jwt) = create_verified_user(&auth, &sms, "+15550009101", "Alice");
    let (bob_uid, bob_jwt) = create_verified_user(&auth, &sms, "+15550009102", "Bob");
    let (carol_uid, carol_jwt) = create_verified_user(&auth, &sms, "+15550009103", "Carol");
    let (_eve_uid, eve_jwt) = create_verified_user(&auth, &sms, "+15550009104", "Eve");
    billing.seed_balance(poker_billing::UserId::from(alice_uid.0.to_string()), 5_000);

    // Launch a real standalone table so live metadata supplies `table_name`.
    let (st, created) = send_http_json(
        addr,
        "POST",
        "/v1/tables/standalone",
        Some(&alice_jwt),
        Some(
            r#"{
                "table_name": "Bookmark Room",
                "variant": "nlh",
                "max_seats": 6,
                "small_blind": 10,
                "big_blind": 20,
                "min_buyin": 100,
                "max_buyin": 5000
            }"#,
        ),
    );
    assert_eq!(st, 201, "launch standalone table failed: {created}");
    let tid = TableId(created["table_id"].as_u64().unwrap());

    // Enqueue 51 private hands (hands 1..=51) between Alice and Bob.
    let sink = &handle.services().history_sink;
    for hid in 1..=51u64 {
        sink.enqueue_hand_record(make_completed_hand(
            hid,
            tid,
            None,
            UserId(alice_uid.0),
            UserId(bob_uid.0),
        ));
    }

    // Create a club with Alice and Carol (non-participant) to verify club-member bookmarking.
    let (club, invite) =
        block_on(clubs.create_club(alice_uid, "Bookmark Club", "Alice")).unwrap();
    let club_id = club.club_id;
    let _ = block_on(clubs.redeem_invite(&invite.code, carol_uid, "Carol")).unwrap();
    let _ = clubs.approve_member(club_id, alice_uid, carol_uid);
    sink.enqueue_hand_record(make_completed_hand(
        99,
        tid,
        Some(poker_core::ClubId(club_id.0)),
        UserId(alice_uid.0),
        UserId(bob_uid.0),
    ));

    // Bookmark hand 1 as Alice.
    let (st, body) = send_http_json(addr, "POST", "/v1/hands/1/bookmark", Some(&alice_jwt), None);
    assert_eq!(st, 200, "bookmark hand 1 failed: {body}");
    assert_eq!(body["hand_id"], 1);
    assert_eq!(body["bookmarked"], true);

    // /v1/hands/bookmarks returns hand 1 with table metadata and limit 50.
    let (st, bm) = send_http_json(addr, "GET", "/v1/hands/bookmarks", Some(&alice_jwt), None);
    assert_eq!(st, 200, "list bookmarks failed: {bm}");
    assert_eq!(bm["limit"], 50);
    let hands = bm["hands"].as_array().unwrap();
    assert_eq!(hands.len(), 1);
    assert_eq!(hands[0]["hand_id"], 1);
    assert_eq!(hands[0]["bookmarked"], true);
    assert_eq!(hands[0]["table_id"], tid.0);
    assert_eq!(hands[0]["table_name"], "Bookmark Room");

    // Replay reflects per-viewer bookmark flag.
    let (st, replay_a) = send_http_json(addr, "GET", "/v1/hands/1/replay", Some(&alice_jwt), None);
    assert_eq!(st, 200);
    assert_eq!(replay_a["bookmarked"], true);

    let (st, replay_b) = send_http_json(addr, "GET", "/v1/hands/1/replay", Some(&bob_jwt), None);
    assert_eq!(st, 200);
    assert_eq!(replay_b["bookmarked"], false);

    // Table history reflects per-viewer bookmark flag.
    let (st, table_hands) = send_http_json(
        addr,
        "GET",
        &format!("/v1/tables/{}/hands", tid.0),
        Some(&alice_jwt),
        None,
    );
    assert_eq!(st, 200, "list table hands failed: {table_hands}");
    let th = table_hands["hands"].as_array().unwrap();
    let h1 = th.iter().find(|x| x["hand_id"] == 1).unwrap();
    let h2 = th.iter().find(|x| x["hand_id"] == 2).unwrap();
    assert_eq!(h1["bookmarked"], true);
    assert_eq!(h2["bookmarked"], false);

    // Unauthorized user probing private hand ID gets 404.
    let (st, _) = send_http_json(addr, "POST", "/v1/hands/1/bookmark", Some(&eve_jwt), None);
    assert_eq!(st, 404);
    let (st, eve_bm) = send_http_json(addr, "GET", "/v1/hands/bookmarks", Some(&eve_jwt), None);
    assert_eq!(st, 200);
    assert!(eve_bm["hands"].as_array().unwrap().is_empty());

    // Club member who did not participate in hand 99 can bookmark it.
    let (st, body) = send_http_json(addr, "POST", "/v1/hands/99/bookmark", Some(&carol_jwt), None);
    assert_eq!(st, 200, "club member bookmark failed: {body}");
    let (st, carol_bm) =
        send_http_json(addr, "GET", "/v1/hands/bookmarks", Some(&carol_jwt), None);
    assert_eq!(st, 200);
    assert_eq!(carol_bm["hands"].as_array().unwrap().len(), 1);
    assert_eq!(carol_bm["hands"][0]["hand_id"], 99);
    assert_eq!(carol_bm["hands"][0]["club_id"], club_id.0);

    // Fill Alice's bookmarks to 50 total (hands 2..=50).
    for hid in 2..=50u64 {
        let (st, body) = send_http_json(
            addr,
            "POST",
            &format!("/v1/hands/{hid}/bookmark"),
            Some(&alice_jwt),
            None,
        );
        assert_eq!(st, 200, "bookmark hand {hid} failed: {body}");
    }
    let (st, bm_full) = send_http_json(addr, "GET", "/v1/hands/bookmarks", Some(&alice_jwt), None);
    assert_eq!(st, 200);
    let full_arr = bm_full["hands"].as_array().unwrap();
    assert_eq!(full_arr.len(), 50);
    assert_eq!(full_arr[0]["hand_id"], 50);
    assert_eq!(full_arr[49]["hand_id"], 1);

    // Re-bookmarking an already saved hand while at cap stays idempotent (200).
    let (st, _) = send_http_json(addr, "POST", "/v1/hands/1/bookmark", Some(&alice_jwt), None);
    assert_eq!(st, 200);

    // 51st distinct bookmark returns 400 mentioning "maximum of 50 saved hands".
    let (st, err_body) =
        send_http_json(addr, "POST", "/v1/hands/51/bookmark", Some(&alice_jwt), None);
    assert_eq!(st, 400, "expected 400 for 51st bookmark, got {err_body}");
    let err_text = err_body.to_string();
    assert!(
        err_text.contains("maximum of 50 saved hands"),
        "expected cap message, got {err_text}"
    );

    // Unbookmark removes it and is idempotent; then hand 51 can be saved.
    let (st, del1) =
        send_http_json(addr, "DELETE", "/v1/hands/1/bookmark", Some(&alice_jwt), None);
    assert_eq!(st, 200);
    assert_eq!(del1["bookmarked"], false);
    let (st, del2) =
        send_http_json(addr, "DELETE", "/v1/hands/1/bookmark", Some(&alice_jwt), None);
    assert_eq!(st, 200);
    assert_eq!(del2["bookmarked"], false);
    let (st, replay_after_del) =
        send_http_json(addr, "GET", "/v1/hands/1/replay", Some(&alice_jwt), None);
    assert_eq!(st, 200);
    assert_eq!(replay_after_del["bookmarked"], false);

    let (st, body51) =
        send_http_json(addr, "POST", "/v1/hands/51/bookmark", Some(&alice_jwt), None);
    assert_eq!(st, 200, "hand 51 should fit after unbookmark: {body51}");

    // Public shared replay always reports bookmarked=false.
    let (st, share) = send_http_json(
        addr,
        "POST",
        "/v1/hands/51/share",
        Some(&alice_jwt),
        Some(r#"{"show_sharer_hole_cards": false, "anonymize_names": true}"#),
    );
    assert_eq!(st, 201, "create share link failed: {share}");
    let slug = share["slug"].as_str().unwrap();
    let (st, shared_replay) = send_http_json(
        addr,
        "GET",
        &format!("/v1/hands/shared/{slug}/replay"),
        None,
        None,
    );
    assert_eq!(st, 200);
    assert_eq!(shared_replay["bookmarked"], false);

    handle.shutdown();
}
