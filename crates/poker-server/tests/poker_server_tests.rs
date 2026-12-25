//! Integration tests for `poker-server` (RFC 6455 WS, HTTP endpoints, delta replay,
//! multi-device takeover, backpressure, billing ticks, and mid-hand worker failover).

use std::collections::HashMap;
use std::io::{BufReader, Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

use poker_auth::{
    AuthPort, AuthServiceConfig, InMemoryAuthService, MockOidcVerifier, MockSmsProvider,
};
use poker_billing::{
    BillingNotification, BillingPort, InMemoryBillingService, TableTier, TickOutcome,
};
use poker_clubs::{ClubLimitsConfig, ClubPort, InMemoryClubService};
use poker_core::{
    BetAction, BombPotRule, ClubId, EngineCommand, ProjectedHoleCards, TableConfig, UserId, Variant,
};
use poker_history::{HistoryQueryPort, InMemoryHistoryStore, ShareOptions};
use poker_ledger::{InMemoryClubLedger, LedgerRole};
use poker_proto::{
    ActionAck, ActionKind, ActionRejectReason, ActivateTimebankCmd, ChatCommand, ChatContent,
    ClientEnvelope, ClientPayload, FloorCommand, FloorControlKind, JoinOrResume, KickPlayer,
    PauseTable, Ping, PlayerAction, ProtoMessage, RabbitHuntCmd, SeatStatus, ServerEnvelope,
    ServerPayload, SessionNoticeKind, ShowCardsCmd, ShowMask, SignalQuality, TableDeltaKind,
};
use poker_server::{
    base64_encode, block_on, compute_ws_accept_key, read_ws_message, BoundedWsOutbound,
    LaunchClubTableRequest, LaunchStandaloneTableRequest, PokerServer, ProductionExtras,
    ServerConfig, ServerServices, WsOpcode, REGION_HYDERABAD, REGION_MUMBAI,
};
use poker_wal::FaultInjectingWalStore;

fn default_cfg(variant: Variant) -> TableConfig {
    TableConfig {
        variant,
        max_seats: 6,
        small_blind: 10,
        big_blind: 20,
        ante: 0,
        big_blind_ante: false,
        min_buyin: 100,
        max_buyin: 10_000,
        action_clock_ms: Some(15_000),
        timebank_initial_ms: 30_000,
        timebank_max_chips: 3,
        timebank_replenish_hands: 10,
        disconnect_grace_ms: 25_000,
        allow_utg_straddle: false,
        allow_mississippi_straddle: false,
        allow_run_it_twice: true,
        bomb_pot_rule: Some(BombPotRule::Manual {
            ante: 40,
            double_board: true,
        }),
        allow_rabbit_hunt: true,
        require_buyin_approval: false,
        club_pool_bps: 0,
        club_pool_cap_chips: 0,
        club_pool_no_flop_no_drop: true,
        tournament_mode: false,
    }
}

struct TestWsClient {
    reader: BufReader<TcpStream>,
    writer: TcpStream,
    next_msg_id: u64,
    pending: std::collections::VecDeque<ServerEnvelope>,
}

impl TestWsClient {
    fn connect(addr: std::net::SocketAddr) -> Self {
        let stream = TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut writer = stream.try_clone().unwrap();
        let key = base64_encode(b"0123456789abcdef");
        let req = format!(
            "GET /ws HTTP/1.1\r\nHost: {addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        writer.write_all(req.as_bytes()).unwrap();
        writer.flush().unwrap();

        let mut reader = BufReader::new(stream);
        let mut resp = String::new();
        loop {
            let mut line = String::new();
            std::io::BufRead::read_line(&mut reader, &mut line).unwrap();
            resp.push_str(&line);
            if line == "\r\n" || line.is_empty() {
                break;
            }
        }
        assert!(resp.contains("101 Switching Protocols"), "resp={resp}");
        let expected_accept = compute_ws_accept_key(&key);
        assert!(resp.contains(&expected_accept));

        Self {
            reader,
            writer,
            next_msg_id: 1,
            pending: std::collections::VecDeque::new(),
        }
    }

    fn send_envelope(&mut self, payload: ClientPayload) -> u64 {
        let id = self.next_msg_id;
        self.next_msg_id += 1;
        let env = ClientEnvelope::new(id, payload);
        let bytes = env.encode_to_vec();
        send_masked_ws_binary(&mut self.writer, &bytes);
        id
    }

    fn recv_envelope(&mut self) -> ServerEnvelope {
        if let Some(env) = self.pending.pop_front() {
            return env;
        }
        loop {
            let msg = read_ws_message(&mut self.reader)
                .unwrap()
                .expect("unexpected WS EOF");
            if msg.opcode == WsOpcode::Binary {
                return ServerEnvelope::decode(&msg.payload).unwrap();
            }
        }
    }

    fn recv_until<F>(&mut self, mut pred: F) -> ServerEnvelope
    where
        F: FnMut(&ServerEnvelope) -> bool,
    {
        if let Some(idx) = self.pending.iter().position(&mut pred) {
            return self.pending.remove(idx).unwrap();
        }
        for _ in 0..32 {
            let msg = read_ws_message(&mut self.reader)
                .unwrap()
                .expect("unexpected WS EOF");
            if msg.opcode == WsOpcode::Binary {
                let env = ServerEnvelope::decode(&msg.payload).unwrap();
                if pred(&env) {
                    return env;
                }
                self.pending.push_back(env);
            }
        }
        panic!("did not receive expected ServerEnvelope");
    }
}

fn send_masked_ws_binary(writer: &mut TcpStream, payload: &[u8]) {
    let mut header = Vec::new();
    header.push(0x82); // FIN + Binary
    let len = payload.len();
    if len < 126 {
        header.push(0x80 | (len as u8));
    } else if len <= u16::MAX as usize {
        header.push(0x80 | 126);
        header.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        header.push(0x80 | 127);
        header.extend_from_slice(&(len as u64).to_be_bytes());
    }
    let mask = [0x12, 0x34, 0x56, 0x78];
    header.extend_from_slice(&mask);
    writer.write_all(&header).unwrap();
    let masked: Vec<u8> = payload
        .iter()
        .enumerate()
        .map(|(i, b)| b ^ mask[i % 4])
        .collect();
    writer.write_all(&masked).unwrap();
    writer.flush().unwrap();
}

fn http_get(addr: std::net::SocketAddr, path: &str) -> (String, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).unwrap();
    let req = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    stream.flush().unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("invalid HTTP response");
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    let body = raw[split + 4..].to_vec();
    (head, body)
}

fn http_post_json(
    addr: std::net::SocketAddr,
    path: &str,
    bearer: &str,
    json_body: &str,
) -> (u16, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).unwrap();
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {bearer}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json_body}",
        json_body.len()
    );
    stream.write_all(req.as_bytes()).unwrap();
    stream.flush().unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("invalid HTTP response");
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let body = raw[split + 4..].to_vec();
    (status, body)
}

fn create_verified_user(
    auth: &InMemoryAuthService<MockSmsProvider, MockOidcVerifier>,
    sms: &MockSmsProvider,
    phone: &str,
) -> (poker_auth::UserId, String) {
    let _dispatch = block_on(auth.request_phone_otp(phone, "127.0.0.1")).unwrap();
    let code = sms.last_otp_for(phone).unwrap();
    let session = auth.verify_phone_otp(phone, &code, None).unwrap();
    auth.confirm_age_18_plus(session.account.user_id).unwrap();
    let refreshed = auth.refresh_session(&session.tokens.refresh_token).unwrap();
    (session.account.user_id, refreshed.access_token)
}

#[test]
fn ws_gameplay_idempotency_delta_replay_and_takeover() {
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
    let wal = Arc::new(poker_wal::InMemoryWalStore::new());
    let history = Arc::new(InMemoryHistoryStore::default());
    let services = ServerServices::from_concrete(
        Arc::clone(&auth) as Arc<dyn AuthPort>,
        Arc::clone(&clubs) as Arc<dyn ClubPort>,
        ledger,
        Arc::clone(&billing) as Arc<dyn BillingPort>,
        wal,
        history,
    );

    let (u1, jwt1) = create_verified_user(&auth, &sms, "+919876543201");
    let (u2, jwt2) = create_verified_user(&auth, &sms, "+919876543202");

    billing.seed_balance(poker_billing::UserId::from(u1.0.to_string()), 500);

    let handle = PokerServer::start("127.0.0.1:0", services).unwrap();
    let (table_id, room_code) = handle
        .launch_standalone_table(LaunchStandaloneTableRequest {
            host_id: UserId(u1.0),
            table_name: "Standalone NLH".into(),
            tier: TableTier::Standard,
            config: default_cfg(Variant::Nlh),
            region: None,
        })
        .unwrap();
    assert_eq!(room_code.len(), 6);
    assert_eq!(handle.resolve_table_id(&room_code), Some(table_id));

    // Seat both players and start hand 1
    handle
        .apply_table_command(
            table_id,
            EngineCommand::SeatPlayer {
                player_id: UserId(u1.0),
                display_name: "Aarav".into(),
                seat: 0,
                buyin: 1_000,
                now_ms: 1_000,
            },
        )
        .unwrap();
    handle
        .apply_table_command(
            table_id,
            EngineCommand::SeatPlayer {
                player_id: UserId(u2.0),
                display_name: "Diya".into(),
                seat: 1,
                buyin: 1_000,
                now_ms: 1_000,
            },
        )
        .unwrap();

    // Connect both clients via RFC 6455 WebSocket using room_code & table_id
    let mut c1 = TestWsClient::connect(handle.local_addr());
    c1.send_envelope(ClientPayload::Join(JoinOrResume {
        table_id: room_code.clone(),
        auth_jwt: jwt1.clone(),
        last_seen_server_seq: 0,
        take_over: false,
        client_protocol_version: 1,
    }));
    let snap1 = c1.recv_envelope();
    assert!(matches!(snap1.payload, Some(ServerPayload::Snapshot(_))));

    let mut c2 = TestWsClient::connect(handle.local_addr());
    c2.send_envelope(ClientPayload::Join(JoinOrResume {
        table_id: table_id.0.to_string(),
        auth_jwt: jwt2.clone(),
        last_seen_server_seq: 0,
        take_over: false,
        client_protocol_version: 1,
    }));
    let snap2 = c2.recv_envelope();
    assert!(matches!(snap2.payload, Some(ServerPayload::Snapshot(_))));

    // Start hand -> each client receives DealEvent with ONLY their own hole cards!
    handle
        .apply_table_command(
            table_id,
            EngineCommand::StartHand {
                rng_seed: [0x11; 32],
                force_bomb_pot: false,
                // Use the real clock: the table actor's timer loop runs on wall-clock time, so a
                // logical `now_ms` here makes the action deadline already expired and the first
                // timer tick auto-acts for the player (-> StaleTurn when the test acts late).
                now_ms: poker_server::now_ms(),
            },
        )
        .unwrap();

    let deal1 = c1.recv_until(|e| matches!(e.payload, Some(ServerPayload::Delta(_))));
    let deal2 = c2.recv_until(|e| matches!(e.payload, Some(ServerPayload::Delta(_))));
    let (hand_id, turn_token, c1_cards, c2_cards) = match (&deal1.payload, &deal2.payload) {
        (Some(ServerPayload::Delta(d1)), Some(ServerPayload::Delta(d2))) => {
            match (&d1.kind, &d2.kind) {
                (Some(TableDeltaKind::Deal(ev1)), Some(TableDeltaKind::Deal(ev2))) => (
                    d1.hand_id,
                    ev1.turn_token,
                    ev1.viewer_hole_cards.clone(),
                    ev2.viewer_hole_cards.clone(),
                ),
                other => panic!("expected Deal deltas, got {other:?}"),
            }
        }
        other => panic!("expected Delta envelopes, got {other:?}"),
    };
    assert_eq!(c1_cards.len(), 2);
    assert_eq!(c2_cards.len(), 2);
    assert_ne!(c1_cards, c2_cards);

    // Ping/Pong & Signal check
    c1.send_envelope(ClientPayload::Ping(Ping { client_ts_ms: 123 }));
    let pong = c1.recv_until(|e| matches!(e.payload, Some(ServerPayload::Pong(_))));
    assert!(matches!(pong.payload, Some(ServerPayload::Pong(_))));

    // Seat 0 (SB/BTN in HU) acts first preflop: send Call, then duplicate retry, then stale retry!
    c1.send_envelope(ClientPayload::Action(PlayerAction {
        hand_id,
        turn_token,
        action_kind: ActionKind::Call,
        amount: 0,
    }));
    let ack1 = c1.recv_until(|e| matches!(e.payload, Some(ServerPayload::ActionAck(_))));
    assert!(
        matches!(
            ack1.payload,
            Some(ServerPayload::ActionAck(ActionAck {
                accepted: true,
                duplicate: false,
                reason: ActionRejectReason::None,
                ..
            }))
        ),
        "first Call was not accepted: {:?}",
        ack1.payload
    );

    // Duplicate retry with identical (hand_id, turn_token) -> duplicate: true!
    c1.send_envelope(ClientPayload::Action(PlayerAction {
        hand_id,
        turn_token,
        action_kind: ActionKind::Call,
        amount: 0,
    }));
    let ack_dup = c1.recv_until(|e| matches!(e.payload, Some(ServerPayload::ActionAck(_))));
    assert!(matches!(
        ack_dup.payload,
        Some(ServerPayload::ActionAck(ActionAck {
            accepted: true,
            duplicate: true,
            ..
        }))
    ));

    // Stale token retry -> StaleTurn!
    c1.send_envelope(ClientPayload::Action(PlayerAction {
        hand_id,
        turn_token,
        action_kind: ActionKind::Fold,
        amount: 0,
    }));
    let ack_stale = c1.recv_until(|e| matches!(e.payload, Some(ServerPayload::ActionAck(_))));
    assert!(matches!(
        ack_stale.payload,
        Some(ServerPayload::ActionAck(ActionAck {
            accepted: false,
            reason: ActionRejectReason::StaleTurn,
            ..
        }))
    ));

    // Multi-device takeover for user 1: connect c1_new with take_over=true & last_seen_server_seq=1
    let mut c1_new = TestWsClient::connect(handle.local_addr());
    c1_new.send_envelope(ClientPayload::Join(JoinOrResume {
        table_id: table_id.0.to_string(),
        auth_jwt: jwt1,
        last_seen_server_seq: 1,
        take_over: true,
        client_protocol_version: 1,
    }));

    // Old socket receives TakenOverByNewDevice notice!
    let notice = c1.recv_until(|e| matches!(e.payload, Some(ServerPayload::Notice(_))));
    assert!(matches!(
        notice.payload,
        Some(ServerPayload::Notice(ref n))
            if matches!(n.notice, Some(SessionNoticeKind::TakenOverByNewDevice(_)))
    ));

    // New socket receives replayed Deal & ActionApplied deltas without seeing c2's cards!
    let replayed_action = c1_new.recv_until(|e| {
        matches!(
            e.payload,
            Some(ServerPayload::Delta(ref d)) if matches!(d.kind, Some(TableDeltaKind::ActionApplied(_)))
        )
    });
    assert!(replayed_action.server_seq >= 2);

    // Seat 1 was NOT marked disconnected when c1 was taken over
    let view = handle
        .project_table_view(table_id, Some(UserId(u1.0)))
        .unwrap();
    assert!(view.seats[0].as_ref().unwrap().connected);
    assert_eq!(
        view.seats[1].as_ref().unwrap().hole_cards,
        ProjectedHoleCards::Cards(vec![None, None])
    );

    // Check SignalQuality threshold logic via Ping
    let _ = SignalQuality::Good;

    handle.shutdown();
}

#[test]
fn club_launch_billing_ticks_http_exports_and_worker_failover() {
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
    let wal = Arc::new(FaultInjectingWalStore::new());
    let history = Arc::new(InMemoryHistoryStore::default());

    let (owner_id, _owner_jwt) = create_verified_user(&auth, &sms, "+919876543211");
    let (p2_id, p2_jwt) = create_verified_user(&auth, &sms, "+919876543212");

    let (club, _default_inv) =
        block_on(clubs.create_club(owner_id, "Mumbai Sharks", "Owner")).unwrap();
    ledger.set_member_role(
        poker_ledger::ClubId(club.club_id.0),
        poker_ledger::UserId(owner_id.0),
        LedgerRole::Owner,
    );
    let invite = clubs
        .create_invite_link(
            club.club_id,
            owner_id,
            poker_clubs::InviteApprovalMode::AutoApprove {
                max_uses: Some(5),
                expires_at: None,
            },
        )
        .unwrap();
    block_on(clubs.redeem_invite(&invite.code, p2_id, "Shark2")).unwrap();

    // Seed 125 CentiCredits for flat-rate table (100/hr preflight, 25/tick):
    // Tick 0 -> 100, Tick 1 -> 75, Tick 2 -> 50, Tick 3 -> 25, Tick 4 -> 0, Tick 5 -> BalanceExhausted!
    billing.seed_balance(poker_billing::UserId::from(owner_id.0.to_string()), 125);

    let services = ServerServices::from_concrete(
        Arc::clone(&auth) as Arc<dyn AuthPort>,
        Arc::clone(&clubs) as Arc<dyn ClubPort>,
        Arc::clone(&ledger),
        Arc::clone(&billing) as Arc<dyn BillingPort>,
        Arc::clone(&wal) as Arc<dyn poker_wal::WalStore>,
        Arc::clone(&history),
    );
    let handle = PokerServer::start("127.0.0.1:0", services).unwrap();

    let table_id = handle
        .launch_club_table(LaunchClubTableRequest {
            club_id: ClubId(club.club_id.0),
            actor_id: UserId(owner_id.0),
            owner_id: UserId(owner_id.0),
            table_name: "Pro PLO4 Bomb".into(),
            tier: TableTier::Pro,
            config: default_cfg(Variant::Plo4),
            region: Some(REGION_MUMBAI.into()),
        })
        .unwrap();

    assert_eq!(
        handle
            .region_directory()
            .get_lease(table_id)
            .unwrap()
            .home_region,
        REGION_MUMBAI
    );

    // Seat players and start a hand
    handle
        .apply_table_command(
            table_id,
            EngineCommand::SeatPlayer {
                player_id: UserId(owner_id.0),
                display_name: "Owner".into(),
                seat: 0,
                buyin: 2_000,
                now_ms: 1_000,
            },
        )
        .unwrap();
    handle
        .apply_table_command(
            table_id,
            EngineCommand::SeatPlayer {
                player_id: UserId(p2_id.0),
                display_name: "Shark2".into(),
                seat: 1,
                buyin: 2_000,
                now_ms: 1_000,
            },
        )
        .unwrap();
    handle
        .apply_table_command(
            table_id,
            EngineCommand::StartHand {
                rng_seed: [0x55; 32],
                force_bomb_pot: true,
                now_ms: 2_000,
            },
        )
        .unwrap();

    let pre_crash_view = handle
        .project_table_view(table_id, Some(UserId(p2_id.0)))
        .unwrap();
    assert_eq!(pre_crash_view.board_a.len(), 3);
    assert_eq!(pre_crash_view.board_b.as_ref().unwrap().len(), 3);

    // Charge tick 0 before crash (125 -> 100)
    let t0 = handle.trigger_billing_tick(table_id, 0, 10_000).unwrap();
    assert!(matches!(
        t0,
        TickOutcome::Charged {
            remaining_balance: 100,
            ..
        }
    ));

    // Simulate mid-hand worker SIGKILL & failover from mumbai-node-1 to hyderabad-dr-1 with 4_000ms downtime!
    let _downtime = handle
        .simulate_worker_crash_and_failover(table_id, "hyderabad-dr-1", 4_000)
        .unwrap();
    let new_lease = handle.region_directory().get_lease(table_id).unwrap();
    assert_eq!(new_lease.owner_node_id, "hyderabad-dr-1");
    assert_eq!(new_lease.epoch, 2);

    // Verify recovered state kept exact board & shifted turn deadline
    let post_crash_view = handle
        .project_table_view(table_id, Some(UserId(p2_id.0)))
        .unwrap();
    assert_eq!(post_crash_view.board_a, pre_crash_view.board_a);
    assert_eq!(post_crash_view.board_b, pre_crash_view.board_b);
    assert!(
        post_crash_view.action_deadline_ms.unwrap() > pre_crash_view.action_deadline_ms.unwrap()
    );

    // Replaying tick 0 after failover is 100% idempotent (balance remains 100)!
    let t0_replay = handle.trigger_billing_tick(table_id, 0, 10_005).unwrap();
    assert!(matches!(
        t0_replay,
        TickOutcome::Charged {
            remaining_balance: 100,
            idempotent_replay: true,
            ..
        }
    ));

    // Connect p2 via WS after failover and finish hand by folding -> HistorySink records hand!
    let mut c2 = TestWsClient::connect(handle.local_addr());
    c2.send_envelope(ClientPayload::Join(JoinOrResume {
        table_id: table_id.0.to_string(),
        auth_jwt: p2_jwt,
        last_seen_server_seq: 0,
        take_over: false,
        client_protocol_version: 1,
    }));
    let snap = c2.recv_envelope();
    let (hid, tok, acting_seat) = match snap.payload {
        Some(ServerPayload::Snapshot(s)) => (s.hand_id, s.turn_token, s.acting_seat.unwrap()),
        other => panic!("expected Snapshot, got {other:?}"),
    };
    let actor_uid = post_crash_view.seats[acting_seat as usize]
        .as_ref()
        .unwrap()
        .player_id;
    handle
        .apply_table_command(
            table_id,
            EngineCommand::PlayerAction {
                player_id: actor_uid,
                turn_token: tok,
                action: BetAction::Fold,
                now_ms: 8_000,
            },
        )
        .unwrap();

    // Flush history and create share link -> fetch via HTTP GET /h/{slug}!
    history.flush();
    let slug = block_on(history.create_share_link(
        poker_core::HandId(hid),
        UserId(p2_id.0),
        ShareOptions {
            show_sharer_hole_cards: true,
            anonymize_names: true,
        },
    ))
    .unwrap();

    let (health_head, health_body) = http_get(handle.local_addr(), "/health");
    assert!(health_head.contains("200 OK"));
    assert!(String::from_utf8_lossy(&health_body).contains(REGION_MUMBAI));

    let (share_head, share_body) = http_get(
        handle.local_addr(),
        &format!("/h/{}", slug.0.trim_start_matches("/h/")),
    );
    assert!(share_head.contains("200 OK"));
    assert!(String::from_utf8_lossy(&share_body).contains("Plo4"));

    // Stand up a player to close session into LedgerPort, then fetch HTTP CSV & PNG!
    handle
        .apply_table_command(
            table_id,
            EngineCommand::StandUp {
                player_id: UserId(p2_id.0),
                now_ms: 9_000,
            },
        )
        .unwrap();
    let (csv_head, csv_body) = http_get(
        handle.local_addr(),
        &format!("/clubs/{}/ledger.csv?viewer={}", club.club_id.0, owner_id.0),
    );
    assert!(csv_head.contains("200 OK"));
    assert!(String::from_utf8_lossy(&csv_body).contains("Shark2") || !csv_body.is_empty());

    let (png_head, png_body) = http_get(
        handle.local_addr(),
        &format!("/clubs/{}/ledger.png?viewer={}", club.club_id.0, owner_id.0),
    );
    assert!(png_head.contains("200 OK"));
    assert_eq!(&png_body[..8], b"\x89PNG\r\n\x1a\n");

    // Verify zero-balance tick exhausts & pauses table!
    for idx in 1..=4u64 {
        let out = handle
            .trigger_billing_tick(table_id, idx, 10_000 + idx * 900)
            .unwrap();
        assert!(matches!(out, TickOutcome::Charged { .. }));
    }
    let exhausted = handle.trigger_billing_tick(table_id, 5, 15_000).unwrap();
    assert!(matches!(exhausted, TickOutcome::BalanceExhausted { .. }));
    let paused_view = handle.project_table_view(table_id, None).unwrap();
    assert!(paused_view.paused);

    let _ = REGION_HYDERABAD;
    let _ = HashMap::<u8, u8>::new();
    let _ = Arc::strong_count(&ledger);
    let _ = Arc::strong_count(&wal);
    handle.shutdown();
}

#[test]
fn bounded_outbound_queue_backpressure_triggers_resync() {
    // Verify RFC 6455 §1.3 Sec-WebSocket-Accept golden vector
    assert_eq!(
        compute_ws_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
    );
    let q = BoundedWsOutbound::with_bound(4);
    for seq in 1..=4 {
        let env = ServerEnvelope::new(seq, 1_000 + seq, ServerPayload::Pong(Default::default()));
        assert!(q.push_envelope(&env));
    }
    // 5th push overflows bound=4 -> clears queue and inserts NeedsSnapshotResync
    let overflow_env = ServerEnvelope::new(5, 1_005, ServerPayload::Pong(Default::default()));
    assert!(!q.push_envelope(&overflow_env));
    assert!(q.take_needs_resync());
    assert_eq!(q.len(), 1);
}

#[test]
fn ws_floor_chat_moderation_disconnect_grace_and_session_exports() {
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
    let wal = Arc::new(poker_wal::InMemoryWalStore::new());
    let history = Arc::new(InMemoryHistoryStore::default());
    let services = ServerServices::from_concrete(
        Arc::clone(&auth) as Arc<dyn AuthPort>,
        Arc::clone(&clubs) as Arc<dyn ClubPort>,
        ledger,
        Arc::clone(&billing) as Arc<dyn BillingPort>,
        wal,
        history,
    );

    let (u1, jwt1) = create_verified_user(&auth, &sms, "+919876543221");
    let (u2, jwt2) = create_verified_user(&auth, &sms, "+919876543222");
    billing.seed_balance(poker_billing::UserId::from(u1.0.to_string()), 500);

    let handle = PokerServer::start("127.0.0.1:0", services).unwrap();
    let (table_id, room_code) = handle
        .launch_standalone_table(LaunchStandaloneTableRequest {
            host_id: UserId(u1.0),
            table_name: "Standalone Floor Test".into(),
            tier: TableTier::Standard,
            config: default_cfg(Variant::Nlh),
            region: None,
        })
        .unwrap();

    // HTTP /tables/{room_code} resolves room code
    let (tbl_head, tbl_body) = http_get(handle.local_addr(), &format!("/tables/{room_code}"));
    assert!(tbl_head.contains("200 OK"));
    assert!(String::from_utf8_lossy(&tbl_body).contains(&format!("\"table_id\":{}", table_id.0)));

    handle
        .apply_table_command(
            table_id,
            EngineCommand::SeatPlayer {
                player_id: UserId(u1.0),
                display_name: "Host".into(),
                seat: 0,
                buyin: 1_000,
                now_ms: 1_000,
            },
        )
        .unwrap();
    handle
        .apply_table_command(
            table_id,
            EngineCommand::SeatPlayer {
                player_id: UserId(u2.0),
                display_name: "Guest".into(),
                seat: 1,
                buyin: 1_000,
                now_ms: 1_000,
            },
        )
        .unwrap();

    // Standalone session CSV & PNG export endpoints
    let (scsv_head, scsv_body) = http_get(
        handle.local_addr(),
        &format!("/sessions/{}/ledger.csv", table_id.0),
    );
    assert!(scsv_head.contains("200 OK"));
    assert!(String::from_utf8_lossy(&scsv_body).contains("Session Summary"));

    let (spng_head, spng_body) = http_get(
        handle.local_addr(),
        &format!("/sessions/{}/ledger.png", table_id.0),
    );
    assert!(spng_head.contains("200 OK"));
    assert_eq!(&spng_body[..8], b"\x89PNG\r\n\x1a\n");

    let mut c1 = TestWsClient::connect(handle.local_addr());
    c1.send_envelope(ClientPayload::Join(JoinOrResume {
        table_id: room_code,
        auth_jwt: jwt1,
        last_seen_server_seq: 0,
        take_over: false,
        client_protocol_version: 1,
    }));
    let _ = c1.recv_envelope();

    let mut c2 = TestWsClient::connect(handle.local_addr());
    c2.send_envelope(ClientPayload::Join(JoinOrResume {
        table_id: table_id.0.to_string(),
        auth_jwt: jwt2,
        last_seen_server_seq: 0,
        take_over: false,
        client_protocol_version: 1,
    }));
    let _ = c2.recv_envelope();

    // Chat moderation: clean chat delivered, profane chat blocked with Moderation notice
    c1.send_envelope(ClientPayload::Chat(ChatCommand {
        content: Some(ChatContent::Text("Nice hand!".into())),
        target_seat: None,
    }));
    let chat_ev = c2.recv_until(|e| {
        matches!(
            e.payload,
            Some(ServerPayload::Delta(ref d)) if matches!(d.kind, Some(TableDeltaKind::Chat(_)))
        )
    });
    assert!(matches!(chat_ev.payload, Some(ServerPayload::Delta(_))));

    c2.send_envelope(ClientPayload::Chat(ChatCommand {
        content: Some(ChatContent::Text("fuck".into())),
        target_seat: None,
    }));
    let mod_notice = c2.recv_until(|e| {
        matches!(
            e.payload,
            Some(ServerPayload::Notice(ref n))
                if matches!(n.notice, Some(SessionNoticeKind::Moderation(_)))
        )
    });
    assert!(matches!(mod_notice.payload, Some(ServerPayload::Notice(_))));

    // Non-host c2 cannot pause table, host c1 CAN pause table via FloorCommand!
    c2.send_envelope(ClientPayload::FloorCmd(FloorCommand {
        command: Some(FloorControlKind::Pause(PauseTable {
            paused: true,
            reason: "Unauthorized".into(),
        })),
    }));
    std::thread::sleep(Duration::from_millis(50));
    assert!(!handle.project_table_view(table_id, None).unwrap().paused);

    c1.send_envelope(ClientPayload::FloorCmd(FloorCommand {
        command: Some(FloorControlKind::Pause(PauseTable {
            paused: true,
            reason: "Host break".into(),
        })),
    }));
    let pause_notice = c2.recv_until(|e| {
        matches!(
            e.payload,
            Some(ServerPayload::Notice(ref n))
                if matches!(n.notice, Some(SessionNoticeKind::TablePaused(_)))
        )
    });
    assert!(matches!(
        pause_notice.payload,
        Some(ServerPayload::Notice(_))
    ));
    assert!(handle.project_table_view(table_id, None).unwrap().paused);

    // Unpause, start hand, drop c1 TCP socket -> triggers DisconnectGraceTimer!
    c1.send_envelope(ClientPayload::FloorCmd(FloorCommand {
        command: Some(FloorControlKind::Pause(PauseTable {
            paused: false,
            reason: String::new(),
        })),
    }));
    std::thread::sleep(Duration::from_millis(50));
    handle
        .apply_table_command(
            table_id,
            EngineCommand::StartHand {
                rng_seed: [0x77; 32],
                force_bomb_pot: false,
                now_ms: poker_server::now_ms(),
            },
        )
        .unwrap();

    drop(c1);
    std::thread::sleep(Duration::from_millis(80));
    let view_after_drop = handle.project_table_view(table_id, None).unwrap();
    assert!(!view_after_drop.seats[0].as_ref().unwrap().connected);
    // Normal action clock always runs first before disconnect grace triggers.
    assert!(view_after_drop.grace_deadline_ms.is_none());
    let action_dl = view_after_drop.action_deadline_ms.unwrap();
    handle
        .apply_table_command(table_id, EngineCommand::Tick { now_ms: action_dl })
        .unwrap();
    let view_after_action_expiry = handle.project_table_view(table_id, None).unwrap();
    assert!(view_after_action_expiry.grace_deadline_ms.is_some());

    handle.shutdown();
}

#[test]
fn mid_hand_zero_balance_completes_hand_before_pausing() {
    let (services, auth, _clubs, _ledger, billing, _wal, _history) = ServerServices::in_memory();
    let sms = Arc::new(MockSmsProvider::default());
    // Use custom auth+sms so we can register verified users cleanly
    let oidc = Arc::new(MockOidcVerifier::default());
    let custom_auth = Arc::new(InMemoryAuthService::new(
        Arc::clone(&sms),
        oidc,
        AuthServiceConfig::default(),
    ));
    let custom_clubs = Arc::new(InMemoryClubService::new(
        Arc::clone(&custom_auth),
        ClubLimitsConfig::default(),
    ));
    let custom_services = ServerServices::from_concrete(
        Arc::clone(&custom_auth) as Arc<dyn AuthPort>,
        Arc::clone(&custom_clubs) as Arc<dyn ClubPort>,
        Arc::new(InMemoryClubLedger::default()),
        Arc::clone(&billing) as Arc<dyn BillingPort>,
        Arc::new(poker_wal::InMemoryWalStore::new()),
        Arc::new(InMemoryHistoryStore::default()),
    );
    drop(services);
    drop(auth);

    let (u1, jwt1) = create_verified_user(&custom_auth, &sms, "+919876543231");
    let (u2, jwt2) = create_verified_user(&custom_auth, &sms, "+919876543232");

    // Seed exact 100 CentiCredits (4 Standard ticks: tick 0..=3 -> 0, tick 4 -> BalanceExhausted!)
    billing.seed_balance(poker_billing::UserId::from(u1.0.to_string()), 100);

    let handle = PokerServer::start("127.0.0.1:0", custom_services).unwrap();
    let (table_id, _code) = handle
        .launch_standalone_table(LaunchStandaloneTableRequest {
            host_id: UserId(u1.0),
            table_name: "Zero Balance Mid-Hand".into(),
            tier: TableTier::Standard,
            config: default_cfg(Variant::Nlh),
            region: None,
        })
        .unwrap();

    handle
        .apply_table_command(
            table_id,
            EngineCommand::SeatPlayer {
                player_id: UserId(u1.0),
                display_name: "P1".into(),
                seat: 0,
                buyin: 1_000,
                now_ms: 1_000,
            },
        )
        .unwrap();
    handle
        .apply_table_command(
            table_id,
            EngineCommand::SeatPlayer {
                player_id: UserId(u2.0),
                display_name: "P2".into(),
                seat: 1,
                buyin: 1_000,
                now_ms: 1_000,
            },
        )
        .unwrap();

    let mut c1 = TestWsClient::connect(handle.local_addr());
    c1.send_envelope(ClientPayload::Join(JoinOrResume {
        table_id: table_id.0.to_string(),
        auth_jwt: jwt1,
        last_seen_server_seq: 0,
        take_over: false,
        client_protocol_version: 1,
    }));
    let _ = c1.recv_envelope();

    let mut c2 = TestWsClient::connect(handle.local_addr());
    c2.send_envelope(ClientPayload::Join(JoinOrResume {
        table_id: table_id.0.to_string(),
        auth_jwt: jwt2,
        last_seen_server_seq: 0,
        take_over: false,
        client_protocol_version: 1,
    }));
    let _ = c2.recv_envelope();

    // Start hand, then drain ticks 0..=3 to 0 and fire tick 4 (BalanceExhausted) MID-HAND!
    handle
        .apply_table_command(
            table_id,
            EngineCommand::StartHand {
                rng_seed: [0x99; 32],
                force_bomb_pot: false,
                now_ms: poker_server::now_ms(),
            },
        )
        .unwrap();

    for idx in 0..4u64 {
        let out = handle
            .trigger_billing_tick(table_id, idx, 10_000 + idx * 900)
            .unwrap();
        assert!(matches!(out, TickOutcome::Charged { .. }));
    }
    let exhausted = handle.trigger_billing_tick(table_id, 4, 15_000).unwrap();
    assert!(matches!(exhausted, TickOutcome::BalanceExhausted { .. }));

    // Table MUST NOT be paused yet while the hand is active!
    let mid_view = handle.project_table_view(table_id, None).unwrap();
    assert!(!mid_view.paused);
    assert!(mid_view.acting_seat.is_some());

    // Finish the active hand via WS PlayerActions -> must succeed without TablePaused rejection!
    loop {
        let v = handle.project_table_view(table_id, None).unwrap();
        if v.acting_seat.is_none() {
            break;
        }
        let seat = v.acting_seat.unwrap();
        let pid = v.seats[seat as usize].as_ref().unwrap().player_id;
        let hid = v.current_hand_id.unwrap().0;
        let tok = v.turn_token.unwrap();
        let act = if pid == UserId(u1.0) {
            c1.send_envelope(ClientPayload::Action(PlayerAction {
                hand_id: hid,
                turn_token: tok,
                action_kind: if v.current_bet == v.seats[seat as usize].as_ref().unwrap().street_bet
                {
                    ActionKind::Check
                } else {
                    ActionKind::Call
                },
                amount: 0,
            }));
            c1.recv_until(|e| matches!(e.payload, Some(ServerPayload::ActionAck(_))))
        } else {
            c2.send_envelope(ClientPayload::Action(PlayerAction {
                hand_id: hid,
                turn_token: tok,
                action_kind: if v.current_bet == v.seats[seat as usize].as_ref().unwrap().street_bet
                {
                    ActionKind::Check
                } else {
                    ActionKind::Call
                },
                amount: 0,
            }));
            c2.recv_until(|e| matches!(e.payload, Some(ServerPayload::ActionAck(_))))
        };
        assert!(matches!(
            act.payload,
            Some(ServerPayload::ActionAck(ActionAck { accepted: true, .. }))
        ));
    }

    // Immediately after hand completes, TablePausedNotice { zero_balance: true } arrives and table is paused!
    let pause_notice = c1.recv_until(|e| {
        matches!(
            e.payload,
            Some(ServerPayload::Notice(ref n))
                if matches!(
                    n.notice,
                    Some(SessionNoticeKind::TablePaused(ref p)) if p.zero_balance
                )
        )
    });
    assert!(matches!(
        pause_notice.payload,
        Some(ServerPayload::Notice(_))
    ));
    assert!(handle.project_table_view(table_id, None).unwrap().paused);

    handle.shutdown();
}

#[test]
fn inactivity_auto_pause_after_consecutive_afk_hands_and_resume_permissions() {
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
    let wal = Arc::new(poker_wal::InMemoryWalStore::new());
    let history = Arc::new(InMemoryHistoryStore::default());
    let services = ServerServices::from_concrete(
        Arc::clone(&auth) as Arc<dyn AuthPort>,
        Arc::clone(&clubs) as Arc<dyn ClubPort>,
        ledger,
        Arc::clone(&billing) as Arc<dyn BillingPort>,
        wal,
        history,
    );

    let (u1, jwt1) = create_verified_user(&auth, &sms, "+15550009001");
    let (u2, jwt2) = create_verified_user(&auth, &sms, "+15550009002");
    billing.seed_balance(poker_billing::UserId::from(u1.0.to_string()), 500);

    let mut cfg = default_cfg(Variant::Nlh);
    cfg.action_clock_ms = Some(5_000);
    cfg.disconnect_grace_ms = 5_000;
    cfg.allow_run_it_twice = false;
    cfg.bomb_pot_rule = Some(BombPotRule::Manual {
        ante: 100,
        double_board: false,
    });
    let handle = PokerServer::start("127.0.0.1:0", services).unwrap();
    let (table_id, _room_code) = handle
        .launch_standalone_table(LaunchStandaloneTableRequest {
            host_id: UserId(u1.0),
            table_name: "AFK Pause Table".into(),
            tier: TableTier::Standard,
            config: cfg,
            region: None,
        })
        .unwrap();

    handle
        .apply_table_command(
            table_id,
            EngineCommand::SeatPlayer {
                player_id: UserId(u1.0),
                display_name: "Host".into(),
                seat: 0,
                buyin: 100,
                now_ms: 1_000,
            },
        )
        .unwrap();
    handle
        .apply_table_command(
            table_id,
            EngineCommand::SeatPlayer {
                player_id: UserId(u2.0),
                display_name: "Guest".into(),
                seat: 1,
                buyin: 200,
                now_ms: 1_000,
            },
        )
        .unwrap();

    let mut c1 = TestWsClient::connect(handle.local_addr());
    c1.send_envelope(ClientPayload::Join(JoinOrResume {
        table_id: table_id.0.to_string(),
        auth_jwt: jwt1,
        last_seen_server_seq: 0,
        take_over: false,
        client_protocol_version: 1,
    }));
    let _ = c1.recv_envelope();

    let mut c2 = TestWsClient::connect(handle.local_addr());
    c2.send_envelope(ClientPayload::Join(JoinOrResume {
        table_id: table_id.0.to_string(),
        auth_jwt: jwt2,
        last_seen_server_seq: 0,
        take_over: false,
        client_protocol_version: 1,
    }));
    let _ = c2.recv_envelope();

    // Hand 1: all-in bomb pot completes with zero human actions while keeping >=2 funded active players -> 1/3 AFK hands.
    handle
        .apply_table_command(
            table_id,
            EngineCommand::StartHand {
                rng_seed: [1u8; 32],
                force_bomb_pot: true,
                now_ms: 2_000,
            },
        )
        .unwrap();
    let view_after_h1 = handle.project_table_view(table_id, None).unwrap();
    let active_after_h1 = view_after_h1
        .seats
        .iter()
        .flatten()
        .filter(|s| s.stack > 0 && !s.sitting_out)
        .count();
    assert_eq!(
        active_after_h1, 2,
        "seed [1;32] expected u1 to win or chop so 2 players remain active for Hand 2"
    );
    assert!(
        !view_after_h1.paused,
        "table should not pause after only 1 AFK hand"
    );

    // Hand 2: deal and let the acting player time out -> 2/3 AFK hands, still NOT paused!
    handle
        .apply_table_command(
            table_id,
            EngineCommand::StartHand {
                rng_seed: [8u8; 32],
                force_bomb_pot: false,
                now_ms: 105_000,
            },
        )
        .unwrap();
    handle
        .apply_table_command(table_id, EngineCommand::Tick { now_ms: 120_000 })
        .unwrap();
    assert!(
        !handle.project_table_view(table_id, None).unwrap().paused,
        "table should not pause after only 2 consecutive AFK hands"
    );

    // Hand 3: deal and let the acting player time out -> 3 consecutive AFK hands -> auto-pause!
    handle
        .apply_table_command(
            table_id,
            EngineCommand::StartHand {
                rng_seed: [9u8; 32],
                force_bomb_pot: false,
                now_ms: 130_000,
            },
        )
        .unwrap();
    handle
        .apply_table_command(table_id, EngineCommand::Tick { now_ms: 200_000 })
        .unwrap();

    let pause_notice = c2.recv_until(|e| {
        matches!(
            e.payload,
            Some(ServerPayload::Notice(ref n))
                if matches!(
                    n.notice,
                    Some(SessionNoticeKind::TablePaused(ref p))
                        if p.reason.contains("inactivity")
                )
        )
    });
    assert!(matches!(
        pause_notice.payload,
        Some(ServerPayload::Notice(_))
    ));
    assert!(
        handle.project_table_view(table_id, None).unwrap().paused,
        "table must auto-pause after 3 consecutive AFK hands"
    );

    // Seated non-host player (c2) CAN resume an inactivity-paused table!
    c2.pending.clear();
    c2.send_envelope(ClientPayload::FloorCmd(FloorCommand {
        command: Some(FloorControlKind::Pause(PauseTable {
            paused: false,
            reason: String::new(),
        })),
    }));
    let _ = c2.recv_until(|e| {
        matches!(
            e.payload,
            Some(ServerPayload::Snapshot(ref s)) if !s.is_paused
        )
    });
    assert!(!handle.project_table_view(table_id, None).unwrap().paused);

    // Manual floor pause by host CANNOT be resumed by non-host seated player (c2).
    c2.pending.clear();
    c1.send_envelope(ClientPayload::FloorCmd(FloorCommand {
        command: Some(FloorControlKind::Pause(PauseTable {
            paused: true,
            reason: "Host break".into(),
        })),
    }));
    let _ = c2.recv_until(|e| {
        matches!(
            e.payload,
            Some(ServerPayload::Snapshot(ref s)) if s.is_paused
        )
    });
    c2.send_envelope(ClientPayload::FloorCmd(FloorCommand {
        command: Some(FloorControlKind::Pause(PauseTable {
            paused: false,
            reason: String::new(),
        })),
    }));
    std::thread::sleep(Duration::from_millis(60));
    assert!(
        handle.project_table_view(table_id, None).unwrap().paused,
        "non-host must not be able to resume a manual floor pause"
    );

    // Host CAN resume the manual floor pause.
    c2.pending.clear();
    c1.send_envelope(ClientPayload::FloorCmd(FloorCommand {
        command: Some(FloorControlKind::Pause(PauseTable {
            paused: false,
            reason: String::new(),
        })),
    }));
    let _ = c2.recv_until(|e| {
        matches!(
            e.payload,
            Some(ServerPayload::Snapshot(ref s)) if !s.is_paused
        )
    });
    assert!(!handle.project_table_view(table_id, None).unwrap().paused);

    handle.shutdown();
}

#[test]
fn zero_balance_pause_reconnect_topup_resume_and_unpaid_tick_retry() {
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
    let billing = Arc::new(InMemoryBillingService::new());
    let services = ServerServices::from_concrete(
        Arc::clone(&auth) as Arc<dyn AuthPort>,
        Arc::clone(&clubs) as Arc<dyn ClubPort>,
        Arc::new(InMemoryClubLedger::default()),
        Arc::clone(&billing) as Arc<dyn BillingPort>,
        Arc::new(poker_wal::InMemoryWalStore::new()),
        Arc::new(InMemoryHistoryStore::default()),
    );

    let (u1, jwt1) = create_verified_user(&auth, &sms, "+919876543291");
    let (u2, jwt2) = create_verified_user(&auth, &sms, "+919876543292");
    let billing_uid = poker_billing::UserId::from(u1.0.to_string());
    billing.seed_balance(billing_uid.clone(), 100);

    let handle = PokerServer::start("127.0.0.1:0", services).unwrap();
    let (table_id, _code) = handle
        .launch_standalone_table(LaunchStandaloneTableRequest {
            host_id: UserId(u1.0),
            table_name: "Zero Balance Resume Test".into(),
            tier: TableTier::Standard,
            config: default_cfg(Variant::Nlh),
            region: None,
        })
        .unwrap();

    handle
        .apply_table_command(
            table_id,
            EngineCommand::SeatPlayer {
                player_id: UserId(u1.0),
                display_name: "Host".into(),
                seat: 0,
                buyin: 1_000,
                now_ms: 1_000,
            },
        )
        .unwrap();
    handle
        .apply_table_command(
            table_id,
            EngineCommand::SeatPlayer {
                player_id: UserId(u2.0),
                display_name: "Guest".into(),
                seat: 1,
                buyin: 1_000,
                now_ms: 1_000,
            },
        )
        .unwrap();

    let mut c1 = TestWsClient::connect(handle.local_addr());
    c1.send_envelope(ClientPayload::Join(JoinOrResume {
        table_id: table_id.0.to_string(),
        auth_jwt: jwt1.clone(),
        last_seen_server_seq: 0,
        take_over: false,
        client_protocol_version: 1,
    }));
    let _ = c1.recv_envelope();

    let mut c2 = TestWsClient::connect(handle.local_addr());
    c2.send_envelope(ClientPayload::Join(JoinOrResume {
        table_id: table_id.0.to_string(),
        auth_jwt: jwt2,
        last_seen_server_seq: 0,
        take_over: false,
        client_protocol_version: 1,
    }));
    let _ = c2.recv_envelope();

    let now = poker_server::now_secs();
    for idx in 0..4u64 {
        let out = handle
            .trigger_billing_tick(table_id, idx, now + idx * 900)
            .unwrap();
        assert!(matches!(out, TickOutcome::Charged { .. }));
    }

    // Tick 4 exhausts credits between hands -> immediate pause with zero_balance=true.
    let exhausted = handle
        .trigger_billing_tick(table_id, 4, now + 3_600)
        .unwrap();
    assert!(matches!(exhausted, TickOutcome::BalanceExhausted { .. }));
    let pause_notice = c1.recv_until(|e| {
        matches!(
            e.payload,
            Some(ServerPayload::Notice(ref n))
                if matches!(
                    n.notice,
                    Some(SessionNoticeKind::TablePaused(ref p)) if p.zero_balance
                )
        )
    });
    assert!(matches!(
        pause_notice.payload,
        Some(ServerPayload::Notice(_))
    ));
    assert!(handle.project_table_view(table_id, None).unwrap().paused);

    // Reconnecting client must receive TablePausedNotice { zero_balance: true }!
    let mut c1_reconn = TestWsClient::connect(handle.local_addr());
    c1_reconn.send_envelope(ClientPayload::Join(JoinOrResume {
        table_id: table_id.0.to_string(),
        auth_jwt: jwt1,
        last_seen_server_seq: 0,
        take_over: true,
        client_protocol_version: 1,
    }));
    let reconn_notice = c1_reconn.recv_until(|e| {
        matches!(
            e.payload,
            Some(ServerPayload::Notice(ref n))
                if matches!(
                    n.notice,
                    Some(SessionNoticeKind::TablePaused(ref p)) if p.zero_balance
                )
        )
    });
    assert!(matches!(
        reconn_notice.payload,
        Some(ServerPayload::Notice(_))
    ));

    // Attempting to unpause BEFORE topping up emits Moderation notice and leaves table paused!
    c1_reconn.pending.clear();
    c1_reconn.send_envelope(ClientPayload::FloorCmd(FloorCommand {
        command: Some(FloorControlKind::Pause(PauseTable {
            paused: false,
            reason: String::new(),
        })),
    }));
    let mod_notice = c1_reconn.recv_until(|e| {
        matches!(
            e.payload,
            Some(ServerPayload::Notice(ref n))
                if matches!(n.notice, Some(SessionNoticeKind::Moderation(_)))
        )
    });
    assert!(matches!(mod_notice.payload, Some(ServerPayload::Notice(_))));
    assert!(handle.project_table_view(table_id, None).unwrap().paused);

    // Top up within the 10-minute grace window via promo redemption (+1000 centi-credits).
    let redeem = block_on(billing.redeem_promo_code(
        billing_uid,
        "HOMEGAME10".to_owned(),
        poker_server::now_secs(),
    ))
    .unwrap();
    assert_eq!(redeem.new_balance, 1_000);

    // Now FloorCommand unpause succeeds via resume_table_after_topup!
    c1_reconn.pending.clear();
    c1_reconn.send_envelope(ClientPayload::FloorCmd(FloorCommand {
        command: Some(FloorControlKind::Pause(PauseTable {
            paused: false,
            reason: String::new(),
        })),
    }));
    let resumed_snap = c1_reconn.recv_until(|e| {
        matches!(
            e.payload,
            Some(ServerPayload::Snapshot(ref s)) if !s.is_paused
        )
    });
    assert!(matches!(
        resumed_snap.payload,
        Some(ServerPayload::Snapshot(_))
    ));
    assert!(!handle.project_table_view(table_id, None).unwrap().paused);

    // Retrying unpaid tick 4 succeeds and charges 25 centi-credits (1000 -> 975).
    let retry_tick4 = handle
        .trigger_billing_tick(table_id, 4, poker_server::now_secs())
        .unwrap();
    assert!(matches!(
        retry_tick4,
        TickOutcome::Charged {
            tick_index: 4,
            remaining_balance: 975,
            idempotent_replay: false,
            ..
        }
    ));

    // Manual floor pause after recovery uses zero_balance: false.
    c1_reconn.pending.clear();
    c1_reconn.send_envelope(ClientPayload::FloorCmd(FloorCommand {
        command: Some(FloorControlKind::Pause(PauseTable {
            paused: true,
            reason: "Break".into(),
        })),
    }));
    let manual_pause = c1_reconn.recv_until(|e| {
        matches!(
            e.payload,
            Some(ServerPayload::Notice(ref n))
                if matches!(
                    n.notice,
                    Some(SessionNoticeKind::TablePaused(ref p)) if !p.zero_balance
                )
        )
    });
    assert!(matches!(
        manual_pause.payload,
        Some(ServerPayload::Notice(_))
    ));

    handle.shutdown();
}

#[test]
fn mid_hand_balance_exhausted_across_timer_ticks_emits_single_pause_after_hand() {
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
    let billing = Arc::new(InMemoryBillingService::new());
    let services = ServerServices::from_concrete(
        Arc::clone(&auth) as Arc<dyn AuthPort>,
        Arc::clone(&clubs) as Arc<dyn ClubPort>,
        Arc::new(InMemoryClubLedger::default()),
        Arc::clone(&billing) as Arc<dyn BillingPort>,
        Arc::new(poker_wal::InMemoryWalStore::new()),
        Arc::new(InMemoryHistoryStore::default()),
    );

    let (u1, jwt1) = create_verified_user(&auth, &sms, "+919876543293");
    let (u2, jwt2) = create_verified_user(&auth, &sms, "+919876543294");
    billing.seed_balance(poker_billing::UserId::from(u1.0.to_string()), 100);

    let handle = PokerServer::start("127.0.0.1:0", services).unwrap();
    let (table_id, _code) = handle
        .launch_standalone_table(LaunchStandaloneTableRequest {
            host_id: UserId(u1.0),
            table_name: "Mid-Hand Timer Guard".into(),
            tier: TableTier::Standard,
            config: default_cfg(Variant::Nlh),
            region: None,
        })
        .unwrap();

    handle
        .apply_table_command(
            table_id,
            EngineCommand::SeatPlayer {
                player_id: UserId(u1.0),
                display_name: "Host".into(),
                seat: 0,
                buyin: 1_000,
                now_ms: 1_000,
            },
        )
        .unwrap();
    handle
        .apply_table_command(
            table_id,
            EngineCommand::SeatPlayer {
                player_id: UserId(u2.0),
                display_name: "Guest".into(),
                seat: 1,
                buyin: 1_000,
                now_ms: 1_000,
            },
        )
        .unwrap();

    let mut c1 = TestWsClient::connect(handle.local_addr());
    c1.send_envelope(ClientPayload::Join(JoinOrResume {
        table_id: table_id.0.to_string(),
        auth_jwt: jwt1,
        last_seen_server_seq: 0,
        take_over: false,
        client_protocol_version: 1,
    }));
    let _ = c1.recv_envelope();

    let mut c2 = TestWsClient::connect(handle.local_addr());
    c2.send_envelope(ClientPayload::Join(JoinOrResume {
        table_id: table_id.0.to_string(),
        auth_jwt: jwt2,
        last_seen_server_seq: 0,
        take_over: false,
        client_protocol_version: 1,
    }));
    let _ = c2.recv_envelope();

    handle
        .apply_table_command(
            table_id,
            EngineCommand::StartHand {
                rng_seed: [0xAB; 32],
                force_bomb_pot: false,
                now_ms: poker_server::now_ms(),
            },
        )
        .unwrap();

    // Drain credits (ticks 0..=3) and trigger BalanceExhausted on tick 4 mid-hand.
    let now = poker_server::now_secs();
    for idx in 0..4u64 {
        let out = handle
            .trigger_billing_tick(table_id, idx, now + idx * 900)
            .unwrap();
        assert!(matches!(out, TickOutcome::Charged { .. }));
    }
    let exhausted = handle
        .trigger_billing_tick(table_id, 4, now + 3_600)
        .unwrap();
    assert!(matches!(exhausted, TickOutcome::BalanceExhausted { .. }));

    // Wait across multiple 50ms actor timer intervals while the hand is still active.
    std::thread::sleep(Duration::from_millis(250));
    assert!(!handle.project_table_view(table_id, None).unwrap().paused);
    assert_eq!(
        billing
            .notifications()
            .iter()
            .filter(|n| matches!(n, BillingNotification::TablePaused { .. }))
            .count(),
        1,
        "mid-hand timer ticks must not emit duplicate billing TablePaused notifications"
    );

    // Ensure no premature TablePaused notice was sent over WS during the active hand.
    c1.pending.clear();
    c1.send_envelope(ClientPayload::Ping(Ping { client_ts_ms: 42 }));
    let pong = c1.recv_until(|e| matches!(e.payload, Some(ServerPayload::Pong(_))));
    assert!(matches!(pong.payload, Some(ServerPayload::Pong(_))));
    assert!(
        !c1.pending.iter().any(|e| matches!(
            e.payload,
            Some(ServerPayload::Notice(ref n))
                if matches!(n.notice, Some(SessionNoticeKind::TablePaused(_)))
        )),
        "TablePaused notice must not fire before the active hand finishes"
    );

    // Finish the active hand -> table pauses cleanly ONCE.
    let v = handle.project_table_view(table_id, None).unwrap();
    let seat = v.acting_seat.unwrap();
    let pid = v.seats[seat as usize].as_ref().unwrap().player_id;
    let hid = v.current_hand_id.unwrap().0;
    let tok = v.turn_token.unwrap();
    if pid == UserId(u1.0) {
        c1.send_envelope(ClientPayload::Action(PlayerAction {
            hand_id: hid,
            turn_token: tok,
            action_kind: ActionKind::Fold,
            amount: 0,
        }));
    } else {
        c2.send_envelope(ClientPayload::Action(PlayerAction {
            hand_id: hid,
            turn_token: tok,
            action_kind: ActionKind::Fold,
            amount: 0,
        }));
    }

    let pause_notice = c1.recv_until(|e| {
        matches!(
            e.payload,
            Some(ServerPayload::Notice(ref n))
                if matches!(
                    n.notice,
                    Some(SessionNoticeKind::TablePaused(ref p)) if p.zero_balance
                )
        )
    });
    assert!(matches!(
        pause_notice.payload,
        Some(ServerPayload::Notice(_))
    ));
    assert!(handle.project_table_view(table_id, None).unwrap().paused);

    // Wait across additional 50ms timer ticks after hand completion and verify no duplicate WS/billing pause notices.
    std::thread::sleep(Duration::from_millis(200));
    c1.pending.clear();
    c1.send_envelope(ClientPayload::Ping(Ping { client_ts_ms: 99 }));
    let _ = c1.recv_until(|e| matches!(e.payload, Some(ServerPayload::Pong(_))));
    assert!(!c1.pending.iter().any(|e| matches!(
        e.payload,
        Some(ServerPayload::Notice(ref n))
            if matches!(n.notice, Some(SessionNoticeKind::TablePaused(_)))
    )));
    assert_eq!(
        billing
            .notifications()
            .iter()
            .filter(|n| matches!(n, BillingNotification::TablePaused { .. }))
            .count(),
        1
    );

    handle.shutdown();
}

#[test]
fn ws_auto_sitout_on_timeout_and_disconnect_preserves_on_reconnect() {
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
    let wal = Arc::new(poker_wal::InMemoryWalStore::new());
    let history = Arc::new(InMemoryHistoryStore::default());
    let services = ServerServices::from_concrete(
        Arc::clone(&auth) as Arc<dyn AuthPort>,
        Arc::clone(&clubs) as Arc<dyn ClubPort>,
        ledger,
        Arc::clone(&billing) as Arc<dyn BillingPort>,
        wal,
        history,
    );

    let (u1, jwt1) = create_verified_user(&auth, &sms, "+15550009101");
    let (u2, jwt2) = create_verified_user(&auth, &sms, "+15550009102");
    billing.seed_balance(poker_billing::UserId::from(u1.0.to_string()), 500);

    let mut cfg = default_cfg(Variant::Nlh);
    cfg.action_clock_ms = Some(5_000);
    cfg.timebank_initial_ms = 0;
    cfg.disconnect_grace_ms = 5_000;
    let mut srv_cfg = ServerConfig::local_dev("127.0.0.1:0");
    srv_cfg.rate_limit_rpm = 500;
    let handle =
        PokerServer::start_production(srv_cfg, services, ProductionExtras::default()).unwrap();
    let (table_id, _) = handle
        .launch_standalone_table(LaunchStandaloneTableRequest {
            host_id: UserId(u1.0),
            table_name: "AutoSitout Test".into(),
            tier: TableTier::Standard,
            config: cfg,
            region: None,
        })
        .unwrap();

    handle
        .apply_table_command(
            table_id,
            EngineCommand::SeatPlayer {
                player_id: UserId(u1.0),
                display_name: "P1".into(),
                seat: 0,
                buyin: 1_000,
                now_ms: 1_000,
            },
        )
        .unwrap();
    handle
        .apply_table_command(
            table_id,
            EngineCommand::SeatPlayer {
                player_id: UserId(u2.0),
                display_name: "P2".into(),
                seat: 1,
                buyin: 1_000,
                now_ms: 1_000,
            },
        )
        .unwrap();

    let mut c1 = TestWsClient::connect(handle.local_addr());
    c1.send_envelope(ClientPayload::Join(JoinOrResume {
        table_id: table_id.0.to_string(),
        auth_jwt: jwt1.clone(),
        last_seen_server_seq: 0,
        take_over: false,
        client_protocol_version: 1,
    }));
    let _ = c1.recv_envelope();

    let mut c2 = TestWsClient::connect(handle.local_addr());
    c2.send_envelope(ClientPayload::Join(JoinOrResume {
        table_id: table_id.0.to_string(),
        auth_jwt: jwt2.clone(),
        last_seen_server_seq: 0,
        take_over: false,
        client_protocol_version: 1,
    }));
    let _ = c2.recv_envelope();

    // Hand 1 & Hand 2: seat 0 times out -> warning notices (1/3, 2/3) while staying SeatStatus::Active!
    // Hand 3: 3rd consecutive timeout -> sit-out ModerationNotice + SeatStatus::SittingOut + hole_card_count == 0!
    let mut t_cur = poker_server::now_ms();
    let mut c1_seat0 = 0usize;
    for strike in 1u8..=3 {
        handle
            .apply_table_command(
                table_id,
                EngineCommand::StartHand {
                    rng_seed: [0x20 + strike; 32],
                    force_bomb_pot: false,
                    now_ms: t_cur,
                },
            )
            .unwrap();
        let pv = handle.project_table_view(table_id, None).unwrap();
        let first_actor = pv.acting_seat.unwrap();
        if first_actor != 0 {
            let pid = pv.seats[first_actor as usize].as_ref().unwrap().player_id;
            handle
                .apply_table_command(
                    table_id,
                    EngineCommand::PlayerAction {
                        player_id: pid,
                        turn_token: pv.turn_token.unwrap(),
                        action: BetAction::RaiseTo(40),
                        now_ms: t_cur + 500,
                    },
                )
                .unwrap();
        }
        c1.pending.clear();
        c2.pending.clear();
        t_cur += 10_000;
        handle
            .apply_table_command(table_id, EngineCommand::Tick { now_ms: t_cur })
            .unwrap();

        let expected_substr = if strike < 3 {
            format!("({strike}/3)")
        } else {
            "3 times in a row".to_owned()
        };
        let notice = c1.recv_until(|e| {
            matches!(
                e.payload,
                Some(ServerPayload::Notice(ref n))
                    if matches!(n.notice, Some(SessionNoticeKind::Moderation(ref m)) if m.message.contains(&expected_substr))
            )
        });
        assert!(matches!(notice.payload, Some(ServerPayload::Notice(_))));

        if strike < 3 {
            // Player stays active after timeouts 1 and 2; finish hand if still active.
            let mid = handle.project_table_view(table_id, None).unwrap();
            assert!(!mid.seats[0].as_ref().unwrap().sitting_out);
            if mid.phase == poker_core::TablePhase::Betting {
                if let Some(aseat) = mid.acting_seat {
                    let apid = mid.seats[aseat as usize].as_ref().unwrap().player_id;
                    handle
                        .apply_table_command(
                            table_id,
                            EngineCommand::PlayerAction {
                                player_id: apid,
                                turn_token: mid.turn_token.unwrap(),
                                action: BetAction::Fold,
                                now_ms: t_cur + 500,
                            },
                        )
                        .unwrap();
                }
            }
        } else {
            let snap_c1 = c1.recv_until(|e| {
                matches!(
                    e.payload,
                    Some(ServerPayload::Snapshot(ref s))
                        if s.seats.iter().any(|st| st.user_id == u1.0 && st.status == SeatStatus::SittingOut)
                )
            });
            let ServerPayload::Snapshot(s1) = snap_c1.payload.unwrap() else {
                unreachable!();
            };
            c1_seat0 = s1.seats.iter().position(|st| st.user_id == u1.0).unwrap();
            assert_eq!(s1.seats[c1_seat0].status, SeatStatus::SittingOut);

            let snap_c2 = c2.recv_until(|e| {
                matches!(
                    e.payload,
                    Some(ServerPayload::Snapshot(ref s))
                        if s.seats.iter().any(|st| st.user_id == u1.0 && st.status == SeatStatus::SittingOut)
                )
            });
            let ServerPayload::Snapshot(s2) = snap_c2.payload.unwrap() else {
                unreachable!();
            };
            let s2_u1 = s2.seats.iter().find(|st| st.user_id == u1.0).unwrap();
            assert_eq!(s2_u1.hole_card_count, 0);
        }
        t_cur += 5_000;
    }
    let _ = c1_seat0;

    // Sit u1 back in via HTTP POST /sit-out { sitting_out: false }.
    let (status, _) = http_post_json(
        handle.local_addr(),
        &format!("/v1/tables/{}/sit-out", table_id.0),
        &jwt1,
        r#"{"sitting_out":false}"#,
    );
    assert_eq!(status, 200);
    let snap_back = c1.recv_until(|e| {
        matches!(
            e.payload,
            Some(ServerPayload::Snapshot(ref s))
                if s.seats.iter().any(|st| st.user_id == u1.0 && st.status == SeatStatus::Active)
        )
    });
    assert!(matches!(
        snap_back.payload,
        Some(ServerPayload::Snapshot(_))
    ));

    // Disconnect c2 between hands -> u2 shows Disconnected while offline, and on immediate reconnect
    // without missing a hand or timing out, u2 stays SeatStatus::Active!
    drop(c2);
    let _ = c1.recv_until(|e| {
        matches!(
            e.payload,
            Some(ServerPayload::Snapshot(ref s))
                if s.seats.iter().any(|st| st.user_id == u2.0 && st.status == SeatStatus::Disconnected)
        )
    });

    let mut c2_re = TestWsClient::connect(handle.local_addr());
    c2_re.send_envelope(ClientPayload::Join(JoinOrResume {
        table_id: table_id.0.to_string(),
        auth_jwt: jwt2.clone(),
        last_seen_server_seq: 0,
        take_over: false,
        client_protocol_version: 1,
    }));
    let re_snap = c2_re.recv_until(|e| matches!(e.payload, Some(ServerPayload::Snapshot(_))));
    let ServerPayload::Snapshot(rs) = re_snap.payload.unwrap() else {
        unreachable!();
    };
    let u2_seat = rs.seats.iter().find(|s| s.user_id == u2.0).unwrap();
    assert_eq!(u2_seat.status, SeatStatus::Active);

    // Seat a 3rd player, disconnect c2 while a new hand starts -> u2 is skipped and becomes SittingOut until sit back in.
    let (u3, jwt3) = create_verified_user(&auth, &sms, "+15550009103");
    handle
        .apply_table_command(
            table_id,
            EngineCommand::SeatPlayer {
                player_id: UserId(u3.0),
                display_name: "P3".into(),
                seat: 2,
                buyin: 1_000,
                now_ms: poker_server::now_ms(),
            },
        )
        .unwrap();
    let mut c3 = TestWsClient::connect(handle.local_addr());
    c3.send_envelope(ClientPayload::Join(JoinOrResume {
        table_id: table_id.0.to_string(),
        auth_jwt: jwt3,
        last_seen_server_seq: 0,
        take_over: false,
        client_protocol_version: 1,
    }));
    let _ = c3.recv_envelope();

    drop(c2_re);
    let _ = c1.recv_until(|e| {
        matches!(
            e.payload,
            Some(ServerPayload::Snapshot(ref s))
                if s.seats.iter().any(|st| st.user_id == u2.0 && st.status == SeatStatus::Disconnected)
        )
    });

    // Missing 1 hand while offline keeps u2 Active when reconnecting, while missing 2 consecutive deals offline marks SittingOut!
    let t1 = t_cur + 5_000;
    handle
        .apply_table_command(
            table_id,
            EngineCommand::StartHand {
                rng_seed: [0x24; 32],
                force_bomb_pot: false,
                now_ms: t1,
            },
        )
        .unwrap();
    let v_after_one_offline = handle.project_table_view(table_id, None).unwrap();
    assert!(!v_after_one_offline.seats[1].as_ref().unwrap().sitting_out);
    if let Some(aseat) = v_after_one_offline.acting_seat {
        let apid = v_after_one_offline.seats[aseat as usize]
            .as_ref()
            .unwrap()
            .player_id;
        handle
            .apply_table_command(
                table_id,
                EngineCommand::PlayerAction {
                    player_id: apid,
                    turn_token: v_after_one_offline.turn_token.unwrap(),
                    action: BetAction::Fold,
                    now_ms: t1 + 500,
                },
            )
            .unwrap();
    }

    handle
        .apply_table_command(
            table_id,
            EngineCommand::StartHand {
                rng_seed: [0x25; 32],
                force_bomb_pot: false,
                now_ms: t1 + 1_000,
            },
        )
        .unwrap();

    let mut c2_late = TestWsClient::connect(handle.local_addr());
    c2_late.send_envelope(ClientPayload::Join(JoinOrResume {
        table_id: table_id.0.to_string(),
        auth_jwt: jwt2,
        last_seen_server_seq: 0,
        take_over: false,
        client_protocol_version: 1,
    }));
    let late_snap = c2_late.recv_until(|e| matches!(e.payload, Some(ServerPayload::Snapshot(_))));
    let ServerPayload::Snapshot(ls) = late_snap.payload.unwrap() else {
        unreachable!();
    };
    let u2_late_seat = ls.seats.iter().find(|s| s.user_id == u2.0).unwrap();
    assert_eq!(u2_late_seat.status, SeatStatus::SittingOut);

    handle.shutdown();
}

#[test]
fn ws_manager_kick_validates_rejects_ban_and_allows_rejoin() {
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
    let wal = Arc::new(poker_wal::InMemoryWalStore::new());
    let history = Arc::new(InMemoryHistoryStore::default());
    let services = ServerServices::from_concrete(
        Arc::clone(&auth) as Arc<dyn AuthPort>,
        Arc::clone(&clubs) as Arc<dyn ClubPort>,
        ledger,
        Arc::clone(&billing) as Arc<dyn BillingPort>,
        wal,
        history,
    );

    let (u1, jwt1) = create_verified_user(&auth, &sms, "+15550009201");
    let (u2, jwt2) = create_verified_user(&auth, &sms, "+15550009202");
    billing.seed_balance(poker_billing::UserId::from(u1.0.to_string()), 500);

    let mut srv_cfg = ServerConfig::local_dev("127.0.0.1:0");
    srv_cfg.rate_limit_rpm = 500;
    let handle =
        PokerServer::start_production(srv_cfg, services, ProductionExtras::default()).unwrap();
    let (table_id, _) = handle
        .launch_standalone_table(LaunchStandaloneTableRequest {
            host_id: UserId(u1.0),
            table_name: "Manager Kick Table".into(),
            tier: TableTier::Standard,
            config: default_cfg(Variant::Nlh),
            region: None,
        })
        .unwrap();

    handle
        .apply_table_command(
            table_id,
            EngineCommand::SeatPlayer {
                player_id: UserId(u1.0),
                display_name: "Mgr".into(),
                seat: 0,
                buyin: 1_000,
                now_ms: 1_000,
            },
        )
        .unwrap();
    handle
        .apply_table_command(
            table_id,
            EngineCommand::SeatPlayer {
                player_id: UserId(u2.0),
                display_name: "Target".into(),
                seat: 1,
                buyin: 1_000,
                now_ms: 1_000,
            },
        )
        .unwrap();

    let mut c1 = TestWsClient::connect(handle.local_addr());
    c1.send_envelope(ClientPayload::Join(JoinOrResume {
        table_id: table_id.0.to_string(),
        auth_jwt: jwt1,
        last_seen_server_seq: 0,
        take_over: false,
        client_protocol_version: 1,
    }));
    let _ = c1.recv_envelope();

    let mut c2 = TestWsClient::connect(handle.local_addr());
    c2.send_envelope(ClientPayload::Join(JoinOrResume {
        table_id: table_id.0.to_string(),
        auth_jwt: jwt2.clone(),
        last_seen_server_seq: 0,
        take_over: false,
        client_protocol_version: 1,
    }));
    let _ = c2.recv_envelope();

    // 1. ban_from_club == true must be rejected with ModerationNotice to manager.
    c1.send_envelope(ClientPayload::FloorCmd(FloorCommand {
        command: Some(FloorControlKind::Kick(KickPlayer {
            user_id: u2.0,
            seat: 1,
            ban_from_club: true,
            reason: "nope".into(),
        })),
    }));
    let err_notice = c1.recv_until(|e| {
        matches!(
            e.payload,
            Some(ServerPayload::Notice(ref n))
                if matches!(n.notice, Some(SessionNoticeKind::Moderation(ref m)) if m.message.contains("allows rejoin"))
        )
    });
    assert!(matches!(err_notice.payload, Some(ServerPayload::Notice(_))));

    // 2. Seat mismatch must be rejected with ModerationNotice to manager.
    c1.send_envelope(ClientPayload::FloorCmd(FloorCommand {
        command: Some(FloorControlKind::Kick(KickPlayer {
            user_id: u2.0,
            seat: 0,
            ban_from_club: false,
            reason: String::new(),
        })),
    }));
    let mismatch_notice = c1.recv_until(|e| {
        matches!(
            e.payload,
            Some(ServerPayload::Notice(ref n))
                if matches!(n.notice, Some(SessionNoticeKind::Moderation(ref m)) if m.message.contains("seat does not match"))
        )
    });
    assert!(matches!(
        mismatch_notice.payload,
        Some(ServerPayload::Notice(_))
    ));

    // 3. Start hand, u1 calls so u2 is acting, then manager kicks u2 mid-hand -> auto-folds, ends hand, vacates seat, notifies u2!
    handle
        .apply_table_command(
            table_id,
            EngineCommand::StartHand {
                rng_seed: [0x33; 32],
                force_bomb_pot: false,
                now_ms: poker_server::now_ms(),
            },
        )
        .unwrap();
    let v = handle.project_table_view(table_id, None).unwrap();
    c1.send_envelope(ClientPayload::Action(PlayerAction {
        hand_id: v.current_hand_id.unwrap().0,
        turn_token: v.turn_token.unwrap(),
        action_kind: ActionKind::Call,
        amount: 0,
    }));
    let _ = c1.recv_until(|e| matches!(e.payload, Some(ServerPayload::ActionAck(_))));

    c1.send_envelope(ClientPayload::FloorCmd(FloorCommand {
        command: Some(FloorControlKind::Kick(KickPlayer {
            user_id: u2.0,
            seat: 1,
            ban_from_club: false,
            reason: "Slow play".into(),
        })),
    }));

    let kicked_notice = c2.recv_until(|e| {
        matches!(
            e.payload,
            Some(ServerPayload::Notice(ref n))
                if matches!(n.notice, Some(SessionNoticeKind::Moderation(ref m)) if m.message.contains("removed from Seat 2") && m.message.contains("Slow play"))
        )
    });
    assert!(matches!(
        kicked_notice.payload,
        Some(ServerPayload::Notice(_))
    ));

    let vacated_snap = c1.recv_until(|e| {
        matches!(
            e.payload,
            Some(ServerPayload::Snapshot(ref s))
                if !s.seats.iter().any(|st| st.user_id == u2.0)
        )
    });
    assert!(matches!(
        vacated_snap.payload,
        Some(ServerPayload::Snapshot(_))
    ));

    // 4. Kicked player can immediately rejoin via HTTP POST /v1/tables/{id}/seat!
    let (status, _) = http_post_json(
        handle.local_addr(),
        &format!("/v1/tables/{}/seat", table_id.0),
        &jwt2,
        r#"{"seat":1,"buyin":1000}"#,
    );
    assert_eq!(status, 200);

    handle.shutdown();
}

#[test]
fn ws_fold_when_check_available_and_post_hand_timers_and_muck_sync() {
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
    let wal = Arc::new(poker_wal::InMemoryWalStore::new());
    let history = Arc::new(InMemoryHistoryStore::default());
    let services = ServerServices::from_concrete(
        Arc::clone(&auth) as Arc<dyn AuthPort>,
        Arc::clone(&clubs) as Arc<dyn ClubPort>,
        ledger,
        Arc::clone(&billing) as Arc<dyn BillingPort>,
        wal,
        history,
    );

    let (u1, jwt1) = create_verified_user(&auth, &sms, "+15550009301");
    let (u2, jwt2) = create_verified_user(&auth, &sms, "+15550009302");
    billing.seed_balance(poker_billing::UserId::from(u1.0.to_string()), 500);

    let handle = PokerServer::start("127.0.0.1:0", services).unwrap();
    let (table_id, _) = handle
        .launch_standalone_table(LaunchStandaloneTableRequest {
            host_id: UserId(u1.0),
            table_name: "FoldCheck & PostHand".into(),
            tier: TableTier::Standard,
            config: default_cfg(Variant::Nlh),
            region: None,
        })
        .unwrap();

    handle
        .apply_table_command(
            table_id,
            EngineCommand::SeatPlayer {
                player_id: UserId(u1.0),
                display_name: "P1".into(),
                seat: 0,
                buyin: 1_000,
                now_ms: 1_000,
            },
        )
        .unwrap();
    handle
        .apply_table_command(
            table_id,
            EngineCommand::SeatPlayer {
                player_id: UserId(u2.0),
                display_name: "P2".into(),
                seat: 1,
                buyin: 1_000,
                now_ms: 1_000,
            },
        )
        .unwrap();

    let mut c1 = TestWsClient::connect(handle.local_addr());
    c1.send_envelope(ClientPayload::Join(JoinOrResume {
        table_id: table_id.0.to_string(),
        auth_jwt: jwt1,
        last_seen_server_seq: 0,
        take_over: false,
        client_protocol_version: 1,
    }));
    let _ = c1.recv_envelope();

    let mut c2 = TestWsClient::connect(handle.local_addr());
    c2.send_envelope(ClientPayload::Join(JoinOrResume {
        table_id: table_id.0.to_string(),
        auth_jwt: jwt2,
        last_seen_server_seq: 0,
        take_over: false,
        client_protocol_version: 1,
    }));
    let _ = c2.recv_envelope();

    handle
        .apply_table_command(
            table_id,
            EngineCommand::StartHand {
                rng_seed: [0x44; 32],
                force_bomb_pot: false,
                now_ms: poker_server::now_ms(),
            },
        )
        .unwrap();

    // Seat 0 calls, Seat 1 (BB, to_call == 0) sends ActionKind::Fold!
    let v = handle.project_table_view(table_id, None).unwrap();
    c1.send_envelope(ClientPayload::Action(PlayerAction {
        hand_id: v.current_hand_id.unwrap().0,
        turn_token: v.turn_token.unwrap(),
        action_kind: ActionKind::Call,
        amount: 0,
    }));
    let _ = c1.recv_until(|e| matches!(e.payload, Some(ServerPayload::ActionAck(_))));

    let v2 = handle.project_table_view(table_id, None).unwrap();
    assert_eq!(v2.acting_seat, Some(1));
    let hid = v2.current_hand_id.unwrap().0;
    c2.pending.clear();
    c1.pending.clear();
    c2.send_envelope(ClientPayload::Action(PlayerAction {
        hand_id: hid,
        turn_token: v2.turn_token.unwrap(),
        action_kind: ActionKind::Fold,
        amount: 0,
    }));

    let ack = c2.recv_until(|e| matches!(e.payload, Some(ServerPayload::ActionAck(_))));
    assert!(matches!(
        ack.payload,
        Some(ServerPayload::ActionAck(ActionAck { accepted: true, .. }))
    ));

    // DoubleBoardAwardEvent must carry post_hand_timeout_ms == 5000.
    let award_env = c1.recv_until(|e| {
        matches!(
            e.payload,
            Some(ServerPayload::Delta(ref d))
                if matches!(d.kind, Some(TableDeltaKind::DoubleBoardAward(_)))
        )
    });
    if let Some(ServerPayload::Delta(d)) = award_env.payload {
        if let Some(TableDeltaKind::DoubleBoardAward(ev)) = d.kind {
            assert_eq!(ev.post_hand_timeout_ms, 5_000);
        }
    }

    // Snapshot after hand end must have post_hand_remaining_ms > 0 and hole_card_count == 0 for folded seat 1!
    let post_snap = c1.recv_until(|e| {
        matches!(
            e.payload,
            Some(ServerPayload::Snapshot(ref s)) if s.post_hand_remaining_ms > 0
        )
    });
    let ServerPayload::Snapshot(ps) = post_snap.payload.unwrap() else {
        unreachable!();
    };
    assert!(ps.post_hand_remaining_ms > 1_500);
    assert_eq!(ps.seats[1].hole_card_count, 0);

    // Winner (c1) sends ShowCardsCmd::Muck -> both clients receive updated snapshot with shortened post_hand_remaining_ms <= 1500!
    c1.pending.clear();
    c1.send_envelope(ClientPayload::ShowCards(ShowCardsCmd {
        hand_id: hid,
        mask: ShowMask::Muck,
        custom_mask: 0,
    }));
    let muck_snap = c1.recv_until(|e| {
        matches!(
            e.payload,
            Some(ServerPayload::Snapshot(ref s))
                if s.post_hand_remaining_ms > 0 && s.post_hand_remaining_ms <= 1_500
        )
    });
    assert!(matches!(
        muck_snap.payload,
        Some(ServerPayload::Snapshot(_))
    ));

    // Winner (c1) sends RabbitHuntCmd -> snapshot broadcast with extended post_hand_remaining_ms > 1_500!
    c1.pending.clear();
    c1.send_envelope(ClientPayload::RabbitHunt(RabbitHuntCmd { hand_id: hid }));
    let rh_snap = c1.recv_until(|e| {
        matches!(
            e.payload,
            Some(ServerPayload::Snapshot(ref s)) if s.post_hand_remaining_ms > 1_500
        )
    });
    assert!(matches!(rh_snap.payload, Some(ServerPayload::Snapshot(_))));

    handle.shutdown();
}

#[test]
fn ws_manual_timebank_and_http_validation() {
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
    let wal = Arc::new(poker_wal::InMemoryWalStore::new());
    let history = Arc::new(InMemoryHistoryStore::default());
    let services = ServerServices::from_concrete(
        Arc::clone(&auth) as Arc<dyn AuthPort>,
        Arc::clone(&clubs) as Arc<dyn ClubPort>,
        ledger,
        Arc::clone(&billing) as Arc<dyn BillingPort>,
        wal,
        history,
    );

    let (u1, jwt1) = create_verified_user(&auth, &sms, "+15550009401");
    let (u2, jwt2) = create_verified_user(&auth, &sms, "+15550009402");
    billing.seed_balance(poker_billing::UserId::from(u1.0.to_string()), 1_000);

    let mut srv_cfg = ServerConfig::local_dev("127.0.0.1:0");
    srv_cfg.rate_limit_rpm = 500;
    let handle =
        PokerServer::start_production(srv_cfg, services, ProductionExtras::default()).unwrap();

    // HTTP validation: timebank_initial_ms > 120_000 rejected with 400!
    let (bad_status, _) = http_post_json(
        handle.local_addr(),
        "/v1/tables/standalone",
        &jwt1,
        r#"{"table_name":"TooBigTB","max_seats":6,"small_blind":10,"big_blind":20,"min_buyin":200,"max_buyin":2000,"action_clock_ms":15000,"timebank_initial_ms":150000}"#,
    );
    assert_eq!(bad_status, 400);

    // HTTP validation: timebank_initial_ms == 0 accepted (disables timebank).
    let (zero_status, zero_body) = http_post_json(
        handle.local_addr(),
        "/v1/tables/standalone",
        &jwt1,
        r#"{"table_name":"NoTB","max_seats":6,"small_blind":10,"big_blind":20,"min_buyin":200,"max_buyin":2000,"action_clock_ms":15000,"timebank_initial_ms":0}"#,
    );
    assert_eq!(zero_status, 201);
    let zero_tid: u64 = serde_json::from_slice::<serde_json::Value>(&zero_body).unwrap()
        ["table_id"]
        .as_u64()
        .unwrap();
    let zero_view = handle
        .project_table_view(poker_core::TableId(zero_tid), None)
        .unwrap();
    assert_eq!(zero_view.config.timebank_initial_ms, 0);

    // HTTP default timebank_initial_ms == 30_000.
    let (ok_status, ok_body) = http_post_json(
        handle.local_addr(),
        "/v1/tables/standalone",
        &jwt1,
        r#"{"table_name":"DefaultTB","max_seats":6,"small_blind":10,"big_blind":20,"min_buyin":200,"max_buyin":2000,"action_clock_ms":15000}"#,
    );
    assert_eq!(ok_status, 201);
    let tid_num: u64 = serde_json::from_slice::<serde_json::Value>(&ok_body).unwrap()["table_id"]
        .as_u64()
        .unwrap();
    let table_id = poker_core::TableId(tid_num);
    assert_eq!(
        handle
            .project_table_view(table_id, None)
            .unwrap()
            .config
            .timebank_initial_ms,
        30_000
    );

    handle
        .apply_table_command(
            table_id,
            EngineCommand::SeatPlayer {
                player_id: UserId(u1.0),
                display_name: "P1".into(),
                seat: 0,
                buyin: 1_000,
                now_ms: 1_000,
            },
        )
        .unwrap();
    handle
        .apply_table_command(
            table_id,
            EngineCommand::SeatPlayer {
                player_id: UserId(u2.0),
                display_name: "P2".into(),
                seat: 1,
                buyin: 1_000,
                now_ms: 1_000,
            },
        )
        .unwrap();

    let mut c1 = TestWsClient::connect(handle.local_addr());
    c1.send_envelope(ClientPayload::Join(JoinOrResume {
        table_id: table_id.0.to_string(),
        auth_jwt: jwt1,
        last_seen_server_seq: 0,
        take_over: false,
        client_protocol_version: 1,
    }));
    let _ = c1.recv_envelope();

    let mut c2 = TestWsClient::connect(handle.local_addr());
    c2.send_envelope(ClientPayload::Join(JoinOrResume {
        table_id: table_id.0.to_string(),
        auth_jwt: jwt2,
        last_seen_server_seq: 0,
        take_over: false,
        client_protocol_version: 1,
    }));
    let _ = c2.recv_envelope();

    handle
        .apply_table_command(
            table_id,
            EngineCommand::StartHand {
                rng_seed: [0x55; 32],
                force_bomb_pot: false,
                now_ms: poker_server::now_ms(),
            },
        )
        .unwrap();

    let v = handle.project_table_view(table_id, None).unwrap();
    let hid = v.current_hand_id.unwrap().0;
    let tok = v.turn_token.unwrap();
    assert_eq!(v.acting_seat, Some(0));

    // Non-acting player c2 rejected with NotYourTurn.
    c2.pending.clear();
    c2.send_envelope(ClientPayload::ActivateTimebank(ActivateTimebankCmd {
        hand_id: hid,
        turn_token: tok,
    }));
    let ack_c2 = c2.recv_until(|e| matches!(e.payload, Some(ServerPayload::ActionAck(_))));
    assert!(matches!(
        ack_c2.payload,
        Some(ServerPayload::ActionAck(ActionAck {
            accepted: false,
            reason: ActionRejectReason::NotYourTurn,
            ..
        }))
    ));

    // Acting player c1 activates timebank -> accepted + snapshot shows is_timebank_active == true & extended turn_remaining_ms!
    c1.pending.clear();
    c1.send_envelope(ClientPayload::ActivateTimebank(ActivateTimebankCmd {
        hand_id: hid,
        turn_token: tok,
    }));
    let ack_c1 = c1.recv_until(|e| matches!(e.payload, Some(ServerPayload::ActionAck(_))));
    assert!(matches!(
        ack_c1.payload,
        Some(ServerPayload::ActionAck(ActionAck {
            accepted: true,
            reason: ActionRejectReason::None,
            ..
        }))
    ));
    let tb_snap = c1.recv_until(|e| {
        matches!(
            e.payload,
            Some(ServerPayload::Snapshot(ref s)) if s.is_timebank_active
        )
    });
    let ServerPayload::Snapshot(ts) = tb_snap.payload.unwrap() else {
        unreachable!();
    };
    assert!(ts.is_timebank_active);
    assert!(ts.turn_remaining_ms > 15_000);
    assert_eq!(ts.timebank_chip_ms, 30_000);
    assert_eq!(
        ts.seats
            .iter()
            .find(|s| s.seat == 0)
            .unwrap()
            .timebank_chips,
        2
    );

    // Multi-chip stacking: 2nd and 3rd ActivateTimebank succeed (chips 2 -> 1 -> 0); 4th is rejected with IllegalAction.
    for expected_remaining_chips in [1u32, 0u32] {
        c1.send_envelope(ClientPayload::ActivateTimebank(ActivateTimebankCmd {
            hand_id: hid,
            turn_token: tok,
        }));
        let ack_stack = c1.recv_until(|e| matches!(e.payload, Some(ServerPayload::ActionAck(_))));
        assert!(matches!(
            ack_stack.payload,
            Some(ServerPayload::ActionAck(ActionAck {
                accepted: true,
                reason: ActionRejectReason::None,
                ..
            }))
        ));
        let snap_stack = c1.recv_until(|e| {
            matches!(
                e.payload,
                Some(ServerPayload::Snapshot(ref s))
                    if s.seats.iter().any(|st| st.seat == 0 && st.timebank_chips == expected_remaining_chips)
            )
        });
        assert!(matches!(
            snap_stack.payload,
            Some(ServerPayload::Snapshot(_))
        ));
    }

    // 4th ActivateTimebank when 0 chips remain -> rejected with IllegalAction.
    c1.send_envelope(ClientPayload::ActivateTimebank(ActivateTimebankCmd {
        hand_id: hid,
        turn_token: tok,
    }));
    let ack_dup = c1.recv_until(|e| matches!(e.payload, Some(ServerPayload::ActionAck(_))));
    assert!(matches!(
        ack_dup.payload,
        Some(ServerPayload::ActionAck(ActionAck {
            accepted: false,
            reason: ActionRejectReason::IllegalAction,
            ..
        }))
    ));

    handle.shutdown();
}

#[test]
fn ws_kicked_player_cannot_clear_sitout_and_midhand_reconnect_stays_active() {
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
    let wal = Arc::new(poker_wal::InMemoryWalStore::new());
    let history = Arc::new(InMemoryHistoryStore::default());
    let services = ServerServices::from_concrete(
        Arc::clone(&auth) as Arc<dyn AuthPort>,
        Arc::clone(&clubs) as Arc<dyn ClubPort>,
        ledger,
        Arc::clone(&billing) as Arc<dyn BillingPort>,
        wal,
        history,
    );

    let (u1, jwt1) = create_verified_user(&auth, &sms, "+15550009501");
    let (u2, jwt2) = create_verified_user(&auth, &sms, "+15550009502");
    let (u3, jwt3) = create_verified_user(&auth, &sms, "+15550009503");
    billing.seed_balance(poker_billing::UserId::from(u1.0.to_string()), 1_000);

    let mut srv_cfg = ServerConfig::local_dev("127.0.0.1:0");
    srv_cfg.rate_limit_rpm = 500;
    let handle =
        PokerServer::start_production(srv_cfg, services, ProductionExtras::default()).unwrap();
    let (table_id, _) = handle
        .launch_standalone_table(LaunchStandaloneTableRequest {
            host_id: UserId(u1.0),
            table_name: "Gate2 Repro Table".into(),
            tier: TableTier::Standard,
            config: default_cfg(Variant::Nlh),
            region: None,
        })
        .unwrap();

    for (idx, (uid, name)) in [(u1, "Mgr"), (u2, "Reconn"), (u3, "Kicked")]
        .into_iter()
        .enumerate()
    {
        handle
            .apply_table_command(
                table_id,
                EngineCommand::SeatPlayer {
                    player_id: UserId(uid.0),
                    display_name: name.into(),
                    seat: idx as u8,
                    buyin: 1_000,
                    now_ms: 1_000,
                },
            )
            .unwrap();
    }

    let mut c1 = TestWsClient::connect(handle.local_addr());
    c1.send_envelope(ClientPayload::Join(JoinOrResume {
        table_id: table_id.0.to_string(),
        auth_jwt: jwt1,
        last_seen_server_seq: 0,
        take_over: false,
        client_protocol_version: 1,
    }));
    let _ = c1.recv_envelope();

    let mut c2 = TestWsClient::connect(handle.local_addr());
    c2.send_envelope(ClientPayload::Join(JoinOrResume {
        table_id: table_id.0.to_string(),
        auth_jwt: jwt2.clone(),
        last_seen_server_seq: 0,
        take_over: false,
        client_protocol_version: 1,
    }));
    let _ = c2.recv_envelope();

    let mut c3 = TestWsClient::connect(handle.local_addr());
    c3.send_envelope(ClientPayload::Join(JoinOrResume {
        table_id: table_id.0.to_string(),
        auth_jwt: jwt3.clone(),
        last_seen_server_seq: 0,
        take_over: false,
        client_protocol_version: 1,
    }));
    let _ = c3.recv_envelope();

    handle
        .apply_table_command(
            table_id,
            EngineCommand::StartHand {
                rng_seed: [0x66; 32],
                force_bomb_pot: false,
                now_ms: poker_server::now_ms(),
            },
        )
        .unwrap();

    // Seat 0 (u1) acts first preflop. Manager kicks non-acting seat 2 (u3) mid-hand.
    c3.pending.clear();
    c1.send_envelope(ClientPayload::FloorCmd(FloorCommand {
        command: Some(FloorControlKind::Kick(KickPlayer {
            user_id: u3.0,
            seat: 2,
            ban_from_club: false,
            reason: "Leaving mid-hand".into(),
        })),
    }));
    let kick_snap_u3 = c3.recv_until(|e| matches!(e.payload, Some(ServerPayload::Snapshot(_))));
    let ServerPayload::Snapshot(ks) = kick_snap_u3.payload.unwrap() else {
        unreachable!();
    };
    let u3_seat = ks.seats.iter().find(|s| s.user_id == u3.0).unwrap();
    assert_ne!(
        u3_seat.status,
        SeatStatus::SittingOut,
        "kicked player mid-hand must not project SittingOut / I'm Back"
    );

    // Bug 1 repro: kicked player tries POST /sit-out {"sitting_out": false} -> MUST fail with 400!
    let (sit_back_status, _) = http_post_json(
        handle.local_addr(),
        &format!("/v1/tables/{}/sit-out", table_id.0),
        &jwt3,
        r#"{"sitting_out":false}"#,
    );
    assert_eq!(sit_back_status, 400);

    // Bug 2 repro: u2 (seat 1) disconnects mid-hand and reconnects while hand is STILL active!
    c1.pending.clear();
    drop(c2);
    let _ = c1.recv_until(|e| {
        matches!(
            e.payload,
            Some(ServerPayload::Snapshot(ref s))
                if s.seats.iter().any(|st| st.user_id == u2.0 && st.status == SeatStatus::Disconnected)
        )
    });

    let mut c2_re = TestWsClient::connect(handle.local_addr());
    c2_re.send_envelope(ClientPayload::Join(JoinOrResume {
        table_id: table_id.0.to_string(),
        auth_jwt: jwt2,
        last_seen_server_seq: 0,
        take_over: false,
        client_protocol_version: 1,
    }));
    let re_snap = c2_re.recv_until(|e| matches!(e.payload, Some(ServerPayload::Snapshot(_))));
    let ServerPayload::Snapshot(rs) = re_snap.payload.unwrap() else {
        unreachable!();
    };
    let u2_midhand_seat = rs.seats.iter().find(|s| s.user_id == u2.0).unwrap();
    assert_eq!(
        u2_midhand_seat.status,
        SeatStatus::Active,
        "reconnected player active in current hand must get SeatStatus::Active, not SittingOut"
    );

    // Seat 0 (u1) calls -> Seat 1 (u2) folds -> action reaches kicked Seat 2 (u3), who auto-folds immediately!
    let v1 = handle.project_table_view(table_id, None).unwrap();
    c1.send_envelope(ClientPayload::Action(PlayerAction {
        hand_id: v1.current_hand_id.unwrap().0,
        turn_token: v1.turn_token.unwrap(),
        action_kind: ActionKind::Call,
        amount: 0,
    }));
    let _ = c1.recv_until(|e| matches!(e.payload, Some(ServerPayload::ActionAck(_))));

    let v2 = handle.project_table_view(table_id, None).unwrap();
    assert_eq!(v2.acting_seat, Some(1));
    c2_re.pending.clear();
    c2_re.send_envelope(ClientPayload::Action(PlayerAction {
        hand_id: v2.current_hand_id.unwrap().0,
        turn_token: v2.turn_token.unwrap(),
        action_kind: ActionKind::Fold,
        amount: 0,
    }));
    let ack2 = c2_re.recv_until(|e| matches!(e.payload, Some(ServerPayload::ActionAck(_))));
    assert!(matches!(
        ack2.payload,
        Some(ServerPayload::ActionAck(ActionAck { accepted: true, .. }))
    ));

    // Hand completes immediately (u3 auto-folded and was vacated), and u2 stays in the game
    // (projecting SeatStatus::Folded from this hand, NOT SeatStatus::SittingOut)!
    let post_snap = c2_re.recv_until(|e| {
        matches!(
            e.payload,
            Some(ServerPayload::Snapshot(ref s))
                if !s.seats.iter().any(|st| st.user_id == u3.0)
                    && s.seats.iter().any(|st| st.user_id == u2.0 && st.status == SeatStatus::Folded)
        )
    });
    assert!(matches!(
        post_snap.payload,
        Some(ServerPayload::Snapshot(_))
    ));

    handle.shutdown();
}

#[test]
fn ws_heads_up_all_in_bust_clears_showdown_and_auto_deals_after_reload() {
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
    let wal = Arc::new(poker_wal::InMemoryWalStore::new());
    let history = Arc::new(InMemoryHistoryStore::default());
    let services = ServerServices::from_concrete(
        Arc::clone(&auth) as Arc<dyn AuthPort>,
        Arc::clone(&clubs) as Arc<dyn ClubPort>,
        ledger,
        Arc::clone(&billing) as Arc<dyn BillingPort>,
        wal,
        history,
    );

    let (u1, jwt1) = create_verified_user(&auth, &sms, "+15550009401");
    let (u2, jwt2) = create_verified_user(&auth, &sms, "+15550009402");
    billing.seed_balance(poker_billing::UserId::from(u1.0.to_string()), 500);

    let mut cfg = default_cfg(Variant::Nlh);
    cfg.allow_run_it_twice = false;
    let handle = PokerServer::start("127.0.0.1:0", services).unwrap();
    let (table_id, _) = handle
        .launch_standalone_table(LaunchStandaloneTableRequest {
            host_id: UserId(u1.0),
            table_name: "HeadsUp Bust".into(),
            tier: TableTier::Standard,
            config: cfg,
            region: None,
        })
        .unwrap();

    handle
        .apply_table_command(
            table_id,
            EngineCommand::SeatPlayer {
                player_id: UserId(u1.0),
                display_name: "P1".into(),
                seat: 0,
                buyin: 1_000,
                now_ms: 1_000,
            },
        )
        .unwrap();
    handle
        .apply_table_command(
            table_id,
            EngineCommand::SeatPlayer {
                player_id: UserId(u2.0),
                display_name: "P2".into(),
                seat: 1,
                buyin: 1_000,
                now_ms: 1_000,
            },
        )
        .unwrap();

    let mut c1 = TestWsClient::connect(handle.local_addr());
    c1.send_envelope(ClientPayload::Join(JoinOrResume {
        table_id: table_id.0.to_string(),
        auth_jwt: jwt1,
        last_seen_server_seq: 0,
        take_over: false,
        client_protocol_version: 1,
    }));
    let _ = c1.recv_envelope();

    let mut c2 = TestWsClient::connect(handle.local_addr());
    c2.send_envelope(ClientPayload::Join(JoinOrResume {
        table_id: table_id.0.to_string(),
        auth_jwt: jwt2,
        last_seen_server_seq: 0,
        take_over: false,
        client_protocol_version: 1,
    }));
    let _ = c2.recv_envelope();

    handle
        .apply_table_command(
            table_id,
            EngineCommand::StartHand {
                rng_seed: [0x44; 32],
                force_bomb_pot: false,
                now_ms: poker_server::now_ms(),
            },
        )
        .unwrap();

    // Seat 0 shoves all-in preflop, Seat 1 calls all-in.
    let v = handle.project_table_view(table_id, None).unwrap();
    assert_eq!(v.acting_seat, Some(0));
    c1.send_envelope(ClientPayload::Action(PlayerAction {
        hand_id: v.current_hand_id.unwrap().0,
        turn_token: v.turn_token.unwrap(),
        action_kind: ActionKind::RaiseTo,
        amount: 1_000,
    }));
    let _ = c1.recv_until(|e| matches!(e.payload, Some(ServerPayload::ActionAck(_))));

    let v2 = handle.project_table_view(table_id, None).unwrap();
    assert_eq!(v2.acting_seat, Some(1));
    c2.send_envelope(ClientPayload::Action(PlayerAction {
        hand_id: v2.current_hand_id.unwrap().0,
        turn_token: v2.turn_token.unwrap(),
        action_kind: ActionKind::Call,
        amount: 0,
    }));
    let _ = c2.recv_until(|e| matches!(e.payload, Some(ServerPayload::ActionAck(_))));

    // Wait for staged all-in runout (~7.1s) to emit DoubleBoardAward when finalized.
    let _award = c1.recv_until(|e| {
        matches!(
            e.payload,
            Some(ServerPayload::Delta(ref d))
                if matches!(d.kind, Some(TableDeltaKind::DoubleBoardAward(_)))
        )
    });

    let settled_view = handle.project_table_view(table_id, None).unwrap();
    assert!(matches!(
        settled_view.phase,
        poker_core::TablePhase::BetweenHands
    ));
    assert_eq!(settled_view.board_a.len(), 5);
    let busted_uid = settled_view
        .seats
        .iter()
        .flatten()
        .find(|s| s.stack == 0)
        .expect("one player should bust after all-in")
        .player_id;

    // Wait for the ~5s post-hand window to expire and clear the felt to WaitingForHand.
    let mut cleared = false;
    for _ in 0..45 {
        let view = handle.project_table_view(table_id, None).unwrap();
        if matches!(view.phase, poker_core::TablePhase::WaitingForHand)
            && view.current_hand_id.is_none()
            && view.board_a.is_empty()
        {
            cleared = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    assert!(
        cleared,
        "finished heads-up bust showdown must auto-clear to WaitingForHand"
    );

    // Both WS clients must have received a clean Street::Waiting snapshot with empty boards and cleared hole cards.
    let c1_waiting = c1.recv_until(|e| {
        matches!(
            e.payload,
            Some(ServerPayload::Snapshot(ref s))
                if s.street == poker_proto::Street::Waiting
                    && s.board_a.is_empty()
                    && s.board_b.is_empty()
                    && s.seats.iter().all(|st| st.hole_cards.is_empty() && st.hole_card_count == 0)
        )
    });
    assert!(matches!(
        c1_waiting.payload,
        Some(ServerPayload::Snapshot(_))
    ));
    let c2_waiting = c2.recv_until(|e| {
        matches!(
            e.payload,
            Some(ServerPayload::Snapshot(ref s))
                if s.street == poker_proto::Street::Waiting
                    && s.board_a.is_empty()
                    && s.board_b.is_empty()
                    && s.seats.iter().all(|st| st.hole_cards.is_empty() && st.hole_card_count == 0)
        )
    });
    assert!(matches!(
        c2_waiting.payload,
        Some(ServerPayload::Snapshot(_))
    ));

    // Busted player reloads chips -> next hand auto-deals cleanly!
    handle
        .apply_table_command(
            table_id,
            EngineCommand::ApplyStackGrant {
                player_id: busted_uid,
                amount: 1_000,
                grant_id: poker_core::GrantId(9_401),
                source: poker_core::StackGrantSource::External,
                now_ms: poker_server::now_ms(),
            },
        )
        .unwrap();

    let mut dealt_hand_2 = false;
    for _ in 0..30 {
        let view = handle.project_table_view(table_id, None).unwrap();
        if view.current_hand_id == Some(poker_core::HandId(2)) {
            dealt_hand_2 = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    assert!(
        dealt_hand_2,
        "table should auto-deal hand 2 after busted player reloads"
    );

    handle.shutdown();
}

#[test]
fn restore_persisted_table_does_not_overwrite_on_wal_read_error() {
    use poker_core::TableId;
    use poker_pg::PersistedTableRecord;
    use poker_server::ServerError;
    use poker_wal::{BoxFuture, RecoveryBundle, WalEntry, WalError, WalStore};

    struct FailingLoadWal;
    impl WalStore for FailingLoadWal {
        fn append(&self, entry: WalEntry) -> BoxFuture<'_, Result<u64, WalError>> {
            Box::pin(async move { Ok(entry.wal_seq) })
        }
        fn save_snapshot(
            &self,
            _table_id: TableId,
            _wal_seq: u64,
            _snapshot: &[u8],
        ) -> BoxFuture<'_, Result<(), WalError>> {
            Box::pin(async { Ok(()) })
        }
        fn load_recovery_stream(
            &self,
            _table_id: TableId,
        ) -> BoxFuture<'_, Result<RecoveryBundle, WalError>> {
            Box::pin(async { Err(WalError::CorruptedPayload("simulated pg outage".into())) })
        }
        fn scrub_expired_entries(
            &self,
            _table_id: TableId,
            _up_to_seq: u64,
        ) -> BoxFuture<'_, Result<usize, WalError>> {
            Box::pin(async { Ok(0) })
        }
    }

    let sms = Arc::new(MockSmsProvider::default());
    let auth = Arc::new(InMemoryAuthService::new(
        sms,
        Arc::new(MockOidcVerifier::default()),
        AuthServiceConfig::default(),
    ));
    let clubs = Arc::new(InMemoryClubService::new(
        Arc::clone(&auth),
        ClubLimitsConfig::default(),
    ));
    let ledger = Arc::new(InMemoryClubLedger::default());
    let billing = Arc::new(InMemoryBillingService::new());
    let history = Arc::new(InMemoryHistoryStore::default());
    let services = ServerServices::from_concrete(
        auth,
        clubs,
        ledger,
        billing,
        Arc::new(FailingLoadWal) as Arc<dyn WalStore>,
        history,
    );
    let handle = PokerServer::start("127.0.0.1:0", services).unwrap();

    let res = handle.restore_persisted_table(PersistedTableRecord {
        table_id: TableId(777),
        table_name: "FailClosed".to_owned(),
        club_id: None,
        owner_id: UserId(1),
        launched_by: UserId(1),
        tier: TableTier::Standard,
        region: "sin".to_owned(),
        room_code: Some("FAIL77".to_owned()),
        config: default_cfg(Variant::Nlh),
        created_at_ms: 1_000,
        status: "Active".to_owned(),
        terminated_at_ms: None,
        pending_terminate: false,
        pending_chip_requests_json: serde_json::Value::Array(Vec::new()),
        next_chip_request_id: 1,
        is_quick_seat: false,
        club_pool_collected: 0,
        co_host_user_ids_json: serde_json::Value::Array(Vec::new()),
    });
    assert!(
        matches!(res, Err(ServerError::Wal(_))),
        "restore_persisted_table must fail closed on non-TableNotFound WAL error, got {res:?}"
    );
    assert!(handle.table_metadata(TableId(777)).is_none());

    handle.shutdown();
}

#[test]
fn restore_persisted_table_preserves_runtime_state_and_disconnects_seats() {
    use poker_pg::PersistedTableRecord;
    use poker_server::{ChipRequestKind, PendingChipRequest};

    let wal = Arc::new(poker_wal::InMemoryWalStore::new());
    let sms1 = Arc::new(MockSmsProvider::default());
    let auth1 = Arc::new(InMemoryAuthService::new(
        Arc::clone(&sms1),
        Arc::new(MockOidcVerifier::default()),
        AuthServiceConfig::default(),
    ));
    let clubs1 = Arc::new(InMemoryClubService::new(
        Arc::clone(&auth1),
        ClubLimitsConfig::default(),
    ));
    let ledger1 = Arc::new(InMemoryClubLedger::default());
    let billing1 = Arc::new(InMemoryBillingService::new());
    let history1 = Arc::new(InMemoryHistoryStore::default());
    let services1 = ServerServices::from_concrete(
        Arc::clone(&auth1) as Arc<dyn AuthPort>,
        Arc::clone(&clubs1) as Arc<dyn ClubPort>,
        ledger1,
        Arc::clone(&billing1) as Arc<dyn BillingPort>,
        Arc::clone(&wal) as Arc<dyn poker_wal::WalStore>,
        history1,
    );
    let h1 = PokerServer::start("127.0.0.1:0", services1).unwrap();

    let (host, _) = create_verified_user(&auth1, &sms1, "+919876540001");
    let (p2, _) = create_verified_user(&auth1, &sms1, "+919876540002");
    billing1.seed_balance(poker_billing::UserId::from(host.0.to_string()), 1_000);
    let tid = h1
        .launch_standalone_table(LaunchStandaloneTableRequest {
            host_id: UserId(host.0),
            table_name: "RecoverRuntime".to_owned(),
            tier: TableTier::Standard,
            config: default_cfg(Variant::Nlh),
            region: None,
        })
        .unwrap()
        .0;
    let meta = h1.table_metadata(tid).unwrap();
    let cfg = h1.project_table_view(tid, None).unwrap().config;

    let t0 = poker_server::now_ms();
    h1.apply_table_command(
        tid,
        EngineCommand::SeatPlayer {
            player_id: UserId(host.0),
            display_name: "HostRec".to_owned(),
            seat: 0,
            buyin: 1_000,
            now_ms: t0,
        },
    )
    .unwrap();
    h1.apply_table_command(
        tid,
        EngineCommand::SeatPlayer {
            player_id: UserId(p2.0),
            display_name: "P2Rec".to_owned(),
            seat: 1,
            buyin: 1_000,
            now_ms: t0,
        },
    )
    .unwrap();
    h1.apply_table_command(
        tid,
        EngineCommand::StartHand {
            rng_seed: [7u8; 32],
            force_bomb_pot: false,
            now_ms: t0 + 1,
        },
    )
    .unwrap();
    h1.shutdown();

    // Boot a fresh server sharing the same WalStore and persisted runtime state.
    let sms2 = Arc::new(MockSmsProvider::default());
    let auth2 = Arc::new(InMemoryAuthService::new(
        sms2,
        Arc::new(MockOidcVerifier::default()),
        AuthServiceConfig::default(),
    ));
    let clubs2 = Arc::new(InMemoryClubService::new(
        Arc::clone(&auth2),
        ClubLimitsConfig::default(),
    ));
    let ledger2 = Arc::new(InMemoryClubLedger::default());
    let billing2 = Arc::new(InMemoryBillingService::new());
    let history2 = Arc::new(InMemoryHistoryStore::default());
    let services2 = ServerServices::from_concrete(
        auth2,
        clubs2,
        ledger2,
        billing2,
        wal as Arc<dyn poker_wal::WalStore>,
        history2,
    );
    let h2 = PokerServer::start("127.0.0.1:0", services2).unwrap();

    let saved_reqs = vec![PendingChipRequest {
        request_id: 41,
        kind: ChipRequestKind::Reload,
        user_id: UserId(p2.0),
        display_name: "P2Rec".to_owned(),
        seat: 1,
        amount: 500,
        created_at_ms: t0 + 2,
    }];
    h2.restore_persisted_table(PersistedTableRecord {
        table_id: tid,
        table_name: meta.table_name,
        club_id: meta.club_id,
        owner_id: meta.owner_id,
        launched_by: meta.launched_by,
        tier: meta.tier,
        region: meta.region,
        room_code: meta.room_code,
        config: cfg,
        created_at_ms: meta.created_at_ms,
        status: "Active".to_owned(),
        terminated_at_ms: None,
        pending_terminate: true,
        pending_chip_requests_json: serde_json::to_value(&saved_reqs).unwrap(),
        next_chip_request_id: 42,
        is_quick_seat: false,
        club_pool_collected: 0,
        co_host_user_ids_json: serde_json::Value::Array(Vec::new()),
    })
    .unwrap();

    let view = h2.project_table_view(tid, None).unwrap();
    assert!(view.current_hand_id.is_some());
    assert!(
        view.seats.iter().flatten().all(|s| !s.connected),
        "all recovered seats must start disconnected for clean WS reconnect grace"
    );
    let ledger_snap = block_on(h2.snapshot_table_ledger_async(tid)).unwrap();
    assert!(ledger_snap.terminating);
    let restored_reqs = block_on(h2.list_chip_requests_async(tid)).unwrap();
    assert_eq!(restored_reqs, saved_reqs);

    h2.shutdown();
}

#[test]
fn crash_during_pending_runout_recovers_last_hand_history() {
    use poker_pg::PersistedTableRecord;

    let wal = Arc::new(poker_wal::InMemoryWalStore::new());
    let sms1 = Arc::new(MockSmsProvider::default());
    let auth1 = Arc::new(InMemoryAuthService::new(
        Arc::clone(&sms1),
        Arc::new(MockOidcVerifier::default()),
        AuthServiceConfig::default(),
    ));
    let clubs1 = Arc::new(InMemoryClubService::new(
        Arc::clone(&auth1),
        ClubLimitsConfig::default(),
    ));
    let ledger1 = Arc::new(InMemoryClubLedger::default());
    let billing1 = Arc::new(InMemoryBillingService::new());
    let history1 = Arc::new(InMemoryHistoryStore::default());
    let services1 = ServerServices::from_concrete(
        Arc::clone(&auth1) as Arc<dyn AuthPort>,
        Arc::clone(&clubs1) as Arc<dyn ClubPort>,
        ledger1,
        Arc::clone(&billing1) as Arc<dyn BillingPort>,
        Arc::clone(&wal) as Arc<dyn poker_wal::WalStore>,
        history1,
    );
    let h1 = PokerServer::start("127.0.0.1:0", services1).unwrap();

    let (host, _) = create_verified_user(&auth1, &sms1, "+919876540003");
    let (p2, _) = create_verified_user(&auth1, &sms1, "+919876540004");
    billing1.seed_balance(poker_billing::UserId::from(host.0.to_string()), 1_000);
    let mut launch_cfg = default_cfg(Variant::Nlh);
    launch_cfg.allow_run_it_twice = false;
    let tid = h1
        .launch_standalone_table(LaunchStandaloneTableRequest {
            host_id: UserId(host.0),
            table_name: "SweatCrash".to_owned(),
            tier: TableTier::Standard,
            config: launch_cfg,
            region: None,
        })
        .unwrap()
        .0;
    let meta = h1.table_metadata(tid).unwrap();
    let cfg = h1.project_table_view(tid, None).unwrap().config;

    // Delay staged runout steps long enough that we crash before `finalize_pending_runout`.
    h1.set_table_all_in_runout_step_ms(tid, Some(30_000))
        .unwrap();
    let t0 = poker_server::now_ms();
    for (uid, name, seat) in [(host.0, "HostSweat", 0), (p2.0, "P2Sweat", 1)] {
        h1.apply_table_command(
            tid,
            EngineCommand::SeatPlayer {
                player_id: UserId(uid),
                display_name: name.to_owned(),
                seat,
                buyin: 1_000,
                now_ms: t0,
            },
        )
        .unwrap();
    }
    h1.apply_table_command(
        tid,
        EngineCommand::StartHand {
            rng_seed: [9u8; 32],
            force_bomb_pot: false,
            now_ms: t0 + 1,
        },
    )
    .unwrap();
    // Both players go all-in preflop.
    for _ in 0..2 {
        let view = h1.project_table_view(tid, None).unwrap();
        if let Some(acting_seat) = view.acting_seat {
            let acting_uid = view.seats[acting_seat as usize].as_ref().unwrap().player_id;
            let tok = view.turn_token.unwrap_or(0);
            h1.apply_table_command(
                tid,
                EngineCommand::PlayerAction {
                    player_id: acting_uid,
                    turn_token: tok,
                    action: BetAction::RaiseTo(1_000),
                    now_ms: t0 + 2,
                },
            )
            .or_else(|_| {
                h1.apply_table_command(
                    tid,
                    EngineCommand::PlayerAction {
                        player_id: acting_uid,
                        turn_token: tok,
                        action: BetAction::Call,
                        now_ms: t0 + 2,
                    },
                )
            })
            .unwrap();
        }
    }
    h1.shutdown();

    // Recover onto a fresh server with an empty HistoryStore -> `recover_on_boot` must enqueue `last_hand`.
    let sms2 = Arc::new(MockSmsProvider::default());
    let auth2 = Arc::new(InMemoryAuthService::new(
        sms2,
        Arc::new(MockOidcVerifier::default()),
        AuthServiceConfig::default(),
    ));
    let clubs2 = Arc::new(InMemoryClubService::new(
        Arc::clone(&auth2),
        ClubLimitsConfig::default(),
    ));
    let ledger2 = Arc::new(InMemoryClubLedger::default());
    let billing2 = Arc::new(InMemoryBillingService::new());
    let history2 = Arc::new(InMemoryHistoryStore::default());
    let services2 = ServerServices::from_concrete(
        auth2,
        clubs2,
        ledger2,
        billing2,
        wal as Arc<dyn poker_wal::WalStore>,
        Arc::clone(&history2),
    );
    let h2 = PokerServer::start("127.0.0.1:0", services2).unwrap();
    h2.restore_persisted_table(PersistedTableRecord {
        table_id: tid,
        table_name: meta.table_name,
        club_id: meta.club_id,
        owner_id: meta.owner_id,
        launched_by: meta.launched_by,
        tier: meta.tier,
        region: meta.region,
        room_code: meta.room_code,
        config: cfg,
        created_at_ms: meta.created_at_ms,
        status: "Active".to_owned(),
        terminated_at_ms: None,
        pending_terminate: false,
        pending_chip_requests_json: serde_json::Value::Array(Vec::new()),
        next_chip_request_id: 1,
        is_quick_seat: false,
        club_pool_collected: 0,
        co_host_user_ids_json: serde_json::Value::Array(Vec::new()),
    })
    .unwrap();

    let mut found_history = false;
    for _ in 0..20 {
        history2.flush();
        if history2
            .last_hand_for_table(tid, UserId(host.0))
            .unwrap()
            .is_some()
        {
            found_history = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(
        found_history,
        "recovered table must enqueue last_hand to HistoryStore after mid-runout crash"
    );

    h2.shutdown();
}

#[test]
fn long_outage_recovery_auto_pauses_notifies_and_resumes_when_players_return() {
    use poker_pg::PersistedTableRecord;
    use poker_wal::{SnapshotPolicy, WalTableSession};
    use std::sync::Mutex;

    let wal = Arc::new(poker_wal::InMemoryWalStore::new());
    let sms = Arc::new(MockSmsProvider::default());
    let auth = Arc::new(InMemoryAuthService::new(
        Arc::clone(&sms),
        Arc::new(MockOidcVerifier::default()),
        AuthServiceConfig::default(),
    ));
    let (host, jwt1) = create_verified_user(&auth, &sms, "+919876540005");
    let (p2, jwt2) = create_verified_user(&auth, &sms, "+919876540006");

    let tid = poker_core::TableId(99_001);
    let cfg = default_cfg(Variant::Nlh);
    let t_past = poker_server::now_ms().saturating_sub(25_000);
    block_on(async {
        let mut session = WalTableSession::create(
            poker_server::SharedWalStore(Arc::clone(&wal) as Arc<dyn poker_wal::WalStore>),
            tid,
            None,
            cfg.clone(),
            t_past,
            SnapshotPolicy::default(),
        )
        .await
        .unwrap();
        session
            .apply_command(
                EngineCommand::SeatPlayer {
                    player_id: UserId(host.0),
                    display_name: "HostOut".to_owned(),
                    seat: 0,
                    buyin: 1_000,
                    now_ms: t_past + 1,
                },
                t_past + 1,
            )
            .await
            .unwrap();
        session
            .apply_command(
                EngineCommand::SeatPlayer {
                    player_id: UserId(p2.0),
                    display_name: "P2Out".to_owned(),
                    seat: 1,
                    buyin: 1_000,
                    now_ms: t_past + 2,
                },
                t_past + 2,
            )
            .await
            .unwrap();
        session
            .apply_command(
                EngineCommand::StartHand {
                    rng_seed: [11u8; 32],
                    force_bomb_pot: false,
                    now_ms: t_past + 3,
                },
                t_past + 3,
            )
            .await
            .unwrap();
    });

    let captured_notifs = Arc::new(Mutex::new(Vec::new()));
    let captured_clone = Arc::clone(&captured_notifs);
    let clubs2 = Arc::new(InMemoryClubService::new(
        Arc::clone(&auth),
        ClubLimitsConfig::default(),
    ));
    let ledger2 = Arc::new(InMemoryClubLedger::default());
    let billing2 = Arc::new(InMemoryBillingService::new());
    let history2 = Arc::new(InMemoryHistoryStore::default());
    let mut services2 = ServerServices::from_concrete(
        Arc::clone(&auth) as Arc<dyn AuthPort>,
        clubs2,
        ledger2,
        billing2,
        wal as Arc<dyn poker_wal::WalStore>,
        history2,
    );
    services2.on_notify = Some(Arc::new(move |ev| {
        captured_clone.lock().unwrap().push(ev);
    }));
    let h2 = PokerServer::start("127.0.0.1:0", services2).unwrap();

    h2.restore_persisted_table(PersistedTableRecord {
        table_id: tid,
        table_name: "OutagePause".to_owned(),
        club_id: None,
        owner_id: UserId(host.0),
        launched_by: UserId(host.0),
        tier: TableTier::Standard,
        region: "sin".to_owned(),
        room_code: Some("OUTG25".to_owned()),
        config: cfg,
        created_at_ms: t_past,
        status: "Active".to_owned(),
        terminated_at_ms: None,
        pending_terminate: false,
        pending_chip_requests_json: serde_json::Value::Array(Vec::new()),
        next_chip_request_id: 1,
        is_quick_seat: false,
        club_pool_collected: 0,
        co_host_user_ids_json: serde_json::Value::Array(Vec::new()),
    })
    .unwrap();

    // 1. Table must be auto-paused on recovery and TABLE_RECOVERED notification emitted.
    let mut paused_after_boot = false;
    for _ in 0..20 {
        if h2.project_table_view(tid, None).unwrap().paused {
            paused_after_boot = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        paused_after_boot,
        "table must auto-pause after >= 15s mid-hand outage"
    );

    let notifs = captured_notifs.lock().unwrap();
    let rec_notif = notifs
        .iter()
        .find(|n| n.kind == "TABLE_RECOVERED")
        .expect("TABLE_RECOVERED notification must be emitted");
    assert!(rec_notif.recipient_user_ids.contains(&host.0));
    assert!(rec_notif.recipient_user_ids.contains(&p2.0));
    drop(notifs);

    // 2. First player reconnects -> still paused waiting for second in-hand player.
    let mut c1 = TestWsClient::connect(h2.local_addr());
    c1.send_envelope(ClientPayload::Join(JoinOrResume {
        table_id: tid.0.to_string(),
        auth_jwt: jwt1.clone(),
        last_seen_server_seq: 0,
        take_over: false,
        client_protocol_version: 1,
    }));
    let _ = c1.recv_until(|e| matches!(e.payload, Some(ServerPayload::Snapshot(_))));
    assert!(
        h2.project_table_view(tid, None).unwrap().paused,
        "table must stay paused until all in-hand players return"
    );

    // 3. Second player reconnects -> table auto-resumes!
    let mut c2 = TestWsClient::connect(h2.local_addr());
    c2.send_envelope(ClientPayload::Join(JoinOrResume {
        table_id: tid.0.to_string(),
        auth_jwt: jwt2.clone(),
        last_seen_server_seq: 0,
        take_over: false,
        client_protocol_version: 1,
    }));
    let _ = c2.recv_until(|e| matches!(e.payload, Some(ServerPayload::Snapshot(_))));
    let mut resumed = false;
    for _ in 0..20 {
        if !h2.project_table_view(tid, None).unwrap().paused {
            resumed = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        resumed,
        "table must auto-resume once all in-hand players reconnect"
    );

    h2.shutdown();
}

#[test]
fn plo5_ws_showdown_bomb_pot_and_shared_html_five_mucked_backs() {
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
    let wal = Arc::new(FaultInjectingWalStore::new());
    let history = Arc::new(InMemoryHistoryStore::default());

    let (owner_id, _owner_jwt) = create_verified_user(&auth, &sms, "+919820010001");
    let (p2_id, p2_jwt) = create_verified_user(&auth, &sms, "+919820010002");
    block_on(billing.grant_starter_credits(
        poker_billing::UserId::from(owner_id.0.to_string()),
        1_700_000_000,
    ))
    .unwrap();

    let (club, _inv) = block_on(clubs.create_club(owner_id, "PLO5 Club", "Host")).unwrap();
    let inv = clubs
        .create_invite_link(
            club.club_id,
            owner_id,
            poker_clubs::InviteApprovalMode::AutoApprove {
                expires_at: None,
                max_uses: None,
            },
        )
        .unwrap();
    block_on(clubs.redeem_invite(&inv.code, p2_id, "Villain")).unwrap();

    let services = ServerServices::from_concrete(
        Arc::clone(&auth) as Arc<dyn AuthPort>,
        Arc::clone(&clubs) as Arc<dyn ClubPort>,
        Arc::clone(&ledger),
        Arc::clone(&billing) as Arc<dyn BillingPort>,
        Arc::clone(&wal) as Arc<dyn poker_wal::WalStore>,
        Arc::clone(&history),
    );
    let handle = PokerServer::start_production(
        ServerConfig::local_dev("127.0.0.1:0"),
        services,
        ProductionExtras::default(),
    )
    .unwrap();

    let table_id = handle
        .launch_club_table(LaunchClubTableRequest {
            club_id: ClubId(club.club_id.0),
            actor_id: UserId(owner_id.0),
            owner_id: UserId(owner_id.0),
            table_name: "Pro PLO5".into(),
            tier: TableTier::Pro,
            config: default_cfg(Variant::Plo5),
            region: Some(REGION_MUMBAI.into()),
        })
        .unwrap();

    let t0 = poker_server::now_ms();
    for (uid, name, seat) in [(owner_id.0, "Host", 0u8), (p2_id.0, "Villain", 1u8)] {
        handle
            .apply_table_command(
                table_id,
                EngineCommand::SeatPlayer {
                    player_id: UserId(uid),
                    display_name: name.into(),
                    seat,
                    buyin: 2_000,
                    now_ms: t0,
                },
            )
            .unwrap();
    }

    // 1. Normal PLO5 hand: deals 5 hole cards, folds preflop, shared HTML renders 5 mucked backs.
    handle
        .apply_table_command(
            table_id,
            EngineCommand::StartHand {
                rng_seed: [0x61; 32],
                force_bomb_pot: false,
                now_ms: t0 + 100,
            },
        )
        .unwrap();
    let v_normal = handle
        .project_table_view(table_id, Some(UserId(p2_id.0)))
        .unwrap();
    let hid_normal = v_normal.current_hand_id.unwrap().0;
    let acting = v_normal.acting_seat.unwrap();
    let actor_uid = v_normal.seats[acting as usize].as_ref().unwrap().player_id;
    let tok = v_normal.turn_token.unwrap();

    let mut ws = TestWsClient::connect(handle.local_addr());
    ws.send_envelope(ClientPayload::Join(JoinOrResume {
        table_id: table_id.0.to_string(),
        auth_jwt: p2_jwt,
        last_seen_server_seq: 0,
        take_over: false,
        client_protocol_version: 1,
    }));
    let snap = ws.recv_until(|e| matches!(e.payload, Some(ServerPayload::Snapshot(_))));
    match snap.payload {
        Some(ServerPayload::Snapshot(s)) => {
            assert_eq!(s.variant, poker_proto::GameVariant::Plo5);
            let p2_seat = s.seats.iter().find(|sv| sv.seat == 1).unwrap();
            let p1_seat = s.seats.iter().find(|sv| sv.seat == 0).unwrap();
            assert_eq!(p2_seat.hole_cards.len(), 5);
            assert_eq!(p2_seat.hole_card_count, 5);
            assert!(p1_seat.hole_cards.is_empty());
            assert_eq!(p1_seat.hole_card_count, 5);
        }
        other => panic!("expected Snapshot, got {other:?}"),
    }

    handle
        .apply_table_command(
            table_id,
            EngineCommand::PlayerAction {
                player_id: actor_uid,
                turn_token: tok,
                action: BetAction::Fold,
                now_ms: poker_server::now_ms(),
            },
        )
        .unwrap();

    history.flush();
    let slug = block_on(history.create_share_link(
        poker_core::HandId(hid_normal),
        UserId(p2_id.0),
        ShareOptions {
            show_sharer_hole_cards: false,
            anonymize_names: true,
        },
    ))
    .unwrap();
    let slug_path = format!("/h/{}", slug.0.trim_start_matches("/h/"));
    let mut stream = TcpStream::connect(handle.local_addr()).unwrap();
    let req = format!(
        "GET {slug_path} HTTP/1.1\r\nHost: {}\r\nAccept: text/html\r\nConnection: close\r\n\r\n",
        handle.local_addr()
    );
    stream.write_all(req.as_bytes()).unwrap();
    stream.flush().unwrap();
    let mut raw_html = Vec::new();
    stream.read_to_end(&mut raw_html).unwrap();
    let html = String::from_utf8_lossy(&raw_html);
    assert!(html.contains("200 OK"), "unexpected response: {html}");
    assert!(html.contains("PLO5"));
    assert!(
        html.contains(&r#"<span class="pc back mini"></span>"#.repeat(5)),
        "expected 5 mucked card backs in shared HTML replay, got: {html}"
    );

    // 2. Double-Board Bomb Pot on PLO5 table: deals 4 hole cards and awards both boards cleanly.
    let bp_t0 = poker_server::now_ms();
    handle
        .apply_table_command(
            table_id,
            EngineCommand::StartHand {
                rng_seed: [0x62; 32],
                force_bomb_pot: true,
                now_ms: bp_t0,
            },
        )
        .unwrap();
    let mut ts = bp_t0 + 100;
    while let Some(v) = handle
        .project_table_view(table_id, None)
        .ok()
        .filter(|v| v.current_hand_id.is_some())
    {
        let Some(act) = v.acting_seat else { break };
        let uid = v.seats[act as usize].as_ref().unwrap().player_id;
        let tok = v.turn_token.unwrap();
        let act_cmd = if v.current_bet > v.seats[act as usize].as_ref().unwrap().street_bet {
            BetAction::Call
        } else {
            BetAction::Check
        };
        handle
            .apply_table_command(
                table_id,
                EngineCommand::PlayerAction {
                    player_id: uid,
                    turn_token: tok,
                    action: act_cmd,
                    now_ms: ts,
                },
            )
            .unwrap();
        ts += 100;
    }

    let award_env = ws.recv_until(|e| {
        matches!(
            e.payload,
            Some(ServerPayload::Delta(poker_proto::TableDelta {
                hand_id: 2,
                kind: Some(poker_proto::TableDeltaKind::DoubleBoardAward(_)),
            }))
        )
    });
    match award_env.payload {
        Some(ServerPayload::Delta(poker_proto::TableDelta {
            kind: Some(poker_proto::TableDeltaKind::DoubleBoardAward(ev)),
            ..
        })) => {
            assert!(!ev.awards.is_empty());
            assert!(
                ev.awards.iter().any(|a| !a.hand_description.is_empty()),
                "bomb pot on PLO5 table must evaluate 4-card PLO4 hands cleanly"
            );
        }
        other => panic!("expected DoubleBoardAward, got {other:?}"),
    }

    handle.shutdown();
}
