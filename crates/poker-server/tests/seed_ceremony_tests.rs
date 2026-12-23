//! Integration tests for multi-party commit-reveal hand seed ceremony,
//! timeout fallback, tamper exclusion, and hand replay verification JSON.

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
use poker_eval::hex_encode;
use poker_history::InMemoryHistoryStore;
use poker_ledger::InMemoryClubLedger;
use poker_proto::{
    ActionKind, ClientEnvelope, ClientPayload, JoinOrResume, PlayerAction, ProtoMessage,
    SeedCeremonyEvent, SeedCeremonyPhase, SeedCommitCmd, SeedRevealCmd, ServerEnvelope,
    ServerPayload,
};
use poker_server::fairness::sha256;
use poker_server::{
    block_on, compute_ws_accept_key, now_ms, read_ws_message, LaunchStandaloneTableRequest,
    PokerServer, ProductionExtras, ServerConfig, ServerHandle, ServerServices, WsMessage, WsOpcode,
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
            .set_read_timeout(Some(Duration::from_secs(6)))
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
        self.send_masked_frame(WsOpcode::Binary, &env.encode_to_vec());
    }

    fn recv_next_server_env(&mut self) -> ServerEnvelope {
        for _ in 0..80 {
            let msg: WsMessage = read_ws_message(&mut self.stream)
                .expect("read ws")
                .expect("unexpected EOF");
            match msg.opcode {
                WsOpcode::Ping => {
                    self.send_masked_frame(WsOpcode::Pong, &msg.payload);
                }
                WsOpcode::Binary => {
                    return ServerEnvelope::decode(&msg.payload).expect("decode ServerEnvelope");
                }
                _ => {}
            }
        }
        panic!("timed out waiting for binary frame");
    }

    fn recv_until(&mut self, pred: impl Fn(&ServerEnvelope) -> bool) -> ServerEnvelope {
        for _ in 0..120 {
            let env = self.recv_next_server_env();
            if pred(&env) {
                return env;
            }
        }
        panic!("timed out waiting for matching ServerEnvelope");
    }

    fn recv_seed_ceremony(&mut self, phase: SeedCeremonyPhase) -> SeedCeremonyEvent {
        let env = self.recv_until(|e| {
            matches!(
                &e.payload,
                Some(ServerPayload::SeedCeremony(ev)) if ev.phase == phase
            )
        });
        match env.payload {
            Some(ServerPayload::SeedCeremony(ev)) => ev,
            _ => unreachable!(),
        }
    }
}

fn http_get_json(addr: SocketAddr, path: &str, bearer: &str) -> serde_json::Value {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {bearer}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).unwrap();
    stream.flush().unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();
    let (_, body) = raw.split_once("\r\n\r\n").expect("HTTP response split");
    serde_json::from_str(body).expect("JSON response")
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

fn setup_two_player_table() -> (
    ServerHandle,
    SocketAddr,
    poker_core::TableId,
    (u64, String),
    (u64, String),
) {
    let sms = Arc::new(MockSmsProvider::default());
    let oidc = Arc::new(MockOidcVerifier::default());
    let auth = Arc::new(InMemoryAuthService::new(
        sms.clone(),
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

    let (u1, jwt1) = create_verified_user(&auth, &sms, "+15552000001", "Alice");
    let (u2, jwt2) = create_verified_user(&auth, &sms, "+15552000002", "Bob");
    block_on(
        billing.grant_starter_credits(poker_billing::UserId::from(u1.0.to_string()), 1_700_000_000),
    )
    .unwrap();

    let (table_id, _code) = handle
        .launch_standalone_table(LaunchStandaloneTableRequest {
            host_id: UserId(u1.0),
            table_name: "Seed Ceremony Test Table".into(),
            tier: TableTier::Standard,
            region: None,
            config: TableConfig {
                variant: Variant::Nlh,
                max_seats: 6,
                small_blind: 10,
                big_blind: 20,
                ante: 0,
                big_blind_ante: false,
                min_buyin: 100,
                max_buyin: 5_000,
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
            },
        })
        .unwrap();

    handle
        .set_table_all_in_runout_step_ms(table_id, Some(0))
        .unwrap();

    for (uid, name, seat) in [(u1.0, "Alice", 0u8), (u2.0, "Bob", 1u8)] {
        handle
            .apply_table_command(
                table_id,
                EngineCommand::SeatPlayer {
                    player_id: UserId(uid),
                    display_name: name.into(),
                    seat,
                    buyin: 1_000,
                    now_ms: now_ms(),
                },
            )
            .unwrap();
    }

    (handle, addr, table_id, (u1.0, jwt1), (u2.0, jwt2))
}

#[test]
fn full_commit_reveal_ceremony_produces_verified_replay_without_leaking_server_seed_live() {
    let (handle, addr, table_id, (_u1, jwt1), (_u2, jwt2)) = setup_two_player_table();

    let mut c1 = RawWsClient::connect(addr, "/ws");
    let mut c2 = RawWsClient::connect(addr, "/ws");
    for (c, jwt) in [(&mut c1, &jwt1), (&mut c2, &jwt2)] {
        c.send_envelope(ClientPayload::Join(JoinOrResume {
            table_id: table_id.0.to_string(),
            auth_jwt: jwt.clone(),
            last_seen_server_seq: 0,
            take_over: false,
            client_protocol_version: 1,
        }));
        let _ = c.recv_until(|e| matches!(e.payload, Some(ServerPayload::Snapshot(_))));
    }

    // Trigger start hand with ceremony asynchronously while clients run Commit -> Reveal.
    let h_clone = handle.clone();
    let starter = std::thread::spawn(move || {
        block_on(h_clone.start_hand_with_ceremony_async(table_id, false)).unwrap()
    });

    let ev1 = c1.recv_seed_ceremony(SeedCeremonyPhase::SeedCeremonyCommit);
    let ev2 = c2.recv_seed_ceremony(SeedCeremonyPhase::SeedCeremonyCommit);
    assert_eq!(ev1.hand_id, 1);
    assert_eq!(ev1.server_commit.len(), 32);
    assert_eq!(ev1.server_commit, ev2.server_commit);
    assert!(ev1.client_commits.is_empty());

    let s1 = [0xA1u8; 32];
    let s2 = [0xB2u8; 32];
    let c1_hash = sha256(&s1);
    let c2_hash = sha256(&s2);

    c1.send_envelope(ClientPayload::SeedCommit(SeedCommitCmd {
        hand_id: 1,
        client_commit: c1_hash.to_vec(),
    }));
    c2.send_envelope(ClientPayload::SeedCommit(SeedCommitCmd {
        hand_id: 1,
        client_commit: c2_hash.to_vec(),
    }));

    let rev1 = c1.recv_seed_ceremony(SeedCeremonyPhase::SeedCeremonyReveal);
    let rev2 = c2.recv_seed_ceremony(SeedCeremonyPhase::SeedCeremonyReveal);
    assert_eq!(rev1.server_commit, ev1.server_commit);
    assert_eq!(rev1.client_commits.len(), 2);
    assert_eq!(rev2.client_commits.len(), 2);

    c1.send_envelope(ClientPayload::SeedReveal(SeedRevealCmd {
        hand_id: 1,
        client_secret: s1.to_vec(),
    }));
    c2.send_envelope(ClientPayload::SeedReveal(SeedRevealCmd {
        hand_id: 1,
        client_secret: s2.to_vec(),
    }));

    let events = starter.join().unwrap();
    assert!(!events.is_empty());

    // Live snapshots must NOT expose server_seed yet, only fairness_hash.
    let snap_env = c1.recv_until(
        |e| matches!(e.payload, Some(ServerPayload::Snapshot(ref s)) if s.hand_id == 1),
    );
    let snap = match snap_env.payload {
        Some(ServerPayload::Snapshot(s)) => s,
        _ => unreachable!(),
    };
    assert_eq!(snap.fairness_hash.len(), 64);
    assert!(snap.acting_seat.is_some());

    // Play hand out quickly (check/call to showdown or fold). Wait for acting seat and fold.
    let first_actor = snap.acting_seat.unwrap();
    let folder = if first_actor == 0 { &mut c1 } else { &mut c2 };
    folder.send_envelope(ClientPayload::Action(PlayerAction {
        hand_id: 1,
        turn_token: snap.turn_token,
        action_kind: ActionKind::Fold,
        amount: 0,
    }));

    let _end_snap = c1.recv_until(
        |e| matches!(e.payload, Some(ServerPayload::Snapshot(ref s)) if s.acting_seat.is_none()),
    );

    // Fetch hand replay JSON and check `seed_ceremony` + `fairness` verification.
    let replay_json = http_get_json(addr, "/v1/hands/1/replay", &jwt1);
    let sc = &replay_json["seed_ceremony"];
    assert!(!sc.is_null(), "seed_ceremony missing: {replay_json}");

    // SECURITY: the seed fully determines the shuffled deck, so it (and the client secrets that
    // were mixed into it) must never be served, even after the hand: doing so would let anyone
    // rebuild every folded/mucked hole hand.
    assert!(sc.get("server_seed").is_none(), "server_seed leaked: {sc}");
    assert!(sc.get("final_seed").is_none(), "final_seed leaked: {sc}");
    let raw = replay_json.to_string();
    for forbidden in ["\"server_seed\":", "\"final_seed\":", "\"client_secret\":"] {
        assert!(
            !raw.contains(forbidden),
            "`{forbidden}` leaked in replay: {raw}"
        );
    }
    for secret in [s1, s2] {
        assert!(
            !raw.contains(&hex_encode(&secret)),
            "client secret value leaked in replay: {raw}"
        );
    }

    // Public commitments and the server-side verification verdict are still exposed.
    assert_eq!(
        sc["server_commit"].as_str().unwrap(),
        hex_encode(&ev1.server_commit)
    );
    assert_eq!(sc["contributions"].as_array().unwrap().len(), 2);
    assert_eq!(sc["verification"]["verified"], true);
    assert_eq!(sc["verification"]["server_commit_valid"], true);
    assert_eq!(sc["verification"]["final_seed_valid"], true);
    assert_eq!(sc["verification"]["hole_cards_match"], true);
    assert_eq!(sc["verification"]["board_match"], true);
    assert_eq!(sc["verification"]["runout_commitment_valid"], true);
    assert!(replay_json["fairness"]["hash"].as_str().is_some());
    assert!(replay_json["fairness"].get("runout").is_none());
    assert!(replay_json["fairness"].get("salt").is_none());
}

#[test]
fn tampered_client_secret_is_excluded_and_honest_player_mixed() {
    let (handle, addr, table_id, (_u1, jwt1), (_u2, jwt2)) = setup_two_player_table();

    let mut c1 = RawWsClient::connect(addr, "/ws");
    let mut c2 = RawWsClient::connect(addr, "/ws");
    for (c, jwt) in [(&mut c1, &jwt1), (&mut c2, &jwt2)] {
        c.send_envelope(ClientPayload::Join(JoinOrResume {
            table_id: table_id.0.to_string(),
            auth_jwt: jwt.clone(),
            last_seen_server_seq: 0,
            take_over: false,
            client_protocol_version: 1,
        }));
        let _ = c.recv_until(|e| matches!(e.payload, Some(ServerPayload::Snapshot(_))));
    }

    let h_clone = handle.clone();
    let starter = std::thread::spawn(move || {
        block_on(h_clone.start_hand_with_ceremony_async(table_id, false)).unwrap()
    });

    let _ = c1.recv_seed_ceremony(SeedCeremonyPhase::SeedCeremonyCommit);
    let _ = c2.recv_seed_ceremony(SeedCeremonyPhase::SeedCeremonyCommit);

    let s1 = [0x11u8; 32];
    let s2_committed = [0x22u8; 32];
    let s2_tampered = [0x99u8; 32];

    c1.send_envelope(ClientPayload::SeedCommit(SeedCommitCmd {
        hand_id: 1,
        client_commit: sha256(&s1).to_vec(),
    }));
    c2.send_envelope(ClientPayload::SeedCommit(SeedCommitCmd {
        hand_id: 1,
        client_commit: sha256(&s2_committed).to_vec(),
    }));

    let _ = c1.recv_seed_ceremony(SeedCeremonyPhase::SeedCeremonyReveal);
    let _ = c2.recv_seed_ceremony(SeedCeremonyPhase::SeedCeremonyReveal);

    c1.send_envelope(ClientPayload::SeedReveal(SeedRevealCmd {
        hand_id: 1,
        client_secret: s1.to_vec(),
    }));
    // Seat 1 sends mismatched secret!
    c2.send_envelope(ClientPayload::SeedReveal(SeedRevealCmd {
        hand_id: 1,
        client_secret: s2_tampered.to_vec(),
    }));

    let _ = starter.join().unwrap();

    let snap = match c1
        .recv_until(|e| matches!(e.payload, Some(ServerPayload::Snapshot(ref s)) if s.hand_id == 1))
        .payload
    {
        Some(ServerPayload::Snapshot(s)) => s,
        _ => unreachable!(),
    };
    let folder = if snap.acting_seat.unwrap() == 0 {
        &mut c1
    } else {
        &mut c2
    };
    folder.send_envelope(ClientPayload::Action(PlayerAction {
        hand_id: 1,
        turn_token: snap.turn_token,
        action_kind: ActionKind::Fold,
        amount: 0,
    }));
    let _ = c1.recv_until(
        |e| matches!(e.payload, Some(ServerPayload::Snapshot(ref s)) if s.acting_seat.is_none()),
    );

    let replay_json = http_get_json(addr, "/v1/hands/1/replay", &jwt1);
    let sc = &replay_json["seed_ceremony"];
    assert!(sc.get("server_seed").is_none() && sc.get("final_seed").is_none());
    assert!(!replay_json.to_string().contains("\"client_secret\":"));
    // The seed is no longer published, so the server-side verdict is the proof: it recomputes the
    // final seed from the *verified* contributions only. It can only be valid if the tampered
    // secret from seat 1 was excluded from the mix.
    assert_eq!(sc["verification"]["final_seed_valid"], true);
    let contribs = sc["contributions"].as_array().unwrap();
    assert_eq!(contribs[0]["verified"], true);
    assert_eq!(contribs[1]["verified"], false);
    assert_eq!(sc["verification"]["verified"], true);
}

#[test]
fn non_responding_player_times_out_and_table_still_deals() {
    let (handle, addr, table_id, (_u1, jwt1), (_u2, jwt2)) = setup_two_player_table();
    handle
        .set_table_seed_ceremony_timeout_ms(table_id, 120)
        .unwrap();

    let mut c1 = RawWsClient::connect(addr, "/ws");
    let mut c2 = RawWsClient::connect(addr, "/ws");
    for (c, jwt) in [(&mut c1, &jwt1), (&mut c2, &jwt2)] {
        c.send_envelope(ClientPayload::Join(JoinOrResume {
            table_id: table_id.0.to_string(),
            auth_jwt: jwt.clone(),
            last_seen_server_seq: 0,
            take_over: false,
            client_protocol_version: 1,
        }));
        let _ = c.recv_until(|e| matches!(e.payload, Some(ServerPayload::Snapshot(_))));
    }

    let h_clone = handle.clone();
    let starter = std::thread::spawn(move || {
        block_on(h_clone.start_hand_with_ceremony_async(table_id, false)).unwrap()
    });

    let _ = c1.recv_seed_ceremony(SeedCeremonyPhase::SeedCeremonyCommit);
    let _ = c2.recv_seed_ceremony(SeedCeremonyPhase::SeedCeremonyCommit);

    // Only player 1 commits and reveals; player 2 is completely silent!
    let s1 = [0x44u8; 32];
    c1.send_envelope(ClientPayload::SeedCommit(SeedCommitCmd {
        hand_id: 1,
        client_commit: sha256(&s1).to_vec(),
    }));
    let rev = c1.recv_seed_ceremony(SeedCeremonyPhase::SeedCeremonyReveal);
    assert_eq!(rev.client_commits.len(), 1);
    c1.send_envelope(ClientPayload::SeedReveal(SeedRevealCmd {
        hand_id: 1,
        client_secret: s1.to_vec(),
    }));

    let events = starter.join().unwrap();
    assert!(!events.is_empty());

    let snap = match c1
        .recv_until(|e| matches!(e.payload, Some(ServerPayload::Snapshot(ref s)) if s.hand_id == 1))
        .payload
    {
        Some(ServerPayload::Snapshot(s)) => s,
        _ => unreachable!(),
    };
    let folder = if snap.acting_seat.unwrap() == 0 {
        &mut c1
    } else {
        &mut c2
    };
    folder.send_envelope(ClientPayload::Action(PlayerAction {
        hand_id: 1,
        turn_token: snap.turn_token,
        action_kind: ActionKind::Fold,
        amount: 0,
    }));
    let _ = c1.recv_until(
        |e| matches!(e.payload, Some(ServerPayload::Snapshot(ref s)) if s.acting_seat.is_none()),
    );

    let replay_json = http_get_json(addr, "/v1/hands/1/replay", &jwt1);
    let sc = &replay_json["seed_ceremony"];
    assert_eq!(sc["contributions"].as_array().unwrap().len(), 1);
    assert_eq!(sc["verification"]["verified"], true);
}
