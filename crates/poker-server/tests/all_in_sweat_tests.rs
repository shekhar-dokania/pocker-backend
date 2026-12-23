//! Staged all-in runout ("sweat mode") integration tests:
//! 1. Preflop all-in reveals contenders' hole cards + live equity %, then deals Flop -> Turn -> River -> Showdown.
//! 2. Mid-sweat reconnect receives the current staged snapshot (never spoiling unseen Turn/River).
//! 3. Run-It-Twice all-in stages Board A (Flop -> Turn -> River), then Board B, then settles pots.

use std::io::{BufRead, BufReader, Write};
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
    ActionKind, ClientEnvelope, ClientPayload, JoinOrResume, PlayerAction, ProtoMessage,
    RitResponse, ServerEnvelope, ServerPayload, Street, TableSnapshot,
};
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

fn setup_two_player_table(
    allow_rit: bool,
    step_ms: u64,
) -> (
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

    let (u1, jwt1) = create_verified_user(&auth, &sms, "+15551000001", "Alice");
    let (u2, jwt2) = create_verified_user(&auth, &sms, "+15551000002", "Bob");
    block_on(
        billing.grant_starter_credits(poker_billing::UserId::from(u1.0.to_string()), 1_700_000_000),
    )
    .unwrap();

    let (table_id, _code) = handle
        .launch_standalone_table(LaunchStandaloneTableRequest {
            host_id: UserId(u1.0),
            table_name: "Sweat Test Table".into(),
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
                allow_run_it_twice: allow_rit,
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
        .set_table_all_in_runout_step_ms(table_id, Some(step_ms))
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
fn preflop_all_in_stages_hole_cards_equities_and_defers_payout_until_river() {
    let (handle, addr, table_id, (u1, jwt1), (u2, jwt2)) = setup_two_player_table(false, 120);

    let mut c1 = RawWsClient::connect(addr, "/ws");
    let mut c2 = RawWsClient::connect(addr, "/ws");
    c1.send_envelope(ClientPayload::Join(JoinOrResume {
        table_id: table_id.0.to_string(),
        auth_jwt: jwt1.clone(),
        last_seen_server_seq: 0,
        take_over: false,
        client_protocol_version: 1,
    }));
    c2.send_envelope(ClientPayload::Join(JoinOrResume {
        table_id: table_id.0.to_string(),
        auth_jwt: jwt2.clone(),
        last_seen_server_seq: 0,
        take_over: false,
        client_protocol_version: 1,
    }));
    let _ = c1.recv_until(|e| matches!(e.payload, Some(ServerPayload::Snapshot(_))));
    let _ = c2.recv_until(|e| matches!(e.payload, Some(ServerPayload::Snapshot(_))));

    handle
        .apply_table_command(
            table_id,
            EngineCommand::StartHand {
                rng_seed: [7u8; 32],
                force_bomb_pot: false,
                now_ms: now_ms(),
            },
        )
        .unwrap();

    // First actor pushes AllIn
    let snap_turn1 = c1.recv_until(|e| {
        matches!(e.payload, Some(ServerPayload::Snapshot(ref s)) if s.hand_id == 1 && s.acting_seat.is_some())
    });
    let s1 = match snap_turn1.payload {
        Some(ServerPayload::Snapshot(s)) => s,
        _ => unreachable!(),
    };
    let first_actor = s1.acting_seat.unwrap();
    let tok1 = s1.turn_token;
    let first_client = if s1.seats[first_actor as usize].user_id == u1 {
        &mut c1
    } else {
        &mut c2
    };
    first_client.send_envelope(ClientPayload::Action(PlayerAction {
        hand_id: 1,
        turn_token: tok1,
        action_kind: ActionKind::AllIn,
        amount: 0,
    }));

    // Second actor calls AllIn -> triggers staged all-in runout!
    let other_client = if s1.seats[first_actor as usize].user_id == u1 {
        &mut c2
    } else {
        &mut c1
    };
    let snap_turn2 = other_client.recv_until(|e| {
        matches!(e.payload, Some(ServerPayload::Snapshot(ref s)) if s.hand_id == 1 && s.acting_seat.is_some() && s.acting_seat != Some(first_actor))
    });
    let s2 = match snap_turn2.payload {
        Some(ServerPayload::Snapshot(s)) => s,
        _ => unreachable!(),
    };
    let second_actor = s2.acting_seat.unwrap();
    let tok2 = s2.turn_token;
    let second_client = if s2.seats[second_actor as usize].user_id == u2 {
        &mut c2
    } else {
        &mut c1
    };
    second_client.send_envelope(ClientPayload::Action(PlayerAction {
        hand_id: 1,
        turn_token: tok2,
        action_kind: ActionKind::AllIn,
        amount: 0,
    }));

    // Collect every snapshot emitted for hand 1 until settlement (is_all_in_runout == false && street == Showdown).
    let mut staged_snaps: Vec<TableSnapshot> = Vec::new();
    let final_snap: TableSnapshot;
    loop {
        let env = c1.recv_next_server_env();
        if let Some(ServerPayload::Snapshot(snap)) = env.payload {
            if snap.hand_id != 1 {
                continue;
            }
            if snap.is_all_in_runout {
                staged_snaps.push(snap);
            } else if snap.street == Street::Showdown {
                final_snap = snap;
                break;
            }
        }
    }

    assert_eq!(
        staged_snaps.len(),
        4,
        "expected exactly 4 staged snapshots (Reveal=0 cards, Flop=3, Turn=4, River=5), got {:?}",
        staged_snaps
            .iter()
            .map(|s| (s.street, s.board_a.len()))
            .collect::<Vec<_>>()
    );
    assert_eq!(staged_snaps[0].board_a.len(), 0);
    assert_eq!(staged_snaps[1].board_a.len(), 3);
    assert_eq!(staged_snaps[2].board_a.len(), 4);
    assert_eq!(staged_snaps[3].board_a.len(), 5);

    for (idx, snap) in staged_snaps.iter().enumerate() {
        assert!(snap.is_all_in_runout);
        assert!(snap.acting_seat.is_none());
        assert_eq!(snap.pots.iter().map(|p| p.amount).sum::<u64>(), 2_000);
        for seat in &snap.seats {
            assert_eq!(
                seat.hole_cards.len(),
                2,
                "stage {idx}: seat {} must have both hole cards revealed",
                seat.seat
            );
            assert!(
                seat.equity_bps.is_some(),
                "stage {idx}: seat {} must carry live equity_bps",
                seat.seat
            );
        }
        let eq_sum: u32 = snap.seats.iter().filter_map(|s| s.equity_bps).sum();
        assert_eq!(eq_sum, 10_000, "stage {idx} equities must sum to 10_000");
        assert_eq!(snap.seats.iter().map(|s| s.stack).sum::<u64>(), 0);
    }

    let r_eqs: Vec<u32> = staged_snaps[3]
        .seats
        .iter()
        .filter_map(|s| s.equity_bps)
        .collect();
    assert!(
        r_eqs == vec![10_000, 0] || r_eqs == vec![0, 10_000] || r_eqs == vec![5_000, 5_000],
        "river equity must be settled on 5-card board, got {r_eqs:?}"
    );

    assert!(!final_snap.is_all_in_runout);
    assert_eq!(final_snap.street, Street::Showdown);
    assert!(final_snap.seats.iter().all(|s| s.equity_bps.is_none()));
    assert_eq!(final_snap.seats.iter().map(|s| s.stack).sum::<u64>(), 2_000);

    handle.shutdown();
}

#[test]
fn mid_sweat_reconnect_receives_staged_snapshot_without_spoiling_river() {
    let (handle, addr, table_id, (u1, jwt1), (u2, jwt2)) = setup_two_player_table(false, 220);

    let mut c1 = RawWsClient::connect(addr, "/ws");
    let mut c2 = RawWsClient::connect(addr, "/ws");
    c1.send_envelope(ClientPayload::Join(JoinOrResume {
        table_id: table_id.0.to_string(),
        auth_jwt: jwt1.clone(),
        last_seen_server_seq: 0,
        take_over: false,
        client_protocol_version: 1,
    }));
    c2.send_envelope(ClientPayload::Join(JoinOrResume {
        table_id: table_id.0.to_string(),
        auth_jwt: jwt2.clone(),
        last_seen_server_seq: 0,
        take_over: false,
        client_protocol_version: 1,
    }));
    let _ = c1.recv_until(|e| matches!(e.payload, Some(ServerPayload::Snapshot(_))));
    let _ = c2.recv_until(|e| matches!(e.payload, Some(ServerPayload::Snapshot(_))));

    handle
        .apply_table_command(
            table_id,
            EngineCommand::StartHand {
                rng_seed: [19u8; 32],
                force_bomb_pot: false,
                now_ms: now_ms(),
            },
        )
        .unwrap();

    let snap1 = c1.recv_until(|e| {
        matches!(e.payload, Some(ServerPayload::Snapshot(ref s)) if s.hand_id == 1 && s.acting_seat.is_some())
    });
    let s1 = match snap1.payload {
        Some(ServerPayload::Snapshot(s)) => s,
        _ => unreachable!(),
    };
    let a1 = s1.acting_seat.unwrap();
    let cl1 = if s1.seats[a1 as usize].user_id == u1 {
        &mut c1
    } else {
        &mut c2
    };
    cl1.send_envelope(ClientPayload::Action(PlayerAction {
        hand_id: 1,
        turn_token: s1.turn_token,
        action_kind: ActionKind::AllIn,
        amount: 0,
    }));

    let snap2 = c1.recv_until(|e| {
        matches!(e.payload, Some(ServerPayload::Snapshot(ref s)) if s.hand_id == 1 && s.acting_seat.is_some() && s.acting_seat != Some(a1))
    });
    let s2 = match snap2.payload {
        Some(ServerPayload::Snapshot(s)) => s,
        _ => unreachable!(),
    };
    let a2 = s2.acting_seat.unwrap();
    let cl2 = if s2.seats[a2 as usize].user_id == u2 {
        &mut c2
    } else {
        &mut c1
    };
    cl2.send_envelope(ClientPayload::Action(PlayerAction {
        hand_id: 1,
        turn_token: s2.turn_token,
        action_kind: ActionKind::AllIn,
        amount: 0,
    }));

    let _ = c1.recv_until(|e| {
        matches!(
            e.payload,
            Some(ServerPayload::Snapshot(ref s)) if s.is_all_in_runout && s.board_a.len() == 3
        )
    });

    drop(c2);
    let mut c2_reconn = RawWsClient::connect(addr, "/ws");
    c2_reconn.send_envelope(ClientPayload::Join(JoinOrResume {
        table_id: table_id.0.to_string(),
        auth_jwt: jwt2.clone(),
        last_seen_server_seq: 0,
        take_over: true,
        client_protocol_version: 1,
    }));
    let reconn_env =
        c2_reconn.recv_until(|e| matches!(e.payload, Some(ServerPayload::Snapshot(_))));
    let reconn_snap = match reconn_env.payload {
        Some(ServerPayload::Snapshot(s)) => s,
        _ => unreachable!(),
    };
    assert!(
        reconn_snap.is_all_in_runout && reconn_snap.board_a.len() < 5,
        "reconnecting mid-sweat must NOT spoil unseen River/Showdown, got street={:?} board_a={}",
        reconn_snap.street,
        reconn_snap.board_a.len()
    );
    assert!(reconn_snap.seats.iter().all(|s| s.hole_cards.len() == 2));

    handle.shutdown();
}

#[test]
fn rit_all_in_stages_run1_then_run2_before_payout() {
    let (handle, addr, table_id, (u1, jwt1), (u2, jwt2)) = setup_two_player_table(true, 110);

    let mut c1 = RawWsClient::connect(addr, "/ws");
    let mut c2 = RawWsClient::connect(addr, "/ws");
    c1.send_envelope(ClientPayload::Join(JoinOrResume {
        table_id: table_id.0.to_string(),
        auth_jwt: jwt1.clone(),
        last_seen_server_seq: 0,
        take_over: false,
        client_protocol_version: 1,
    }));
    c2.send_envelope(ClientPayload::Join(JoinOrResume {
        table_id: table_id.0.to_string(),
        auth_jwt: jwt2.clone(),
        last_seen_server_seq: 0,
        take_over: false,
        client_protocol_version: 1,
    }));
    let _ = c1.recv_until(|e| matches!(e.payload, Some(ServerPayload::Snapshot(_))));
    let _ = c2.recv_until(|e| matches!(e.payload, Some(ServerPayload::Snapshot(_))));

    handle
        .apply_table_command(
            table_id,
            EngineCommand::StartHand {
                rng_seed: [29u8; 32],
                force_bomb_pot: false,
                now_ms: now_ms(),
            },
        )
        .unwrap();

    let s1 = match c1
        .recv_until(|e| matches!(e.payload, Some(ServerPayload::Snapshot(ref s)) if s.hand_id == 1 && s.acting_seat.is_some()))
        .payload
    {
        Some(ServerPayload::Snapshot(s)) => s,
        _ => unreachable!(),
    };
    let a1 = s1.acting_seat.unwrap();
    let cl1 = if s1.seats[a1 as usize].user_id == u1 {
        &mut c1
    } else {
        &mut c2
    };
    cl1.send_envelope(ClientPayload::Action(PlayerAction {
        hand_id: 1,
        turn_token: s1.turn_token,
        action_kind: ActionKind::AllIn,
        amount: 0,
    }));

    let s2 = match c1
        .recv_until(|e| matches!(e.payload, Some(ServerPayload::Snapshot(ref s)) if s.hand_id == 1 && s.acting_seat.is_some() && s.acting_seat != Some(a1)))
        .payload
    {
        Some(ServerPayload::Snapshot(s)) => s,
        _ => unreachable!(),
    };
    let a2 = s2.acting_seat.unwrap();
    let cl2 = if s2.seats[a2 as usize].user_id == u2 {
        &mut c2
    } else {
        &mut c1
    };
    cl2.send_envelope(ClientPayload::Action(PlayerAction {
        hand_id: 1,
        turn_token: s2.turn_token,
        action_kind: ActionKind::AllIn,
        amount: 0,
    }));

    let _ = c1
        .recv_until(|e| matches!(e.payload, Some(ServerPayload::Snapshot(ref s)) if s.rit_offered));
    c1.send_envelope(ClientPayload::Rit(RitResponse {
        hand_id: 1,
        accept: true,
    }));
    c2.send_envelope(ClientPayload::Rit(RitResponse {
        hand_id: 1,
        accept: true,
    }));

    let mut stages: Vec<(usize, usize)> = Vec::new();
    let final_snap: TableSnapshot;
    loop {
        let env = c1.recv_next_server_env();
        if let Some(ServerPayload::Snapshot(snap)) = env.payload {
            if snap.hand_id != 1 {
                continue;
            }
            if snap.is_all_in_runout {
                stages.push((snap.board_a.len(), snap.board_b.len()));
            } else if snap.street == Street::Showdown {
                final_snap = snap;
                break;
            }
        }
    }

    assert_eq!(
        stages,
        vec![(0, 0), (3, 0), (4, 0), (5, 0), (5, 3), (5, 4), (5, 5)],
        "RIT must run Board A streets cleanly then Board B streets cleanly"
    );
    assert_eq!(final_snap.board_a.len(), 5);
    assert_eq!(final_snap.board_b.len(), 5);
    assert_eq!(final_snap.seats.iter().map(|s| s.stack).sum::<u64>(), 2_000);

    handle.shutdown();
}
