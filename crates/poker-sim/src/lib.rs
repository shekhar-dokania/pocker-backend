//! Module 10 (`poker-sim`): Headless CLI, RFC 6455 WebSocket client, Indian Cellular
//! Chaos Proxy, automated NLH/PLO4 bots, live ASCII table renderer, and chaos/bench suites.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod arena;
pub mod bot;
pub mod chaos;
pub mod cli;
pub mod renderer;
pub mod ws;

pub use arena::{
    block_on, count_hole_card_leaks, run_bench_arena, run_club_to_export_acceptance_flow,
    run_local_chaos_suite, BenchConfig, BenchReport, ChaosRunConfig, ChaosRunReport,
    ClubAcceptanceSummary,
};
pub use bot::{ClientTableMirror, PokerBot};
pub use chaos::{ChaosAction, ChaosConfig, ChaosEngine, ChaosProxy, ChaosStats, ResilientWsClient};
pub use cli::{parse_args, run_command, run_from_env, usage_text, SimCommand};
pub use renderer::{format_card_byte, format_card_list, render_ascii_table};
pub use ws::{
    base64_encode, compute_ws_accept, encode_ws_frame, http_request, read_ws_frame, sha1,
    HttpResponse, WsClient, WsError, WsFrame, WsOpcode, WS_HANDSHAKE_GUID,
};

#[cfg(test)]
mod tests {
    use super::*;
    use poker_proto::{
        ActionAck, ActionApplied, ActionKind, ActionRejectReason, BoardPotAward, ClientEnvelope,
        ClientPayload, DealEvent, DoubleBoardAwardEvent, GameVariant, PlayerAction,
        PotView, ProtoMessage, RabbitHuntEvent, RevealedHand, RitOfferEvent, SeatStatus, SeatView,
        ServerEnvelope, ServerPayload, SessionNotice, SessionNoticeKind, SignalQuality, Street,
        TableDelta, TableDeltaKind, TableSnapshot, TakenOverByNewDevice,
    };
    use std::io::{BufRead, BufReader, Cursor, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::Duration;

    #[test]
    fn rfc6455_sha1_and_sec_websocket_accept_vector() {
        // RFC 6455 Section 1.3 canonical test vector.
        let key = "dGhlIHNhbXBsZSBub25jZQ==";
        assert_eq!(compute_ws_accept(key), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    }

    #[test]
    fn ws_frame_encode_decode_round_trip_small_and_medium() {
        for len in [0usize, 42, 125, 126, 300, 70_000] {
            let payload: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let frame = WsFrame::binary(payload.clone());
            let mask = [0x12, 0x34, 0x56, 0x78];

            let masked_bytes = encode_ws_frame(&frame, true, mask);
            let mut cursor = Cursor::new(masked_bytes);
            let decoded_masked = read_ws_frame(&mut cursor, true).unwrap();
            assert_eq!(decoded_masked, frame);

            let unmasked_bytes = encode_ws_frame(&frame, false, [0; 4]);
            let mut cursor2 = Cursor::new(unmasked_bytes);
            let decoded_unmasked = read_ws_frame(&mut cursor2, false).unwrap();
            assert_eq!(decoded_unmasked, frame);
        }
    }

    #[test]
    fn chaos_proxy_forwards_duplicates_actions_and_recovers_on_join_or_resume() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let server_addr = listener.local_addr().unwrap();
        let received_actions: Arc<Mutex<Vec<ClientEnvelope>>> = Arc::new(Mutex::new(Vec::new()));
        let recv_clone = Arc::clone(&received_actions);

        // Minimal RFC 6455 test server accepting two connections (initial + JoinOrResume reconnect).
        let server_handle = thread::spawn(move || {
            for conn_idx in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut ws_key = String::new();
                loop {
                    let mut line = String::new();
                    let n = reader.read_line(&mut line).unwrap();
                    if n == 0 || line == "\r\n" {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("Sec-WebSocket-Key") {
                            ws_key = v.trim().to_owned();
                        }
                    }
                }
                let accept = compute_ws_accept(&ws_key);
                let resp = format!(
                    "HTTP/1.1 101 Switching Protocols\r\n\
                     Upgrade: websocket\r\n\
                     Connection: Upgrade\r\n\
                     Sec-WebSocket-Accept: {accept}\r\n\r\n"
                );
                stream.write_all(resp.as_bytes()).unwrap();
                stream.flush().unwrap();

                // Read frames until client drops or disconnects.
                while let Ok(frame) = read_ws_frame(&mut stream, true) {
                    if frame.opcode == WsOpcode::Close {
                        break;
                    }
                    if frame.opcode != WsOpcode::Binary {
                        continue;
                    }
                    let env = ClientEnvelope::decode(&frame.payload).unwrap();
                    recv_clone.lock().unwrap().push(env.clone());

                    match env.payload {
                        Some(ClientPayload::Join(join)) => {
                            let snap = TableSnapshot {
                                table_id: join.table_id,
                                table_name: "Chaos Test Table".to_owned(),
                                variant: GameVariant::Plo4,
                                max_seats: 6,
                                small_blind: 50,
                                big_blind: 100,
                                hand_id: 1,
                                street: Street::Preflop,
                                acting_seat: Some(0),
                                turn_token: 77,
                                seats: vec![SeatView {
                                    seat: 0,
                                    user_id: 10,
                                    display_name: "Hero".to_owned(),
                                    stack: 5_000,
                                    status: SeatStatus::Active,
                                    hole_cards: vec![0, 13, 26, 39],
                                    hole_card_count: 4,
                                    signal: SignalQuality::Good,
                                    ..SeatView::default()
                                }],
                                ..TableSnapshot::default()
                            };
                            let seq = if conn_idx == 0 {
                                1
                            } else {
                                join.last_seen_server_seq + 1
                            };
                            let out = ServerEnvelope::new(seq, 1_000, ServerPayload::Snapshot(snap));
                            let bytes = encode_ws_frame(
                                &WsFrame::binary(out.encode_to_vec()),
                                false,
                                [0; 4],
                            );
                            let _ = stream.write_all(&bytes);
                            let _ = stream.flush();
                        }
                        Some(ClientPayload::Action(act)) => {
                            let ack = ServerEnvelope::new(
                                2,
                                1_010,
                                ServerPayload::ActionAck(ActionAck {
                                    client_msg_id: env.client_msg_id,
                                    hand_id: act.hand_id,
                                    turn_token: act.turn_token,
                                    accepted: true,
                                    duplicate: false,
                                    reason: ActionRejectReason::None,
                                }),
                            );
                            let bytes = encode_ws_frame(
                                &WsFrame::binary(ack.encode_to_vec()),
                                false,
                                [0; 4],
                            );
                            let _ = stream.write_all(&bytes);
                            let _ = stream.flush();
                        }
                        _ => {}
                    }
                }
            }
        });

        let proxy = ChaosProxy::start(
            server_addr,
            ChaosConfig {
                packet_drop_pct: 0,
                min_rtt_ms: 0,
                max_rtt_ms: 0,
                jitter_ms: 0,
                duplicate_action_burst: 2, // 1 original + 2 duplicates = 3 frames
                force_disconnect_every_n_frames: None,
                seed: 123,
            },
        )
        .unwrap();

        let mut client = ResilientWsClient::connect_and_join(
            proxy.local_addr(),
            "/ws/tbl-1",
            "127.0.0.1",
            10,
            "tbl-1",
            "jwt-ok",
            false,
        )
        .unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();

        // Receive initial snapshot.
        let env1 = client.recv_and_apply().unwrap();
        assert_eq!(env1.server_seq, 1);
        assert_eq!(client.mirror.viewer_seat, Some(0));

        // Send a PlayerAction; ChaosProxy bursts 2 extra duplicates (3 total received by server).
        client
            .send_payload(ClientPayload::Action(PlayerAction {
                hand_id: 1,
                turn_token: 77,
                action_kind: ActionKind::Call,
                amount: 100,
            }))
            .unwrap();
        let _ack = client.recv_and_apply().unwrap();

        // Force TCP disconnect through proxy and recover via JoinOrResume!
        proxy.force_drop_active_connections();
        thread::sleep(Duration::from_millis(30));

        client.reconnect_and_resume(false).unwrap();
        let resumed_env = client.recv_and_apply().unwrap();
        assert_eq!(resumed_env.server_seq, 3);

        let _ = client.close();
        proxy.shutdown();
        server_handle.join().unwrap();

        let captured = received_actions.lock().unwrap();
        let action_frames = captured
            .iter()
            .filter(|e| matches!(e.payload, Some(ClientPayload::Action(_))))
            .count();
        assert_eq!(action_frames, 3);
        let resume_join = captured.iter().rev().find_map(|e| match &e.payload {
            Some(ClientPayload::Join(j)) => Some(j.clone()),
            _ => None,
        });
        assert_eq!(
            resume_join.unwrap().last_seen_server_seq,
            2
        );
    }

    #[test]
    fn client_mirror_and_ascii_renderer_cover_deltas_rit_double_board_and_takeover() {
        let mut mirror = ClientTableMirror::new(101);
        let snap = TableSnapshot {
            table_id: "tbl-pro-1".to_owned(),
            table_name: "Friday PLO4 Bomb Pot".to_owned(),
            variant: GameVariant::Plo4,
            max_seats: 6,
            small_blind: 50,
            big_blind: 100,
            ante: 25,
            hand_id: 12,
            street: Street::Preflop,
            dealer_seat: 0,
            acting_seat: Some(0),
            turn_token: 99,
            turn_remaining_ms: 12_000,
            is_double_board: true,
            pots: vec![PotView {
                amount: 600,
                eligible_seats: vec![0, 1],
            }],
            seats: vec![
                SeatView {
                    seat: 0,
                    user_id: 101,
                    display_name: "Aarav".to_owned(),
                    stack: 5_000,
                    street_bet: 100,
                    status: SeatStatus::Active,
                    hole_cards: vec![12, 25, 38, 51],
                    hole_card_count: 4,
                    signal: SignalQuality::Good,
                    ..SeatView::default()
                },
                SeatView {
                    seat: 1,
                    user_id: 202,
                    display_name: "Rohan".to_owned(),
                    stack: 4_800,
                    street_bet: 100,
                    status: SeatStatus::Active,
                    hole_cards: Vec::new(),
                    hole_card_count: 4,
                    signal: SignalQuality::Poor,
                    ..SeatView::default()
                },
            ],
            ..TableSnapshot::default()
        };

        mirror.apply_server_envelope(&ServerEnvelope::new(1, 100, ServerPayload::Snapshot(snap)));
        mirror.apply_server_envelope(&ServerEnvelope::new(
            2,
            110,
            ServerPayload::Delta(TableDelta {
                hand_id: 12,
                kind: Some(TableDeltaKind::ActionApplied(ActionApplied {
                    seat: 0,
                    action_kind: ActionKind::Bet,
                    amount: 300,
                    new_stack: 4_700,
                    pot_total: 900,
                    next_actor_seat: Some(1),
                    turn_remaining_ms: 15_000,
                    is_auto_action: false,
                })),
            }),
        ));
        mirror.apply_server_envelope(&ServerEnvelope::new(
            3,
            120,
            ServerPayload::Delta(TableDelta {
                hand_id: 12,
                kind: Some(TableDeltaKind::Deal(DealEvent {
                    street: Street::Flop,
                    board_a_cards: vec![0, 1, 2],
                    board_b_cards: vec![13, 14, 15],
                    is_double_board: true,
                    pot_total: 900,
                    ..DealEvent::default()
                })),
            }),
        ));
        mirror.apply_server_envelope(&ServerEnvelope::new(
            4,
            130,
            ServerPayload::Delta(TableDelta {
                hand_id: 12,
                kind: Some(TableDeltaKind::RitOffer(RitOfferEvent {
                    timeout_ms: 8_000,
                    eligible_seats: vec![0, 1],
                    is_resolved: false,
                    accepted: false,
                    choices: Vec::new(),
                })),
            }),
        ));
        mirror.apply_server_envelope(&ServerEnvelope::new(
            5,
            140,
            ServerPayload::Delta(TableDelta {
                hand_id: 12,
                kind: Some(TableDeltaKind::DoubleBoardAward(DoubleBoardAwardEvent {
                    awards: vec![BoardPotAward {
                        board_index: 0,
                        pot_index: 0,
                        winner_seats: vec![0],
                        amount_each: 450,
                        odd_chip_seat: None,
                        hand_description: "Full House".to_owned(),
                        winning_cards: Vec::new(),
                    }],
                    revealed_hands: vec![RevealedHand {
                        seat: 1,
                        cards: vec![10, 11, 23, 24],
                    }],
                    post_hand_timeout_ms: 5_000,
                })),
            }),
        ));
        mirror.apply_server_envelope(&ServerEnvelope::new(
            6,
            150,
            ServerPayload::Delta(TableDelta {
                hand_id: 12,
                kind: Some(TableDeltaKind::RabbitHunt(RabbitHuntEvent {
                    from_street: Street::Flop,
                    cards: vec![50],
                    not_dealt: true,
                    requested_by_seat: 0,
                })),
            }),
        ));
        mirror.apply_server_envelope(&ServerEnvelope::new(
            7,
            160,
            ServerPayload::Notice(SessionNotice {
                notice: Some(SessionNoticeKind::TakenOverByNewDevice(
                    TakenOverByNewDevice {
                        message: "Resumed on Pixel 9".to_owned(),
                    },
                )),
            }),
        ));

        assert_eq!(mirror.last_seen_server_seq, 7);
        assert!(mirror.taken_over);
        assert_eq!(mirror.rabbit_hunt_cards, vec![50]);

        let rendered = render_ascii_table(
            mirror.snapshot.as_ref().unwrap(),
            mirror.viewer_seat,
            mirror.last_hand_summary.as_deref(),
        );
        assert!(rendered.contains("Friday PLO4 Bomb Pot"));
        assert!(rendered.contains("PLO4"));
        assert!(rendered.contains("[DOUBLE-BOARD]"));
        assert!(rendered.contains("BOARD A:"));
        assert!(rendered.contains("BOARD B:"));
        assert!(rendered.contains("Aarav (YOU)"));
        assert!(rendered.contains("RabbitHunt(not_dealt=true)"));
    }

    #[test]
    fn bench_arena_runs_concurrent_nlh_and_plo4_tables_with_zero_errors() {
        let report = run_bench_arena(BenchConfig {
            table_count: 50,
            hands_per_table: 3,
            seats_per_table: 6,
            seed: 0x1122_3344_5566_7788,
        })
        .unwrap();

        assert_eq!(report.tables_simulated, 50);
        assert_eq!(report.total_hands, 150);
        assert!(report.total_actions > 100);
        assert_eq!(report.chip_conservation_errors, 0);
        assert_eq!(report.hole_card_leaks, 0);
    }

    #[test]
    fn chaos_suite_completes_hands_with_failovers_duplicates_and_zero_leaks() {
        let report = run_local_chaos_suite(ChaosRunConfig {
            total_hands: 60,
            ..ChaosRunConfig::default()
        })
        .unwrap();

        assert_eq!(report.hands_completed, 60);
        assert!(report.failovers_executed >= 5);
        assert!(report.duplicate_actions_tested >= 60);
        assert!(report.disconnect_grace_cycles >= 5);
        assert_eq!(report.chip_conservation_errors, 0);
        assert_eq!(report.hole_card_leaks, 0);
        assert_eq!(report.double_billing_errors, 0);
    }

    #[test]
    fn cli_argument_parsing_covers_all_subcommands() {
        assert_eq!(
            parse_args(["bench", "--tables", "1000", "--hands", "4", "--seats", "9"]).unwrap(),
            SimCommand::Bench {
                tables: 1000,
                hands: 4,
                seats: 9,
            }
        );
        assert_eq!(
            parse_args(["chaos", "--hands", "500", "--drop-pct", "25"]).unwrap(),
            SimCommand::Chaos {
                hands: 500,
                drop_pct: 25,
            }
        );
        assert_eq!(
            parse_args(["play", "--addr", "127.0.0.1:9000", "--table", "ABC123", "--user", "42"])
                .unwrap(),
            SimCommand::Play {
                addr: Some("127.0.0.1:9000".parse().unwrap()),
                table_id: "ABC123".to_owned(),
                user_id: 42,
                auth_jwt: "dev-jwt-token".to_owned(),
            }
        );
        assert_eq!(parse_args(["--help"]).unwrap(), SimCommand::Help);
    }

    #[test]
    fn chaos_engine_applies_drops_duplicate_bursts_and_forced_disconnect() {
        let mut engine = ChaosEngine::new(ChaosConfig {
            packet_drop_pct: 25,
            min_rtt_ms: 300,
            max_rtt_ms: 500,
            jitter_ms: 50,
            duplicate_action_burst: 2,
            force_disconnect_every_n_frames: Some(25),
            seed: 42,
        });

        let action_env = ClientEnvelope::new(
            1,
            ClientPayload::Action(PlayerAction {
                hand_id: 1,
                turn_token: 9,
                action_kind: ActionKind::Call,
                amount: 100,
            }),
        );
        let action_frame = WsFrame::binary(action_env.encode_to_vec());

        let mut forwarded = 0usize;
        let mut dropped = 0usize;
        let mut disconnected = 0usize;
        for _ in 0..50 {
            match engine.evaluate_frame(&action_frame, true) {
                ChaosAction::Forward { delay_ms, copies } => {
                    assert!((150..=300).contains(&delay_ms));
                    assert_eq!(copies, 3);
                    forwarded += 1;
                }
                ChaosAction::Drop => dropped += 1,
                ChaosAction::Disconnect => disconnected += 1,
            }
        }
        assert!(forwarded > 0);
        assert!(dropped > 0);
        assert_eq!(disconnected, 2);
        let stats = engine.stats();
        assert_eq!(stats.duplicate_actions_injected, (forwarded * 2) as u64);
    }

    #[test]
    fn club_to_pro_plo4_bomb_pot_csv_export_and_share_link_acceptance() {
        let summary = run_club_to_export_acceptance_flow().unwrap();
        assert_eq!(summary.remaining_centi_credits, 375);
        assert!(summary.share_path.starts_with("/h/"));
        assert!(summary.csv_export.contains("Chips In"));
        assert!(summary.csv_export.contains("Net Delta"));
    }
}
