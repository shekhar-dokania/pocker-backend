//! Deterministic cross-repo wire contract golden exporter (`contracts/v1/`).
//!
//! Generates:
//! - `proto/*.bin`: raw binary `ClientEnvelope` / `ServerEnvelope` Protobuf v3 frames.
//! - `json/*.json`: canonical JSON snapshots produced by the real server builders.
//! - `manifest.json`: sorted SHA-256 checksum and byte-size index of every golden file.
//!
//! Usage:
//! `cargo run -p poker-server --bin export_contract_goldens -- --out contracts/v1`

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use poker_core::{
    apply, BetAction, ClubId, CompletedHandRecord, EngineCommand, EngineEvent, ShowMask,
    Street, TableConfig, TableId, TablePhase, TableState, UserId, Variant,
};
use poker_eval::rng::ChaCha20Rng;
use poker_infra::NoopPushDispatcher;
use poker_pg::{NewNotification, NotificationRecord};
use poker_proto::{
    ActionAck, ActionApplied, ActionKind, ActionRejectReason, BoardPotAward, ChatCommand,
    ChatContent, ClientEnvelope, ClientPayload, DealEvent, DoubleBoardAwardEvent, GameVariant,
    JoinOrResume, PlayerAction, PotView, PreActionKind, ProtoMessage, RevealedHand, RitChoiceKind,
    RitDecisionKind, RitOfferEvent, RitSeatChoice, SeatSeedCommit, SeatStatus, SeatView,
    SeedCeremonyEvent, SeedCeremonyPhase, ServerEnvelope, ServerPayload, SignalQuality,
    Street as ProtoStreet, TableDelta, TableDeltaKind, TableSnapshot,
};
use poker_server::notifications::{
    is_ephemeral_fyi_kind, InMemoryNotificationStore, NotificationHub, NotificationStore,
    EPHEMERAL_FYI_BADGE_TTL_SECS,
};
use poker_server::remote_config::{
    build_base_remote_config_json, RemoteConfigService, RemoteStatsConfig,
};
use poker_server::{
    block_on, CreateTournamentInput, PokerServer, ServerConfig, ServerServices, StatsService,
    TournamentConfigInput, TournamentManager, TournamentWsEnvelope, TournamentWsEvent,
};
use poker_tournaments::{
    BlindSpeed, BountyMode, PayoutScheme, TournamentEntryMode, TournamentStartMode,
};
use ring::digest::{digest, SHA256};
use serde_json::{json, Value};

const FIXED_NOW_SECS: u64 = 1_766_500_000;
const FIXED_NOW_MS: u64 = FIXED_NOW_SECS * 1_000;
const FIXED_FAIRNESS_HASH: &str =
    "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let out_dir = parse_out_dir(std::env::args().skip(1).collect())?;
    let proto_dir = out_dir.join("proto");
    let json_dir = out_dir.join("json");
    fs::create_dir_all(&proto_dir)?;
    fs::create_dir_all(&json_dir)?;

    let mut artifacts: BTreeMap<String, Vec<u8>> = BTreeMap::new();

    // 1. Binary Protobuf v3 wire envelopes.
    for (name, bytes) in build_proto_goldens() {
        artifacts.insert(format!("proto/{name}"), bytes);
    }

    // 2. JSON REST & Tournament WS envelopes.
    for (name, value) in build_json_goldens()? {
        let mut pretty = serde_json::to_vec_pretty(&value)?;
        pretty.push(b'\n');
        artifacts.insert(format!("json/{name}"), pretty);
    }

    let mut manifest_files = Vec::with_capacity(artifacts.len());
    for (rel_path, bytes) in &artifacts {
        let dest = out_dir.join(rel_path);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&dest, bytes)?;
        let sha = hex_lower(digest(&SHA256, bytes).as_ref());
        manifest_files.push(json!({
            "path": rel_path,
            "sha256": sha,
            "bytes": bytes.len(),
        }));
    }

    let manifest = json!({
        "schema_version": 1,
        "generated_at_secs": FIXED_NOW_SECS,
        "files": manifest_files,
    });
    let mut manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
    manifest_bytes.push(b'\n');
    fs::write(out_dir.join("manifest.json"), manifest_bytes)?;

    println!(
        "Exported {} contract golden files to {}",
        artifacts.len(),
        out_dir.display()
    );
    Ok(())
}

fn parse_out_dir(args: Vec<String>) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let mut out = PathBuf::from("contracts/v1");
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--out" => {
                let next = args
                    .get(i + 1)
                    .ok_or("missing path argument after --out")?;
                out = PathBuf::from(next);
                i += 2;
            }
            other => return Err(format!("unknown argument: {other}").into()),
        }
    }
    Ok(out)
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn build_proto_goldens() -> Vec<(&'static str, Vec<u8>)> {
    let join = ClientEnvelope {
        client_msg_id: 1,
        payload: Some(ClientPayload::Join(JoinOrResume {
            table_id: "tbl-7001".to_owned(),
            auth_jwt: "contract.golden.jwt".to_owned(),
            last_seen_server_seq: 42,
            take_over: false,
            client_protocol_version: 1,
        })),
    };

    let action = ClientEnvelope {
        client_msg_id: 2,
        payload: Some(ClientPayload::Action(PlayerAction {
            hand_id: 1001,
            turn_token: 17,
            action_kind: ActionKind::RaiseTo,
            amount: 600,
        })),
    };

    let chat = ClientEnvelope {
        client_msg_id: 3,
        payload: Some(ClientPayload::Chat(ChatCommand {
            content: Some(ChatContent::PresetReactionId(4)),
            target_seat: Some(3),
        })),
    };

    let snapshot = ServerEnvelope {
        server_seq: 55,
        server_time_ms: FIXED_NOW_MS,
        payload: Some(ServerPayload::Snapshot(TableSnapshot {
            table_id: "tbl-7001".to_owned(),
            table_name: "PLO4 High Society".to_owned(),
            variant: GameVariant::Plo4,
            max_seats: 6,
            small_blind: 25,
            big_blind: 50,
            ante: 10,
            hand_id: 1001,
            street: ProtoStreet::RitConsent,
            dealer_seat: 0,
            acting_seat: Some(2),
            turn_token: 18,
            turn_remaining_ms: 7_500,
            is_disconnect_grace: false,
            is_paused: false,
            is_double_board: false,
            board_a: vec![12, 24, 36], // Ac, Kd, Qh
            board_b: vec![],
            pots: vec![
                PotView {
                    amount: 2_400,
                    eligible_seats: vec![0, 2, 4],
                },
                PotView {
                    amount: 800,
                    eligible_seats: vec![0, 2],
                },
            ],
            seats: vec![
                SeatView {
                    seat: 0,
                    user_id: 101,
                    display_name: "Alice".to_owned(),
                    stack: 0,
                    street_bet: 1_200,
                    status: SeatStatus::AllIn,
                    hole_cards: vec![51, 50, 49, 48], // Viewer's 4 PLO4 hole cards
                    hole_card_count: 4,
                    signal: SignalQuality::Good,
                    timebank_remaining_ms: 30_000,
                    is_straddling: false,
                    avatar_id: "avatar_ace".to_owned(),
                    equity_bps: Some(6_150),
                    timebank_chips: 3,
                },
                SeatView {
                    seat: 2,
                    user_id: 102,
                    display_name: "Bob".to_owned(),
                    stack: 1_850,
                    street_bet: 1_200,
                    status: SeatStatus::AllIn,
                    hole_cards: vec![], // Strictly redacted opponent cards
                    hole_card_count: 4,
                    signal: SignalQuality::Fair,
                    timebank_remaining_ms: 15_000,
                    is_straddling: true,
                    avatar_id: "avatar_king".to_owned(),
                    equity_bps: Some(3_850),
                    timebank_chips: 2,
                },
            ],
            current_bet: 1_200,
            min_raise_to: 2_400,
            waitlist_user_ids: vec![201, 202],
            rit_offered: true,
            rit_remaining_ms: 6_200,
            rabbit_hunt_available: false,
            allow_utg_straddle: true,
            allow_mississippi_straddle: true,
            viewer_straddle_opt_in: false,
            is_all_in_runout: false,
            post_hand_remaining_ms: 0,
            is_timebank_active: false,
            is_roe: false,
            require_buyin_approval: true,
            pending_buyin_request_count: 1,
            timebank_chip_ms: 15_000,
            viewer_pre_action: PreActionKind::PreActionCall,
            viewer_pre_action_amount: 1_200,
            fairness_hash: FIXED_FAIRNESS_HASH.to_owned(),
            viewer_rathole_min_buyin: 1_500,
            viewer_rathole_expires_at_ms: FIXED_NOW_MS + 1_800_000,
            table_created_at_ms: FIXED_NOW_MS - 3_600_000,
            rit_choices: vec![
                RitSeatChoice {
                    seat: 0,
                    choice: RitChoiceKind::Twice,
                },
                RitSeatChoice {
                    seat: 2,
                    choice: RitChoiceKind::Pending,
                },
            ],
            rit_decision: RitDecisionKind::None,
        })),
    };

    let delta_deal = ServerEnvelope {
        server_seq: 56,
        server_time_ms: FIXED_NOW_MS + 1_000,
        payload: Some(ServerPayload::Delta(TableDelta {
            hand_id: 1002,
            kind: Some(TableDeltaKind::Deal(DealEvent {
                street: ProtoStreet::Preflop,
                board_a_cards: vec![],
                board_b_cards: vec![],
                viewer_hole_cards: vec![51, 38, 25, 12],
                dealer_seat: 1,
                next_actor_seat: Some(3),
                turn_remaining_ms: 20_000,
                turn_token: 22,
                is_bomb_pot: false,
                is_double_board: false,
                pot_total: 135,
                fairness_hash: FIXED_FAIRNESS_HASH.to_owned(),
            })),
        })),
    };

    let delta_action = ServerEnvelope {
        server_seq: 57,
        server_time_ms: FIXED_NOW_MS + 2_500,
        payload: Some(ServerPayload::Delta(TableDelta {
            hand_id: 1002,
            kind: Some(TableDeltaKind::ActionApplied(ActionApplied {
                seat: 3,
                action_kind: ActionKind::RaiseTo,
                amount: 175,
                new_stack: 4_825,
                pot_total: 310,
                next_actor_seat: Some(4),
                turn_remaining_ms: 20_000,
                is_auto_action: false,
            })),
        })),
    };

    let delta_rit = ServerEnvelope {
        server_seq: 58,
        server_time_ms: FIXED_NOW_MS + 3_000,
        payload: Some(ServerPayload::Delta(TableDelta {
            hand_id: 1002,
            kind: Some(TableDeltaKind::RitOffer(RitOfferEvent {
                timeout_ms: 8_000,
                eligible_seats: vec![0, 2],
                is_resolved: true,
                accepted: true,
                choices: vec![
                    RitSeatChoice {
                        seat: 0,
                        choice: RitChoiceKind::Twice,
                    },
                    RitSeatChoice {
                        seat: 2,
                        choice: RitChoiceKind::Twice,
                    },
                ],
            })),
        })),
    };

    let delta_award = ServerEnvelope {
        server_seq: 59,
        server_time_ms: FIXED_NOW_MS + 4_500,
        payload: Some(ServerPayload::Delta(TableDelta {
            hand_id: 1002,
            kind: Some(TableDeltaKind::DoubleBoardAward(DoubleBoardAwardEvent {
                awards: vec![
                    BoardPotAward {
                        board_index: 0,
                        pot_index: 0,
                        winner_seats: vec![0],
                        amount_each: 1_201,
                        odd_chip_seat: Some(0),
                        hand_description: "Full House, Aces full of Kings".to_owned(),
                        winning_cards: vec![51, 38, 25, 12, 37],
                    },
                    BoardPotAward {
                        board_index: 1,
                        pot_index: 0,
                        winner_seats: vec![2],
                        amount_each: 1_200,
                        odd_chip_seat: None,
                        hand_description: "Nut Flush, Ace-high".to_owned(),
                        winning_cards: vec![49, 45, 42, 40, 39],
                    },
                ],
                revealed_hands: vec![
                    RevealedHand {
                        seat: 0,
                        cards: vec![51, 50, 49, 48],
                    },
                    RevealedHand {
                        seat: 2,
                        cards: vec![47, 46, 45, 44],
                    },
                ],
                post_hand_timeout_ms: 4_000,
            })),
        })),
    };

    let action_ack = ServerEnvelope {
        server_seq: 60,
        server_time_ms: FIXED_NOW_MS + 5_000,
        payload: Some(ServerPayload::ActionAck(ActionAck {
            client_msg_id: 2,
            hand_id: 1001,
            turn_token: 17,
            accepted: true,
            duplicate: false,
            reason: ActionRejectReason::None,
        })),
    };

    let seed_ceremony = ServerEnvelope {
        server_seq: 61,
        server_time_ms: FIXED_NOW_MS + 6_000,
        payload: Some(ServerPayload::SeedCeremony(SeedCeremonyEvent {
            hand_id: 1003,
            phase: SeedCeremonyPhase::SeedCeremonyReveal,
            server_commit: vec![0xAB; 32],
            client_commits: vec![
                SeatSeedCommit {
                    seat: 0,
                    client_commit: vec![0x11; 32],
                },
                SeatSeedCommit {
                    seat: 2,
                    client_commit: vec![0x22; 32],
                },
            ],
        })),
    };

    let snapshot_plo5 = ServerEnvelope {
        server_seq: 62,
        server_time_ms: FIXED_NOW_MS + 7_000,
        payload: Some(ServerPayload::Snapshot(TableSnapshot {
            table_id: "tbl-7005".to_owned(),
            table_name: "PLO5 High Society".to_owned(),
            variant: GameVariant::Plo5,
            max_seats: 6,
            small_blind: 25,
            big_blind: 50,
            ante: 0,
            hand_id: 1004,
            street: ProtoStreet::Flop,
            dealer_seat: 0,
            acting_seat: Some(2),
            turn_token: 25,
            turn_remaining_ms: 15_000,
            is_disconnect_grace: false,
            is_paused: false,
            is_double_board: false,
            board_a: vec![12, 24, 36], // Ac, Kd, Qh
            board_b: vec![],
            pots: vec![PotView {
                amount: 600,
                eligible_seats: vec![0, 2],
            }],
            seats: vec![
                SeatView {
                    seat: 0,
                    user_id: 101,
                    display_name: "Alice".to_owned(),
                    stack: 4_700,
                    street_bet: 300,
                    status: SeatStatus::Active,
                    hole_cards: vec![51, 50, 49, 48, 47], // Viewer's 5 PLO5 hole cards
                    hole_card_count: 5,
                    signal: SignalQuality::Good,
                    timebank_remaining_ms: 30_000,
                    is_straddling: false,
                    avatar_id: "avatar_ace".to_owned(),
                    equity_bps: None,
                    timebank_chips: 3,
                },
                SeatView {
                    seat: 2,
                    user_id: 102,
                    display_name: "Bob".to_owned(),
                    stack: 4_700,
                    street_bet: 300,
                    status: SeatStatus::Active,
                    hole_cards: vec![], // Strictly redacted opponent cards
                    hole_card_count: 5,
                    signal: SignalQuality::Good,
                    timebank_remaining_ms: 30_000,
                    is_straddling: false,
                    avatar_id: "avatar_king".to_owned(),
                    equity_bps: None,
                    timebank_chips: 3,
                },
            ],
            current_bet: 300,
            min_raise_to: 600,
            waitlist_user_ids: vec![],
            rit_offered: false,
            rit_remaining_ms: 0,
            rabbit_hunt_available: false,
            allow_utg_straddle: true,
            allow_mississippi_straddle: false,
            viewer_straddle_opt_in: false,
            is_all_in_runout: false,
            post_hand_remaining_ms: 0,
            is_timebank_active: false,
            is_roe: false,
            require_buyin_approval: false,
            pending_buyin_request_count: 0,
            timebank_chip_ms: 15_000,
            viewer_pre_action: PreActionKind::PreActionNone,
            viewer_pre_action_amount: 0,
            fairness_hash: FIXED_FAIRNESS_HASH.to_owned(),
            viewer_rathole_min_buyin: 0,
            viewer_rathole_expires_at_ms: 0,
            table_created_at_ms: FIXED_NOW_MS - 1_800_000,
            rit_choices: vec![],
            rit_decision: RitDecisionKind::None,
        })),
    };

    vec![
        ("client_join_or_resume.bin", join.encode_to_vec()),
        ("client_player_action.bin", action.encode_to_vec()),
        ("client_chat_command.bin", chat.encode_to_vec()),
        ("server_table_snapshot_plo4_rit.bin", snapshot.encode_to_vec()),
        ("server_table_snapshot_plo5.bin", snapshot_plo5.encode_to_vec()),
        ("server_delta_deal_event.bin", delta_deal.encode_to_vec()),
        ("server_delta_action_applied.bin", delta_action.encode_to_vec()),
        ("server_delta_rit_offer.bin", delta_rit.encode_to_vec()),
        ("server_delta_double_board_award.bin", delta_award.encode_to_vec()),
        ("server_action_ack.bin", action_ack.encode_to_vec()),
        ("server_seed_ceremony.bin", seed_ceremony.encode_to_vec()),
    ]
}

fn build_json_goldens() -> Result<Vec<(&'static str, Value)>, Box<dyn std::error::Error>> {
    // 1. Remote config default (fixed generated_at_secs).
    let mut server_cfg = ServerConfig::local_dev("127.0.0.1:0");
    server_cfg.public_base_url = Some("https://api.acekicker.app".to_owned());
    let remote_config_default = build_base_remote_config_json(&server_cfg, 1, FIXED_NOW_SECS);

    // 2. Player stats (Free redacted vs Pro full) built from real deterministic poker-core hands.
    let (stats_free, stats_pro) = build_stats_goldens()?;

    // 3. Tournament lobby (Member vs Director isolation & hidden Club Pool).
    let (lobby_member, lobby_director) = build_tournament_lobby_goldens()?;

    // 4. Notifications inbox (action_required + ephemeral FYI + resolved_at_secs).
    let notifications_inbox = build_notifications_golden()?;

    // 5. Tournament WS events (including pending_entries).
    let tournament_ws_events = build_tournament_ws_events_golden();

    Ok(vec![
        ("remote_config_default.json", remote_config_default),
        ("stats_me_free.json", stats_free),
        ("stats_me_pro.json", stats_pro),
        ("tournament_lobby_member.json", lobby_member),
        ("tournament_lobby_director.json", lobby_director),
        ("notifications_inbox.json", notifications_inbox),
        ("tournament_ws_events.json", tournament_ws_events),
    ])
}

fn build_stats_goldens() -> Result<(Value, Value), Box<dyn std::error::Error>> {
    let stats_svc = StatsService::new(None);
    let hands = generate_sample_nlh_hands(40);
    for rec in &hands {
        stats_svc.ingest_hand_in_memory(rec, "cash");
    }

    let stats_cfg = RemoteStatsConfig {
        enabled: true,
        opponent_hud_enabled: true,
        min_hands_for_archetype: 20,
        min_hands_for_reliable: 30,
        ..RemoteStatsConfig::default()
    };

    let free = block_on(stats_svc.get_self_stats(
        101,
        Some(7),
        None,
        None,
        &stats_cfg,
        FIXED_NOW_SECS,
    ))
    .map_err(|e| format!("free stats failed: {e:?}"))?;

    block_on(stats_svc.activate_trial(101, &stats_cfg, FIXED_NOW_SECS))
        .map_err(|e| format!("activate_trial failed: {e:?}"))?;

    let pro = block_on(stats_svc.get_self_stats(
        101,
        Some(7),
        None,
        None,
        &stats_cfg,
        FIXED_NOW_SECS,
    ))
    .map_err(|e| format!("pro stats failed: {e:?}"))?;

    Ok((serde_json::to_value(&free)?, serde_json::to_value(&pro)?))
}

fn generate_sample_nlh_hands(target_hands: usize) -> Vec<CompletedHandRecord> {
    let cfg = TableConfig {
        variant: Variant::Nlh,
        max_seats: 6,
        small_blind: 10,
        big_blind: 20,
        ante: 0,
        big_blind_ante: false,
        min_buyin: 400,
        max_buyin: 4_000,
        action_clock_ms: Some(15_000),
        timebank_initial_ms: 30_000,
        timebank_max_chips: 3,
        timebank_replenish_hands: 10,
        disconnect_grace_ms: 25_000,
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
    };
    let mut table = TableState::new(TableId(9_001), Some(ClubId(7)), cfg).unwrap();
    for seat in 0..4u8 {
        apply(
            &mut table,
            EngineCommand::SeatPlayer {
                player_id: UserId(101 + u64::from(seat)),
                display_name: format!("Player{}", seat + 1),
                seat,
                buyin: 2_000,
                now_ms: FIXED_NOW_MS,
            },
        )
        .unwrap();
    }

    let mut rng = ChaCha20Rng::from_seed([0x5A; 32]);
    let mut completed = Vec::with_capacity(target_hands);
    let mut grant_seq = 1u64;

    for hand_idx in 0..target_hands {
        let ts = FIXED_NOW_MS + (hand_idx as u64) * 30_000;
        // Top up any short stacks so every seat plays every hand.
        for seat in 0..4usize {
            let topup = table.seats[seat].as_ref().and_then(|s| {
                if s.stack < 1_200 {
                    Some((s.player_id, 2_000 - s.stack))
                } else {
                    None
                }
            });
            if let Some((player_id, delta)) = topup {
                let _ = apply(
                    &mut table,
                    EngineCommand::ApplyStackGrant {
                        player_id,
                        amount: delta,
                        grant_id: poker_core::GrantId(grant_seq),
                        source: poker_core::StackGrantSource::External,
                        now_ms: ts,
                    },
                );
                grant_seq += 1;
            }
        }

        let mut hand_seed = [0u8; 32];
        hand_seed[..4].copy_from_slice(&rng.next_u32().to_le_bytes());
        hand_seed[4..8].copy_from_slice(&rng.next_u32().to_le_bytes());
        hand_seed[8..12].copy_from_slice(&rng.next_u32().to_le_bytes());
        hand_seed[12..16].copy_from_slice(&rng.next_u32().to_le_bytes());
        let events = apply(
            &mut table,
            EngineCommand::StartHand {
                rng_seed: hand_seed,
                force_bomb_pot: false,
                now_ms: ts,
            },
        )
        .unwrap();
        let mut hand_rec = events
            .into_iter()
            .find_map(|e| match e {
                EngineEvent::HandCompleted(r) => Some(r),
                _ => None,
            });

        let mut step = 0u64;
        while hand_rec.is_none() && table.phase == TablePhase::Betting && step < 80 {
            step += 1;
            let Some(h) = &table.hand else { break };
            let Some(actor_seat) = h.acting_seat else {
                break;
            };
            let actor_state = table.seats[actor_seat as usize].as_ref().unwrap();
            let actor = actor_state.player_id;
            let my_street_bet = actor_state.street_bet;
            let actor_stack = actor_state.stack;
            let to_call = h.current_bet.saturating_sub(my_street_bet);
            let roll = rng.next_u32() % 100;
            let action = if h.street == Street::Preflop {
                if to_call == 0 {
                    if roll < 45 {
                        BetAction::RaiseTo(h.current_bet + 40)
                    } else {
                        BetAction::Check
                    }
                } else if roll < 22 {
                    BetAction::Fold
                } else if roll < 68 {
                    BetAction::Call
                } else {
                    let raise_to = h.current_bet.saturating_add(h.min_raise_increment.max(20));
                    if raise_to < my_street_bet.saturating_add(actor_stack) {
                        BetAction::RaiseTo(raise_to)
                    } else {
                        BetAction::Call
                    }
                }
            } else if to_call == 0 {
                if roll < 40 && actor_stack >= 40 {
                    let bet = (my_street_bet + 40).min(actor_stack);
                    BetAction::Bet(bet)
                } else {
                    BetAction::Check
                }
            } else if roll < 28 {
                BetAction::Fold
            } else if roll < 82 {
                BetAction::Call
            } else {
                let raise_to = h.current_bet.saturating_add(h.min_raise_increment.max(20));
                if raise_to < my_street_bet.saturating_add(actor_stack) {
                    BetAction::RaiseTo(raise_to)
                } else {
                    BetAction::Call
                }
            };

            let turn_token = h.turn_token;
            let evs = apply(
                &mut table,
                EngineCommand::PlayerAction {
                    player_id: actor,
                    turn_token,
                    action,
                    now_ms: ts + step * 500,
                },
            )
            .unwrap_or_else(|_| {
                let fallback = if to_call == 0 {
                    BetAction::Check
                } else {
                    BetAction::Call
                };
                apply(
                    &mut table,
                    EngineCommand::PlayerAction {
                        player_id: actor,
                        turn_token,
                        action: fallback,
                        now_ms: ts + step * 500,
                    },
                )
                .unwrap()
            });
            if let Some(r) = evs.into_iter().find_map(|e| match e {
                EngineEvent::HandCompleted(r) => Some(r),
                _ => None,
            }) {
                hand_rec = Some(r);
            }
        }

        // Occasionally have winner voluntarily show cards if ended pre-showdown.
        if let Some(rec) = hand_rec {
            if table
                .seats
                .iter()
                .flatten()
                .any(|s| s.player_id == UserId(101))
            {
                let _ = apply(
                    &mut table,
                    EngineCommand::ShowCards {
                        player_id: UserId(101),
                        mask: ShowMask::Both,
                        now_ms: ts + 25_000,
                    },
                );
            }
            completed.push(rec);
        }
    }

    completed
}

fn build_tournament_lobby_goldens() -> Result<(Value, Value), Box<dyn std::error::Error>> {
    let services = ServerServices::in_memory().0;
    let handle = PokerServer::start("127.0.0.1:0", services)?;
    let cfg = Arc::new(ServerConfig::local_dev("127.0.0.1:0"));
    let remote_config = Arc::new(RemoteConfigService::new(None));
    let notif_store = Arc::new(InMemoryNotificationStore::default());
    let notif_hub = Arc::new(NotificationHub::new(
        notif_store,
        Arc::new(NoopPushDispatcher),
    ));
    let mgr = TournamentManager::new(
        handle.clone(),
        Arc::clone(&cfg),
        Arc::clone(&remote_config),
        notif_hub,
        None,
        None,
    );

    let (member_val, director_val) = block_on(async {
        remote_config
            .update_patch(
                &cfg,
                json!({
                    "tournaments": {
                        "enabled": true,
                        "max_players": 90,
                        "max_tables_per_tournament": 10
                    }
                }),
                Some("export_contract_goldens"),
            )
            .await?;

        let created = mgr
            .create_tournament(
                7,
                1,
                CreateTournamentInput {
                    name: "Friday Night PKO Championship".to_owned(),
                    config: TournamentConfigInput {
                        variant: "Nlh".to_owned(),
                        table_size: 9,
                        min_players: 2,
                        max_players: 18,
                        starting_stack: 10_000,
                        buyin_chips: 1_000,
                        start_mode: TournamentStartMode::Sng,
                        scheduled_start_ms: None,
                        timezone: None,
                        entry_mode: TournamentEntryMode::Reentry,
                        max_reentries: 2,
                        late_reg_levels: 4,
                        rebuy_levels: 0,
                        rebuy_chips: 0,
                        addon_chips: 0,
                        addon_cost_chips: 0,
                        bounty_mode: BountyMode::Progressive,
                        bounty_chips: 200,
                        blind_speed: BlindSpeed::Regular,
                        blind_levels: vec![],
                        payout_scheme: PayoutScheme::Top3,
                        action_clock_ms: 20_000,
                        timebank_initial_ms: 15_000,
                        timebank_max_chips: 3,
                        require_approval: true,
                        club_pool_entry_bps: 500,
                        allow_guest_link: true,
                    },
                },
            )
            .await
            .map_err(|e| format!("create_tournament failed: {e}"))?;
        let tid = created["id"]
            .as_i64()
            .ok_or("missing tournament id")?;

        // Director registers player 101 directly (populates prize_pool, bounty_pool, club_pool).
        mgr.register_player(7, tid, 101, "Alice".to_owned(), true)
            .await
            .map_err(|e| format!("register 101 failed: {e}"))?;

        // Regular member player 102 requests registration (pending approval + admin-only event).
        mgr.register_player(7, tid, 102, "Bob".to_owned(), false)
            .await
            .map_err(|e| format!("register 102 failed: {e}"))?;

        let mut member = mgr
            .get_tournament_lobby(7, tid, 103, false)
            .await
            .map_err(|e| format!("member lobby failed: {e}"))?;
        let mut director = mgr
            .get_tournament_lobby(7, tid, 1, true)
            .await
            .map_err(|e| format!("director lobby failed: {e}"))?;

        normalize_tournament_lobby(&mut member);
        normalize_tournament_lobby(&mut director);
        Ok::<_, Box<dyn std::error::Error>>((member, director))
    })?;

    handle.shutdown();
    Ok((member_val, director_val))
}

fn normalize_tournament_lobby(v: &mut Value) {
    if let Some(obj) = v.as_object_mut() {
        obj.insert("invite_code".to_owned(), json!("ACEKICK1"));
        obj.insert("created_at_ms".to_owned(), json!(FIXED_NOW_MS));
        obj.insert("updated_at_ms".to_owned(), json!(FIXED_NOW_MS));
        if let Some(first_dur_secs) = obj
            .get("blind_levels")
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
            .and_then(|lvl| lvl.get("duration_secs"))
            .and_then(Value::as_u64)
        {
            obj.insert(
                "level_remaining_ms".to_owned(),
                json!(first_dur_secs * 1_000),
            );
        }
        if let Some(events) = obj.get_mut("events").and_then(Value::as_array_mut) {
            for ev in events.iter_mut() {
                if let Some(eo) = ev.as_object_mut() {
                    let eid = eo.get("id").and_then(Value::as_u64).unwrap_or(1);
                    eo.insert(
                        "created_at_ms".to_owned(),
                        json!(FIXED_NOW_MS + eid.saturating_sub(1) * 1_000),
                    );
                }
            }
        }
    }
}

fn build_notifications_golden() -> Result<Value, Box<dyn std::error::Error>> {
    let store = InMemoryNotificationStore::default();
    let notifications: Vec<NotificationRecord> = block_on(async {
        store
            .insert_notification(NewNotification {
                user_id: 1,
                kind: "CLUB_JOIN_REQUEST".to_owned(),
                club_id: Some(7),
                table_id: None,
                title: "Join Request".to_owned(),
                body: "Charlie requested to join Friday Night Club.".to_owned(),
                payload_json: json!({ "applicant_user_id": 203 }),
                created_at_secs: FIXED_NOW_SECS as i64 - 300,
            })
            .await?;

        store
            .insert_notification(NewNotification {
                user_id: 1,
                kind: "TABLE_BUYIN_REQUEST".to_owned(),
                club_id: Some(7),
                table_id: Some(9_001),
                title: "Buy-In Approval".to_owned(),
                body: "Alice requested 2,000 Play Chips at PLO4 High Society.".to_owned(),
                payload_json: json!({ "requester_user_id": 101, "amount": 2_000 }),
                created_at_secs: FIXED_NOW_SECS as i64 - 600,
            })
            .await?;

        store
            .resolve_by_table(
                9_001,
                vec!["TABLE_BUYIN_REQUEST".to_owned()],
                Some(1),
                "Approved".to_owned(),
                FIXED_NOW_SECS as i64 - 120,
            )
            .await?;

        store
            .insert_notification(NewNotification {
                user_id: 1,
                kind: "CLUB_TABLE_STARTED".to_owned(),
                club_id: Some(7),
                table_id: Some(9_001),
                title: "Table Open".to_owned(),
                body: "PLO4 High Society (25/50) is now running.".to_owned(),
                payload_json: json!({ "variant": "Plo4" }),
                created_at_secs: FIXED_NOW_SECS as i64 - 60,
            })
            .await?;

        let (list, _, _) = store.list_notifications_with_counts(1, 40).await?;
        Ok::<_, String>(list)
    })?;

    // Compute badge counts deterministically at FIXED_NOW_SECS using the exact
    // ephemeral TTL rule (so the golden never drifts with wall-clock time).
    let ephemeral_cutoff = (FIXED_NOW_SECS as i64).saturating_sub(EPHEMERAL_FYI_BADGE_TTL_SECS);
    let mut unread_count = 0u64;
    let mut action_required_count = 0u64;
    for item in &notifications {
        if item.is_read || item.resolved_at_secs.is_some() {
            continue;
        }
        if !is_ephemeral_fyi_kind(&item.kind) || item.created_at_secs >= ephemeral_cutoff {
            unread_count += 1;
        }
        if item.action_required {
            action_required_count += 1;
        }
    }

    Ok(json!({
        "unread_count": unread_count,
        "action_required_count": action_required_count,
        "notifications": notifications,
    }))
}

fn build_tournament_ws_events_golden() -> Value {
    let tid = 42u64;
    let envelopes = vec![
        TournamentWsEnvelope::new(
            1,
            FIXED_NOW_MS,
            tid,
            TournamentWsEvent::TournamentHudUpdate {
                status: "running".to_owned(),
                current_level: 3,
                current_level_idx: 2,
                is_break: false,
                small_blind: 100,
                big_blind: 200,
                ante: 200,
                big_blind_ante: true,
                next_small_blind: Some(150),
                next_big_blind: Some(300),
                next_ante: Some(300),
                next_big_blind_ante: Some(true),
                level_remaining_ms: 420_000,
                players_remaining: 14,
                total_entries: 18,
                active_tables: 2,
                avg_stack: 12_857,
                prize_pool_chips: 13_500,
                late_reg_closed: false,
                hand_for_hand: false,
                paid_places: 3,
                pending_entries: 2,
            },
        ),
        TournamentWsEnvelope::new(
            2,
            FIXED_NOW_MS + 1_000,
            tid,
            TournamentWsEvent::TournamentTableMoved {
                user_id: 104,
                from_table_id: 9_102,
                from_seat: 5,
                to_table_id: 9_101,
                to_table_number: 1,
                to_seat: 7,
                stack_chips: 9_450,
                is_final_table: false,
                reason: "balance".to_owned(),
            },
        ),
        TournamentWsEnvelope::new(
            3,
            FIXED_NOW_MS + 2_000,
            tid,
            TournamentWsEvent::TournamentBreakStarted {
                duration_secs: 300,
                remaining_ms: 300_000,
                manual: false,
                message: "5-minute break.".to_owned(),
            },
        ),
        TournamentWsEnvelope::new(
            4,
            FIXED_NOW_MS + 3_000,
            tid,
            TournamentWsEvent::TournamentBreakEnded {
                current_level: 4,
                small_blind: 150,
                big_blind: 300,
                ante: 300,
                big_blind_ante: true,
            },
        ),
        TournamentWsEnvelope::new(
            5,
            FIXED_NOW_MS + 4_000,
            tid,
            TournamentWsEvent::TournamentAnnouncement {
                message: "Final table starts in 2 minutes.".to_owned(),
                actor_user_id: 1,
            },
        ),
        TournamentWsEnvelope::new(
            6,
            FIXED_NOW_MS + 5_000,
            tid,
            TournamentWsEvent::TournamentEliminated {
                user_id: 109,
                display_name: "Dave".to_owned(),
                table_id: 9_101,
                seat: 3,
                finish_rank: Some(4),
                eliminated_by: vec![101],
                bounty_locked_chips: 100,
                bounty_head_added_chips: 100,
                players_remaining: 3,
                can_reenter: false,
            },
        ),
        TournamentWsEnvelope::new(
            7,
            FIXED_NOW_MS + 6_000,
            tid,
            TournamentWsEvent::TournamentFinished {
                winner_user_id: 101,
                winner_display_name: "Alice".to_owned(),
                winner_payout_chips: 6_750,
                winner_bounties_won_chips: 1_100,
                prize_pool_chips: 13_500,
                total_entries: 18,
            },
        ),
    ];
    serde_json::to_value(envelopes).expect("serialize tournament ws events")
}
