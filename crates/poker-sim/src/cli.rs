//! Command-line interface for `poker-sim play`, `poker-sim bench`, and `poker-sim chaos`.

use std::io::{self, BufRead, Write};
use std::net::SocketAddr;
use std::time::Duration;

use poker_core::{
    apply, project_view, BetAction, ClubId, EngineCommand, ProjectedHoleCards, ShowMask,
    TableConfig, TableId, TablePhase, TableState, UserId, Variant,
};
use poker_eval::ChaCha20Rng;
use poker_proto::{
    ActionKind, ChatCommand, ChatContent, ClientPayload, GameVariant, PlayerAction, PotView,
    RabbitHuntCmd, RitResponse, SeatStatus, SeatView, ShowCardsCmd, ShowMask as ProtoShowMask,
    SignalQuality, Street, TableSnapshot,
};

use crate::arena::{
    run_bench_arena, run_local_chaos_suite, BenchConfig, ChaosRunConfig,
};
use crate::bot::PokerBot;
use crate::chaos::{ChaosConfig, ResilientWsClient};
use crate::renderer::render_ascii_table;

/// Parsed CLI subcommand for `poker-sim`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SimCommand {
    /// Interactive terminal client (`poker-sim play`).
    Play {
        /// Optional `PokerServer` WebSocket address (`127.0.0.1:PORT`). When `None`, runs an interactive local sandbox table.
        addr: Option<SocketAddr>,
        /// Target table ID or 6-char room code.
        table_id: String,
        /// Authenticated user ID.
        user_id: u64,
        /// Optional JWT string.
        auth_jwt: String,
    },
    /// Automated NLH + PLO4 bot arena (`poker-sim bench`).
    Bench {
        /// Concurrent tables to simulate.
        tables: usize,
        /// Hands per table.
        hands: usize,
        /// Seats per table (`2..=9`).
        seats: u8,
    },
    /// Poor-network chaos suite (`poker-sim chaos`).
    Chaos {
        /// Total hands to run.
        hands: usize,
        /// Packet drop probability (`0..=100`).
        drop_pct: u8,
    },
    /// Print CLI help message.
    Help,
}

/// Parses CLI arguments (excluding binary name) into a [`SimCommand`].
pub fn parse_args<I, S>(args: I) -> Result<SimCommand, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let items: Vec<String> = args.into_iter().map(|s| s.as_ref().to_owned()).collect();
    if items.is_empty() {
        return Ok(SimCommand::Help);
    }

    match items[0].as_str() {
        "help" | "--help" | "-h" => Ok(SimCommand::Help),
        "play" => {
            let mut addr: Option<SocketAddr> = None;
            let mut table_id = "tbl-demo-01".to_owned();
            let mut user_id = 1u64;
            let mut auth_jwt = "dev-jwt-token".to_owned();
            let mut i = 1;
            while i < items.len() {
                match items[i].as_str() {
                    "--addr" => {
                        i += 1;
                        let val = items.get(i).ok_or("--addr requires HOST:PORT")?;
                        addr = Some(
                            val.parse::<SocketAddr>()
                                .map_err(|e| format!("invalid --addr '{val}': {e}"))?,
                        );
                    }
                    "--table" => {
                        i += 1;
                        table_id = items.get(i).ok_or("--table requires TABLE_ID")?.clone();
                    }
                    "--user" => {
                        i += 1;
                        let val = items.get(i).ok_or("--user requires numeric USER_ID")?;
                        user_id = val
                            .parse::<u64>()
                            .map_err(|e| format!("invalid --user '{val}': {e}"))?;
                    }
                    "--jwt" => {
                        i += 1;
                        auth_jwt = items.get(i).ok_or("--jwt requires TOKEN")?.clone();
                    }
                    other => return Err(format!("unknown play flag: {other}")),
                }
                i += 1;
            }
            Ok(SimCommand::Play {
                addr,
                table_id,
                user_id,
                auth_jwt,
            })
        }
        "bench" => {
            let mut tables = 1_000usize;
            let mut hands = 2usize;
            let mut seats = 6u8;
            let mut i = 1;
            while i < items.len() {
                match items[i].as_str() {
                    "--tables" => {
                        i += 1;
                        let val = items.get(i).ok_or("--tables requires N")?;
                        tables = val
                            .parse::<usize>()
                            .map_err(|e| format!("invalid --tables '{val}': {e}"))?;
                    }
                    "--hands" => {
                        i += 1;
                        let val = items.get(i).ok_or("--hands requires N")?;
                        hands = val
                            .parse::<usize>()
                            .map_err(|e| format!("invalid --hands '{val}': {e}"))?;
                    }
                    "--seats" => {
                        i += 1;
                        let val = items.get(i).ok_or("--seats requires N")?;
                        seats = val
                            .parse::<u8>()
                            .map_err(|e| format!("invalid --seats '{val}': {e}"))?;
                    }
                    other => return Err(format!("unknown bench flag: {other}")),
                }
                i += 1;
            }
            Ok(SimCommand::Bench {
                tables,
                hands,
                seats,
            })
        }
        "chaos" => {
            let mut hands = 200usize;
            let mut drop_pct = 20u8;
            let mut i = 1;
            while i < items.len() {
                match items[i].as_str() {
                    "--hands" => {
                        i += 1;
                        let val = items.get(i).ok_or("--hands requires N")?;
                        hands = val
                            .parse::<usize>()
                            .map_err(|e| format!("invalid --hands '{val}': {e}"))?;
                    }
                    "--drop-pct" => {
                        i += 1;
                        let val = items.get(i).ok_or("--drop-pct requires 0..=100")?;
                        drop_pct = val
                            .parse::<u8>()
                            .map_err(|e| format!("invalid --drop-pct '{val}': {e}"))?;
                    }
                    other => return Err(format!("unknown chaos flag: {other}")),
                }
                i += 1;
            }
            Ok(SimCommand::Chaos { hands, drop_pct })
        }
        other => Err(format!("unknown subcommand '{other}'; try `poker-sim help`")),
    }
}

/// Prints usage text for `poker-sim`.
pub fn usage_text() -> &'static str {
    "poker-sim — Headless Poker Runtime CLI, Bot Arena & Indian Cellular Chaos Suite\n\n\
     USAGE:\n\
       poker-sim play [--addr HOST:PORT] [--table ID] [--user ID] [--jwt TOKEN]\n\
       poker-sim bench [--tables 1000] [--hands 2] [--seats 6]\n\
       poker-sim chaos [--hands 200] [--drop-pct 20]\n\
       poker-sim help\n"
}

/// Executes a parsed [`SimCommand`] from `std::env::args()`.
pub fn run_from_env() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = parse_args(args)?;
    run_command(cmd)
}

/// Executes a [`SimCommand`].
pub fn run_command(cmd: SimCommand) -> Result<(), String> {
    match cmd {
        SimCommand::Help => {
            print!("{}", usage_text());
            Ok(())
        }
        SimCommand::Bench {
            tables,
            hands,
            seats,
        } => {
            let report = run_bench_arena(BenchConfig {
                table_count: tables,
                hands_per_table: hands,
                seats_per_table: seats,
                ..BenchConfig::default()
            })?;
            println!(
                "BENCH COMPLETE: tables={}, hands={}, actions={}, elapsed={}ms, p50={}us, p99={}us, max={}us, chip_errors={}, card_leaks={}",
                report.tables_simulated,
                report.total_hands,
                report.total_actions,
                report.elapsed_ms,
                report.p50_action_us,
                report.p99_action_us,
                report.max_action_us,
                report.chip_conservation_errors,
                report.hole_card_leaks
            );
            if report.chip_conservation_errors > 0 || report.hole_card_leaks > 0 {
                return Err("benchmark invariant check failed".to_owned());
            }
            Ok(())
        }
        SimCommand::Chaos { hands, drop_pct } => {
            let report = run_local_chaos_suite(ChaosRunConfig {
                total_hands: hands,
                chaos: ChaosConfig {
                    packet_drop_pct: drop_pct.min(100),
                    ..ChaosConfig::default()
                },
                ..ChaosRunConfig::default()
            })?;
            println!(
                "CHAOS COMPLETE: hands={}, failovers={}, dup_actions_deduped={}, disconnect_graces={}, chip_errors={}, card_leaks={}, billing_errors={}",
                report.hands_completed,
                report.failovers_executed,
                report.duplicate_actions_tested,
                report.disconnect_grace_cycles,
                report.chip_conservation_errors,
                report.hole_card_leaks,
                report.double_billing_errors
            );
            if report.chip_conservation_errors > 0
                || report.hole_card_leaks > 0
                || report.double_billing_errors > 0
            {
                return Err("chaos invariant check failed".to_owned());
            }
            Ok(())
        }
        SimCommand::Play {
            addr,
            table_id,
            user_id,
            auth_jwt,
        } => match addr {
            Some(server_addr) => run_ws_interactive(server_addr, &table_id, user_id, &auth_jwt),
            None => run_local_interactive(user_id),
        },
    }
}

fn run_ws_interactive(
    addr: SocketAddr,
    table_id: &str,
    user_id: u64,
    auth_jwt: &str,
) -> Result<(), String> {
    let mut client = ResilientWsClient::connect_and_join(
        addr,
        &format!("/ws/{table_id}"),
        &addr.to_string(),
        user_id,
        table_id,
        auth_jwt,
        false,
    )
    .map_err(|e| format!("failed to connect to {addr}: {e}"))?;
    let _ = client.set_read_timeout(Some(Duration::from_millis(250)));

    let stdin = io::stdin();
    let mut lines = stdin.lock().lines();
    println!("Connected to {addr} table={table_id} as user={user_id}. Commands: fold | check | call | bet <N> | raise <N> | rit yes|no | show | rabbit | chat <msg> | quit");

    loop {
        while let Ok(_env) = client.recv_and_apply() {}

        if let Some(ref snap) = client.mirror.snapshot {
            print!(
                "{}",
                render_ascii_table(
                    snap,
                    client.mirror.viewer_seat,
                    client.mirror.last_hand_summary.as_deref()
                )
            );
        }

        print!("> ");
        let _ = io::stdout().flush();
        let Some(Ok(line)) = lines.next() else {
            break;
        };
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.is_empty() {
            continue;
        }
        match parts[0] {
            "quit" | "exit" => break,
            "fold" | "check" | "call" | "bet" | "raise" => {
                let Some(ref snap) = client.mirror.snapshot else {
                    println!("No table snapshot received yet.");
                    continue;
                };
                let (kind, amt) = match parts[0] {
                    "fold" => (ActionKind::Fold, 0),
                    "check" => (ActionKind::Check, 0),
                    "call" => (ActionKind::Call, 0),
                    "bet" => {
                        let amt = parts.get(1).and_then(|s| s.parse().ok()).unwrap_or(snap.big_blind);
                        (ActionKind::Bet, amt)
                    }
                    "raise" => {
                        let amt = parts.get(1).and_then(|s| s.parse().ok()).unwrap_or(snap.min_raise_to);
                        (ActionKind::RaiseTo, amt)
                    }
                    _ => unreachable!(),
                };
                let _ = client.send_payload(ClientPayload::Action(PlayerAction {
                    hand_id: snap.hand_id,
                    turn_token: snap.turn_token,
                    action_kind: kind,
                    amount: amt,
                }));
            }
            "rit" => {
                let accept = parts.get(1).is_some_and(|v| *v == "yes" || *v == "y");
                let hand_id = client.mirror.snapshot.as_ref().map(|s| s.hand_id).unwrap_or(0);
                let _ = client.send_payload(ClientPayload::Rit(RitResponse { hand_id, accept }));
            }
            "show" => {
                let hand_id = client.mirror.snapshot.as_ref().map(|s| s.hand_id).unwrap_or(0);
                let _ = client.send_payload(ClientPayload::ShowCards(ShowCardsCmd {
                    hand_id,
                    mask: ProtoShowMask::Both,
                    custom_mask: 0,
                }));
            }
            "rabbit" => {
                let hand_id = client.mirror.snapshot.as_ref().map(|s| s.hand_id).unwrap_or(0);
                let _ = client.send_payload(ClientPayload::RabbitHunt(RabbitHuntCmd { hand_id }));
            }
            "chat" => {
                let text = parts[1..].join(" ");
                let _ = client.send_payload(ClientPayload::Chat(ChatCommand {
                    content: Some(ChatContent::Text(text)),
                    target_seat: None,
                }));
            }
            other => println!("Unknown command '{other}'"),
        }
    }

    let _ = client.close();
    Ok(())
}

fn core_to_proto_snapshot(state: &TableState, viewer: UserId) -> TableSnapshot {
    let view = project_view(state, Some(viewer));
    let street = match view.street {
        None => Street::Waiting,
        Some(poker_core::Street::Preflop) => Street::Preflop,
        Some(poker_core::Street::Flop) => Street::Flop,
        Some(poker_core::Street::Turn) => Street::Turn,
        Some(poker_core::Street::River) => Street::River,
    };
    let pots = view
        .pots
        .iter()
        .map(|p| PotView {
            amount: p.amount,
            eligible_seats: p.eligible_seats.iter().map(|&s| u32::from(s)).collect(),
        })
        .collect();
    let seats = view
        .seats
        .iter()
        .flatten()
        .map(|s| {
            let (hole_cards, hole_card_count) = match &s.hole_cards {
                ProjectedHoleCards::NotDealt => (Vec::new(), 0),
                ProjectedHoleCards::Cards(cards) => (
                    cards.iter().filter_map(|opt| opt.map(|c| c.0)).collect(),
                    cards.len() as u32,
                ),
            };
            SeatView {
                seat: u32::from(s.seat),
                user_id: s.player_id.0,
                display_name: s.display_name.clone(),
                stack: s.stack,
                street_bet: s.street_bet,
                status: if !s.connected {
                    SeatStatus::Disconnected
                } else if s.sitting_out {
                    SeatStatus::SittingOut
                } else if s.folded {
                    SeatStatus::Folded
                } else if s.all_in {
                    SeatStatus::AllIn
                } else {
                    SeatStatus::Active
                },
                hole_cards,
                hole_card_count,
                signal: SignalQuality::Good,
                timebank_remaining_ms: s.timebank_ms as u32,
                is_straddling: false,
                avatar_id: String::new(),
                equity_bps: None,
                timebank_chips: u32::from(s.timebank_chips),
            }
        })
        .collect();

    let (viewer_pre_action, viewer_pre_action_amount) = view
        .seats
        .iter()
        .flatten()
        .find(|s| s.player_id == viewer)
        .and_then(|s| s.pre_action)
        .map_or((poker_proto::PreActionKind::PreActionNone, 0), |pa| match pa {
            poker_core::PreAction::None => (poker_proto::PreActionKind::PreActionNone, 0),
            poker_core::PreAction::CheckOrFold => {
                (poker_proto::PreActionKind::PreActionCheckOrFold, 0)
            }
            poker_core::PreAction::Check => (poker_proto::PreActionKind::PreActionCheck, 0),
            poker_core::PreAction::Call { expected_bet } => {
                (poker_proto::PreActionKind::PreActionCall, expected_bet)
            }
            poker_core::PreAction::CallAny => (poker_proto::PreActionKind::PreActionCallAny, 0),
            poker_core::PreAction::Fold => (poker_proto::PreActionKind::PreActionFold, 0),
        });

    let rit_offered = view.rit_deadline_ms.is_some();
    TableSnapshot {
        table_id: format!("tbl-{}", state.table_id.0),
        table_name: "Local Interactive Table".to_owned(),
        variant: match state.active_variant() {
            Variant::Nlh | Variant::Roe => GameVariant::Nlh,
            Variant::Plo4 => GameVariant::Plo4,
            Variant::Plo5 => GameVariant::Plo5,
        },
        max_seats: u32::from(state.config.max_seats),
        small_blind: state.config.small_blind,
        big_blind: state.config.big_blind,
        ante: state.config.ante,
        hand_id: view.current_hand_id.map(|h| h.0).unwrap_or(0),
        street,
        dealer_seat: u32::from(view.dealer_seat.unwrap_or(0)),
        acting_seat: view.acting_seat.map(u32::from),
        turn_token: view.turn_token.unwrap_or(0),
        turn_remaining_ms: 15_000,
        is_disconnect_grace: false,
        is_paused: view.paused,
        is_double_board: view.board_b.is_some(),
        board_a: view.board_a.iter().map(|c| c.0).collect(),
        board_b: view.board_b.unwrap_or_default().iter().map(|c| c.0).collect(),
        pots,
        seats,
        current_bet: view.current_bet,
        min_raise_to: view.current_bet.saturating_add(view.min_raise_increment),
        waitlist_user_ids: Vec::new(),
        rit_offered,
        rit_remaining_ms: if rit_offered { 8_000 } else { 0 },
        rabbit_hunt_available: state
            .last_hand
            .as_ref()
            .is_some_and(|lh| lh.ended_early_no_showdown && lh.rabbit_hunt_cards.is_none()),
        allow_utg_straddle: state.config.allow_utg_straddle,
        allow_mississippi_straddle: state.config.allow_mississippi_straddle,
        viewer_straddle_opt_in: false,
        is_all_in_runout: false,
        post_hand_remaining_ms: 0,
        is_timebank_active: view.is_timebank_active,
        is_roe: state.config.variant.is_roe(),
        require_buyin_approval: state.config.require_buyin_approval,
        pending_buyin_request_count: 0,
        timebank_chip_ms: state.config.timebank_initial_ms.min(u32::MAX as u64) as u32,
        viewer_pre_action,
        viewer_pre_action_amount,
        fairness_hash: view.fairness_hash.unwrap_or_default(),
        viewer_rathole_min_buyin: view.viewer_rathole_min_buyin.unwrap_or(0),
        viewer_rathole_expires_at_ms: view.viewer_rathole_expires_at_ms.unwrap_or(0),
        table_created_at_ms: 0,
        rit_choices: Vec::new(),
        rit_decision: poker_proto::schema::RitDecisionKind::None,
    }
}

fn run_local_interactive(user_id: u64) -> Result<(), String> {
    let cfg = TableConfig {
        variant: Variant::Nlh,
        max_seats: 6,
        small_blind: 50,
        big_blind: 100,
        ante: 0,
        big_blind_ante: false,
        min_buyin: 1_000,
        max_buyin: 20_000,
        action_clock_ms: Some(15_000),
        timebank_initial_ms: 30_000,
        timebank_max_chips: 3,
        timebank_replenish_hands: 10,
        disconnect_grace_ms: 25_000,
        allow_utg_straddle: true,
        allow_mississippi_straddle: false,
        allow_run_it_twice: true,
        bomb_pot_rule: None,
        allow_rabbit_hunt: true,
        require_buyin_approval: false,
        club_pool_bps: 0,
        club_pool_cap_chips: 0,
        club_pool_no_flop_no_drop: true,
        tournament_mode: false,
    };
    let mut state =
        TableState::new(TableId(1), Some(ClubId(1)), cfg).map_err(|e| format!("{e}"))?;
    let mut now_ms = 1_000u64;
    let viewer = UserId(user_id);

    apply(
        &mut state,
        EngineCommand::SeatPlayer {
            player_id: viewer,
            display_name: "You".to_owned(),
            seat: 0,
            buyin: 10_000,
            now_ms,
        },
    )
    .map_err(|e| format!("{e}"))?;

    let mut bot = PokerBot::new(2, [7u8; 32]);
    apply(
        &mut state,
        EngineCommand::SeatPlayer {
            player_id: UserId(2),
            display_name: "MumbaiBot".to_owned(),
            seat: 1,
            buyin: 10_000,
            now_ms,
        },
    )
    .map_err(|e| format!("{e}"))?;

    let mut rng = ChaCha20Rng::from_seed([42u8; 32]);
    let mut seed = [0u8; 32];
    for chunk in seed.as_chunks_mut::<4>().0 {
        chunk.copy_from_slice(&rng.next_u32().to_le_bytes());
    }
    now_ms += 100;
    apply(
        &mut state,
        EngineCommand::StartHand {
            rng_seed: seed,
            force_bomb_pot: false,
            now_ms,
        },
    )
    .map_err(|e| format!("{e}"))?;

    let stdin = io::stdin();
    let mut lines = stdin.lock().lines();
    println!("Local Sandbox Mode (no --addr provided). Commands: fold | check | call | bet <N> | raise <N> | next | show | rabbit | quit");

    loop {
        while state.phase == TablePhase::Betting {
            let Some(acting) = state.hand.as_ref().and_then(|h| h.acting_seat) else {
                break;
            };
            if acting == 0 {
                break;
            }
            let token = state.hand.as_ref().map(|h| h.turn_token).unwrap_or(0);
            let act = bot.decide_core_action(&state, acting).unwrap_or(BetAction::Call);
            now_ms += 100;
            let _ = apply(
                &mut state,
                EngineCommand::PlayerAction {
                    player_id: UserId(2),
                    turn_token: token,
                    action: act,
                    now_ms,
                },
            );
        }

        let snap = core_to_proto_snapshot(&state, viewer);
        let summary = state.last_hand_record().map(|r| {
            let winners = r.participants.iter().filter(|p| p.net_delta > 0).count();
            format!("Hand #{} complete ({} winners)", r.hand_id.0, winners)
        });
        print!("{}", render_ascii_table(&snap, Some(0), summary.as_deref()));

        print!("> ");
        let _ = io::stdout().flush();
        let Some(Ok(line)) = lines.next() else {
            break;
        };
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.is_empty() {
            continue;
        }
        now_ms += 100;
        match parts[0] {
            "quit" | "exit" => break,
            "next" => {
                for chunk in seed.as_chunks_mut::<4>().0 {
                    chunk.copy_from_slice(&rng.next_u32().to_le_bytes());
                }
                if let Err(e) = apply(
                    &mut state,
                    EngineCommand::StartHand {
                        rng_seed: seed,
                        force_bomb_pot: false,
                        now_ms,
                    },
                ) {
                    println!("Cannot start hand: {e}");
                }
            }
            "fold" | "check" | "call" | "bet" | "raise" => {
                let token = state.hand.as_ref().map(|h| h.turn_token).unwrap_or(0);
                let action = match parts[0] {
                    "fold" => BetAction::Fold,
                    "check" => BetAction::Check,
                    "call" => BetAction::Call,
                    "bet" => BetAction::Bet(parts.get(1).and_then(|s| s.parse().ok()).unwrap_or(100)),
                    "raise" => {
                        BetAction::RaiseTo(parts.get(1).and_then(|s| s.parse().ok()).unwrap_or(200))
                    }
                    _ => unreachable!(),
                };
                if let Err(e) = apply(
                    &mut state,
                    EngineCommand::PlayerAction {
                        player_id: viewer,
                        turn_token: token,
                        action,
                        now_ms,
                    },
                ) {
                    println!("Action error: {e}");
                }
            }
            "show" => {
                let _ = apply(
                    &mut state,
                    EngineCommand::ShowCards {
                        player_id: viewer,
                        mask: ShowMask::Both,
                        now_ms,
                    },
                );
            }
            "rabbit" => {
                if let Err(e) = apply(
                    &mut state,
                    EngineCommand::RequestRabbitHunt {
                        player_id: viewer,
                        now_ms,
                    },
                ) {
                    println!("Rabbit hunt error: {e}");
                }
            }
            other => println!("Unknown command '{other}'"),
        }
    }

    Ok(())
}
