//! Pure-Rust binary Protobuf v3 wire protocol and poor-network sync primitives (`poker-proto`).
//!
//! Implements the canonical `poker.v1` schema defined in `proto/poker.proto` with
//! zero external dependencies and `#![forbid(unsafe_code)]`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod schema;
pub mod wire;

pub use schema::{
    ActionApplied, ActionAck, ActionKind, ActionRejectReason, AckSeq, ActivateTimebankCmd,
    AdjustStackCmd, ApproveBuyIn, BoardPotAward, ChatCommand, ChatContent, ChatEvent,
    ClientEnvelope, ClientPayload, DealEvent, DoubleBoardAwardEvent, FloorCommand,
    FloorControlKind, ForceSitOut, GameVariant, JoinOrResume, KickPlayer, LowCreditsWarning,
    ModerationNotice, NeedsSnapshotResync, PauseTable, Ping, PlayerAction, Pong, PotView,
    PreActionKind, QueueBombPot, RabbitHuntCmd, RabbitHuntEvent, RevealedHand, RitChoiceKind,
    RitDecisionKind, RitOfferEvent, RitResponse, RitSeatChoice, SeatSeedCommit, SeatSignal, SeatStatus, SeatView, SeedCeremonyEvent,
    SeedCeremonyPhase, SeedCommitCmd, SeedRevealCmd, ServerEnvelope, ServerPayload, SessionNotice,
    SessionNoticeKind, SetPreActionCmd, ShowCardsCmd, ShowMask, SignalMapUpdate, SignalQuality,
    Street, TableDelta, TableDeltaKind, TablePausedNotice, TableSnapshot, TakenOverByNewDevice,
    DELTA_RING_BUFFER_CAPACITY, MAX_COMPACT_ACTION_FRAME_BYTES, OUTBOUND_SOCKET_QUEUE_BOUND,
    PING_INTERVAL_DEFAULT_MS, PING_INTERVAL_MAX_MS, PING_INTERVAL_MIN_MS,
};
pub use wire::{ProtoError, ProtoMessage, Reader, WireType, MAX_RECURSION_DEPTH};

/// Canonical `.proto` schema source embedded at compile time.
pub const POKER_PROTO_SCHEMA: &str = include_str!("../proto/poker.proto");

/// Decision for hydrating a client arriving with [`JoinOrResume::last_seen_server_seq`].
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum HydrationPlan {
    /// Client already holds `latest_seq`; no replay or snapshot needed.
    UpToDate,
    /// Client can be caught up by replaying `TableDelta` frames starting at `next_seq`.
    ReplayDeltas {
        /// First `server_seq` to replay (`last_seen_server_seq + 1`).
        from_seq: u64,
        /// Inclusive upper `server_seq` to replay.
        to_seq: u64,
    },
    /// Gap exceeds the `N = 128` delta ring buffer (or fresh join `last_seen == 0`): send `TableSnapshot`.
    SendSnapshot {
        /// Current authoritative `server_seq` of the snapshot.
        latest_seq: u64,
    },
}

/// Computes whether a reconnecting client can use delta replay or requires a full [`TableSnapshot`].
///
/// Mirrors spec §3.1: if `last_seen_server_seq > 0`, `last_seen_server_seq < latest_seq`,
/// and `last_seen_server_seq + 1` is still covered by `[oldest_buffered_seq, latest_seq]`,
/// returns [`HydrationPlan::ReplayDeltas`]; otherwise returns [`HydrationPlan::SendSnapshot`]
/// (or [`HydrationPlan::UpToDate`] if `last_seen_server_seq == latest_seq`).
pub const fn plan_hydration(
    last_seen_server_seq: u64,
    oldest_buffered_seq: Option<u64>,
    latest_seq: u64,
) -> HydrationPlan {
    if latest_seq == 0 {
        return HydrationPlan::SendSnapshot { latest_seq: 0 };
    }
    if last_seen_server_seq == latest_seq {
        return HydrationPlan::UpToDate;
    }
    if last_seen_server_seq == 0 || last_seen_server_seq > latest_seq {
        return HydrationPlan::SendSnapshot { latest_seq };
    }
    let next_needed = last_seen_server_seq + 1;
    match oldest_buffered_seq {
        Some(oldest) if next_needed >= oldest => HydrationPlan::ReplayDeltas {
            from_seq: next_needed,
            to_seq: latest_seq,
        },
        _ => HydrationPlan::SendSnapshot { latest_seq },
    }
}

/// Encodes a sequence of messages as varint-length-delimited frames (useful for delta-replay batches).
pub fn encode_delimited_batch<M: ProtoMessage>(messages: &[M]) -> Vec<u8> {
    let mut out = Vec::new();
    for msg in messages {
        let encoded = msg.encode_to_vec();
        wire::encode_varint(&mut out, encoded.len() as u64);
        out.extend_from_slice(&encoded);
    }
    out
}

/// Decodes a sequence of varint-length-delimited frames produced by [`encode_delimited_batch`].
pub fn decode_delimited_batch<M: ProtoMessage>(bytes: &[u8]) -> Result<Vec<M>, ProtoError> {
    let mut reader = Reader::new(bytes);
    let mut out = Vec::new();
    while !reader.is_empty() {
        let frame_bytes = reader.read_bytes()?;
        out.push(M::decode(frame_bytes)?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{encode_tag, encode_varint};

    fn round_trip<M: ProtoMessage + std::fmt::Debug + PartialEq>(msg: &M) -> Vec<u8> {
        let bytes = msg.encode_to_vec();
        let decoded = M::decode(&bytes).expect("decode should succeed");
        assert_eq!(&decoded, msg);
        assert_eq!(bytes.len(), msg.encoded_len());
        bytes
    }

    #[test]
    fn canonical_proto_file_is_present_and_consistent() {
        assert!(POKER_PROTO_SCHEMA.contains("syntax = \"proto3\";"));
        assert!(POKER_PROTO_SCHEMA.contains("package poker.v1;"));
        assert!(POKER_PROTO_SCHEMA.contains("message ServerEnvelope"));
        assert!(POKER_PROTO_SCHEMA.contains("message ClientEnvelope"));
        assert!(POKER_PROTO_SCHEMA.contains("message TableSnapshot"));
        assert!(POKER_PROTO_SCHEMA.contains("message TableDelta"));
    }

    #[test]
    fn round_trip_all_client_envelopes() {
        let cases = vec![
            ClientEnvelope::new(
                1,
                ClientPayload::Join(JoinOrResume {
                    table_id: "tbl_mumbai_01".into(),
                    auth_jwt: "eyJhbGciOiJIUzI1NiJ9.payload.sig".into(),
                    last_seen_server_seq: 412,
                    take_over: true,
                    client_protocol_version: 1,
                }),
            ),
            ClientEnvelope::new(
                2,
                ClientPayload::Action(PlayerAction {
                    hand_id: 9_876,
                    turn_token: 441_220,
                    action_kind: ActionKind::RaiseTo,
                    amount: 2_500,
                }),
            ),
            ClientEnvelope::new(
                3,
                ClientPayload::Rit(RitResponse {
                    hand_id: 9_876,
                    accept: true,
                }),
            ),
            ClientEnvelope::new(
                4,
                ClientPayload::ShowCards(ShowCardsCmd {
                    hand_id: 9_876,
                    mask: ShowMask::Custom,
                    custom_mask: 0b0101,
                }),
            ),
            ClientEnvelope::new(
                5,
                ClientPayload::RabbitHunt(RabbitHuntCmd { hand_id: 9_876 }),
            ),
            ClientEnvelope::new(
                6,
                ClientPayload::Ack(AckSeq {
                    last_received_server_seq: 415,
                }),
            ),
            ClientEnvelope::new(
                7,
                ClientPayload::Ping(Ping {
                    client_ts_ms: 1_780_000_000_123,
                }),
            ),
            ClientEnvelope::new(
                8,
                ClientPayload::FloorCmd(FloorCommand {
                    command: Some(FloorControlKind::ApproveBuyIn(ApproveBuyIn {
                        request_id: "req_1".into(),
                        user_id: 77,
                        amount: 10_000,
                        approved: true,
                    })),
                }),
            ),
            ClientEnvelope::new(
                9,
                ClientPayload::FloorCmd(FloorCommand {
                    command: Some(FloorControlKind::Pause(PauseTable {
                        paused: true,
                        reason: "Dinner break".into(),
                    })),
                }),
            ),
            ClientEnvelope::new(
                10,
                ClientPayload::FloorCmd(FloorCommand {
                    command: Some(FloorControlKind::BombPot(QueueBombPot {
                        ante: 200,
                        double_board: true,
                    })),
                }),
            ),
            ClientEnvelope::new(
                11,
                ClientPayload::FloorCmd(FloorCommand {
                    command: Some(FloorControlKind::Kick(KickPlayer {
                        user_id: 88,
                        seat: 0,
                        ban_from_club: true,
                        reason: "Abusive chat".into(),
                    })),
                }),
            ),
            ClientEnvelope::new(
                12,
                ClientPayload::FloorCmd(FloorCommand {
                    command: Some(FloorControlKind::ForceSitOut(ForceSitOut {
                        user_id: 89,
                        seat: 4,
                    })),
                }),
            ),
            ClientEnvelope::new(
                13,
                ClientPayload::FloorCmd(FloorCommand {
                    command: Some(FloorControlKind::AdjustStack(AdjustStackCmd {
                        seat: 2,
                        delta: -1_500,
                        reason: "Misdeal chip correction".into(),
                    })),
                }),
            ),
            ClientEnvelope::new(
                14,
                ClientPayload::Chat(ChatCommand {
                    content: Some(ChatContent::Text("Nice hand!".into())),
                    target_seat: Some(0),
                }),
            ),
            ClientEnvelope::new(
                15,
                ClientPayload::Chat(ChatCommand {
                    content: Some(ChatContent::PresetReactionId(7)),
                    target_seat: None,
                }),
            ),
            ClientEnvelope::new(
                16,
                ClientPayload::ActivateTimebank(ActivateTimebankCmd {
                    hand_id: 9_876,
                    turn_token: 441_221,
                }),
            ),
            ClientEnvelope::new(
                17,
                ClientPayload::SetPreAction(SetPreActionCmd {
                    hand_id: 0,
                    kind: PreActionKind::PreActionNone,
                    expected_bet: 0,
                }),
            ),
            ClientEnvelope::new(
                18,
                ClientPayload::SetPreAction(SetPreActionCmd {
                    hand_id: 9_876,
                    kind: PreActionKind::PreActionCall,
                    expected_bet: 600,
                }),
            ),
            ClientEnvelope::new(
                19,
                ClientPayload::SetPreAction(SetPreActionCmd {
                    hand_id: 9_876,
                    kind: PreActionKind::PreActionCallAny,
                    expected_bet: 0,
                }),
            ),
            ClientEnvelope::new(
                20,
                ClientPayload::SeedCommit(SeedCommitCmd {
                    hand_id: 9_877,
                    client_commit: vec![0xAA; 32],
                }),
            ),
            ClientEnvelope::new(
                21,
                ClientPayload::SeedReveal(SeedRevealCmd {
                    hand_id: 9_877,
                    client_secret: vec![0x55; 32],
                }),
            ),
        ];

        for env in &cases {
            round_trip(env);
        }
    }

    #[test]
    fn round_trip_all_server_envelopes() {
        let snapshot = TableSnapshot {
            table_id: "tbl_plo_pro".into(),
            table_name: "Mumbai High Stakes PLO4".into(),
            variant: GameVariant::Plo4,
            max_seats: 6,
            small_blind: 50,
            big_blind: 100,
            ante: 25,
            hand_id: 501,
            street: Street::Turn,
            dealer_seat: 2,
            acting_seat: Some(0), // seat 0 must survive round-trip cleanly!
            turn_token: 999_111,
            turn_remaining_ms: 14_250,
            is_disconnect_grace: true,
            is_paused: false,
            is_double_board: true,
            board_a: vec![0, 13, 27, 41],
            board_b: vec![5, 18, 31, 49],
            pots: vec![
                PotView {
                    amount: 12_000,
                    eligible_seats: vec![0, 1, 2],
                },
                PotView {
                    amount: 4_000,
                    eligible_seats: vec![0, 2],
                },
            ],
            seats: vec![
                SeatView {
                    seat: 0,
                    user_id: 101,
                    display_name: "Aarav".into(),
                    stack: 18_500,
                    street_bet: 1_200,
                    status: SeatStatus::Disconnected,
                    hole_cards: vec![1, 14, 28, 51],
                    hole_card_count: 4,
                    signal: SignalQuality::Poor,
                    timebank_remaining_ms: 45_000,
                    is_straddling: false,
                    avatar_id: "shark".into(),
                    equity_bps: Some(6750),
                    timebank_chips: 2,
                },
                SeatView {
                    seat: 1,
                    user_id: 102,
                    display_name: "Diya".into(),
                    stack: 0,
                    street_bet: 2_400,
                    status: SeatStatus::AllIn,
                    hole_cards: vec![], // Redacted!
                    hole_card_count: 4,
                    signal: SignalQuality::Good,
                    timebank_remaining_ms: 60_000,
                    is_straddling: true,
                    avatar_id: String::new(),
                    equity_bps: Some(0),
                    timebank_chips: 3,
                },
            ],
            current_bet: 2_400,
            min_raise_to: 4_800,
            waitlist_user_ids: vec![501, 502, 503],
            rit_offered: true,
            rit_remaining_ms: 6_500,
            rabbit_hunt_available: false,
            allow_utg_straddle: true,
            allow_mississippi_straddle: true,
            viewer_straddle_opt_in: true,
            is_all_in_runout: true,
            post_hand_remaining_ms: 4_250,
            is_timebank_active: true,
            is_roe: true,
            require_buyin_approval: true,
            pending_buyin_request_count: 4,
            timebank_chip_ms: 30_000,
            viewer_pre_action: PreActionKind::PreActionCall,
            viewer_pre_action_amount: 2_400,
            fairness_hash: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".into(),
            viewer_rathole_min_buyin: 2_500,
            viewer_rathole_expires_at_ms: 1_780_003_600_000,
            table_created_at_ms: 1_780_000_000_000,
            rit_choices: vec![
                RitSeatChoice {
                    seat: 0,
                    choice: RitChoiceKind::Twice,
                },
                RitSeatChoice {
                    seat: 1,
                    choice: RitChoiceKind::Pending,
                },
            ],
            rit_decision: RitDecisionKind::None,
        };

        let cases = vec![
            ServerEnvelope::new(100, 1_780_000_000_000, ServerPayload::Snapshot(snapshot)),
            ServerEnvelope::new(
                101,
                1_780_000_000_100,
                ServerPayload::Delta(TableDelta {
                    hand_id: 501,
                    kind: Some(TableDeltaKind::ActionApplied(ActionApplied {
                        seat: 3,
                        action_kind: ActionKind::Call,
                        amount: 1_200,
                        new_stack: 8_800,
                        pot_total: 17_200,
                        next_actor_seat: Some(0),
                        turn_remaining_ms: 15_000,
                        is_auto_action: false,
                    })),
                }),
            ),
            ServerEnvelope::new(
                102,
                1_780_000_000_200,
                ServerPayload::Delta(TableDelta {
                    hand_id: 501,
                    kind: Some(TableDeltaKind::Deal(DealEvent {
                        street: Street::Flop,
                        board_a_cards: vec![10, 22, 35],
                        board_b_cards: vec![11, 23, 36],
                        viewer_hole_cards: vec![48, 49],
                        dealer_seat: 2,
                        next_actor_seat: Some(3),
                        turn_remaining_ms: 20_000,
                        turn_token: 77_889,
                        is_bomb_pot: true,
                        is_double_board: true,
                        pot_total: 1_200,
                        fairness_hash: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".into(),
                    })),
                }),
            ),
            ServerEnvelope::new(
                103,
                1_780_000_000_300,
                ServerPayload::Delta(TableDelta {
                    hand_id: 501,
                    kind: Some(TableDeltaKind::RitOffer(RitOfferEvent {
                        timeout_ms: 8_000,
                        eligible_seats: vec![0, 1],
                        is_resolved: true,
                        accepted: true,
                        choices: vec![
                            RitSeatChoice {
                                seat: 0,
                                choice: RitChoiceKind::Twice,
                            },
                            RitSeatChoice {
                                seat: 1,
                                choice: RitChoiceKind::Twice,
                            },
                        ],
                    })),
                }),
            ),
            ServerEnvelope::new(
                104,
                1_780_000_000_400,
                ServerPayload::Delta(TableDelta {
                    hand_id: 501,
                    kind: Some(TableDeltaKind::DoubleBoardAward(DoubleBoardAwardEvent {
                        awards: vec![
                            BoardPotAward {
                                board_index: 0,
                                pot_index: 0,
                                winner_seats: vec![0, 2],
                                amount_each: 3_000,
                                odd_chip_seat: Some(0),
                                hand_description: "Full House, Aces full of Tens".into(),
                                winning_cards: vec![12, 25, 38, 8, 21],
                            },
                            BoardPotAward {
                                board_index: 1,
                                pot_index: 0,
                                winner_seats: vec![1],
                                amount_each: 6_000,
                                odd_chip_seat: None,
                                hand_description: "Nut Flush".into(),
                                winning_cards: vec![0, 4, 7, 10, 12],
                            },
                        ],
                        revealed_hands: vec![RevealedHand {
                            seat: 0,
                            cards: vec![1, 14, 28, 51],
                        }],
                        post_hand_timeout_ms: 5_000,
                    })),
                }),
            ),
            ServerEnvelope::new(
                105,
                1_780_000_000_500,
                ServerPayload::Delta(TableDelta {
                    hand_id: 501,
                    kind: Some(TableDeltaKind::RabbitHunt(RabbitHuntEvent {
                        from_street: Street::Turn,
                        cards: vec![50],
                        not_dealt: true,
                        requested_by_seat: 2,
                    })),
                }),
            ),
            ServerEnvelope::new(
                106,
                1_780_000_000_600,
                ServerPayload::Delta(TableDelta {
                    hand_id: 501,
                    kind: Some(TableDeltaKind::Chat(ChatEvent {
                        sender_seat: 1,
                        sender_user_id: 102,
                        sender_name: "Diya".into(),
                        content: Some(ChatContent::PresetReactionId(0)), // 0 inside oneof!
                    })),
                }),
            ),
            ServerEnvelope::new(
                107,
                1_780_000_000_700,
                ServerPayload::ActionAck(ActionAck {
                    client_msg_id: 2,
                    hand_id: 501,
                    turn_token: 999_111,
                    accepted: true,
                    duplicate: true,
                    reason: ActionRejectReason::None,
                }),
            ),
            ServerEnvelope::new(
                108,
                1_780_000_000_800,
                ServerPayload::ActionAck(ActionAck {
                    client_msg_id: 3,
                    hand_id: 501,
                    turn_token: 999_110,
                    accepted: false,
                    duplicate: false,
                    reason: ActionRejectReason::StaleTurn,
                }),
            ),
            ServerEnvelope::new(
                109,
                1_780_000_000_900,
                ServerPayload::Pong(Pong {
                    client_ts_ms: 1_780_000_000_123,
                    server_ts_ms: 1_780_000_000_900,
                }),
            ),
            ServerEnvelope::new(
                110,
                1_780_000_001_000,
                ServerPayload::SignalUpdate(SignalMapUpdate {
                    entries: vec![
                        SeatSignal {
                            seat: 0,
                            quality: SignalQuality::Good,
                            rtt_ms: 42,
                        },
                        SeatSignal {
                            seat: 1,
                            quality: SignalQuality::Fair,
                            rtt_ms: 185,
                        },
                        SeatSignal {
                            seat: 2,
                            quality: SignalQuality::Poor,
                            rtt_ms: 410,
                        },
                    ],
                }),
            ),
            ServerEnvelope::new(
                111,
                1_780_000_001_100,
                ServerPayload::Notice(SessionNotice {
                    notice: Some(SessionNoticeKind::LowCreditsWarning(LowCreditsWarning {
                        remaining_minutes: 15,
                        balance_centi_credits: 50,
                    })),
                }),
            ),
            ServerEnvelope::new(
                112,
                1_780_000_001_200,
                ServerPayload::Notice(SessionNotice {
                    notice: Some(SessionNoticeKind::TakenOverByNewDevice(
                        TakenOverByNewDevice {
                            message: "Signed in on Web client".into(),
                        },
                    )),
                }),
            ),
            ServerEnvelope::new(
                113,
                1_780_000_001_300,
                ServerPayload::Notice(SessionNotice {
                    notice: Some(SessionNoticeKind::NeedsSnapshotResync(
                        NeedsSnapshotResync { expected_seq: 112 },
                    )),
                }),
            ),
            ServerEnvelope::new(
                114,
                1_780_000_001_400,
                ServerPayload::Notice(SessionNotice {
                    notice: Some(SessionNoticeKind::TablePaused(TablePausedNotice {
                        reason: "Host wallet reached 0 credits".into(),
                        zero_balance: true,
                    })),
                }),
            ),
            ServerEnvelope::new(
                115,
                1_780_000_001_500,
                ServerPayload::Notice(SessionNotice {
                    notice: Some(SessionNoticeKind::Moderation(ModerationNotice {
                        message: "Play-time reminder: 2 hours elapsed".into(),
                    })),
                }),
            ),
            ServerEnvelope::new(
                116,
                1_780_000_001_600,
                ServerPayload::SeedCeremony(SeedCeremonyEvent {
                    hand_id: 502,
                    phase: SeedCeremonyPhase::SeedCeremonyReveal,
                    server_commit: vec![0x11; 32],
                    client_commits: vec![
                        SeatSeedCommit {
                            seat: 0,
                            client_commit: vec![0x22; 32],
                        },
                        SeatSeedCommit {
                            seat: 3,
                            client_commit: vec![0x33; 32],
                        },
                    ],
                }),
            ),
        ];

        for env in &cases {
            round_trip(env);
        }
    }

    #[test]
    fn byte_size_assertions_under_50_bytes() {
        let action = PlayerAction {
            hand_id: 12_345,
            turn_token: 987_654,
            action_kind: ActionKind::RaiseTo,
            amount: 15_000,
        };
        let action_bytes = action.encode_to_vec();
        assert!(
            action_bytes.len() < MAX_COMPACT_ACTION_FRAME_BYTES,
            "PlayerAction size {} >= 50",
            action_bytes.len()
        );

        let client_env = ClientEnvelope::new(4_200, ClientPayload::Action(action));
        let client_bytes = client_env.encode_to_vec();
        assert!(
            client_bytes.len() < MAX_COMPACT_ACTION_FRAME_BYTES,
            "ClientEnvelope(PlayerAction) size {} >= 50",
            client_bytes.len()
        );

        let delta_action = ActionApplied {
            seat: 5,
            action_kind: ActionKind::RaiseTo,
            amount: 15_000,
            new_stack: 85_000,
            pot_total: 32_500,
            next_actor_seat: Some(6),
            turn_remaining_ms: 20_000,
            is_auto_action: false,
        };
        let delta_action_bytes = delta_action.encode_to_vec();
        assert!(
            delta_action_bytes.len() < MAX_COMPACT_ACTION_FRAME_BYTES,
            "ActionApplied size {} >= 50",
            delta_action_bytes.len()
        );

        let delta = TableDelta {
            hand_id: 12_345,
            kind: Some(TableDeltaKind::ActionApplied(delta_action)),
        };
        let delta_bytes = delta.encode_to_vec();
        assert!(
            delta_bytes.len() < MAX_COMPACT_ACTION_FRAME_BYTES,
            "TableDelta(ActionApplied) size {} >= 50",
            delta_bytes.len()
        );

        let server_env = ServerEnvelope::new(
            1_024,
            1_780_000_000_000,
            ServerPayload::Delta(delta),
        );
        let server_bytes = server_env.encode_to_vec();
        assert!(
            server_bytes.len() < MAX_COMPACT_ACTION_FRAME_BYTES,
            "ServerEnvelope(TableDelta::ActionApplied) size {} >= 50",
            server_bytes.len()
        );
    }

    #[test]
    fn golden_binary_frames_and_version_skew() {
        // Golden frame 1: ClientEnvelope { client_msg_id: 1, payload: Action(PlayerAction { hand_id: 42, turn_token: 7, action_kind: Call (2), amount: 200 }) }
        // Field 1 (varint 1):       08 01
        // Field 3 (LEN, 9 bytes):   1A 09
        //   hand_id=42:             08 2A
        //   turn_token=7:           10 07
        //   action_kind=2:          18 02
        //   amount=200 (0xC8 0x01): 20 C8 01
        let golden_client: &[u8] = &[
            0x08, 0x01, 0x1A, 0x09, 0x08, 0x2A, 0x10, 0x07, 0x18, 0x02, 0x20, 0xC8, 0x01,
        ];
        let expected_client = ClientEnvelope::new(
            1,
            ClientPayload::Action(PlayerAction {
                hand_id: 42,
                turn_token: 7,
                action_kind: ActionKind::Call,
                amount: 200,
            }),
        );
        assert_eq!(expected_client.encode_to_vec(), golden_client);
        assert_eq!(ClientEnvelope::decode(golden_client).unwrap(), expected_client);

        // Golden frame 2: Ping { client_ts_ms: 0 } inside ClientEnvelope (empty submessage must keep oneof variant!)
        // Field 1 (client_msg_id=5): 08 05
        // Field 8 (ping, len 0):     42 00
        let golden_ping_zero: &[u8] = &[0x08, 0x05, 0x42, 0x00];
        let expected_ping_zero = ClientEnvelope::new(5, ClientPayload::Ping(Ping { client_ts_ms: 0 }));
        assert_eq!(expected_ping_zero.encode_to_vec(), golden_ping_zero);
        assert_eq!(
            ClientEnvelope::decode(golden_ping_zero).unwrap(),
            expected_ping_zero
        );

        // Golden frame 3: Forward-compatibility version skew (unknown varint, fixed64, fixed32, length-delimited fields injected)
        let mut skewed = golden_client.to_vec();
        // Append unknown field #99 (varint = 123456)
        encode_tag(&mut skewed, 99, WireType::Varint);
        encode_varint(&mut skewed, 123_456);
        // Append unknown field #100 (fixed64)
        encode_tag(&mut skewed, 100, WireType::Fixed64);
        skewed.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        // Append unknown field #101 (fixed32)
        encode_tag(&mut skewed, 101, WireType::Fixed32);
        skewed.extend_from_slice(&[9, 10, 11, 12]);
        // Append unknown field #102 (length-delimited bytes)
        encode_tag(&mut skewed, 102, WireType::LengthDelimited);
        encode_varint(&mut skewed, 4);
        skewed.extend_from_slice(b"v2.0");

        let decoded_skewed = ClientEnvelope::decode(&skewed).expect("unknown fields must be skipped");
        assert_eq!(decoded_skewed, expected_client);

        // Golden frame 4: Unpacked repeated uint32 backward compatibility in PotView
        // Field 1 (amount=500): 08 F4 03
        // Field 2 unpacked (seat=0): 10 00
        // Field 2 unpacked (seat=3): 10 03
        let unpacked_pot: &[u8] = &[0x08, 0xF4, 0x03, 0x10, 0x00, 0x10, 0x03];
        let decoded_pot = PotView::decode(unpacked_pot).unwrap();
        assert_eq!(
            decoded_pot,
            PotView {
                amount: 500,
                eligible_seats: vec![0, 3],
            }
        );
    }

    #[test]
    fn oneof_default_values_and_seat_zero_presence() {
        // Seat 0 in optional fields must remain Some(0), distinct from None.
        let delta = ActionApplied {
            seat: 0,
            action_kind: ActionKind::Fold,
            amount: 0,
            new_stack: 0,
            pot_total: 0,
            next_actor_seat: Some(0),
            turn_remaining_ms: 0,
            is_auto_action: false,
        };
        let bytes = round_trip(&delta);
        assert_eq!(bytes, vec![0x30, 0x00]); // Only field 6 (next_actor_seat = 0) encoded!

        let no_next = ActionApplied {
            next_actor_seat: None,
            ..delta
        };
        let bytes_none = round_trip(&no_next);
        assert!(bytes_none.is_empty());

        // ChatCommand with empty text "" inside oneof must retain Some(Text("")).
        let empty_chat = ChatCommand {
            content: Some(ChatContent::Text(String::new())),
            target_seat: Some(0),
        };
        round_trip(&empty_chat);
    }

    #[test]
    fn signal_quality_thresholds_match_spec() {
        assert_eq!(SignalQuality::from_rtt_and_loss(0, false), SignalQuality::Good);
        assert_eq!(SignalQuality::from_rtt_and_loss(119, false), SignalQuality::Good);
        assert_eq!(SignalQuality::from_rtt_and_loss(120, false), SignalQuality::Fair);
        assert_eq!(SignalQuality::from_rtt_and_loss(300, false), SignalQuality::Fair);
        assert_eq!(SignalQuality::from_rtt_and_loss(301, false), SignalQuality::Poor);
        assert_eq!(SignalQuality::from_rtt_and_loss(25, true), SignalQuality::Poor);
    }

    #[test]
    fn delta_replay_hydration_plan_and_batch_framing() {
        // Fresh join (last_seen == 0) always gets snapshot.
        assert_eq!(
            plan_hydration(0, Some(1), 50),
            HydrationPlan::SendSnapshot { latest_seq: 50 }
        );
        // Up to date.
        assert_eq!(plan_hydration(50, Some(1), 50), HydrationPlan::UpToDate);
        // Within N=128 ring buffer.
        assert_eq!(
            plan_hydration(100, Some(23), 150),
            HydrationPlan::ReplayDeltas {
                from_seq: 101,
                to_seq: 150
            }
        );
        // Exact boundary: oldest_buffered_seq == last_seen + 1.
        assert_eq!(
            plan_hydration(22, Some(23), 150),
            HydrationPlan::ReplayDeltas {
                from_seq: 23,
                to_seq: 150
            }
        );
        // Missed more than ring buffer holds -> fallback to snapshot.
        assert_eq!(
            plan_hydration(21, Some(23), 150),
            HydrationPlan::SendSnapshot { latest_seq: 150 }
        );

        // Batch encode/decode for delta replay stream.
        let batch = vec![
            ServerEnvelope::new(
                23,
                1_780_000_000_000,
                ServerPayload::Delta(TableDelta {
                    hand_id: 10,
                    kind: Some(TableDeltaKind::ActionApplied(ActionApplied {
                        seat: 1,
                        action_kind: ActionKind::Check,
                        next_actor_seat: Some(2),
                        turn_remaining_ms: 15_000,
                        ..Default::default()
                    })),
                }),
            ),
            ServerEnvelope::new(
                24,
                1_780_000_000_250,
                ServerPayload::Delta(TableDelta {
                    hand_id: 10,
                    kind: Some(TableDeltaKind::RabbitHunt(RabbitHuntEvent {
                        from_street: Street::Turn,
                        cards: vec![19],
                        not_dealt: true,
                        requested_by_seat: 2,
                    })),
                }),
            ),
        ];
        let wire_batch = encode_delimited_batch(&batch);
        let decoded_batch: Vec<ServerEnvelope> = decode_delimited_batch(&wire_batch).unwrap();
        assert_eq!(decoded_batch, batch);
    }

    #[test]
    fn decoder_rejects_malformed_inputs_gracefully() {
        // Truncated varint
        assert_eq!(
            ClientEnvelope::decode(&[0x08, 0x80]),
            Err(ProtoError::UnexpectedEof)
        );
        // 11-byte varint overflow
        assert_eq!(
            ClientEnvelope::decode(&[0x08, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01]),
            Err(ProtoError::InvalidVarint)
        );
        // Invalid wire type 6
        assert_eq!(
            ClientEnvelope::decode(&[0x0E]),
            Err(ProtoError::InvalidWireType(6))
        );
        // Invalid field number 0
        assert_eq!(
            ClientEnvelope::decode(&[0x00]),
            Err(ProtoError::InvalidFieldNumber(0))
        );
        // Length overflow
        assert_eq!(
            ClientEnvelope::decode(&[0x1A, 0x7F, 0x01]),
            Err(ProtoError::LengthOverflow)
        );
        // Invalid UTF-8 in string
        assert_eq!(
            JoinOrResume::decode(&[0x0A, 0x02, 0xFF, 0xFE]),
            Err(ProtoError::InvalidUtf8)
        );
        // Invalid enum value
        assert_eq!(
            PlayerAction::decode(&[0x18, 0x63]),
            Err(ProtoError::InvalidEnumValue {
                enum_name: "ActionKind",
                value: 99
            })
        );
        // Negative zigzag sint64 boundary values
        let extreme_neg = AdjustStackCmd {
            seat: 1,
            delta: i64::MIN,
            reason: "max debit".into(),
        };
        round_trip(&extreme_neg);

        // Recursion depth limit exceeded (> 64 nested groups)
        let mut deeply_nested = Vec::new();
        for _ in 0..=MAX_RECURSION_DEPTH {
            encode_tag(&mut deeply_nested, 99, WireType::StartGroup);
        }
        assert_eq!(
            ClientEnvelope::decode(&deeply_nested),
            Err(ProtoError::RecursionLimitExceeded)
        );

        // Unknown group field is skipped cleanly when balanced
        let mut with_group = ClientEnvelope::new(7, ClientPayload::Ping(Ping { client_ts_ms: 42 }))
            .encode_to_vec();
        encode_tag(&mut with_group, 88, WireType::StartGroup);
        encode_tag(&mut with_group, 1, WireType::Varint);
        encode_varint(&mut with_group, 999);
        encode_tag(&mut with_group, 88, WireType::EndGroup);
        assert_eq!(
            ClientEnvelope::decode(&with_group).unwrap(),
            ClientEnvelope::new(7, ClientPayload::Ping(Ping { client_ts_ms: 42 }))
        );
    }

    #[test]
    fn golden_server_action_applied_and_stale_turn_ack() {
        // Golden ServerEnvelope(ActionAck { client_msg_id: 2, hand_id: 10, turn_token: 3, accepted: false, duplicate: false, reason: StaleTurn(1) })
        // server_seq=55:      08 37
        // server_time_ms=1000:10 E8 07
        // action_ack (f5,len8): 2A 08 -> 08 02 10 0A 18 03 30 01
        let golden_ack: &[u8] = &[
            0x08, 0x37, 0x10, 0xE8, 0x07, 0x2A, 0x08, 0x08, 0x02, 0x10, 0x0A, 0x18, 0x03, 0x30,
            0x01,
        ];
        let expected_ack = ServerEnvelope::new(
            55,
            1_000,
            ServerPayload::ActionAck(ActionAck {
                client_msg_id: 2,
                hand_id: 10,
                turn_token: 3,
                accepted: false,
                duplicate: false,
                reason: ActionRejectReason::StaleTurn,
            }),
        );
        assert_eq!(expected_ack.encode_to_vec(), golden_ack);
        assert_eq!(ServerEnvelope::decode(golden_ack).unwrap(), expected_ack);

        // Golden ServerEnvelope(TableDelta::ActionApplied) verifying < 50 bytes exact layout
        let env = ServerEnvelope::new(
            56,
            1_780_000_000_000,
            ServerPayload::Delta(TableDelta {
                hand_id: 10,
                kind: Some(TableDeltaKind::ActionApplied(ActionApplied {
                    seat: 2,
                    action_kind: ActionKind::Bet,
                    amount: 300,
                    new_stack: 9_700,
                    pot_total: 450,
                    next_actor_seat: Some(3),
                    turn_remaining_ms: 15_000,
                    is_auto_action: false,
                })),
            }),
        );
        let encoded = env.encode_to_vec();
        assert!(encoded.len() < MAX_COMPACT_ACTION_FRAME_BYTES);
        assert_eq!(ServerEnvelope::decode(&encoded).unwrap(), env);
    }

    #[test]
    fn oneof_override_and_all_enums_round_trip() {
        // Last-one-wins for oneof payload in ClientEnvelope
        let first = ClientEnvelope::new(1, ClientPayload::Ping(Ping { client_ts_ms: 111 }));
        let second = ClientEnvelope::new(1, ClientPayload::Ack(AckSeq { last_received_server_seq: 99 }));
        let mut combined = first.encode_to_vec();
        combined.extend_from_slice(&second.encode_to_vec());
        assert_eq!(ClientEnvelope::decode(&combined).unwrap(), second);

        // All enum discriminants round-trip
        for i in 0..=2 {
            assert_eq!(SignalQuality::try_from(i).unwrap() as i32, i);
        }
        for i in 0..=2 {
            assert_eq!(GameVariant::try_from(i).unwrap() as i32, i);
        }
        assert!(GameVariant::try_from(3).is_err());
        for i in 0..=6 {
            assert_eq!(Street::try_from(i).unwrap() as i32, i);
        }
        for i in 0..=5 {
            assert_eq!(SeatStatus::try_from(i).unwrap() as i32, i);
        }
        for i in 0..=6 {
            assert_eq!(ActionKind::try_from(i).unwrap() as i32, i);
        }
        for i in 0..=4 {
            assert_eq!(ShowMask::try_from(i).unwrap() as i32, i);
        }
        for i in 0..=5 {
            assert_eq!(ActionRejectReason::try_from(i).unwrap() as i32, i);
        }
        for i in 0..=5 {
            assert_eq!(PreActionKind::try_from(i).unwrap() as i32, i);
        }
        assert!(PreActionKind::try_from(99).is_err());

        // Golden zero-value SetPreActionCmd submessage preserves ClientPayload::SetPreAction variant.
        let clear_env = ClientEnvelope::new(
            5,
            ClientPayload::SetPreAction(SetPreActionCmd {
                hand_id: 0,
                kind: PreActionKind::PreActionNone,
                expected_bet: 0,
            }),
        );
        let clear_bytes = clear_env.encode_to_vec();
        assert_eq!(clear_bytes, vec![0x08, 0x05, 0x62, 0x00]);
        assert_eq!(ClientEnvelope::decode(&clear_bytes).unwrap(), clear_env);

        // TableSnapshot with viewer_pre_action = PreActionNone omits fields 37 and 38 on the wire and decodes as default.
        let default_snap = TableSnapshot::default();
        assert!(default_snap.encode_to_vec().is_empty());
        assert_eq!(
            TableSnapshot::decode(&[]).unwrap().viewer_pre_action,
            PreActionKind::PreActionNone
        );
        assert_eq!(TableSnapshot::decode(&[]).unwrap().viewer_pre_action_amount, 0);
    }

    #[test]
    fn round_trip_plo5_snapshot_and_schema_contains_variant() {
        assert!(POKER_PROTO_SCHEMA.contains("VARIANT_PLO5 = 2;"));
        let snap = TableSnapshot {
            table_id: "tbl_plo5".into(),
            table_name: "PLO5 Ring".into(),
            variant: GameVariant::Plo5,
            max_seats: 9,
            small_blind: 50,
            big_blind: 100,
            hand_id: 12,
            street: Street::Flop,
            board_a: vec![1, 14, 27],
            seats: vec![
                SeatView {
                    seat: 0,
                    user_id: 1,
                    display_name: "Hero".into(),
                    stack: 10_000,
                    status: SeatStatus::Active,
                    hole_cards: vec![51, 50, 49, 48, 47],
                    hole_card_count: 5,
                    ..Default::default()
                },
                SeatView {
                    seat: 1,
                    user_id: 2,
                    display_name: "Villain".into(),
                    stack: 10_000,
                    status: SeatStatus::Active,
                    hole_cards: vec![],
                    hole_card_count: 5,
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let env = ServerEnvelope::new(7, 1_780_000_000_000, ServerPayload::Snapshot(snap));
        round_trip(&env);
    }
}
