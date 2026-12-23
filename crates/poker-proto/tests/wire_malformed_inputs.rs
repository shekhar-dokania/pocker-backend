//! Layer 1 malformed-byte resilience tests for `poker-proto` wire decoding.
//!
//! Exercises `ClientEnvelope::decode`, `ServerEnvelope::decode`, and delimited
//! batch decoding against truncated inputs, oversized varints (`u64::MAX` / `>10` bytes),
//! invalid wire types/field numbers, nested garbage length-delimited fields,
//! deep group recursion, and pseudo-random byte streams with zero external dependencies.

use poker_proto::{
    decode_delimited_batch, encode_delimited_batch, wire, ActionAck, ActionApplied, ActionKind,
    ActionRejectReason, ChatCommand, ChatContent, ClientEnvelope, ClientPayload, JoinOrResume,
    Ping, PlayerAction, Pong, ProtoError, ProtoMessage, SeedCeremonyEvent, SeedCeremonyPhase,
    ServerEnvelope, ServerPayload, SessionNotice, SessionNoticeKind, SignalMapUpdate,
    TableDelta, TableDeltaKind, TableSnapshot, TakenOverByNewDevice, WireType, MAX_RECURSION_DEPTH,
};

/// Deterministic SplitMix64 PRNG so fuzz runs are reproducible with zero external crates.
struct Rng(u64);

impl Rng {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn fill_bytes(&mut self, buf: &mut [u8]) {
        let mut i = 0;
        while i < buf.len() {
            let word = self.next_u64().to_le_bytes();
            let take = (buf.len() - i).min(8);
            buf[i..i + take].copy_from_slice(&word[..take]);
            i += take;
        }
    }
}

fn push_ld_field(buf: &mut Vec<u8>, field_number: u32, payload: &[u8]) {
    wire::encode_tag(buf, field_number, WireType::LengthDelimited);
    wire::encode_varint(buf, payload.len() as u64);
    buf.extend_from_slice(payload);
}

fn sample_client_envelopes() -> Vec<ClientEnvelope> {
    vec![
        ClientEnvelope::new(
            1,
            ClientPayload::Join(JoinOrResume {
                table_id: "table-42".into(),
                auth_jwt: "tok_abc123".into(),
                last_seen_server_seq: 17,
                take_over: false,
                client_protocol_version: 1,
            }),
        ),
        ClientEnvelope::new(
            2,
            ClientPayload::Action(PlayerAction {
                hand_id: 99,
                turn_token: 7,
                action_kind: ActionKind::RaiseTo,
                amount: 1_250,
            }),
        ),
        ClientEnvelope::new(
            3,
            ClientPayload::Chat(ChatCommand {
                content: Some(ChatContent::Text("nice hand!".into())),
                target_seat: None,
            }),
        ),
        ClientEnvelope::new(
            4,
            ClientPayload::Ping(Ping {
                client_ts_ms: 123_456_789,
            }),
        ),
    ]
}

fn sample_server_envelopes() -> Vec<ServerEnvelope> {
    vec![
        ServerEnvelope::new(
            10,
            1_700_000_000_000,
            ServerPayload::Snapshot(TableSnapshot {
                table_id: "table-42".into(),
                table_name: "Test Table".into(),
                hand_id: 99,
                ..TableSnapshot::default()
            }),
        ),
        ServerEnvelope::new(
            11,
            1_700_000_000_100,
            ServerPayload::Delta(TableDelta {
                hand_id: 99,
                kind: Some(TableDeltaKind::ActionApplied(ActionApplied {
                    seat: 1,
                    action_kind: ActionKind::Call,
                    amount: 100,
                    new_stack: 4_900,
                    pot_total: 200,
                    next_actor_seat: Some(0),
                    turn_remaining_ms: 15_000,
                    is_auto_action: false,
                })),
            }),
        ),
        ServerEnvelope::new(
            12,
            1_700_000_000_200,
            ServerPayload::ActionAck(ActionAck {
                client_msg_id: 2,
                hand_id: 99,
                turn_token: 7,
                accepted: true,
                duplicate: false,
                reason: ActionRejectReason::default(),
            }),
        ),
        ServerEnvelope::new(
            13,
            1_700_000_000_300,
            ServerPayload::Pong(Pong {
                client_ts_ms: 123_456_789,
                server_ts_ms: 1_700_000_000_300,
            }),
        ),
        ServerEnvelope::new(
            14,
            1_700_000_000_400,
            ServerPayload::SignalUpdate(SignalMapUpdate::default()),
        ),
        ServerEnvelope::new(
            15,
            1_700_000_000_500,
            ServerPayload::Notice(SessionNotice {
                notice: Some(SessionNoticeKind::TakenOverByNewDevice(
                    TakenOverByNewDevice {
                        message: "reconnecting".into(),
                    },
                )),
            }),
        ),
        ServerEnvelope::new(
            16,
            1_700_000_000_600,
            ServerPayload::SeedCeremony(SeedCeremonyEvent {
                hand_id: 99,
                phase: SeedCeremonyPhase::SeedCeremonyCommit,
                server_commit: vec![0xAA; 32],
                ..SeedCeremonyEvent::default()
            }),
        ),
    ]
}

#[test]
fn truncated_valid_envelopes_and_batches_never_panic() {
    let client_msgs = sample_client_envelopes();
    for env in &client_msgs {
        let encoded = env.encode_to_vec();
        assert_eq!(ClientEnvelope::decode(&encoded).unwrap(), *env);
        for cut in 0..encoded.len() {
            // Every proper prefix must either decode cleanly (if cut at a field boundary)
            // or return a bounded Err(_) — never panic.
            let _ = ClientEnvelope::decode(&encoded[..cut]);
        }
    }

    let server_msgs = sample_server_envelopes();
    for env in &server_msgs {
        let encoded = env.encode_to_vec();
        assert_eq!(ServerEnvelope::decode(&encoded).unwrap(), *env);
        for cut in 0..encoded.len() {
            let _ = ServerEnvelope::decode(&encoded[..cut]);
        }
    }

    // Truncated length-delimited submessage payloads must strictly return Err.
    for field in 2..=14u32 {
        let mut buf = Vec::new();
        wire::encode_tag(&mut buf, field, WireType::LengthDelimited);
        wire::encode_varint(&mut buf, 10);
        buf.extend_from_slice(&[0x08, 0x01, 0x10]); // only 3 of 10 declared bytes
        assert!(ClientEnvelope::decode(&buf).is_err());
    }
    for field in 3..=9u32 {
        let mut buf = Vec::new();
        wire::encode_tag(&mut buf, field, WireType::LengthDelimited);
        wire::encode_varint(&mut buf, 10);
        buf.extend_from_slice(&[0x08, 0x01, 0x10]);
        assert!(ServerEnvelope::decode(&buf).is_err());
    }

    // Truncated delimited batches must strictly return Err (for non-zero cut inside a frame).
    let client_batch = encode_delimited_batch(&client_msgs);
    assert_eq!(
        decode_delimited_batch::<ClientEnvelope>(&client_batch).unwrap(),
        client_msgs
    );
    assert!(decode_delimited_batch::<ClientEnvelope>(&client_batch[..client_batch.len() - 1]).is_err());

    let server_batch = encode_delimited_batch(&server_msgs);
    assert_eq!(
        decode_delimited_batch::<ServerEnvelope>(&server_batch).unwrap(),
        server_msgs
    );
    assert!(decode_delimited_batch::<ServerEnvelope>(&server_batch[..server_batch.len() - 1]).is_err());
}

#[test]
fn oversized_varints_and_invalid_tags_return_clean_errors() {
    let u64_max_varint: Vec<u8> = {
        let mut b = Vec::new();
        wire::encode_varint(&mut b, u64::MAX);
        b
    };

    let malformed_varints: &[Vec<u8>] = &[
        vec![0x80],                                   // truncated 1-byte varint
        vec![0xFF, 0xFF, 0xFF],                       // truncated 3-byte varint
        vec![0xFF; 9],                                // truncated 9-byte varint
        vec![0xFF; 10],                               // 10th byte overflows u64
        vec![0xFF; 11],                               // >10 bytes
        vec![0x80; 32],                               // long continuation run
        [vec![0xFF; 9], vec![0x02]].concat(),         // u64::MAX + 1 (10th byte bit 1 set)
        [vec![0x80; 9], vec![0x80, 0x01]].concat(),   // 11-byte minimal overflow
    ];

    for bad in malformed_varints {
        // As field 1 varint value.
        let mut f1 = vec![0x08];
        f1.extend_from_slice(bad);
        assert!(ClientEnvelope::decode(&f1).is_err());
        assert!(ServerEnvelope::decode(&f1).is_err());

        // As field 2 (ServerEnvelope.server_time_ms) varint value.
        let mut f2 = vec![0x10];
        f2.extend_from_slice(bad);
        assert!(ServerEnvelope::decode(&f2).is_err());

        // Directly as a top-level field tag.
        assert!(ClientEnvelope::decode(bad).is_err());
        assert!(ServerEnvelope::decode(bad).is_err());

        // As a delimited batch frame length.
        assert!(decode_delimited_batch::<ClientEnvelope>(bad).is_err());
        assert!(decode_delimited_batch::<ServerEnvelope>(bad).is_err());
    }

    // u64::MAX as a length-delimited field length must fail with LengthOverflow.
    for field in [2u32, 3, 9, 10, 13, 14, 99] {
        let mut buf = Vec::new();
        wire::encode_tag(&mut buf, field, WireType::LengthDelimited);
        buf.extend_from_slice(&u64_max_varint);
        assert_eq!(ClientEnvelope::decode(&buf), Err(ProtoError::LengthOverflow));
    }
    for field in [3u32, 4, 5, 6, 7, 8, 9, 99] {
        let mut buf = Vec::new();
        wire::encode_tag(&mut buf, field, WireType::LengthDelimited);
        buf.extend_from_slice(&u64_max_varint);
        assert_eq!(ServerEnvelope::decode(&buf), Err(ProtoError::LengthOverflow));
    }

    // u64::MAX as a field tag overflows the 29-bit field number range.
    assert!(matches!(
        ClientEnvelope::decode(&u64_max_varint),
        Err(ProtoError::InvalidFieldNumber(_))
    ));
    assert!(matches!(
        ServerEnvelope::decode(&u64_max_varint),
        Err(ProtoError::InvalidFieldNumber(_))
    ));

    // u64::MAX as a delimited batch length must return LengthOverflow.
    assert_eq!(
        decode_delimited_batch::<ClientEnvelope>(&u64_max_varint),
        Err(ProtoError::LengthOverflow)
    );
    assert_eq!(
        decode_delimited_batch::<ServerEnvelope>(&u64_max_varint),
        Err(ProtoError::LengthOverflow)
    );

    // Invalid field numbers (0 and 2^29) and invalid wire types (6, 7, unmatched EndGroup 4).
    let invalid_tags: &[(Vec<u8>, bool)] = &[
        (vec![0x00], true),                      // field 0, varint
        (vec![0x02], true),                      // field 0, length-delimited
        (vec![0x0E], true),                      // field 1, wire type 6
        (vec![0x0F], true),                      // field 1, wire type 7
        (vec![0x0C], true),                      // field 1, unmatched EndGroup (4)
        (vec![0x80, 0x80, 0x80, 0x80, 0x10], true), // field 2^29 (out of range)
    ];
    for (bytes, _) in invalid_tags {
        assert!(ClientEnvelope::decode(bytes).is_err());
        assert!(ServerEnvelope::decode(bytes).is_err());
    }

    // Mismatched wire types for scalar and submessage envelope fields.
    let mut wrong_wt = Vec::new();
    wire::encode_tag(&mut wrong_wt, 1, WireType::LengthDelimited);
    wire::encode_varint(&mut wrong_wt, 2);
    wrong_wt.extend_from_slice(b"hi");
    assert!(matches!(
        ClientEnvelope::decode(&wrong_wt),
        Err(ProtoError::WireTypeMismatch { .. })
    ));
    assert!(matches!(
        ServerEnvelope::decode(&wrong_wt),
        Err(ProtoError::WireTypeMismatch { .. })
    ));

    let mut wrong_submsg_wt = Vec::new();
    wire::encode_tag(&mut wrong_submsg_wt, 3, WireType::Varint);
    wire::encode_varint(&mut wrong_submsg_wt, 42);
    assert!(matches!(
        ClientEnvelope::decode(&wrong_submsg_wt),
        Err(ProtoError::WireTypeMismatch { .. })
    ));
    assert!(matches!(
        ServerEnvelope::decode(&wrong_submsg_wt),
        Err(ProtoError::WireTypeMismatch { .. })
    ));
}

#[test]
fn nested_garbage_length_delimited_and_group_depth_limit() {
    let u64_max_varint: Vec<u8> = {
        let mut b = Vec::new();
        wire::encode_varint(&mut b, u64::MAX);
        b
    };

    // Valid outer length-delimited wrapper containing garbage/oversized inner payloads.
    let inner_garbage_samples: Vec<Vec<u8>> = vec![
        vec![0x00],                                   // field 0
        vec![0x0E],                                   // wire type 6
        vec![0x0F],                                   // wire type 7
        vec![0x0C],                                   // unmatched EndGroup
        vec![0x08, 0x80],                             // truncated varint
        vec![0x08, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF], // >10 byte varint
        [vec![0x0A], u64_max_varint.clone()].concat(), // field 1 length = u64::MAX
        [vec![0x12], u64_max_varint.clone()].concat(), // field 2 length = u64::MAX
        [vec![0x1A, 0x05, 0xFF, 0xFE]].concat(),       // truncated sub-field
        [vec![0x15, 0x01, 0x02]].concat(),             // truncated Fixed32
        [vec![0x11, 0x01, 0x02, 0x03, 0x04]].concat(), // truncated Fixed64
    ];

    for inner in &inner_garbage_samples {
        for field in 2..=14u32 {
            let mut buf = Vec::new();
            push_ld_field(&mut buf, field, inner);
            assert!(
                ClientEnvelope::decode(&buf).is_err(),
                "expected Err for ClientEnvelope field {field} with inner {inner:?}"
            );
        }
        for field in 3..=9u32 {
            let mut buf = Vec::new();
            push_ld_field(&mut buf, field, inner);
            assert!(
                ServerEnvelope::decode(&buf).is_err(),
                "expected Err for ServerEnvelope field {field} with inner {inner:?}"
            );
        }
    }

    // Invalid UTF-8 inside string fields of ClientEnvelope (Join.auth_jwt, field 2)
    // and ServerEnvelope (TableSnapshot.table_name, field 2).
    let mut bad_utf8_join = Vec::new();
    let mut join_inner = Vec::new();
    push_ld_field(&mut join_inner, 2, &[0xFF, 0xFE, 0x80, 0xC0]);
    push_ld_field(&mut bad_utf8_join, 2, &join_inner);
    assert_eq!(
        ClientEnvelope::decode(&bad_utf8_join),
        Err(ProtoError::InvalidUtf8)
    );

    let mut bad_utf8_snap = Vec::new();
    let mut snap_inner = Vec::new();
    push_ld_field(&mut snap_inner, 2, &[0xFF, 0xFE, 0x80, 0xC0]);
    push_ld_field(&mut bad_utf8_snap, 3, &snap_inner);
    assert_eq!(
        ServerEnvelope::decode(&bad_utf8_snap),
        Err(ProtoError::InvalidUtf8)
    );

    // Invalid UTF-8 inside ChatCommand.text (oneof field 1).
    let mut bad_utf8_chat = Vec::new();
    let mut chat_inner = Vec::new();
    push_ld_field(&mut chat_inner, 1, &[0x80, 0x81, 0xFF]);
    push_ld_field(&mut bad_utf8_chat, 10, &chat_inner);
    assert_eq!(
        ClientEnvelope::decode(&bad_utf8_chat),
        Err(ProtoError::InvalidUtf8)
    );

    // Nested unknown StartGroup/EndGroup enforces MAX_RECURSION_DEPTH cleanly without stack overflow.
    let make_nested_groups = |depth: usize| -> Vec<u8> {
        let mut buf = Vec::new();
        for _ in 0..depth {
            wire::encode_tag(&mut buf, 50, WireType::StartGroup);
        }
        for _ in 0..depth {
            wire::encode_tag(&mut buf, 50, WireType::EndGroup);
        }
        buf
    };

    let within_limit = make_nested_groups(MAX_RECURSION_DEPTH);
    assert!(ClientEnvelope::decode(&within_limit).is_ok());
    assert!(ServerEnvelope::decode(&within_limit).is_ok());

    let over_limit = make_nested_groups(MAX_RECURSION_DEPTH + 1);
    assert_eq!(
        ClientEnvelope::decode(&over_limit),
        Err(ProtoError::RecursionLimitExceeded)
    );
    assert_eq!(
        ServerEnvelope::decode(&over_limit),
        Err(ProtoError::RecursionLimitExceeded)
    );

    let way_over_limit = make_nested_groups(500);
    assert_eq!(
        ClientEnvelope::decode(&way_over_limit),
        Err(ProtoError::RecursionLimitExceeded)
    );
    assert_eq!(
        ServerEnvelope::decode(&way_over_limit),
        Err(ProtoError::RecursionLimitExceeded)
    );

    // Multi-level nested length-delimited garbage wrapping unknown field 99 with StartGroup flood.
    let mut wrapped_groups = make_nested_groups(MAX_RECURSION_DEPTH);
    let mut outer = Vec::new();
    push_ld_field(&mut outer, 3, &wrapped_groups);
    assert_eq!(
        ClientEnvelope::decode(&outer),
        Err(ProtoError::RecursionLimitExceeded)
    );
    assert_eq!(
        ServerEnvelope::decode(&outer),
        Err(ProtoError::RecursionLimitExceeded)
    );
    wrapped_groups.clear();
}

#[test]
fn pseudo_random_bytes_never_panic_on_envelope_decoders() {
    let mut rng = Rng::new(0xC0FF_EE42_9876_5432u64);
    let mut buf = Vec::new();
    let mut client_errs = 0usize;
    let mut server_errs = 0usize;

    for i in 0..5_000usize {
        let len = (rng.next_u64() % 257) as usize;
        buf.resize(len, 0);
        rng.fill_bytes(&mut buf);

        // Bias a subset toward valid envelope payload tags with arbitrary nested bytes.
        if i % 4 == 0 && len >= 3 {
            let field = ((i / 4) % 14 + 1) as u8;
            let wt = match i % 3 {
                0 => 2, // length-delimited
                1 => 0, // varint
                _ => (i as u8) & 0x07,
            };
            buf[0] = (field << 3) | wt;
        }

        if ClientEnvelope::decode(&buf).is_err() {
            client_errs += 1;
        }
        if ServerEnvelope::decode(&buf).is_err() {
            server_errs += 1;
        }
        let _ = decode_delimited_batch::<ClientEnvelope>(&buf);
        let _ = decode_delimited_batch::<ServerEnvelope>(&buf);
    }

    // Sanity check: the vast majority of random streams are rejected cleanly.
    assert!(client_errs > 4_000, "unexpectedly few client errors: {client_errs}");
    assert!(server_errs > 4_000, "unexpectedly few server errors: {server_errs}");
}
