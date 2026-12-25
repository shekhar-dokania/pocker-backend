//! Canonical Protobuf v3 message schemas for the `poker.v1` wire protocol.
//!
//! Field numbers, wire types, and `oneof` tags match `proto/poker.proto` 1:1.

use crate::wire::{
    encode_bool_field, encode_bytes_field, encode_enum_field, encode_message_field,
    encode_opt_u32_field, encode_packed_u32_field, encode_packed_u64_field, encode_sint64_field,
    encode_string_always, encode_string_field, encode_u32_always, encode_u32_field,
    encode_u64_field, expect_wire_type, ProtoError, ProtoMessage, Reader, WireType,
};

/// Per-table delta replay ring buffer capacity (`N = 128` deltas).
pub const DELTA_RING_BUFFER_CAPACITY: usize = 128;

/// Bounded outbound per-socket frame queue capacity (`32` frames).
pub const OUTBOUND_SOCKET_QUEUE_BOUND: usize = 32;

/// Default client heartbeat interval in milliseconds (`5s`).
pub const PING_INTERVAL_DEFAULT_MS: u64 = 5_000;

/// Minimum adaptive client heartbeat interval in milliseconds (`2s`).
pub const PING_INTERVAL_MIN_MS: u64 = 2_000;

/// Maximum adaptive client heartbeat interval in milliseconds (`15s`).
pub const PING_INTERVAL_MAX_MS: u64 = 15_000;

/// Maximum encoded byte budget for `PlayerAction` and `ActionApplied` frames.
pub const MAX_COMPACT_ACTION_FRAME_BYTES: usize = 50;

/// Helper to merge a `oneof` embedded message field following Proto3 semantics:
/// if `slot` already contains the matching variant (via `extract`), merge into it;
/// otherwise reset `slot` to a new default instance and merge into that.
fn merge_oneof_msg<T, M, F>(
    slot: &mut Option<T>,
    reader: &mut Reader<'_>,
    wire_type: WireType,
    wrap: fn(M) -> T,
    extract_mut: F,
) -> Result<(), ProtoError>
where
    M: ProtoMessage,
    F: FnOnce(&mut T) -> Option<&mut M>,
{
    expect_wire_type(wire_type, WireType::LengthDelimited)?;
    let mut sub = reader.read_submessage_reader()?;
    if let Some(existing) = slot.as_mut().and_then(extract_mut) {
        existing.merge_from(&mut sub)
    } else {
        let mut msg = M::default();
        msg.merge_from(&mut sub)?;
        *slot = Some(wrap(msg));
        Ok(())
    }
}

/// Decodes a message from `reader` field-by-field until EOF, automatically skipping unknown fields.
fn decode_fields<F>(reader: &mut Reader<'_>, mut on_field: F) -> Result<(), ProtoError>
where
    F: FnMut(u32, WireType, &mut Reader<'_>) -> Result<bool, ProtoError>,
{
    while !reader.is_empty() {
        let (field_number, wire_type) = reader.read_tag()?;
        let handled = on_field(field_number, wire_type, reader)?;
        if !handled {
            reader.skip_field(wire_type)?;
        }
    }
    Ok(())
}

/// Helper to decode an `i32` enum discriminant from a varint field.
fn read_enum<E: TryFrom<i32, Error = ProtoError>>(
    reader: &mut Reader<'_>,
    wire_type: WireType,
) -> Result<E, ProtoError> {
    expect_wire_type(wire_type, WireType::Varint)?;
    E::try_from(reader.read_enum_raw()?)
}

/// Connection signal quality indicator derived from RTT and jitter/packet loss.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Hash)]
#[repr(i32)]
pub enum SignalQuality {
    /// Good connection (`RTT < 120ms` and no packet loss).
    #[default]
    Good = 0,
    /// Fair connection (`120ms <= RTT <= 300ms` without packet loss).
    Fair = 1,
    /// Poor connection (`RTT > 300ms` or packet loss detected).
    Poor = 2,
}

impl SignalQuality {
    /// Classifies signal quality from rolling RTT (ms) and packet-loss status.
    #[inline]
    pub const fn from_rtt_and_loss(rtt_ms: u32, has_packet_loss: bool) -> Self {
        if has_packet_loss || rtt_ms > 300 {
            Self::Poor
        } else if rtt_ms >= 120 {
            Self::Fair
        } else {
            Self::Good
        }
    }
}

impl TryFrom<i32> for SignalQuality {
    type Error = ProtoError;
    fn try_from(value: i32) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Good),
            1 => Ok(Self::Fair),
            2 => Ok(Self::Poor),
            _ => Err(ProtoError::InvalidEnumValue {
                enum_name: "SignalQuality",
                value,
            }),
        }
    }
}

/// Supported poker game variants.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Hash)]
#[repr(i32)]
pub enum GameVariant {
    /// No-Limit Texas Hold'em (2 hole cards).
    #[default]
    Nlh = 0,
    /// Pot-Limit Omaha 4-card (4 hole cards, exact 2-of-4 hand evaluation).
    Plo4 = 1,
    /// Pot-Limit Omaha 5-card (5 hole cards, exact 2-of-5 hand evaluation).
    Plo5 = 2,
}

impl TryFrom<i32> for GameVariant {
    type Error = ProtoError;
    fn try_from(value: i32) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Nlh),
            1 => Ok(Self::Plo4),
            2 => Ok(Self::Plo5),
            _ => Err(ProtoError::InvalidEnumValue {
                enum_name: "GameVariant",
                value,
            }),
        }
    }
}

/// Hand street / phase.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Hash)]
#[repr(i32)]
pub enum Street {
    /// Waiting between hands.
    #[default]
    Waiting = 0,
    /// Preflop betting round.
    Preflop = 1,
    /// Flop betting round.
    Flop = 2,
    /// Turn betting round.
    Turn = 3,
    /// River betting round.
    River = 4,
    /// Showdown / pot distribution.
    Showdown = 5,
    /// Awaiting Run-It-Twice mutual consent from all-in contenders.
    RitConsent = 6,
}

impl TryFrom<i32> for Street {
    type Error = ProtoError;
    fn try_from(value: i32) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Waiting),
            1 => Ok(Self::Preflop),
            2 => Ok(Self::Flop),
            3 => Ok(Self::Turn),
            4 => Ok(Self::River),
            5 => Ok(Self::Showdown),
            6 => Ok(Self::RitConsent),
            _ => Err(ProtoError::InvalidEnumValue {
                enum_name: "Street",
                value,
            }),
        }
    }
}

/// Seat occupancy and participation state.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Hash)]
#[repr(i32)]
pub enum SeatStatus {
    /// Seat is unoccupied.
    #[default]
    Empty = 0,
    /// Seat is active in the current hand.
    Active = 1,
    /// Seat folded in the current hand.
    Folded = 2,
    /// Seat is all-in in the current hand.
    AllIn = 3,
    /// Seat is sitting out.
    SittingOut = 4,
    /// Seat is temporarily disconnected (DisconnectGraceTimer active if acting).
    Disconnected = 5,
}

impl TryFrom<i32> for SeatStatus {
    type Error = ProtoError;
    fn try_from(value: i32) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Empty),
            1 => Ok(Self::Active),
            2 => Ok(Self::Folded),
            3 => Ok(Self::AllIn),
            4 => Ok(Self::SittingOut),
            5 => Ok(Self::Disconnected),
            _ => Err(ProtoError::InvalidEnumValue {
                enum_name: "SeatStatus",
                value,
            }),
        }
    }
}

/// Player betting action kind.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Hash)]
#[repr(i32)]
pub enum ActionKind {
    /// Fold hand.
    #[default]
    Fold = 0,
    /// Check (zero bet).
    Check = 1,
    /// Call current bet.
    Call = 2,
    /// Open bet on a street with no prior bet.
    Bet = 3,
    /// Raise to a total street wager amount.
    RaiseTo = 4,
    /// Commit all remaining chips.
    AllIn = 5,
    /// Post a UTG or Mississippi straddle.
    PostStraddle = 6,
}

impl TryFrom<i32> for ActionKind {
    type Error = ProtoError;
    fn try_from(value: i32) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Fold),
            1 => Ok(Self::Check),
            2 => Ok(Self::Call),
            3 => Ok(Self::Bet),
            4 => Ok(Self::RaiseTo),
            5 => Ok(Self::AllIn),
            6 => Ok(Self::PostStraddle),
            _ => Err(ProtoError::InvalidEnumValue {
                enum_name: "ActionKind",
                value,
            }),
        }
    }
}

/// Post-hand hole card reveal selection.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Hash)]
#[repr(i32)]
pub enum ShowMask {
    /// Muck all hole cards.
    #[default]
    Muck = 0,
    /// Show only the first hole card.
    First = 1,
    /// Show only the second hole card.
    Second = 2,
    /// Show all hole cards.
    Both = 3,
    /// Show custom bitmask of cards (used for PLO4/PLO5 subsets).
    Custom = 4,
}

impl TryFrom<i32> for ShowMask {
    type Error = ProtoError;
    fn try_from(value: i32) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Muck),
            1 => Ok(Self::First),
            2 => Ok(Self::Second),
            3 => Ok(Self::Both),
            4 => Ok(Self::Custom),
            _ => Err(ProtoError::InvalidEnumValue {
                enum_name: "ShowMask",
                value,
            }),
        }
    }
}

/// Rejection reason returned in [`ActionAck`].
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Hash)]
#[repr(i32)]
pub enum ActionRejectReason {
    /// Action was accepted (no rejection).
    #[default]
    None = 0,
    /// Turn token or hand ID is stale (optimistic UI should snap to server state).
    StaleTurn = 1,
    /// Action kind is illegal in the current betting state.
    IllegalAction = 2,
    /// Bet/raise amount violates min-raise or pot-limit rules.
    InvalidAmount = 3,
    /// Submitting player is not the acting seat.
    NotYourTurn = 4,
    /// Table is currently paused by floor control or zero-balance pause.
    TablePaused = 5,
}

impl TryFrom<i32> for ActionRejectReason {
    type Error = ProtoError;
    fn try_from(value: i32) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::None),
            1 => Ok(Self::StaleTurn),
            2 => Ok(Self::IllegalAction),
            3 => Ok(Self::InvalidAmount),
            4 => Ok(Self::NotYourTurn),
            5 => Ok(Self::TablePaused),
            _ => Err(ProtoError::InvalidEnumValue {
                enum_name: "ActionRejectReason",
                value,
            }),
        }
    }
}

/// Client-configured automatic pre-action for the upcoming turn.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Hash)]
#[repr(i32)]
pub enum PreActionKind {
    /// No pre-action queued.
    #[default]
    PreActionNone = 0,
    /// Check if facing no bet, otherwise fold.
    PreActionCheckOrFold = 1,
    /// Check only (automatically cleared if facing a bet).
    PreActionCheck = 2,
    /// Call up to `viewer_pre_action_amount` / `expected_bet` (cleared on escalation).
    PreActionCall = 3,
    /// Check if facing no bet or call any wager amount.
    PreActionCallAny = 4,
    /// Fold immediately when turn arrives.
    PreActionFold = 5,
}

impl TryFrom<i32> for PreActionKind {
    type Error = ProtoError;
    fn try_from(value: i32) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::PreActionNone),
            1 => Ok(Self::PreActionCheckOrFold),
            2 => Ok(Self::PreActionCheck),
            3 => Ok(Self::PreActionCall),
            4 => Ok(Self::PreActionCallAny),
            5 => Ok(Self::PreActionFold),
            _ => Err(ProtoError::InvalidEnumValue {
                enum_name: "PreActionKind",
                value,
            }),
        }
    }
}

/// Phase of the pre-deal multi-party commit-reveal seed ceremony.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Hash)]
#[repr(i32)]
pub enum SeedCeremonyPhase {
    /// Unspecified phase.
    #[default]
    SeedCeremonyUnspecified = 0,
    /// Phase 1: server broadcasts `server_commit` and requests `client_commit`.
    SeedCeremonyCommit = 1,
    /// Phase 2: server broadcasts collected `client_commits` and requests `client_secret`.
    SeedCeremonyReveal = 2,
}

impl TryFrom<i32> for SeedCeremonyPhase {
    type Error = ProtoError;
    fn try_from(value: i32) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::SeedCeremonyUnspecified),
            1 => Ok(Self::SeedCeremonyCommit),
            2 => Ok(Self::SeedCeremonyReveal),
            _ => Err(ProtoError::InvalidEnumValue {
                enum_name: "SeedCeremonyPhase",
                value,
            }),
        }
    }
}

// ============================================================================
// Envelopes
// ============================================================================

/// Top-level server-to-client WebSocket binary frame envelope.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ServerEnvelope {
    /// Monotonic per-table sequence number.
    pub server_seq: u64,
    /// Authoritative server UTC timestamp in milliseconds.
    pub server_time_ms: u64,
    /// Typed server frame payload (`oneof payload`).
    pub payload: Option<ServerPayload>,
}

impl ServerEnvelope {
    /// Constructs a new [`ServerEnvelope`].
    #[inline]
    pub const fn new(server_seq: u64, server_time_ms: u64, payload: ServerPayload) -> Self {
        Self {
            server_seq,
            server_time_ms,
            payload: Some(payload),
        }
    }
}

/// `oneof payload` variants inside [`ServerEnvelope`].
#[derive(Clone, Debug, Eq, PartialEq)]
#[allow(clippy::large_enum_variant)]
pub enum ServerPayload {
    /// Full redacted table snapshot (field 3).
    Snapshot(TableSnapshot),
    /// Incremental redacted table delta (field 4).
    Delta(TableDelta),
    /// Optimistic action acknowledgement or stale-turn rejection (field 5).
    ActionAck(ActionAck),
    /// Heartbeat pong echoing client timestamp and server UTC ms (field 6).
    Pong(Pong),
    /// Seat-level signal quality update (field 7).
    SignalUpdate(SignalMapUpdate),
    /// Session lifecycle, low-credit, takeover, or resync notice (field 8).
    Notice(SessionNotice),
    /// Multi-party commit-reveal hand seed ceremony prompt (field 9).
    SeedCeremony(SeedCeremonyEvent),
}

impl ProtoMessage for ServerEnvelope {
    fn encode(&self, buf: &mut Vec<u8>) {
        encode_u64_field(buf, 1, self.server_seq);
        encode_u64_field(buf, 2, self.server_time_ms);
        match &self.payload {
            Some(ServerPayload::Snapshot(m)) => encode_message_field(buf, 3, m),
            Some(ServerPayload::Delta(m)) => encode_message_field(buf, 4, m),
            Some(ServerPayload::ActionAck(m)) => encode_message_field(buf, 5, m),
            Some(ServerPayload::Pong(m)) => encode_message_field(buf, 6, m),
            Some(ServerPayload::SignalUpdate(m)) => encode_message_field(buf, 7, m),
            Some(ServerPayload::Notice(m)) => encode_message_field(buf, 8, m),
            Some(ServerPayload::SeedCeremony(m)) => encode_message_field(buf, 9, m),
            None => {}
        }
    }

    fn merge_from(&mut self, reader: &mut Reader<'_>) -> Result<(), ProtoError> {
        decode_fields(reader, |field, wt, r| match field {
            1 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.server_seq = r.read_varint()?;
                Ok(true)
            }
            2 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.server_time_ms = r.read_varint()?;
                Ok(true)
            }
            3 => {
                merge_oneof_msg(
                    &mut self.payload,
                    r,
                    wt,
                    ServerPayload::Snapshot,
                    |p| match p {
                        ServerPayload::Snapshot(m) => Some(m),
                        _ => None,
                    },
                )?;
                Ok(true)
            }
            4 => {
                merge_oneof_msg(&mut self.payload, r, wt, ServerPayload::Delta, |p| match p {
                    ServerPayload::Delta(m) => Some(m),
                    _ => None,
                })?;
                Ok(true)
            }
            5 => {
                merge_oneof_msg(
                    &mut self.payload,
                    r,
                    wt,
                    ServerPayload::ActionAck,
                    |p| match p {
                        ServerPayload::ActionAck(m) => Some(m),
                        _ => None,
                    },
                )?;
                Ok(true)
            }
            6 => {
                merge_oneof_msg(&mut self.payload, r, wt, ServerPayload::Pong, |p| match p {
                    ServerPayload::Pong(m) => Some(m),
                    _ => None,
                })?;
                Ok(true)
            }
            7 => {
                merge_oneof_msg(
                    &mut self.payload,
                    r,
                    wt,
                    ServerPayload::SignalUpdate,
                    |p| match p {
                        ServerPayload::SignalUpdate(m) => Some(m),
                        _ => None,
                    },
                )?;
                Ok(true)
            }
            8 => {
                merge_oneof_msg(
                    &mut self.payload,
                    r,
                    wt,
                    ServerPayload::Notice,
                    |p| match p {
                        ServerPayload::Notice(m) => Some(m),
                        _ => None,
                    },
                )?;
                Ok(true)
            }
            9 => {
                merge_oneof_msg(
                    &mut self.payload,
                    r,
                    wt,
                    ServerPayload::SeedCeremony,
                    |p| match p {
                        ServerPayload::SeedCeremony(m) => Some(m),
                        _ => None,
                    },
                )?;
                Ok(true)
            }
            _ => Ok(false),
        })
    }
}

/// Top-level client-to-server WebSocket binary frame envelope.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ClientEnvelope {
    /// Client-assigned message ID used for acknowledgement correlation.
    pub client_msg_id: u64,
    /// Typed client request payload (`oneof payload`).
    pub payload: Option<ClientPayload>,
}

impl ClientEnvelope {
    /// Constructs a new [`ClientEnvelope`].
    #[inline]
    pub const fn new(client_msg_id: u64, payload: ClientPayload) -> Self {
        Self {
            client_msg_id,
            payload: Some(payload),
        }
    }
}

/// `oneof payload` variants inside [`ClientEnvelope`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ClientPayload {
    /// Join table or resume from `last_seen_server_seq` (field 2).
    Join(JoinOrResume),
    /// Submit an idempotent turn action (field 3).
    Action(PlayerAction),
    /// Respond to a Run-It-Twice offer (field 4).
    Rit(RitResponse),
    /// Show One / Show Both / Muck cards post-hand (field 5).
    ShowCards(ShowCardsCmd),
    /// Request a post-hand Rabbit Hunt peek (field 6).
    RabbitHunt(RabbitHuntCmd),
    /// Acknowledge receipt up to a server sequence (field 7).
    Ack(AckSeq),
    /// Heartbeat ping for RTT and clock-drift measurement (field 8).
    Ping(Ping),
    /// Host or Club Manager floor control command (field 9).
    FloorCmd(FloorCommand),
    /// Table text chat or quick preset reaction (field 10).
    Chat(ChatCommand),
    /// Manually activate personal timebank during the acting player's turn (field 11).
    ActivateTimebank(ActivateTimebankCmd),
    /// Configure or clear a queued pre-action before the player's turn arrives (field 12).
    SetPreAction(SetPreActionCmd),
    /// Submit `SHA-256(client_secret)` commit for an upcoming hand (field 13).
    SeedCommit(SeedCommitCmd),
    /// Reveal 32-byte `client_secret` after server broadcasts commits (field 14).
    SeedReveal(SeedRevealCmd),
}

impl ProtoMessage for ClientEnvelope {
    fn encode(&self, buf: &mut Vec<u8>) {
        encode_u64_field(buf, 1, self.client_msg_id);
        match &self.payload {
            Some(ClientPayload::Join(m)) => encode_message_field(buf, 2, m),
            Some(ClientPayload::Action(m)) => encode_message_field(buf, 3, m),
            Some(ClientPayload::Rit(m)) => encode_message_field(buf, 4, m),
            Some(ClientPayload::ShowCards(m)) => encode_message_field(buf, 5, m),
            Some(ClientPayload::RabbitHunt(m)) => encode_message_field(buf, 6, m),
            Some(ClientPayload::Ack(m)) => encode_message_field(buf, 7, m),
            Some(ClientPayload::Ping(m)) => encode_message_field(buf, 8, m),
            Some(ClientPayload::FloorCmd(m)) => encode_message_field(buf, 9, m),
            Some(ClientPayload::Chat(m)) => encode_message_field(buf, 10, m),
            Some(ClientPayload::ActivateTimebank(m)) => encode_message_field(buf, 11, m),
            Some(ClientPayload::SetPreAction(m)) => encode_message_field(buf, 12, m),
            Some(ClientPayload::SeedCommit(m)) => encode_message_field(buf, 13, m),
            Some(ClientPayload::SeedReveal(m)) => encode_message_field(buf, 14, m),
            None => {}
        }
    }

    fn merge_from(&mut self, reader: &mut Reader<'_>) -> Result<(), ProtoError> {
        decode_fields(reader, |field, wt, r| match field {
            1 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.client_msg_id = r.read_varint()?;
                Ok(true)
            }
            2 => {
                merge_oneof_msg(&mut self.payload, r, wt, ClientPayload::Join, |p| match p {
                    ClientPayload::Join(m) => Some(m),
                    _ => None,
                })?;
                Ok(true)
            }
            3 => {
                merge_oneof_msg(
                    &mut self.payload,
                    r,
                    wt,
                    ClientPayload::Action,
                    |p| match p {
                        ClientPayload::Action(m) => Some(m),
                        _ => None,
                    },
                )?;
                Ok(true)
            }
            4 => {
                merge_oneof_msg(&mut self.payload, r, wt, ClientPayload::Rit, |p| match p {
                    ClientPayload::Rit(m) => Some(m),
                    _ => None,
                })?;
                Ok(true)
            }
            5 => {
                merge_oneof_msg(
                    &mut self.payload,
                    r,
                    wt,
                    ClientPayload::ShowCards,
                    |p| match p {
                        ClientPayload::ShowCards(m) => Some(m),
                        _ => None,
                    },
                )?;
                Ok(true)
            }
            6 => {
                merge_oneof_msg(
                    &mut self.payload,
                    r,
                    wt,
                    ClientPayload::RabbitHunt,
                    |p| match p {
                        ClientPayload::RabbitHunt(m) => Some(m),
                        _ => None,
                    },
                )?;
                Ok(true)
            }
            7 => {
                merge_oneof_msg(&mut self.payload, r, wt, ClientPayload::Ack, |p| match p {
                    ClientPayload::Ack(m) => Some(m),
                    _ => None,
                })?;
                Ok(true)
            }
            8 => {
                merge_oneof_msg(&mut self.payload, r, wt, ClientPayload::Ping, |p| match p {
                    ClientPayload::Ping(m) => Some(m),
                    _ => None,
                })?;
                Ok(true)
            }
            9 => {
                merge_oneof_msg(
                    &mut self.payload,
                    r,
                    wt,
                    ClientPayload::FloorCmd,
                    |p| match p {
                        ClientPayload::FloorCmd(m) => Some(m),
                        _ => None,
                    },
                )?;
                Ok(true)
            }
            10 => {
                merge_oneof_msg(&mut self.payload, r, wt, ClientPayload::Chat, |p| match p {
                    ClientPayload::Chat(m) => Some(m),
                    _ => None,
                })?;
                Ok(true)
            }
            11 => {
                merge_oneof_msg(
                    &mut self.payload,
                    r,
                    wt,
                    ClientPayload::ActivateTimebank,
                    |p| match p {
                        ClientPayload::ActivateTimebank(m) => Some(m),
                        _ => None,
                    },
                )?;
                Ok(true)
            }
            12 => {
                merge_oneof_msg(
                    &mut self.payload,
                    r,
                    wt,
                    ClientPayload::SetPreAction,
                    |p| match p {
                        ClientPayload::SetPreAction(m) => Some(m),
                        _ => None,
                    },
                )?;
                Ok(true)
            }
            13 => {
                merge_oneof_msg(
                    &mut self.payload,
                    r,
                    wt,
                    ClientPayload::SeedCommit,
                    |p| match p {
                        ClientPayload::SeedCommit(m) => Some(m),
                        _ => None,
                    },
                )?;
                Ok(true)
            }
            14 => {
                merge_oneof_msg(
                    &mut self.payload,
                    r,
                    wt,
                    ClientPayload::SeedReveal,
                    |p| match p {
                        ClientPayload::SeedReveal(m) => Some(m),
                        _ => None,
                    },
                )?;
                Ok(true)
            }
            _ => Ok(false),
        })
    }
}

// ============================================================================
// Client Payloads
// ============================================================================

/// Initial join or seamless reconnect delta-replay request.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct JoinOrResume {
    /// Target table identifier or 6-char standalone room code.
    pub table_id: String,
    /// Authenticated session JWT.
    pub auth_jwt: String,
    /// Highest `server_seq` already applied by the client (`0` for fresh join).
    pub last_seen_server_seq: u64,
    /// When `true`, cleanly takes over an active seat from another device.
    pub take_over: bool,
    /// Client wire protocol version for skew diagnostics.
    pub client_protocol_version: u32,
}

impl ProtoMessage for JoinOrResume {
    fn encode(&self, buf: &mut Vec<u8>) {
        encode_string_field(buf, 1, &self.table_id);
        encode_string_field(buf, 2, &self.auth_jwt);
        encode_u64_field(buf, 3, self.last_seen_server_seq);
        encode_bool_field(buf, 4, self.take_over);
        encode_u32_field(buf, 5, self.client_protocol_version);
    }

    fn merge_from(&mut self, reader: &mut Reader<'_>) -> Result<(), ProtoError> {
        decode_fields(reader, |field, wt, r| match field {
            1 => {
                expect_wire_type(wt, WireType::LengthDelimited)?;
                self.table_id = r.read_string()?;
                Ok(true)
            }
            2 => {
                expect_wire_type(wt, WireType::LengthDelimited)?;
                self.auth_jwt = r.read_string()?;
                Ok(true)
            }
            3 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.last_seen_server_seq = r.read_varint()?;
                Ok(true)
            }
            4 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.take_over = r.read_bool()?;
                Ok(true)
            }
            5 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.client_protocol_version = r.read_u32()?;
                Ok(true)
            }
            _ => Ok(false),
        })
    }
}

/// Idempotent player turn action (`< 50` bytes on the wire).
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct PlayerAction {
    /// Hand identifier.
    pub hand_id: u64,
    /// Server-issued per-turn token used for idempotent deduplication.
    pub turn_token: u64,
    /// Action kind (`Fold`, `Check`, `Call`, `Bet`, `RaiseTo`, `AllIn`, `PostStraddle`).
    pub action_kind: ActionKind,
    /// Wager amount (for `Bet`, `RaiseTo`, or `Call` / `AllIn` display).
    pub amount: u64,
}

impl ProtoMessage for PlayerAction {
    fn encode(&self, buf: &mut Vec<u8>) {
        encode_u64_field(buf, 1, self.hand_id);
        encode_u64_field(buf, 2, self.turn_token);
        encode_enum_field(buf, 3, self.action_kind as i32);
        encode_u64_field(buf, 4, self.amount);
    }

    fn merge_from(&mut self, reader: &mut Reader<'_>) -> Result<(), ProtoError> {
        decode_fields(reader, |field, wt, r| match field {
            1 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.hand_id = r.read_varint()?;
                Ok(true)
            }
            2 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.turn_token = r.read_varint()?;
                Ok(true)
            }
            3 => {
                self.action_kind = read_enum(r, wt)?;
                Ok(true)
            }
            4 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.amount = r.read_varint()?;
                Ok(true)
            }
            _ => Ok(false),
        })
    }
}

/// Mutual Run-It-Twice consent response.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct RitResponse {
    /// Hand identifier.
    pub hand_id: u64,
    /// Whether the contender accepts running it twice.
    pub accept: bool,
}

impl ProtoMessage for RitResponse {
    fn encode(&self, buf: &mut Vec<u8>) {
        encode_u64_field(buf, 1, self.hand_id);
        encode_bool_field(buf, 2, self.accept);
    }

    fn merge_from(&mut self, reader: &mut Reader<'_>) -> Result<(), ProtoError> {
        decode_fields(reader, |field, wt, r| match field {
            1 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.hand_id = r.read_varint()?;
                Ok(true)
            }
            2 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.accept = r.read_bool()?;
                Ok(true)
            }
            _ => Ok(false),
        })
    }
}

/// Post-hand Show One / Show Both / Muck command.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct ShowCardsCmd {
    /// Hand identifier.
    pub hand_id: u64,
    /// Selected reveal mode.
    pub mask: ShowMask,
    /// Custom card bitmask when `mask == ShowMask::Custom`.
    pub custom_mask: u32,
}

impl ProtoMessage for ShowCardsCmd {
    fn encode(&self, buf: &mut Vec<u8>) {
        encode_u64_field(buf, 1, self.hand_id);
        encode_enum_field(buf, 2, self.mask as i32);
        encode_u32_field(buf, 3, self.custom_mask);
    }

    fn merge_from(&mut self, reader: &mut Reader<'_>) -> Result<(), ProtoError> {
        decode_fields(reader, |field, wt, r| match field {
            1 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.hand_id = r.read_varint()?;
                Ok(true)
            }
            2 => {
                self.mask = read_enum(r, wt)?;
                Ok(true)
            }
            3 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.custom_mask = r.read_u32()?;
                Ok(true)
            }
            _ => Ok(false),
        })
    }
}

/// Request a post-hand Rabbit Hunt reveal of undealt street cards.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct RabbitHuntCmd {
    /// Hand identifier.
    pub hand_id: u64,
}

impl ProtoMessage for RabbitHuntCmd {
    fn encode(&self, buf: &mut Vec<u8>) {
        encode_u64_field(buf, 1, self.hand_id);
    }

    fn merge_from(&mut self, reader: &mut Reader<'_>) -> Result<(), ProtoError> {
        decode_fields(reader, |field, wt, r| match field {
            1 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.hand_id = r.read_varint()?;
                Ok(true)
            }
            _ => Ok(false),
        })
    }
}

/// Cumulative sequence acknowledgement from client to server.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct AckSeq {
    /// Highest contiguous `server_seq` processed by the client.
    pub last_received_server_seq: u64,
}

impl ProtoMessage for AckSeq {
    fn encode(&self, buf: &mut Vec<u8>) {
        encode_u64_field(buf, 1, self.last_received_server_seq);
    }

    fn merge_from(&mut self, reader: &mut Reader<'_>) -> Result<(), ProtoError> {
        decode_fields(reader, |field, wt, r| match field {
            1 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.last_received_server_seq = r.read_varint()?;
                Ok(true)
            }
            _ => Ok(false),
        })
    }
}

/// Client heartbeat ping for RTT and clock-drift measurement.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct Ping {
    /// Client monotonic or epoch timestamp in milliseconds.
    pub client_ts_ms: u64,
}

impl ProtoMessage for Ping {
    fn encode(&self, buf: &mut Vec<u8>) {
        encode_u64_field(buf, 1, self.client_ts_ms);
    }

    fn merge_from(&mut self, reader: &mut Reader<'_>) -> Result<(), ProtoError> {
        decode_fields(reader, |field, wt, r| match field {
            1 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.client_ts_ms = r.read_varint()?;
                Ok(true)
            }
            _ => Ok(false),
        })
    }
}

/// Host or Club Manager floor control command.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct FloorCommand {
    /// Concrete floor control operation (`oneof command`).
    pub command: Option<FloorControlKind>,
}

/// `oneof command` variants inside [`FloorCommand`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FloorControlKind {
    /// Approve or reject a pending virtual chip buy-in request (field 1).
    ApproveBuyIn(ApproveBuyIn),
    /// Pause or resume the table clock (field 2).
    Pause(PauseTable),
    /// Queue a manual Bomb Pot for the next hand (field 3).
    BombPot(QueueBombPot),
    /// Kick a player from the table and optionally ban from the Club (field 4).
    Kick(KickPlayer),
    /// Force a seated player to sit out (field 5).
    ForceSitOut(ForceSitOut),
    /// Apply a mid-session stack adjustment between hands (field 6).
    AdjustStack(AdjustStackCmd),
}

impl ProtoMessage for FloorCommand {
    fn encode(&self, buf: &mut Vec<u8>) {
        match &self.command {
            Some(FloorControlKind::ApproveBuyIn(m)) => encode_message_field(buf, 1, m),
            Some(FloorControlKind::Pause(m)) => encode_message_field(buf, 2, m),
            Some(FloorControlKind::BombPot(m)) => encode_message_field(buf, 3, m),
            Some(FloorControlKind::Kick(m)) => encode_message_field(buf, 4, m),
            Some(FloorControlKind::ForceSitOut(m)) => encode_message_field(buf, 5, m),
            Some(FloorControlKind::AdjustStack(m)) => encode_message_field(buf, 6, m),
            None => {}
        }
    }

    fn merge_from(&mut self, reader: &mut Reader<'_>) -> Result<(), ProtoError> {
        decode_fields(reader, |field, wt, r| match field {
            1 => {
                merge_oneof_msg(
                    &mut self.command,
                    r,
                    wt,
                    FloorControlKind::ApproveBuyIn,
                    |c| match c {
                        FloorControlKind::ApproveBuyIn(m) => Some(m),
                        _ => None,
                    },
                )?;
                Ok(true)
            }
            2 => {
                merge_oneof_msg(&mut self.command, r, wt, FloorControlKind::Pause, |c| match c {
                    FloorControlKind::Pause(m) => Some(m),
                    _ => None,
                })?;
                Ok(true)
            }
            3 => {
                merge_oneof_msg(
                    &mut self.command,
                    r,
                    wt,
                    FloorControlKind::BombPot,
                    |c| match c {
                        FloorControlKind::BombPot(m) => Some(m),
                        _ => None,
                    },
                )?;
                Ok(true)
            }
            4 => {
                merge_oneof_msg(&mut self.command, r, wt, FloorControlKind::Kick, |c| match c {
                    FloorControlKind::Kick(m) => Some(m),
                    _ => None,
                })?;
                Ok(true)
            }
            5 => {
                merge_oneof_msg(
                    &mut self.command,
                    r,
                    wt,
                    FloorControlKind::ForceSitOut,
                    |c| match c {
                        FloorControlKind::ForceSitOut(m) => Some(m),
                        _ => None,
                    },
                )?;
                Ok(true)
            }
            6 => {
                merge_oneof_msg(
                    &mut self.command,
                    r,
                    wt,
                    FloorControlKind::AdjustStack,
                    |c| match c {
                        FloorControlKind::AdjustStack(m) => Some(m),
                        _ => None,
                    },
                )?;
                Ok(true)
            }
            _ => Ok(false),
        })
    }
}

/// Approve or reject a pending virtual chip buy-in request.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ApproveBuyIn {
    /// Buy-in request identifier.
    pub request_id: String,
    /// Target player user ID.
    pub user_id: u64,
    /// Virtual chip amount requested.
    pub amount: u64,
    /// `true` to approve, `false` to reject.
    pub approved: bool,
}

impl ProtoMessage for ApproveBuyIn {
    fn encode(&self, buf: &mut Vec<u8>) {
        encode_string_field(buf, 1, &self.request_id);
        encode_u64_field(buf, 2, self.user_id);
        encode_u64_field(buf, 3, self.amount);
        encode_bool_field(buf, 4, self.approved);
    }

    fn merge_from(&mut self, reader: &mut Reader<'_>) -> Result<(), ProtoError> {
        decode_fields(reader, |field, wt, r| match field {
            1 => {
                expect_wire_type(wt, WireType::LengthDelimited)?;
                self.request_id = r.read_string()?;
                Ok(true)
            }
            2 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.user_id = r.read_varint()?;
                Ok(true)
            }
            3 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.amount = r.read_varint()?;
                Ok(true)
            }
            4 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.approved = r.read_bool()?;
                Ok(true)
            }
            _ => Ok(false),
        })
    }
}

/// Pause or resume the table clock.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PauseTable {
    /// `true` to pause, `false` to resume.
    pub paused: bool,
    /// Human-readable reason shown in the table feed.
    pub reason: String,
}

impl ProtoMessage for PauseTable {
    fn encode(&self, buf: &mut Vec<u8>) {
        encode_bool_field(buf, 1, self.paused);
        encode_string_field(buf, 2, &self.reason);
    }

    fn merge_from(&mut self, reader: &mut Reader<'_>) -> Result<(), ProtoError> {
        decode_fields(reader, |field, wt, r| match field {
            1 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.paused = r.read_bool()?;
                Ok(true)
            }
            2 => {
                expect_wire_type(wt, WireType::LengthDelimited)?;
                self.reason = r.read_string()?;
                Ok(true)
            }
            _ => Ok(false),
        })
    }
}

/// Queue a manual Bomb Pot for the next hand.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct QueueBombPot {
    /// Virtual chip ante posted by each active seat.
    pub ante: u64,
    /// `true` for Double-Board Bomb Pot, `false` for Single-Board.
    pub double_board: bool,
}

impl ProtoMessage for QueueBombPot {
    fn encode(&self, buf: &mut Vec<u8>) {
        encode_u64_field(buf, 1, self.ante);
        encode_bool_field(buf, 2, self.double_board);
    }

    fn merge_from(&mut self, reader: &mut Reader<'_>) -> Result<(), ProtoError> {
        decode_fields(reader, |field, wt, r| match field {
            1 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.ante = r.read_varint()?;
                Ok(true)
            }
            2 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.double_board = r.read_bool()?;
                Ok(true)
            }
            _ => Ok(false),
        })
    }
}

/// Kick a seated player from the table (and optionally ban from the Club).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct KickPlayer {
    /// Target player user ID.
    pub user_id: u64,
    /// Seat index.
    pub seat: u32,
    /// Whether to also apply an account-level Club ban.
    pub ban_from_club: bool,
    /// Reason for audit log and player notification.
    pub reason: String,
}

impl ProtoMessage for KickPlayer {
    fn encode(&self, buf: &mut Vec<u8>) {
        encode_u64_field(buf, 1, self.user_id);
        encode_u32_field(buf, 2, self.seat);
        encode_bool_field(buf, 3, self.ban_from_club);
        encode_string_field(buf, 4, &self.reason);
    }

    fn merge_from(&mut self, reader: &mut Reader<'_>) -> Result<(), ProtoError> {
        decode_fields(reader, |field, wt, r| match field {
            1 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.user_id = r.read_varint()?;
                Ok(true)
            }
            2 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.seat = r.read_u32()?;
                Ok(true)
            }
            3 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.ban_from_club = r.read_bool()?;
                Ok(true)
            }
            4 => {
                expect_wire_type(wt, WireType::LengthDelimited)?;
                self.reason = r.read_string()?;
                Ok(true)
            }
            _ => Ok(false),
        })
    }
}

/// Force a seated player to sit out.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct ForceSitOut {
    /// Target player user ID.
    pub user_id: u64,
    /// Target seat index.
    pub seat: u32,
}

impl ProtoMessage for ForceSitOut {
    fn encode(&self, buf: &mut Vec<u8>) {
        encode_u64_field(buf, 1, self.user_id);
        encode_u32_field(buf, 2, self.seat);
    }

    fn merge_from(&mut self, reader: &mut Reader<'_>) -> Result<(), ProtoError> {
        decode_fields(reader, |field, wt, r| match field {
            1 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.user_id = r.read_varint()?;
                Ok(true)
            }
            2 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.seat = r.read_u32()?;
                Ok(true)
            }
            _ => Ok(false),
        })
    }
}

/// Mid-session virtual stack adjustment applied between hands.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct AdjustStackCmd {
    /// Target seat index.
    pub seat: u32,
    /// Signed chip adjustment (`sint64`).
    pub delta: i64,
    /// Mandatory public audit reason.
    pub reason: String,
}

impl ProtoMessage for AdjustStackCmd {
    fn encode(&self, buf: &mut Vec<u8>) {
        encode_u32_field(buf, 1, self.seat);
        encode_sint64_field(buf, 2, self.delta);
        encode_string_field(buf, 3, &self.reason);
    }

    fn merge_from(&mut self, reader: &mut Reader<'_>) -> Result<(), ProtoError> {
        decode_fields(reader, |field, wt, r| match field {
            1 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.seat = r.read_u32()?;
                Ok(true)
            }
            2 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.delta = r.read_sint64()?;
                Ok(true)
            }
            3 => {
                expect_wire_type(wt, WireType::LengthDelimited)?;
                self.reason = r.read_string()?;
                Ok(true)
            }
            _ => Ok(false),
        })
    }
}

/// Mutable table chat message or quick preset reaction command.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ChatCommand {
    /// Text chat or preset reaction ID (`oneof content`).
    pub content: Option<ChatContent>,
    /// Optional target seat index for directed reactions.
    pub target_seat: Option<u32>,
}

/// `oneof content` variants for [`ChatCommand`] and [`ChatEvent`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ChatContent {
    /// Plain-text chat message (subject to UGC profanity filter).
    Text(String),
    /// Quick preset reaction ID.
    PresetReactionId(u32),
}

impl ProtoMessage for ChatCommand {
    fn encode(&self, buf: &mut Vec<u8>) {
        match &self.content {
            Some(ChatContent::Text(s)) => encode_string_always(buf, 1, s),
            Some(ChatContent::PresetReactionId(id)) => encode_u32_always(buf, 2, *id),
            None => {}
        }
        encode_opt_u32_field(buf, 3, self.target_seat);
    }

    fn merge_from(&mut self, reader: &mut Reader<'_>) -> Result<(), ProtoError> {
        decode_fields(reader, |field, wt, r| match field {
            1 => {
                expect_wire_type(wt, WireType::LengthDelimited)?;
                self.content = Some(ChatContent::Text(r.read_string()?));
                Ok(true)
            }
            2 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.content = Some(ChatContent::PresetReactionId(r.read_u32()?));
                Ok(true)
            }
            3 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.target_seat = Some(r.read_u32()?);
                Ok(true)
            }
            _ => Ok(false),
        })
    }
}

/// Manually activate personal timebank during the acting player's turn.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct ActivateTimebankCmd {
    /// Active hand identifier.
    pub hand_id: u64,
    /// Current turn token for idempotent turn correlation.
    pub turn_token: u64,
}

impl ProtoMessage for ActivateTimebankCmd {
    fn encode(&self, buf: &mut Vec<u8>) {
        encode_u64_field(buf, 1, self.hand_id);
        encode_u64_field(buf, 2, self.turn_token);
    }

    fn merge_from(&mut self, reader: &mut Reader<'_>) -> Result<(), ProtoError> {
        decode_fields(reader, |field, wt, r| match field {
            1 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.hand_id = r.read_varint()?;
                Ok(true)
            }
            2 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.turn_token = r.read_varint()?;
                Ok(true)
            }
            _ => Ok(false),
        })
    }
}

/// Configure or clear a queued pre-action before the player's turn arrives.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct SetPreActionCmd {
    /// Active hand identifier.
    pub hand_id: u64,
    /// Selected pre-action kind (`PreActionNone` clears).
    pub kind: PreActionKind,
    /// Table `current_bet` when `kind == PreActionCall`, otherwise `0`.
    pub expected_bet: u64,
}

impl ProtoMessage for SetPreActionCmd {
    fn encode(&self, buf: &mut Vec<u8>) {
        encode_u64_field(buf, 1, self.hand_id);
        encode_enum_field(buf, 2, self.kind as i32);
        encode_u64_field(buf, 3, self.expected_bet);
    }

    fn merge_from(&mut self, reader: &mut Reader<'_>) -> Result<(), ProtoError> {
        decode_fields(reader, |field, wt, r| match field {
            1 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.hand_id = r.read_varint()?;
                Ok(true)
            }
            2 => {
                self.kind = read_enum(r, wt)?;
                Ok(true)
            }
            3 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.expected_bet = r.read_varint()?;
                Ok(true)
            }
            _ => Ok(false),
        })
    }
}

// ============================================================================
// Server Payloads
// ============================================================================

/// Full redacted table snapshot used for initial hydration or ring-buffer fallback.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct TableSnapshot {
    /// Table identifier.
    pub table_id: String,
    /// Display name of the table.
    pub table_name: String,
    /// Game variant (`Nlh` or `Plo4`).
    pub variant: GameVariant,
    /// Maximum number of seats (`2..=9`).
    pub max_seats: u32,
    /// Small blind in virtual chips.
    pub small_blind: u64,
    /// Big blind in virtual chips.
    pub big_blind: u64,
    /// Ante in virtual chips.
    pub ante: u64,
    /// Active or last completed hand ID.
    pub hand_id: u64,
    /// Current street.
    pub street: Street,
    /// Dealer button seat index.
    pub dealer_seat: u32,
    /// Currently acting seat index (`None` when not waiting on an action).
    pub acting_seat: Option<u32>,
    /// Current turn token for idempotent `PlayerAction`.
    pub turn_token: u64,
    /// Remaining countdown milliseconds (relative, immune to device clock skew).
    pub turn_remaining_ms: u32,
    /// Whether the active countdown is a `DisconnectGraceTimer`.
    pub is_disconnect_grace: bool,
    /// Whether the table clock is currently paused.
    pub is_paused: bool,
    /// Whether the current hand uses a Double Board or Run It Twice split.
    pub is_double_board: bool,
    /// Community cards on Board A (`0..=5` bytes, each `0..=51`).
    pub board_a: Vec<u8>,
    /// Community cards on Board B (`0..=5` bytes, each `0..=51`).
    pub board_b: Vec<u8>,
    /// Active main and side pots.
    pub pots: Vec<PotView>,
    /// Seated player views (redacted per viewer confidentiality rules).
    pub seats: Vec<SeatView>,
    /// Highest street bet facing players.
    pub current_bet: u64,
    /// Minimum legal raise-to total amount.
    pub min_raise_to: u64,
    /// Ordered waitlist user IDs.
    pub waitlist_user_ids: Vec<u64>,
    /// Whether a Run-It-Twice offer is currently open.
    pub rit_offered: bool,
    /// Remaining milliseconds on an active RIT consent deadline.
    pub rit_remaining_ms: u32,
    /// Whether Rabbit Hunt can currently be requested.
    pub rabbit_hunt_available: bool,
    /// Whether UTG straddles (`2 * big_blind`) are enabled on this table.
    pub allow_utg_straddle: bool,
    /// Whether Mississippi (button) straddles (`2 * big_blind`) are enabled on this table.
    pub allow_mississippi_straddle: bool,
    /// Whether the viewing player currently has auto-straddle opted in.
    pub viewer_straddle_opt_in: bool,
    /// `true` while an all-in runout is being staged street by street.
    pub is_all_in_runout: bool,
    /// Remaining post-hand auto-deal window in milliseconds (`0` if inactive).
    pub post_hand_remaining_ms: u32,
    /// `true` when the active turn timer is currently using the acting player's timebank.
    pub is_timebank_active: bool,
    /// `true` when this table is a Round of Each (`ROE`) table.
    pub is_roe: bool,
    /// `true` when buy-ins and reloads require floor/host approval.
    pub require_buyin_approval: bool,
    /// Number of currently pending buy-in/reload approval requests (for floor badge).
    pub pending_buyin_request_count: u32,
    /// Duration of a single discrete timebank chip in milliseconds (`0` if disabled).
    pub timebank_chip_ms: u32,
    /// Viewing player's own queued pre-action (owner-only redacted; `PreActionNone` otherwise).
    pub viewer_pre_action: PreActionKind,
    /// Expected street bet associated with `viewer_pre_action` when `PreActionCall`, else `0`.
    pub viewer_pre_action_amount: u64,
    /// Pre-deal SHA-256 commitment hash of the active hand's upcoming runout + salt (`""` between hands).
    pub fairness_hash: String,
    /// Viewer's required minimum buy-in due to an active anti-rathole cooldown (`0` when no cooldown).
    pub viewer_rathole_min_buyin: u64,
    /// Unix epoch timestamp (`ms`) when the viewer's anti-rathole cooldown expires (`0` when no cooldown).
    pub viewer_rathole_expires_at_ms: u64,
    /// Unix epoch timestamp (`ms`) when this table was created (`0` when unknown).
    pub table_created_at_ms: u64,
    /// Per-seat Run-It-Twice vote status while awaiting consent.
    pub rit_choices: Vec<RitSeatChoice>,
    /// Final Run-It-Twice decision once voting completes (`None` while undecided or between hands).
    pub rit_decision: RitDecisionKind,
}

impl ProtoMessage for TableSnapshot {
    fn encode(&self, buf: &mut Vec<u8>) {
        encode_string_field(buf, 1, &self.table_id);
        encode_string_field(buf, 2, &self.table_name);
        encode_enum_field(buf, 3, self.variant as i32);
        encode_u32_field(buf, 4, self.max_seats);
        encode_u64_field(buf, 5, self.small_blind);
        encode_u64_field(buf, 6, self.big_blind);
        encode_u64_field(buf, 7, self.ante);
        encode_u64_field(buf, 8, self.hand_id);
        encode_enum_field(buf, 9, self.street as i32);
        encode_u32_field(buf, 10, self.dealer_seat);
        encode_opt_u32_field(buf, 11, self.acting_seat);
        encode_u64_field(buf, 12, self.turn_token);
        encode_u32_field(buf, 13, self.turn_remaining_ms);
        encode_bool_field(buf, 14, self.is_disconnect_grace);
        encode_bool_field(buf, 15, self.is_paused);
        encode_bool_field(buf, 16, self.is_double_board);
        encode_bytes_field(buf, 17, &self.board_a);
        encode_bytes_field(buf, 18, &self.board_b);
        for pot in &self.pots {
            encode_message_field(buf, 19, pot);
        }
        for seat in &self.seats {
            encode_message_field(buf, 20, seat);
        }
        encode_u64_field(buf, 21, self.current_bet);
        encode_u64_field(buf, 22, self.min_raise_to);
        encode_packed_u64_field(buf, 23, &self.waitlist_user_ids);
        encode_bool_field(buf, 24, self.rit_offered);
        encode_u32_field(buf, 25, self.rit_remaining_ms);
        encode_bool_field(buf, 26, self.rabbit_hunt_available);
        encode_bool_field(buf, 27, self.allow_utg_straddle);
        encode_bool_field(buf, 28, self.allow_mississippi_straddle);
        encode_bool_field(buf, 29, self.viewer_straddle_opt_in);
        encode_bool_field(buf, 30, self.is_all_in_runout);
        encode_u32_field(buf, 31, self.post_hand_remaining_ms);
        encode_bool_field(buf, 32, self.is_timebank_active);
        encode_bool_field(buf, 33, self.is_roe);
        encode_bool_field(buf, 34, self.require_buyin_approval);
        encode_u32_field(buf, 35, self.pending_buyin_request_count);
        encode_u32_field(buf, 36, self.timebank_chip_ms);
        encode_enum_field(buf, 37, self.viewer_pre_action as i32);
        encode_u64_field(buf, 38, self.viewer_pre_action_amount);
        encode_string_field(buf, 39, &self.fairness_hash);
        encode_u64_field(buf, 40, self.viewer_rathole_min_buyin);
        encode_u64_field(buf, 41, self.viewer_rathole_expires_at_ms);
        encode_u64_field(buf, 42, self.table_created_at_ms);
        for choice in &self.rit_choices {
            encode_message_field(buf, 43, choice);
        }
        encode_enum_field(buf, 44, self.rit_decision as i32);
    }

    fn merge_from(&mut self, reader: &mut Reader<'_>) -> Result<(), ProtoError> {
        decode_fields(reader, |field, wt, r| match field {
            1 => {
                expect_wire_type(wt, WireType::LengthDelimited)?;
                self.table_id = r.read_string()?;
                Ok(true)
            }
            2 => {
                expect_wire_type(wt, WireType::LengthDelimited)?;
                self.table_name = r.read_string()?;
                Ok(true)
            }
            3 => {
                self.variant = read_enum(r, wt)?;
                Ok(true)
            }
            4 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.max_seats = r.read_u32()?;
                Ok(true)
            }
            5 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.small_blind = r.read_varint()?;
                Ok(true)
            }
            6 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.big_blind = r.read_varint()?;
                Ok(true)
            }
            7 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.ante = r.read_varint()?;
                Ok(true)
            }
            8 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.hand_id = r.read_varint()?;
                Ok(true)
            }
            9 => {
                self.street = read_enum(r, wt)?;
                Ok(true)
            }
            10 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.dealer_seat = r.read_u32()?;
                Ok(true)
            }
            11 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.acting_seat = Some(r.read_u32()?);
                Ok(true)
            }
            12 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.turn_token = r.read_varint()?;
                Ok(true)
            }
            13 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.turn_remaining_ms = r.read_u32()?;
                Ok(true)
            }
            14 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.is_disconnect_grace = r.read_bool()?;
                Ok(true)
            }
            15 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.is_paused = r.read_bool()?;
                Ok(true)
            }
            16 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.is_double_board = r.read_bool()?;
                Ok(true)
            }
            17 => {
                expect_wire_type(wt, WireType::LengthDelimited)?;
                self.board_a = r.read_bytes()?.to_vec();
                Ok(true)
            }
            18 => {
                expect_wire_type(wt, WireType::LengthDelimited)?;
                self.board_b = r.read_bytes()?.to_vec();
                Ok(true)
            }
            19 => {
                let mut pot = PotView::default();
                r.merge_submessage(wt, &mut pot)?;
                self.pots.push(pot);
                Ok(true)
            }
            20 => {
                let mut seat = SeatView::default();
                r.merge_submessage(wt, &mut seat)?;
                self.seats.push(seat);
                Ok(true)
            }
            21 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.current_bet = r.read_varint()?;
                Ok(true)
            }
            22 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.min_raise_to = r.read_varint()?;
                Ok(true)
            }
            23 => {
                r.read_repeated_u64(wt, &mut self.waitlist_user_ids)?;
                Ok(true)
            }
            24 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.rit_offered = r.read_bool()?;
                Ok(true)
            }
            25 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.rit_remaining_ms = r.read_u32()?;
                Ok(true)
            }
            26 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.rabbit_hunt_available = r.read_bool()?;
                Ok(true)
            }
            27 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.allow_utg_straddle = r.read_bool()?;
                Ok(true)
            }
            28 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.allow_mississippi_straddle = r.read_bool()?;
                Ok(true)
            }
            29 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.viewer_straddle_opt_in = r.read_bool()?;
                Ok(true)
            }
            30 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.is_all_in_runout = r.read_bool()?;
                Ok(true)
            }
            31 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.post_hand_remaining_ms = r.read_u32()?;
                Ok(true)
            }
            32 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.is_timebank_active = r.read_bool()?;
                Ok(true)
            }
            33 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.is_roe = r.read_bool()?;
                Ok(true)
            }
            34 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.require_buyin_approval = r.read_bool()?;
                Ok(true)
            }
            35 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.pending_buyin_request_count = r.read_u32()?;
                Ok(true)
            }
            36 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.timebank_chip_ms = r.read_u32()?;
                Ok(true)
            }
            37 => {
                self.viewer_pre_action = read_enum(r, wt)?;
                Ok(true)
            }
            38 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.viewer_pre_action_amount = r.read_varint()?;
                Ok(true)
            }
            39 => {
                expect_wire_type(wt, WireType::LengthDelimited)?;
                self.fairness_hash = r.read_string()?;
                Ok(true)
            }
            40 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.viewer_rathole_min_buyin = r.read_varint()?;
                Ok(true)
            }
            41 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.viewer_rathole_expires_at_ms = r.read_varint()?;
                Ok(true)
            }
            42 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.table_created_at_ms = r.read_varint()?;
                Ok(true)
            }
            43 => {
                let mut choice = RitSeatChoice::default();
                r.merge_submessage(wt, &mut choice)?;
                self.rit_choices.push(choice);
                Ok(true)
            }
            44 => {
                self.rit_decision = read_enum(r, wt)?;
                Ok(true)
            }
            _ => Ok(false),
        })
    }
}

/// Main or side pot view inside [`TableSnapshot`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PotView {
    /// Total chips in this pot.
    pub amount: u64,
    /// Seats eligible to contest this pot.
    pub eligible_seats: Vec<u32>,
}

impl ProtoMessage for PotView {
    fn encode(&self, buf: &mut Vec<u8>) {
        encode_u64_field(buf, 1, self.amount);
        encode_packed_u32_field(buf, 2, &self.eligible_seats);
    }

    fn merge_from(&mut self, reader: &mut Reader<'_>) -> Result<(), ProtoError> {
        decode_fields(reader, |field, wt, r| match field {
            1 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.amount = r.read_varint()?;
                Ok(true)
            }
            2 => {
                r.read_repeated_u32(wt, &mut self.eligible_seats)?;
                Ok(true)
            }
            _ => Ok(false),
        })
    }
}

/// Redacted per-seat state inside [`TableSnapshot`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SeatView {
    /// Seat index (`0..max_seats`).
    pub seat: u32,
    /// Seated player's user ID.
    pub user_id: u64,
    /// Seated player's display nickname.
    pub display_name: String,
    /// Remaining chip stack behind.
    pub stack: u64,
    /// Chips committed on the current betting street.
    pub street_bet: u64,
    /// Current seat status.
    pub status: SeatStatus,
    /// Visible hole cards (empty unless viewer's own cards or shown/showdown).
    pub hole_cards: Vec<u8>,
    /// Number of dealt hole cards (0, 2, or 4) so UI can render card backs safely.
    pub hole_card_count: u32,
    /// Seat connection signal quality.
    pub signal: SignalQuality,
    /// Remaining personal timebank in milliseconds.
    pub timebank_remaining_ms: u32,
    /// Whether this seat posted a live straddle this hand.
    pub is_straddling: bool,
    /// Optional preset avatar identifier (e.g. "shark"). Empty falls back to initials.
    pub avatar_id: String,
    /// Live win-equity in basis points (`0..=10_000`) during an all-in runout.
    pub equity_bps: Option<u32>,
    /// Remaining discrete timebank chips for this seat.
    pub timebank_chips: u32,
}

impl ProtoMessage for SeatView {
    fn encode(&self, buf: &mut Vec<u8>) {
        encode_u32_field(buf, 1, self.seat);
        encode_u64_field(buf, 2, self.user_id);
        encode_string_field(buf, 3, &self.display_name);
        encode_u64_field(buf, 4, self.stack);
        encode_u64_field(buf, 5, self.street_bet);
        encode_enum_field(buf, 6, self.status as i32);
        encode_bytes_field(buf, 7, &self.hole_cards);
        encode_u32_field(buf, 8, self.hole_card_count);
        encode_enum_field(buf, 9, self.signal as i32);
        encode_u32_field(buf, 10, self.timebank_remaining_ms);
        encode_bool_field(buf, 11, self.is_straddling);
        encode_string_field(buf, 12, &self.avatar_id);
        encode_opt_u32_field(buf, 13, self.equity_bps);
        encode_u32_field(buf, 14, self.timebank_chips);
    }

    fn merge_from(&mut self, reader: &mut Reader<'_>) -> Result<(), ProtoError> {
        decode_fields(reader, |field, wt, r| match field {
            1 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.seat = r.read_u32()?;
                Ok(true)
            }
            2 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.user_id = r.read_varint()?;
                Ok(true)
            }
            3 => {
                expect_wire_type(wt, WireType::LengthDelimited)?;
                self.display_name = r.read_string()?;
                Ok(true)
            }
            4 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.stack = r.read_varint()?;
                Ok(true)
            }
            5 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.street_bet = r.read_varint()?;
                Ok(true)
            }
            6 => {
                self.status = read_enum(r, wt)?;
                Ok(true)
            }
            7 => {
                expect_wire_type(wt, WireType::LengthDelimited)?;
                self.hole_cards = r.read_bytes()?.to_vec();
                Ok(true)
            }
            8 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.hole_card_count = r.read_u32()?;
                Ok(true)
            }
            9 => {
                self.signal = read_enum(r, wt)?;
                Ok(true)
            }
            10 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.timebank_remaining_ms = r.read_u32()?;
                Ok(true)
            }
            11 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.is_straddling = r.read_bool()?;
                Ok(true)
            }
            12 => {
                expect_wire_type(wt, WireType::LengthDelimited)?;
                self.avatar_id = r.read_string()?;
                Ok(true)
            }
            13 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.equity_bps = Some(r.read_u32()?);
                Ok(true)
            }
            14 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.timebank_chips = r.read_u32()?;
                Ok(true)
            }
            _ => Ok(false),
        })
    }
}

/// Incremental redacted table state update for low-bandwidth delta sync.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct TableDelta {
    /// Hand identifier this delta belongs to (`0` for table-wide chat).
    pub hand_id: u64,
    /// Delta event payload (`oneof kind`).
    pub kind: Option<TableDeltaKind>,
}

/// `oneof kind` variants inside [`TableDelta`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TableDeltaKind {
    /// Compact player betting action delta (field 2).
    ActionApplied(ActionApplied),
    /// New hand or street deal delta (field 3).
    Deal(DealEvent),
    /// Run-It-Twice offer or outcome (field 4).
    RitOffer(RitOfferEvent),
    /// Showdown / Double-Board / RIT pot award distribution (field 5).
    DoubleBoardAward(DoubleBoardAwardEvent),
    /// Rabbit Hunt peeked cards (field 6).
    RabbitHunt(RabbitHuntEvent),
    /// Broadcast chat message or preset reaction (field 7).
    Chat(ChatEvent),
}

impl ProtoMessage for TableDelta {
    fn encode(&self, buf: &mut Vec<u8>) {
        encode_u64_field(buf, 1, self.hand_id);
        match &self.kind {
            Some(TableDeltaKind::ActionApplied(m)) => encode_message_field(buf, 2, m),
            Some(TableDeltaKind::Deal(m)) => encode_message_field(buf, 3, m),
            Some(TableDeltaKind::RitOffer(m)) => encode_message_field(buf, 4, m),
            Some(TableDeltaKind::DoubleBoardAward(m)) => encode_message_field(buf, 5, m),
            Some(TableDeltaKind::RabbitHunt(m)) => encode_message_field(buf, 6, m),
            Some(TableDeltaKind::Chat(m)) => encode_message_field(buf, 7, m),
            None => {}
        }
    }

    fn merge_from(&mut self, reader: &mut Reader<'_>) -> Result<(), ProtoError> {
        decode_fields(reader, |field, wt, r| match field {
            1 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.hand_id = r.read_varint()?;
                Ok(true)
            }
            2 => {
                merge_oneof_msg(
                    &mut self.kind,
                    r,
                    wt,
                    TableDeltaKind::ActionApplied,
                    |k| match k {
                        TableDeltaKind::ActionApplied(m) => Some(m),
                        _ => None,
                    },
                )?;
                Ok(true)
            }
            3 => {
                merge_oneof_msg(&mut self.kind, r, wt, TableDeltaKind::Deal, |k| match k {
                    TableDeltaKind::Deal(m) => Some(m),
                    _ => None,
                })?;
                Ok(true)
            }
            4 => {
                merge_oneof_msg(&mut self.kind, r, wt, TableDeltaKind::RitOffer, |k| match k {
                    TableDeltaKind::RitOffer(m) => Some(m),
                    _ => None,
                })?;
                Ok(true)
            }
            5 => {
                merge_oneof_msg(
                    &mut self.kind,
                    r,
                    wt,
                    TableDeltaKind::DoubleBoardAward,
                    |k| match k {
                        TableDeltaKind::DoubleBoardAward(m) => Some(m),
                        _ => None,
                    },
                )?;
                Ok(true)
            }
            6 => {
                merge_oneof_msg(
                    &mut self.kind,
                    r,
                    wt,
                    TableDeltaKind::RabbitHunt,
                    |k| match k {
                        TableDeltaKind::RabbitHunt(m) => Some(m),
                        _ => None,
                    },
                )?;
                Ok(true)
            }
            7 => {
                merge_oneof_msg(&mut self.kind, r, wt, TableDeltaKind::Chat, |k| match k {
                    TableDeltaKind::Chat(m) => Some(m),
                    _ => None,
                })?;
                Ok(true)
            }
            _ => Ok(false),
        })
    }
}

/// Compact player action delta (`< 50` bytes on the wire).
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct ActionApplied {
    /// Acting seat index.
    pub seat: u32,
    /// Action taken.
    pub action_kind: ActionKind,
    /// Wager amount applied.
    pub amount: u64,
    /// Acting seat's updated remaining stack.
    pub new_stack: u64,
    /// Updated total pot across main and side pots.
    pub pot_total: u64,
    /// Next seat to act (`None` if betting round or hand ended).
    pub next_actor_seat: Option<u32>,
    /// Next actor's relative turn countdown in milliseconds.
    pub turn_remaining_ms: u32,
    /// `true` if triggered automatically by timeout / disconnect grace expiry.
    pub is_auto_action: bool,
}

impl ProtoMessage for ActionApplied {
    fn encode(&self, buf: &mut Vec<u8>) {
        encode_u32_field(buf, 1, self.seat);
        encode_enum_field(buf, 2, self.action_kind as i32);
        encode_u64_field(buf, 3, self.amount);
        encode_u64_field(buf, 4, self.new_stack);
        encode_u64_field(buf, 5, self.pot_total);
        encode_opt_u32_field(buf, 6, self.next_actor_seat);
        encode_u32_field(buf, 7, self.turn_remaining_ms);
        encode_bool_field(buf, 8, self.is_auto_action);
    }

    fn merge_from(&mut self, reader: &mut Reader<'_>) -> Result<(), ProtoError> {
        decode_fields(reader, |field, wt, r| match field {
            1 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.seat = r.read_u32()?;
                Ok(true)
            }
            2 => {
                self.action_kind = read_enum(r, wt)?;
                Ok(true)
            }
            3 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.amount = r.read_varint()?;
                Ok(true)
            }
            4 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.new_stack = r.read_varint()?;
                Ok(true)
            }
            5 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.pot_total = r.read_varint()?;
                Ok(true)
            }
            6 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.next_actor_seat = Some(r.read_u32()?);
                Ok(true)
            }
            7 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.turn_remaining_ms = r.read_u32()?;
                Ok(true)
            }
            8 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.is_auto_action = r.read_bool()?;
                Ok(true)
            }
            _ => Ok(false),
        })
    }
}

/// Street deal or new hand deal delta.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DealEvent {
    /// Newly dealt street.
    pub street: Street,
    /// Newly dealt community cards for Board A (`0..=5` bytes, `0..=51`).
    pub board_a_cards: Vec<u8>,
    /// Newly dealt community cards for Board B (`0..=5` bytes, `0..=51`).
    pub board_b_cards: Vec<u8>,
    /// Viewer's private hole cards (`2` or `4` bytes when dealt to viewer; empty for others).
    pub viewer_hole_cards: Vec<u8>,
    /// Dealer button seat index.
    pub dealer_seat: u32,
    /// First seat to act on this street (`None` if all-in runout).
    pub next_actor_seat: Option<u32>,
    /// Relative turn countdown in milliseconds.
    pub turn_remaining_ms: u32,
    /// Turn token for the next actor.
    pub turn_token: u64,
    /// `true` if this hand is a Bomb Pot.
    pub is_bomb_pot: bool,
    /// `true` if this hand deals two boards.
    pub is_double_board: bool,
    /// Current total pot after forced blinds/antes.
    pub pot_total: u64,
    /// Pre-deal SHA-256 commitment hash of the hand's upcoming runout + salt.
    pub fairness_hash: String,
}

impl ProtoMessage for DealEvent {
    fn encode(&self, buf: &mut Vec<u8>) {
        encode_enum_field(buf, 1, self.street as i32);
        encode_bytes_field(buf, 2, &self.board_a_cards);
        encode_bytes_field(buf, 3, &self.board_b_cards);
        encode_bytes_field(buf, 4, &self.viewer_hole_cards);
        encode_u32_field(buf, 5, self.dealer_seat);
        encode_opt_u32_field(buf, 6, self.next_actor_seat);
        encode_u32_field(buf, 7, self.turn_remaining_ms);
        encode_u64_field(buf, 8, self.turn_token);
        encode_bool_field(buf, 9, self.is_bomb_pot);
        encode_bool_field(buf, 10, self.is_double_board);
        encode_u64_field(buf, 11, self.pot_total);
        encode_string_field(buf, 12, &self.fairness_hash);
    }

    fn merge_from(&mut self, reader: &mut Reader<'_>) -> Result<(), ProtoError> {
        decode_fields(reader, |field, wt, r| match field {
            1 => {
                self.street = read_enum(r, wt)?;
                Ok(true)
            }
            2 => {
                expect_wire_type(wt, WireType::LengthDelimited)?;
                self.board_a_cards = r.read_bytes()?.to_vec();
                Ok(true)
            }
            3 => {
                expect_wire_type(wt, WireType::LengthDelimited)?;
                self.board_b_cards = r.read_bytes()?.to_vec();
                Ok(true)
            }
            4 => {
                expect_wire_type(wt, WireType::LengthDelimited)?;
                self.viewer_hole_cards = r.read_bytes()?.to_vec();
                Ok(true)
            }
            5 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.dealer_seat = r.read_u32()?;
                Ok(true)
            }
            6 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.next_actor_seat = Some(r.read_u32()?);
                Ok(true)
            }
            7 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.turn_remaining_ms = r.read_u32()?;
                Ok(true)
            }
            8 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.turn_token = r.read_varint()?;
                Ok(true)
            }
            9 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.is_bomb_pot = r.read_bool()?;
                Ok(true)
            }
            10 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.is_double_board = r.read_bool()?;
                Ok(true)
            }
            11 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.pot_total = r.read_varint()?;
                Ok(true)
            }
            12 => {
                expect_wire_type(wt, WireType::LengthDelimited)?;
                self.fairness_hash = r.read_string()?;
                Ok(true)
            }
            _ => Ok(false),
        })
    }
}

/// Per-seat Run-It-Twice vote status.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Hash)]
#[repr(i32)]
pub enum RitChoiceKind {
    /// Player has not responded yet.
    #[default]
    Pending = 0,
    /// Player voted to Run It Twice.
    Twice = 1,
    /// Player voted to Run It Once.
    Once = 2,
}

impl TryFrom<i32> for RitChoiceKind {
    type Error = ProtoError;
    fn try_from(value: i32) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Pending),
            1 => Ok(Self::Twice),
            2 => Ok(Self::Once),
            _ => Err(ProtoError::InvalidEnumValue {
                enum_name: "RitChoiceKind",
                value,
            }),
        }
    }
}

/// Final Run-It-Twice decision once voting completes.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Hash)]
#[repr(i32)]
pub enum RitDecisionKind {
    /// No Run-It-Twice decision for this hand.
    #[default]
    None = 0,
    /// Contenders chose to Run It Once.
    Once = 1,
    /// Contenders unanimously agreed to Run It Twice.
    Twice = 2,
}

impl TryFrom<i32> for RitDecisionKind {
    type Error = ProtoError;
    fn try_from(value: i32) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::None),
            1 => Ok(Self::Once),
            2 => Ok(Self::Twice),
            _ => Err(ProtoError::InvalidEnumValue {
                enum_name: "RitDecisionKind",
                value,
            }),
        }
    }
}

/// Per-seat Run-It-Twice vote entry.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RitSeatChoice {
    /// Zero-based seat index.
    pub seat: u32,
    /// Seat's current vote status.
    pub choice: RitChoiceKind,
}

impl ProtoMessage for RitSeatChoice {
    fn encode(&self, buf: &mut Vec<u8>) {
        encode_u32_field(buf, 1, self.seat);
        encode_enum_field(buf, 2, self.choice as i32);
    }

    fn merge_from(&mut self, reader: &mut Reader<'_>) -> Result<(), ProtoError> {
        decode_fields(reader, |field, wt, r| match field {
            1 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.seat = r.read_u32()?;
                Ok(true)
            }
            2 => {
                self.choice = read_enum(r, wt)?;
                Ok(true)
            }
            _ => Ok(false),
        })
    }
}

/// Run-It-Twice offer or resolution notification.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RitOfferEvent {
    /// Relative consent timeout in milliseconds.
    pub timeout_ms: u32,
    /// Seats eligible to vote on Run It Twice.
    pub eligible_seats: Vec<u32>,
    /// `true` once all contenders responded or the offer timed out.
    pub is_resolved: bool,
    /// `true` if mutual consent succeeded and two runouts will be dealt.
    pub accepted: bool,
    /// Per-seat Run-It-Twice choices (`Pending`, `Twice`, or `Once`).
    pub choices: Vec<RitSeatChoice>,
}

impl ProtoMessage for RitOfferEvent {
    fn encode(&self, buf: &mut Vec<u8>) {
        encode_u32_field(buf, 1, self.timeout_ms);
        encode_packed_u32_field(buf, 2, &self.eligible_seats);
        encode_bool_field(buf, 3, self.is_resolved);
        encode_bool_field(buf, 4, self.accepted);
        for choice in &self.choices {
            encode_message_field(buf, 5, choice);
        }
    }

    fn merge_from(&mut self, reader: &mut Reader<'_>) -> Result<(), ProtoError> {
        decode_fields(reader, |field, wt, r| match field {
            1 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.timeout_ms = r.read_u32()?;
                Ok(true)
            }
            2 => {
                r.read_repeated_u32(wt, &mut self.eligible_seats)?;
                Ok(true)
            }
            3 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.is_resolved = r.read_bool()?;
                Ok(true)
            }
            4 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.accepted = r.read_bool()?;
                Ok(true)
            }
            5 => {
                let mut choice = RitSeatChoice::default();
                r.merge_submessage(wt, &mut choice)?;
                self.choices.push(choice);
                Ok(true)
            }
            _ => Ok(false),
        })
    }
}

/// Showdown / Double-Board / RIT pot distribution event.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DoubleBoardAwardEvent {
    /// Per-board, per-pot awards.
    pub awards: Vec<BoardPotAward>,
    /// Hole cards revealed at showdown or via `ShowCardsCmd`.
    pub revealed_hands: Vec<RevealedHand>,
    /// Post-hand Show/Muck & Rabbit Hunt countdown timeout in milliseconds (`0` if auto-deal inactive).
    pub post_hand_timeout_ms: u32,
}

impl ProtoMessage for DoubleBoardAwardEvent {
    fn encode(&self, buf: &mut Vec<u8>) {
        for award in &self.awards {
            encode_message_field(buf, 1, award);
        }
        for hand in &self.revealed_hands {
            encode_message_field(buf, 2, hand);
        }
        encode_u32_field(buf, 3, self.post_hand_timeout_ms);
    }

    fn merge_from(&mut self, reader: &mut Reader<'_>) -> Result<(), ProtoError> {
        decode_fields(reader, |field, wt, r| match field {
            1 => {
                let mut award = BoardPotAward::default();
                r.merge_submessage(wt, &mut award)?;
                self.awards.push(award);
                Ok(true)
            }
            2 => {
                let mut hand = RevealedHand::default();
                r.merge_submessage(wt, &mut hand)?;
                self.revealed_hands.push(hand);
                Ok(true)
            }
            3 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.post_hand_timeout_ms = r.read_u32()?;
                Ok(true)
            }
            _ => Ok(false),
        })
    }
}

/// Single board and pot award record.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct BoardPotAward {
    /// Board index (`0` = Board A / single board, `1` = Board B / RIT run 2).
    pub board_index: u32,
    /// Pot index (`0` = main pot, `1+` = side pots).
    pub pot_index: u32,
    /// Winning seat indices splitting this pot half/share.
    pub winner_seats: Vec<u32>,
    /// Chip share awarded to each winning seat.
    pub amount_each: u64,
    /// Seat receiving the odd chip (if any), assigned clockwise from button.
    pub odd_chip_seat: Option<u32>,
    /// Human-readable hand evaluation summary (e.g. `"Full House, Aces full of Tens"`).
    pub hand_description: String,
    /// Best-5 card IDs forming the winning hand on this board (empty if won without showdown).
    pub winning_cards: Vec<u8>,
}

impl ProtoMessage for BoardPotAward {
    fn encode(&self, buf: &mut Vec<u8>) {
        encode_u32_field(buf, 1, self.board_index);
        encode_u32_field(buf, 2, self.pot_index);
        encode_packed_u32_field(buf, 3, &self.winner_seats);
        encode_u64_field(buf, 4, self.amount_each);
        encode_opt_u32_field(buf, 5, self.odd_chip_seat);
        encode_string_field(buf, 6, &self.hand_description);
        encode_bytes_field(buf, 7, &self.winning_cards);
    }

    fn merge_from(&mut self, reader: &mut Reader<'_>) -> Result<(), ProtoError> {
        decode_fields(reader, |field, wt, r| match field {
            1 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.board_index = r.read_u32()?;
                Ok(true)
            }
            2 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.pot_index = r.read_u32()?;
                Ok(true)
            }
            3 => {
                r.read_repeated_u32(wt, &mut self.winner_seats)?;
                Ok(true)
            }
            4 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.amount_each = r.read_varint()?;
                Ok(true)
            }
            5 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.odd_chip_seat = Some(r.read_u32()?);
                Ok(true)
            }
            6 => {
                expect_wire_type(wt, WireType::LengthDelimited)?;
                self.hand_description = r.read_string()?;
                Ok(true)
            }
            7 => {
                expect_wire_type(wt, WireType::LengthDelimited)?;
                self.winning_cards = r.read_bytes()?.to_vec();
                Ok(true)
            }
            _ => Ok(false),
        })
    }
}

/// Revealed hole cards for a seat at showdown or voluntary show.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RevealedHand {
    /// Seat index.
    pub seat: u32,
    /// Revealed card bytes (`0..=51`).
    pub cards: Vec<u8>,
}

impl ProtoMessage for RevealedHand {
    fn encode(&self, buf: &mut Vec<u8>) {
        encode_u32_field(buf, 1, self.seat);
        encode_bytes_field(buf, 2, &self.cards);
    }

    fn merge_from(&mut self, reader: &mut Reader<'_>) -> Result<(), ProtoError> {
        decode_fields(reader, |field, wt, r| match field {
            1 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.seat = r.read_u32()?;
                Ok(true)
            }
            2 => {
                expect_wire_type(wt, WireType::LengthDelimited)?;
                self.cards = r.read_bytes()?.to_vec();
                Ok(true)
            }
            _ => Ok(false),
        })
    }
}

/// Rabbit-hunt peeked cards explicitly marked `not_dealt = true`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RabbitHuntEvent {
    /// Street where the hand ended before River.
    pub from_street: Street,
    /// Undealt cards revealed by Rabbit Hunt (`0..=51`).
    pub cards: Vec<u8>,
    /// Explicitly marks cards as non-dealt (`true`).
    pub not_dealt: bool,
    /// Seat that requested the Rabbit Hunt peek.
    pub requested_by_seat: u32,
}

impl ProtoMessage for RabbitHuntEvent {
    fn encode(&self, buf: &mut Vec<u8>) {
        encode_enum_field(buf, 1, self.from_street as i32);
        encode_bytes_field(buf, 2, &self.cards);
        encode_bool_field(buf, 3, self.not_dealt);
        encode_u32_field(buf, 4, self.requested_by_seat);
    }

    fn merge_from(&mut self, reader: &mut Reader<'_>) -> Result<(), ProtoError> {
        decode_fields(reader, |field, wt, r| match field {
            1 => {
                self.from_street = read_enum(r, wt)?;
                Ok(true)
            }
            2 => {
                expect_wire_type(wt, WireType::LengthDelimited)?;
                self.cards = r.read_bytes()?.to_vec();
                Ok(true)
            }
            3 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.not_dealt = r.read_bool()?;
                Ok(true)
            }
            4 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.requested_by_seat = r.read_u32()?;
                Ok(true)
            }
            _ => Ok(false),
        })
    }
}

/// Broadcast table chat or quick preset reaction.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ChatEvent {
    /// Sender seat index.
    pub sender_seat: u32,
    /// Sender user ID.
    pub sender_user_id: u64,
    /// Sender display nickname.
    pub sender_name: String,
    /// Text message or preset reaction ID (`oneof content`).
    pub content: Option<ChatContent>,
}

impl ProtoMessage for ChatEvent {
    fn encode(&self, buf: &mut Vec<u8>) {
        encode_u32_field(buf, 1, self.sender_seat);
        encode_u64_field(buf, 2, self.sender_user_id);
        encode_string_field(buf, 3, &self.sender_name);
        match &self.content {
            Some(ChatContent::Text(s)) => encode_string_always(buf, 4, s),
            Some(ChatContent::PresetReactionId(id)) => encode_u32_always(buf, 5, *id),
            None => {}
        }
    }

    fn merge_from(&mut self, reader: &mut Reader<'_>) -> Result<(), ProtoError> {
        decode_fields(reader, |field, wt, r| match field {
            1 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.sender_seat = r.read_u32()?;
                Ok(true)
            }
            2 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.sender_user_id = r.read_varint()?;
                Ok(true)
            }
            3 => {
                expect_wire_type(wt, WireType::LengthDelimited)?;
                self.sender_name = r.read_string()?;
                Ok(true)
            }
            4 => {
                expect_wire_type(wt, WireType::LengthDelimited)?;
                self.content = Some(ChatContent::Text(r.read_string()?));
                Ok(true)
            }
            5 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.content = Some(ChatContent::PresetReactionId(r.read_u32()?));
                Ok(true)
            }
            _ => Ok(false),
        })
    }
}

/// Acknowledgement or rejection of an optimistic [`PlayerAction`].
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct ActionAck {
    /// Correlated client message ID.
    pub client_msg_id: u64,
    /// Hand identifier.
    pub hand_id: u64,
    /// Turn token from the submitted action.
    pub turn_token: u64,
    /// `true` if accepted (including idempotent duplicate retries).
    pub accepted: bool,
    /// `true` if `(hand_id, turn_token)` matched an already-applied action.
    pub duplicate: bool,
    /// Rejection reason when `accepted == false`.
    pub reason: ActionRejectReason,
}

impl ProtoMessage for ActionAck {
    fn encode(&self, buf: &mut Vec<u8>) {
        encode_u64_field(buf, 1, self.client_msg_id);
        encode_u64_field(buf, 2, self.hand_id);
        encode_u64_field(buf, 3, self.turn_token);
        encode_bool_field(buf, 4, self.accepted);
        encode_bool_field(buf, 5, self.duplicate);
        encode_enum_field(buf, 6, self.reason as i32);
    }

    fn merge_from(&mut self, reader: &mut Reader<'_>) -> Result<(), ProtoError> {
        decode_fields(reader, |field, wt, r| match field {
            1 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.client_msg_id = r.read_varint()?;
                Ok(true)
            }
            2 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.hand_id = r.read_varint()?;
                Ok(true)
            }
            3 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.turn_token = r.read_varint()?;
                Ok(true)
            }
            4 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.accepted = r.read_bool()?;
                Ok(true)
            }
            5 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.duplicate = r.read_bool()?;
                Ok(true)
            }
            6 => {
                self.reason = read_enum(r, wt)?;
                Ok(true)
            }
            _ => Ok(false),
        })
    }
}

/// Heartbeat response echoing client timestamp plus authoritative server UTC ms.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct Pong {
    /// Echoed client timestamp in milliseconds.
    pub client_ts_ms: u64,
    /// Authoritative server UTC timestamp in milliseconds.
    pub server_ts_ms: u64,
}

impl ProtoMessage for Pong {
    fn encode(&self, buf: &mut Vec<u8>) {
        encode_u64_field(buf, 1, self.client_ts_ms);
        encode_u64_field(buf, 2, self.server_ts_ms);
    }

    fn merge_from(&mut self, reader: &mut Reader<'_>) -> Result<(), ProtoError> {
        decode_fields(reader, |field, wt, r| match field {
            1 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.client_ts_ms = r.read_varint()?;
                Ok(true)
            }
            2 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.server_ts_ms = r.read_varint()?;
                Ok(true)
            }
            _ => Ok(false),
        })
    }
}

/// Per-seat signal quality indicator update.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SignalMapUpdate {
    /// Signal entries for seated players.
    pub entries: Vec<SeatSignal>,
}

impl ProtoMessage for SignalMapUpdate {
    fn encode(&self, buf: &mut Vec<u8>) {
        for entry in &self.entries {
            encode_message_field(buf, 1, entry);
        }
    }

    fn merge_from(&mut self, reader: &mut Reader<'_>) -> Result<(), ProtoError> {
        decode_fields(reader, |field, wt, r| match field {
            1 => {
                let mut entry = SeatSignal::default();
                r.merge_submessage(wt, &mut entry)?;
                self.entries.push(entry);
                Ok(true)
            }
            _ => Ok(false),
        })
    }
}

/// Signal quality entry for a single seat.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct SeatSignal {
    /// Seat index.
    pub seat: u32,
    /// Computed connection signal quality (`Good` / `Fair` / `Poor`).
    pub quality: SignalQuality,
    /// Smoothed round-trip time in milliseconds.
    pub rtt_ms: u32,
}

impl ProtoMessage for SeatSignal {
    fn encode(&self, buf: &mut Vec<u8>) {
        encode_u32_field(buf, 1, self.seat);
        encode_enum_field(buf, 2, self.quality as i32);
        encode_u32_field(buf, 3, self.rtt_ms);
    }

    fn merge_from(&mut self, reader: &mut Reader<'_>) -> Result<(), ProtoError> {
        decode_fields(reader, |field, wt, r| match field {
            1 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.seat = r.read_u32()?;
                Ok(true)
            }
            2 => {
                self.quality = read_enum(r, wt)?;
                Ok(true)
            }
            3 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.rtt_ms = r.read_u32()?;
                Ok(true)
            }
            _ => Ok(false),
        })
    }
}

/// Session-level lifecycle, billing, takeover, or backpressure notice.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SessionNotice {
    /// Concrete session notice (`oneof notice`).
    pub notice: Option<SessionNoticeKind>,
}

/// `oneof notice` variants inside [`SessionNotice`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SessionNoticeKind {
    /// Host credit runway warning (field 1).
    LowCreditsWarning(LowCreditsWarning),
    /// Displaced device notice when the same user took over on another device (field 2).
    TakenOverByNewDevice(TakenOverByNewDevice),
    /// Slow-consumer overflow requiring snapshot resync (field 3).
    NeedsSnapshotResync(NeedsSnapshotResync),
    /// Table paused notice (field 4).
    TablePaused(TablePausedNotice),
    /// Moderation or session play-time reminder notice (field 5).
    Moderation(ModerationNotice),
}

impl ProtoMessage for SessionNotice {
    fn encode(&self, buf: &mut Vec<u8>) {
        match &self.notice {
            Some(SessionNoticeKind::LowCreditsWarning(m)) => encode_message_field(buf, 1, m),
            Some(SessionNoticeKind::TakenOverByNewDevice(m)) => encode_message_field(buf, 2, m),
            Some(SessionNoticeKind::NeedsSnapshotResync(m)) => encode_message_field(buf, 3, m),
            Some(SessionNoticeKind::TablePaused(m)) => encode_message_field(buf, 4, m),
            Some(SessionNoticeKind::Moderation(m)) => encode_message_field(buf, 5, m),
            None => {}
        }
    }

    fn merge_from(&mut self, reader: &mut Reader<'_>) -> Result<(), ProtoError> {
        decode_fields(reader, |field, wt, r| match field {
            1 => {
                merge_oneof_msg(
                    &mut self.notice,
                    r,
                    wt,
                    SessionNoticeKind::LowCreditsWarning,
                    |n| match n {
                        SessionNoticeKind::LowCreditsWarning(m) => Some(m),
                        _ => None,
                    },
                )?;
                Ok(true)
            }
            2 => {
                merge_oneof_msg(
                    &mut self.notice,
                    r,
                    wt,
                    SessionNoticeKind::TakenOverByNewDevice,
                    |n| match n {
                        SessionNoticeKind::TakenOverByNewDevice(m) => Some(m),
                        _ => None,
                    },
                )?;
                Ok(true)
            }
            3 => {
                merge_oneof_msg(
                    &mut self.notice,
                    r,
                    wt,
                    SessionNoticeKind::NeedsSnapshotResync,
                    |n| match n {
                        SessionNoticeKind::NeedsSnapshotResync(m) => Some(m),
                        _ => None,
                    },
                )?;
                Ok(true)
            }
            4 => {
                merge_oneof_msg(
                    &mut self.notice,
                    r,
                    wt,
                    SessionNoticeKind::TablePaused,
                    |n| match n {
                        SessionNoticeKind::TablePaused(m) => Some(m),
                        _ => None,
                    },
                )?;
                Ok(true)
            }
            5 => {
                merge_oneof_msg(
                    &mut self.notice,
                    r,
                    wt,
                    SessionNoticeKind::Moderation,
                    |n| match n {
                        SessionNoticeKind::Moderation(m) => Some(m),
                        _ => None,
                    },
                )?;
                Ok(true)
            }
            _ => Ok(false),
        })
    }
}

/// Low Hosting Credit runway warning (e.g. 15m or 5m remaining).
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct LowCreditsWarning {
    /// Estimated remaining runway in minutes.
    pub remaining_minutes: u32,
    /// Current owner wallet balance in CentiCredits (`1 Credit = 100 CentiCredits`).
    pub balance_centi_credits: u64,
}

impl ProtoMessage for LowCreditsWarning {
    fn encode(&self, buf: &mut Vec<u8>) {
        encode_u32_field(buf, 1, self.remaining_minutes);
        encode_u64_field(buf, 2, self.balance_centi_credits);
    }

    fn merge_from(&mut self, reader: &mut Reader<'_>) -> Result<(), ProtoError> {
        decode_fields(reader, |field, wt, r| match field {
            1 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.remaining_minutes = r.read_u32()?;
                Ok(true)
            }
            2 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.balance_centi_credits = r.read_varint()?;
                Ok(true)
            }
            _ => Ok(false),
        })
    }
}

/// Sent to the displaced socket when the same user takes over the seat on another device.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct TakenOverByNewDevice {
    /// Informative message explaining the clean handover.
    pub message: String,
}

impl ProtoMessage for TakenOverByNewDevice {
    fn encode(&self, buf: &mut Vec<u8>) {
        encode_string_field(buf, 1, &self.message);
    }

    fn merge_from(&mut self, reader: &mut Reader<'_>) -> Result<(), ProtoError> {
        decode_fields(reader, |field, wt, r| match field {
            1 => {
                expect_wire_type(wt, WireType::LengthDelimited)?;
                self.message = r.read_string()?;
                Ok(true)
            }
            _ => Ok(false),
        })
    }
}

/// Sent when a slow socket overflows the bounded outbound queue and must resync via snapshot.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct NeedsSnapshotResync {
    /// Latest server sequence at which snapshot hydration is required.
    pub expected_seq: u64,
}

impl ProtoMessage for NeedsSnapshotResync {
    fn encode(&self, buf: &mut Vec<u8>) {
        encode_u64_field(buf, 1, self.expected_seq);
    }

    fn merge_from(&mut self, reader: &mut Reader<'_>) -> Result<(), ProtoError> {
        decode_fields(reader, |field, wt, r| match field {
            1 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.expected_seq = r.read_varint()?;
                Ok(true)
            }
            _ => Ok(false),
        })
    }
}

/// Sent when the table is paused by floor control or zero Hosting Credit balance.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct TablePausedNotice {
    /// Human-readable pause reason.
    pub reason: String,
    /// `true` if paused because the host's credit wallet hit zero.
    pub zero_balance: bool,
}

impl ProtoMessage for TablePausedNotice {
    fn encode(&self, buf: &mut Vec<u8>) {
        encode_string_field(buf, 1, &self.reason);
        encode_bool_field(buf, 2, self.zero_balance);
    }

    fn merge_from(&mut self, reader: &mut Reader<'_>) -> Result<(), ProtoError> {
        decode_fields(reader, |field, wt, r| match field {
            1 => {
                expect_wire_type(wt, WireType::LengthDelimited)?;
                self.reason = r.read_string()?;
                Ok(true)
            }
            2 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.zero_balance = r.read_bool()?;
                Ok(true)
            }
            _ => Ok(false),
        })
    }
}

/// Moderation notice or session play-time reminder.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ModerationNotice {
    /// Notice text.
    pub message: String,
}

impl ProtoMessage for ModerationNotice {
    fn encode(&self, buf: &mut Vec<u8>) {
        encode_string_field(buf, 1, &self.message);
    }

    fn merge_from(&mut self, reader: &mut Reader<'_>) -> Result<(), ProtoError> {
        decode_fields(reader, |field, wt, r| match field {
            1 => {
                expect_wire_type(wt, WireType::LengthDelimited)?;
                self.message = r.read_string()?;
                Ok(true)
            }
            _ => Ok(false),
        })
    }
}

/// Seated player's committed hash for the upcoming hand seed.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SeatSeedCommit {
    /// Seat index (`0..max_seats`).
    pub seat: u32,
    /// 32-byte `SHA-256(client_secret)` commit.
    pub client_commit: Vec<u8>,
}

impl ProtoMessage for SeatSeedCommit {
    fn encode(&self, buf: &mut Vec<u8>) {
        encode_u32_field(buf, 1, self.seat);
        encode_bytes_field(buf, 2, &self.client_commit);
    }

    fn merge_from(&mut self, reader: &mut Reader<'_>) -> Result<(), ProtoError> {
        decode_fields(reader, |field, wt, r| match field {
            1 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.seat = r.read_u32()?;
                Ok(true)
            }
            2 => {
                expect_wire_type(wt, WireType::LengthDelimited)?;
                self.client_commit = r.read_bytes()?.to_vec();
                Ok(true)
            }
            _ => Ok(false),
        })
    }
}

/// Server broadcast orchestrating the pre-deal seed commit-reveal ceremony.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SeedCeremonyEvent {
    /// Upcoming hand identifier.
    pub hand_id: u64,
    /// Ceremony phase (`Commit` or `Reveal`).
    pub phase: SeedCeremonyPhase,
    /// 32-byte `SHA-256(server_seed)` commit.
    pub server_commit: Vec<u8>,
    /// Collected player commits (populated in `Reveal`).
    pub client_commits: Vec<SeatSeedCommit>,
}

impl ProtoMessage for SeedCeremonyEvent {
    fn encode(&self, buf: &mut Vec<u8>) {
        encode_u64_field(buf, 1, self.hand_id);
        encode_enum_field(buf, 2, self.phase as i32);
        encode_bytes_field(buf, 3, &self.server_commit);
        for c in &self.client_commits {
            encode_message_field(buf, 4, c);
        }
    }

    fn merge_from(&mut self, reader: &mut Reader<'_>) -> Result<(), ProtoError> {
        decode_fields(reader, |field, wt, r| match field {
            1 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.hand_id = r.read_varint()?;
                Ok(true)
            }
            2 => {
                self.phase = read_enum(r, wt)?;
                Ok(true)
            }
            3 => {
                expect_wire_type(wt, WireType::LengthDelimited)?;
                self.server_commit = r.read_bytes()?.to_vec();
                Ok(true)
            }
            4 => {
                let mut item = SeatSeedCommit::default();
                r.merge_submessage(wt, &mut item)?;
                self.client_commits.push(item);
                Ok(true)
            }
            _ => Ok(false),
        })
    }
}

/// Client commitment for the upcoming hand's RNG seed.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SeedCommitCmd {
    /// Upcoming hand identifier matching [`SeedCeremonyEvent::hand_id`].
    pub hand_id: u64,
    /// 32-byte `SHA-256(client_secret)` commit.
    pub client_commit: Vec<u8>,
}

impl ProtoMessage for SeedCommitCmd {
    fn encode(&self, buf: &mut Vec<u8>) {
        encode_u64_field(buf, 1, self.hand_id);
        encode_bytes_field(buf, 2, &self.client_commit);
    }

    fn merge_from(&mut self, reader: &mut Reader<'_>) -> Result<(), ProtoError> {
        decode_fields(reader, |field, wt, r| match field {
            1 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.hand_id = r.read_varint()?;
                Ok(true)
            }
            2 => {
                expect_wire_type(wt, WireType::LengthDelimited)?;
                self.client_commit = r.read_bytes()?.to_vec();
                Ok(true)
            }
            _ => Ok(false),
        })
    }
}

/// Client reveal of the committed 32-byte RNG secret.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SeedRevealCmd {
    /// Upcoming hand identifier matching [`SeedCeremonyEvent::hand_id`].
    pub hand_id: u64,
    /// Revealed 32 random bytes whose SHA-256 matches the previously sent commit.
    pub client_secret: Vec<u8>,
}

impl ProtoMessage for SeedRevealCmd {
    fn encode(&self, buf: &mut Vec<u8>) {
        encode_u64_field(buf, 1, self.hand_id);
        encode_bytes_field(buf, 2, &self.client_secret);
    }

    fn merge_from(&mut self, reader: &mut Reader<'_>) -> Result<(), ProtoError> {
        decode_fields(reader, |field, wt, r| match field {
            1 => {
                expect_wire_type(wt, WireType::Varint)?;
                self.hand_id = r.read_varint()?;
                Ok(true)
            }
            2 => {
                expect_wire_type(wt, WireType::LengthDelimited)?;
                self.client_secret = r.read_bytes()?.to_vec();
                Ok(true)
            }
            _ => Ok(false),
        })
    }
}
