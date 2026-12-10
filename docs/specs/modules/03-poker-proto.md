# Module 03: `poker-proto` — Binary Wire Protocol & Poor-Network Sync

> **Dependencies:** Pure serialization codecs (`prost` / Protobuf). No network I/O.
> **PRD Coverage:** §8.2–8.3 (Gameplay actions, RIT, Show/Muck, Floor controls), §10 (Poor-network optimization, signal indicators, seamless hydration, optimistic deduplication, multi-device seat takeover), §11 (Low-bandwidth binary payloads), §13 (Mutable table chat & quick preset reactions)

---

## 1. Responsibilities & Boundaries

- Defines versioned Protobuf v3 message schemas (`ClientEnvelope`, `ServerEnvelope`) shared by Android, iOS, Web, and `poker-sim` CLI clients.
- Guarantees compact binary frames (`< 50 bytes` per action delta) optimized for high-jitter 4G/5G cellular networks.
- Encapsulates delta-replay framing, idempotent action keys, RTT clock-drift calculation, and seat-level signal quality (`Good / Fair / Poor`).

---

## 2. Envelope & Core Payloads

```protobuf
enum SignalQuality { SIGNAL_GOOD = 0; SIGNAL_FAIR = 1; SIGNAL_POOR = 2; }

message ServerEnvelope {
  uint64 server_seq = 1;       // Monotonic per-table sequence
  uint64 server_time_ms = 2;   // Authoritative server UTC ms
  oneof payload {
    TableSnapshot snapshot = 3;
    TableDelta delta = 4;      // Action, Deal, RitOffer, DoubleBoardAward, RabbitHunt, Chat
    ActionAck action_ack = 5;
    Pong pong = 6;
    SignalMapUpdate signal_update = 7;
    SessionNotice notice = 8;  // e.g. LowCreditsWarning, TakenOverByNewDevice
  }
}

message ClientEnvelope {
  uint64 client_msg_id = 1;
  oneof payload {
    JoinOrResume join = 2;
    PlayerAction action = 3;
    RitResponse rit = 4;
    ShowCardsCmd show_cards = 5;
    RabbitHuntCmd rabbit_hunt = 6;
    AckSeq ack = 7;
    Ping ping = 8;
    FloorCommand floor_cmd = 9; // Host/Manager actions (ApproveBuyIn, Pause, BombPot, Kick)
    ChatCommand chat = 10;      // Text chat or quick preset reaction ID
  }
}
```

---

## 3. Poor-Network & Multi-Device Protocol Mechanics

1. **Seamless Delta Replay (`JoinOrResume`):**
   - Client sends `{ table_id, auth_jwt, last_seen_server_seq }`.
   - If `last_seen_server_seq` is within the server's per-table ring buffer (`N = 128` deltas), the server replays only the missed redacted `TableDelta` frames; otherwise it sends a single `TableSnapshot` at `latest_seq`.
2. **Idempotent Actions & Optimistic UI:**
   - `PlayerAction` carries `(hand_id, turn_token, action_kind, amount)`.
   - Retries with identical `(hand_id, turn_token)` receive `ActionAck { accepted: true, duplicate: true }` without mutating state.
   - Stale actions return `ActionAck { accepted: false, reason: StaleTurn }` so optimistic `"Sending..."` UI snaps cleanly to server reality.
3. **Signal Quality & Clock Drift:**
   - Clients send `Ping { client_ts_ms }` every `5s` (adaptive `2s..15s`); server replies `Pong { client_ts_ms, server_ts_ms }`.
   - Server tracks rolling RTT + missed-heartbeat jitter per connection to emit compact `SignalMapUpdate` (`Good < 120ms`, `Fair 120–300ms`, `Poor > 300ms or packet loss`).
   - Turn timers include relative `remaining_ms` so wrong device clocks never desync countdowns.
4. **Multi-Device Seat Takeover:**
   - A new authenticated socket for the same `UserId` at `table_id` sends `JoinOrResume { take_over: true }`.
   - The previous connection receives `SessionNotice::TakenOverByNewDevice` and closes cleanly without triggering `SittingOut` or `DisconnectGraceTimer`.
5. **Slow-Consumer Backpressure:**
   - Outbound per-socket queue is bounded (`32` frames). Stalled sockets never block `TableActor`; overflow switches the socket to `NeedsSnapshotResync`.

---

## 4. Testing Requirements

- Round-trip serialization/deserialization tests across all variants.
- Byte-size assertions (`PlayerAction` & `TableDelta::ActionApplied` `< 50 bytes`).
- Backward-compatibility golden binary fixture tests for mobile client version skew.
