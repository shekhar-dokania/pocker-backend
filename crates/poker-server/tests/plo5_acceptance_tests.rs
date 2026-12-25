//! Black-box end-to-end acceptance tests for 5-card Pot-Limit Omaha (`PLO5`).
//!
//! Covers:
//! 1. Standalone & Club PLO5 table launch, Quick Seat PLO5 launch & match,
//!    club schedule creation/launch with `"PLO5"`, `update_table_rules`, and
//!    tournament-mode rejections on PLO5 tournament child tables.
//! 2. Live WebSocket PLO5 hand lifecycle: 5 hole cards dealt to viewer, opponent
//!    hole cards strictly redacted (`empty`, `hole_card_count == 5`), pot-limit
//!    max bet/raise rejection, river showdown exact 2-of-5 + 3-of-5 Omaha
//!    `hand_description` / `winning_cards`, and `ShowMask::Custom` 5-bit partial reveal.
//! 3. Double-Board Bomb Pot on a PLO5 cash table: 4 hole cards dealt, pot award
//!    `hand_description` / `winning_cards`, replay JSON `winning_hand`, and seed
//!    ceremony fairness verification without mis-evaluating as 5-card PLO5.
//! 4. PLO5 tournament (SNG/MTT) creation, start, 5-card dealing, and blind/level progression.
//! 5. Hand history projection, shareable HTML replay (`5` mucked card backs),
//!    PNG share export (`image/png`), live all-in equity (`EquityVariant::Plo5`),
//!    player stats (`variant=Plo5` / `plo5` filter), and table HUD (`"Plo5"`).
//! 6. Contract golden & backward-compatibility check (`remote_config_default.json`
//!    and `server_table_snapshot_plo5.bin`).

use std::collections::VecDeque;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use poker_auth::{
    AuthPort, AuthServiceConfig, InMemoryAuthService, MockOidcVerifier, MockSmsProvider,
};
use poker_billing::{BillingPort, InMemoryBillingService, TableTier};
use poker_clubs::{ClubLimitsConfig, ClubPort, InMemoryClubService, InviteApprovalMode};
use poker_core::{BombPotRule, EngineCommand, TableConfig, TableId, TablePhase, UserId, Variant};
use poker_eval::{eval_plo4, eval_plo5, Card};
use poker_history::InMemoryHistoryStore;
use poker_ledger::InMemoryClubLedger;
use poker_proto::{
    ActionKind, ActionRejectReason, AdjustStackCmd, ApproveBuyIn, ClientEnvelope, ClientPayload,
    FloorCommand, FloorControlKind, GameVariant, JoinOrResume, PlayerAction, ProtoMessage,
    QueueBombPot, SeedCeremonyEvent, SeedCeremonyPhase, SeedCommitCmd, SeedRevealCmd,
    ServerEnvelope, ServerPayload, SessionNoticeKind, ShowCardsCmd, ShowMask, Street,
    TableDeltaKind, TableSnapshot,
};
use poker_server::fairness::sha256;
use poker_server::{
    block_on, compute_ws_accept_key, now_ms, read_ws_message, LaunchClubTableRequest, PokerServer,
    ProductionExtras, ServerConfig, ServerHandle, ServerServices, WsMessage, WsOpcode,
};
use poker_wal::{InMemoryWalStore, WalStore};
use serde_json::{json, Value};

const ADMIN_SECRET: &str = "plo5-acceptance-admin-secret";

struct TestEnv {
    addr: SocketAddr,
    handle: ServerHandle,
    auth: Arc<InMemoryAuthService<MockSmsProvider, MockOidcVerifier>>,
    clubs: Arc<poker_server::server::DefaultClubService>,
    sms: Arc<MockSmsProvider>,
    billing: Arc<InMemoryBillingService>,
    history: Arc<InMemoryHistoryStore>,
}

impl TestEnv {
    fn start() -> Self {
        std::env::set_var("POKER_TOURNAMENT_TICK_MS", "50");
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
        let wal = Arc::new(InMemoryWalStore::new());
        let history = Arc::new(InMemoryHistoryStore::default());

        let services = ServerServices::from_concrete(
            Arc::clone(&auth) as Arc<dyn AuthPort>,
            Arc::clone(&clubs) as Arc<dyn ClubPort>,
            ledger,
            Arc::clone(&billing) as Arc<dyn BillingPort>,
            wal as Arc<dyn WalStore>,
            Arc::clone(&history),
        );
        let mut cfg = ServerConfig::local_dev("127.0.0.1:0");
        cfg.promo_admin_secret = Some(ADMIN_SECRET.to_owned());
        cfg.rate_limit_rpm = 10_000;
        cfg.allow_dev_login = true;
        let handle =
            PokerServer::start_production(cfg, services, ProductionExtras::default()).unwrap();
        let addr = handle.local_addr();
        Self {
            addr,
            handle,
            auth,
            clubs,
            sms,
            billing,
            history,
        }
    }

    fn create_user(&self, phone: &str, name: &str, ip: &str) -> (u64, String) {
        block_on(self.auth.request_phone_otp(phone, ip)).expect("request otp");
        let code = self.sms.last_otp_for(phone).expect("otp code");
        let res = self
            .auth
            .verify_phone_otp(phone, &code, Some(name))
            .expect("verify otp");
        let uid = res.account.user_id;
        self.auth.confirm_age_18_plus(uid).expect("confirm 18+");
        let _ = self.auth.update_display_name(uid, name);
        let refreshed = self
            .auth
            .refresh_session(&res.tokens.refresh_token)
            .expect("refresh session");
        (uid.0, refreshed.access_token)
    }

    fn fund_credits(&self, user_id: u64) {
        let buid = poker_billing::UserId::from(user_id.to_string());
        let _ = block_on(self.billing.grant_starter_credits(buid, 1_700_000_000));
    }

    fn create_club(&self, owner_uid: u64, name: &str) -> (u64, String) {
        let (info, _) = block_on(self.clubs.create_club(
            poker_auth::UserId(owner_uid),
            name,
            "Host",
        ))
        .expect("create club");
        let inv = self
            .clubs
            .create_invite_link(
                info.club_id,
                poker_auth::UserId(owner_uid),
                InviteApprovalMode::AutoApprove {
                    expires_at: None,
                    max_uses: None,
                },
            )
            .expect("create invite");
        (info.club_id.0, inv.code)
    }

    fn add_member(&self, invite_code: &str, member_uid: u64, name: &str) {
        let _ = block_on(self.clubs.redeem_invite(
            invite_code,
            poker_auth::UserId(member_uid),
            name,
        ))
        .expect("redeem invite");
    }

    fn enable_tournaments_and_stats(&self) {
        let (st, doc) = http_json(
            self.addr,
            "PUT",
            "/v1/admin/config",
            None,
            &[("x-admin-secret", ADMIN_SECRET)],
            Some(json!({
                "patch": {
                    "tournaments": {
                        "enabled": true,
                        "max_players": 90,
                        "max_tables_per_tournament": 10
                    },
                    "stats": {
                        "enabled": true,
                        "opponent_hud_enabled": true,
                        "min_hands_for_archetype": 1,
                        "min_hands_for_reliable": 100,
                        "pro_trial_days": 7,
                        "credit_pass_24h_cost_centi": 200,
                        "credit_pass_7d_cost_centi": 500,
                        "credit_pass_30d_cost_centi": 1500
                    }
                },
                "updated_by": "plo5-acceptance"
            })),
        );
        assert_eq!(st, 200, "admin config patch failed: {doc}");
    }
}

impl Drop for TestEnv {
    fn drop(&mut self) {
        self.handle.shutdown();
    }
}

fn http_raw(
    addr: SocketAddr,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    extra_headers: &[(&str, &str)],
    body: Option<&[u8]>,
) -> (u16, String, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("set_read_timeout");
    let body_bytes = body.unwrap_or(&[]);
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: {}\r\n",
        body_bytes.len()
    );
    if !body_bytes.is_empty() {
        req.push_str("Content-Type: application/json\r\n");
    }
    if let Some(tok) = bearer {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    let mut wire = req.into_bytes();
    wire.extend_from_slice(body_bytes);
    stream.write_all(&wire).unwrap();
    stream.flush().unwrap();

    let mut raw = Vec::new();
    match stream.read_to_end(&mut raw) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset && !raw.is_empty() => {}
        Err(e) => panic!("read_to_end failed ({method} {path}): {e}"),
    }
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("valid HTTP response");
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let resp_body = raw[split + 4..].to_vec();
    (status, head, resp_body)
}

fn http_json(
    addr: SocketAddr,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    extra_headers: &[(&str, &str)],
    body: Option<Value>,
) -> (u16, Value) {
    let body_bytes = body.map(|v| serde_json::to_vec(&v).unwrap());
    let (status, _head, raw_body) =
        http_raw(addr, method, path, bearer, extra_headers, body_bytes.as_deref());
    let parsed = if raw_body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&raw_body).unwrap_or(Value::Null)
    };
    (status, parsed)
}

struct WsClient {
    stream: TcpStream,
    next_msg_id: u64,
    pending: VecDeque<ServerEnvelope>,
}

impl WsClient {
    fn connect(addr: SocketAddr) -> Self {
        let mut stream = TcpStream::connect(addr).expect("ws connect");
        stream
            .set_read_timeout(Some(Duration::from_secs(6)))
            .expect("ws timeout");
        let key = "dGhlIHNhbXBsZSBub25jZQ==";
        let req = format!(
            "GET /ws HTTP/1.1\r\nHost: {addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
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
            pending: VecDeque::new(),
        }
    }

    fn send_masked_frame(&mut self, opcode: WsOpcode, payload: &[u8]) {
        let mask = [0x21u8, 0x43, 0x65, 0x87];
        let mut frame = Vec::with_capacity(14 + payload.len());
        frame.push(0x80 | (opcode as u8));
        if payload.len() < 126 {
            frame.push(0x80 | (payload.len() as u8));
        } else if payload.len() <= u16::MAX as usize {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        } else {
            frame.push(0x80 | 127);
            frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        }
        frame.extend_from_slice(&mask);
        for (i, &b) in payload.iter().enumerate() {
            frame.push(b ^ mask[i % 4]);
        }
        self.stream.write_all(&frame).unwrap();
        self.stream.flush().unwrap();
    }

    fn send_envelope(&mut self, payload: ClientPayload) -> u64 {
        let id = self.next_msg_id;
        self.next_msg_id += 1;
        let env = ClientEnvelope::new(id, payload);
        self.send_masked_frame(WsOpcode::Binary, &env.encode_to_vec());
        id
    }

    fn join_table(&mut self, table_id: &str, jwt: &str) -> TableSnapshot {
        self.send_envelope(ClientPayload::Join(JoinOrResume {
            table_id: table_id.to_owned(),
            auth_jwt: jwt.to_owned(),
            last_seen_server_seq: 0,
            take_over: false,
            client_protocol_version: 1,
        }));
        let env = self.recv_until(|e| matches!(e.payload, Some(ServerPayload::Snapshot(_))));
        match env.payload {
            Some(ServerPayload::Snapshot(s)) => s,
            _ => unreachable!(),
        }
    }

    fn recv_next_env(&mut self) -> ServerEnvelope {
        if let Some(env) = self.pending.pop_front() {
            return env;
        }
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
        panic!("timed out waiting for binary WS frame");
    }

    fn recv_until<F>(&mut self, mut pred: F) -> ServerEnvelope
    where
        F: FnMut(&ServerEnvelope) -> bool,
    {
        if let Some(idx) = self.pending.iter().position(&mut pred) {
            return self.pending.remove(idx).unwrap();
        }
        for _ in 0..160 {
            let msg: WsMessage = read_ws_message(&mut self.stream)
                .expect("read ws")
                .expect("unexpected EOF");
            match msg.opcode {
                WsOpcode::Ping => {
                    self.send_masked_frame(WsOpcode::Pong, &msg.payload);
                }
                WsOpcode::Binary => {
                    let env = ServerEnvelope::decode(&msg.payload).expect("decode ServerEnvelope");
                    if pred(&env) {
                        return env;
                    }
                    self.pending.push_back(env);
                }
                _ => {}
            }
        }
        panic!("did not receive expected ServerEnvelope");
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

fn plo5_table_config(allow_rit: bool, bomb_pot_rule: Option<BombPotRule>) -> TableConfig {
    TableConfig {
        variant: Variant::Plo5,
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
        disconnect_grace_ms: 30_000,
        allow_utg_straddle: false,
        allow_mississippi_straddle: false,
        allow_run_it_twice: allow_rit,
        bomb_pot_rule,
        allow_rabbit_hunt: true,
        require_buyin_approval: false,
        club_pool_bps: 0,
        club_pool_cap_chips: 0,
        club_pool_no_flop_no_drop: true,
        tournament_mode: false,
    }
}

// ============================================================================
// 1. Launches, Schedules, Rules Updates & Tournament-Mode Rejections
// ============================================================================

#[test]
fn plo5_launch_schedule_rules_and_tournament_mode_rejections() {
    let env = TestEnv::start();
    env.enable_tournaments_and_stats();

    let (owner_uid, owner_tok) = env.create_user("+15557000001", "Plo5Owner", "10.70.0.1");
    let (p2_uid, p2_tok) = env.create_user("+15557000002", "Plo5Guest", "10.70.0.2");
    env.fund_credits(owner_uid);
    let (club_id, invite_code) = env.create_club(owner_uid, "PLO5 Acceptance Club");
    env.add_member(&invite_code, p2_uid, "Plo5Guest");

    // 1a. Standalone PLO5 launch
    let (st_stand, stand_created) = http_json(
        env.addr,
        "POST",
        "/v1/tables/standalone",
        Some(&owner_tok),
        &[],
        Some(json!({
            "table_name": "Standalone PLO5",
            "variant": "PLO5",
            "max_seats": 9,
            "small_blind": 10,
            "big_blind": 20,
            "min_buyin": 400,
            "max_buyin": 4000,
            "action_clock_ms": 15000
        })),
    );
    assert_eq!(st_stand, 201, "standalone PLO5 launch failed: {stand_created}");
    let stand_tid = stand_created["table_id"].as_u64().unwrap();
    let (st_sv, stand_view) = http_json(
        env.addr,
        "GET",
        &format!("/v1/tables/{stand_tid}"),
        Some(&owner_tok),
        &[],
        None,
    );
    assert_eq!(st_sv, 200);
    assert_eq!(stand_view["variant"], "PLO5");

    // 1b. Update rules on PLO5 cash table (blinds & variant preserved / updated)
    let (st_rules, rules_resp) = http_json(
        env.addr,
        "POST",
        &format!("/v1/tables/{stand_tid}/rules"),
        Some(&owner_tok),
        &[],
        Some(json!({
            "variant": "plo5",
            "small_blind": 25,
            "big_blind": 50,
            "min_buyin": 500,
            "max_buyin": 5000,
            "allow_utg_straddle": true
        })),
    );
    assert_eq!(st_rules, 200, "update_table_rules on PLO5 failed: {rules_resp}");
    assert_eq!(rules_resp["applied_immediately"], true);
    let (_, stand_updated) = http_json(
        env.addr,
        "GET",
        &format!("/v1/tables/{stand_tid}"),
        Some(&owner_tok),
        &[],
        None,
    );
    assert_eq!(stand_updated["variant"], "PLO5");
    assert_eq!(stand_updated["small_blind"], 25);
    assert_eq!(stand_updated["big_blind"], 50);

    // 1c. Quick Seat PLO5 launch & 2nd-player match
    let (st_qs1, qs1) = http_json(
        env.addr,
        "POST",
        "/v1/tables/quick-seat",
        Some(&owner_tok),
        &[],
        Some(json!({ "variant": "PLO5" })),
    );
    assert_eq!(st_qs1, 201, "quick seat PLO5 launch failed: {qs1}");
    let qs_tid = qs1["table_id"].as_u64().unwrap();
    let (_, qs_view) = http_json(
        env.addr,
        "GET",
        &format!("/v1/tables/{qs_tid}"),
        Some(&owner_tok),
        &[],
        None,
    );
    assert_eq!(qs_view["variant"], "PLO5");

    let (st_qs2, qs2) = http_json(
        env.addr,
        "POST",
        "/v1/tables/quick-seat",
        Some(&p2_tok),
        &[],
        Some(json!({ "variant": "PLO5" })),
    );
    assert_eq!(st_qs2, 200, "quick seat PLO5 match failed: {qs2}");
    assert_eq!(qs2["table_id"], qs_tid);
    assert_eq!(qs2["matched_existing"], true);

    // 1d. Club schedule creation with "PLO5" & Club table launch linked to schedule
    let start_ms = now_ms() as i64 + 1_800_000;
    let (st_sched, sched_resp) = http_json(
        env.addr,
        "POST",
        &format!("/v1/clubs/{club_id}/schedules"),
        Some(&owner_tok),
        &[],
        Some(json!({
            "title": "Friday PLO5 Meetup",
            "variant": "PLO5",
            "small_blind": 10,
            "big_blind": 20,
            "max_seats": 6,
            "scheduled_start_ms": start_ms,
            "recurrence": "once"
        })),
    );
    assert_eq!(st_sched, 201, "create PLO5 schedule failed: {sched_resp}");
    let sched_id = sched_resp["schedule"]["id"].as_i64().unwrap();
    assert_eq!(sched_resp["schedule"]["variant"], "PLO5");

    let (st_club_tbl, club_tbl) = http_json(
        env.addr,
        "POST",
        "/v1/tables/club",
        Some(&owner_tok),
        &[],
        Some(json!({
            "club_id": club_id,
            "table_name": "Friday PLO5 Meetup",
            "variant": "plo5",
            "max_seats": 6,
            "small_blind": 10,
            "big_blind": 20,
            "min_buyin": 400,
            "max_buyin": 4000,
            "schedule_id": sched_id
        })),
    );
    assert_eq!(st_club_tbl, 201, "club PLO5 launch failed: {club_tbl}");
    let club_tid = club_tbl["table_id"].as_u64().unwrap();

    let (st_list_sched, sched_list) = http_json(
        env.addr,
        "GET",
        &format!("/v1/clubs/{club_id}/schedules"),
        Some(&owner_tok),
        &[],
        None,
    );
    assert_eq!(st_list_sched, 200);
    assert_eq!(sched_list["schedules"][0]["variant"], "PLO5");
    assert_eq!(sched_list["schedules"][0]["launched_table_id"], club_tid);

    // 1e. Tournament-mode rejections on a live PLO5 tournament child table
    let (st_t, t_created) = http_json(
        env.addr,
        "POST",
        &format!("/v1/clubs/{club_id}/tournaments"),
        Some(&owner_tok),
        &[],
        Some(json!({
            "name": "PLO5 Guardrail SNG",
            "config": {
                "variant": "Plo5",
                "table_size": 2,
                "min_players": 2,
                "max_players": 2,
                "starting_stack": 1000,
                "buyin_chips": 100,
                "start_mode": "Sng",
                "entry_mode": "Freezeout",
                "bounty_mode": "None",
                "blind_speed": "Hyper",
                "late_reg_levels": 0,
                "payout_scheme": "WinnerTakeAll",
                "action_clock_ms": 15000,
                "timebank_initial_ms": 0,
                "timebank_max_chips": 0,
                "require_approval": false,
                "club_pool_entry_bps": 0,
                "allow_guest_link": false
            }
        })),
    );
    assert_eq!(st_t, 201, "create PLO5 SNG failed: {t_created}");
    let tourney_id = t_created["id"].as_i64().unwrap();

    for tok in [&owner_tok, &p2_tok] {
        let (rst, rbody) = http_json(
            env.addr,
            "POST",
            &format!("/v1/clubs/{club_id}/tournaments/{tourney_id}/register"),
            Some(tok),
            &[],
            Some(json!({})),
        );
        assert_eq!(rst, 200, "register failed: {rbody}");
    }

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut child_tid = None;
    while Instant::now() < deadline {
        let (_, lobby) = http_json(
            env.addr,
            "GET",
            &format!("/v1/clubs/{club_id}/tournaments/{tourney_id}"),
            Some(&owner_tok),
            &[],
            None,
        );
        if let Some(id) = lobby["tables"]
            .as_array()
            .and_then(|arr| arr.first())
            .and_then(|t| t["table_id"].as_u64())
        {
            child_tid = Some(id);
            break;
        }
        std::thread::sleep(Duration::from_millis(40));
    }
    let child_tid = child_tid.expect("PLO5 SNG child table should launch");

    // HTTP cash-only mutations must be rejected on PLO5 tournament child table.
    let (st_topup, topup_err) = http_json(
        env.addr,
        "POST",
        &format!("/v1/tables/{child_tid}/topup"),
        Some(&owner_tok),
        &[],
        Some(json!({ "amount": 500 })),
    );
    assert_eq!(st_topup, 400, "topup must fail on PLO5 tourney: {topup_err}");
    assert_eq!(topup_err["error"], "tournament_topup_forbidden");

    let (st_trules, trules_err) = http_json(
        env.addr,
        "POST",
        &format!("/v1/tables/{child_tid}/rules"),
        Some(&owner_tok),
        &[],
        Some(json!({ "small_blind": 50, "big_blind": 100 })),
    );
    assert_eq!(st_trules, 403, "update_table_rules must fail: {trules_err}");
    assert_eq!(trules_err["error"], "forbidden");

    let (st_tterm, tterm_err) = http_json(
        env.addr,
        "DELETE",
        &format!("/v1/tables/{child_tid}"),
        Some(&owner_tok),
        &[],
        None,
    );
    assert_eq!(st_tterm, 400, "terminate_table must fail: {tterm_err}");
    assert_eq!(tterm_err["error"], "tournament_table_managed");

    // WS FloorCommand cash-only mutations (ApproveBuyIn, AdjustStack, BombPot) must be rejected.
    let mut ws_owner = WsClient::connect(env.addr);
    let _ = ws_owner.join_table(&child_tid.to_string(), &owner_tok);

    for (cmd, expected_substr) in [
        (
            FloorControlKind::ApproveBuyIn(ApproveBuyIn {
                request_id: "999".to_owned(),
                approved: true,
                user_id: p2_uid,
                amount: 500,
            }),
            "Buy-in approvals are disabled on tournament tables.",
        ),
        (
            FloorControlKind::AdjustStack(AdjustStackCmd {
                seat: 0,
                delta: 500,
                reason: "test".to_owned(),
            }),
            "Stack adjustments are disabled on tournament tables.",
        ),
        (
            FloorControlKind::BombPot(QueueBombPot {
                ante: 40,
                double_board: true,
            }),
            "Bomb pots are disabled on tournament tables.",
        ),
    ] {
        ws_owner.send_envelope(ClientPayload::FloorCmd(FloorCommand { command: Some(cmd) }));
        let notice = ws_owner.recv_until(|e| {
            matches!(
                &e.payload,
                Some(ServerPayload::Notice(n))
                    if matches!(&n.notice, Some(SessionNoticeKind::Moderation(m)) if m.message.contains(expected_substr))
            )
        });
        assert!(matches!(notice.payload, Some(ServerPayload::Notice(_))));
    }
}

// ============================================================================
// 2. Live WS PLO5 Hand Lifecycle, Pot-Limit, Showdown 2+3 & 5-bit ShowMask
// ============================================================================

#[test]
fn plo5_ws_hand_lifecycle_pot_limit_showdown_and_custom_5bit_reveal() {
    let env = TestEnv::start();
    let (u1, jwt1) = env.create_user("+15557000011", "Plo5Alice", "10.70.0.11");
    let (u2, jwt2) = env.create_user("+15557000012", "Plo5Bob", "10.70.0.12");
    env.fund_credits(u1);
    let (club_id, invite_code) = env.create_club(u1, "PLO5 WS Club");
    env.add_member(&invite_code, u2, "Plo5Bob");

    let table_id = env
        .handle
        .launch_club_table(LaunchClubTableRequest {
            club_id: poker_core::ClubId(club_id),
            actor_id: UserId(u1),
            owner_id: UserId(u1),
            table_name: "PLO5 Live WS".to_owned(),
            tier: TableTier::Standard,
            config: plo5_table_config(false, None),
            region: None,
        })
        .unwrap();

    let t0 = now_ms();
    for (uid, name, seat) in [(u1, "Plo5Alice", 0u8), (u2, "Plo5Bob", 1u8)] {
        env.handle
            .apply_table_command(
                table_id,
                EngineCommand::SeatPlayer {
                    player_id: UserId(uid),
                    display_name: name.to_owned(),
                    seat,
                    buyin: 5_000,
                    now_ms: t0,
                },
            )
            .unwrap();
    }

    let mut c1 = WsClient::connect(env.addr);
    let mut c2 = WsClient::connect(env.addr);
    let _ = c1.join_table(&table_id.0.to_string(), &jwt1);
    let _ = c2.join_table(&table_id.0.to_string(), &jwt2);

    // Hand 1: live PLO5 dealing, redaction, over-pot raise rejection, river showdown 2-of-5 + 3-of-5.
    env.handle
        .apply_table_command(
            table_id,
            EngineCommand::StartHand {
                rng_seed: [0x51; 32],
                force_bomb_pot: false,
                now_ms: t0 + 100,
            },
        )
        .unwrap();

    let snap1 = match c1
        .recv_until(|e| {
            matches!(&e.payload, Some(ServerPayload::Snapshot(s)) if s.hand_id == 1 && s.acting_seat.is_some())
        })
        .payload
    {
        Some(ServerPayload::Snapshot(s)) => s,
        _ => unreachable!(),
    };
    let snap2 = match c2
        .recv_until(|e| {
            matches!(&e.payload, Some(ServerPayload::Snapshot(s)) if s.hand_id == 1 && s.acting_seat.is_some())
        })
        .payload
    {
        Some(ServerPayload::Snapshot(s)) => s,
        _ => unreachable!(),
    };

    assert_eq!(snap1.variant, GameVariant::Plo5);
    assert_eq!(snap2.variant, GameVariant::Plo5);

    let s1_viewer = snap1.seats.iter().find(|s| s.user_id == u1).unwrap();
    let s1_opp = snap1.seats.iter().find(|s| s.user_id == u2).unwrap();
    assert_eq!(s1_viewer.hole_cards.len(), 5);
    assert_eq!(s1_viewer.hole_card_count, 5);
    assert!(s1_opp.hole_cards.is_empty());
    assert_eq!(s1_opp.hole_card_count, 5);

    let s2_viewer = snap2.seats.iter().find(|s| s.user_id == u2).unwrap();
    let s2_opp = snap2.seats.iter().find(|s| s.user_id == u1).unwrap();
    assert_eq!(s2_viewer.hole_cards.len(), 5);
    assert_eq!(s2_viewer.hole_card_count, 5);
    assert!(s2_opp.hole_cards.is_empty());
    assert_eq!(s2_opp.hole_card_count, 5);

    let u1_cards: [Card; 5] = s1_viewer
        .hole_cards
        .iter()
        .map(|&b| Card(b))
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    let u2_cards: [Card; 5] = s2_viewer
        .hole_cards
        .iter()
        .map(|&b| Card(b))
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();

    // Pot-limit max bet/raise validation: preflop pot is 30 (max legal raise_to is 60),
    // so an over-pot RaiseTo(500) must be rejected with ActionAck { accepted: false }.
    let first_actor_seat = snap1.acting_seat.unwrap();
    let first_actor_uid = snap1
        .seats
        .iter()
        .find(|s| s.seat == first_actor_seat)
        .unwrap()
        .user_id;
    let first_client = if first_actor_uid == u1 {
        &mut c1
    } else {
        &mut c2
    };
    let over_pot_msg_id = first_client.send_envelope(ClientPayload::Action(PlayerAction {
        hand_id: 1,
        turn_token: snap1.turn_token,
        action_kind: ActionKind::RaiseTo,
        amount: 500,
    }));
    let ack_env = first_client.recv_until(|e| {
        matches!(
            &e.payload,
            Some(ServerPayload::ActionAck(ack)) if ack.client_msg_id == over_pot_msg_id
        )
    });
    match ack_env.payload {
        Some(ServerPayload::ActionAck(ack)) => {
            assert!(!ack.accepted, "over-pot raise in PLO5 must be rejected");
            assert_eq!(ack.reason, ActionRejectReason::InvalidAmount);
        }
        other => panic!("expected ActionAck, got {other:?}"),
    }

    // Play legal Check/Call actions through river showdown.
    let mut ts = now_ms();
    while let Some(v) = env
        .handle
        .project_table_view(table_id, None)
        .ok()
        .filter(|v| v.current_hand_id == Some(poker_core::HandId(1)))
    {
        let Some(act_seat) = v.acting_seat else {
            break;
        };
        let s = v.seats[act_seat as usize].as_ref().unwrap();
        let act_cmd = if v.current_bet > s.street_bet {
            poker_core::BetAction::Call
        } else {
            poker_core::BetAction::Check
        };
        env.handle
            .apply_table_command(
                table_id,
                EngineCommand::PlayerAction {
                    player_id: s.player_id,
                    turn_token: v.turn_token.unwrap(),
                    action: act_cmd,
                    now_ms: ts,
                },
            )
            .unwrap();
        ts += 50;
    }

    // Verify WS DoubleBoardAward delta for Hand 1 enforces exact 2-of-5 + 3-of-5 Omaha eval.
    let award_env = c1.recv_until(|e| {
        matches!(
            &e.payload,
            Some(ServerPayload::Delta(d))
                if d.hand_id == 1 && matches!(d.kind, Some(TableDeltaKind::DoubleBoardAward(_)))
        )
    });
    let award_ev = match award_env.payload {
        Some(ServerPayload::Delta(d)) => match d.kind {
            Some(TableDeltaKind::DoubleBoardAward(ev)) => ev,
            _ => unreachable!(),
        },
        _ => unreachable!(),
    };
    assert_eq!(award_ev.awards.len(), 1);
    let award = &award_ev.awards[0];
    assert_eq!(award.winning_cards.len(), 5);
    assert!(!award.hand_description.is_empty());

    // Cross-check award against exact `eval_plo5(winner_5, board_5)`.
    let show_snap = match c1
        .recv_until(|e| {
            matches!(
                &e.payload,
                Some(ServerPayload::Snapshot(s))
                    if s.hand_id == 1 && s.acting_seat.is_none() && s.board_a.len() == 5
            )
        })
        .payload
    {
        Some(ServerPayload::Snapshot(s)) => s,
        _ => unreachable!(),
    };
    let board5: [Card; 5] = show_snap
        .board_a
        .iter()
        .map(|&b| Card(b))
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    let winner_seat = award.winner_seats[0];
    let winner_uid = show_snap
        .seats
        .iter()
        .find(|s| s.seat == winner_seat)
        .unwrap()
        .user_id;
    let winner_hole = if winner_uid == u1 { u1_cards } else { u2_cards };
    let expected_eval = eval_plo5(winner_hole, board5).unwrap();
    assert_eq!(award.hand_description, expected_eval.description().to_string());
    let expected_best_five: Vec<u8> = expected_eval.best_five.iter().map(|c| c.0).collect();
    assert_eq!(award.winning_cards, expected_best_five);

    // Hand 2: Fold preflop, then test ShowMask::Custom 5-bit partial reveal (0b10101 = cards 0, 2, 4).
    let t2 = now_ms();
    env.handle
        .apply_table_command(
            table_id,
            EngineCommand::StartHand {
                rng_seed: [0x52; 32],
                force_bomb_pot: false,
                now_ms: t2,
            },
        )
        .unwrap();

    let h2_snap1 = match c1
        .recv_until(|e| {
            matches!(&e.payload, Some(ServerPayload::Snapshot(s)) if s.hand_id == 2 && s.acting_seat.is_some())
        })
        .payload
    {
        Some(ServerPayload::Snapshot(s)) => s,
        _ => unreachable!(),
    };
    let h2_snap2 = match c2
        .recv_until(|e| {
            matches!(&e.payload, Some(ServerPayload::Snapshot(s)) if s.hand_id == 2 && s.acting_seat.is_some())
        })
        .payload
    {
        Some(ServerPayload::Snapshot(s)) => s,
        _ => unreachable!(),
    };

    let h2_actor_seat = h2_snap1.acting_seat.unwrap();
    let h2_actor_uid = h2_snap1
        .seats
        .iter()
        .find(|s| s.seat == h2_actor_seat)
        .unwrap()
        .user_id;
    let (folder_client, winner_client, winner_uid_h2, winner_full_cards) = if h2_actor_uid == u1 {
        let wc = h2_snap2
            .seats
            .iter()
            .find(|s| s.user_id == u2)
            .unwrap()
            .hole_cards
            .clone();
        (&mut c1, &mut c2, u2, wc)
    } else {
        let wc = h2_snap1
            .seats
            .iter()
            .find(|s| s.user_id == u1)
            .unwrap()
            .hole_cards
            .clone();
        (&mut c2, &mut c1, u1, wc)
    };
    assert_eq!(winner_full_cards.len(), 5);

    folder_client.send_envelope(ClientPayload::Action(PlayerAction {
        hand_id: 2,
        turn_token: h2_snap1.turn_token,
        action_kind: ActionKind::Fold,
        amount: 0,
    }));
    let _ = winner_client.recv_until(|e| {
        matches!(
            &e.payload,
            Some(ServerPayload::Snapshot(s)) if s.hand_id == 2 && s.acting_seat.is_none()
        )
    });

    // Winner sends 5-bit custom mask `0b10101` (indices 0, 2, 4 — specifically exercising bit 4!).
    winner_client.send_envelope(ClientPayload::ShowCards(ShowCardsCmd {
        hand_id: 2,
        mask: ShowMask::Custom,
        custom_mask: 0b10101,
    }));

    let expected_partial = vec![
        winner_full_cards[0],
        winner_full_cards[2],
        winner_full_cards[4],
    ];
    let revealed_snap = match folder_client
        .recv_until(|e| {
            matches!(
                &e.payload,
                Some(ServerPayload::Snapshot(s))
                    if s.seats.iter().any(|sv| sv.user_id == winner_uid_h2 && sv.hole_cards.len() == 3)
            )
        })
        .payload
    {
        Some(ServerPayload::Snapshot(s)) => s,
        _ => unreachable!(),
    };
    let shown_seat = revealed_snap
        .seats
        .iter()
        .find(|s| s.user_id == winner_uid_h2)
        .unwrap();
    assert_eq!(shown_seat.hole_card_count, 5);
    assert_eq!(shown_seat.hole_cards, expected_partial);

    // Also verify replay JSON preserves 5-bit revealed_mask (21) and 5-slot hole_cards.
    let folder_tok = if winner_uid_h2 == u1 { &jwt2 } else { &jwt1 };
    let (st_rep, replay) = http_json(
        env.addr,
        "GET",
        "/v1/hands/2/replay",
        Some(folder_tok),
        &[],
        None,
    );
    assert_eq!(st_rep, 200, "hand 2 replay failed: {replay}");
    let winner_p = replay["participants"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["user_id"] == winner_uid_h2)
        .unwrap();
    assert_eq!(winner_p["revealed_mask"], 0b10101);
    assert_eq!(
        winner_p["hole_cards"],
        json!([
            winner_full_cards[0],
            null,
            winner_full_cards[2],
            null,
            winner_full_cards[4]
        ])
    );
}

// ============================================================================
// 3. Bomb Pot on PLO5 Cash Table (4 cards dealt, eval_plo4, Replay & Fairness)
// ============================================================================

#[test]
fn plo5_bomb_pot_deals_four_cards_and_verifies_fairness_and_replay() {
    let env = TestEnv::start();
    let (u1, jwt1) = env.create_user("+15557000021", "BpAlice", "10.70.0.21");
    let (u2, jwt2) = env.create_user("+15557000022", "BpBob", "10.70.0.22");
    env.fund_credits(u1);
    let (club_id, invite_code) = env.create_club(u1, "PLO5 BombPot Club");
    env.add_member(&invite_code, u2, "BpBob");

    let table_id = env
        .handle
        .launch_club_table(LaunchClubTableRequest {
            club_id: poker_core::ClubId(club_id),
            actor_id: UserId(u1),
            owner_id: UserId(u1),
            table_name: "PLO5 BombPot Table".to_owned(),
            tier: TableTier::Standard,
            config: plo5_table_config(
                false,
                Some(BombPotRule::Manual {
                    ante: 40,
                    double_board: true,
                }),
            ),
            region: None,
        })
        .unwrap();

    let t0 = now_ms();
    for (uid, name, seat) in [(u1, "BpAlice", 0u8), (u2, "BpBob", 1u8)] {
        env.handle
            .apply_table_command(
                table_id,
                EngineCommand::SeatPlayer {
                    player_id: UserId(uid),
                    display_name: name.to_owned(),
                    seat,
                    buyin: 5_000,
                    now_ms: t0,
                },
            )
            .unwrap();
    }

    let mut c1 = WsClient::connect(env.addr);
    let mut c2 = WsClient::connect(env.addr);
    let _ = c1.join_table(&table_id.0.to_string(), &jwt1);
    let _ = c2.join_table(&table_id.0.to_string(), &jwt2);

    // Run a Double-Board Bomb Pot with full commit-reveal seed ceremony so fairness &
    // seed verification run end-to-end on the 4-card bomb pot dealt on a PLO5 table.
    let h_clone = env.handle.clone();
    let starter = std::thread::spawn(move || {
        block_on(h_clone.start_hand_with_ceremony_async(table_id, true)).unwrap()
    });

    let _ev1 = c1.recv_seed_ceremony(SeedCeremonyPhase::SeedCeremonyCommit);
    let _ev2 = c2.recv_seed_ceremony(SeedCeremonyPhase::SeedCeremonyCommit);
    let s1 = [0xC1u8; 32];
    let s2 = [0xD2u8; 32];
    c1.send_envelope(ClientPayload::SeedCommit(SeedCommitCmd {
        hand_id: 1,
        client_commit: sha256(&s1).to_vec(),
    }));
    c2.send_envelope(ClientPayload::SeedCommit(SeedCommitCmd {
        hand_id: 1,
        client_commit: sha256(&s2).to_vec(),
    }));
    let _rev1 = c1.recv_seed_ceremony(SeedCeremonyPhase::SeedCeremonyReveal);
    let _rev2 = c2.recv_seed_ceremony(SeedCeremonyPhase::SeedCeremonyReveal);
    c1.send_envelope(ClientPayload::SeedReveal(SeedRevealCmd {
        hand_id: 1,
        client_secret: s1.to_vec(),
    }));
    c2.send_envelope(ClientPayload::SeedReveal(SeedRevealCmd {
        hand_id: 1,
        client_secret: s2.to_vec(),
    }));
    let _events = starter.join().unwrap();

    // Verify 4 hole cards dealt (not 5) & double board active.
    let snap1 = match c1
        .recv_until(|e| {
            matches!(&e.payload, Some(ServerPayload::Snapshot(s)) if s.hand_id == 1 && s.acting_seat.is_some())
        })
        .payload
    {
        Some(ServerPayload::Snapshot(s)) => s,
        _ => unreachable!(),
    };
    let snap2 = match c2
        .recv_until(|e| {
            matches!(&e.payload, Some(ServerPayload::Snapshot(s)) if s.hand_id == 1 && s.acting_seat.is_some())
        })
        .payload
    {
        Some(ServerPayload::Snapshot(s)) => s,
        _ => unreachable!(),
    };

    // During a Double-Board Bomb Pot on a PLO5 table, active_variant switches to Plo4 (4 cards).
    assert_eq!(snap1.variant, GameVariant::Plo4);
    assert!(snap1.is_double_board);
    let p1_self = snap1.seats.iter().find(|s| s.user_id == u1).unwrap();
    let p1_opp = snap1.seats.iter().find(|s| s.user_id == u2).unwrap();
    assert_eq!(p1_self.hole_cards.len(), 4);
    assert_eq!(p1_self.hole_card_count, 4);
    assert!(p1_opp.hole_cards.is_empty());
    assert_eq!(p1_opp.hole_card_count, 4);

    let p2_self = snap2.seats.iter().find(|s| s.user_id == u2).unwrap();
    assert_eq!(p2_self.hole_cards.len(), 4);
    assert_eq!(p2_self.hole_card_count, 4);

    let u1_hole4: [Card; 4] = p1_self
        .hole_cards
        .iter()
        .map(|&b| Card(b))
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    let u2_hole4: [Card; 4] = p2_self
        .hole_cards
        .iter()
        .map(|&b| Card(b))
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();

    // Check/call through Turn and River to Double-Board Showdown.
    let mut ts = now_ms();
    while let Some(v) = env
        .handle
        .project_table_view(table_id, None)
        .ok()
        .filter(|v| v.current_hand_id == Some(poker_core::HandId(1)))
    {
        let Some(act_seat) = v.acting_seat else {
            break;
        };
        let s = v.seats[act_seat as usize].as_ref().unwrap();
        let act_cmd = if v.current_bet > s.street_bet {
            poker_core::BetAction::Call
        } else {
            poker_core::BetAction::Check
        };
        env.handle
            .apply_table_command(
                table_id,
                EngineCommand::PlayerAction {
                    player_id: s.player_id,
                    turn_token: v.turn_token.unwrap(),
                    action: act_cmd,
                    now_ms: ts,
                },
            )
            .unwrap();
        ts += 50;
    }

    // Verify WS DoubleBoardAward has evaluated PLO4 hand_description and 5 winning_cards for both boards.
    let award_env = c1.recv_until(|e| {
        matches!(
            &e.payload,
            Some(ServerPayload::Delta(d))
                if d.hand_id == 1 && matches!(d.kind, Some(TableDeltaKind::DoubleBoardAward(_)))
        )
    });
    let award_ev = match award_env.payload {
        Some(ServerPayload::Delta(d)) => match d.kind {
            Some(TableDeltaKind::DoubleBoardAward(ev)) => ev,
            _ => unreachable!(),
        },
        _ => unreachable!(),
    };
    assert!(award_ev.awards.len() >= 2);
    for a in &award_ev.awards {
        assert!(!a.hand_description.is_empty(), "empty bomb-pot hand_description");
        assert_eq!(a.winning_cards.len(), 5, "bomb-pot winning_cards must be 5");
    }

    // Verify replay JSON `winning_hand`, `winning_hand_b`, `winning_cards`, and seed_ceremony verification.
    let (st_rep, replay) = http_json(
        env.addr,
        "GET",
        "/v1/hands/1/replay",
        Some(&jwt1),
        &[],
        None,
    );
    assert_eq!(st_rep, 200, "bomb pot replay failed: {replay}");
    assert_eq!(replay["variant"], "Plo5");
    let win_hand = replay["winning_hand"].as_str().unwrap();
    let win_hand_b = replay["winning_hand_b"].as_str().unwrap();
    assert_ne!(win_hand, "Showdown");
    assert_ne!(win_hand, "Won without showdown");
    assert_ne!(win_hand_b, "Showdown");
    assert_eq!(replay["winning_cards"].as_array().unwrap().len(), 5);
    assert_eq!(replay["winning_cards_b"].as_array().unwrap().len(), 5);

    // Cross-check board_a winner against `eval_plo4`.
    let board_a: [Card; 5] = replay["board_a"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| Card(v.as_u64().unwrap() as u8))
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    let ev1 = eval_plo4(u1_hole4, board_a).unwrap();
    let ev2 = eval_plo4(u2_hole4, board_a).unwrap();
    let expected_a = if ev1.rank >= ev2.rank { ev1 } else { ev2 };
    assert_eq!(win_hand, expected_a.description().to_string());

    // Fairness & seed verification must pass (4 hole cards, not mis-evaluated as 5).
    let ver = &replay["seed_ceremony"]["verification"];
    assert_eq!(ver["verified"], true, "fairness verification failed: {replay}");
    assert_eq!(ver["hole_cards_match"], true);
    assert_eq!(ver["board_match"], true);
    assert_eq!(ver["runout_commitment_valid"], true);
    assert!(replay["fairness"]["runout_cards"].as_array().is_some());
}

// ============================================================================
// 4. PLO5 Tournament Creation, Start, 5-Card Dealing & Blind Progression
// ============================================================================

#[test]
fn plo5_tournament_creation_start_five_card_deal_and_blind_progression() {
    let env = TestEnv::start();
    env.enable_tournaments_and_stats();

    let (owner_uid, owner_tok) = env.create_user("+15557000031", "TourneyHost", "10.70.0.31");
    let (p2_uid, p2_tok) = env.create_user("+15557000032", "TourneyGuest", "10.70.0.32");
    env.fund_credits(owner_uid);
    let (club_id, invite_code) = env.create_club(owner_uid, "PLO5 MTT Club");
    env.add_member(&invite_code, p2_uid, "TourneyGuest");

    let (st, created) = http_json(
        env.addr,
        "POST",
        &format!("/v1/clubs/{club_id}/tournaments"),
        Some(&owner_tok),
        &[],
        Some(json!({
            "name": "PLO5 Escalation Championship",
            "config": {
                "variant": "Plo5",
                "table_size": 6,
                "min_players": 2,
                "max_players": 18,
                "starting_stack": 2000,
                "buyin_chips": 200,
                "start_mode": "Scheduled",
                "scheduled_start_ms": 9_999_999_999_999u64,
                "entry_mode": "Freezeout",
                "bounty_mode": "None",
                "blind_speed": "Custom",
                "blind_levels": [
                    { "level": 1, "small_blind": 50, "big_blind": 100, "ante": 0, "big_blind_ante": false, "duration_secs": 1, "is_break": false },
                    { "level": 2, "small_blind": 100, "big_blind": 200, "ante": 200, "big_blind_ante": true, "duration_secs": 300, "is_break": false }
                ],
                "late_reg_levels": 0,
                "payout_scheme": "WinnerTakeAll",
                "action_clock_ms": 15000,
                "timebank_initial_ms": 0,
                "timebank_max_chips": 0,
                "require_approval": false,
                "club_pool_entry_bps": 0,
                "allow_guest_link": false
            }
        })),
    );
    assert_eq!(st, 201, "create PLO5 MTT failed: {created}");
    assert_eq!(created["config"]["variant"], "Plo5");
    let tid = created["id"].as_i64().unwrap();

    for tok in [&owner_tok, &p2_tok] {
        let (rst, rbody) = http_json(
            env.addr,
            "POST",
            &format!("/v1/clubs/{club_id}/tournaments/{tid}/register"),
            Some(tok),
            &[],
            Some(json!({})),
        );
        assert_eq!(rst, 200, "register failed: {rbody}");
    }

    let (st_start, started) = http_json(
        env.addr,
        "POST",
        &format!("/v1/clubs/{club_id}/tournaments/{tid}/director"),
        Some(&owner_tok),
        &[],
        Some(json!({ "action": "start_now" })),
    );
    assert_eq!(st_start, 200, "start_now failed: {started}");
    assert_eq!(started["status"], "running");
    let child_tid = TableId(started["tables"][0]["table_id"].as_u64().unwrap());

    // Verify child table deals 5 hole cards in PLO5 mode.
    let deal_deadline = Instant::now() + Duration::from_secs(5);
    let mut dealt = false;
    while Instant::now() < deal_deadline {
        let view = env
            .handle
            .project_table_view(child_tid, Some(UserId(owner_uid)))
            .unwrap();
        if view.phase == TablePhase::Betting {
            assert_eq!(view.active_variant, Variant::Plo5);
            let owner_seat = view
                .seats
                .iter()
                .flatten()
                .find(|s| s.player_id == UserId(owner_uid))
                .unwrap();
            match &owner_seat.hole_cards {
                poker_core::ProjectedHoleCards::Cards(cards) => assert_eq!(cards.len(), 5),
                poker_core::ProjectedHoleCards::NotDealt => panic!("expected 5 dealt hole cards"),
            }
            dealt = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(40));
    }
    assert!(dealt, "PLO5 MTT child table should deal 5 hole cards");

    // Verify blind/level progression from Level 1 (50/100) to Level 2 (100/200 BBA 200).
    let esc_deadline = Instant::now() + Duration::from_secs(5);
    let mut progressed = false;
    while Instant::now() < esc_deadline {
        let (_, lobby) = http_json(
            env.addr,
            "GET",
            &format!("/v1/clubs/{club_id}/tournaments/{tid}"),
            Some(&owner_tok),
            &[],
            None,
        );
        if lobby["current_blinds"]["level"] == 2 && lobby["current_blinds"]["big_blind"] == 200 {
            progressed = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(80));
    }
    assert!(progressed, "PLO5 MTT blinds did not progress to level 2");
}

// ============================================================================
// 5. History, HTML Replay (5 Mucked Backs), PNG Export, Live Equity, Stats & HUD
// ============================================================================

#[test]
fn plo5_history_html_replay_png_export_live_equity_stats_and_hud() {
    let env = TestEnv::start();
    env.enable_tournaments_and_stats();

    let (u1, jwt1) = env.create_user("+15557000041", "EqAlice", "10.70.0.41");
    let (u2, jwt2) = env.create_user("+15557000042", "EqBob", "10.70.0.42");
    env.fund_credits(u1);
    let (club_id, invite_code) = env.create_club(u1, "PLO5 Surfaces Club");
    env.add_member(&invite_code, u2, "EqBob");

    let table_id = env
        .handle
        .launch_club_table(LaunchClubTableRequest {
            club_id: poker_core::ClubId(club_id),
            actor_id: UserId(u1),
            owner_id: UserId(u1),
            table_name: "PLO5 Equity & Stats".to_owned(),
            tier: TableTier::Standard,
            config: plo5_table_config(false, None),
            region: None,
        })
        .unwrap();

    env.handle
        .set_table_all_in_runout_step_ms(table_id, Some(60))
        .unwrap();

    let t0 = now_ms();
    for (uid, name, seat) in [(u1, "EqAlice", 0u8), (u2, "EqBob", 1u8)] {
        env.handle
            .apply_table_command(
                table_id,
                EngineCommand::SeatPlayer {
                    player_id: UserId(uid),
                    display_name: name.to_owned(),
                    seat,
                    buyin: 100,
                    now_ms: t0,
                },
            )
            .unwrap();
    }

    let mut c1 = WsClient::connect(env.addr);
    let mut c2 = WsClient::connect(env.addr);
    let _ = c1.join_table(&table_id.0.to_string(), &jwt1);
    let _ = c2.join_table(&table_id.0.to_string(), &jwt2);

    // Hand 1: Pot-limit open (RaiseTo 60) -> pot-limit 3-bet all-in (RaiseTo 100) -> Call
    // triggers staged PLO5 equity sweat (`EquityVariant::Plo5`).
    env.handle
        .apply_table_command(
            table_id,
            EngineCommand::StartHand {
                rng_seed: [0x71; 32],
                force_bomb_pot: false,
                now_ms: now_ms(),
            },
        )
        .unwrap();

    let snap_t1 = match c1
        .recv_until(|e| {
            matches!(&e.payload, Some(ServerPayload::Snapshot(s)) if s.hand_id == 1 && s.acting_seat.is_some())
        })
        .payload
    {
        Some(ServerPayload::Snapshot(s)) => s,
        _ => unreachable!(),
    };
    let actor1 = snap_t1.acting_seat.unwrap();
    let actor1_uid = snap_t1.seats[actor1 as usize].user_id;
    let (first_c, second_c) = if actor1_uid == u1 {
        (&mut c1, &mut c2)
    } else {
        (&mut c2, &mut c1)
    };
    first_c.send_envelope(ClientPayload::Action(PlayerAction {
        hand_id: 1,
        turn_token: snap_t1.turn_token,
        action_kind: ActionKind::RaiseTo,
        amount: 60,
    }));

    let snap_t2 = match second_c
        .recv_until(|e| {
            matches!(
                &e.payload,
                Some(ServerPayload::Snapshot(s))
                    if s.hand_id == 1 && s.acting_seat.is_some() && s.acting_seat != Some(actor1)
            )
        })
        .payload
    {
        Some(ServerPayload::Snapshot(s)) => s,
        _ => unreachable!(),
    };
    second_c.send_envelope(ClientPayload::Action(PlayerAction {
        hand_id: 1,
        turn_token: snap_t2.turn_token,
        action_kind: ActionKind::RaiseTo,
        amount: 100,
    }));

    let snap_t3 = match first_c
        .recv_until(|e| {
            matches!(
                &e.payload,
                Some(ServerPayload::Snapshot(s))
                    if s.hand_id == 1 && s.acting_seat == Some(actor1) && s.current_bet == 100
            )
        })
        .payload
    {
        Some(ServerPayload::Snapshot(s)) => s,
        _ => unreachable!(),
    };
    first_c.send_envelope(ClientPayload::Action(PlayerAction {
        hand_id: 1,
        turn_token: snap_t3.turn_token,
        action_kind: ActionKind::Call,
        amount: 0,
    }));

    let mut staged_equities = Vec::new();
    loop {
        let env_msg = c1.recv_next_env();
        if let Some(ServerPayload::Snapshot(snap)) = env_msg.payload {
            if snap.hand_id != 1 {
                continue;
            }
            if snap.is_all_in_runout {
                for sv in &snap.seats {
                    assert_eq!(sv.hole_cards.len(), 5, "sweat reveal must show 5 hole cards");
                    assert!(sv.equity_bps.is_some(), "expected PLO5 live equity_bps");
                }
                let sum: u32 = snap.seats.iter().filter_map(|s| s.equity_bps).sum();
                assert!(
                    (9_990..=10_010).contains(&sum),
                    "equity_bps sum out of bounds: {sum}"
                );
                staged_equities.push((snap.street, snap.board_a.len(), sum));
            } else if snap.street == Street::Showdown {
                break;
            }
        }
    }
    assert_eq!(
        staged_equities.len(),
        4,
        "expected Reveal, Flop, Turn, River staged PLO5 equity snapshots: {staged_equities:?}"
    );

    // Re-topup or reset stacks if one player busted, then play Hand 2 (preflop fold -> HTML share).
    let view_after = env.handle.project_table_view(table_id, None).unwrap();
    for slot in view_after.seats.iter().flatten() {
        if slot.stack < 200 {
            env.handle
                .apply_table_command(
                    table_id,
                    EngineCommand::AdjustStack {
                        seat: slot.seat,
                        delta: 400,
                        reason: "reload".to_owned(),
                        now_ms: now_ms(),
                    },
                )
                .unwrap();
        }
    }

    env.handle
        .apply_table_command(
            table_id,
            EngineCommand::StartHand {
                rng_seed: [0x72; 32],
                force_bomb_pot: false,
                now_ms: now_ms(),
            },
        )
        .unwrap();
    let v2 = env.handle.project_table_view(table_id, None).unwrap();
    let act2 = v2.acting_seat.unwrap();
    let act2_uid = v2.seats[act2 as usize].as_ref().unwrap().player_id;
    env.handle
        .apply_table_command(
            table_id,
            EngineCommand::PlayerAction {
                player_id: act2_uid,
                turn_token: v2.turn_token.unwrap(),
                action: poker_core::BetAction::Fold,
                now_ms: now_ms(),
            },
        )
        .unwrap();

    env.history.flush();

    // Hand history projection (`/v1/tables/{id}/hands` & `/v1/hands/1/replay`).
    let (st_list, hands_json) = http_json(
        env.addr,
        "GET",
        &format!("/v1/tables/{}/hands", table_id.0),
        Some(&jwt1),
        &[],
        None,
    );
    assert_eq!(st_list, 200, "list table hands failed: {hands_json}");
    let hands_arr = hands_json["hands"].as_array().unwrap();
    assert!(hands_arr.len() >= 2);
    assert_eq!(hands_arr[0]["variant"], "PLO5");
    assert_eq!(hands_arr[0]["viewer_hole_cards"].as_array().unwrap().len(), 5);

    let (st_rep, rep1) = http_json(
        env.addr,
        "GET",
        "/v1/hands/1/replay",
        Some(&jwt1),
        &[],
        None,
    );
    assert_eq!(st_rep, 200);
    assert_eq!(rep1["variant"], "Plo5");
    assert_ne!(rep1["winning_hand"], "Showdown");
    assert_eq!(rep1["winning_cards"].as_array().unwrap().len(), 5);

    // Shareable HTML replay for Hand 2 with mucked cards renders 5 card backs (not 2).
    let (st_share, share_resp) = http_json(
        env.addr,
        "POST",
        "/v1/hands/2/share",
        Some(&jwt1),
        &[],
        Some(json!({
            "show_sharer_hole_cards": false,
            "anonymize_names": true
        })),
    );
    assert_eq!(st_share, 201, "create share link failed: {share_resp}");
    let share_path = share_resp["path"].as_str().unwrap();
    let (st_html, head_html, raw_html) = http_raw(
        env.addr,
        "GET",
        share_path,
        None,
        &[("Accept", "text/html")],
        None,
    );
    assert_eq!(st_html, 200, "GET {share_path} failed: {head_html}");
    let html = String::from_utf8_lossy(&raw_html);
    assert!(html.contains("PLO5"));
    assert!(
        html.contains(&r#"<span class="pc back mini"></span>"#.repeat(5)),
        "expected 5 mucked card backs in shared HTML replay, got: {html}"
    );

    // Player stats (`variant=Plo5` and `variant=plo5`) and Table HUD (`"Plo5"`).
    let (st_trial, trial_resp) = http_json(
        env.addr,
        "POST",
        "/v1/stats/trial",
        Some(&jwt1),
        &[],
        Some(json!({})),
    );
    assert_eq!(st_trial, 200, "stats trial failed: {trial_resp}");

    for filter in ["Plo5", "plo5"] {
        let (st_me, me_stats) = http_json(
            env.addr,
            "GET",
            &format!("/v1/stats/me?variant={filter}"),
            Some(&jwt1),
            &[],
            None,
        );
        assert_eq!(st_me, 200, "stats/me?variant={filter} failed: {me_stats}");
        assert_eq!(me_stats["variant"], "Plo5");
        assert!(
            me_stats["hands_dealt"].as_u64().unwrap() >= 2,
            "expected >= 2 PLO5 hands in stats, got {me_stats}"
        );
    }

    let (st_hud, hud_resp) = http_json(
        env.addr,
        "GET",
        &format!("/v1/stats/table/{}/hud", table_id.0),
        Some(&jwt1),
        &[],
        None,
    );
    assert_eq!(st_hud, 200, "table hud failed: {hud_resp}");
    assert_eq!(hud_resp["variant"], "Plo5");
    assert_eq!(hud_resp["players"].as_array().unwrap().len(), 2);

    // Stand up u2 to close session into LedgerPort, then verify club ledger PNG share export.
    env.handle
        .apply_table_command(
            table_id,
            EngineCommand::StandUp {
                player_id: UserId(u2),
                now_ms: now_ms(),
            },
        )
        .unwrap();

    let (st_cpng, head_cpng, body_cpng) = http_raw(
        env.addr,
        "GET",
        &format!("/v1/clubs/{club_id}/ledger/export.png"),
        Some(&jwt1),
        &[],
        None,
    );
    assert_eq!(st_cpng, 200, "club ledger PNG failed: {head_cpng}");
    assert!(
        head_cpng.to_ascii_lowercase().contains("content-type: image/png"),
        "missing image/png header: {head_cpng}"
    );
    assert_eq!(&body_cpng[..8], b"\x89PNG\r\n\x1a\n");
}

// ============================================================================
// 6. Contract Goldens & Backward Compatibility
// ============================================================================

#[test]
fn plo5_contract_goldens_and_backward_compatibility() {
    let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("workspace root");
    let contracts = workspace_root.join("contracts/v1");

    // 6a. `remote_config_default.json` contains `["NLH", "PLO4", "PLO5", "ROE"]`.
    let rc_bytes = fs::read(contracts.join("json/remote_config_default.json"))
        .expect("read remote_config_default.json");
    let rc_json: Value = serde_json::from_slice(&rc_bytes).expect("parse remote_config_default");
    assert_eq!(
        rc_json["quick_seat"]["variants"],
        json!(["NLH", "PLO4", "PLO5", "ROE"])
    );

    // Live `/v1/config` also exposes the same `quick_seat.variants`.
    let env = TestEnv::start();
    let (st_cfg, live_cfg) = http_json(env.addr, "GET", "/v1/config", None, &[], None);
    assert_eq!(st_cfg, 200);
    assert_eq!(
        live_cfg["quick_seat"]["variants"],
        json!(["NLH", "PLO4", "PLO5", "ROE"])
    );

    // 6b. `server_table_snapshot_plo5.bin` decodes cleanly with `GameVariant::Plo5`.
    let plo5_bin = fs::read(contracts.join("proto/server_table_snapshot_plo5.bin"))
        .expect("read server_table_snapshot_plo5.bin");
    let env_plo5 = ServerEnvelope::decode(&plo5_bin).expect("decode server_table_snapshot_plo5");
    match env_plo5.payload {
        Some(ServerPayload::Snapshot(snap)) => {
            assert_eq!(snap.variant, GameVariant::Plo5);
            assert_eq!(snap.seats[0].hole_cards.len(), 5);
            assert_eq!(snap.seats[0].hole_card_count, 5);
            assert!(snap.seats[1].hole_cards.is_empty());
            assert_eq!(snap.seats[1].hole_card_count, 5);
        }
        other => panic!("expected TableSnapshot in plo5 golden, got {other:?}"),
    }

    // 6c. Existing `server_table_snapshot_plo4_rit.bin` still decodes cleanly (backward compat).
    let plo4_bin = fs::read(contracts.join("proto/server_table_snapshot_plo4_rit.bin"))
        .expect("read server_table_snapshot_plo4_rit.bin");
    let env_plo4 = ServerEnvelope::decode(&plo4_bin).expect("decode server_table_snapshot_plo4_rit");
    match env_plo4.payload {
        Some(ServerPayload::Snapshot(snap)) => {
            assert_eq!(snap.variant, GameVariant::Plo4);
        }
        other => panic!("expected TableSnapshot in plo4_rit golden, got {other:?}"),
    }
}
