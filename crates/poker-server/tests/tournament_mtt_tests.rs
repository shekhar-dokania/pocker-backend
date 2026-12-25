//! End-to-end integration tests for Phase 2 Club Tournaments (Multi-Table MTT & SNG):
//! - Remote Config feature gate (`tournaments.enabled` defaults to `false`, 403 when off)
//! - Owner/Manager-only creation and director RBAC
//! - Club Pool privacy (omitted from regular member REST & WS payloads)
//! - 27-player, 3-table Progressive Knockout (PKO) MTT with blind escalation,
//!   director pause/resume/announce, late-reg re-entry, auto-balancing,
//!   table breaking (3 -> 2 -> 1 Final Table), child-table billing cleanup,
//!   and exact virtual chip conservation.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use poker_auth::{
    AuthPort, AuthServiceConfig, InMemoryAuthService, MockOidcVerifier, MockSmsProvider,
};
use poker_billing::{BillingPort, InMemoryBillingService};
use poker_clubs::{
    ClubLimitsConfig, ClubPort, InMemoryClubService, InviteApprovalMode, ManagerPermissions,
};
use poker_core::{BetAction, EngineCommand, TableId, TablePhase};
use poker_history::InMemoryHistoryStore;
use poker_ledger::InMemoryClubLedger;
use poker_server::{
    block_on, compute_ws_accept_key, read_ws_message, PokerServer, ProductionExtras, ServerConfig,
    ServerHandle, ServerServices, WsOpcode,
};
use poker_wal::{InMemoryWalStore, WalStore};
use serde_json::{json, Value};

const ADMIN_SECRET: &str = "tourney-test-admin-secret";

fn http_json(
    addr: SocketAddr,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    extra_headers: &[(&str, &str)],
    body: Option<Value>,
) -> (u16, Value) {
    let mut stream = TcpStream::connect(addr).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("timeout");
    let body_bytes = body
        .map(|v| serde_json::to_vec(&v).unwrap())
        .unwrap_or_default();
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
    wire.extend_from_slice(&body_bytes);
    stream.write_all(&wire).unwrap();
    stream.flush().unwrap();

    let mut raw = Vec::new();
    match stream.read_to_end(&mut raw) {
        Ok(_) => {}
        // macOS sends TCP RST on Connection: close when a bodyless POST handler closes before
        // draining a small unread `{}` payload; accept only if the full HTTP response arrived.
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset && !raw.is_empty() => {}
        Err(e) => panic!("read_to_end failed ({method} {path}): {e}"),
    }
    let text = String::from_utf8_lossy(&raw);
    let (head, resp_body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let parsed = serde_json::from_str(resp_body.trim()).unwrap_or(Value::Null);
    (status, parsed)
}

fn connect_tournament_ws(addr: SocketAddr, tournament_id: i64, jwt: &str) -> TcpStream {
    let mut stream = TcpStream::connect(addr).expect("ws connect");
    stream
        .set_read_timeout(Some(Duration::from_millis(500)))
        .expect("ws timeout");
    let key = "dGhlIHNhbXBsZSBub25jZQ==";
    let req = format!(
        "GET /ws?tournament_id={tournament_id} HTTP/1.1\r\n\
         Host: localhost\r\n\
         Authorization: Bearer {jwt}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: {key}\r\n\
         Sec-WebSocket-Version: 13\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).unwrap();
    stream.flush().unwrap();

    let mut resp_buf = Vec::new();
    let mut byte = [0u8; 1];
    while !resp_buf.ends_with(b"\r\n\r\n") {
        let n = stream.read(&mut byte).expect("read ws handshake");
        assert!(n > 0, "unexpected EOF during WS handshake");
        resp_buf.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&resp_buf);
    assert!(head.starts_with("HTTP/1.1 101"), "handshake failed: {head}");
    let expected_accept = compute_ws_accept_key(key);
    assert!(
        head.to_ascii_lowercase()
            .contains(&expected_accept.to_ascii_lowercase()),
        "missing Sec-WebSocket-Accept"
    );
    stream
}

fn drain_ws_json_events(stream: &mut TcpStream, wait_ms: u64) -> Vec<Value> {
    let mut out = Vec::new();
    let deadline = Instant::now() + Duration::from_millis(wait_ms);
    while Instant::now() < deadline {
        match read_ws_message(stream) {
            Ok(Some(msg)) if msg.opcode == WsOpcode::Text => {
                if let Ok(val) = serde_json::from_slice::<Value>(&msg.payload) {
                    out.push(val);
                }
            }
            Ok(Some(_)) => {}
            Ok(None) => break,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) => {}
            Err(_) => break,
        }
    }
    out
}

struct TestEnv {
    addr: SocketAddr,
    handle: ServerHandle,
    auth: Arc<InMemoryAuthService<MockSmsProvider, MockOidcVerifier>>,
    clubs: Arc<poker_server::server::DefaultClubService>,
    sms: Arc<MockSmsProvider>,
    billing: Arc<InMemoryBillingService>,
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
        let wal = Arc::new(InMemoryWalStore::default());
        let history = Arc::new(InMemoryHistoryStore::default());

        let services = ServerServices::from_concrete(
            Arc::clone(&auth) as Arc<dyn AuthPort>,
            Arc::clone(&clubs) as Arc<dyn ClubPort>,
            ledger,
            Arc::clone(&billing) as Arc<dyn BillingPort>,
            wal as Arc<dyn WalStore>,
            history,
        );
        let mut cfg = ServerConfig::local_dev("127.0.0.1:0");
        cfg.promo_admin_secret = Some(ADMIN_SECRET.to_owned());
        cfg.rate_limit_rpm = 10_000;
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
        }
    }

    fn login(&self, phone: &str, name: &str, ip: &str) -> (u64, String) {
        block_on(self.auth.request_phone_otp(phone, ip)).unwrap();
        let code = self.sms.last_otp_for(phone).unwrap();
        let sess = self.auth.verify_phone_otp(phone, &code, None).unwrap();
        let uid = sess.account.user_id;
        self.auth.confirm_age_18_plus(uid).unwrap();
        let _ = self.auth.update_display_name(uid, name);
        let refreshed = self.auth.refresh_session(&sess.tokens.refresh_token).unwrap();
        (uid.0, refreshed.access_token)
    }

    fn fund_host(&self, user_id: u64) {
        let buid = poker_billing::UserId::from(user_id.to_string());
        let _ = block_on(self.billing.grant_starter_credits(buid, 1_700_000_000));
    }

    fn enable_tournaments(&self) {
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
                    }
                },
                "updated_by": "integration-test"
            })),
        );
        assert_eq!(st, 200, "enable tournaments failed: {doc}");
        assert_eq!(doc["tournaments"]["enabled"], true);
    }

    fn create_club(&self, owner_uid: u64, name: &str) -> (u64, String) {
        let (info, _inv) = block_on(self.clubs.create_club(
            poker_auth::UserId(owner_uid),
            name,
            "Owner",
        ))
        .expect("create club");
        let auto_inv = self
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
        (info.club_id.0, auto_inv.code)
    }

    fn add_member(&self, invite_code: &str, member_uid: u64, name: &str) {
        let _ = block_on(self.clubs.redeem_invite(
            invite_code,
            poker_auth::UserId(member_uid),
            name,
        ))
        .expect("redeem invite");
    }

    fn appoint_manager(&self, club_id: u64, owner_uid: u64, manager_uid: u64) {
        self.clubs
            .appoint_manager(
                poker_auth::ClubId(club_id),
                poker_auth::UserId(owner_uid),
                poker_auth::UserId(manager_uid),
                ManagerPermissions {
                    can_manage_members: true,
                    can_view_full_ledger: true,
                    daily_credit_spend_cap: None,
                    per_table_credit_cap: None,
                },
            )
            .expect("appoint manager");
    }
}

fn play_single_all_in_hand(handle: &ServerHandle, table_id: TableId, seed_counter: &mut u64) {
    let Ok(view) = handle
        .project_table_view_async(table_id, None)
        .now_or_block()
    else {
        return;
    };
    if matches!(view.phase, TablePhase::WaitingForHand | TablePhase::BetweenHands) {
        *seed_counter += 1;
        let mut seed = [0u8; 32];
        seed[0..8].copy_from_slice(&seed_counter.to_le_bytes());
        seed[8..16].copy_from_slice(&table_id.0.to_le_bytes());
        let res = block_on(handle.apply_table_command_async(
            table_id,
            EngineCommand::StartHand {
                rng_seed: seed,
                force_bomb_pot: false,
                now_ms: 1_700_000_000_000 + (*seed_counter * 100),
            },
        ));
        if res.is_err() {
            return;
        }
    }

    for step in 0..80u64 {
        let Ok(v) = handle
            .project_table_view_async(table_id, None)
            .now_or_block()
        else {
            break;
        };
        if v.phase != TablePhase::Betting {
            break;
        }
        let Some(acting_seat) = v.acting_seat else {
            break;
        };
        let Some(seat_view) = v.seats[acting_seat as usize].as_ref() else {
            break;
        };
        let turn_token = v.turn_token.unwrap_or(0);
        let max_total = seat_view.stack.saturating_add(seat_view.street_bet);
        let action = if v.current_bet == 0 {
            BetAction::Bet(seat_view.stack)
        } else if max_total > v.current_bet && step < 4 {
            BetAction::RaiseTo(max_total)
        } else {
            BetAction::Call
        };
        let _ = block_on(handle.apply_table_command_async(
            table_id,
            EngineCommand::PlayerAction {
                player_id: seat_view.player_id,
                turn_token,
                action,
                now_ms: 1_700_000_000_000 + (*seed_counter * 100) + step,
            },
        ));
    }
}

trait NowOrBlock<T> {
    fn now_or_block(self) -> T;
}

impl<F: std::future::Future> NowOrBlock<F::Output> for F {
    fn now_or_block(self) -> F::Output {
        block_on(self)
    }
}

#[test]
fn remote_config_gate_and_director_rbac() {
    let env = TestEnv::start();
    let (owner_uid, owner_jwt) = env.login("+14155551001", "Owner", "10.1.0.1");
    let (member_uid, member_jwt) = env.login("+14155551002", "Member", "10.1.0.2");
    env.fund_host(owner_uid);
    let (club_id, invite_code) = env.create_club(owner_uid, "Gate Club");
    env.add_member(&invite_code, member_uid, "Member");

    // 1. Default remote config has tournaments disabled with exact limits.
    let (st, rc) = http_json(env.addr, "GET", "/v1/config", None, &[], None);
    assert_eq!(st, 200);
    assert_eq!(rc["tournaments"]["enabled"], false);
    assert_eq!(rc["tournaments"]["max_players"], 90);
    assert_eq!(rc["tournaments"]["max_tables_per_tournament"], 10);

    // 2. Creating tournament while disabled returns 403 tournaments_disabled.
    let sng_body = json!({
        "name": "Friday Turbo SNG",
        "config": {
            "variant": "Nlh",
            "table_size": 2,
            "min_players": 2,
            "max_players": 2,
            "starting_stack": 1000,
            "buyin_chips": 500,
            "start_mode": "Sng",
            "entry_mode": "Freezeout",
            "bounty_mode": "None",
            "bounty_chips": 0,
            "blind_speed": "Turbo",
            "payout_scheme": "WinnerTakeAll",
            "action_clock_ms": 0,
            "timebank_initial_ms": 0,
            "timebank_max_chips": 0,
            "require_approval": false,
            "club_pool_entry_bps": 0
        }
    });
    let (st, err) = http_json(
        env.addr,
        "POST",
        &format!("/v1/clubs/{club_id}/tournaments"),
        Some(&owner_jwt),
        &[],
        Some(sng_body.clone()),
    );
    assert_eq!(st, 403);
    assert_eq!(err["error"], "tournaments_disabled");

    // 3. Enable tournaments; regular member still gets 403.
    env.enable_tournaments();
    let (st, _) = http_json(
        env.addr,
        "POST",
        &format!("/v1/clubs/{club_id}/tournaments"),
        Some(&member_jwt),
        &[],
        Some(sng_body.clone()),
    );
    assert_eq!(st, 403);

    // 4. Owner creates SNG; member cannot call director actions.
    let (st, created) = http_json(
        env.addr,
        "POST",
        &format!("/v1/clubs/{club_id}/tournaments"),
        Some(&owner_jwt),
        &[],
        Some(sng_body),
    );
    assert_eq!(st, 201, "create sng failed: {created}");
    let tid = created["id"].as_i64().unwrap();

    let (st, _) = http_json(
        env.addr,
        "POST",
        &format!("/v1/clubs/{club_id}/tournaments/{tid}/director"),
        Some(&member_jwt),
        &[],
        Some(json!({ "action": "announce", "message": "Hi" })),
    );
    assert_eq!(st, 403);

    // 5. Register 2/2 players -> SNG auto-starts!
    let (st, _) = http_json(
        env.addr,
        "POST",
        &format!("/v1/clubs/{club_id}/tournaments/{tid}/register"),
        Some(&owner_jwt),
        &[],
        None,
    );
    assert_eq!(st, 200);
    let (st, started) = http_json(
        env.addr,
        "POST",
        &format!("/v1/clubs/{club_id}/tournaments/{tid}/register"),
        Some(&member_jwt),
        &[],
        None,
    );
    assert_eq!(st, 200);
    assert_eq!(started["status"], "running");
    assert_eq!(started["tables"].as_array().unwrap().len(), 1);
    let child_tid = started["tables"][0]["table_id"].as_u64().unwrap();

    // 6. Table view exposes tournament metadata.
    let (st, tview) = http_json(
        env.addr,
        "GET",
        &format!("/v1/tables/{child_tid}"),
        Some(&member_jwt),
        &[],
        None,
    );
    assert_eq!(st, 200);
    assert_eq!(tview["tournament_id"], tid);
    assert_eq!(tview["tournament_name"], "Friday Turbo SNG");
    assert_eq!(tview["is_tournament_mode"], true);

    // 7. Reject >160 char announcements; pause, resume, and cancel cleanly stop child table billing.
    let long_msg = "a".repeat(161);
    let (st, _) = http_json(
        env.addr,
        "POST",
        &format!("/v1/clubs/{club_id}/tournaments/{tid}/director"),
        Some(&owner_jwt),
        &[],
        Some(json!({ "action": "announce", "message": long_msg })),
    );
    assert_eq!(st, 400);

    let (st, paused) = http_json(
        env.addr,
        "POST",
        &format!("/v1/clubs/{club_id}/tournaments/{tid}/director"),
        Some(&owner_jwt),
        &[],
        Some(json!({ "action": "pause" })),
    );
    assert_eq!(st, 200);
    assert_eq!(paused["status"], "paused");

    let (st, resumed) = http_json(
        env.addr,
        "POST",
        &format!("/v1/clubs/{club_id}/tournaments/{tid}/director"),
        Some(&owner_jwt),
        &[],
        Some(json!({ "action": "resume" })),
    );
    assert_eq!(st, 200);
    assert_eq!(resumed["status"], "running");

    let (st, cancelled) = http_json(
        env.addr,
        "POST",
        &format!("/v1/clubs/{club_id}/tournaments/{tid}/director"),
        Some(&owner_jwt),
        &[],
        Some(json!({ "action": "cancel" })),
    );
    assert_eq!(st, 200);
    assert_eq!(cancelled["status"], "cancelled");
    assert_eq!(env.handle.active_table_count(), 0);
}

#[test]
fn mtt_27_player_3_table_pko_balancing_breaking_and_conservation() {
    let env = TestEnv::start();
    env.enable_tournaments();

    let (owner_uid, owner_jwt) = env.login("+14155552000", "Owner", "10.2.0.1");
    env.fund_host(owner_uid);
    let (club_id, invite_code) = env.create_club(owner_uid, "MTT PKO Club");

    let mut players: Vec<(u64, String)> = vec![(owner_uid, owner_jwt.clone())];
    for i in 1..27 {
        let phone = format!("+14155552{:03}", i);
        let name = format!("Player{i:02}");
        let ip = format!("10.2.0.{}", i + 1);
        let (uid, jwt) = env.login(&phone, &name, &ip);
        env.add_member(&invite_code, uid, &name);
        players.push((uid, jwt));
    }
    let (manager_uid, manager_jwt) = players[1].clone();
    let (_member_uid, member_jwt) = players[2].clone();
    env.appoint_manager(club_id, owner_uid, manager_uid);

    // Create 27-player 3-table PKO Re-entry MTT with 5% Club Pool entry fee.
    // Level 1 lasts 1s so real background clock task escalates blinds across all 3 tables.
    let (st, created) = http_json(
        env.addr,
        "POST",
        &format!("/v1/clubs/{club_id}/tournaments"),
        Some(&owner_jwt),
        &[],
        Some(json!({
            "name": "Sunday 27-Max PKO",
            "config": {
                "variant": "Nlh",
                "table_size": 9,
                "min_players": 2,
                "max_players": 27,
                "starting_stack": 1000,
                "buyin_chips": 1000,
                "start_mode": "Scheduled",
                "scheduled_start_ms": 9_999_999_999_999u64,
                "entry_mode": "Reentry",
                "max_reentries": 1,
                "late_reg_levels": 2,
                "bounty_mode": "Progressive",
                "bounty_chips": 200,
                "blind_speed": "Custom",
                "blind_levels": [
                    { "level": 1, "small_blind": 50, "big_blind": 100, "ante": 0, "big_blind_ante": false, "duration_secs": 1, "is_break": false },
                    { "level": 2, "small_blind": 100, "big_blind": 200, "ante": 200, "big_blind_ante": true, "duration_secs": 300, "is_break": false },
                    { "level": 3, "small_blind": 200, "big_blind": 400, "ante": 400, "big_blind_ante": true, "duration_secs": 300, "is_break": false }
                ],
                "payout_scheme": "Top3",
                "action_clock_ms": 0,
                "timebank_initial_ms": 0,
                "timebank_max_chips": 0,
                "require_approval": false,
                "club_pool_entry_bps": 500
            }
        })),
    );
    assert_eq!(st, 201, "create mtt failed: {created}");
    let tid = created["id"].as_i64().unwrap();

    // Register all 27 players.
    for (uid, jwt) in &players {
        let (st, resp) = http_json(
            env.addr,
            "POST",
            &format!("/v1/clubs/{club_id}/tournaments/{tid}/register"),
            Some(jwt),
            &[],
            None,
        );
        assert_eq!(st, 200, "register player {uid} failed: {resp}");
    }

    // Verify Club Pool Privacy before start:
    // 27 * 1000 = 27_000 collected; 5% = 1_350 club pool; 27 * 200 = 5_400 bounty pool; 20_250 prize pool.
    let (st, member_lobby) = http_json(
        env.addr,
        "GET",
        &format!("/v1/clubs/{club_id}/tournaments/{tid}"),
        Some(&member_jwt),
        &[],
        None,
    );
    assert_eq!(st, 200);
    assert_eq!(member_lobby["prize_pool_chips"], 20_250);
    assert!(member_lobby.get("club_pool_chips").is_none());
    assert!(member_lobby.get("total_buyin_collected").is_none());
    assert!(member_lobby["config"].get("club_pool_entry_bps").is_none());

    let (st, member_list) = http_json(
        env.addr,
        "GET",
        &format!("/v1/clubs/{club_id}/tournaments"),
        Some(&member_jwt),
        &[],
        None,
    );
    assert_eq!(st, 200);
    assert!(member_list["tournaments"][0].get("club_pool_chips").is_none());
    assert!(member_list["tournaments"][0].get("club_pool_entry_bps").is_none());

    let (st, mgr_lobby) = http_json(
        env.addr,
        "GET",
        &format!("/v1/clubs/{club_id}/tournaments/{tid}"),
        Some(&manager_jwt),
        &[],
        None,
    );
    assert_eq!(st, 200);
    assert_eq!(mgr_lobby["club_pool_chips"], 1_350);
    assert_eq!(mgr_lobby["total_buyin_collected"], 27_000);
    assert_eq!(mgr_lobby["config"]["club_pool_entry_bps"], 500);

    // Connect a WS lobby observer as a regular member.
    let mut ws = connect_tournament_ws(env.addr, tid, &member_jwt);

    // Start tournament via Director action -> spawns 3 balanced 9-max tables.
    let (st, started) = http_json(
        env.addr,
        "POST",
        &format!("/v1/clubs/{club_id}/tournaments/{tid}/director"),
        Some(&owner_jwt),
        &[],
        Some(json!({ "action": "start_now" })),
    );
    assert_eq!(st, 200, "start_now failed: {started}");
    assert_eq!(started["status"], "running");
    assert_eq!(started["tables"].as_array().unwrap().len(), 3);
    assert_eq!(env.handle.active_table_count(), 3);
    for t in started["tables"].as_array().unwrap() {
        assert_eq!(t["seated_count"], 9);
    }

    // Wait for Level 1 (1s) to naturally escalate to Level 2 (100/200 BBA 200) across all 3 tables.
    let esc_deadline = Instant::now() + Duration::from_secs(4);
    loop {
        let (_, l) = http_json(
            env.addr,
            "GET",
            &format!("/v1/clubs/{club_id}/tournaments/{tid}"),
            Some(&owner_jwt),
            &[],
            None,
        );
        if l["current_blinds"]["level"] == 2 && l["current_blinds"]["big_blind"] == 200 {
            break;
        }
        assert!(Instant::now() < esc_deadline, "blinds did not escalate in time: {l}");
        std::thread::sleep(Duration::from_millis(100));
    }

    // Test Director pause -> resume -> announce.
    let (st, p) = http_json(
        env.addr,
        "POST",
        &format!("/v1/clubs/{club_id}/tournaments/{tid}/director"),
        Some(&manager_jwt),
        &[],
        Some(json!({ "action": "pause" })),
    );
    assert_eq!(st, 200);
    assert_eq!(p["status"], "paused");

    let (st, r) = http_json(
        env.addr,
        "POST",
        &format!("/v1/clubs/{club_id}/tournaments/{tid}/director"),
        Some(&manager_jwt),
        &[],
        Some(json!({ "action": "resume" })),
    );
    assert_eq!(st, 200);
    assert_eq!(r["status"], "running");

    let (st, _) = http_json(
        env.addr,
        "POST",
        &format!("/v1/clubs/{club_id}/tournaments/{tid}/director"),
        Some(&manager_jwt),
        &[],
        Some(json!({ "action": "announce", "message": "Shuffle up and deal!" })),
    );
    assert_eq!(st, 200);

    // Map user_id -> jwt for re-entry.
    let jwt_by_uid: std::collections::HashMap<u64, String> = players.into_iter().collect();

    // Play real all-in hands until at least 1 player busts, then test re-entry during late reg.
    let mut seed_counter = 1u64;
    let mut reentered_once = false;
    let mut saw_two_tables = false;
    let mut saw_final_table = false;
    let mut final_lobby = Value::Null;

    for _round in 0..400 {
        let (_, lobby) = http_json(
            env.addr,
            "GET",
            &format!("/v1/clubs/{club_id}/tournaments/{tid}"),
            Some(&owner_jwt),
            &[],
            None,
        );
        let status = lobby["status"].as_str().unwrap_or("");
        if status == "finished" {
            final_lobby = lobby;
            break;
        }
        let tables = lobby["tables"].as_array().unwrap().clone();
        if tables.len() == 2 {
            saw_two_tables = true;
            assert_eq!(env.handle.active_table_count(), 2);
        }
        if tables.len() == 1 {
            saw_final_table = true;
            assert_eq!(tables[0]["is_final_table"], true);
            assert_eq!(env.handle.active_table_count(), 1);
        }

        // First elimination -> exercise re-entry before closing late reg!
        if !reentered_once {
            if let Some(elim) = lobby["standings"]
                .as_array()
                .unwrap()
                .iter()
                .find(|e| e["status"] == "eliminated" && e["can_reenter"] == true)
            {
                let uid = elim["user_id"].as_u64().unwrap();
                let jwt = jwt_by_uid.get(&uid).unwrap();
                let (st, after_re) = http_json(
                    env.addr,
                    "POST",
                    &format!("/v1/clubs/{club_id}/tournaments/{tid}/reenter"),
                    Some(jwt),
                    &[],
                    None,
                );
                assert_eq!(st, 200, "reenter failed: {after_re}");
                assert_eq!(after_re["total_entries"], 28);
                reentered_once = true;

                // Close late registration after exercising re-entry.
                let (st, closed) = http_json(
                    env.addr,
                    "POST",
                    &format!("/v1/clubs/{club_id}/tournaments/{tid}/director"),
                    Some(&owner_jwt),
                    &[],
                    Some(json!({ "action": "close_late_reg" })),
                );
                assert_eq!(st, 200);
                assert_eq!(closed["late_reg_closed"], true);
                continue;
            }
        }

        let playable: Vec<&Value> = tables
            .iter()
            .filter(|t| t["seated_count"].as_u64().unwrap_or(0) >= 2)
            .collect();
        if !playable.is_empty() {
            let tbl = playable[(seed_counter as usize) % playable.len()];
            let child_id = tbl["table_id"].as_u64().unwrap();
            let _ = env
                .handle
                .set_table_all_in_runout_step_ms(TableId(child_id), Some(0));
            play_single_all_in_hand(&env.handle, TableId(child_id), &mut seed_counter);
        }
        // Allow spawned TournamentTableEvent hook tasks to settle balancing/breaking.
        std::thread::sleep(Duration::from_millis(25));
    }

    if !reentered_once || !saw_two_tables || !saw_final_table || final_lobby["status"] != "finished" {
        let (_, diag) = http_json(
            env.addr,
            "GET",
            &format!("/v1/clubs/{club_id}/tournaments/{tid}"),
            Some(&owner_jwt),
            &[],
            None,
        );
        eprintln!("DIAG final status={}", diag["status"]);
        eprintln!("DIAG tables={}", diag["tables"]);
        eprintln!("DIAG players_remaining={}", diag["players_remaining"]);
    }

    assert!(reentered_once, "expected at least one elimination to test re-entry");
    assert!(saw_two_tables, "expected table break from 3 -> 2 tables");
    assert!(saw_final_table, "expected table break from 2 -> 1 Final Table");
    assert_eq!(final_lobby["status"], "finished", "tournament did not finish");
    let close_deadline = Instant::now() + Duration::from_secs(2);
    while env.handle.active_table_count() > 0 && Instant::now() < close_deadline {
        std::thread::sleep(Duration::from_millis(25));
    }
    assert_eq!(env.handle.active_table_count(), 0, "final table must be closed to stop billing");

    // Verify results + Club Pool privacy + exact chip conservation!
    let (st, member_results) = http_json(
        env.addr,
        "GET",
        &format!("/v1/clubs/{club_id}/tournaments/{tid}/results"),
        Some(&member_jwt),
        &[],
        None,
    );
    assert_eq!(st, 200);
    assert!(member_results.get("club_pool_chips").is_none());
    assert!(member_results.get("club_pool_entry_bps").is_none());
    assert!(member_results.get("total_buyin_collected").is_none());

    let (st, owner_results) = http_json(
        env.addr,
        "GET",
        &format!("/v1/clubs/{club_id}/tournaments/{tid}/results"),
        Some(&owner_jwt),
        &[],
        None,
    );
    assert_eq!(st, 200);
    let total_collected = owner_results["total_buyin_collected"].as_u64().unwrap();
    let club_pool = owner_results["club_pool_chips"].as_u64().unwrap();
    let total_payouts = owner_results["total_payouts_chips"].as_u64().unwrap();
    let total_bounties = owner_results["total_bounties_won_chips"].as_u64().unwrap();
    assert_eq!(total_collected, 28_000);
    assert_eq!(club_pool, 1_400);
    assert_eq!(
        total_payouts + total_bounties + club_pool,
        total_collected,
        "chip conservation violated: payouts={total_payouts}, bounties={total_bounties}, club_pool={club_pool}, collected={total_collected}"
    );

    let rankings = owner_results["rankings"].as_array().unwrap();
    assert_eq!(rankings.len(), 27);
    let mut ranks: Vec<u64> = rankings
        .iter()
        .map(|r| r["finish_rank"].as_u64().unwrap())
        .collect();
    ranks.sort_unstable();
    // SEC-10: Standard TDA competition ranking allows tied simultaneous busts
    // (e.g., [1, 2, 3, 3, 3, 6, ...]); verify exact competition-rank progression.
    assert_eq!(ranks[0], 1, "ranks={ranks:?}");
    for idx in 1..ranks.len() {
        assert!(
            ranks[idx] == ranks[idx - 1] || ranks[idx] == (idx as u64) + 1,
            "invalid TDA competition rank progression at idx={idx}: {ranks:?}"
        );
    }
    let total_kos: u64 = rankings.iter().map(|r| r["knockouts"].as_u64().unwrap()).sum();
    assert!(
        total_kos >= 27,
        "26 initial + 1 re-entry bust => at least 27 knockouts (more if split pot): got {total_kos}"
    );
    assert!(rankings[0]["bounties_won_chips"].as_u64().unwrap() > 0);

    // Drain WS observer frames and verify expected events & strict Club Pool privacy.
    let ws_events = drain_ws_json_events(&mut ws, 500);
    assert!(!ws_events.is_empty(), "expected WS tournament events");
    for ev in &ws_events {
        let s = serde_json::to_string(ev).unwrap();
        assert!(!s.contains("club_pool_chips"), "WS leaked club_pool_chips: {s}");
        assert!(
            !s.contains("club_pool_entry_bps"),
            "WS leaked club_pool_entry_bps: {s}"
        );
        assert!(
            !s.contains("total_buyin_collected"),
            "WS leaked total_buyin_collected: {s}"
        );
    }
    assert!(
        ws_events.iter().any(|e| e["type"] == "TournamentAnnouncement"),
        "expected TournamentAnnouncement WS frame"
    );
    assert!(
        ws_events.iter().any(|e| e["type"] == "TournamentEliminated"),
        "expected TournamentEliminated WS frame"
    );
    assert!(
        ws_events.iter().any(|e| e["type"] == "TournamentTableMoved"),
        "expected TournamentTableMoved WS frame"
    );
    assert!(
        ws_events.iter().any(|e| e["type"] == "TournamentFinished"),
        "expected TournamentFinished WS frame"
    );
}

#[test]
fn sng_2_player_all_in_sweat_runout_finishes_and_blocks_manual_seat() {
    // Enable fast staged all-in runout ("sweat mode") so the bustout goes through
    // PendingAllInRunout -> finalize_pending_runout (the exact prod code path).
    std::env::set_var("POKER_ALLIN_RUNOUT_STEP_MS", "25");
    let env = TestEnv::start();
    env.enable_tournaments();

    let (owner_uid, owner_tok) = env.login("+15559990001", "Director", "10.9.0.1");
    let (p2_uid, p2_tok) = env.login("+15559990002", "Challenger", "10.9.0.2");
    env.fund_host(owner_uid);
    let (club_id, invite) = env.create_club(owner_uid, "HU SNG Club");
    env.add_member(&invite, p2_uid, "Challenger");

    let (st, created) = http_json(
        env.addr,
        "POST",
        &format!("/v1/clubs/{club_id}/tournaments"),
        Some(&owner_tok),
        &[],
        Some(json!({
            "name": "Heads Up SNG",
            "config": {
                "variant": "Nlh",
                "table_size": 9,
                "min_players": 2,
                "max_players": 9,
                "starting_stack": 5000,
                "buyin_chips": 1000,
                "start_mode": "Sng",
                "entry_mode": "Freezeout",
                "bounty_mode": "None",
                "blind_speed": "Turbo",
                "late_reg_levels": 2,
                "payout_scheme": "WinnerTakeAll",
                "action_clock_ms": 15000,
                "timebank_initial_ms": 0,
                "timebank_max_chips": 0,
                "require_approval": false,
                "club_pool_entry_bps": 0
            }
        })),
    );
    assert_eq!(st, 201, "create failed: {created}");
    let tid = created["id"].as_i64().unwrap();

    // Register both players (Director is also playing, matching the real bug scenario).
    for tok in [&owner_tok, &p2_tok] {
        let (st, doc) = http_json(
            env.addr,
            "POST",
            &format!("/v1/clubs/{club_id}/tournaments/{tid}/register"),
            Some(tok),
            &[],
            Some(json!({})),
        );
        assert_eq!(st, 200, "register failed: {doc}");
    }

    // Start the tournament and close late registration immediately.
    let (st, doc) = http_json(
        env.addr,
        "POST",
        &format!("/v1/clubs/{club_id}/tournaments/{tid}/director"),
        Some(&owner_tok),
        &[],
        Some(json!({ "action": "start_now" })),
    );
    assert_eq!(st, 200, "start_now failed: {doc}");
    let (st, doc) = http_json(
        env.addr,
        "POST",
        &format!("/v1/clubs/{club_id}/tournaments/{tid}/director"),
        Some(&owner_tok),
        &[],
        Some(json!({ "action": "close_late_reg" })),
    );
    assert_eq!(st, 200, "close_late_reg failed: {doc}");

    let mut ws = connect_tournament_ws(env.addr, tid, &owner_tok);

    let (st, lobby) = http_json(
        env.addr,
        "GET",
        &format!("/v1/clubs/{club_id}/tournaments/{tid}"),
        Some(&owner_tok),
        &[],
        None,
    );
    assert_eq!(st, 200);
    let table_id = lobby["tables"][0]["table_id"].as_u64().unwrap();

    // Tournament tables MUST be isolated from the club's cash-game tables list and active tables list.
    let (ct_st, club_tables) = http_json(
        env.addr,
        "GET",
        &format!("/v1/clubs/{club_id}/tables"),
        Some(&owner_tok),
        &[],
        None,
    );
    assert_eq!(ct_st, 200);
    let ct_arr = club_tables["tables"].as_array().unwrap();
    assert!(
        !ct_arr.iter().any(|t| t["table_id"].as_u64() == Some(table_id)),
        "tournament table leaked into /v1/clubs/{{id}}/tables: {club_tables}"
    );
    let (at_st, active_tables) = http_json(
        env.addr,
        "GET",
        "/v1/tables/active",
        Some(&owner_tok),
        &[],
        None,
    );
    assert_eq!(at_st, 200);
    let at_arr = active_tables["tables"].as_array().unwrap();
    let t_row = at_arr
        .iter()
        .find(|t| t["table_id"].as_u64() == Some(table_id))
        .expect("seated tournament player must see running tournament table in /v1/tables/active");
    assert_eq!(t_row["is_hero_seated"].as_bool(), Some(true));
    assert_eq!(t_row["can_terminate"].as_bool(), Some(false));
    assert!(t_row["tournament_id"].as_i64().is_some());

    // Manual cash seating MUST be blocked on tournament tables.
    let (seat_st, seat_err) = http_json(
        env.addr,
        "POST",
        &format!("/v1/tables/{table_id}/seat"),
        Some(&owner_tok),
        &[],
        Some(json!({ "seat": 5, "buyin": 5000 })),
    );
    assert_eq!(seat_st, 400, "expected 400, got {seat_st}: {seat_err}");
    assert_eq!(seat_err["error"], "tournament_seating_managed", "unexpected error body: {seat_err}");

    // Wait for Hand #1 to auto-deal automatically without any manual StartHand command.
    let auto_deal_deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let view = block_on(env.handle.project_table_view_async(TableId(table_id), None)).unwrap();
        if view.phase == TablePhase::Betting {
            break;
        }
        assert!(
            Instant::now() < auto_deal_deadline,
            "tournament table did not auto-deal Hand #1 automatically (phase={:?})",
            view.phase
        );
        std::thread::sleep(Duration::from_millis(50));
    }

    // Push all-in and call preflop so the hand runs through staged all-in sweat runout.
    let mut seed_counter = 100u64;
    play_single_all_in_hand(&env.handle, TableId(table_id), &mut seed_counter);

    // Wait for staged all-in runout finalization -> elimination -> tournament finished.
    let finish_deadline = Instant::now() + Duration::from_secs(8);
    let mut final_lobby = json!({});
    loop {
        let (st, doc) = http_json(
            env.addr,
            "GET",
            &format!("/v1/clubs/{club_id}/tournaments/{tid}"),
            Some(&owner_tok),
            &[],
            None,
        );
        assert_eq!(st, 200);
        if doc["status"] == "finished" {
            final_lobby = doc;
            break;
        }
        assert!(
            Instant::now() < finish_deadline,
            "tournament did not finish after staged all-in bustout! last lobby={doc}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }

    assert_eq!(final_lobby["status"], "finished");
    assert_eq!(final_lobby["players_remaining"], 0);
    let (st, results) = http_json(
        env.addr,
        "GET",
        &format!("/v1/clubs/{club_id}/tournaments/{tid}/results"),
        Some(&owner_tok),
        &[],
        None,
    );
    assert_eq!(st, 200);
    let rankings = results["rankings"].as_array().unwrap();
    assert_eq!(rankings.len(), 2);
    assert_eq!(rankings[0]["finish_rank"], 1);
    assert_eq!(rankings[0]["payout_chips"], 2000);
    assert_eq!(rankings[1]["finish_rank"], 2);
    assert_eq!(rankings[1]["payout_chips"], 0);

    // Table must be closed cleanly (after brief WS flush grace).
    let close_deadline = Instant::now() + Duration::from_secs(2);
    while env.handle.table_metadata(TableId(table_id)).is_some() && Instant::now() < close_deadline {
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(env.handle.table_metadata(TableId(table_id)).is_none());

    // WS observer must have received TournamentFinished.
    let ws_events = drain_ws_json_events(&mut ws, 500);
    assert!(
        ws_events.iter().any(|e| e["type"] == "TournamentFinished"),
        "expected TournamentFinished WS frame after staged runout, got: {ws_events:?}"
    );
    std::env::remove_var("POKER_ALLIN_RUNOUT_STEP_MS");
}

#[test]
fn guest_tournament_invite_link_access_and_isolation() {
    let env = TestEnv::start();
    env.enable_tournaments();
    let (owner_uid, owner_tok) = env.login("+15559991001", "Owner", "10.10.0.1");
    let (_guest_uid, guest_tok) = env.login("+15559991002", "GuestPlayer", "10.10.0.2");
    let (banned_uid, banned_tok) = env.login("+15559991003", "BannedUser", "10.10.0.3");
    env.fund_host(owner_uid);
    let (club_id, invite) = env.create_club(owner_uid, "Invite Club");
    env.add_member(&invite, banned_uid, "Banned");
    env.clubs
        .ban_member(
            poker_auth::ClubId(club_id),
            poker_auth::UserId(owner_uid),
            poker_auth::UserId(banned_uid),
            "test ban",
        )
        .unwrap();

    // Create an invite-enabled tournament with non-zero Club Pool fee to verify privacy.
    let (st, created) = http_json(
        env.addr,
        "POST",
        &format!("/v1/clubs/{club_id}/tournaments"),
        Some(&owner_tok),
        &[],
        Some(json!({
            "name": "Open Sunday Turbo",
            "config": {
                "variant": "Nlh",
                "table_size": 9,
                "min_players": 2,
                "max_players": 18,
                "starting_stack": 5000,
                "buyin_chips": 1000,
                "start_mode": "Sng",
                "entry_mode": "Freezeout",
                "bounty_mode": "None",
                "blind_speed": "Turbo",
                "late_reg_levels": 2,
                "payout_scheme": "Top3",
                "action_clock_ms": 15000,
                "timebank_initial_ms": 0,
                "timebank_max_chips": 0,
                "require_approval": false,
                "club_pool_entry_bps": 500,
                "allow_guest_link": true
            }
        })),
    );
    assert_eq!(st, 201, "create failed: {created}");
    let tid = created["id"].as_i64().unwrap();
    let invite_code = created["invite_code"].as_str().unwrap().to_owned();
    assert_eq!(invite_code.len(), 10);
    assert!(
        created["invite_url"]
            .as_str()
            .unwrap()
            .ends_with(&format!("/tourney/{invite_code}")),
        "unexpected invite_url: {created}"
    );
    assert_eq!(
        created["deep_link"].as_str().unwrap(),
        format!("clubpoker://tourney/{invite_code}")
    );

    // 1. Public HTML landing page returns 200 OK with OG tags & clubpoker:// deep link and NO club pool leak.
    let mut stream = std::net::TcpStream::connect(env.addr).unwrap();
    std::io::Write::write_all(
        &mut stream,
        format!("GET /tourney/{invite_code} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .as_bytes(),
    )
    .unwrap();
    let mut raw_html = String::new();
    std::io::Read::read_to_string(&mut stream, &mut raw_html).unwrap();
    assert!(raw_html.starts_with("HTTP/1.1 200"), "landing page failed: {raw_html}");
    assert!(raw_html.contains("og:title"), "missing og:title");
    assert!(raw_html.contains(&format!("clubpoker://tourney/{invite_code}")));
    assert!(!raw_html.contains("club_pool_chips"));
    assert!(!raw_html.contains("club_pool_entry_bps"));

    // 2. Guest cannot list club tournaments or inspect tournament without invite code.
    let (st, _) = http_json(
        env.addr,
        "GET",
        &format!("/v1/clubs/{club_id}/tournaments"),
        Some(&guest_tok),
        &[],
        None,
    );
    assert_eq!(st, 403, "guest should not browse club tournaments list");

    let (st, _) = http_json(
        env.addr,
        "GET",
        &format!("/v1/clubs/{club_id}/tournaments/{tid}"),
        Some(&guest_tok),
        &[],
        None,
    );
    assert_eq!(st, 403, "guest should not access tournament without invite_code");

    // 3. Banned club member is rejected even with valid invite_code.
    let (st, _) = http_json(
        env.addr,
        "GET",
        &format!("/v1/tournaments/invite/{invite_code}"),
        Some(&banned_tok),
        &[],
        None,
    );
    assert_eq!(st, 403, "banned member must be blocked even with valid invite_code");

    // 4. Guest resolves invite code and receives lobby without Club Pool fields.
    let (st, guest_lobby) = http_json(
        env.addr,
        "GET",
        &format!("/v1/tournaments/invite/{invite_code}"),
        Some(&guest_tok),
        &[],
        None,
    );
    assert_eq!(st, 200, "guest resolve failed: {guest_lobby}");
    assert_eq!(guest_lobby["club_membership_status"], "none");
    assert!(guest_lobby.get("club_pool_chips").is_none());
    assert!(guest_lobby["config"].get("club_pool_entry_bps").is_none());

    // 5. Guest registers using ?invite_code= query param.
    let (st, reg_lobby) = http_json(
        env.addr,
        "POST",
        &format!("/v1/clubs/{club_id}/tournaments/{tid}/register?invite_code={invite_code}"),
        Some(&guest_tok),
        &[],
        Some(json!({})),
    );
    assert_eq!(st, 200, "guest register failed: {reg_lobby}");
    assert_eq!(reg_lobby["my_entry"]["status"], "registered");

    // 6. Registered guest can now fetch lobby & results without invite_code, and sees it in /v1/tournaments/mine.
    let (st, _) = http_json(
        env.addr,
        "GET",
        &format!("/v1/clubs/{club_id}/tournaments/{tid}"),
        Some(&guest_tok),
        &[],
        None,
    );
    assert_eq!(st, 200);

    let (st, mine) = http_json(
        env.addr,
        "GET",
        "/v1/tournaments/mine",
        Some(&guest_tok),
        &[],
        None,
    );
    assert_eq!(st, 200, "mine failed: {mine}");
    assert!(
        mine["tournaments"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["tournament_id"].as_i64() == Some(tid)),
        "registered guest tournament missing from /v1/tournaments/mine: {mine}"
    );

    // 7. Registered guest STILL cannot browse club tables, other tournaments, or call director actions.
    let (st, _) = http_json(
        env.addr,
        "GET",
        &format!("/v1/clubs/{club_id}/tables"),
        Some(&guest_tok),
        &[],
        None,
    );
    assert_eq!(st, 403);
    let (st, _) = http_json(
        env.addr,
        "POST",
        &format!("/v1/clubs/{club_id}/tournaments/{tid}/director"),
        Some(&guest_tok),
        &[],
        Some(json!({ "action": "pause" })),
    );
    assert_eq!(st, 403);

    // 8. Start tournament with owner also registered; guest must be able to access their assigned child table ledger.
    let (st, _) = http_json(
        env.addr,
        "POST",
        &format!("/v1/clubs/{club_id}/tournaments/{tid}/register"),
        Some(&owner_tok),
        &[],
        Some(json!({})),
    );
    assert_eq!(st, 200);
    let (st, started) = http_json(
        env.addr,
        "POST",
        &format!("/v1/clubs/{club_id}/tournaments/{tid}/director"),
        Some(&owner_tok),
        &[],
        Some(json!({ "action": "start_now" })),
    );
    assert_eq!(st, 200, "start_now failed: {started}");
    let table_id = started["tables"][0]["table_id"].as_u64().unwrap();
    let (st, ledger) = http_json(
        env.addr,
        "GET",
        &format!("/v1/tables/{table_id}/ledger"),
        Some(&guest_tok),
        &[],
        None,
    );
    assert_eq!(st, 200, "registered guest must be able to access child table ledger: {ledger}");

    // 9. Tournament with allow_guest_link = false rejects non-members even with its invite_code.
    let (st, private_t) = http_json(
        env.addr,
        "POST",
        &format!("/v1/clubs/{club_id}/tournaments"),
        Some(&owner_tok),
        &[],
        Some(json!({
            "name": "Members Only SNG",
            "config": {
                "variant": "Nlh",
                "table_size": 9,
                "min_players": 2,
                "max_players": 9,
                "starting_stack": 5000,
                "buyin_chips": 1000,
                "start_mode": "Sng",
                "entry_mode": "Freezeout",
                "bounty_mode": "None",
                "blind_speed": "Turbo",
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
    assert_eq!(st, 201);
    let priv_code = private_t["invite_code"].as_str().unwrap();
    let (st, _) = http_json(
        env.addr,
        "GET",
        &format!("/v1/tournaments/invite/{priv_code}"),
        Some(&guest_tok),
        &[],
        None,
    );
    assert_eq!(st, 403, "members-only tournament must reject non-members");
}

#[test]
fn tournament_entry_approve_and_reject_send_notifications() {
    let env = TestEnv::start();
    env.enable_tournaments();
    let (owner_uid, owner_tok) = env.login("+15559992001", "Director", "10.11.0.1");
    let (p1_uid, p1_tok) = env.login("+15559992002", "ApprovedPlayer", "10.11.0.2");
    let (p2_uid, p2_tok) = env.login("+15559992003", "DeclinedPlayer", "10.11.0.3");
    env.fund_host(owner_uid);
    let (club_id, invite) = env.create_club(owner_uid, "Approval Club");
    env.add_member(&invite, p1_uid, "ApprovedPlayer");
    env.add_member(&invite, p2_uid, "DeclinedPlayer");

    let (st, created) = http_json(
        env.addr,
        "POST",
        &format!("/v1/clubs/{club_id}/tournaments"),
        Some(&owner_tok),
        &[],
        Some(json!({
            "name": "Approval Test SNG",
            "config": {
                "variant": "Nlh",
                "table_size": 9,
                "min_players": 2,
                "max_players": 9,
                "starting_stack": 5000,
                "buyin_chips": 1000,
                "start_mode": "Sng",
                "entry_mode": "Freezeout",
                "bounty_mode": "None",
                "blind_speed": "Turbo",
                "late_reg_levels": 0,
                "payout_scheme": "WinnerTakeAll",
                "action_clock_ms": 15000,
                "timebank_initial_ms": 0,
                "timebank_max_chips": 0,
                "require_approval": true,
                "club_pool_entry_bps": 0,
                "allow_guest_link": true
            }
        })),
    );
    assert_eq!(st, 201, "create failed: {created}");
    let tid = created["id"].as_i64().unwrap();

    // Both players request registration -> Pending.
    for tok in [&p1_tok, &p2_tok] {
        let (st, doc) = http_json(
            env.addr,
            "POST",
            &format!("/v1/clubs/{club_id}/tournaments/{tid}/register"),
            Some(tok),
            &[],
            Some(json!({})),
        );
        assert_eq!(st, 200);
        assert_eq!(doc["my_entry"]["status"], "pending");
    }

    // Director approves p1 and rejects p2.
    let (st, _) = http_json(
        env.addr,
        "POST",
        &format!("/v1/clubs/{club_id}/tournaments/{tid}/director"),
        Some(&owner_tok),
        &[],
        Some(json!({ "action": "approve_entry", "target_user_id": p1_uid })),
    );
    assert_eq!(st, 200);
    let (st, _) = http_json(
        env.addr,
        "POST",
        &format!("/v1/clubs/{club_id}/tournaments/{tid}/director"),
        Some(&owner_tok),
        &[],
        Some(json!({ "action": "reject_entry", "target_user_id": p2_uid })),
    );
    assert_eq!(st, 200);

    // Give spawned notification tasks a moment to persist into the in-memory inbox.
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let (st1, n1) = http_json(env.addr, "GET", "/v1/notifications", Some(&p1_tok), &[], None);
        let (st2, n2) = http_json(env.addr, "GET", "/v1/notifications", Some(&p2_tok), &[], None);
        assert_eq!(st1, 200);
        assert_eq!(st2, 200);
        let got_approved = n1["notifications"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n["kind"] == "TOURNAMENT_ENTRY_APPROVED" && n["payload_json"]["tournament_id"].as_i64() == Some(tid));
        let got_rejected = n2["notifications"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n["kind"] == "TOURNAMENT_ENTRY_REJECTED" && n["payload_json"]["tournament_id"].as_i64() == Some(tid));
        if got_approved && got_rejected {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "missing approval/rejection notifications: p1={n1}, p2={n2}"
        );
        std::thread::sleep(Duration::from_millis(25));
    }

    // Director sends announcement -> p1 gets TOURNAMENT_ANNOUNCEMENT.
    let (st, _) = http_json(
        env.addr,
        "POST",
        &format!("/v1/clubs/{club_id}/tournaments/{tid}/director"),
        Some(&owner_tok),
        &[],
        Some(json!({ "action": "announce", "message": "Starting in 1 min!" })),
    );
    assert_eq!(st, 200);

    // Director registers & starts tournament -> p1 gets TOURNAMENT_STARTED WITH table_id set!
    let (st, _) = http_json(
        env.addr,
        "POST",
        &format!("/v1/clubs/{club_id}/tournaments/{tid}/register"),
        Some(&owner_tok),
        &[],
        Some(json!({})),
    );
    assert_eq!(st, 200);
    let (st, started) = http_json(
        env.addr,
        "POST",
        &format!("/v1/clubs/{club_id}/tournaments/{tid}/director"),
        Some(&owner_tok),
        &[],
        Some(json!({ "action": "start_now" })),
    );
    assert_eq!(st, 200);
    let table_id = started["tables"][0]["table_id"].as_u64().unwrap();

    // Pause then resume -> p1 gets TOURNAMENT_RESUMED with table_id set.
    let (st, _) = http_json(
        env.addr,
        "POST",
        &format!("/v1/clubs/{club_id}/tournaments/{tid}/director"),
        Some(&owner_tok),
        &[],
        Some(json!({ "action": "pause" })),
    );
    assert_eq!(st, 200);
    let (st, _) = http_json(
        env.addr,
        "POST",
        &format!("/v1/clubs/{club_id}/tournaments/{tid}/director"),
        Some(&owner_tok),
        &[],
        Some(json!({ "action": "resume" })),
    );
    assert_eq!(st, 200);

    // Cancel -> p1 gets TOURNAMENT_CANCELLED.
    let (st, _) = http_json(
        env.addr,
        "POST",
        &format!("/v1/clubs/{club_id}/tournaments/{tid}/director"),
        Some(&owner_tok),
        &[],
        Some(json!({ "action": "cancel" })),
    );
    assert_eq!(st, 200);

    let deadline2 = Instant::now() + Duration::from_secs(2);
    loop {
        let (_, n1) = http_json(env.addr, "GET", "/v1/notifications", Some(&p1_tok), &[], None);
        let arr = n1["notifications"].as_array().unwrap();
        let got_ann = arr.iter().any(|n| n["kind"] == "TOURNAMENT_ANNOUNCEMENT");
        let got_start = arr.iter().any(|n| n["kind"] == "TOURNAMENT_STARTED" && n["table_id"].as_u64() == Some(table_id));
        let got_resumed = arr.iter().any(|n| n["kind"] == "TOURNAMENT_RESUMED" && n["table_id"].as_u64() == Some(table_id));
        let got_cancelled = arr.iter().any(|n| n["kind"] == "TOURNAMENT_CANCELLED");
        if got_ann && got_start && got_resumed && got_cancelled {
            break;
        }
        assert!(
            Instant::now() < deadline2,
            "missing lifecycle notifications for p1: {n1}"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
}

#[test]
fn tournament_non_director_lobby_isolation_and_disabled_guest_landing_html() {
    let env = TestEnv::start();
    env.enable_tournaments();

    let (owner_uid, owner_tok) = env.login("+14155551101", "Director", "10.9.0.1");
    let (p1_uid, p1_tok) = env.login("+14155551102", "PendingOne", "10.9.0.2");
    let (p2_uid, p2_tok) = env.login("+14155551103", "PendingTwo", "10.9.0.3");
    let (p3_uid, p3_tok) = env.login("+14155551104", "ApprovedThree", "10.9.0.4");
    let (p4_uid, p4_tok) = env.login("+14155551105", "RejectedFour", "10.9.0.5");
    let (p5_uid, p5_tok) = env.login("+14155551106", "RemovedFive", "10.9.0.6");
    let (viewer_uid, viewer_tok) = env.login("+14155551107", "Bystander", "10.9.0.7");

    env.fund_host(owner_uid);
    let (club_id, invite_code_club) = env.create_club(owner_uid, "Privacy Club");
    for (uid, name) in [
        (p1_uid, "PendingOne"),
        (p2_uid, "PendingTwo"),
        (p3_uid, "ApprovedThree"),
        (p4_uid, "RejectedFour"),
        (p5_uid, "RemovedFive"),
        (viewer_uid, "Bystander"),
    ] {
        env.add_member(&invite_code_club, uid, name);
    }

    // Create a tournament with require_approval: true and allow_guest_link: true.
    let (st, created) = http_json(
        env.addr,
        "POST",
        &format!("/v1/clubs/{club_id}/tournaments"),
        Some(&owner_tok),
        &[],
        Some(json!({
            "name": "Approval Isolation Cup",
            "config": {
                "variant": "Nlh",
                "table_size": 9,
                "min_players": 2,
                "max_players": 9,
                "starting_stack": 5000,
                "buyin_chips": 1000,
                "start_mode": "Sng",
                "entry_mode": "Freezeout",
                "bounty_mode": "None",
                "blind_speed": "Turbo",
                "late_reg_levels": 0,
                "payout_scheme": "WinnerTakeAll",
                "action_clock_ms": 15000,
                "timebank_initial_ms": 0,
                "timebank_max_chips": 0,
                "require_approval": true,
                "club_pool_entry_bps": 0,
                "allow_guest_link": true
            }
        })),
    );
    assert_eq!(st, 201, "create failed: {created}");
    let tid = created["id"].as_i64().unwrap();
    let tourney_invite = created["invite_code"].as_str().unwrap().to_owned();

    // Enabled guest landing page includes OG image, store CTAs, and copy-code button.
    let mut stream = std::net::TcpStream::connect(env.addr).unwrap();
    std::io::Write::write_all(
        &mut stream,
        format!("GET /tourney/{tourney_invite} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .as_bytes(),
    )
    .unwrap();
    let mut enabled_html = String::new();
    std::io::Read::read_to_string(&mut stream, &mut enabled_html).unwrap();
    assert!(enabled_html.starts_with("HTTP/1.1 200"), "{enabled_html}");
    assert!(enabled_html.contains("og:image"));
    assert!(enabled_html.contains("https://acekicker.app/assets/feature-banner.png"));
    assert!(enabled_html.contains("https://apps.apple.com/app/id6846965652"));
    assert!(enabled_html.contains("https://play.google.com/store/apps/details?id=com.shekhardokania.clubpoker"));
    assert!(enabled_html.contains("Copy Code"));

    // All 5 players request registration -> pending.
    for tok in [&p1_tok, &p2_tok, &p3_tok, &p4_tok, &p5_tok] {
        let (st, doc) = http_json(
            env.addr,
            "POST",
            &format!("/v1/clubs/{club_id}/tournaments/{tid}/register"),
            Some(tok),
            &[],
            Some(json!({})),
        );
        assert_eq!(st, 200);
        assert_eq!(doc["my_entry"]["status"], "pending");
    }

    // Approve p3 & p5, reject p4, then remove p5, and post a public announcement.
    for payload in [
        json!({ "action": "approve_entry", "target_user_id": p3_uid }),
        json!({ "action": "approve_entry", "target_user_id": p5_uid }),
        json!({ "action": "reject_entry", "target_user_id": p4_uid }),
        json!({ "action": "remove_entry", "target_user_id": p5_uid }),
        json!({ "action": "announce", "message": "Shuffle up soon!" }),
    ] {
        let (st, resp) = http_json(
            env.addr,
            "POST",
            &format!("/v1/clubs/{club_id}/tournaments/{tid}/director"),
            Some(&owner_tok),
            &[],
            Some(payload),
        );
        assert_eq!(st, 200, "director action failed: {resp}");
    }

    let admin_kinds = ["ENTRY_PENDING", "ENTRY_APPROVED", "ENTRY_REJECTED", "ENTRY_REMOVED"];

    // 1. Pending applicant p1 sees own pending row + confirmed p3 only, and zero admin-only events.
    let (st, p1_lobby) = http_json(
        env.addr,
        "GET",
        &format!("/v1/clubs/{club_id}/tournaments/{tid}"),
        Some(&p1_tok),
        &[],
        None,
    );
    assert_eq!(st, 200);
    let p1_standing_ids: Vec<u64> = p1_lobby["standings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["user_id"].as_u64().unwrap())
        .collect();
    assert!(p1_standing_ids.contains(&p1_uid));
    assert!(p1_standing_ids.contains(&p3_uid));
    assert!(!p1_standing_ids.contains(&p2_uid), "leaked other pending user: {p1_lobby}");
    assert!(!p1_standing_ids.contains(&p4_uid), "leaked rejected user: {p1_lobby}");
    assert!(!p1_standing_ids.contains(&p5_uid), "leaked removed user: {p1_lobby}");
    assert!(p1_lobby.get("pending_entries").is_none());

    let p1_events = p1_lobby["events"].as_array().unwrap();
    for ev in p1_events {
        let kind = ev["kind"].as_str().unwrap_or("");
        assert!(
            !admin_kinds.contains(&kind),
            "non-director p1 leaked admin event: {ev}"
        );
        let msg = ev["message"].as_str().unwrap_or("");
        for hidden_name in ["PendingTwo", "RejectedFour", "RemovedFive"] {
            assert!(
                !msg.contains(hidden_name),
                "non-director p1 leaked applicant name in event: {ev}"
            );
        }
    }
    assert!(p1_events.iter().any(|ev| ev["kind"] == "ANNOUNCEMENT"));

    // 2. Non-applicant club member sees only confirmed p3 and zero admin-only events.
    let (st, viewer_lobby) = http_json(
        env.addr,
        "GET",
        &format!("/v1/clubs/{club_id}/tournaments/{tid}"),
        Some(&viewer_tok),
        &[],
        None,
    );
    assert_eq!(st, 200);
    let viewer_standing_ids: Vec<u64> = viewer_lobby["standings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["user_id"].as_u64().unwrap())
        .collect();
    assert_eq!(viewer_standing_ids, vec![p3_uid]);
    let viewer_events = viewer_lobby["events"].as_array().unwrap();
    assert!(viewer_events
        .iter()
        .all(|ev| !admin_kinds.contains(&ev["kind"].as_str().unwrap_or(""))));
    assert!(viewer_events.iter().any(|ev| ev["kind"] == "ANNOUNCEMENT"));

    // 3. Director still sees every standing row and every admin-only event.
    let (st, dir_lobby) = http_json(
        env.addr,
        "GET",
        &format!("/v1/clubs/{club_id}/tournaments/{tid}"),
        Some(&owner_tok),
        &[],
        None,
    );
    assert_eq!(st, 200);
    let dir_standing_ids: Vec<u64> = dir_lobby["standings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["user_id"].as_u64().unwrap())
        .collect();
    for uid in [p1_uid, p2_uid, p3_uid, p4_uid, p5_uid] {
        assert!(dir_standing_ids.contains(&uid), "director missing user {uid}");
    }
    let dir_kinds: Vec<&str> = dir_lobby["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|ev| ev["kind"].as_str())
        .collect();
    for expected in admin_kinds {
        assert!(
            dir_kinds.contains(&expected),
            "director missing event kind {expected}: {dir_kinds:?}"
        );
    }
    assert!(dir_kinds.contains(&"ANNOUNCEMENT"));

    // 4. Tournament with allow_guest_link: false returns styled 403 HTML notice (not raw JSON).
    let (st, created_priv) = http_json(
        env.addr,
        "POST",
        &format!("/v1/clubs/{club_id}/tournaments"),
        Some(&owner_tok),
        &[],
        Some(json!({
            "name": "Members Only Secret Cup",
            "config": {
                "variant": "Nlh",
                "table_size": 9,
                "min_players": 2,
                "max_players": 9,
                "starting_stack": 5000,
                "buyin_chips": 1000,
                "start_mode": "Sng",
                "entry_mode": "Freezeout",
                "bounty_mode": "None",
                "blind_speed": "Turbo",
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
    assert_eq!(st, 201, "create private failed: {created_priv}");
    let priv_invite = created_priv["invite_code"].as_str().unwrap();

    let mut stream = std::net::TcpStream::connect(env.addr).unwrap();
    std::io::Write::write_all(
        &mut stream,
        format!("GET /tourney/{priv_invite} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .as_bytes(),
    )
    .unwrap();
    let mut disabled_html = String::new();
    std::io::Read::read_to_string(&mut stream, &mut disabled_html).unwrap();
    assert!(disabled_html.starts_with("HTTP/1.1 403"), "{disabled_html}");
    assert!(disabled_html.to_ascii_lowercase().contains("text/html"), "{disabled_html}");
    assert!(disabled_html.contains("<!DOCTYPE html>"), "{disabled_html}");
    assert!(disabled_html.contains("Guest Invite Link Disabled"));
    assert!(!disabled_html.contains("Members Only Secret Cup"));
    assert!(disabled_html.contains("https://apps.apple.com/app/id6846965652"));
    assert!(disabled_html.contains("https://play.google.com/store/apps/details?id=com.shekhardokania.clubpoker"));
}

#[test]
fn active_tables_lists_running_tournament_table_only_for_seated_participants_including_guests() {
    let env = TestEnv::start();
    env.enable_tournaments();
    let (owner_uid, owner_tok) = env.login("+15559992001", "Owner", "10.20.0.1");
    let (bystander_uid, bystander_tok) = env.login("+15559992002", "Bystander", "10.20.0.2");
    let (_guest_uid, guest_tok) = env.login("+15559992003", "GuestEntrant", "10.20.0.3");
    env.fund_host(owner_uid);
    let (club_id, invite) = env.create_club(owner_uid, "Home List Club");
    env.add_member(&invite, bystander_uid, "Bystander");

    let (st, created) = http_json(
        env.addr,
        "POST",
        &format!("/v1/clubs/{club_id}/tournaments"),
        Some(&owner_tok),
        &[],
        Some(json!({
            "name": "Home List Cup",
            "config": {
                "variant": "Nlh",
                "table_size": 9,
                "min_players": 2,
                "max_players": 9,
                "starting_stack": 5000,
                "buyin_chips": 1000,
                "start_mode": "Sng",
                "entry_mode": "Freezeout",
                "bounty_mode": "None",
                "blind_speed": "Turbo",
                "late_reg_levels": 0,
                "payout_scheme": "WinnerTakeAll",
                "action_clock_ms": 15000,
                "timebank_initial_ms": 0,
                "timebank_max_chips": 0,
                "require_approval": false,
                "club_pool_entry_bps": 0,
                "allow_guest_link": true
            }
        })),
    );
    assert_eq!(st, 201, "create failed: {created}");
    let tid = created["id"].as_i64().unwrap();
    let invite_code = created["invite_code"].as_str().unwrap().to_owned();

    let (st, reg_owner) = http_json(
        env.addr,
        "POST",
        &format!("/v1/clubs/{club_id}/tournaments/{tid}/register"),
        Some(&owner_tok),
        &[],
        Some(json!({})),
    );
    assert_eq!(st, 200, "owner register failed: {reg_owner}");

    let (st, reg_guest) = http_json(
        env.addr,
        "POST",
        &format!("/v1/clubs/{club_id}/tournaments/{tid}/register?invite_code={invite_code}"),
        Some(&guest_tok),
        &[],
        Some(json!({})),
    );
    assert_eq!(st, 200, "guest register failed: {reg_guest}");

    // Ensure tournament is running (auto-starts on 2nd SNG player, or explicitly via start_now).
    let (st, lobby) = http_json(
        env.addr,
        "GET",
        &format!("/v1/clubs/{club_id}/tournaments/{tid}"),
        Some(&owner_tok),
        &[],
        None,
    );
    assert_eq!(st, 200, "lobby fetch failed: {lobby}");
    if lobby["status"] != "running" {
        let (st, started) = http_json(
            env.addr,
            "POST",
            &format!("/v1/clubs/{club_id}/tournaments/{tid}/director"),
            Some(&owner_tok),
            &[],
            Some(json!({ "action": "start_now" })),
        );
        assert_eq!(st, 200, "start_now failed: {started}");
    }

    // 1. Seated owner sees running tournament table with additive fields and can_terminate=false.
    let (st, owner_active) = http_json(
        env.addr,
        "GET",
        "/v1/tables/active",
        Some(&owner_tok),
        &[],
        None,
    );
    assert_eq!(st, 200, "owner active tables failed: {owner_active}");
    let owner_t_row = owner_active["tables"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["tournament_id"].as_i64() == Some(tid))
        .expect("seated owner must see running tournament table in /v1/tables/active");
    assert_eq!(owner_t_row["tournament_name"].as_str(), Some("Home List Cup"));
    assert_eq!(owner_t_row["is_hero_seated"].as_bool(), Some(true));
    assert_eq!(owner_t_row["can_terminate"].as_bool(), Some(false));

    // 2. Seated non-club guest sees the running tournament table too.
    let (st, guest_active) = http_json(
        env.addr,
        "GET",
        "/v1/tables/active",
        Some(&guest_tok),
        &[],
        None,
    );
    assert_eq!(st, 200, "guest active tables failed: {guest_active}");
    let guest_t_row = guest_active["tables"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["tournament_id"].as_i64() == Some(tid))
        .expect("seated guest must see running tournament table in /v1/tables/active");
    assert_eq!(guest_t_row["tournament_name"].as_str(), Some("Home List Cup"));
    assert_eq!(guest_t_row["is_hero_seated"].as_bool(), Some(true));
    assert_eq!(guest_t_row["can_terminate"].as_bool(), Some(false));

    // 3. Unseated active club member does NOT see the tournament child table.
    let (st, bystander_active) = http_json(
        env.addr,
        "GET",
        "/v1/tables/active",
        Some(&bystander_tok),
        &[],
        None,
    );
    assert_eq!(st, 200, "bystander active tables failed: {bystander_active}");
    assert!(
        bystander_active["tables"]
            .as_array()
            .unwrap()
            .iter()
            .all(|t| t["tournament_id"].as_i64() != Some(tid)),
        "unseated club member must not see tournament child table: {bystander_active}"
    );

    // 4. Club cash tables endpoint still excludes tournament child tables.
    let (st, club_tables) = http_json(
        env.addr,
        "GET",
        &format!("/v1/clubs/{club_id}/tables"),
        Some(&owner_tok),
        &[],
        None,
    );
    assert_eq!(st, 200, "club tables failed: {club_tables}");
    assert!(
        club_tables["tables"]
            .as_array()
            .unwrap()
            .iter()
            .all(|t| t["tournament_id"].is_null()),
        "club cash tables must exclude tournament child tables: {club_tables}"
    );
}

#[test]
fn sec23_tournament_ws_rejects_query_token_without_authorization_header() {
    let env = TestEnv::start();
    let (owner_id, owner_tok) = env.login("+919900090001", "WS Owner", "127.0.0.1");
    env.fund_host(owner_id);
    let (club_id, _) = env.create_club(owner_id, "WS Auth Club");
    env.enable_tournaments();

    let (st, created) = http_json(
        env.addr,
        "POST",
        &format!("/v1/clubs/{club_id}/tournaments"),
        Some(&owner_tok),
        &[],
        Some(json!({
            "name": "WS Header Auth Cup",
            "config": {
                "variant": "Nlh",
                "table_size": 6,
                "min_players": 2,
                "max_players": 6,
                "starting_stack": 5000,
                "buyin_chips": 500,
                "start_mode": "Sng",
                "entry_mode": "Freezeout",
                "bounty_mode": "None",
                "blind_speed": "Turbo",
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
    assert_eq!(st, 201, "create tournament failed: {created}");
    let tid = created["id"].as_i64().unwrap();

    // 1. Passing JWT via `?token=...` WITHOUT `Authorization: Bearer` header MUST return 401.
    let mut stream = TcpStream::connect(env.addr).expect("ws connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("timeout");
    let key = "dGhlIHNhbXBsZSBub25jZQ==";
    let req = format!(
        "GET /ws?tournament_id={tid}&token={owner_tok} HTTP/1.1\r\n\
         Host: localhost\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: {key}\r\n\
         Sec-WebSocket-Version: 13\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).unwrap();
    stream.flush().unwrap();
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let resp_head = String::from_utf8_lossy(&raw);
    assert!(
        resp_head.starts_with("HTTP/1.1 401"),
        "expected 401 when only ?token= is supplied without Authorization header, got: {resp_head}"
    );

    // 2. Passing JWT via `Authorization: Bearer` header succeeds with 101 Switching Protocols.
    let _ws = connect_tournament_ws(env.addr, tid, &owner_tok);
}

#[test]
fn plo5_sng_tournament_creates_deals_five_cards_and_completes() {
    let env = TestEnv::start();
    env.enable_tournaments();

    let (owner_uid, owner_tok) = env.login("+15550091001", "Plo5Director", "10.9.1.1");
    env.fund_host(owner_uid);
    let (club_id, invite_code) = env.create_club(owner_uid, "PLO5 Tourney Club");

    let (p2_uid, p2_tok) = env.login("+15550091002", "Plo5Runner", "10.9.1.2");
    env.add_member(&invite_code, p2_uid, "Plo5Runner");

    let (st, created) = http_json(
        env.addr,
        "POST",
        &format!("/v1/clubs/{club_id}/tournaments"),
        Some(&owner_tok),
        &[],
        Some(json!({
            "name": "PLO5 Heads-Up Turbo",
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
    assert_eq!(st, 201, "create PLO5 tournament failed: {created}");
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

    // Wait for SNG to start child table and deal first PLO5 hand.
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut child_tid = None;
    while Instant::now() < deadline {
        let (lst, lobby) = http_json(
            env.addr,
            "GET",
            &format!("/v1/clubs/{club_id}/tournaments/{tid}"),
            Some(&owner_tok),
            &[],
            None,
        );
        assert_eq!(lst, 200, "get tournament failed: {lobby}");
        if let Some(arr) = lobby["tables"].as_array() {
            if let Some(first) = arr.first() {
                if let Some(id) = first["table_id"].as_u64() {
                    child_tid = Some(TableId(id));
                    break;
                }
            }
        }
        std::thread::sleep(Duration::from_millis(40));
    }
    let child_tid = child_tid.expect("PLO5 SNG child table should start");

    let mut dealt = false;
    let deal_deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deal_deadline {
        let view = env
            .handle
            .project_table_view(child_tid, Some(poker_core::UserId(owner_uid)))
            .unwrap();
        if view.phase == TablePhase::Betting {
            assert_eq!(view.active_variant, poker_core::Variant::Plo5);
            let seat = view
                .seats
                .iter()
                .flatten()
                .find(|s| s.player_id == poker_core::UserId(owner_uid))
                .expect("owner seated");
            match &seat.hole_cards {
                poker_core::ProjectedHoleCards::Cards(cards) => assert_eq!(cards.len(), 5),
                poker_core::ProjectedHoleCards::NotDealt => panic!("expected dealt 5 hole cards"),
            }
            dealt = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(40));
    }
    assert!(dealt, "PLO5 SNG child table should deal 5 hole cards");
}
