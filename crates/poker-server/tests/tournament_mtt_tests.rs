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
    stream.write_all(req.as_bytes()).unwrap();
    stream.write_all(&body_bytes).unwrap();
    stream.flush().unwrap();

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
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
        "GET /ws?tournament_id={tournament_id}&token={jwt} HTTP/1.1\r\n\
         Host: localhost\r\n\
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
    assert_eq!(ranks, (1..=27).collect::<Vec<_>>());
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
    assert!(
        !at_arr.iter().any(|t| t["table_id"].as_u64() == Some(table_id)),
        "tournament table leaked into /v1/tables/active: {active_tables}"
    );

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
