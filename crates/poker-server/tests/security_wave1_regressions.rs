//! Exploit regression tests for Backend Security Wave 1 (`SEC-01`..`SEC-04`, `SEC-07`, `SEC-11`).

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use poker_auth::{
    AuthPort, AuthServiceConfig, InMemoryAuthService, MockOidcVerifier, MockSmsProvider,
};
use poker_billing::{BillingPort, InMemoryBillingService, TableTier};
use poker_clubs::{ClubLimitsConfig, InMemoryClubService};
use poker_core::{EngineCommand, GrantId, StackGrantSource, TableConfig, UserId, Variant};
use poker_history::InMemoryHistoryStore;
use poker_ledger::InMemoryClubLedger;
use poker_proto::{
    ApproveBuyIn, ClientEnvelope, ClientPayload, FloorCommand, FloorControlKind, JoinOrResume,
    ProtoMessage, ServerEnvelope, ServerPayload,
};
use poker_server::{
    block_on, compute_ws_accept_key, now_ms, read_ws_message, LaunchClubTableRequest,
    PokerServer, ProductionExtras, ServerConfig, ServerServices, WsMessage, WsOpcode,
};
use poker_wal::{InMemoryWalStore, WalStore};
use serde_json::{json, Value};

struct TestEnv {
    addr: SocketAddr,
    auth: Arc<InMemoryAuthService<MockSmsProvider, MockOidcVerifier>>,
    sms: Arc<MockSmsProvider>,
    clubs: Arc<InMemoryClubService<InMemoryAuthService<MockSmsProvider, MockOidcVerifier>>>,
    billing: Arc<InMemoryBillingService>,
    handle: poker_server::ServerHandle,
}

impl TestEnv {
    fn new() -> Self {
        let sms = Arc::new(MockSmsProvider::default());
        let oidc = Arc::new(MockOidcVerifier::default());
        let auth = Arc::new(InMemoryAuthService::new(
            Arc::clone(&sms),
            Arc::clone(&oidc),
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
            Arc::clone(&clubs) as Arc<dyn poker_clubs::ClubPort>,
            ledger,
            Arc::clone(&billing) as Arc<dyn BillingPort>,
            wal as Arc<dyn WalStore>,
            history,
        );
        let mut cfg = ServerConfig::local_dev("127.0.0.1:0");
        cfg.rate_limit_rpm = 1_000;
        cfg.allow_dev_login = true;
        cfg.promo_admin_secret = Some("wave1-admin".to_owned());
        let handle =
            PokerServer::start_production(cfg, services, ProductionExtras::default()).unwrap();
        let addr = handle.local_addr();
        Self {
            addr,
            auth,
            sms,
            clubs,
            billing,
            handle,
        }
    }

    fn create_user(&self, phone: &str, name: &str) -> (poker_auth::UserId, String) {
        block_on(self.auth.request_phone_otp(phone, "127.0.0.1")).unwrap();
        let code = self.sms.last_otp_for(phone).unwrap();
        let res = self.auth.verify_phone_otp(phone, &code, Some(name)).unwrap();
        let uid = res.account.user_id;
        self.auth.confirm_age_18_plus(uid).unwrap();
        block_on(self.billing.grant_starter_credits(
            poker_billing::UserId::from(uid.0.to_string()),
            1_700_000_000,
        ))
        .unwrap();
        (uid, res.tokens.access_token)
    }

    fn http(
        &self,
        method: &str,
        path: &str,
        bearer: Option<&str>,
        extra_headers: &[(&str, &str)],
        body: Option<Value>,
    ) -> (u16, Value) {
        let mut stream = TcpStream::connect(self.addr).expect("connect");
        let payload = body.map(|v| v.to_string()).unwrap_or_default();
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
            payload.len()
        );
        if let Some(tok) = bearer {
            req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
        }
        for (k, v) in extra_headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");
        req.push_str(&payload);
        stream.write_all(req.as_bytes()).unwrap();

        let mut reader = BufReader::new(stream);
        let mut status_line = String::new();
        reader.read_line(&mut status_line).unwrap();
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        let mut content_len = 0usize;
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            if line == "\r\n" || line == "\n" || line.is_empty() {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("content-length") {
                    content_len = v.trim().parse().unwrap_or(0);
                }
            }
        }
        let mut raw = vec![0u8; content_len];
        if content_len > 0 {
            reader.read_exact(&mut raw).unwrap();
        }
        let val = serde_json::from_slice(&raw).unwrap_or_else(|_| json!({}));
        (status, val)
    }

    fn try_ws_upgrade(&self, path: &str) -> (u16, Option<TcpStream>) {
        let mut stream = TcpStream::connect(self.addr).expect("ws connect");
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let key = "dGhlIHNhbXBsZSBub25jZQ==";
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).unwrap();
        let mut reader = BufReader::new(stream);
        let mut status_line = String::new();
        reader.read_line(&mut status_line).unwrap();
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .unwrap_or("0")
            .parse()
            .unwrap_or(0);
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" || line == "\n" {
                break;
            }
        }
        if status == 101 {
            let _ = compute_ws_accept_key(key);
            (status, Some(reader.into_inner()))
        } else {
            (status, None)
        }
    }
}

fn send_ws_env(stream: &mut TcpStream, msg_id: u64, payload: ClientPayload) {
    let env = ClientEnvelope::new(msg_id, payload);
    let mut bytes = Vec::new();
    env.encode(&mut bytes);
    let mask = [0x12u8, 0x34, 0x56, 0x78];
    let mut frame = Vec::with_capacity(bytes.len() + 14);
    frame.push(0x80 | (WsOpcode::Binary as u8));
    if bytes.len() <= 125 {
        frame.push(0x80 | (bytes.len() as u8));
    } else {
        frame.push(0x80 | 126);
        frame.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    }
    frame.extend_from_slice(&mask);
    for (i, b) in bytes.iter().enumerate() {
        frame.push(b ^ mask[i % 4]);
    }
    stream.write_all(&frame).unwrap();
}

fn recv_ws_until(stream: &mut TcpStream, pred: impl Fn(&ServerEnvelope) -> bool) -> Option<ServerEnvelope> {
    for _ in 0..20 {
        let Ok(Some(WsMessage { opcode, payload })) = read_ws_message(stream) else {
            return None;
        };
        if opcode == WsOpcode::Binary {
            if let Ok(env) = ServerEnvelope::decode(&payload) {
                if pred(&env) {
                    return Some(env);
                }
            }
        }
    }
    None
}

#[test]
fn sec01_sec02_sec03_sec04_sec07_sec11_exploit_regressions() {
    let env = TestEnv::new();
    let (owner_a, tok_a) = env.create_user("+919911000001", "OwnerA");
    let (owner_b, tok_b) = env.create_user("+919911000002", "OwnerB");

    // Create Club A and Club B in InMemoryClubService (no PG required).
    let (info_a, _) = block_on(env.clubs.create_club(owner_a, "Club Alpha", "OwnerA")).unwrap();
    let club_a = info_a.club_id.0;
    let (info_b, inv_b) = block_on(env.clubs.create_club(owner_b, "Club Beta", "OwnerB")).unwrap();
    let club_b = info_b.club_id.0;

    // --- SEC-07: promo redemption fails closed unless platform flag enabled ---
    let (st, r) = env.http(
        "POST",
        "/v1/billing/redeem",
        Some(&tok_a),
        &[("X-Platform", "ios")],
        Some(json!({ "code": "HOMEGAME10" })),
    );
    assert_eq!(st, 403, "{r}");
    assert_eq!(r["error"], "promo_redemption_disabled");

    // Enable only iOS -> Android and missing X-Platform must remain blocked.
    let (st, _) = env.http(
        "PUT",
        "/v1/admin/config",
        Some(&tok_a),
        &[("X-Admin-Secret", "wave1-admin")],
        Some(json!({
            "tournaments": { "enabled": true, "max_players": 90, "max_tables_per_tournament": 10 },
            "billing": { "promo_redemption_enabled": { "ios": true, "android": false } }
        })),
    );
    assert_eq!(st, 200);
    let (st, r_and) = env.http(
        "POST",
        "/v1/billing/redeem",
        Some(&tok_a),
        &[("X-Platform", "android")],
        Some(json!({ "code": "HOMEGAME10" })),
    );
    assert_eq!(st, 403, "{r_and}");
    assert_eq!(r_and["error"], "promo_redemption_disabled");
    let (st, r_no_hdr) = env.http(
        "POST",
        "/v1/billing/redeem",
        Some(&tok_a),
        &[],
        Some(json!({ "code": "HOMEGAME10" })),
    );
    assert_eq!(st, 403, "{r_no_hdr}");
    assert_eq!(r_no_hdr["error"], "promo_redemption_disabled");

    // --- SEC-04: Cross-club tournament start_now IDOR rejected ---
    let (st, t_doc) = env.http(
        "POST",
        &format!("/v1/clubs/{club_b}/tournaments"),
        Some(&tok_b),
        &[],
        Some(json!({
            "name": "Beta Private",
            "config": {
                "variant": "Nlh",
                "table_size": 9,
                "min_players": 2,
                "max_players": 9,
                "starting_stack": 5000,
                "buyin_chips": 1000,
                "blind_speed": "Turbo",
                "entry_mode": "Freezeout",
                "start_mode": "Sng",
                "payout_scheme": "WinnerTakeAll",
                "bounty_mode": "None",
                "require_approval": false,
                "allow_guest_link": false,
                "late_reg_levels": 1,
                "rebuy_levels": 0,
                "rebuy_chips": 0,
                "addon_chips": 0,
                "addon_cost_chips": 0,
                "max_reentries": 0,
                "club_pool_entry_bps": 0,
                "action_clock_secs": 15,
                "timebank_initial_ms": 0,
                "timebank_max_chips": 0
            }
        })),
    );
    assert_eq!(st, 201, "create tourney failed: {t_doc}");
    let tourney_b = t_doc["id"].as_i64().unwrap();

    let (st, _) = env.http(
        "POST",
        &format!("/v1/clubs/{club_b}/tournaments/{tourney_b}/register"),
        Some(&tok_b),
        &[],
        Some(json!({})),
    );
    assert_eq!(st, 200);
    let (_p2, tok_p2) = env.create_user("+919911000003", "BetaP2");
    let _ = block_on(env.clubs.redeem_invite(&inv_b.code, _p2, "BetaP2")).unwrap();
    let _ = env.clubs.approve_member(info_b.club_id, owner_b, _p2);
    let (st, _) = env.http(
        "POST",
        &format!("/v1/clubs/{club_b}/tournaments/{tourney_b}/register"),
        Some(&tok_p2),
        &[],
        Some(json!({})),
    );
    assert_eq!(st, 200);

    // Owner A tries to force-start Club B's tournament via Club A's URL -> MUST fail with 404!
    let (st, idor_resp) = env.http(
        "POST",
        &format!("/v1/clubs/{club_a}/tournaments/{tourney_b}/director"),
        Some(&tok_a),
        &[],
        Some(json!({ "action": "start_now" })),
    );
    assert_eq!(st, 404, "SEC-04 IDOR must fail: {idor_resp}");

    // Owner B starts Club B's tournament legitimately -> spawns tournament child table.
    let (st, started) = env.http(
        "POST",
        &format!("/v1/clubs/{club_b}/tournaments/{tourney_b}/director"),
        Some(&tok_b),
        &[],
        Some(json!({ "action": "start_now" })),
    );
    assert_eq!(st, 200, "owner start_now failed: {started}");
    let t_table_id = started["tables"][0]["table_id"].as_u64().unwrap();

    // --- SEC-01: Tournament topup blocked at HTTP AND engine layers ---
    let (st, top_err) = env.http(
        "POST",
        &format!("/v1/tables/{t_table_id}/topup"),
        Some(&tok_b),
        &[],
        Some(json!({ "amount": 50_000 })),
    );
    assert_eq!(st, 400, "SEC-01 topup must be blocked: {top_err}");
    assert_eq!(top_err["error"], "tournament_topup_forbidden");

    let ext_grant = env.handle.apply_table_command(
        poker_core::TableId(t_table_id),
        EngineCommand::ApplyStackGrant {
            player_id: UserId(owner_b.0),
            amount: 1_000,
            grant_id: GrantId(12345),
            source: StackGrantSource::External,
            now_ms: now_ms(),
        },
    );
    assert!(ext_grant.is_err(), "SEC-01 external grant must fail in tournament_mode");

    // --- SEC-02: Tournament update_table_rules & terminate_table blocked ---
    let (st, rule_err) = env.http(
        "POST",
        &format!("/v1/tables/{t_table_id}/rules"),
        Some(&tok_b),
        &[],
        Some(json!({ "small_blind": 5, "big_blind": 10 })),
    );
    assert_eq!(st, 400, "{rule_err}");
    assert_eq!(rule_err["error"], "tournament_table_managed");

    let (st, term_err) = env.http(
        "DELETE",
        &format!("/v1/tables/{t_table_id}"),
        Some(&tok_b),
        &[],
        None,
    );
    assert_eq!(st, 400, "{term_err}");
    assert_eq!(term_err["error"], "tournament_table_managed");

    // --- SEC-02 (WS ApproveBuyIn) & SEC-03 (server-side grant_id ignores client grant_id) ---
    let cash_cfg = TableConfig {
        variant: Variant::Nlh,
        max_seats: 6,
        small_blind: 10,
        big_blind: 20,
        ante: 0,
        big_blind_ante: false,
        min_buyin: 400,
        max_buyin: 2_000,
        action_clock_ms: None,
        timebank_initial_ms: 0,
        timebank_max_chips: 0,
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
    let cash_id = env
        .handle
        .launch_club_table(LaunchClubTableRequest {
            club_id: poker_core::ClubId(club_a),
            actor_id: UserId(owner_a.0),
            owner_id: UserId(owner_a.0),
            table_name: "Cash Audit".to_owned(),
            tier: TableTier::Standard,
            config: cash_cfg,
            region: None,
        })
        .unwrap();

    let (st, _) = env.http(
        "POST",
        &format!("/v1/tables/{}/seat", cash_id.0),
        Some(&tok_a),
        &[],
        Some(json!({ "seat": 0, "buyin": 500 })),
    );
    assert_eq!(st, 200);

    // Two top-ups sending the SAME client grant_id must BOTH succeed because server ignores body.grant_id.
    let (st1, r1) = env.http(
        "POST",
        &format!("/v1/tables/{}/topup", cash_id.0),
        Some(&tok_a),
        &[],
        Some(json!({ "amount": 200, "grant_id": 42 })),
    );
    let (st2, r2) = env.http(
        "POST",
        &format!("/v1/tables/{}/topup", cash_id.0),
        Some(&tok_a),
        &[],
        Some(json!({ "amount": 200, "grant_id": 42 })),
    );
    assert_eq!(st1, 200, "{r1}");
    assert_eq!(st2, 200, "{r2}");
    assert_eq!(r2["stack"], 900, "SEC-03 duplicate client grant_id must not collide");

    // WS ApproveBuyIn with forged unknown request_id MUST NOT mint chips!
    let (ws_st, mut ws_opt) = env.try_ws_upgrade("/ws");
    assert_eq!(ws_st, 101);
    let ws = ws_opt.as_mut().unwrap();
    send_ws_env(
        ws,
        1,
        ClientPayload::Join(JoinOrResume {
            table_id: cash_id.0.to_string(),
            auth_jwt: tok_a.clone(),
            last_seen_server_seq: 0,
            take_over: false,
            client_protocol_version: 1,
        }),
    );
    let _ = recv_ws_until(ws, |e| matches!(e.payload, Some(ServerPayload::Snapshot(_))));
    send_ws_env(
        ws,
        2,
        ClientPayload::FloorCmd(FloorCommand {
            command: Some(FloorControlKind::ApproveBuyIn(ApproveBuyIn {
                request_id: "9999999".to_owned(),
                user_id: owner_a.0,
                amount: 1_000,
                approved: true,
            })),
        }),
    );
    let notice = recv_ws_until(ws, |e| matches!(e.payload, Some(ServerPayload::Notice(_))));
    assert!(notice.is_some(), "expected rejection notice for forged ApproveBuyIn");
    let view = env.handle.project_table_view(cash_id, None).unwrap();
    assert_eq!(
        view.seats[0].as_ref().unwrap().stack,
        900,
        "SEC-02 forged WS ApproveBuyIn must NOT mint chips"
    );
    drop(ws_opt);

    // --- SEC-11: Per-IP concurrent WS cap rejects 11th connection with 429 ---
    let mut sockets = Vec::new();
    for i in 0..10 {
        let (st, s) = env.try_ws_upgrade("/ws");
        assert_eq!(st, 101, "expected connection #{i} to succeed");
        sockets.push(s.unwrap());
    }
    let (st_11, s_11) = env.try_ws_upgrade("/ws");
    assert_eq!(st_11, 429, "11th concurrent WS connection from same IP must return 429");
    assert!(s_11.is_none());
    sockets.pop();
    std::thread::sleep(Duration::from_millis(100));
    let (st_retry, _) = env.try_ws_upgrade("/ws");
    assert_eq!(st_retry, 101, "dropping a socket must release WS limit guard");
    drop(sockets);

    env.handle.shutdown();
}
