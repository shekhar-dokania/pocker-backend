//! Integration tests for Table-Level Ledger (running & terminated) and graceful end-of-hand termination.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;

use poker_auth::{
    AuthPort, AuthServiceConfig, InMemoryAuthService, MockOidcVerifier, MockSmsProvider,
};
use poker_billing::{BillingPort, InMemoryBillingService};
use poker_clubs::{ClubLimitsConfig, ClubPort, InMemoryClubService};
use poker_history::InMemoryHistoryStore;
use poker_ledger::InMemoryClubLedger;
use poker_server::{block_on, PokerServer, ProductionExtras, ServerConfig, ServerServices};
use poker_wal::{InMemoryWalStore, WalStore};

fn http_json(
    addr: SocketAddr,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    body: Option<serde_json::Value>,
) -> (u16, serde_json::Value) {
    let mut stream = TcpStream::connect(addr).expect("connect");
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
    let parsed = serde_json::from_str(resp_body.trim()).unwrap_or(serde_json::Value::Null);
    (status, parsed)
}

#[test]
fn table_ledger_and_graceful_end_of_hand_termination() {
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
    let billing = Arc::new(InMemoryBillingService::default());
    let wal = Arc::new(InMemoryWalStore::default());
    let history = Arc::new(InMemoryHistoryStore::default());

    let login = |phone: &str| -> (u64, String) {
        block_on(auth.request_phone_otp(phone, "127.0.0.1")).unwrap();
        let code = sms.last_otp_for(phone).unwrap();
        let sess = auth.verify_phone_otp(phone, &code, None).unwrap();
        auth.confirm_age_18_plus(sess.account.user_id).unwrap();
        let refreshed = auth.refresh_session(&sess.tokens.refresh_token).unwrap();
        (sess.account.user_id.0, refreshed.access_token)
    };
    let (u1, jwt1) = login("+14155550101");
    let (_u2, jwt2) = login("+14155550102");
    block_on(
        billing.grant_starter_credits(poker_billing::UserId::from(u1.to_string()), 1_700_000_000),
    )
    .unwrap();

    let services = ServerServices::from_concrete(
        Arc::clone(&auth) as Arc<dyn AuthPort>,
        clubs as Arc<dyn ClubPort>,
        ledger,
        billing as Arc<dyn BillingPort>,
        wal as Arc<dyn WalStore>,
        history,
    );
    let cfg = ServerConfig::local_dev("127.0.0.1:0");
    let handle = PokerServer::start_production(cfg, services, ProductionExtras::default()).unwrap();
    let addr = handle.local_addr();

    // 1. Create standalone table & seat 2 players
    let (st, created) = http_json(
        addr,
        "POST",
        "/v1/tables/standalone",
        Some(&jwt1),
        Some(serde_json::json!({
            "table_name": "Ledger Test Table",
            "variant": "nlh",
            "max_seats": 6,
            "small_blind": 10,
            "big_blind": 20,
            "min_buyin": 400,
            "max_buyin": 2000,
            "allow_rabbit_hunt": true
        })),
    );
    assert_eq!(st, 201, "create table failed: {created}");
    let tid = created["table_id"].as_u64().unwrap();
    let room_code = created["room_code"].as_str().unwrap();

    assert_eq!(
        http_json(
            addr,
            "POST",
            &format!("/v1/tables/{tid}/seat"),
            Some(&jwt1),
            Some(serde_json::json!({ "seat": 0, "buyin": 1000, "display_name": "Alice" })),
        )
        .0,
        200
    );
    // SEC-18: Non-owner seating on a standalone table passes the room_code.
    assert_eq!(
        http_json(
            addr,
            "POST",
            &format!("/v1/tables/{room_code}/seat"),
            Some(&jwt2),
            Some(serde_json::json!({ "seat": 1, "buyin": 1000, "display_name": "Bob" })),
        )
        .0,
        200
    );

    // Live table ledger before hand starts
    let (st_l1, ledger_live) = http_json(
        addr,
        "GET",
        &format!("/v1/tables/{tid}/ledger"),
        Some(&jwt1),
        None,
    );
    assert_eq!(st_l1, 200);
    assert_eq!(ledger_live["status"], "Running");
    assert_eq!(ledger_live["table_name"], "Ledger Test Table");
    assert!(
        ledger_live.as_object().unwrap().contains_key("club_name"),
        "expected club_name field in table ledger response: {ledger_live}"
    );
    assert_eq!(ledger_live["total_buy_in"], 2000);

    let (st_act, active_resp) = http_json(addr, "GET", "/v1/tables/active", Some(&jwt1), None);
    assert_eq!(st_act, 200);
    let active_row = active_resp["tables"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["table_id"] == tid)
        .unwrap();
    assert!(
        active_row.as_object().unwrap().contains_key("club_name"),
        "expected club_name field in active tables response: {active_row}"
    );

    let (st_bill, bill_resp) = http_json(addr, "GET", "/v1/billing/history", Some(&jwt1), None);
    assert_eq!(st_bill, 200);
    for entry in bill_resp["entries"].as_array().unwrap() {
        assert!(
            entry.as_object().unwrap().contains_key("table_name"),
            "expected table_name field in billing history entry: {entry}"
        );
    }
    assert_eq!(ledger_live["total_chips_out"], 2000);
    assert_eq!(ledger_live["net_check"], 0);
    assert_eq!(ledger_live["rows"].as_array().unwrap().len(), 2);

    // 2. Start a hand -> DELETE returns 202 (scheduled after hand), NOT immediate termination
    assert_eq!(
        http_json(
            addr,
            "POST",
            &format!("/v1/tables/{tid}/start-hand"),
            Some(&jwt1),
            None,
        )
        .0,
        200
    );
    let (st_term_mid, term_mid) = http_json(
        addr,
        "DELETE",
        &format!("/v1/tables/{tid}"),
        Some(&jwt1),
        None,
    );
    assert_eq!(st_term_mid, 202);
    assert_eq!(term_mid["terminated"], false);
    assert_eq!(term_mid["status"], "terminating_after_hand");

    let (st_l2, ledger_terminating) = http_json(
        addr,
        "GET",
        &format!("/v1/tables/{tid}/ledger"),
        Some(&jwt1),
        None,
    );
    assert_eq!(st_l2, 200);
    assert_eq!(ledger_terminating["status"], "Terminating");

    // 3. Idle table -> DELETE terminates immediately (200) and moves to /v1/tables/terminated
    let (st2, created2) = http_json(
        addr,
        "POST",
        "/v1/tables/standalone",
        Some(&jwt1),
        Some(serde_json::json!({
            "table_name": "Idle Terminate Table",
            "variant": "nlh",
            "max_seats": 6,
            "small_blind": 10,
            "big_blind": 20,
            "min_buyin": 400,
            "max_buyin": 2000
        })),
    );
    assert_eq!(st2, 201);
    let tid2 = created2["table_id"].as_u64().unwrap();
    assert_eq!(
        http_json(
            addr,
            "POST",
            &format!("/v1/tables/{tid2}/seat"),
            Some(&jwt1),
            Some(serde_json::json!({ "seat": 0, "buyin": 600, "display_name": "Alice" })),
        )
        .0,
        200
    );
    let (st_term_now, term_now) = http_json(
        addr,
        "DELETE",
        &format!("/v1/tables/{tid2}"),
        Some(&jwt1),
        None,
    );
    assert_eq!(st_term_now, 200);
    assert_eq!(term_now["terminated"], true);

    let (st_list_term, term_list) =
        http_json(addr, "GET", "/v1/tables/terminated", Some(&jwt1), None);
    assert_eq!(st_list_term, 200);
    assert!(term_list["tables"]
        .as_array()
        .unwrap()
        .iter()
        .any(|t| t["table_id"] == tid2));

    let (st_l3, ledger_term) = http_json(
        addr,
        "GET",
        &format!("/v1/tables/{tid2}/ledger"),
        Some(&jwt1),
        None,
    );
    assert_eq!(st_l3, 200);
    assert_eq!(ledger_term["status"], "Terminated");
    assert_eq!(ledger_term["total_buy_in"], 600);
    assert_eq!(ledger_term["total_chips_out"], 600);
    assert_eq!(ledger_term["rows"][0]["display_name"], "Alice");

    handle.shutdown();
}

#[test]
fn table_topup_between_hands_mid_hand_and_max_buyin_cap() {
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

    let login = |phone: &str| -> (u64, String) {
        block_on(auth.request_phone_otp(phone, "127.0.0.1")).unwrap();
        let code = sms.last_otp_for(phone).unwrap();
        let sess = auth.verify_phone_otp(phone, &code, None).unwrap();
        auth.confirm_age_18_plus(sess.account.user_id).unwrap();
        let refreshed = auth.refresh_session(&sess.tokens.refresh_token).unwrap();
        (sess.account.user_id.0, refreshed.access_token)
    };
    let (u1, jwt1) = login("+14155550201");
    let (_u2, jwt2) = login("+14155550202");
    block_on(
        billing.grant_starter_credits(poker_billing::UserId::from(u1.to_string()), 1_700_000_000),
    )
    .unwrap();

    let services = ServerServices::from_concrete(
        Arc::clone(&auth) as Arc<dyn AuthPort>,
        Arc::clone(&clubs) as Arc<dyn ClubPort>,
        Arc::clone(&ledger),
        Arc::clone(&billing) as Arc<dyn BillingPort>,
        Arc::clone(&wal) as Arc<dyn WalStore>,
        Arc::clone(&history),
    );
    let cfg = ServerConfig::local_dev("127.0.0.1:0");
    let handle = PokerServer::start_production(cfg, services, ProductionExtras::default())
        .expect("start server");
    let addr = handle.local_addr();

    // Launch a table with min_buyin=400, max_buyin=2000
    let (st_create, created) = http_json(
        addr,
        "POST",
        "/v1/tables/standalone",
        Some(&jwt1),
        Some(serde_json::json!({
            "table_name": "TopUp Test",
            "variant": "nlh",
            "max_seats": 6,
            "small_blind": 10,
            "big_blind": 20,
            "min_buyin": 400,
            "max_buyin": 2000
        })),
    );
    assert_eq!(st_create, 201, "created={created}");
    let tid = created["table_id"].as_u64().unwrap();
    let room_code = created["room_code"].as_str().unwrap();

    // Seat Alice with 1000 and Bob with 1000
    let (s1, _) = http_json(
        addr,
        "POST",
        &format!("/v1/tables/{tid}/seat"),
        Some(&jwt1),
        Some(serde_json::json!({ "seat": 0, "buyin": 1000, "display_name": "Alice" })),
    );
    assert_eq!(s1, 200);
    // SEC-18: Non-owner seating on a standalone table passes the room_code.
    let (s2, _) = http_json(
        addr,
        "POST",
        &format!("/v1/tables/{room_code}/seat"),
        Some(&jwt2),
        Some(serde_json::json!({ "seat": 1, "buyin": 1000, "display_name": "Bob" })),
    );
    assert_eq!(s2, 200);

    // 1. Top up between hands (+400 -> stack immediately 1400, pending=false)
    let (st_top1, top1) = http_json(
        addr,
        "POST",
        &format!("/v1/tables/{tid}/topup"),
        Some(&jwt1),
        Some(serde_json::json!({ "amount": 400, "grant_id": 101 })),
    );
    assert_eq!(st_top1, 200, "top1={top1}");
    assert_eq!(top1["pending"], false);
    assert_eq!(top1["stack"], 1400);
    assert_eq!(top1["pending_topup"], 0);

    // 2. Exceeding max_buyin (1400 + 700 > 2000) -> 400 Bad Request
    let (st_over, _) = http_json(
        addr,
        "POST",
        &format!("/v1/tables/{tid}/topup"),
        Some(&jwt1),
        Some(serde_json::json!({ "amount": 700 })),
    );
    assert_eq!(st_over, 400);

    // 3. Start a hand and top up MID-HAND (+500 -> queued as pending_topup)
    let (st_deal, _) = http_json(
        addr,
        "POST",
        &format!("/v1/tables/{tid}/start-hand"),
        Some(&jwt1),
        None,
    );
    assert_eq!(st_deal, 200);

    let (st_top2, top2) = http_json(
        addr,
        "POST",
        &format!("/v1/tables/{tid}/topup"),
        Some(&jwt1),
        Some(serde_json::json!({ "amount": 500, "grant_id": 102 })),
    );
    assert_eq!(st_top2, 200, "top2={top2}");
    assert_eq!(top2["pending"], true);
    assert_eq!(top2["pending_topup"], 500);

    // 4. Ledger reflects total buy-in = 1000 + 400 + 500 = 1900 for Alice
    let (st_led, led) = http_json(
        addr,
        "GET",
        &format!("/v1/tables/{tid}/ledger"),
        Some(&jwt1),
        None,
    );
    assert_eq!(st_led, 200);
    let alice_row = led["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["user_id"] == u1)
        .unwrap();
    assert_eq!(alice_row["chips_in"], 1900);

    handle.shutdown();
}

#[test]
fn club_tables_and_combined_ledger_aggregate_live_and_terminated_with_idor_protection() {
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

    let login = |phone: &str| -> (u64, String) {
        block_on(auth.request_phone_otp(phone, "127.0.0.1")).unwrap();
        let code = sms.last_otp_for(phone).unwrap();
        let sess = auth.verify_phone_otp(phone, &code, None).unwrap();
        auth.confirm_age_18_plus(sess.account.user_id).unwrap();
        let refreshed = auth.refresh_session(&sess.tokens.refresh_token).unwrap();
        (sess.account.user_id.0, refreshed.access_token)
    };
    let (owner_id, owner_jwt) = login("+14155550301");
    let (member_id, member_jwt) = login("+14155550302");
    let (other_owner_id, other_jwt) = login("+14155550303");

    for uid in [owner_id, other_owner_id] {
        block_on(
            billing
                .grant_starter_credits(poker_billing::UserId::from(uid.to_string()), 1_700_000_000),
        )
        .unwrap();
    }

    let services = ServerServices::from_concrete(
        Arc::clone(&auth) as Arc<dyn AuthPort>,
        Arc::clone(&clubs) as Arc<dyn ClubPort>,
        Arc::clone(&ledger),
        Arc::clone(&billing) as Arc<dyn BillingPort>,
        Arc::clone(&wal) as Arc<dyn WalStore>,
        Arc::clone(&history),
    );
    let cfg = ServerConfig::local_dev("127.0.0.1:0");
    let handle = PokerServer::start_production(cfg, services, ProductionExtras::default())
        .expect("start server");
    let addr = handle.local_addr();

    // Create Club A and Club B directly via InMemoryClubService (POST /v1/clubs requires pg_club)
    let (club_a, inv_a) =
        block_on(clubs.create_club(poker_auth::UserId(owner_id), "Friday Crew", "Boss")).unwrap();
    let (club_b, _) = block_on(clubs.create_club(
        poker_auth::UserId(other_owner_id),
        "Other Club",
        "OtherBoss",
    ))
    .unwrap();
    let cid_a = club_a.club_id.0;
    let cid_b = club_b.club_id.0;

    // Join & approve member_id as regular Member in Club A
    block_on(clubs.redeem_invite(&inv_a.code, poker_auth::UserId(member_id), "Member Nick"))
        .unwrap();
    clubs
        .approve_member(
            club_a.club_id,
            poker_auth::UserId(owner_id),
            poker_auth::UserId(member_id),
        )
        .unwrap();

    // Launch Table 1 (will be terminated) and Table 2 (stays live) in Club A, plus Table B in Club B
    let (st, t1) = http_json(
        addr,
        "POST",
        "/v1/tables/club",
        Some(&owner_jwt),
        Some(serde_json::json!({
            "club_id": cid_a,
            "table_name": "Friday Night Hold'em",
            "variant": "nlh",
            "max_seats": 6,
            "small_blind": 10,
            "big_blind": 20,
            "min_buyin": 400,
            "max_buyin": 2000
        })),
    );
    assert_eq!(st, 201, "t1={t1}");
    let tid1 = t1["table_id"].as_u64().unwrap();

    let (st, t2) = http_json(
        addr,
        "POST",
        "/v1/tables/club",
        Some(&owner_jwt),
        Some(serde_json::json!({
            "club_id": cid_a,
            "table_name": "Friday Night Hold'em #2",
            "variant": "nlh",
            "max_seats": 6,
            "small_blind": 10,
            "big_blind": 20,
            "min_buyin": 400,
            "max_buyin": 2000
        })),
    );
    assert_eq!(st, 201, "t2={t2}");
    let tid2 = t2["table_id"].as_u64().unwrap();

    let (st, tb) = http_json(
        addr,
        "POST",
        "/v1/tables/club",
        Some(&other_jwt),
        Some(serde_json::json!({
            "club_id": cid_b,
            "table_name": "Other Game",
            "variant": "nlh",
            "max_seats": 6,
            "small_blind": 10,
            "big_blind": 20,
            "min_buyin": 400,
            "max_buyin": 2000
        })),
    );
    assert_eq!(st, 201, "tb={tb}");
    let tid_b = tb["table_id"].as_u64().unwrap();

    // Seat Owner in both Club A tables (500 in Table 1, 700 in Table 2), terminate Table 1
    assert_eq!(
        http_json(
            addr,
            "POST",
            &format!("/v1/tables/{tid1}/seat"),
            Some(&owner_jwt),
            Some(serde_json::json!({ "seat": 0, "buyin": 500, "display_name": "Boss" })),
        )
        .0,
        200
    );
    assert_eq!(
        http_json(
            addr,
            "DELETE",
            &format!("/v1/tables/{tid1}"),
            Some(&owner_jwt),
            None
        )
        .0,
        200
    );
    assert_eq!(
        http_json(
            addr,
            "POST",
            &format!("/v1/tables/{tid2}/seat"),
            Some(&owner_jwt),
            Some(serde_json::json!({ "seat": 0, "buyin": 700, "display_name": "Boss" })),
        )
        .0,
        200
    );

    // 1. GET /v1/clubs/{cid_a}/tables returns BOTH live tid2 and terminated tid1, excludes Club B's tid_b
    let (st, list_json) = http_json(
        addr,
        "GET",
        &format!("/v1/clubs/{cid_a}/tables"),
        Some(&owner_jwt),
        None,
    );
    assert_eq!(st, 200, "list_json={list_json}");
    let tbls = list_json["tables"].as_array().unwrap();
    let returned_ids: Vec<u64> = tbls
        .iter()
        .map(|t| t["table_id"].as_u64().unwrap())
        .collect();
    assert_eq!(returned_ids.len(), 2);
    assert_eq!(returned_ids[0], tid2); // Live first
    assert_eq!(returned_ids[1], tid1); // Ended second
    assert!(!returned_ids.contains(&tid_b));

    // 2. Empty table_ids rejected (400)
    let (st_empty, _) = http_json(
        addr,
        "POST",
        &format!("/v1/clubs/{cid_a}/ledger/combined"),
        Some(&owner_jwt),
        Some(serde_json::json!({ "table_ids": [] })),
    );
    assert_eq!(st_empty, 400);

    // 3. Cross-club IDOR rejected (403)
    let (st_idor, _) = http_json(
        addr,
        "POST",
        &format!("/v1/clubs/{cid_a}/ledger/combined"),
        Some(&owner_jwt),
        Some(serde_json::json!({ "table_ids": [tid1, tid_b] })),
    );
    assert_eq!(st_idor, 403);

    // 4. Regular member rejected (403) while show_ledger_to_all defaults to false
    let (st_member, _) = http_json(
        addr,
        "POST",
        &format!("/v1/clubs/{cid_a}/ledger/combined"),
        Some(&member_jwt),
        Some(serde_json::json!({ "table_ids": [tid1, tid2] })),
    );
    assert_eq!(st_member, 403);

    // 5. Owner combines live + terminated accurately
    let (st_comb, comb) = http_json(
        addr,
        "POST",
        &format!("/v1/clubs/{cid_a}/ledger/combined"),
        Some(&owner_jwt),
        Some(serde_json::json!({ "table_ids": [tid1, tid2] })),
    );
    assert_eq!(st_comb, 200, "comb={comb}");
    assert_eq!(comb["table_count"], 2);
    assert_eq!(comb["has_live_tables"], true);
    assert_eq!(comb["total_buy_in"], 1200);
    assert_eq!(comb["total_chips_out"], 1200);
    let owner_row = comb["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["user_id"] == owner_id)
        .unwrap();
    assert_eq!(owner_row["chips_in"], 1200);
    assert_eq!(owner_row["tables_played"], 2);
    assert_eq!(owner_row["is_seated"], true);

    handle.shutdown();
}

#[test]
fn table_awards_and_host_rematch_contracts() {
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
    let billing = Arc::new(InMemoryBillingService::default());
    let wal = Arc::new(InMemoryWalStore::default());
    let history = Arc::new(InMemoryHistoryStore::default());

    let login = |phone: &str| -> (u64, String) {
        block_on(auth.request_phone_otp(phone, "127.0.0.1")).unwrap();
        let code = sms.last_otp_for(phone).unwrap();
        let sess = auth.verify_phone_otp(phone, &code, None).unwrap();
        auth.confirm_age_18_plus(sess.account.user_id).unwrap();
        let refreshed = auth.refresh_session(&sess.tokens.refresh_token).unwrap();
        (sess.account.user_id.0, refreshed.access_token)
    };
    let (host_id, host_jwt) = login("+14155550901");
    let (guest_id, guest_jwt) = login("+14155550902");
    let (_outsider_id, outsider_jwt) = login("+14155550903");
    block_on(billing.grant_starter_credits(
        poker_billing::UserId::from(host_id.to_string()),
        1_700_000_000,
    ))
    .unwrap();
    block_on(billing.grant_starter_credits(
        poker_billing::UserId::from(guest_id.to_string()),
        1_700_000_000,
    ))
    .unwrap();

    let services = ServerServices::from_concrete(
        Arc::clone(&auth) as Arc<dyn AuthPort>,
        clubs as Arc<dyn ClubPort>,
        ledger,
        billing as Arc<dyn BillingPort>,
        wal as Arc<dyn WalStore>,
        history,
    );
    let cfg = ServerConfig::local_dev("127.0.0.1:0");
    let handle = PokerServer::start_production(cfg, services, ProductionExtras::default()).unwrap();
    let addr = handle.local_addr();

    // 1. Standalone table with host + guest seated.
    let (st, created) = http_json(
        addr,
        "POST",
        "/v1/tables/standalone",
        Some(&host_jwt),
        Some(serde_json::json!({
            "table_name": "Friday Awards Game",
            "variant": "nlh",
            "max_seats": 6,
            "small_blind": 10,
            "big_blind": 20,
            "min_buyin": 400,
            "max_buyin": 2000,
            "allow_rabbit_hunt": true
        })),
    );
    assert_eq!(st, 201, "create table failed: {created}");
    let tid = created["table_id"].as_u64().unwrap();
    let room_code = created["room_code"].as_str().unwrap().to_owned();

    let (st_seat1, _) = http_json(
        addr,
        "POST",
        &format!("/v1/tables/{tid}/seat"),
        Some(&host_jwt),
        Some(serde_json::json!({ "seat": 0, "buyin": 1000 })),
    );
    assert_eq!(st_seat1, 200);
    let (st_seat2, _) = http_json(
        addr,
        "POST",
        &format!("/v1/tables/{room_code}/seat"),
        Some(&guest_jwt),
        Some(serde_json::json!({ "seat": 1, "buyin": 1000 })),
    );
    assert_eq!(st_seat2, 200);

    // 2. GET /v1/tables/{id}/awards: host allowed (200), outsider rejected (403).
    let (st_aw_host, aw_body) = http_json(
        addr,
        "GET",
        &format!("/v1/tables/{tid}/awards"),
        Some(&host_jwt),
        None,
    );
    assert_eq!(st_aw_host, 200, "awards failed: {aw_body}");
    assert_eq!(aw_body["table_id"], tid);
    assert_eq!(aw_body["table_name"], "Friday Awards Game");
    assert_eq!(aw_body["total_hands"], 0);
    assert_eq!(aw_body["awards"].as_array().unwrap().len(), 0);
    assert_eq!(aw_body["share_url"], "https://acekicker.app");
    assert!(aw_body.get("total_club_pool_chips").is_none());

    let (st_aw_out, _) = http_json(
        addr,
        "GET",
        &format!("/v1/tables/{tid}/awards"),
        Some(&outsider_jwt),
        None,
    );
    assert_eq!(st_aw_out, 403, "outsider must be rejected on awards");

    // 3. POST /v1/tables/{id}/rematch: non-host rejected (403), host succeeds (201).
    let (st_rm_guest, _) = http_json(
        addr,
        "POST",
        &format!("/v1/tables/{tid}/rematch"),
        Some(&guest_jwt),
        None,
    );
    assert_eq!(st_rm_guest, 403, "non-host must be rejected on rematch");

    let (st_rm_host, rm_body) = http_json(
        addr,
        "POST",
        &format!("/v1/tables/{tid}/rematch"),
        Some(&host_jwt),
        None,
    );
    assert_eq!(st_rm_host, 201, "host rematch failed: {rm_body}");
    let rematch_tid = rm_body["table_id"].as_u64().unwrap();
    assert_ne!(rematch_tid, tid);
    assert_eq!(rm_body["table_name"], "Friday Awards Game");
    assert_eq!(rm_body["invited_count"], 1);
    assert!(rm_body["room_code"].as_str().is_some());

    // 4. Tournament table rejected on rematch (400).
    let tourney_cfg = poker_core::TableConfig {
        variant: poker_core::Variant::Nlh,
        max_seats: 6,
        small_blind: 10,
        big_blind: 20,
        ante: 0,
        big_blind_ante: false,
        min_buyin: 400,
        max_buyin: 2_000,
        action_clock_ms: Some(15_000),
        timebank_initial_ms: 10_000,
        timebank_max_chips: 4,
        timebank_replenish_hands: 0,
        disconnect_grace_ms: 20_000,
        allow_utg_straddle: false,
        allow_mississippi_straddle: false,
        allow_run_it_twice: false,
        bomb_pot_rule: None,
        allow_rabbit_hunt: false,
        require_buyin_approval: false,
        club_pool_bps: 0,
        club_pool_cap_chips: 0,
        club_pool_no_flop_no_drop: true,
        tournament_mode: true,
    };
    let (tourney_tid, _) = block_on(handle.launch_standalone_table_async(
        poker_server::LaunchStandaloneTableRequest {
            host_id: poker_core::UserId(host_id),
            table_name: "Tourney Child Table".to_owned(),
            tier: poker_billing::TableTier::Standard,
            config: tourney_cfg,
            region: None,
        },
    ))
    .unwrap();
    let (st_rm_tourney, _) = http_json(
        addr,
        "POST",
        &format!("/v1/tables/{}/rematch", tourney_tid.0),
        Some(&host_jwt),
        None,
    );
    assert_eq!(st_rm_tourney, 400, "tournament table must reject rematch");

    handle.shutdown();
}
