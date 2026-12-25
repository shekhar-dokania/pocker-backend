//! Integration tests for Club Game Schedules & RSVPs (UX Delight Wave 3).

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;

use poker_auth::{AuthPort, AuthServiceConfig, InMemoryAuthService, MockOidcVerifier, MockSmsProvider};
use poker_billing::{BillingPort, InMemoryBillingService};
use poker_clubs::{ClubLimitsConfig, InMemoryClubService};
use poker_history::InMemoryHistoryStore;
use poker_ledger::InMemoryClubLedger;
use poker_server::{
    block_on, now_ms, PokerServer, ProductionExtras, ServerConfig, ServerServices,
};
use poker_wal::{InMemoryWalStore, WalStore};
use serde_json::{json, Value};

struct TestEnv {
    addr: SocketAddr,
    auth: Arc<InMemoryAuthService<MockSmsProvider, MockOidcVerifier>>,
    sms: Arc<MockSmsProvider>,
    clubs: Arc<InMemoryClubService<InMemoryAuthService<MockSmsProvider, MockOidcVerifier>>>,
    billing: Arc<InMemoryBillingService>,
    _handle: poker_server::ServerHandle,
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
        let handle = PokerServer::start_production(cfg, services, ProductionExtras::default())
            .expect("start server");
        let addr = handle.local_addr();
        Self {
            addr,
            auth,
            sms,
            clubs,
            billing,
            _handle: handle,
        }
    }

    fn create_user(&self, phone: &str, name: &str, ip: &str) -> (poker_auth::UserId, String) {
        block_on(self.auth.request_phone_otp(phone, ip)).expect("otp req");
        let code = self.sms.last_otp_for(phone).expect("otp code");
        let res = self
            .auth
            .verify_phone_otp(phone, &code, Some(name))
            .expect("verify otp");
        let uid = res.account.user_id;
        self.auth.confirm_age_18_plus(uid).expect("age confirm");
        (uid, res.tokens.access_token)
    }

    fn http_json(
        &self,
        method: &str,
        path: &str,
        token: Option<&str>,
        body: Option<&Value>,
    ) -> (u16, Value) {
        let mut stream = TcpStream::connect(self.addr).expect("connect");
        let body_str = body.map(|v| v.to_string()).unwrap_or_default();
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
            body_str.len()
        );
        if let Some(tok) = token {
            req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
        }
        req.push_str("\r\n");
        req.push_str(&body_str);
        stream.write_all(req.as_bytes()).expect("write");

        let mut reader = BufReader::new(stream);
        let mut status_line = String::new();
        reader.read_line(&mut status_line).expect("status line");
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .expect("status code");

        let mut content_length = 0usize;
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).expect("header line");
            if line == "\r\n" || line == "\n" || line.is_empty() {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("content-length") {
                    content_length = v.trim().parse().unwrap_or(0);
                }
            }
        }
        let mut buf = vec![0u8; content_length];
        if content_length > 0 {
            reader.read_exact(&mut buf).expect("read body");
        }
        let parsed = if buf.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&buf).unwrap_or(Value::Null)
        };
        (status, parsed)
    }
}

#[test]
fn club_schedules_lifecycle_rbac_and_tenant_isolation() {
    let env = TestEnv::new();
    let (owner_id, owner_tok) = env.create_user("+919876500001", "Owner", "127.0.0.1");
    let (member_id, member_tok) = env.create_user("+919876500002", "Member", "127.0.0.2");
    let (_outsider_id, outsider_tok) = env.create_user("+919876500003", "Outsider", "127.0.0.3");
    let (other_owner_id, other_owner_tok) =
        env.create_user("+919876500004", "OtherOwner", "127.0.0.4");

    let (club_a_info, _invite_a) =
        block_on(env.clubs.create_club(owner_id, "Club Alpha", "Owner")).expect("create club A");
    let club_a = club_a_info.club_id;
    let (club_b_info, _invite_b) =
        block_on(env.clubs.create_club(other_owner_id, "Club Beta", "OtherOwner"))
            .expect("create club B");
    let club_b = club_b_info.club_id;

    let invite = env
        .clubs
        .create_invite_link(
            club_a,
            owner_id,
            poker_clubs::InviteApprovalMode::AutoApprove {
                expires_at: None,
                max_uses: Some(5),
            },
        )
        .expect("invite");
    let _join = block_on(env.clubs.redeem_invite(&invite.code, member_id, "Member")).expect("join");

    let start_ms = now_ms() as i64 + 3_600_000;
    let create_body = json!({
        "title": "Friday Play Chips NLH",
        "variant": "NLH",
        "small_blind": 10,
        "big_blind": 20,
        "max_seats": 6,
        "scheduled_start_ms": start_ms,
        "recurrence": "weekly"
    });

    // Non-member cannot list, create, or RSVP.
    let (st, _) = env.http_json(
        "GET",
        &format!("/v1/clubs/{}/schedules", club_a.0),
        Some(&outsider_tok),
        None,
    );
    assert_eq!(st, 403);

    // Regular member cannot create or delete.
    let (st, _) = env.http_json(
        "POST",
        &format!("/v1/clubs/{}/schedules", club_a.0),
        Some(&member_tok),
        Some(&create_body),
    );
    assert_eq!(st, 403);

    // Owner creates schedule -> 201
    let (st, created) = env.http_json(
        "POST",
        &format!("/v1/clubs/{}/schedules", club_a.0),
        Some(&owner_tok),
        Some(&create_body),
    );
    assert_eq!(st, 201, "create failed: {created}");
    let sched_id = created["schedule"]["id"].as_i64().expect("schedule id");
    assert_eq!(created["schedule"]["club_id"], club_a.0);
    assert_eq!(created["schedule"]["can_manage"], true);
    assert_eq!(created["schedule"]["in_count"], 0);

    // Member lists schedules -> sees can_manage=false
    let (st, list) = env.http_json(
        "GET",
        &format!("/v1/clubs/{}/schedules", club_a.0),
        Some(&member_tok),
        None,
    );
    assert_eq!(st, 200);
    let arr = list["schedules"].as_array().expect("schedules array");
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["can_manage"], false);
    assert!(arr[0]["viewer_rsvp"].is_null());

    // Member RSVPs "in" -> 200
    let (st, rsvp) = env.http_json(
        "POST",
        &format!("/v1/clubs/{}/schedules/{sched_id}/rsvp", club_a.0),
        Some(&member_tok),
        Some(&json!({ "status": "in" })),
    );
    assert_eq!(st, 200, "rsvp failed: {rsvp}");
    assert_eq!(rsvp["schedule"]["in_count"], 1);
    assert_eq!(rsvp["schedule"]["viewer_rsvp"], "in");

    // Non-member cannot RSVP -> 403
    let (st, _) = env.http_json(
        "POST",
        &format!("/v1/clubs/{}/schedules/{sched_id}/rsvp", club_a.0),
        Some(&outsider_tok),
        Some(&json!({ "status": "in" })),
    );
    assert_eq!(st, 403);

    // Cross-club tenant mismatch on RSVP and DELETE -> 404
    let (st, _) = env.http_json(
        "POST",
        &format!("/v1/clubs/{}/schedules/{sched_id}/rsvp", club_b.0),
        Some(&other_owner_tok),
        Some(&json!({ "status": "in" })),
    );
    assert_eq!(st, 404);

    let (st, _) = env.http_json(
        "DELETE",
        &format!("/v1/clubs/{}/schedules/{sched_id}", club_b.0),
        Some(&other_owner_tok),
        None,
    );
    assert_eq!(st, 404);

    // Regular member cannot cancel -> 403
    let (st, _) = env.http_json(
        "DELETE",
        &format!("/v1/clubs/{}/schedules/{sched_id}", club_a.0),
        Some(&member_tok),
        None,
    );
    assert_eq!(st, 403);

    // Owner cancels -> 200 { cancelled: true }
    let (st, del) = env.http_json(
        "DELETE",
        &format!("/v1/clubs/{}/schedules/{sched_id}", club_a.0),
        Some(&owner_tok),
        None,
    );
    assert_eq!(st, 200);
    assert_eq!(del["cancelled"], true);

    // Cancelled schedule disappears from list
    let (st, list_after) = env.http_json(
        "GET",
        &format!("/v1/clubs/{}/schedules", club_a.0),
        Some(&owner_tok),
        None,
    );
    assert_eq!(st, 200);
    assert_eq!(list_after["schedules"].as_array().unwrap().len(), 0);
}

#[test]
fn launch_club_table_links_schedule_and_terminate_archives_once() {
    let env = TestEnv::new();
    let (owner_uid, owner_tok) = env.create_user("+919876500101", "SchedLaunchOwner", "127.0.0.10");
    let (other_uid, other_tok) = env.create_user("+919876500102", "SchedLaunchOther", "127.0.0.11");
    let _ = block_on(env.billing.grant_starter_credits(
        poker_billing::UserId::from(owner_uid.0.to_string()),
        now_ms() / 1_000,
    ));
    let _ = block_on(env.billing.grant_starter_credits(
        poker_billing::UserId::from(other_uid.0.to_string()),
        now_ms() / 1_000,
    ));
    let (club_a_info, _) =
        block_on(env.clubs.create_club(owner_uid, "Launch Club A", "SchedLaunchOwner"))
            .expect("create club A");
    let club_a = club_a_info.club_id;
    let (club_b_info, _) =
        block_on(env.clubs.create_club(other_uid, "Launch Club B", "SchedLaunchOther"))
            .expect("create club B");
    let club_b = club_b_info.club_id;

    let start_ms = now_ms() as i64 + 30 * 60_000;
    let (st, created) = env.http_json(
        "POST",
        &format!("/v1/clubs/{}/schedules", club_a.0),
        Some(&owner_tok),
        Some(&json!({
            "title": "Tonight Once Game",
            "variant": "NLH",
            "small_blind": 10,
            "big_blind": 20,
            "max_seats": 6,
            "scheduled_start_ms": start_ms,
            "recurrence": "once",
            "timezone": "UTC",
        })),
    );
    assert_eq!(st, 201, "create: {created}");
    let sched_id = created["schedule"]["id"].as_i64().unwrap();

    // Cross-club table launch must NOT link club A's schedule.
    let (st, other_table) = env.http_json(
        "POST",
        "/v1/tables/club",
        Some(&other_tok),
        Some(&json!({
            "club_id": club_b.0,
            "table_name": "Wrong Club Table",
            "variant": "Nlh",
            "max_seats": 6,
            "small_blind": 10,
            "big_blind": 20,
            "min_buyin": 400,
            "max_buyin": 2000,
            "schedule_id": sched_id,
        })),
    );
    assert_eq!(st, 201, "other table: {other_table}");
    let (_, list_cross) = env.http_json(
        "GET",
        &format!("/v1/clubs/{}/schedules", club_a.0),
        Some(&owner_tok),
        None,
    );
    assert!(list_cross["schedules"][0]["launched_table_id"].is_null());

    // Same-club launch links schedule -> launched_table_id populated.
    let (st, launched) = env.http_json(
        "POST",
        "/v1/tables/club",
        Some(&owner_tok),
        Some(&json!({
            "club_id": club_a.0,
            "table_name": "Tonight Once Game",
            "variant": "Nlh",
            "max_seats": 6,
            "small_blind": 10,
            "big_blind": 20,
            "min_buyin": 400,
            "max_buyin": 2000,
            "schedule_id": sched_id,
        })),
    );
    assert_eq!(st, 201, "launch: {launched}");
    let table_id = launched["table_id"].as_u64().unwrap();

    let (st, list_live) = env.http_json(
        "GET",
        &format!("/v1/clubs/{}/schedules", club_a.0),
        Some(&owner_tok),
        None,
    );
    assert_eq!(st, 200);
    assert_eq!(list_live["schedules"][0]["launched_table_id"], table_id);

    // Terminating the linked table archives the one-time schedule immediately.
    let (st, term) = env.http_json(
        "DELETE",
        &format!("/v1/tables/{table_id}"),
        Some(&owner_tok),
        None,
    );
    assert_eq!(st, 200, "terminate: {term}");
    assert_eq!(term["terminated"], true);

    let (st, list_done) = env.http_json(
        "GET",
        &format!("/v1/clubs/{}/schedules", club_a.0),
        Some(&owner_tok),
        None,
    );
    assert_eq!(st, 200);
    assert_eq!(list_done["schedules"].as_array().unwrap().len(), 0);
}
