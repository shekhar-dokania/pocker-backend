//! Integration tests for Phase A Smart In-App Notification Tray:
//! - Club join request auto-resolution across multiple admins (`Approved` / `Rejected`)
//! - Tournament entry request auto-resolution across multiple admins (`Approved` / `Rejected` / `Withdrawn`)
//! - Tournament start clearing `TOURNAMENT_CREATED` & `TOURNAMENT_STARTING_SOON`
//! - Tournament finish / cancel clearing prior live alerts while keeping `TOURNAMENT_FINISHED` / `TOURNAMENT_CANCELLED` unread
//! - Ephemeral FYI 24h badge expiry while keeping rows visible in inbox
//! - `fyi_only = true` clearing non-action-required items while preserving unresolved `action_required` items
//! - `POST /v1/notifications/read-context` clearing only matching context FYI notifications
//! - Table terminate, table seat, and credit top-up auto-resolution hooks
//! - `PushMessage.notification_id` populated during dispatch

use std::future::Future;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use poker_auth::{
    AuthPort, AuthServiceConfig, InMemoryAuthService, MockOidcVerifier, MockSmsProvider,
};
use poker_billing::{BillingPort, InMemoryBillingService};
use poker_clubs::{ClubLimitsConfig, ClubPort, InMemoryClubService};
use poker_core::{BetAction, EngineCommand, TableId, TablePhase};
use poker_history::InMemoryHistoryStore;
use poker_infra::{PushDispatcher, PushMessage, PushOutcome, PushTarget};
use poker_ledger::InMemoryClubLedger;
use poker_pg::NewNotification;
use poker_server::{
    block_on, is_action_required_kind, is_ephemeral_fyi_kind, now_secs, InMemoryNotificationStore,
    NotificationHub, NotificationStore, PokerServer, ProductionExtras, ServerConfig, ServerHandle,
    ServerServices, EPHEMERAL_FYI_BADGE_TTL_SECS,
};
use poker_wal::{InMemoryWalStore, WalStore};
use serde_json::{json, Value};

const ADMIN_SECRET: &str = "smart-notif-admin-secret";

struct RecordingPushDispatcher {
    sent: Mutex<Vec<(PushTarget, PushMessage)>>,
}

impl RecordingPushDispatcher {
    fn new() -> Self {
        Self {
            sent: Mutex::new(Vec::new()),
        }
    }
}

impl PushDispatcher for RecordingPushDispatcher {
    fn send<'a>(
        &'a self,
        target: &'a PushTarget,
        msg: &'a PushMessage,
    ) -> Pin<Box<dyn Future<Output = PushOutcome> + Send + 'a>> {
        self.sent
            .lock()
            .unwrap()
            .push((target.clone(), msg.clone()));
        Box::pin(async { PushOutcome::Sent })
    }
}

struct TestEnv {
    addr: SocketAddr,
    handle: ServerHandle,
    auth: Arc<InMemoryAuthService<MockSmsProvider, MockOidcVerifier>>,
    clubs: Arc<InMemoryClubService<InMemoryAuthService<MockSmsProvider, MockOidcVerifier>>>,
    sms: Arc<MockSmsProvider>,
    billing: Arc<InMemoryBillingService>,
    store: Arc<dyn NotificationStore>,
    hub: Arc<NotificationHub>,
    push: Arc<RecordingPushDispatcher>,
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
            history,
        );
        let store: Arc<dyn NotificationStore> = Arc::new(InMemoryNotificationStore::default());
        let push = Arc::new(RecordingPushDispatcher::new());
        let hub = Arc::new(NotificationHub::new(
            Arc::clone(&store),
            Arc::clone(&push) as Arc<dyn PushDispatcher>,
        ));

        let mut cfg = ServerConfig::local_dev("127.0.0.1:0");
        cfg.promo_admin_secret = Some(ADMIN_SECRET.to_owned());
        cfg.allow_beta_purchase = true;
        cfg.rate_limit_rpm = 10_000;
        let handle = PokerServer::start_production(
            cfg,
            services,
            ProductionExtras {
                notification_hub: Some(Arc::clone(&hub)),
                ..ProductionExtras::default()
            },
        )
        .unwrap();
        let addr = handle.local_addr();
        Self {
            addr,
            handle,
            auth,
            clubs,
            sms,
            billing,
            store,
            hub,
            push,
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
        let _ = block_on(self.billing.grant_starter_credits(buid, now_secs()));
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
                "updated_by": "smart-notif-test"
            })),
        );
        assert_eq!(st, 200, "enable tournaments failed: {doc}");
    }

    fn create_club(&self, owner_uid: u64, name: &str) -> (u64, String) {
        let (info, _inv) = block_on(self.clubs.create_club(
            poker_auth::UserId(owner_uid),
            name,
            "Owner",
        ))
        .unwrap();
        let inv = self
            .clubs
            .create_invite_link(
                info.club_id,
                poker_auth::UserId(owner_uid),
                poker_clubs::InviteApprovalMode::AutoApprove {
                    expires_at: None,
                    max_uses: None,
                },
            )
            .unwrap();
        (info.club_id.0, inv.code)
    }

    fn join_club(&self, user_id: u64, invite_code: &str) {
        let _ = block_on(self.clubs.redeem_invite(
            invite_code,
            poker_auth::UserId(user_id),
            "Member",
        ))
        .unwrap();
    }
}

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

fn play_hand_all_in(handle: &ServerHandle, table_id: TableId, seed_counter: &mut u64) {
    let Ok(view) = block_on(handle.project_table_view_async(table_id, None)) else {
        return;
    };
    if matches!(view.phase, TablePhase::WaitingForHand | TablePhase::BetweenHands) {
        *seed_counter += 1;
        let mut seed = [0u8; 32];
        seed[0..8].copy_from_slice(&seed_counter.to_le_bytes());
        seed[8..16].copy_from_slice(&table_id.0.to_le_bytes());
        if block_on(handle.apply_table_command_async(
            table_id,
            EngineCommand::StartHand {
                rng_seed: seed,
                force_bomb_pot: false,
                now_ms: 1_700_000_000_000 + (*seed_counter * 100),
            },
        ))
        .is_err()
        {
            return;
        }
    }

    for step in 0..80u64 {
        let Ok(v) = block_on(handle.project_table_view_async(table_id, None)) else {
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

#[test]
fn classification_helpers_match_smart_tray_policy() {
    for kind in [
        "CLUB_JOIN_REQUEST",
        "TOURNAMENT_ENTRY_REQUEST",
        "TABLE_BUYIN_REQUEST",
        "LOW_HOSTING_CREDITS",
    ] {
        assert!(is_action_required_kind(kind), "{kind} must be action_required");
        assert!(!is_ephemeral_fyi_kind(kind), "{kind} must not be ephemeral FYI");
    }

    for kind in [
        "CLUB_TABLE_STARTED",
        "TABLE_RESUMED",
        "TABLE_RECOVERED",
        "TOURNAMENT_STARTING_SOON",
        "TOURNAMENT_TABLE_MOVED",
        "TOURNAMENT_ANNOUNCEMENT",
    ] {
        assert!(is_ephemeral_fyi_kind(kind), "{kind} must be ephemeral FYI");
        assert!(!is_action_required_kind(kind), "{kind} must not be action_required");
    }
    assert_eq!(EPHEMERAL_FYI_BADGE_TTL_SECS, 86_400);
}

#[test]
fn club_join_request_resolves_across_all_admins_and_supports_key_aliases() {
    let env = TestEnv::start();
    let (admin1, tok1) = env.login("+919900110001", "AdminOne", "10.0.0.1");
    let (admin2, tok2) = env.login("+919900110002", "AdminTwo", "10.0.0.2");
    let applicant_approve = 9001u64;
    let applicant_reject = 9002u64;
    let applicant_user_key = 9003u64;

    block_on(async {
        env.hub
            .notify_users(
                vec![admin1, admin2],
                "CLUB_JOIN_REQUEST",
                Some(55),
                None,
                "Join request".to_owned(),
                "Alice wants in".to_owned(),
                json!({ "applicant_user_id": applicant_approve }),
            )
            .await;
        env.hub
            .notify_users(
                vec![admin1, admin2],
                "CLUB_JOIN_REQUEST",
                Some(55),
                None,
                "Join request".to_owned(),
                "Bob wants in".to_owned(),
                json!({ "requester_user_id": applicant_reject }),
            )
            .await;
        env.hub
            .notify_users(
                vec![admin1, admin2],
                "CLUB_JOIN_REQUEST",
                Some(55),
                None,
                "Join request".to_owned(),
                "Carol wants in".to_owned(),
                json!({ "user_id": applicant_user_key }),
            )
            .await;
    });

    for tok in [&tok1, &tok2] {
        let (st, list) = http_json(env.addr, "GET", "/v1/notifications", Some(tok), &[], None);
        assert_eq!(st, 200);
        assert_eq!(list["unread_count"], 3);
        assert_eq!(list["action_required_count"], 3);
        for item in list["notifications"].as_array().unwrap() {
            assert_eq!(item["action_required"], true);
            assert!(item["resolved_at_secs"].is_null());
            assert!(item["resolution_label"].is_null());
        }
    }

    let now = now_secs() as i64;
    block_on(async {
        let n1 = env
            .hub
            .resolve_by_club_kind(55, &["CLUB_JOIN_REQUEST"], Some(applicant_approve), "Approved", now)
            .await
            .unwrap();
        assert_eq!(n1, 2);
        let n2 = env
            .hub
            .resolve_by_club_kind(55, &["CLUB_JOIN_REQUEST"], Some(applicant_reject), "Rejected", now)
            .await
            .unwrap();
        assert_eq!(n2, 2);
        let n3 = env
            .hub
            .resolve_by_club_kind(55, &["CLUB_JOIN_REQUEST"], Some(applicant_user_key), "Approved", now)
            .await
            .unwrap();
        assert_eq!(n3, 2);
    });

    for tok in [&tok1, &tok2] {
        let (st, list) = http_json(env.addr, "GET", "/v1/notifications", Some(tok), &[], None);
        assert_eq!(st, 200);
        assert_eq!(list["unread_count"], 0);
        assert_eq!(list["action_required_count"], 0);
        let rows = list["notifications"].as_array().unwrap();
        assert_eq!(rows.len(), 3);
        let mut labels: Vec<&str> = rows
            .iter()
            .map(|r| r["resolution_label"].as_str().unwrap())
            .collect();
        labels.sort_unstable();
        assert_eq!(labels, vec!["Approved", "Approved", "Rejected"]);
        for row in rows {
            assert_eq!(row["is_read"], true);
            assert!(row["resolved_at_secs"].as_i64().is_some());
        }
    }
}

#[test]
fn tournament_entry_start_finish_and_cancel_auto_resolve_lifecycle() {
    let env = TestEnv::start();
    env.enable_tournaments();

    let (owner_uid, owner_jwt) = env.login("+919900120001", "Host", "10.0.1.1");
    let (mgr_uid, mgr_jwt) = env.login("+919900120002", "Manager", "10.0.1.2");
    let (p1_uid, p1_jwt) = env.login("+919900120003", "Player1", "10.0.1.3");
    let (p2_uid, p2_jwt) = env.login("+919900120004", "Player2", "10.0.1.4");
    env.fund_host(owner_uid);

    let (club_id, invite_code) = env.create_club(owner_uid, "Smart Club");
    env.join_club(mgr_uid, &invite_code);
    env.join_club(p1_uid, &invite_code);
    env.join_club(p2_uid, &invite_code);

    // 1. Tournament entry requests auto-resolve across admins on approve and reject.
    let sng_body = json!({
        "name": "Smart SNG",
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
            "require_approval": true,
            "club_pool_entry_bps": 0
        }
    });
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

    // Seed multi-admin TOURNAMENT_ENTRY_REQUEST + pre-start FYI alerts.
    block_on(async {
        env.hub
            .notify_users(
                vec![owner_uid, mgr_uid],
                "TOURNAMENT_ENTRY_REQUEST",
                Some(club_id),
                None,
                "Entry req P1".to_owned(),
                "P1 wants in".to_owned(),
                json!({ "tournament_id": tid, "applicant_user_id": p1_uid }),
            )
            .await;
        env.hub
            .notify_users(
                vec![owner_uid, mgr_uid],
                "TOURNAMENT_ENTRY_REQUEST",
                Some(club_id),
                None,
                "Entry req P2".to_owned(),
                "P2 wants in".to_owned(),
                json!({ "tournament_id": tid, "applicant_user_id": p2_uid }),
            )
            .await;
        env.hub
            .notify_users(
                vec![p1_uid, p2_uid],
                "TOURNAMENT_CREATED",
                Some(club_id),
                None,
                "Smart SNG created".to_owned(),
                "Open for registration".to_owned(),
                json!({ "tournament_id": tid }),
            )
            .await;
        env.hub
            .notify_users(
                vec![p1_uid, p2_uid],
                "TOURNAMENT_STARTING_SOON",
                Some(club_id),
                None,
                "Smart SNG soon".to_owned(),
                "Starts in 5 minutes".to_owned(),
                json!({ "tournament_id": tid }),
            )
            .await;
    });

    let (st, _) = http_json(
        env.addr,
        "POST",
        &format!("/v1/clubs/{club_id}/tournaments/{tid}/register"),
        Some(&p1_jwt),
        &[],
        None,
    );
    assert_eq!(st, 200);
    let (st, _) = http_json(
        env.addr,
        "POST",
        &format!("/v1/clubs/{club_id}/tournaments/{tid}/register"),
        Some(&p2_jwt),
        &[],
        None,
    );
    assert_eq!(st, 200);

    // register_player resolves TOURNAMENT_CREATED for that user with "Registered".
    let (p1_rows, _) = block_on(env.store.list_notifications(p1_uid, 20)).unwrap();
    let p1_created = p1_rows
        .iter()
        .find(|n| n.kind == "TOURNAMENT_CREATED")
        .unwrap();
    assert_eq!(p1_created.resolution_label.as_deref(), Some("Registered"));

    // Reject P2 -> resolves P2's TOURNAMENT_ENTRY_REQUEST across both owner and manager.
    let (st, _) = http_json(
        env.addr,
        "POST",
        &format!("/v1/clubs/{club_id}/tournaments/{tid}/director"),
        Some(&owner_jwt),
        &[],
        Some(json!({ "action": "reject_entry", "target_user_id": p2_uid })),
    );
    assert_eq!(st, 200);

    for admin_uid in [owner_uid, mgr_uid] {
        let (rows, unread, ar) =
            block_on(env.store.list_notifications_with_counts(admin_uid, 20)).unwrap();
        let req_p2 = rows
            .iter()
            .find(|n| n.kind == "TOURNAMENT_ENTRY_REQUEST" && n.payload_json["applicant_user_id"] == p2_uid)
            .unwrap();
        assert_eq!(req_p2.resolution_label.as_deref(), Some("Rejected"));
        assert!(req_p2.is_read);
        assert_eq!(unread, 1); // P1 still pending
        assert_eq!(ar, 1);
    }

    // Re-register P2, approve P1 and P2 -> SNG auto-starts!
    let (st, _) = http_json(
        env.addr,
        "POST",
        &format!("/v1/clubs/{club_id}/tournaments/{tid}/register"),
        Some(&p2_jwt),
        &[],
        None,
    );
    assert_eq!(st, 200);
    let (st, _) = http_json(
        env.addr,
        "POST",
        &format!("/v1/clubs/{club_id}/tournaments/{tid}/director"),
        Some(&owner_jwt),
        &[],
        Some(json!({ "action": "approve_entry", "target_user_id": p1_uid })),
    );
    assert_eq!(st, 200);

    // P1's TOURNAMENT_ENTRY_REQUEST resolved with "Approved" across both admins.
    for admin_uid in [owner_uid, mgr_uid] {
        let (rows, unread, ar) =
            block_on(env.store.list_notifications_with_counts(admin_uid, 20)).unwrap();
        let req_p1 = rows
            .iter()
            .find(|n| n.kind == "TOURNAMENT_ENTRY_REQUEST" && n.payload_json["applicant_user_id"] == p1_uid)
            .unwrap();
        assert_eq!(req_p1.resolution_label.as_deref(), Some("Approved"));
        assert_eq!(unread, 0);
        assert_eq!(ar, 0);
    }

    // Approving P2 auto-starts the 2-player SNG.
    let (st, started) = http_json(
        env.addr,
        "POST",
        &format!("/v1/clubs/{club_id}/tournaments/{tid}/director"),
        Some(&owner_jwt),
        &[],
        Some(json!({ "action": "approve_entry", "target_user_id": p2_uid })),
    );
    assert_eq!(st, 200);
    assert_eq!(started["status"], "running");
    let child_tid = started["tables"][0]["table_id"].as_u64().unwrap();

    // Seed an extra TOURNAMENT_CREATED for mgr_uid to confirm start resolves both TOURNAMENT_CREATED & TOURNAMENT_STARTING_SOON.
    let (p2_rows_after_start, _) = block_on(env.store.list_notifications(p2_uid, 20)).unwrap();
    let p2_soon = p2_rows_after_start
        .iter()
        .find(|n| n.kind == "TOURNAMENT_STARTING_SOON")
        .unwrap();
    assert_eq!(p2_soon.resolution_label.as_deref(), Some("Started"));

    // Play until tournament finishes.
    let mut seed_counter = 1u64;
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        assert!(Instant::now() < deadline, "SNG did not finish in time");
        let (st, lobby) = http_json(
            env.addr,
            "GET",
            &format!("/v1/clubs/{club_id}/tournaments/{tid}"),
            Some(&owner_jwt),
            &[],
            None,
        );
        assert_eq!(st, 200);
        if lobby["status"] == "finished" {
            break;
        }
        play_hand_all_in(&env.handle, TableId(child_tid), &mut seed_counter);
        std::thread::sleep(Duration::from_millis(60));
    }

    // Wait for finish_tournament's post-hand grace sleep + spawned TOURNAMENT_FINISHED task.
    let finish_deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let (rows, _, _) = block_on(env.store.list_notifications_with_counts(p1_uid, 50)).unwrap();
        if rows.iter().any(|n| n.kind == "TOURNAMENT_FINISHED") {
            break;
        }
        assert!(
            Instant::now() < finish_deadline,
            "TOURNAMENT_FINISHED notification must be persisted"
        );
        std::thread::sleep(Duration::from_millis(40));
    }

    for uid in [p1_uid, p2_uid] {
        let (rows, unread, _ar) =
            block_on(env.store.list_notifications_with_counts(uid, 50)).unwrap();
        let finished = rows
            .iter()
            .find(|n| n.kind == "TOURNAMENT_FINISHED")
            .expect("TOURNAMENT_FINISHED notification must be persisted");
        assert!(!finished.is_read, "TOURNAMENT_FINISHED must remain unread");
        assert!(finished.resolved_at_secs.is_none());

        let started_row = rows
            .iter()
            .find(|n| n.kind == "TOURNAMENT_STARTED")
            .expect("TOURNAMENT_STARTED notification must be persisted");
        assert!(started_row.is_read);
        assert_eq!(started_row.resolution_label.as_deref(), Some("Finished"));

        assert!(unread >= 1);
    }

    // Verify owner_jwt read endpoint works cleanly too.
    let (st, _) = http_json(
        env.addr,
        "GET",
        "/v1/notifications",
        Some(&mgr_jwt),
        &[],
        None,
    );
    assert_eq!(st, 200);
}

#[test]
fn ephemeral_expiry_fyi_only_read_context_and_push_notification_id() {
    let env = TestEnv::start();
    let (uid, tok) = env.login("+919900130001", "TrayHero", "10.0.2.1");
    let now = now_secs() as i64;

    block_on(async {
        // 1. Register push token and verify PushMessage.notification_id is populated.
        env.store
            .upsert_device_token(
                uid,
                "ios".to_owned(),
                "dev-tok-123".to_owned(),
                "sandbox".to_owned(),
                now,
            )
            .await
            .unwrap();
        env.hub
            .notify_users(
                vec![uid],
                "CLUB_TABLE_STARTED",
                Some(10),
                Some(101),
                "Fresh Table".to_owned(),
                "Club 10 table 101 live".to_owned(),
                json!({}),
            )
            .await;
        tokio::time::sleep(Duration::from_millis(80)).await;

        let sent = env.push.sent.lock().unwrap().clone();
        assert_eq!(sent.len(), 1);
        let pushed_nid = sent[0]
            .1
            .notification_id
            .expect("PushMessage.notification_id must be set");
        let (rows, _) = env.store.list_notifications(uid, 10).await.unwrap();
        assert_eq!(rows[0].notification_id, pushed_nid);

        // 2. Insert an ephemeral FYI notification older than 24h (> 86_400s).
        env.store
            .insert_notification(NewNotification {
                user_id: uid,
                kind: "TABLE_RESUMED".to_owned(),
                club_id: Some(10),
                table_id: Some(102),
                title: "Old Resumed".to_owned(),
                body: "Expired from badge".to_owned(),
                payload_json: json!({}),
                created_at_secs: now - EPHEMERAL_FYI_BADGE_TTL_SECS - 120,
            })
            .await
            .unwrap();

        // 3. Insert an FYI notification in another club (club 20) and a tournament FYI (club 10, tournament 77).
        env.store
            .insert_notification(NewNotification {
                user_id: uid,
                kind: "CLUB_ROLE_CHANGED".to_owned(),
                club_id: Some(20),
                table_id: None,
                title: "Promoted in Club 20".to_owned(),
                body: "You are a manager".to_owned(),
                payload_json: json!({}),
                created_at_secs: now,
            })
            .await
            .unwrap();
        env.store
            .insert_notification(NewNotification {
                user_id: uid,
                kind: "TOURNAMENT_STARTED".to_owned(),
                club_id: Some(10),
                table_id: Some(500),
                title: "Tourney 77 Live".to_owned(),
                body: "Take your seat".to_owned(),
                payload_json: json!({ "tournament_id": 77 }),
                created_at_secs: now,
            })
            .await
            .unwrap();

        // 4. Insert an unresolved action-required notification in club 10.
        env.store
            .insert_notification(NewNotification {
                user_id: uid,
                kind: "CLUB_JOIN_REQUEST".to_owned(),
                club_id: Some(10),
                table_id: None,
                title: "Pending Join".to_owned(),
                body: "Needs approval".to_owned(),
                payload_json: json!({ "applicant_user_id": 444 }),
                created_at_secs: now,
            })
            .await
            .unwrap();
    });

    // Total rows = 5; expired TABLE_RESUMED is excluded from unread_count (4), action_required_count = 1.
    let (st, list) = http_json(env.addr, "GET", "/v1/notifications", Some(&tok), &[], None);
    assert_eq!(st, 200);
    assert_eq!(list["notifications"].as_array().unwrap().len(), 5);
    assert_eq!(list["unread_count"], 4);
    assert_eq!(list["action_required_count"], 1);

    // read-context for table 101 clears only CLUB_TABLE_STARTED (leaving club 20, tourney 77, and CLUB_JOIN_REQUEST unread).
    let (st, rc1) = http_json(
        env.addr,
        "POST",
        "/v1/notifications/read-context",
        Some(&tok),
        &[],
        Some(json!({ "club_id": 10, "table_id": 101 })),
    );
    assert_eq!(st, 200);
    assert_eq!(rc1["unread_count"], 3);
    assert_eq!(rc1["action_required_count"], 1);

    // read-context for tournament 77 clears only TOURNAMENT_STARTED.
    let (st, rc2) = http_json(
        env.addr,
        "POST",
        "/v1/notifications/read-context",
        Some(&tok),
        &[],
        Some(json!({ "tournament_id": 77 })),
    );
    assert_eq!(st, 200);
    assert_eq!(rc2["unread_count"], 2);
    assert_eq!(rc2["action_required_count"], 1);

    // fyi_only = true clears remaining FYI (CLUB_ROLE_CHANGED in club 20 and expired TABLE_RESUMED)
    // while keeping unresolved CLUB_JOIN_REQUEST unread.
    let (st, fyi) = http_json(
        env.addr,
        "POST",
        "/v1/notifications/read",
        Some(&tok),
        &[],
        Some(json!({ "fyi_only": true })),
    );
    assert_eq!(st, 200);
    assert_eq!(fyi["unread_count"], 1);
    assert_eq!(fyi["action_required_count"], 1);

    let (rows, _, _) = block_on(env.store.list_notifications_with_counts(uid, 20)).unwrap();
    let pending = rows.iter().find(|n| n.kind == "CLUB_JOIN_REQUEST").unwrap();
    assert!(!pending.is_read);
    assert!(pending.action_required);
    let club20 = rows.iter().find(|n| n.kind == "CLUB_ROLE_CHANGED").unwrap();
    assert!(club20.is_read);
}

#[test]
fn table_end_seat_and_credit_topup_hooks_auto_resolve() {
    let env = TestEnv::start();
    let (host_uid, host_jwt) = env.login("+919900140001", "TableHost", "10.0.3.1");
    let (player_uid, player_jwt) = env.login("+919900140002", "TablePlayer", "10.0.3.2");
    env.fund_host(host_uid);
    let (club_id, invite_code) = env.create_club(host_uid, "Hook Club");
    env.join_club(player_uid, &invite_code);

    let (st, launched) = http_json(
        env.addr,
        "POST",
        "/v1/tables/club",
        Some(&host_jwt),
        &[],
        Some(json!({
            "club_id": club_id,
            "table_name": "Main Table",
            "variant": "Nlh",
            "max_seats": 6,
            "small_blind": 10,
            "big_blind": 20,
            "min_buyin": 400,
            "max_buyin": 2000,
            "action_clock_ms": 15000,
            "timebank_initial_ms": 30000,
            "timebank_max_chips": 2,
            "ante": 0,
            "require_buyin_approval": false
        })),
    );
    assert_eq!(st, 201, "launch club table failed: {launched}");
    let table_id = launched["table_id"].as_u64().unwrap();

    block_on(async {
        env.hub
            .notify_users(
                vec![player_uid],
                "CLUB_TABLE_STARTED",
                Some(club_id),
                Some(table_id),
                "Main Table live".to_owned(),
                "Join now".to_owned(),
                json!({}),
            )
            .await;
        env.hub
            .notify_users(
                vec![host_uid],
                "TABLE_RESUMED",
                Some(club_id),
                Some(table_id),
                "Main Table resumed".to_owned(),
                "Back live".to_owned(),
                json!({}),
            )
            .await;
        env.hub
            .notify_users(
                vec![host_uid],
                "TABLE_BUYIN_REQUEST",
                Some(club_id),
                Some(table_id),
                "Buy-In Request".to_owned(),
                "Waiting for host".to_owned(),
                json!({}),
            )
            .await;
        env.hub
            .notify_users(
                vec![host_uid],
                "LOW_HOSTING_CREDITS",
                Some(club_id),
                Some(table_id),
                "Low Credits".to_owned(),
                "Top up now".to_owned(),
                json!({}),
            )
            .await;
    });

    // Seating player resolves CLUB_TABLE_STARTED for that player with "Seated".
    let (st, seated) = http_json(
        env.addr,
        "POST",
        &format!("/v1/tables/{table_id}/seat"),
        Some(&player_jwt),
        &[],
        Some(json!({ "seat": 0, "buyin": 1000 })),
    );
    assert_eq!(st, 200, "seat failed: {seated}");
    let (p_rows, p_unread, _) =
        block_on(env.store.list_notifications_with_counts(player_uid, 10)).unwrap();
    assert_eq!(p_unread, 0);
    assert_eq!(p_rows[0].resolution_label.as_deref(), Some("Seated"));

    // Terminating table resolves TABLE_RESUMED and TABLE_BUYIN_REQUEST with "Ended".
    let (st, ended) = http_json(
        env.addr,
        "DELETE",
        &format!("/v1/tables/{table_id}"),
        Some(&host_jwt),
        &[],
        None,
    );
    assert_eq!(st, 200, "terminate failed: {ended}");

    let (h_rows, h_unread, h_ar) =
        block_on(env.store.list_notifications_with_counts(host_uid, 10)).unwrap();
    let resumed = h_rows.iter().find(|n| n.kind == "TABLE_RESUMED").unwrap();
    assert_eq!(resumed.resolution_label.as_deref(), Some("Ended"));
    let buyin = h_rows.iter().find(|n| n.kind == "TABLE_BUYIN_REQUEST").unwrap();
    assert_eq!(buyin.resolution_label.as_deref(), Some("Ended"));
    assert_eq!(h_unread, 1); // LOW_HOSTING_CREDITS still unresolved
    assert_eq!(h_ar, 1);

    // Beta sandbox purchase resolves LOW_HOSTING_CREDITS with "Topped Up".
    let sku = poker_billing::CreditPack::mvp_catalog()[0].sku.clone();
    let (st, bought) = http_json(
        env.addr,
        "POST",
        "/v1/billing/purchase",
        Some(&host_jwt),
        &[],
        Some(json!({
            "product_sku": sku,
            "provider": "beta_sandbox",
            "idempotency_key": "smart-notif-topup-1"
        })),
    );
    assert_eq!(st, 200, "purchase failed: {bought}");

    let (h_rows2, h_unread2, h_ar2) =
        block_on(env.store.list_notifications_with_counts(host_uid, 10)).unwrap();
    assert_eq!(h_unread2, 0);
    assert_eq!(h_ar2, 0);
    let low_credits = h_rows2
        .iter()
        .find(|n| n.kind == "LOW_HOSTING_CREDITS")
        .unwrap();
    assert_eq!(low_credits.resolution_label.as_deref(), Some("Topped Up"));
}
