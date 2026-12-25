//! Integration tests for Notifications Hub, preferences/club-mute filtering, push token
//! cleanup, notification REST endpoints, and TableActor notification hooks.

use std::future::Future;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use poker_auth::{
    AuthPort, AuthServiceConfig, InMemoryAuthService, MockOidcVerifier, MockSmsProvider,
};
use poker_billing::{BillingPort, InMemoryBillingService, TableTier};
use poker_clubs::{ClubLimitsConfig, ClubPort, InMemoryClubService};
use poker_core::{EngineCommand, TableConfig, UserId, Variant};
use poker_history::InMemoryHistoryStore;
use poker_infra::{PushDispatcher, PushMessage, PushOutcome, PushTarget};
use poker_ledger::InMemoryClubLedger;
use poker_pg::NotificationPreferences;
use poker_proto::{
    ClientEnvelope, ClientPayload, FloorCommand, FloorControlKind, JoinOrResume, KickPlayer,
    ProtoMessage, ServerEnvelope, ServerPayload,
};
use poker_server::{
    block_on, compute_ws_accept_key, now_ms, read_ws_message, InMemoryNotificationStore,
    LaunchClubTableRequest, NotificationHub, NotificationStore, PokerServer, ProductionExtras,
    ServerConfig, ServerServices, TableNotificationEvent, WsOpcode,
};
use poker_wal::{InMemoryWalStore, WalStore};

struct MockPushDispatcher {
    sent: Mutex<Vec<(PushTarget, PushMessage)>>,
    outcome: PushOutcome,
}

impl MockPushDispatcher {
    fn returning(outcome: PushOutcome) -> Self {
        Self {
            sent: Mutex::new(Vec::new()),
            outcome,
        }
    }
}

impl PushDispatcher for MockPushDispatcher {
    fn send<'a>(
        &'a self,
        target: &'a PushTarget,
        msg: &'a PushMessage,
    ) -> Pin<Box<dyn Future<Output = PushOutcome> + Send + 'a>> {
        let outcome = self.outcome.clone();
        self.sent
            .lock()
            .unwrap()
            .push((target.clone(), msg.clone()));
        Box::pin(async move { outcome })
    }
}

fn send_http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    json_body: Option<&str>,
) -> (u16, serde_json::Value) {
    let mut stream = TcpStream::connect(addr).expect("connect to local server");
    let body = json_body.unwrap_or("");
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    if let Some(tok) = bearer {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    if json_body.is_some() {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body.len()
        ));
    }
    req.push_str("\r\n");
    req.push_str(body);
    stream.write_all(req.as_bytes()).unwrap();
    stream.flush().unwrap();

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("valid HTTP response");
    let head = String::from_utf8_lossy(&raw[..split]);
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .expect("HTTP status");
    let json = serde_json::from_slice(&raw[split + 4..]).unwrap_or(serde_json::Value::Null);
    (status, json)
}

fn create_verified_user(
    auth: &InMemoryAuthService<MockSmsProvider, MockOidcVerifier>,
    sms: &MockSmsProvider,
    phone: &str,
    name: &str,
) -> (poker_auth::UserId, String) {
    block_on(auth.request_phone_otp(phone, "127.0.0.1")).unwrap();
    let code = sms.last_otp_for(phone).unwrap();
    let res = auth.verify_phone_otp(phone, &code, Some(name)).unwrap();
    let uid = res.account.user_id;
    auth.confirm_age_18_plus(uid).unwrap();
    (uid, res.tokens.access_token)
}

fn base_table_config() -> TableConfig {
    TableConfig {
        variant: Variant::Nlh,
        max_seats: 6,
        small_blind: 10,
        big_blind: 20,
        ante: 0,
        big_blind_ante: false,
        min_buyin: 100,
        max_buyin: 2_000,
        action_clock_ms: Some(15_000),
        timebank_initial_ms: 30_000,
        timebank_max_chips: 3,
        timebank_replenish_hands: 10,
        disconnect_grace_ms: 30_000,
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
    }
}

struct RawWsClient {
    stream: TcpStream,
    next_msg_id: u64,
}

impl RawWsClient {
    fn connect(addr: SocketAddr, path: &str) -> Self {
        let mut stream = TcpStream::connect(addr).expect("ws connect");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let key = "dGhlIHNhbXBsZSBub25jZQ==";
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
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
        }
    }

    fn send_masked_frame(&mut self, opcode: WsOpcode, payload: &[u8]) {
        let mask = [0x11u8, 0x22, 0x33, 0x44];
        let mut frame = Vec::with_capacity(14 + payload.len());
        frame.push(0x80 | (opcode as u8));
        if payload.len() < 126 {
            frame.push(0x80 | (payload.len() as u8));
        } else {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        }
        frame.extend_from_slice(&mask);
        for (i, &b) in payload.iter().enumerate() {
            frame.push(b ^ mask[i % 4]);
        }
        self.stream.write_all(&frame).unwrap();
        self.stream.flush().unwrap();
    }

    fn send_envelope(&mut self, payload: ClientPayload) {
        let env = ClientEnvelope {
            client_msg_id: self.next_msg_id,
            payload: Some(payload),
        };
        self.next_msg_id += 1;
        let bytes = env.encode_to_vec();
        self.send_masked_frame(WsOpcode::Binary, &bytes);
    }

    fn recv_until(&mut self, pred: impl Fn(&ServerEnvelope) -> bool) -> ServerEnvelope {
        for _ in 0..80 {
            let msg = read_ws_message(&mut self.stream)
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
                }
                _ => {}
            }
        }
        panic!("timed out waiting for expected ServerEnvelope");
    }
}

#[test]
fn notification_hub_filters_prefs_mutes_and_prunes_unregistered_tokens() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();

    rt.block_on(async {
        let store: Arc<dyn NotificationStore> = Arc::new(InMemoryNotificationStore::default());
        let push = Arc::new(MockPushDispatcher::returning(PushOutcome::Unregistered));
        let hub = NotificationHub::new(Arc::clone(&store), Arc::clone(&push) as _);

        store
            .upsert_device_token(
                10,
                "ios".to_owned(),
                "dead_apns_token".to_owned(),
                "sandbox".to_owned(),
                1_700_000_000,
            )
            .await
            .unwrap();

        // Mute club 99 and disable join request notifications for user 20
        store
            .save_preferences(
                10,
                NotificationPreferences {
                    muted_club_ids: vec![99],
                    ..NotificationPreferences::default()
                },
                1_700_000_000,
            )
            .await
            .unwrap();
        store
            .save_preferences(
                20,
                NotificationPreferences {
                    club_join_requests: false,
                    ..NotificationPreferences::default()
                },
                1_700_000_000,
            )
            .await
            .unwrap();

        // Suppressed by club mute
        hub.notify_users(
            vec![10],
            "CLUB_TABLE_STARTED",
            Some(99),
            Some(500),
            "New game".to_owned(),
            "Table opened".to_owned(),
            serde_json::json!({}),
        )
        .await;
        // Suppressed by category toggle
        hub.notify_users(
            vec![20],
            "CLUB_JOIN_REQUEST",
            Some(1),
            None,
            "Join req".to_owned(),
            "User wants in".to_owned(),
            serde_json::json!({}),
        )
        .await;

        assert_eq!(store.list_notifications(10, 20).await.unwrap().0.len(), 0);
        assert_eq!(store.list_notifications(20, 20).await.unwrap().0.len(), 0);

        // Unmuted club + enabled category delivers and triggers push -> Unregistered prunes token
        hub.notify_users(
            vec![10, 10], // deduplicated
            "CLUB_TABLE_STARTED",
            Some(42),
            Some(777),
            "New game in Club 42".to_owned(),
            "Table opened".to_owned(),
            serde_json::json!({}),
        )
        .await;

        tokio::time::sleep(Duration::from_millis(80)).await;

        let (rows, unread) = store.list_notifications(10, 20).await.unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(unread, 1);
        assert_eq!(rows[0].table_id, Some(777));
        assert_eq!(push.sent.lock().unwrap().len(), 1);
        assert!(store.list_device_tokens(10).await.unwrap().is_empty());
    });
}

#[test]
fn notifications_http_endpoints_end_to_end() {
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
        Arc::clone(&clubs) as Arc<dyn ClubPort>,
        Arc::clone(&ledger),
        Arc::clone(&billing) as Arc<dyn BillingPort>,
        Arc::clone(&wal) as Arc<dyn WalStore>,
        Arc::clone(&history),
    );
    let store: Arc<dyn NotificationStore> = Arc::new(InMemoryNotificationStore::default());
    let push = Arc::new(MockPushDispatcher::returning(PushOutcome::Sent));
    let hub = Arc::new(NotificationHub::new(Arc::clone(&store), push));

    let (uid, tok) = create_verified_user(&auth, &sms, "+919900070001", "NotifHero");

    let mut cfg = ServerConfig::local_dev("127.0.0.1:0");
    cfg.rate_limit_rpm = 500;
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

    block_on(async {
        hub.notify_users(
            vec![uid.0],
            "CLUB_TABLE_STARTED",
            Some(5),
            Some(99),
            "New game in Club #5".to_owned(),
            "Main Table is live!".to_owned(),
            serde_json::json!({}),
        )
        .await;
        hub.notify_users(
            vec![uid.0],
            "CLUB_ROLE_CHANGED",
            Some(5),
            None,
            "Promoted to Manager".to_owned(),
            "You are now a Manager.".to_owned(),
            serde_json::json!({}),
        )
        .await;
    });

    // 1. List notifications
    let (st, list_json) = send_http(addr, "GET", "/v1/notifications", Some(&tok), None);
    assert_eq!(st, 200);
    assert_eq!(list_json["unread_count"], 2);
    let first_id = list_json["notifications"][0]["notification_id"]
        .as_i64()
        .unwrap();

    // 2. Mark single read -> unread becomes 1
    let (st, read_json) = send_http(
        addr,
        "POST",
        "/v1/notifications/read",
        Some(&tok),
        Some(&format!(r#"{{"notification_ids":[{first_id}]}}"#)),
    );
    assert_eq!(st, 200);
    assert_eq!(read_json["unread_count"], 1);

    // 3. Mark all read -> unread becomes 0
    let (st, read_all_json) = send_http(
        addr,
        "POST",
        "/v1/notifications/read",
        Some(&tok),
        Some(r#"{"all":true}"#),
    );
    assert_eq!(st, 200);
    assert_eq!(read_all_json["unread_count"], 0);

    // 4. Get & update notification preferences
    let (st, prefs_json) = send_http(
        addr,
        "GET",
        "/v1/notifications/preferences",
        Some(&tok),
        None,
    );
    assert_eq!(st, 200);
    let prefs: NotificationPreferences = serde_json::from_value(prefs_json).unwrap();
    assert!(prefs.club_table_started);

    let updated_req = serde_json::json!({
        "club_table_started": false,
        "club_join_requests": true,
        "membership_updates": true,
        "ledger_updates": true,
        "table_alerts": true,
        "muted_club_ids": [5, 7],
    });
    let (st, updated_json) = send_http(
        addr,
        "PUT",
        "/v1/notifications/preferences",
        Some(&tok),
        Some(&updated_req.to_string()),
    );
    assert_eq!(st, 200);
    let saved: NotificationPreferences = serde_json::from_value(updated_json).unwrap();
    assert!(!saved.club_table_started);
    assert_eq!(saved.muted_club_ids, vec![5, 7]);

    // 5. Register & unregister push token
    let (st, reg_json) = send_http(
        addr,
        "POST",
        "/v1/devices/push-token",
        Some(&tok),
        Some(r#"{"platform":"ios","token":"abcdef123456","apns_environment":"sandbox"}"#),
    );
    assert_eq!(st, 200);
    assert_eq!(reg_json["registered"], true);
    assert_eq!(block_on(store.list_device_tokens(uid.0)).unwrap().len(), 1);

    let (st, _) = send_http(
        addr,
        "DELETE",
        "/v1/devices/push-token",
        Some(&tok),
        Some(r#"{"token":"abcdef123456"}"#),
    );
    assert_eq!(st, 200);
    assert!(block_on(store.list_device_tokens(uid.0))
        .unwrap()
        .is_empty());

    handle.shutdown();
}

#[test]
fn table_actor_kick_emits_notification_event() {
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

    let (owner_id, owner_jwt) = create_verified_user(&auth, &sms, "+919900070010", "Owner");
    let (player_id, _) = create_verified_user(&auth, &sms, "+919900070011", "Player");

    let (club, _) = block_on(clubs.create_club(owner_id, "Kick Notif Club", "Owner")).unwrap();
    let invite = clubs
        .create_invite_link(
            club.club_id,
            owner_id,
            poker_clubs::InviteApprovalMode::AutoApprove {
                max_uses: Some(5),
                expires_at: None,
            },
        )
        .unwrap();
    block_on(clubs.redeem_invite(&invite.code, player_id, "Player")).unwrap();
    block_on(billing.grant_starter_credits(
        poker_billing::UserId::from(owner_id.0.to_string()),
        1_700_000_000,
    ))
    .unwrap();

    let captured: Arc<Mutex<Vec<TableNotificationEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let captured_ref = Arc::clone(&captured);

    let mut services = ServerServices::from_concrete(
        Arc::clone(&auth) as Arc<dyn AuthPort>,
        Arc::clone(&clubs) as Arc<dyn ClubPort>,
        ledger,
        billing,
        wal,
        history,
    );
    services.on_notify = Some(Arc::new(move |ev| {
        captured_ref.lock().unwrap().push(ev);
    }));

    let mut cfg = ServerConfig::local_dev("127.0.0.1:0");
    cfg.rate_limit_rpm = 500;
    let handle = PokerServer::start_production(cfg, services, ProductionExtras::default()).unwrap();
    let addr = handle.local_addr();

    let tid = handle
        .launch_club_table(LaunchClubTableRequest {
            club_id: poker_core::ClubId(club.club_id.0),
            actor_id: UserId(owner_id.0),
            owner_id: UserId(owner_id.0),
            table_name: "Kick Table".to_owned(),
            tier: TableTier::Standard,
            config: base_table_config(),
            region: None,
        })
        .unwrap();

    handle
        .apply_table_command(
            tid,
            EngineCommand::SeatPlayer {
                seat: 1,
                player_id: UserId(player_id.0),
                display_name: "Player".to_owned(),
                buyin: 1_000,
                now_ms: now_ms(),
            },
        )
        .unwrap();

    let mut ws = RawWsClient::connect(addr, "/ws");
    ws.send_envelope(ClientPayload::Join(JoinOrResume {
        auth_jwt: owner_jwt,
        table_id: tid.0.to_string(),
        last_seen_server_seq: 0,
        take_over: true,
        client_protocol_version: 1,
    }));
    ws.recv_until(|e| matches!(e.payload, Some(ServerPayload::Snapshot(_))));

    ws.send_envelope(ClientPayload::FloorCmd(FloorCommand {
        command: Some(FloorControlKind::Kick(KickPlayer {
            user_id: player_id.0,
            seat: 1,
            ban_from_club: false,
            reason: "AFK".to_owned(),
        })),
    }));

    std::thread::sleep(Duration::from_millis(80));
    let events = captured.lock().unwrap();
    assert!(
        events
            .iter()
            .any(|e| e.kind == "TABLE_PLAYER_KICKED" && e.recipient_user_ids == vec![player_id.0]),
        "expected TABLE_PLAYER_KICKED notification event, got: {events:?}"
    );

    handle.shutdown();
}

#[test]
fn update_my_profile_validates_and_persists_name_and_avatar() {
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
        Arc::clone(&clubs) as Arc<dyn ClubPort>,
        Arc::clone(&ledger),
        Arc::clone(&billing) as Arc<dyn BillingPort>,
        Arc::clone(&wal) as Arc<dyn WalStore>,
        Arc::clone(&history),
    );
    let (_uid, tok) = create_verified_user(&auth, &sms, "+919900070011", "OldName");
    let mut cfg = ServerConfig::local_dev("127.0.0.1:0");
    cfg.rate_limit_rpm = 500;
    let handle = PokerServer::start_production(cfg, services, ProductionExtras::default()).unwrap();
    let addr = handle.local_addr();

    // Valid name + avatar update
    let (st, ok_json) = send_http(
        addr,
        "PUT",
        "/v1/users/me/profile",
        Some(&tok),
        Some(r#"{"display_name":"  RiverKing  ","avatar_id":"shark","update_avatar":true}"#),
    );
    assert_eq!(st, 200);
    assert_eq!(ok_json["display_name"], "RiverKing");
    assert_eq!(ok_json["avatar_id"], "shark");

    // Empty name -> 400
    let (st_empty, _) = send_http(
        addr,
        "PUT",
        "/v1/users/me/profile",
        Some(&tok),
        Some(r#"{"display_name":"   ","avatar_id":"shark","update_avatar":true}"#),
    );
    assert_eq!(st_empty, 400);

    // Invalid avatar -> 400
    let (st_bad_av, _) = send_http(
        addr,
        "PUT",
        "/v1/users/me/profile",
        Some(&tok),
        Some(
            r#"{"display_name":"RiverKing","avatar_id":"not_a_real_avatar","update_avatar":true}"#,
        ),
    );
    assert_eq!(st_bad_av, 400);

    handle.shutdown();
}

#[test]
fn manager_club_table_launch_prefers_manager_wallet_and_falls_back_to_owner() {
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

    let (owner_id, _) = create_verified_user(&auth, &sms, "+919900070101", "ClubOwner");
    let (manager_id, _) = create_verified_user(&auth, &sms, "+919900070102", "ClubManager");
    let (member_id, _) = create_verified_user(&auth, &sms, "+919900070103", "ClubMember");

    let (club, _) =
        block_on(clubs.create_club(owner_id, "Manager Funding Club", "ClubOwner")).unwrap();
    let invite = clubs
        .create_invite_link(
            club.club_id,
            owner_id,
            poker_clubs::InviteApprovalMode::AutoApprove {
                max_uses: Some(10),
                expires_at: None,
            },
        )
        .unwrap();
    block_on(clubs.redeem_invite(&invite.code, manager_id, "ClubManager")).unwrap();
    block_on(clubs.redeem_invite(&invite.code, member_id, "ClubMember")).unwrap();
    clubs
        .appoint_manager(
            club.club_id,
            owner_id,
            manager_id,
            poker_clubs::ManagerPermissions::default(),
        )
        .unwrap();
    let mut guardrails = poker_clubs::ClubGuardrails::default();
    guardrails.allow_members_to_host = true;
    clubs
        .update_guardrails(club.club_id, owner_id, guardrails)
        .unwrap();

    let services = ServerServices::from_concrete(
        Arc::clone(&auth) as Arc<dyn AuthPort>,
        Arc::clone(&clubs) as Arc<dyn ClubPort>,
        ledger,
        Arc::clone(&billing) as Arc<dyn BillingPort>,
        wal,
        history,
    );
    let handle =
        PokerServer::start_production(ServerConfig::local_dev("127.0.0.1:0"), services, ProductionExtras::default())
            .unwrap();

    let owner_bid = poker_billing::UserId::from(owner_id.0.to_string());
    let manager_bid = poker_billing::UserId::from(manager_id.0.to_string());
    let member_bid = poker_billing::UserId::from(member_id.0.to_string());

    let launch_as = |actor: poker_auth::UserId, name: &str| {
        handle.launch_club_table(LaunchClubTableRequest {
            club_id: poker_core::ClubId(club.club_id.0),
            actor_id: UserId(actor.0),
            owner_id: UserId(owner_id.0),
            table_name: name.to_owned(),
            tier: TableTier::Standard,
            config: base_table_config(),
            region: None,
        })
    };

    // 1. Both wallets at 0 -> manager launch fails with InsufficientCredits.
    let err_both_zero = launch_as(manager_id, "Both Zero").unwrap_err();
    assert!(
        format!("{err_both_zero:?}").contains("InsufficientCredits"),
        "expected InsufficientCredits when both wallets empty, got: {err_both_zero:?}"
    );

    // 2. Manager funded, owner empty -> succeeds and bills manager.
    billing.seed_balance(manager_bid.clone(), 5_000);
    let t_mgr_only = launch_as(manager_id, "Mgr Only").unwrap();
    let info_mgr_only = billing
        .table_info(&poker_billing::TableId::from(t_mgr_only.0.to_string()))
        .unwrap();
    assert_eq!(info_mgr_only.owner_id, manager_bid);
    assert_eq!(info_mgr_only.launched_by, manager_bid);
    assert_eq!(handle.table_metadata(t_mgr_only).unwrap().owner_id, UserId(manager_id.0));

    // 3. Both manager and owner funded -> still bills manager first.
    billing.seed_balance(owner_bid.clone(), 5_000);
    let t_both = launch_as(manager_id, "Both Funded").unwrap();
    let info_both = billing
        .table_info(&poker_billing::TableId::from(t_both.0.to_string()))
        .unwrap();
    assert_eq!(info_both.owner_id, manager_bid);
    assert_eq!(info_both.launched_by, manager_bid);
    assert_eq!(handle.table_metadata(t_both).unwrap().owner_id, UserId(manager_id.0));

    // 4. Manager empty, owner funded -> falls back to club owner's wallet.
    billing.seed_balance(manager_bid.clone(), 0);
    let t_fallback = launch_as(manager_id, "Owner Fallback").unwrap();
    let info_fallback = billing
        .table_info(&poker_billing::TableId::from(t_fallback.0.to_string()))
        .unwrap();
    assert_eq!(info_fallback.owner_id, owner_bid);
    assert_eq!(info_fallback.launched_by, manager_bid);
    assert_eq!(handle.table_metadata(t_fallback).unwrap().owner_id, UserId(owner_id.0));

    // 5. Open-hosting member empty, owner funded -> NEVER falls back to owner.
    billing.seed_balance(member_bid, 0);
    let err_member = launch_as(member_id, "Member Unfunded").unwrap_err();
    assert!(
        format!("{err_member:?}").contains("InsufficientCredits"),
        "member launch must not fall back to club owner, got: {err_member:?}"
    );

    handle.shutdown();
}
