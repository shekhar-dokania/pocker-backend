//! Empirical challenger probes for HTTP gateway security/auth, concurrency races,
//! boundary inputs, and `TableActor` zero-balance mid-hand recovery.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use poker_auth::{
    AuthPort, AuthServiceConfig, InMemoryAuthService, JwtConfig, MockOidcVerifier, MockSmsProvider,
    Timestamp,
};
use poker_billing::{
    BillingPort, InMemoryBillingService, ReceiptVerifier, TableBillingStatus,
    TableId as BillingTableId, TableTier, TickOutcome,
};
use poker_clubs::{ClubLimitsConfig, ClubPort, InMemoryClubService};
use poker_core::{BetAction, EngineCommand, TableConfig, UserId, Variant};
use poker_history::InMemoryHistoryStore;
use poker_infra::{ProductionReceiptVerifier, ReceiptVerifierConfig};
use poker_ledger::InMemoryClubLedger;
use poker_pg::{connect_and_migrate, PgAuthRepo, PgBillingRepo, PgPoolConfig};
use poker_server::{
    block_on, LaunchStandaloneTableRequest, PokerServer, ProductionExtras, ServerConfig,
    ServerServices,
};
use poker_wal::{InMemoryWalStore, WalStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Barrier;

async fn send_http_async(
    addr: SocketAddr,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    json_body: Option<&str>,
    extra_headers: &[(&str, &str)],
) -> (u16, serde_json::Value) {
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    let body = json_body.unwrap_or("");
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    if let Some(tok) = bearer {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if json_body.is_some() {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body.len()
        ));
    }
    req.push_str("\r\n");
    req.push_str(body);
    stream.write_all(req.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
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
        .expect("status");
    let resp_body = &raw[split + 4..];
    let val = serde_json::from_slice(resp_body).unwrap_or_else(|_| {
        serde_json::Value::String(String::from_utf8_lossy(resp_body).to_string())
    });
    (status, val)
}

fn default_cfg() -> TableConfig {
    TableConfig {
        variant: Variant::Nlh,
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
        disconnect_grace_ms: 25_000,
        allow_utg_straddle: false,
        allow_mississippi_straddle: false,
        allow_run_it_twice: false,
        bomb_pot_rule: None,
        allow_rabbit_hunt: false,
        require_buyin_approval: false,
        club_pool_bps: 0,
        club_pool_cap_chips: 0,
        club_pool_no_flop_no_drop: true,
        tournament_mode: false,
    }
}

fn create_verified_user(
    auth: &InMemoryAuthService<MockSmsProvider, MockOidcVerifier>,
    sms: &MockSmsProvider,
    phone: &str,
) -> (poker_auth::UserId, String) {
    let _ = block_on(auth.request_phone_otp(phone, "127.0.0.1")).unwrap();
    let code = sms.last_otp_for(phone).unwrap();
    let sess = auth.verify_phone_otp(phone, &code, None).unwrap();
    auth.confirm_age_18_plus(sess.account.user_id).unwrap();
    let refreshed = auth.refresh_session(&sess.tokens.refresh_token).unwrap();
    (sess.account.user_id, refreshed.access_token)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn probe_http_concurrent_purchase_idempotency_race() {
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
    let billing = Arc::new(InMemoryBillingService::with_verifier(Arc::new(
        ProductionReceiptVerifier::new(ReceiptVerifierConfig {
            allow_beta_sandbox: true,
            ..ReceiptVerifierConfig::default()
        }),
    )));

    let _ = auth
        .request_phone_otp("+14155551001", "127.0.0.1")
        .await
        .unwrap();
    let code = sms.last_otp_for("+14155551001").unwrap();
    let sess = auth.verify_phone_otp("+14155551001", &code, None).unwrap();
    auth.confirm_age_18_plus(sess.account.user_id).unwrap();
    let tok = auth
        .refresh_session(&sess.tokens.refresh_token)
        .unwrap()
        .access_token;

    let services = ServerServices::from_concrete(
        Arc::clone(&auth) as Arc<dyn AuthPort>,
        clubs as Arc<dyn ClubPort>,
        Arc::new(InMemoryClubLedger::default()),
        Arc::clone(&billing) as Arc<dyn BillingPort>,
        Arc::new(InMemoryWalStore::new()) as Arc<dyn WalStore>,
        Arc::new(InMemoryHistoryStore::default()),
    );

    let mut cfg = ServerConfig::local_dev("127.0.0.1:0");
    cfg.rate_limit_rpm = 500;
    cfg.allow_beta_purchase = true;

    let handle = PokerServer::start_production(cfg, services, ProductionExtras::default()).unwrap();
    let addr = handle.local_addr();

    let barrier = Arc::new(Barrier::new(12));
    let mut tasks = Vec::new();
    let payload = serde_json::json!({
        "product_sku": "pack_starter_10",
        "idempotency_key": "race-key-0001",
        "provider": "beta_sandbox"
    })
    .to_string();

    for _ in 0..12 {
        let t = tok.clone();
        let p = payload.clone();
        let bar = Arc::clone(&barrier);
        tasks.push(tokio::spawn(async move {
            bar.wait().await;
            let (st, val) = send_http_async(
                addr,
                "POST",
                "/v1/billing/purchase",
                Some(&t),
                Some(&p),
                &[],
            )
            .await;
            assert_eq!(st, 200, "body={val}");
            val
        }));
    }

    let mut fresh = 0usize;
    let mut replay = 0usize;
    for task in tasks {
        let json = task.await.unwrap();
        if json["already_processed"].as_bool().unwrap() {
            assert_eq!(json["credited_centi_credits"], 0);
            replay += 1;
        } else {
            assert_eq!(json["credited_centi_credits"], 1000);
            fresh += 1;
        }
        assert_eq!(json["new_balance_centi_credits"], 1000);
    }
    assert_eq!(fresh, 1, "strictly ONE purchase must credit");
    assert_eq!(replay, 11);

    handle.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn probe_http_concurrent_purchase_idempotency_race_against_postgres() {
    let Ok(database_url) = std::env::var("DATABASE_URL") else {
        return;
    };
    let pool = connect_and_migrate(&PgPoolConfig::new(database_url))
        .await
        .expect("connect_and_migrate");
    let verifier = Arc::new(ProductionReceiptVerifier::new(ReceiptVerifierConfig {
        allow_beta_sandbox: true,
        ..ReceiptVerifierConfig::default()
    }));
    let billing = Arc::new(PgBillingRepo::new(pool.clone(), verifier));

    let mut cfg = ServerConfig::local_dev("127.0.0.1:0");
    cfg.rate_limit_rpm = 500;
    cfg.allow_beta_purchase = true;

    let jwt_cfg = JwtConfig {
        issuer: cfg.jwt_issuer.clone(),
        secret: cfg.jwt_secret.clone().into_bytes(),
        ..JwtConfig::default()
    };
    let pg_auth = Arc::new(PgAuthRepo::new(pool, jwt_cfg));
    let clubs = Arc::new(InMemoryClubService::new(
        Arc::clone(&pg_auth),
        ClubLimitsConfig::default(),
    ));

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let subj = format!("chal-pg-http-{nanos}");
    let (uid, _) = pg_auth
        .upsert_user_binding(
            "dev",
            &subj,
            "ChalPgHttp",
            None,
            None,
            Timestamp::from_secs(1_700_000_000),
        )
        .await
        .unwrap();
    pg_auth
        .confirm_age_18_plus(uid, Timestamp::from_secs(1_700_000_000))
        .await
        .unwrap();
    let tok = pg_auth.issue_access_token(uid, true).unwrap();

    let services = ServerServices::from_concrete(
        Arc::clone(&pg_auth) as Arc<dyn AuthPort>,
        clubs as Arc<dyn ClubPort>,
        Arc::new(InMemoryClubLedger::default()),
        billing as Arc<dyn BillingPort>,
        Arc::new(InMemoryWalStore::new()) as Arc<dyn WalStore>,
        Arc::new(InMemoryHistoryStore::default()),
    );

    let handle = PokerServer::start_production(cfg, services, ProductionExtras::default()).unwrap();
    let addr = handle.local_addr();

    let idem_key = format!("pg-race-{nanos}");
    let payload = serde_json::json!({
        "product_sku": "pack_regular_45",
        "idempotency_key": idem_key,
        "provider": "beta_sandbox"
    })
    .to_string();

    let barrier = Arc::new(Barrier::new(12));
    let mut tasks = Vec::new();
    for _ in 0..12 {
        let t = tok.clone();
        let p = payload.clone();
        let bar = Arc::clone(&barrier);
        tasks.push(tokio::spawn(async move {
            bar.wait().await;
            let (st, val) = send_http_async(
                addr,
                "POST",
                "/v1/billing/purchase",
                Some(&t),
                Some(&p),
                &[],
            )
            .await;
            assert_eq!(st, 200, "body={val}");
            val
        }));
    }

    let mut fresh = 0usize;
    let mut replay = 0usize;
    for task in tasks {
        let json = task.await.unwrap();
        if json["already_processed"].as_bool().unwrap() {
            assert_eq!(json["credited_centi_credits"], 0);
            replay += 1;
        } else {
            assert_eq!(json["credited_centi_credits"], 4500);
            fresh += 1;
        }
        assert_eq!(json["new_balance_centi_credits"], 4500);
    }
    assert_eq!(fresh, 1, "strictly ONE Postgres purchase must credit");
    assert_eq!(replay, 11);

    handle.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn probe_security_auth_boundaries_and_edge_inputs() {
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
    let verifier: Arc<dyn ReceiptVerifier> =
        Arc::new(ProductionReceiptVerifier::new(ReceiptVerifierConfig {
            allow_beta_sandbox: true,
            allow_unverified_iap: false,
            apple_verify_url: None,
            google_verify_url: None,
            allow_stub_web_checkout: false,
            ..ReceiptVerifierConfig::default()
        }));
    let billing = Arc::new(InMemoryBillingService::with_verifier(verifier));

    let _ = auth
        .request_phone_otp("+14155551002", "127.0.0.1")
        .await
        .unwrap();
    let c1 = sms.last_otp_for("+14155551002").unwrap();
    let s1 = auth.verify_phone_otp("+14155551002", &c1, None).unwrap();
    auth.confirm_age_18_plus(s1.account.user_id).unwrap();
    let tok1 = auth
        .refresh_session(&s1.tokens.refresh_token)
        .unwrap()
        .access_token;

    let _ = auth
        .request_phone_otp("+14155551003", "127.0.0.1")
        .await
        .unwrap();
    let c2 = sms.last_otp_for("+14155551003").unwrap();
    let s2 = auth.verify_phone_otp("+14155551003", &c2, None).unwrap();
    auth.confirm_age_18_plus(s2.account.user_id).unwrap();
    let uid2 = s2.account.user_id.0;

    let services = ServerServices::from_concrete(
        Arc::clone(&auth) as Arc<dyn AuthPort>,
        clubs as Arc<dyn ClubPort>,
        Arc::new(InMemoryClubLedger::default()),
        Arc::clone(&billing) as Arc<dyn BillingPort>,
        Arc::new(InMemoryWalStore::new()) as Arc<dyn WalStore>,
        Arc::new(InMemoryHistoryStore::default()),
    );

    let mut cfg = ServerConfig::local_dev("127.0.0.1:0");
    cfg.rate_limit_rpm = 500;
    cfg.allow_dev_login = false;
    cfg.allow_beta_purchase = true;
    cfg.allow_unverified_iap = false;
    cfg.promo_admin_secret = Some("probe-admin-secret".to_owned());

    let handle = PokerServer::start_production(cfg, services, ProductionExtras::default()).unwrap();
    let addr = handle.local_addr();

    // 1. Forging owner_id in /purchase body ignores body.owner_id and credits claims.sub.
    let (st, pj) = send_http_async(
        addr,
        "POST",
        "/v1/billing/purchase",
        Some(&tok1),
        Some(
            &serde_json::json!({
                "owner_id": uid2,
                "product_sku": "pack_starter_10",
                "idempotency_key": "forge-purchase-1"
            })
            .to_string(),
        ),
        &[],
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(pj["owner_id"], s1.account.user_id.0);
    assert_eq!(
        billing
            .get_wallet(poker_billing::UserId::from(uid2.to_string()))
            .await
            .unwrap()
            .balance,
        0
    );

    // 2. /receipts rejects BetaSandbox and StarterGrant variants.
    for bad_prov in [
        "BetaSandbox",
        "beta_sandbox",
        "StarterGrant",
        "starter_grant",
    ] {
        let (st, _) = send_http_async(
            addr,
            "POST",
            "/v1/billing/receipts",
            Some(&tok1),
            Some(
                &serde_json::json!({
                    "provider": bad_prov,
                    "external_tx_id": "tx-bad-prov",
                    "product_sku": "pack_starter_10",
                    "payload_token": "tok"
                })
                .to_string(),
            ),
            &[],
        )
        .await;
        assert_eq!(st, 400, "provider={bad_prov}");
    }

    // 3. /receipts AND /purchase reject apple_iap and google_play when allow_unverified_iap=false.
    for iap_prov in ["apple_iap", "google_play"] {
        let (st_r, body_r) = send_http_async(
            addr,
            "POST",
            "/v1/billing/receipts",
            Some(&tok1),
            Some(
                &serde_json::json!({
                    "provider": iap_prov,
                    "external_tx_id": format!("tx-{iap_prov}-1"),
                    "product_sku": "pack_starter_10",
                    "payload_token": "fake-iap-token"
                })
                .to_string(),
            ),
            &[],
        )
        .await;
        assert_eq!(st_r, 400, "receipts iap={iap_prov} body={body_r}");
        assert_eq!(body_r["error"], "invalid_receipt");

        let (st_p, body_p) = send_http_async(
            addr,
            "POST",
            "/v1/billing/purchase",
            Some(&tok1),
            Some(
                &serde_json::json!({
                    "provider": iap_prov,
                    "external_tx_id": format!("tx-{iap_prov}-2"),
                    "product_sku": "pack_starter_10",
                    "payload_token": "fake-iap-token"
                })
                .to_string(),
            ),
            &[],
        )
        .await;
        assert_eq!(st_p, 400, "purchase iap={iap_prov} body={body_p}");
    }

    // 4. /promo-codes without dev login or valid X-Admin-Secret -> 403.
    let promo_body = r#"{"code":"HACK10","amount_centi_credits":1000}"#;
    let (st_no, _) = send_http_async(
        addr,
        "POST",
        "/v1/billing/promo-codes",
        None,
        Some(promo_body),
        &[],
    )
    .await;
    assert_eq!(st_no, 403);

    let (st_empty, _) = send_http_async(
        addr,
        "POST",
        "/v1/billing/promo-codes",
        None,
        Some(promo_body),
        &[("X-Admin-Secret", "")],
    )
    .await;
    assert_eq!(st_empty, 403);

    let (st_wrong, _) = send_http_async(
        addr,
        "POST",
        "/v1/billing/promo-codes",
        None,
        Some(promo_body),
        &[("X-Admin-Secret", "wrong-secret")],
    )
    .await;
    assert_eq!(st_wrong, 403);

    // 5. /redeem edge inputs: >64 chars, $, ;, '
    let (st_cfg, _) = send_http_async(
        addr,
        "PUT",
        "/v1/admin/config",
        Some(&tok1),
        Some(r#"{"billing":{"promo_redemption_enabled":{"ios":true,"android":true}}}"#),
        &[("X-Admin-Secret", "probe-admin-secret")],
    )
    .await;
    assert_eq!(st_cfg, 200);
    let long65 = "A".repeat(65);
    for bad_code in ["", "   ", "BAD$10", "BAD;DROP", "BAD'1", long65.as_str()] {
        let (st, _) = send_http_async(
            addr,
            "POST",
            "/v1/billing/redeem",
            Some(&tok1),
            Some(&serde_json::json!({ "code": bad_code }).to_string()),
            &[],
        )
        .await;
        assert_eq!(st, 400, "bad_code={bad_code:?}");
    }

    // 6. /history edge inputs: limit=0, limit=9999, negative before_entry_id, unknown kind.
    let (st0, h0) = send_http_async(
        addr,
        "GET",
        "/v1/billing/history?limit=0",
        Some(&tok1),
        None,
        &[],
    )
    .await;
    assert_eq!(st0, 200);
    assert_eq!(h0["entries"].as_array().unwrap().len(), 1);

    let (st_huge, _) = send_http_async(
        addr,
        "GET",
        "/v1/billing/history?limit=9999",
        Some(&tok1),
        None,
        &[],
    )
    .await;
    assert_eq!(st_huge, 200);

    let (st_neg, h_neg) = send_http_async(
        addr,
        "GET",
        "/v1/billing/history?before_entry_id=-5",
        Some(&tok1),
        None,
        &[],
    )
    .await;
    assert_eq!(st_neg, 200);
    assert!(h_neg["entries"].as_array().unwrap().is_empty());

    let (st_badk, _) = send_http_async(
        addr,
        "GET",
        "/v1/billing/history?kind=unknown_kind",
        Some(&tok1),
        None,
        &[],
    )
    .await;
    assert_eq!(st_badk, 400);

    handle.shutdown();
}

#[test]
fn probe_table_actor_mid_hand_topup_before_hand_completes_must_not_pause_table() {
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
    let billing = Arc::new(InMemoryBillingService::new());
    let services = ServerServices::from_concrete(
        Arc::clone(&auth) as Arc<dyn AuthPort>,
        Arc::clone(&clubs) as Arc<dyn ClubPort>,
        Arc::new(InMemoryClubLedger::default()),
        Arc::clone(&billing) as Arc<dyn BillingPort>,
        Arc::new(InMemoryWalStore::new()),
        Arc::new(InMemoryHistoryStore::default()),
    );

    let (u1, _) = create_verified_user(&auth, &sms, "+919876540001");
    let (u2, _) = create_verified_user(&auth, &sms, "+919876540002");
    let billing_uid = poker_billing::UserId::from(u1.0.to_string());
    billing.seed_balance(billing_uid.clone(), 100);

    let handle = PokerServer::start("127.0.0.1:0", services).unwrap();
    let (table_id, _) = handle
        .launch_standalone_table(LaunchStandaloneTableRequest {
            host_id: UserId(u1.0),
            table_name: "Mid-Hand TopUp Probe".into(),
            tier: TableTier::Standard,
            config: default_cfg(),
            region: None,
        })
        .unwrap();

    handle
        .apply_table_command(
            table_id,
            EngineCommand::SeatPlayer {
                player_id: UserId(u1.0),
                display_name: "Host".into(),
                seat: 0,
                buyin: 1_000,
                now_ms: 1_000,
            },
        )
        .unwrap();
    handle
        .apply_table_command(
            table_id,
            EngineCommand::SeatPlayer {
                player_id: UserId(u2.0),
                display_name: "Guest".into(),
                seat: 1,
                buyin: 1_000,
                now_ms: 1_000,
            },
        )
        .unwrap();

    handle
        .apply_table_command(
            table_id,
            EngineCommand::StartHand {
                rng_seed: [0x22; 32],
                force_bomb_pot: false,
                now_ms: poker_server::now_ms(),
            },
        )
        .unwrap();

    // Burn ticks 0..=3 (100 -> 0), then hit BalanceExhausted on tick 4 mid-hand.
    let now = poker_server::now_secs();
    for idx in 0..4u64 {
        let out = handle
            .trigger_billing_tick(table_id, idx, now + idx * 900)
            .unwrap();
        assert!(matches!(out, TickOutcome::Charged { .. }));
    }
    let exhausted = handle
        .trigger_billing_tick(table_id, 4, now + 3_600)
        .unwrap();
    assert!(matches!(exhausted, TickOutcome::BalanceExhausted { .. }));

    // Host tops up BEFORE the active hand finishes, and tick 4 is paid!
    block_on(billing.redeem_promo_code(
        billing_uid,
        "HOMEGAME10".to_owned(),
        poker_server::now_secs(),
    ))
    .unwrap();
    let paid_tick4 = handle
        .trigger_billing_tick(table_id, 4, poker_server::now_secs())
        .unwrap();
    assert!(matches!(
        paid_tick4,
        TickOutcome::Charged {
            tick_index: 4,
            remaining_balance: 975,
            ..
        }
    ));

    // Now finish the active hand.
    let v = handle.project_table_view(table_id, None).unwrap();
    let acting_seat = v.acting_seat.unwrap();
    let pid = v.seats[acting_seat as usize].as_ref().unwrap().player_id;
    let tok = v.turn_token.unwrap();
    handle
        .apply_table_command(
            table_id,
            EngineCommand::PlayerAction {
                player_id: pid,
                turn_token: tok,
                action: BetAction::Fold,
                now_ms: poker_server::now_ms(),
            },
        )
        .unwrap();

    std::thread::sleep(Duration::from_millis(60));
    let after = handle.project_table_view(table_id, None).unwrap();
    assert!(
        !after.paused,
        "table MUST NOT pause with Hosting credits depleted after tick 4 was already paid mid-hand; pause_reason={:?}",
        after.pause_reason
    );
    assert_eq!(
        billing.table_status(&BillingTableId::from(table_id.0.to_string())),
        Some(TableBillingStatus::Active)
    );

    handle.shutdown();
}
