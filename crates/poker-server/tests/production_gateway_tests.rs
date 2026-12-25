//! Production gateway tests: config validation, secret redaction, rustls PEM loading,
//! health/readiness/metrics endpoints, age-gate 403 enforcement, and rate limiting.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use poker_auth::{
    AuthPort, AuthServiceConfig, InMemoryAuthService, MockOidcVerifier, MockSmsProvider,
};
use poker_billing::{BillingPort, InMemoryBillingService, TableTier, TickOutcome};
use poker_clubs::{ClubLimitsConfig, ClubPort, InMemoryClubService};
use poker_core::TableId;
use poker_history::InMemoryHistoryStore;
use poker_ledger::InMemoryClubLedger;
use poker_server::{
    base64_encode, block_on, load_tls_acceptor_from_pem_bytes, now_ms, ConfigError, PokerServer,
    ProductionExtras, ServerConfig, ServerServices, TlsError, TlsMode,
};
use poker_wal::{InMemoryWalStore, WalStore};

const TEST_CERT_PEM: &[u8] = b"-----BEGIN CERTIFICATE-----\n\
MIIBXTCCAQKgAwIBAgIUCWsBld6P/McRDo0H1doITsKKc8swCgYIKoZIzj0EAwIw\n\
FDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MTIxMDE1MjcyMloXDTM2MTIwNzE1\n\
MjcyMlowFDESMBAGA1UEAwwJbG9jYWxob3N0MFkwEwYHKoZIzj0CAQYIKoZIzj0D\n\
AQcDQgAE0m3ow/RIV8h3AHSEwN+QiZMMryhP62Rhr8XbB7JFrCqrQ/Qw7H2EUCqA\n\
2XoOsuJH0lEzOfi+Q/1PRVHqDqLr9qMyMDAwHQYDVR0OBBYEFDmUFu7TH9UnppwA\n\
ap8/cb4LC6jAMA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDSQAwRgIhAKve\n\
ousyElmObtMI5VwSNIJdCHSP1l2EQOyuEfccpBChAiEAkxBSmOg8f5fPrnrsREuT\n\
ZDKMyFn7q4lR4G7iajYIg0E=\n\
-----END CERTIFICATE-----\n";

const TEST_KEY_PEM: &[u8] = b"-----BEGIN PRIVATE KEY-----\n\
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgK8ex0LFOjf09zSgx\n\
7kvGigytRq/v8/2UUgfzblOonkOhRANCAATSbejD9EhXyHcAdITA35CJkwyvKE/r\n\
ZGGvxdsHskWsKqtD9DDsfYRQKoDZeg6y4kfSUTM5+L5D/U9FUeoOouv2\n\
-----END PRIVATE KEY-----\n";

fn send_http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    json_body: Option<&str>,
) -> (u16, String, Vec<u8>) {
    send_http_headers(addr, method, path, bearer, json_body, &[])
}

fn send_http_headers(
    addr: SocketAddr,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    json_body: Option<&str>,
    extra_headers: &[(&str, &str)],
) -> (u16, String, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).expect("connect to local server");
    let body = json_body.unwrap_or("");
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\n");
    if !extra_headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("connection"))
    {
        req.push_str("Connection: close\r\n");
    }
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
    stream.write_all(req.as_bytes()).unwrap();
    stream.flush().unwrap();

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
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
        .expect("HTTP status code");
    let resp_body = raw[split + 4..].to_vec();
    (status, head, resp_body)
}

#[test]
fn config_requires_tls_and_redacts_secrets_in_debug() {
    let mut env = HashMap::new();
    env.insert("POKER_JWT_SECRET", "super-secret-jwt-value");
    env.insert("DATABASE_URL", "postgres://user:db_password@db:5432/poker");
    env.insert("REDIS_URL", "redis://:redis_pw@redis:6379");
    env.insert(
        "POKER_WAL_MASTER_KEY_HEX",
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    );

    // Without TLS certs and without allow_insecure_plaintext, validation fails fast.
    let err = ServerConfig::from_lookup(|k| env.get(k).map(|v| (*v).to_owned())).unwrap_err();
    assert_eq!(err, ConfigError::TlsRequired);

    // Enabling allow_insecure_plaintext succeeds and Debug redacts sensitive strings.
    env.insert("POKER_ALLOW_INSECURE_PLAINTEXT", "true");
    let cfg = ServerConfig::from_lookup(|k| env.get(k).map(|v| (*v).to_owned())).unwrap();
    let dbg = format!("{cfg:?}");
    assert!(!dbg.contains("super-secret-jwt-value"));
    assert!(!dbg.contains("db_password"));
    assert!(!dbg.contains("redis_pw"));
    assert!(!dbg.contains("0123456789abcdef"));
    assert!(dbg.contains("[REDACTED]"));

    // Invalid WAL key hex fails validation.
    env.insert("POKER_WAL_MASTER_KEY_HEX", "not-64-hex");
    assert!(matches!(
        ServerConfig::from_lookup(|k| env.get(k).map(|v| (*v).to_owned())),
        Err(ConfigError::InvalidValue {
            key: "POKER_WAL_MASTER_KEY_HEX",
            ..
        })
    ));
}

#[test]
fn tls_pem_loader_validates_and_loads_ecdsa_certificate() {
    assert!(matches!(
        load_tls_acceptor_from_pem_bytes(b"", TEST_KEY_PEM),
        Err(TlsError::NoCertificates)
    ));
    assert!(matches!(
        load_tls_acceptor_from_pem_bytes(TEST_CERT_PEM, b""),
        Err(TlsError::NoPrivateKey)
    ));

    let acceptor = load_tls_acceptor_from_pem_bytes(TEST_CERT_PEM, TEST_KEY_PEM)
        .expect("valid self-signed cert+key should build TlsAcceptor");
    let _ = acceptor;
}

#[test]
fn production_http_gateway_health_metrics_age_gate_and_rate_limit() {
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

    // Create two users: one without 18+ confirmation, one verified + funded.
    let _ = block_on(auth.request_phone_otp("+14155550901", "127.0.0.1")).unwrap();
    let minor_code = sms.last_otp_for("+14155550901").unwrap();
    let minor_session = auth
        .verify_phone_otp("+14155550901", &minor_code, None)
        .unwrap();

    let _ = block_on(auth.request_phone_otp("+14155550902", "127.0.0.1")).unwrap();
    let adult_code = sms.last_otp_for("+14155550902").unwrap();
    let adult_session = auth
        .verify_phone_otp("+14155550902", &adult_code, None)
        .unwrap();
    auth.confirm_age_18_plus(adult_session.account.user_id)
        .unwrap();
    let adult_tokens = auth
        .refresh_session(&adult_session.tokens.refresh_token)
        .unwrap();
    let adult_billing_uid =
        poker_billing::UserId::from(adult_session.account.user_id.0.to_string());
    block_on(billing.grant_starter_credits(adult_billing_uid, 1_700_000_000)).unwrap();

    let services = ServerServices::from_concrete(
        Arc::clone(&auth) as Arc<dyn AuthPort>,
        clubs as Arc<dyn ClubPort>,
        ledger,
        billing as Arc<dyn BillingPort>,
        wal as Arc<dyn WalStore>,
        history,
    );

    let ready_flag = Arc::new(AtomicBool::new(true));
    let ready_clone = Arc::clone(&ready_flag);
    let extras = ProductionExtras {
        prometheus: None,
        pg_auth: None,
        pg_club: None,
        pg_tables: None,
        pg_ledger: None,
        pg_remote_config: None,
        pg_tournaments: None,
        tournament_manager: None,
        pg_stats: None,
        pg_club_schedules: None,
        club_schedule_service: None,
        stats_service: None,
        readiness_probe: Some(Arc::new(move || {
            let v = ready_clone.load(Ordering::SeqCst);
            Box::pin(async move { v })
        })),
        pg_pool_stats: None,
        redis_leases: None,
        receipt_verifier: None,
        social_verifier: None,
        sms_provider: None,
        notification_hub: None,
    };

    let mut cfg = ServerConfig::local_dev("127.0.0.1:0");
    cfg.rate_limit_rpm = 5;

    let handle = PokerServer::start_production(cfg, services, extras).unwrap();
    let addr = handle.local_addr();

    // 1. Health & readiness (never rate-limited).
    let (status, _, health_body) = send_http(addr, "GET", "/healthz", None, None);
    assert_eq!(status, 200);
    assert!(String::from_utf8_lossy(&health_body).contains("\"status\":\"ok\""));

    let (status, _, _) = send_http(addr, "GET", "/readyz", None, None);
    assert_eq!(status, 200);

    ready_flag.store(false, Ordering::SeqCst);
    let (status, _, _) = send_http(addr, "GET", "/readyz", None, None);
    assert_eq!(status, 503);
    ready_flag.store(true, Ordering::SeqCst);

    // 2. Prometheus /metrics exposition.
    let (status, _, metrics_body) = send_http(addr, "GET", "/metrics", None, None);
    assert_eq!(status, 200);
    let metrics_text = String::from_utf8_lossy(&metrics_body);
    assert!(metrics_text.contains("poker_tables_active"));

    // 3. 18+ age gate returns 403 AgeVerificationRequired for unverified user.
    let launch_payload = r#"{
        "table_name": "Friday NLH",
        "max_seats": 6,
        "small_blind": 10,
        "big_blind": 20,
        "min_buyin": 200,
        "max_buyin": 2000,
        "action_clock_ms": 15000
    }"#;
    let (status, _, body) = send_http(
        addr,
        "POST",
        "/v1/tables/standalone",
        Some(&minor_session.tokens.access_token),
        Some(launch_payload),
    );
    assert_eq!(status, 403);
    assert!(String::from_utf8_lossy(&body).contains("age_verification_required"));

    // 4. Verified & funded user launches a standalone table via REST and resolves it.
    let (status, _, body) = send_http(
        addr,
        "POST",
        "/v1/tables/standalone",
        Some(&adult_tokens.access_token),
        Some(launch_payload),
    );
    assert_eq!(status, 201, "body={}", String::from_utf8_lossy(&body));
    let launched: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let room_code = launched["room_code"].as_str().unwrap().to_owned();
    assert_eq!(room_code.len(), 8);

    let (status, _, _) = send_http(
        addr,
        "GET",
        &format!("/tables/{room_code}"),
        Some(&adult_tokens.access_token),
        None,
    );
    assert_eq!(status, 200);

    // 5. Rate limiter kicks in with 429 once > rate_limit_rpm (5) API calls occur within 60s.
    let mut got_429 = false;
    for _ in 0..5 {
        let (st, _, _) = send_http(
            addr,
            "GET",
            "/v1/billing/wallet",
            Some(&adult_tokens.access_token),
            None,
        );
        if st == 429 {
            got_429 = true;
            break;
        }
    }
    assert!(
        got_429,
        "expected per-IP sliding-window rate limiter to return 429"
    );

    // Ensure TableTier::Standard constant holds (`100` CentiCredits/hour = 1.00 Credit/hr).
    assert_eq!(TableTier::Standard.hourly_cost(), 100);
    handle.shutdown();
}

#[test]
fn config_tls_mode_proxy_allows_edge_termination_without_local_certs() {
    let mut env = HashMap::new();
    env.insert("POKER_TLS_MODE", "proxy");
    env.insert("POKER_JWT_SECRET", "prod-secret-key");
    env.insert("PORT", "8080");

    // In proxy mode, no TLS certs and no allow_insecure_plaintext are needed,
    // while POKER_JWT_SECRET remains mandatory.
    let cfg = ServerConfig::from_lookup(|k| env.get(k).map(|v| (*v).to_owned())).unwrap();
    assert_eq!(cfg.tls_mode, TlsMode::Proxy);
    assert!(!cfg.tls_enabled());
    assert!(!cfg.allow_insecure_plaintext);
    assert_eq!(cfg.bind_addr, "0.0.0.0:8080");

    env.remove("POKER_JWT_SECRET");
    assert_eq!(
        ServerConfig::from_lookup(|k| env.get(k).map(|v| (*v).to_owned())).unwrap_err(),
        ConfigError::MissingRequired("POKER_JWT_SECRET")
    );

    env.insert("POKER_JWT_SECRET", "prod-secret-key");
    env.insert("POKER_TLS_MODE", "invalid-mode");
    assert!(matches!(
        ServerConfig::from_lookup(|k| env.get(k).map(|v| (*v).to_owned())),
        Err(ConfigError::InvalidValue {
            key: "POKER_TLS_MODE",
            ..
        })
    ));
}

#[test]
fn proxy_tls_mode_health_and_forwarded_client_ip_rate_limit() {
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

    let _ = block_on(auth.request_phone_otp("+14155550911", "127.0.0.1")).unwrap();
    let code = sms.last_otp_for("+14155550911").unwrap();
    let session = auth.verify_phone_otp("+14155550911", &code, None).unwrap();

    let services = ServerServices::from_concrete(
        Arc::clone(&auth) as Arc<dyn AuthPort>,
        clubs as Arc<dyn ClubPort>,
        ledger,
        billing as Arc<dyn BillingPort>,
        wal as Arc<dyn WalStore>,
        history,
    );

    let mut cfg = ServerConfig::local_dev("127.0.0.1:0");
    cfg.tls_mode = TlsMode::Proxy;
    cfg.allow_insecure_plaintext = false;
    cfg.rate_limit_rpm = 2;

    let handle = PokerServer::start_production(cfg, services, ProductionExtras::default()).unwrap();
    let addr = handle.local_addr();

    let (status, _, health_body) = send_http(addr, "GET", "/healthz", None, None);
    assert_eq!(status, 200);
    let health_text = String::from_utf8_lossy(&health_body);
    assert!(health_text.contains("\"tls_mode\":\"proxy\""));
    assert!(health_text.contains("\"tls_enabled\":false"));

    // Client A sends 2 allowed requests, 3rd throttled (429) using Fly-Client-IP.
    let (s1, _, _) = send_http_headers(
        addr,
        "GET",
        "/v1/billing/wallet",
        Some(&session.tokens.access_token),
        None,
        &[("Fly-Client-IP", "198.51.100.10")],
    );
    let (s2, _, _) = send_http_headers(
        addr,
        "GET",
        "/v1/billing/wallet",
        Some(&session.tokens.access_token),
        None,
        &[("Fly-Client-IP", "198.51.100.10")],
    );
    let (s3, _, _) = send_http_headers(
        addr,
        "GET",
        "/v1/billing/wallet",
        Some(&session.tokens.access_token),
        None,
        &[("Fly-Client-IP", "198.51.100.10")],
    );
    assert_eq!((s1, s2, s3), (200, 200, 429));

    // Client B arriving through the same proxy TCP socket still has its own bucket.
    let (sb, _, _) = send_http_headers(
        addr,
        "GET",
        "/v1/billing/wallet",
        Some(&session.tokens.access_token),
        None,
        &[("X-Forwarded-For", "198.51.100.20, 10.0.0.1")],
    );
    assert_eq!(sb, 200);

    handle.shutdown();
}

#[test]
fn config_fly_region_and_machine_id_fallbacks() {
    let mut env = HashMap::new();
    env.insert("POKER_TLS_MODE", "proxy");
    env.insert("POKER_JWT_SECRET", "prod-secret");
    env.insert("FLY_REGION", "bom");
    env.insert("FLY_MACHINE_ID", "e78439d6c20183");

    let cfg = ServerConfig::from_lookup(|k| env.get(k).map(|v| (*v).to_owned())).unwrap();
    assert_eq!(cfg.region, "bom");
    assert_eq!(cfg.node_id, "e78439d6c20183");
    assert_eq!(cfg.tls_mode, TlsMode::Proxy);

    // Explicit POKER_* overrides FLY_* values.
    env.insert("POKER_REGION", "maa");
    env.insert("POKER_NODE_ID", "custom-node-9");
    let cfg2 = ServerConfig::from_lookup(|k| env.get(k).map(|v| (*v).to_owned())).unwrap();
    assert_eq!(cfg2.region, "maa");
    assert_eq!(cfg2.node_id, "custom-node-9");
}

#[test]
fn fly_replay_routes_table_http_and_ws_upgrade_to_owning_machine() {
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

    let _ = block_on(auth.request_phone_otp("+14155550922", "127.0.0.1")).unwrap();
    let code = sms.last_otp_for("+14155550922").unwrap();
    let session = auth.verify_phone_otp("+14155550922", &code, None).unwrap();
    auth.confirm_age_18_plus(session.account.user_id).unwrap();
    let tokens = auth.refresh_session(&session.tokens.refresh_token).unwrap();

    let mut services = ServerServices::from_concrete(
        Arc::clone(&auth) as Arc<dyn AuthPort>,
        clubs as Arc<dyn ClubPort>,
        ledger,
        billing as Arc<dyn BillingPort>,
        wal as Arc<dyn WalStore>,
        history,
    );
    services.default_region = "bom".to_owned();
    services.primary_node_id = "machine-b".to_owned();

    // Register remote owner "machine-a" holding lease for TableId(42) and room code "ABCD12".
    let t_ms = now_ms();
    services.directory.register_node("machine-a", "bom", t_ms);
    services.directory.register_node("machine-b", "bom", t_ms);
    services
        .directory
        .acquire_lease(TableId(42), "bom", "machine-a", t_ms)
        .unwrap();
    services.directory.register_room_code("ABCD12", TableId(42));

    let mut cfg = ServerConfig::local_dev("127.0.0.1:0");
    cfg.tls_mode = TlsMode::Proxy;
    cfg.allow_insecure_plaintext = false;
    cfg.region = "bom".to_owned();
    cfg.node_id = "machine-b".to_owned();

    let handle = PokerServer::start_production(cfg, services, ProductionExtras::default()).unwrap();
    let addr = handle.local_addr();

    // 1. Public table lookup by numeric ID and 6-char room code replays to machine-a.
    let (st_num, head_num, _) = send_http(addr, "GET", "/tables/42", None, None);
    assert_eq!(st_num, 200);
    assert!(
        head_num
            .to_ascii_lowercase()
            .contains("fly-replay: instance=machine-a"),
        "expected fly-replay header, got:\n{head_num}"
    );

    let (st_code, head_code, _) = send_http(addr, "GET", "/tables/abcd12", None, None);
    assert_eq!(st_code, 200);
    assert!(head_code
        .to_ascii_lowercase()
        .contains("fly-replay: instance=machine-a"));

    // 2. Authenticated REST table view endpoint replays to machine-a.
    let (st_v1, head_v1, _) = send_http(
        addr,
        "GET",
        "/v1/tables/42",
        Some(&tokens.access_token),
        None,
    );
    assert_eq!(st_v1, 200);
    assert!(head_v1
        .to_ascii_lowercase()
        .contains("fly-replay: instance=machine-a"));

    // 3. WebSocket upgrade (/ws?table_id=...) emits Fly-Replay BEFORE 101 Switching Protocols.
    let ws_key = base64_encode(b"0123456789abcdef");
    let (st_ws, head_ws, _) = send_http_headers(
        addr,
        "GET",
        "/ws?table_id=ABCD12",
        None,
        None,
        &[
            ("Connection", "close, Upgrade"),
            ("Upgrade", "websocket"),
            ("Sec-WebSocket-Key", &ws_key),
            ("Sec-WebSocket-Version", "13"),
        ],
    );
    assert_eq!(st_ws, 200, "head={head_ws}");
    assert!(head_ws
        .to_ascii_lowercase()
        .contains("fly-replay: instance=machine-a"));

    // 4. Loop guard: if Fly-Replay-Src is already present, do not emit another Fly-Replay.
    let (st_loop, head_loop, _) = send_http_headers(
        addr,
        "GET",
        "/tables/42",
        None,
        None,
        &[("Fly-Replay-Src", "instance=machine-a")],
    );
    assert_eq!(st_loop, 404);
    assert!(!head_loop.to_ascii_lowercase().contains("fly-replay:"));

    handle.shutdown();
}

#[test]
fn config_parses_billing_and_dev_flags_and_redacts_promo_secret() {
    let mut env = HashMap::new();
    env.insert("POKER_TLS_MODE", "proxy");
    env.insert("POKER_JWT_SECRET", "prod-secret");
    env.insert("POKER_PROMO_ADMIN_SECRET", "top-secret-promo-key");

    // Default prod config: dev login, beta purchase, unverified IAP, stub web checkout all false.
    let prod_cfg = ServerConfig::from_lookup(|k| env.get(k).map(|v| (*v).to_owned())).unwrap();
    assert!(!prod_cfg.allow_dev_login);
    assert!(!prod_cfg.allow_beta_purchase);
    assert!(!prod_cfg.allow_unverified_iap);
    assert!(!prod_cfg.allow_stub_web_checkout);
    assert_eq!(
        prod_cfg.promo_admin_secret.as_deref(),
        Some("top-secret-promo-key")
    );
    let dbg = format!("{prod_cfg:?}");
    assert!(!dbg.contains("top-secret-promo-key"));

    // Enabling POKER_ALLOW_DEV_LOGIN keeps allow_beta_purchase = false unless explicitly enabled.
    env.insert("POKER_ALLOW_DEV_LOGIN", "true");
    let dev_cfg = ServerConfig::from_lookup(|k| env.get(k).map(|v| (*v).to_owned())).unwrap();
    assert!(dev_cfg.allow_dev_login);
    assert!(!dev_cfg.allow_beta_purchase);

    // Explicit POKER_ALLOW_BETA_PURCHASE=true enables beta purchases.
    env.insert("POKER_ALLOW_BETA_PURCHASE", "true");
    let beta_cfg = ServerConfig::from_lookup(|k| env.get(k).map(|v| (*v).to_owned())).unwrap();
    assert!(beta_cfg.allow_beta_purchase);

    // Explicit POKER_ALLOW_BETA_PURCHASE=false disables beta purchases.
    env.insert("POKER_ALLOW_BETA_PURCHASE", "false");
    env.insert("POKER_ALLOW_UNVERIFIED_IAP", "true");
    env.insert("POKER_ALLOW_STUB_WEB_CHECKOUT", "true");
    env.insert("POKER_APPLE_VERIFY_URL", "https://apple.example/verify");
    env.insert("POKER_GOOGLE_VERIFY_URL", "https://google.example/verify");
    let custom_cfg = ServerConfig::from_lookup(|k| env.get(k).map(|v| (*v).to_owned())).unwrap();
    assert!(!custom_cfg.allow_beta_purchase);
    assert!(custom_cfg.allow_unverified_iap);
    assert!(custom_cfg.allow_stub_web_checkout);
    assert_eq!(
        custom_cfg.apple_verify_url.as_deref(),
        Some("https://apple.example/verify")
    );
    assert_eq!(
        custom_cfg.google_verify_url.as_deref(),
        Some("https://google.example/verify")
    );
}

#[test]
fn billing_http_catalog_redeem_purchase_receipts_history_and_promo_admin() {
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

    let _ = block_on(auth.request_phone_otp("+14155550931", "127.0.0.1")).unwrap();
    let code1 = sms.last_otp_for("+14155550931").unwrap();
    let sess1 = auth.verify_phone_otp("+14155550931", &code1, None).unwrap();
    auth.confirm_age_18_plus(sess1.account.user_id).unwrap();
    let tok1 = auth
        .refresh_session(&sess1.tokens.refresh_token)
        .unwrap()
        .access_token;

    let _ = block_on(auth.request_phone_otp("+14155550932", "127.0.0.1")).unwrap();
    let code2 = sms.last_otp_for("+14155550932").unwrap();
    let sess2 = auth.verify_phone_otp("+14155550932", &code2, None).unwrap();
    auth.confirm_age_18_plus(sess2.account.user_id).unwrap();
    let tok2 = auth
        .refresh_session(&sess2.tokens.refresh_token)
        .unwrap()
        .access_token;

    let uid1_billing = poker_billing::UserId::from(sess1.account.user_id.0.to_string());
    block_on(billing.grant_starter_credits(uid1_billing, 1_700_000_000)).unwrap();

    let services = ServerServices::from_concrete(
        Arc::clone(&auth) as Arc<dyn AuthPort>,
        clubs as Arc<dyn ClubPort>,
        ledger,
        Arc::clone(&billing) as Arc<dyn BillingPort>,
        wal as Arc<dyn WalStore>,
        history,
    );

    let mut cfg = ServerConfig::local_dev("127.0.0.1:0");
    cfg.rate_limit_rpm = 500;
    cfg.allow_dev_login = false;
    cfg.allow_beta_purchase = true;
    cfg.promo_admin_secret = Some("secret-promo-admin".to_owned());

    let handle = PokerServer::start_production(cfg, services, ProductionExtras::default()).unwrap();
    let addr = handle.local_addr();

    // 1. GET /v1/billing/catalog requires auth and returns flat 100/25 pricing + 3 packs.
    let (st, _, _) = send_http(addr, "GET", "/v1/billing/catalog", None, None);
    assert_eq!(st, 401);
    let (st, _, body) = send_http(addr, "GET", "/v1/billing/catalog", Some(&tok1), None);
    assert_eq!(st, 200);
    let cat: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(cat["hourly_rate_centi_credits"], 100);
    assert_eq!(cat["tick_cost_centi_credits"], 25);
    assert_eq!(cat["tick_duration_secs"], 900);
    assert_eq!(cat["starter_grant_centi_credits"], 400);
    assert_eq!(cat["preflight_min_centi_credits"], 100);
    assert_eq!(cat["beta_purchase_enabled"], true);
    assert_eq!(cat["packs"].as_array().unwrap().len(), 3);

    // 2. POST /v1/billing/promo-codes gated by allow_dev_login OR X-Admin-Secret.
    let promo_req = r#"{
        "code": "VIP_ONE",
        "amount_centi_credits": 500,
        "max_redemptions": 1,
        "active": true,
        "description": "Single-use VIP"
    }"#;
    let (st, _, body) = send_http(
        addr,
        "POST",
        "/v1/billing/promo-codes",
        Some(&tok1),
        Some(promo_req),
    );
    assert_eq!(st, 403, "body={}", String::from_utf8_lossy(&body));
    assert!(String::from_utf8_lossy(&body).contains("forbidden"));

    let (st, _, body) = send_http_headers(
        addr,
        "POST",
        "/v1/billing/promo-codes",
        Some(&tok1),
        Some(promo_req),
        &[("X-Admin-Secret", "secret-promo-admin")],
    );
    assert_eq!(st, 201, "body={}", String::from_utf8_lossy(&body));

    // Also create expired and inactive promos via admin secret.
    let (st, _, _) = send_http_headers(
        addr,
        "POST",
        "/v1/billing/promo-codes",
        Some(&tok1),
        Some(r#"{"code":"EXPIRED1","amount_centi_credits":100,"expires_at_secs":1000}"#),
        &[("X-Admin-Secret", "secret-promo-admin")],
    );
    assert_eq!(st, 201);
    let (st, _, _) = send_http_headers(
        addr,
        "POST",
        "/v1/billing/promo-codes",
        Some(&tok1),
        Some(r#"{"code":"INACTIVE1","amount_centi_credits":100,"active":false}"#),
        &[("X-Admin-Secret", "secret-promo-admin")],
    );
    assert_eq!(st, 201);

    // 3. POST /v1/billing/redeem validation & error mappings.
    let (st_cfg, _, cfg_body) = send_http_headers(
        addr,
        "PUT",
        "/v1/admin/config",
        Some(&tok1),
        Some(r#"{"billing":{"promo_redemption_enabled":{"ios":true,"android":true}}}"#),
        &[("X-Admin-Secret", "secret-promo-admin")],
    );
    assert_eq!(st_cfg, 200, "cfg={}", String::from_utf8_lossy(&cfg_body));
    let (st, _, body) = send_http(
        addr,
        "POST",
        "/v1/billing/redeem",
        Some(&tok1),
        Some(r#"{"code":"bad code!"}"#),
    );
    assert_eq!(st, 400);
    assert!(String::from_utf8_lossy(&body).contains("invalid_promo_code"));

    let (st, _, body) = send_http(
        addr,
        "POST",
        "/v1/billing/redeem",
        Some(&tok1),
        Some(r#"{"code":"DOES_NOT_EXIST"}"#),
    );
    assert_eq!(st, 404);
    assert!(String::from_utf8_lossy(&body).contains("promo_not_found"));

    let (st, _, body) = send_http(
        addr,
        "POST",
        "/v1/billing/redeem",
        Some(&tok1),
        Some(r#"{"code":"EXPIRED1"}"#),
    );
    assert_eq!(st, 400);
    assert!(String::from_utf8_lossy(&body).contains("invalid_promo_code"));

    let (st, _, body) = send_http(
        addr,
        "POST",
        "/v1/billing/redeem",
        Some(&tok1),
        Some(r#"{"code":"INACTIVE1"}"#),
    );
    assert_eq!(st, 400);
    assert!(String::from_utf8_lossy(&body).contains("invalid_promo_code"));

    // Redeem pre-seeded BETA20 with whitespace & lowercase -> normalized +2000 (400 -> 2400).
    let (st, _, body) = send_http(
        addr,
        "POST",
        "/v1/billing/redeem",
        Some(&tok1),
        Some(r#"{"code":"  beta20  "}"#),
    );
    assert_eq!(st, 200, "body={}", String::from_utf8_lossy(&body));
    let red_json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(red_json["code"], "BETA20");
    assert_eq!(red_json["credited_centi_credits"], 2000);
    assert_eq!(red_json["new_balance_centi_credits"], 2400);

    // Duplicate redemption by same user -> 409 promo_already_redeemed.
    let (st, _, body) = send_http(
        addr,
        "POST",
        "/v1/billing/redeem",
        Some(&tok1),
        Some(r#"{"code":"BETA20"}"#),
    );
    assert_eq!(st, 409);
    assert!(String::from_utf8_lossy(&body).contains("promo_already_redeemed"));

    // Single-use VIP_ONE redeemed by user 1 -> 2400 + 500 = 2900; user 2 gets 409 promo_exhausted.
    let (st, _, _) = send_http(
        addr,
        "POST",
        "/v1/billing/redeem",
        Some(&tok1),
        Some(r#"{"code":"vip_one"}"#),
    );
    assert_eq!(st, 200);
    let (st, _, body) = send_http(
        addr,
        "POST",
        "/v1/billing/redeem",
        Some(&tok2),
        Some(r#"{"code":"VIP_ONE"}"#),
    );
    assert_eq!(st, 409);
    assert!(String::from_utf8_lossy(&body).contains("promo_exhausted"));

    // 4. POST /v1/billing/purchase idempotency & unknown SKU check.
    let (st, _, body) = send_http(
        addr,
        "POST",
        "/v1/billing/purchase",
        Some(&tok1),
        Some(r#"{"product_sku":"unknown_pack"}"#),
    );
    assert_eq!(st, 400);
    assert!(String::from_utf8_lossy(&body).contains("invalid_receipt"));

    let purchase_body = r#"{
        "product_sku": "pack_starter_10",
        "idempotency_key": "550e8400-e29b-41d4-a716-446655440000"
    }"#;
    let (st, _, body) = send_http(
        addr,
        "POST",
        "/v1/billing/purchase",
        Some(&tok1),
        Some(purchase_body),
    );
    assert_eq!(st, 200, "body={}", String::from_utf8_lossy(&body));
    let p_json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(p_json["provider"], "beta_sandbox");
    assert_eq!(p_json["credited_centi_credits"], 1000);
    assert_eq!(p_json["new_balance_centi_credits"], 3900);
    assert_eq!(p_json["already_processed"], false);

    // Replay same idempotency_key -> already_processed: true, credited_centi_credits: 0.
    let (st, _, body) = send_http(
        addr,
        "POST",
        "/v1/billing/purchase",
        Some(&tok1),
        Some(purchase_body),
    );
    assert_eq!(st, 200);
    let p_replay: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(p_replay["credited_centi_credits"], 0);
    assert_eq!(p_replay["new_balance_centi_credits"], 3900);
    assert_eq!(p_replay["already_processed"], true);

    // 5. POST /v1/billing/receipts rejects starter_grant/beta_sandbox, binds owner_id to claims.sub, returns 409 on conflict.
    let (st, _, body) = send_http(
        addr,
        "POST",
        "/v1/billing/receipts",
        Some(&tok1),
        Some(
            r#"{"provider":"starter_grant","external_tx_id":"x","product_sku":"starter_grant_4","payload_token":"t"}"#,
        ),
    );
    assert_eq!(st, 400);
    assert!(String::from_utf8_lossy(&body).contains("invalid_receipt"));

    let (st, _, body) = send_http(
        addr,
        "POST",
        "/v1/billing/receipts",
        Some(&tok1),
        Some(
            r#"{"provider":"beta_sandbox","external_tx_id":"x","product_sku":"pack_starter_10","payload_token":"t"}"#,
        ),
    );
    assert_eq!(st, 400);
    assert!(String::from_utf8_lossy(&body).contains("invalid_receipt"));

    let receipt_body = format!(
        r#"{{
            "provider": "google_play",
            "owner_id": {},
            "external_tx_id": "GPA.1234-5678",
            "product_sku": "pack_regular_45",
            "payload_token": "valid-play-token"
        }}"#,
        sess2.account.user_id.0
    );
    let (st, _, body) = send_http(
        addr,
        "POST",
        "/v1/billing/receipts",
        Some(&tok1),
        Some(&receipt_body),
    );
    assert_eq!(st, 200, "body={}", String::from_utf8_lossy(&body));
    let r_json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    // Must ignore body.owner_id and credit authenticated claims.sub (user 1).
    assert_eq!(r_json["owner_id"], sess1.account.user_id.0);
    assert_eq!(r_json["credited_centi_credits"], 4500);
    assert_eq!(r_json["new_balance_centi_credits"], 8400);

    // Different user (tok2) submitting the same external_tx_id -> 409 receipt_conflict.
    let (st, _, body) = send_http(
        addr,
        "POST",
        "/v1/billing/receipts",
        Some(&tok2),
        Some(&receipt_body),
    );
    assert_eq!(st, 409, "body={}", String::from_utf8_lossy(&body));
    assert!(String::from_utf8_lossy(&body).contains("receipt_conflict"));

    // 6. Launch a table with pro_tier: true -> flat 100/hr, 25/tick!
    let launch_payload = r#"{
        "table_name": "Legacy Pro Flag Table",
        "pro_tier": true,
        "max_seats": 6,
        "small_blind": 10,
        "big_blind": 20,
        "min_buyin": 200,
        "max_buyin": 2000,
        "action_clock_ms": 15000
    }"#;
    let (st, _, body) = send_http(
        addr,
        "POST",
        "/v1/tables/standalone",
        Some(&tok1),
        Some(launch_payload),
    );
    assert_eq!(st, 201);
    let launched: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let tid = TableId(launched["table_id"].as_u64().unwrap());
    let tick_out = handle
        .trigger_billing_tick(tid, 0, poker_server::now_secs())
        .unwrap();
    assert!(matches!(
        tick_out,
        TickOutcome::Charged {
            amount_charged: 25,
            remaining_balance: 8375,
            ..
        }
    ));

    // 7. GET /v1/billing/history cursor pagination + kind filtering + invalid_filter.
    let (st, _, body) = send_http(
        addr,
        "GET",
        "/v1/billing/history?kind=bogus",
        Some(&tok1),
        None,
    );
    assert_eq!(st, 400);
    assert!(String::from_utf8_lossy(&body).contains("invalid_filter"));

    let (st, _, body) = send_http(
        addr,
        "GET",
        "/v1/billing/history?limit=2",
        Some(&tok1),
        None,
    );
    assert_eq!(st, 200);
    let page1: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(page1["balance_centi_credits"], 8375);
    assert_eq!(page1["entries"].as_array().unwrap().len(), 2);
    assert_eq!(page1["has_more"], true);
    let cursor = page1["next_cursor"].as_u64().unwrap();
    assert_eq!(page1["entries"][0]["kind"], "table_tick");
    assert_eq!(page1["entries"][0]["delta_centi_credits"], -25);
    assert_eq!(page1["entries"][0]["table_id"], tid.0.to_string());

    let (st, _, body) = send_http(
        addr,
        "GET",
        &format!("/v1/billing/history?limit=10&before_entry_id={cursor}"),
        Some(&tok1),
        None,
    );
    assert_eq!(st, 200);
    let page2: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(page2["has_more"], false);
    assert!(page2["entries"]
        .as_array()
        .unwrap()
        .iter()
        .all(|e| e["entry_id"].as_u64().unwrap() < cursor));

    let (st, _, body) = send_http(
        addr,
        "GET",
        "/v1/billing/history?kind=charges",
        Some(&tok1),
        None,
    );
    assert_eq!(st, 200);
    let charges: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(charges["entries"].as_array().unwrap().len(), 1);
    assert_eq!(charges["entries"][0]["kind"], "table_tick");

    let (st, _, body) = send_http(
        addr,
        "GET",
        "/v1/billing/history?kind=promo_redemption",
        Some(&tok1),
        None,
    );
    assert_eq!(st, 200);
    let promos: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(promos["entries"].as_array().unwrap().len(), 2);

    handle.shutdown();
}

#[test]
fn beta_purchase_disabled_returns_403_and_dev_login_enables_promo_creation() {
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

    let _ = block_on(auth.request_phone_otp("+14155550941", "127.0.0.1")).unwrap();
    let code = sms.last_otp_for("+14155550941").unwrap();
    let sess = auth.verify_phone_otp("+14155550941", &code, None).unwrap();
    auth.confirm_age_18_plus(sess.account.user_id).unwrap();
    let tok = auth
        .refresh_session(&sess.tokens.refresh_token)
        .unwrap()
        .access_token;

    let services = ServerServices::from_concrete(
        Arc::clone(&auth) as Arc<dyn AuthPort>,
        clubs as Arc<dyn ClubPort>,
        ledger,
        billing as Arc<dyn BillingPort>,
        wal as Arc<dyn WalStore>,
        history,
    );

    let mut cfg = ServerConfig::local_dev("127.0.0.1:0");
    cfg.rate_limit_rpm = 100;
    cfg.allow_beta_purchase = false;
    cfg.allow_dev_login = true;

    let handle = PokerServer::start_production(cfg, services, ProductionExtras::default()).unwrap();
    let addr = handle.local_addr();

    let (st, _, body) = send_http(addr, "GET", "/v1/billing/catalog", Some(&tok), None);
    assert_eq!(st, 200);
    let cat: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(cat["beta_purchase_enabled"], false);

    let (st, _, body) = send_http(
        addr,
        "POST",
        "/v1/billing/purchase",
        Some(&tok),
        Some(r#"{"product_sku":"pack_starter_10"}"#),
    );
    assert_eq!(st, 403, "body={}", String::from_utf8_lossy(&body));
    assert!(String::from_utf8_lossy(&body).contains("beta_purchase_disabled"));

    // SEC-24: Even with allow_dev_login=true, POST /v1/billing/promo-codes fails closed (403) without promo_admin_secret.
    let (st, _, body) = send_http(
        addr,
        "POST",
        "/v1/billing/promo-codes",
        Some(&tok),
        Some(r#"{"code":"DEV15","amount_centi_credits":1500}"#),
    );
    assert_eq!(st, 403, "body={}", String::from_utf8_lossy(&body));

    handle.shutdown();
}

#[test]
fn active_tables_supports_gzip_compression_and_async_actor_oneshot_commands() {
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

    let _ = block_on(auth.request_phone_otp("+14155550942", "127.0.0.1")).unwrap();
    let code = sms.last_otp_for("+14155550942").unwrap();
    let sess = auth.verify_phone_otp("+14155550942", &code, None).unwrap();
    auth.confirm_age_18_plus(sess.account.user_id).unwrap();
    let tok = auth
        .refresh_session(&sess.tokens.refresh_token)
        .unwrap()
        .access_token;

    let services = ServerServices::from_concrete(
        Arc::clone(&auth) as Arc<dyn AuthPort>,
        clubs as Arc<dyn ClubPort>,
        ledger,
        billing as Arc<dyn BillingPort>,
        wal as Arc<dyn WalStore>,
        history,
    );

    let mut cfg = ServerConfig::local_dev("127.0.0.1:0");
    cfg.allow_dev_login = true;
    cfg.promo_admin_secret = Some("gzip-test-admin".to_owned());
    let handle = PokerServer::start_production(cfg, services, ProductionExtras::default()).unwrap();
    let addr = handle.local_addr();

    // Seed credits via promo admin secret and launch a standalone table.
    let (st_cfg, _, cfg_body) = send_http_headers(
        addr,
        "PUT",
        "/v1/admin/config",
        Some(&tok),
        Some(r#"{"billing":{"promo_redemption_enabled":{"ios":true,"android":true}}}"#),
        &[("X-Admin-Secret", "gzip-test-admin")],
    );
    assert_eq!(st_cfg, 200, "cfg={}", String::from_utf8_lossy(&cfg_body));
    let (st, _, body) = send_http_headers(
        addr,
        "POST",
        "/v1/billing/promo-codes",
        Some(&tok),
        Some(r#"{"code":"OPTGZIP","amount_centi_credits":2000}"#),
        &[("X-Admin-Secret", "gzip-test-admin")],
    );
    assert_eq!(st, 201, "body={}", String::from_utf8_lossy(&body));
    let (st, _, body) = send_http(
        addr,
        "POST",
        "/v1/billing/redeem",
        Some(&tok),
        Some(r#"{"code":"OPTGZIP"}"#),
    );
    assert_eq!(st, 200, "body={}", String::from_utf8_lossy(&body));

    let launch_payload = r#"{
        "table_name": "Compressed Table",
        "max_seats": 6,
        "small_blind": 10,
        "big_blind": 20,
        "min_buyin": 200,
        "max_buyin": 2000,
        "action_clock_ms": 15000
    }"#;
    let (st, _, body) = send_http(
        addr,
        "POST",
        "/v1/tables/standalone",
        Some(&tok),
        Some(launch_payload),
    );
    assert_eq!(st, 201, "body={}", String::from_utf8_lossy(&body));
    let launched: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let tid = TableId(launched["table_id"].as_u64().unwrap());

    // Exercise TableActorHandle::apply_command_async + project_view_async directly via oneshot channels.
    let uid = poker_core::UserId(sess.account.user_id.0);
    let events = block_on(handle.apply_table_command_async(
        tid,
        poker_core::EngineCommand::SeatPlayer {
            player_id: uid,
            display_name: "AsyncHero".to_owned(),
            seat: 0,
            buyin: 1_000,
            now_ms: now_ms(),
        },
    ))
    .unwrap();
    assert!(!events.is_empty());
    let view = block_on(handle.project_table_view_async(tid, Some(uid))).unwrap();
    assert_eq!(view.seats[0].as_ref().unwrap().player_id, uid);

    // Request GET /v1/tables/active with Accept-Encoding: gzip and confirm gzip response.
    let (st, head, resp_body) = send_http_headers(
        addr,
        "GET",
        "/v1/tables/active",
        Some(&tok),
        None,
        &[("Accept-Encoding", "gzip")],
    );
    assert_eq!(st, 200);
    let head_lower = head.to_ascii_lowercase();
    assert!(
        head_lower.contains("content-encoding: gzip"),
        "expected gzip content-encoding header, got:\n{head}"
    );
    assert!(
        resp_body.windows(2).any(|w| w == [0x1f, 0x8b]),
        "expected gzip magic bytes in compressed payload"
    );

    handle.shutdown();
}

#[test]
fn request_id_middleware_and_diagnostics_report_e2e() {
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
    let _ = block_on(auth.request_phone_otp("+14155550943", "127.0.0.1")).unwrap();
    let code = sms.last_otp_for("+14155550943").unwrap();
    let sess = auth.verify_phone_otp("+14155550943", &code, None).unwrap();
    auth.confirm_age_18_plus(sess.account.user_id).unwrap();
    let tok = sess.tokens.access_token;

    let services = ServerServices::from_concrete(
        Arc::clone(&auth) as Arc<dyn AuthPort>,
        clubs as Arc<dyn ClubPort>,
        ledger,
        billing as Arc<dyn BillingPort>,
        wal as Arc<dyn WalStore>,
        history,
    );
    let mut cfg = ServerConfig::local_dev("127.0.0.1:0");
    cfg.rate_limit_rpm = 500;
    cfg.allow_dev_login = true;
    let handle = PokerServer::start_production(cfg, services, ProductionExtras::default()).unwrap();
    let addr = handle.local_addr();

    // 1. Auto-generated X-Request-Id is returned on healthz.
    let (st, head, _) = send_http(addr, "GET", "/healthz", None, None);
    assert_eq!(st, 200);
    assert!(
        head.to_ascii_lowercase().contains("x-request-id: req_"),
        "expected generated x-request-id header, got:\n{head}"
    );

    // 2. Client-supplied X-Request-Id is echoed back.
    let (st, head, _) = send_http_headers(
        addr,
        "GET",
        "/healthz",
        None,
        None,
        &[("X-Request-Id", "client-trace-42")],
    );
    assert_eq!(st, 200);
    assert!(
        head.to_ascii_lowercase()
            .contains("x-request-id: client-trace-42"),
        "expected echoed x-request-id header, got:\n{head}"
    );

    // 3. Unauthenticated POST /v1/diagnostics/report is rejected with 401.
    let (st, _, _) = send_http(
        addr,
        "POST",
        "/v1/diagnostics/report",
        None,
        Some(r#"{"summary":"test","platform":"ios","app_version":"1.0","recent_events":[]}"#),
    );
    assert_eq!(st, 401);

    // 4. Authenticated POST /v1/diagnostics/report accepts bundle & caps events at 100.
    let (st, _, _) = send_http(
        addr,
        "POST",
        "/v1/diagnostics/report",
        Some(&tok),
        Some(r#"{"summary":"   ","platform":"ios","app_version":"1.0","recent_events":[]}"#),
    );
    assert_eq!(st, 400);

    let events: Vec<String> = (0..120).map(|i| format!("ev_{i}")).collect();
    let payload = serde_json::json!({
        "table_id": 7,
        "hand_id": 47,
        "summary": "WS stalled after resume",
        "platform": "android",
        "app_version": "1.0.0",
        "recent_events": events,
    })
    .to_string();
    let (st, _, body) = send_http(
        addr,
        "POST",
        "/v1/diagnostics/report",
        Some(&tok),
        Some(&payload),
    );
    assert_eq!(st, 202, "body={}", String::from_utf8_lossy(&body));
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["accepted"], true);
    assert!(json["report_id"]
        .as_str()
        .unwrap_or("")
        .starts_with("diag_"));

    handle.shutdown();
}
