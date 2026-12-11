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
use poker_billing::{BillingPort, InMemoryBillingService, TableTier};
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
        readiness_probe: Some(Arc::new(move || {
            let v = ready_clone.load(Ordering::SeqCst);
            Box::pin(async move { v })
        })),
        redis_leases: None,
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
    assert_eq!(room_code.len(), 6);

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
