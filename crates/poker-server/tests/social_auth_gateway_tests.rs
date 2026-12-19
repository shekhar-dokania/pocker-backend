//! HTTP gateway integration tests for social auth (`GET /v1/auth/providers`,
//! `POST /v1/auth/{google,apple,facebook,dev,refresh,logout,apple/revocation}`,
//! and HTTPS OAuth browser callback relays).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use poker_auth::{
    AppleRevocationEvent, AppleRevocationEventType, AuthPort, MockOidcVerifier, OidcClaims,
    OidcProvider, SocialAuthVerifierPort, Timestamp, UserId,
};
use poker_billing::{BillingPort, InMemoryBillingService};
use poker_clubs::{ClubLimitsConfig, ClubPort, InMemoryClubService};
use poker_history::InMemoryHistoryStore;
use poker_ledger::InMemoryClubLedger;
use poker_pg::{connect_and_migrate, PgAuthRepo, PgPoolConfig};
use poker_server::{ConfigError, PokerServer, ProductionExtras, ServerConfig, ServerServices};
use poker_wal::{InMemoryWalStore, WalStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn unique_tag(label: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("gw-{label}-{nanos}-{seq}")
}

async fn send_http_raw(
    addr: SocketAddr,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    content_type: Option<&str>,
    body: &str,
) -> (u16, HashMap<String, String>, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).await.expect("connect test server");
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    if let Some(tok) = bearer {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    if let Some(ct) = content_type {
        req.push_str(&format!(
            "Content-Type: {ct}\r\nContent-Length: {}\r\n",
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
        .expect("HTTP response terminator");
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .expect("status code");
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    (status, headers, raw[split + 4..].to_vec())
}

async fn send_json(
    addr: SocketAddr,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    json_body: Option<serde_json::Value>,
) -> (u16, serde_json::Value) {
    let (ct, body) = match json_body {
        Some(v) => (Some("application/json"), v.to_string()),
        None => (None, String::new()),
    };
    let (status, _headers, resp_bytes) = send_http_raw(addr, method, path, bearer, ct, &body).await;
    let json = serde_json::from_slice(&resp_bytes).unwrap_or(serde_json::Value::Null);
    (status, json)
}

async fn start_pg_gateway(
    cfg: ServerConfig,
    mock_verifier: Arc<MockOidcVerifier>,
) -> Option<(Arc<PgAuthRepo>, poker_server::ServerHandle)> {
    let Ok(database_url) = std::env::var("DATABASE_URL") else {
        eprintln!("skipping social_auth_gateway_tests PG test: DATABASE_URL not set");
        return None;
    };
    let pool = connect_and_migrate(&PgPoolConfig::new(database_url))
        .await
        .expect("connect_and_migrate");

    let pg_auth = Arc::new(PgAuthRepo::new(pool, cfg.jwt_config()));
    let clubs = Arc::new(InMemoryClubService::new(
        Arc::clone(&pg_auth),
        ClubLimitsConfig::default(),
    ));
    let services = ServerServices::from_concrete(
        Arc::clone(&pg_auth) as Arc<dyn AuthPort>,
        clubs as Arc<dyn ClubPort>,
        Arc::new(InMemoryClubLedger::default()),
        Arc::new(InMemoryBillingService::new()) as Arc<dyn BillingPort>,
        Arc::new(InMemoryWalStore::new()) as Arc<dyn WalStore>,
        Arc::new(InMemoryHistoryStore::default()),
    );
    let extras = ProductionExtras {
        pg_auth: Some(Arc::clone(&pg_auth)),
        social_verifier: Some(mock_verifier as Arc<dyn SocialAuthVerifierPort>),
        ..ProductionExtras::default()
    };
    let handle = PokerServer::start_production(cfg, services, extras).unwrap();
    Some((pg_auth, handle))
}

#[test]
fn server_config_loads_social_auth_env_redacts_secrets_and_validates_ttls() {
    let mut env = HashMap::new();
    env.insert("POKER_ALLOW_INSECURE_PLAINTEXT", "true");
    env.insert("POKER_JWT_SECRET", "jwt-secret-value-for-test-only");
    env.insert("POKER_PUBLIC_BASE_URL", "https://api.example.com/");
    env.insert("POKER_JWT_ACCESS_TTL_SECS", "900");
    env.insert("POKER_JWT_REFRESH_TTL_SECS", "2592000");
    env.insert("POKER_GOOGLE_CLIENT_ID", "web-g-id");
    env.insert("POKER_GOOGLE_CLIENT_IDS", "web-g-id,extra-g-id");
    env.insert("POKER_GOOGLE_IOS_CLIENT_ID", "ios-g-id");
    env.insert("POKER_GOOGLE_ANDROID_CLIENT_ID", "android-g-id");
    env.insert("POKER_GOOGLE_CLIENT_SECRET", "super-secret-google-cs");
    env.insert("POKER_APPLE_BUNDLE_ID", "com.example.clubpoker");
    env.insert("POKER_APPLE_SERVICES_ID", "com.example.clubpoker.signin");
    env.insert("POKER_APPLE_TEAM_ID", "TEAM123");
    env.insert("POKER_APPLE_AUTH_KEY_ID", "AUTHKEY1");
    env.insert("POKER_APPLE_AUTH_PRIVATE_KEY_PEM", "PRIVATE_KEY_SECRET_PEM");
    env.insert("POKER_APPLE_KEY_ID", "IAPKEY99");
    env.insert("POKER_APPLE_PRIVATE_KEY_PEM", "IAP_PEM_SECRET");
    env.insert("POKER_FACEBOOK_APP_ID", "fb-app-1");
    env.insert("POKER_FACEBOOK_APP_SECRET", "fb-app-secret-value");
    env.insert("POKER_FACEBOOK_CLIENT_TOKEN", "fb-client-tok-value");

    let cfg = ServerConfig::from_lookup(|k| env.get(k).map(|v| (*v).to_owned())).unwrap();
    let dbg = format!("{cfg:?}");
    assert!(!dbg.contains("super-secret-google-cs"));
    assert!(!dbg.contains("PRIVATE_KEY_SECRET_PEM"));
    assert!(!dbg.contains("fb-app-secret-value"));
    assert!(!dbg.contains("fb-client-tok-value"));

    assert_eq!(
        cfg.primary_google_web_client_id().as_deref(),
        Some("web-g-id")
    );
    assert_eq!(
        cfg.effective_google_client_ids(),
        vec!["web-g-id", "extra-g-id", "ios-g-id", "android-g-id"]
    );
    assert_eq!(
        cfg.effective_apple_client_ids(),
        vec!["com.example.clubpoker", "com.example.clubpoker.signin"]
    );
    assert_eq!(
        cfg.effective_google_redirect_uri().as_deref(),
        Some("https://api.example.com/v1/auth/google/callback")
    );
    assert_eq!(
        cfg.effective_apple_redirect_uri().as_deref(),
        Some("https://api.example.com/v1/auth/apple/callback")
    );
    assert_eq!(
        cfg.effective_facebook_redirect_uri(),
        "https://api.example.com/v1/auth/facebook/callback"
    );
    assert_eq!(cfg.apple_key_id.as_deref(), Some("IAPKEY99"));
    assert_eq!(cfg.apple_auth_key_id.as_deref(), Some("AUTHKEY1"));

    env.insert("POKER_JWT_ACCESS_TTL_SECS", "0");
    assert!(matches!(
        ServerConfig::from_lookup(|k| env.get(k).map(|v| (*v).to_owned())),
        Err(ConfigError::InvalidValue {
            key: "POKER_JWT_ACCESS_TTL_SECS",
            ..
        })
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auth_providers_discovery_and_oauth_callback_relays() {
    let mut cfg = ServerConfig::local_dev("127.0.0.1:0");
    cfg.allow_dev_login = true;
    cfg.public_base_url = Some("https://api.clubpoker.test".to_owned());
    cfg.google_client_id = Some("g-web-1".to_owned());
    cfg.google_ios_client_id = Some("g-ios-1".to_owned());
    cfg.apple_bundle_id = Some("com.example.clubpoker".to_owned());
    cfg.apple_services_id = Some("com.example.clubpoker.signin".to_owned());
    cfg.facebook_app_id = Some("fb-123".to_owned());
    // Intentionally leave facebook_app_secret None to verify oauth_supported=false, limited_login_supported=true.

    let services = ServerServices::in_memory().0;
    let handle = PokerServer::start_production(cfg, services, ProductionExtras::default()).unwrap();
    let addr = handle.local_addr();

    let (st, body) = send_json(addr, "GET", "/v1/auth/providers", None, None).await;
    assert_eq!(st, 200);
    assert_eq!(body["dev_login_enabled"], true);
    assert_eq!(body["google"]["enabled"], true);
    assert_eq!(body["google"]["client_id"], "g-web-1");
    assert_eq!(body["google"]["ios_client_id"], "g-ios-1");
    assert_eq!(
        body["google"]["redirect_uri"],
        "https://api.clubpoker.test/v1/auth/google/callback"
    );
    assert_eq!(body["apple"]["enabled"], true);
    assert_eq!(body["apple"]["service_id"], "com.example.clubpoker.signin");
    assert_eq!(body["apple"]["bundle_id"], "com.example.clubpoker");
    assert_eq!(body["facebook"]["enabled"], true);
    assert_eq!(body["facebook"]["app_id"], "fb-123");
    assert_eq!(body["facebook"]["oauth_supported"], false);
    assert_eq!(body["facebook"]["limited_login_supported"], true);
    assert_eq!(
        body["facebook"]["redirect_uri"],
        "https://api.clubpoker.test/v1/auth/facebook/callback"
    );

    // Callback relays: GET google, POST apple (form_post), GET facebook.
    let (st, hdrs, _) = send_http_raw(
        addr,
        "GET",
        "/v1/auth/google/callback?code=g_code&state=st_1&evil=drop_me",
        None,
        None,
        "",
    )
    .await;
    assert_eq!(st, 303);
    let loc = hdrs.get("location").expect("Location header");
    assert_eq!(loc, "clubpoker://auth/google?code=g_code&state=st_1");

    let (st, hdrs, _) = send_http_raw(
        addr,
        "POST",
        "/v1/auth/apple/callback",
        None,
        Some("application/x-www-form-urlencoded"),
        "code=a_code&id_token=a_id&state=st_a&ignored=nope",
    )
    .await;
    assert_eq!(st, 303);
    let loc = hdrs.get("location").expect("Location header");
    assert_eq!(
        loc,
        "clubpoker://auth/apple?code=a_code&id_token=a_id&state=st_a"
    );

    let (st, hdrs, _) = send_http_raw(
        addr,
        "GET",
        "/v1/auth/facebook/callback?code=f_code&state=st_f",
        None,
        None,
        "",
    )
    .await;
    assert_eq!(st, 303);
    let loc = hdrs.get("location").expect("Location header");
    assert_eq!(loc, "clubpoker://auth/facebook?code=f_code&state=st_f");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn social_login_age_refresh_reuse_logout_dev_and_apple_revocation_e2e() {
    let mut cfg = ServerConfig::local_dev("127.0.0.1:0");
    cfg.allow_dev_login = true;
    cfg.rate_limit_rpm = 500;
    cfg.google_client_id = Some("g-web".to_owned());
    cfg.apple_bundle_id = Some("com.example.clubpoker".to_owned());
    cfg.facebook_app_id = Some("fb-app".to_owned());
    cfg.facebook_app_secret = Some("fb-secret".to_owned());

    let mock = Arc::new(MockOidcVerifier::new());
    let g_sub = unique_tag("g-sub");
    let a_sub = unique_tag("a-sub");
    let fb_sub = unique_tag("fb-sub");
    let g_tok = unique_tag("g-tok");
    let a_tok = unique_tag("a-tok");
    let fb_tok = unique_tag("fb-tok");
    let fb_code = unique_tag("fb-code");

    mock.register_token(
        &g_tok,
        OidcClaims {
            provider: OidcProvider::Google,
            subject: g_sub.clone(),
            email: Some(format!("{g_sub}@gmail.com")),
            email_verified: true,
            display_name: Some("GoogleAce".to_owned()),
            is_private_relay: false,
        },
    );
    mock.register_token(
        &a_tok,
        OidcClaims {
            provider: OidcProvider::Apple,
            subject: a_sub.clone(),
            email: Some("relay@privaterelay.appleid.com".to_owned()),
            email_verified: true,
            display_name: None,
            is_private_relay: true,
        },
    );
    mock.register_token(
        &fb_tok,
        OidcClaims {
            provider: OidcProvider::Facebook,
            subject: fb_sub.clone(),
            email: Some(format!("{fb_sub}@example.com")),
            email_verified: true,
            display_name: Some("FbGrinder".to_owned()),
            is_private_relay: false,
        },
    );
    mock.register_oauth_code(
        &fb_code,
        OidcClaims {
            provider: OidcProvider::Facebook,
            subject: fb_sub.clone(),
            email: Some(format!("{fb_sub}@example.com")),
            email_verified: true,
            display_name: Some("FbGrinder".to_owned()),
            is_private_relay: false,
        },
    );
    let rev_jws = unique_tag("apple-rev-jws");
    mock.register_apple_revocation_payload(
        &rev_jws,
        AppleRevocationEvent {
            subject: a_sub.clone(),
            event_type: AppleRevocationEventType::ConsentRevoked,
            event_time: Timestamp::from_secs(1_700_000_000),
        },
    );

    let Some((pg_auth, handle)) = start_pg_gateway(cfg, Arc::clone(&mock)).await else {
        return;
    };
    let addr = handle.local_addr();

    // 1. Google login returns canonical AuthResponse with age_verified_18_plus=false.
    let (st, g_auth) = send_json(
        addr,
        "POST",
        "/v1/auth/google",
        None,
        Some(serde_json::json!({ "id_token": g_tok })),
    )
    .await;
    assert_eq!(st, 200, "google auth failed: {g_auth}");
    assert_eq!(g_auth["provider"], "google");
    assert_eq!(g_auth["is_new_user"], true);
    assert_eq!(g_auth["age_verified_18_plus"], false);
    assert!(g_auth["refresh_token"].as_str().unwrap().starts_with("rt_"));
    assert!(g_auth["session_id"].as_str().unwrap().starts_with("sess_"));

    let g_access_1 = g_auth["access_token"].as_str().unwrap().to_owned();
    let g_refresh_1 = g_auth["refresh_token"].as_str().unwrap().to_owned();

    // Gameplay blocked before 18+ confirmation.
    let table_req = serde_json::json!({
        "table_name": "Social Auth Table",
        "max_seats": 6,
        "small_blind": 10,
        "big_blind": 20,
        "min_buyin": 200,
        "max_buyin": 2000,
        "action_clock_ms": 15000
    });
    let (st, err_body) = send_json(
        addr,
        "POST",
        "/v1/tables/standalone",
        Some(&g_access_1),
        Some(table_req.clone()),
    )
    .await;
    assert_eq!(st, 403);
    assert_eq!(err_body["error"], "age_verification_required");

    // Confirm 18+ age, then immediately refresh -> upgraded access_token unlocks Gameplay!
    let (st, _) = send_json(
        addr,
        "POST",
        "/v1/auth/age/confirm",
        Some(&g_access_1),
        Some(serde_json::json!({ "confirmed_18_plus": true })),
    )
    .await;
    assert_eq!(st, 200);

    let (st, g_refreshed) = send_json(
        addr,
        "POST",
        "/v1/auth/refresh",
        None,
        Some(serde_json::json!({ "refresh_token": g_refresh_1 })),
    )
    .await;
    assert_eq!(st, 200, "refresh failed: {g_refreshed}");
    assert_eq!(g_refreshed["age_verified_18_plus"], true);
    assert_eq!(g_refreshed["provider"], "google");
    let g_access_2 = g_refreshed["access_token"].as_str().unwrap().to_owned();
    let g_refresh_2 = g_refreshed["refresh_token"].as_str().unwrap().to_owned();
    assert_ne!(g_refresh_2, g_refresh_1);

    let (st, _) = send_json(
        addr,
        "POST",
        "/v1/tables/standalone",
        Some(&g_access_2),
        Some(table_req),
    )
    .await;
    assert_eq!(st, 201);

    let (st, g_refreshed_3) = send_json(
        addr,
        "POST",
        "/v1/auth/refresh",
        None,
        Some(serde_json::json!({ "refresh_token": g_refresh_2 })),
    )
    .await;
    assert_eq!(st, 200);
    let g_access_3 = g_refreshed_3["access_token"].as_str().unwrap().to_owned();

    // Replaying g_refresh_1 after g_refresh_2 was already used triggers reuse detection (401 refresh_token_reused) and revokes g_access_3!
    let (st, reuse_err) = send_json(
        addr,
        "POST",
        "/v1/auth/refresh",
        None,
        Some(serde_json::json!({ "refresh_token": g_refresh_1 })),
    )
    .await;
    assert_eq!(st, 401);
    assert_eq!(reuse_err["error"], "refresh_token_reused");

    let (st, _) = send_json(addr, "GET", "/v1/users/me", Some(&g_access_3), None).await;
    assert_eq!(st, 401);

    // 2. Apple login preserves first-time full_name and never overwrites it on second login.
    let (st, a_auth_1) = send_json(
        addr,
        "POST",
        "/v1/auth/apple",
        None,
        Some(serde_json::json!({
            "id_token": a_tok,
            "full_name": "Apple FirstName"
        })),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(a_auth_1["display_name"], "Apple FirstName");
    assert_eq!(a_auth_1["provider"], "apple");
    let a_access_1 = a_auth_1["access_token"].as_str().unwrap().to_owned();

    let (st, a_auth_2) = send_json(
        addr,
        "POST",
        "/v1/auth/apple",
        None,
        Some(serde_json::json!({
            "id_token": a_tok,
            "full_name": "Should Not Overwrite"
        })),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(a_auth_2["is_new_user"], false);
    assert_eq!(a_auth_2["display_name"], "Apple FirstName");

    // Apple S2S revocation revokes active Apple sessions.
    let (st, rev_resp) = send_json(
        addr,
        "POST",
        "/v1/auth/apple/revocation",
        None,
        Some(serde_json::json!({ "payload": rev_jws })),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(rev_resp["status"], "ok");

    let (st, _) = send_json(addr, "GET", "/v1/users/me", Some(&a_access_1), None).await;
    assert_eq!(st, 401);

    // 3. Facebook Limited Login + code exchange + logout without valid Bearer.
    let (st, fb_auth) = send_json(
        addr,
        "POST",
        "/v1/auth/facebook",
        None,
        Some(serde_json::json!({ "code": fb_code, "code_verifier": "ver" })),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(fb_auth["provider"], "facebook");
    let fb_access = fb_auth["access_token"].as_str().unwrap().to_owned();
    let fb_refresh = fb_auth["refresh_token"].as_str().unwrap().to_owned();

    // Logout using expired/invalid Bearer + valid refresh_token succeeds!
    let (st, out_resp) = send_json(
        addr,
        "POST",
        "/v1/auth/logout",
        Some("invalid.expired.jwt"),
        Some(serde_json::json!({ "refresh_token": fb_refresh })),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(out_resp["logged_out"], true);
    assert_eq!(out_resp["revoked_sessions"], 1);

    let (st, _) = send_json(addr, "GET", "/v1/users/me", Some(&fb_access), None).await;
    assert_eq!(st, 401);

    // 4. Dev login works seamlessly with canonical AuthResponse and refresh_token.
    let dev_name = unique_tag("Dev").chars().take(24).collect::<String>();
    let (st, dev_auth) = send_json(
        addr,
        "POST",
        "/v1/auth/dev",
        None,
        Some(serde_json::json!({ "display_name": dev_name })),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(dev_auth["provider"], "dev");
    assert_eq!(dev_auth["age_verified_18_plus"], true);
    assert!(dev_auth["refresh_token"]
        .as_str()
        .unwrap()
        .starts_with("rt_"));

    // 5. Globally suspended user gets 403 account_suspended on login.
    let fb_uid = fb_auth["user_id"].as_u64().unwrap();
    pg_auth
        .set_user_suspended(UserId(fb_uid), true)
        .await
        .unwrap();
    let (st, susp_err) = send_json(
        addr,
        "POST",
        "/v1/auth/facebook",
        None,
        Some(serde_json::json!({ "id_token": fb_tok })),
    )
    .await;
    assert_eq!(st, 403);
    assert_eq!(susp_err["error"], "account_suspended");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn facebook_oauth_fails_closed_when_app_secret_is_unset() {
    let mut cfg = ServerConfig::local_dev("127.0.0.1:0");
    cfg.facebook_app_id = Some("fb-app-only".to_owned());
    cfg.facebook_app_secret = None;

    let mock = Arc::new(MockOidcVerifier::new());
    let Some((_pg_auth, handle)) = start_pg_gateway(cfg, mock).await else {
        return;
    };
    let addr = handle.local_addr();

    let (st, err_code) = send_json(
        addr,
        "POST",
        "/v1/auth/facebook",
        None,
        Some(serde_json::json!({ "code": "some-code" })),
    )
    .await;
    assert_eq!(st, 501);
    assert_eq!(err_code["error"], "facebook_oauth_not_configured");

    let (st, err_tok) = send_json(
        addr,
        "POST",
        "/v1/auth/facebook",
        None,
        Some(serde_json::json!({ "access_token": "some-access-token" })),
    )
    .await;
    assert_eq!(st, 501);
    assert_eq!(err_tok["error"], "facebook_oauth_not_configured");
}
