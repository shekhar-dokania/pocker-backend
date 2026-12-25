//! HTTP gateway & PostgreSQL end-to-end tests for production phone number OTP login.
//!
//! Includes both:
//! - Always-run non-PG gateway tests (provider discovery, `503` unconfigured / Remote Config kill
//!   switch, `400` E.164 / region allowlist / India DLT rejections, `TwilioSmsProvider` mock HTTP
//!   dispatch, and `/privacy` + `/data-deletion` HTML copy).
//! - PostgreSQL E2E tests (matching `auth_pg_tests.rs`: skip when `DATABASE_URL` is unset locally,
//!   fail closed if `CI` is set).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::post;
use axum::{Json, Router};
use poker_auth::{
    mask_phone_e164, AuthPort, DltConfig, MockSmsProvider, SmsProviderPort, Timestamp,
};
use poker_billing::{BillingPort, InMemoryBillingService, UserId as BillingUserId};
use poker_clubs::{ClubLimitsConfig, ClubPort, InMemoryClubService};
use poker_history::InMemoryHistoryStore;
use poker_infra::{TwilioSmsConfig, TwilioSmsProvider};
use poker_ledger::InMemoryClubLedger;
use poker_pg::{connect_and_migrate, PgAuthRepo, PgPoolConfig};
use poker_server::{init_prometheus, PokerServer, ProductionExtras, ServerConfig, ServerServices};
use poker_wal::{InMemoryWalStore, WalStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn unique_us_e164() -> String {
    let nanos = (SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
        % 900_000) as u64;
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed) % 10;
    let sub7 = 2_000_000 + (nanos / 10) * 10 + seq;
    format!("+1202{sub7:07}")
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

async fn send_http_raw_with_headers(
    addr: SocketAddr,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    content_type: Option<&str>,
    body: &str,
) -> (u16, HashMap<String, String>, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).await.expect("connect test server");
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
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

async fn send_json_with_headers(
    addr: SocketAddr,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    extra_headers: &[(&str, &str)],
    json_body: Option<serde_json::Value>,
) -> (u16, HashMap<String, String>, serde_json::Value) {
    let mut hdrs: Vec<(&str, String)> = extra_headers
        .iter()
        .map(|(k, v)| (*k, (*v).to_owned()))
        .collect();
    if let Some(tok) = bearer {
        hdrs.push(("Authorization", format!("Bearer {tok}")));
    }
    let hdr_refs: Vec<(&str, &str)> = hdrs.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let (ct, body) = match json_body {
        Some(v) => (Some("application/json"), v.to_string()),
        None => (None, String::new()),
    };
    let (status, resp_headers, resp_bytes) =
        send_http_raw_with_headers(addr, method, path, &hdr_refs, ct, &body).await;
    let json = serde_json::from_slice(&resp_bytes).unwrap_or(serde_json::Value::Null);
    (status, resp_headers, json)
}

async fn send_json(
    addr: SocketAddr,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    json_body: Option<serde_json::Value>,
) -> (u16, serde_json::Value) {
    let (status, _, json) = send_json_with_headers(addr, method, path, bearer, &[], json_body).await;
    (status, json)
}

#[derive(Clone, Default)]
struct MockTwilioState {
    fail_with_status: Arc<Mutex<Option<(u16, serde_json::Value)>>>,
    captured_requests: Arc<Mutex<Vec<(Option<String>, String)>>>,
}

async fn start_mock_twilio_server(
    state: MockTwilioState,
) -> (String, tokio::task::JoinHandle<()>) {
    let app = Router::new()
        .route(
            "/2010-04-01/Accounts/{sid}/Messages.json",
            post(
                |State(st): State<MockTwilioState>, headers: HeaderMap, body: Bytes| async move {
                    let auth = headers
                        .get(header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    let raw_body = String::from_utf8_lossy(&body).to_string();
                    st.captured_requests.lock().unwrap().push((auth, raw_body));

                    if let Some((code, err_body)) = st.fail_with_status.lock().unwrap().clone() {
                        let status = StatusCode::from_u16(code)
                            .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
                        return (status, Json(err_body)).into_response();
                    }
                    (
                        StatusCode::CREATED,
                        Json(serde_json::json!({
                            "sid": "SM00000000000000000000000000000001",
                            "status": "queued",
                        })),
                    )
                        .into_response()
                },
            ),
        )
        .with_state(state);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), task)
}

async fn start_pg_phone_gateway(
    mut cfg: ServerConfig,
    sms_provider: Option<Arc<dyn SmsProviderPort>>,
) -> Option<(
    Arc<PgAuthRepo>,
    Arc<InMemoryBillingService>,
    poker_server::ServerHandle,
)> {
    let database_url = match std::env::var("DATABASE_URL") {
        Ok(url) if !url.trim().is_empty() => url,
        _ => {
            if std::env::var("CI").is_ok() {
                panic!("DATABASE_URL must be set when CI is set (phone_auth_tests cannot skip in CI)");
            }
            eprintln!("skipping phone_auth_tests PG test: DATABASE_URL is not set");
            return None;
        }
    };

    let pool = connect_and_migrate(&PgPoolConfig::new(database_url))
        .await
        .expect("connect_and_migrate");
    if cfg.metrics_token.is_none() {
        cfg.metrics_token = Some("test-metrics-token".to_owned());
    }
    let pg_auth = Arc::new(
        PgAuthRepo::new(pool, cfg.jwt_config())
            .with_otp_hmac_key(PgAuthRepo::derive_otp_key("test-otp-hmac-secret-key")),
    );
    let clubs = Arc::new(InMemoryClubService::new(
        Arc::clone(&pg_auth),
        ClubLimitsConfig::default(),
    ));
    let billing = Arc::new(InMemoryBillingService::new());
    let services = ServerServices::from_concrete(
        Arc::clone(&pg_auth) as Arc<dyn AuthPort>,
        clubs as Arc<dyn ClubPort>,
        Arc::new(InMemoryClubLedger::default()),
        Arc::clone(&billing) as Arc<dyn BillingPort>,
        Arc::new(InMemoryWalStore::new()) as Arc<dyn WalStore>,
        Arc::new(InMemoryHistoryStore::default()),
    );
    let extras = ProductionExtras {
        prometheus: Some(init_prometheus()),
        pg_auth: Some(Arc::clone(&pg_auth)),
        sms_provider,
        ..ProductionExtras::default()
    };
    let handle = PokerServer::start_production(cfg, services, extras).unwrap();
    Some((pg_auth, billing, handle))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn phone_provider_discovery_reflects_sms_provider_dlt_and_allowlist() {
    // 1. Default without SMS provider -> phone.enabled = false.
    let cfg_off = ServerConfig::local_dev("127.0.0.1:0");
    let handle_off = PokerServer::start_production(
        cfg_off,
        ServerServices::in_memory().0,
        ProductionExtras::default(),
    )
    .unwrap();
    let (st, body) = send_json(handle_off.local_addr(), "GET", "/v1/auth/providers", None, None).await;
    assert_eq!(st, 200);
    assert_eq!(body["phone"]["enabled"], false);
    assert_eq!(body["phone"]["otp_length"], 6);
    assert_eq!(body["phone"]["resend_cooldown_secs"], 60);
    assert_eq!(body["phone"]["india_dlt_enabled"], false);
    assert_eq!(body["phone"]["default_country_code"], "1");
    handle_off.shutdown();

    // 2. With SMS provider, DLT, allowlist, and Remote Config kill switch.
    let mut cfg_on = ServerConfig::local_dev("127.0.0.1:0");
    cfg_on.promo_admin_secret = Some("admin-secret-for-test".to_owned());
    cfg_on.phone_allowed_country_codes = vec!["44".to_owned(), "91".to_owned()];
    cfg_on.india_dlt_entity_id = Some("1101000000000000001".to_owned());
    cfg_on.india_dlt_sender_id = Some("ACEKCK".to_owned());
    cfg_on.india_dlt_template_id = Some("1107160000000000001".to_owned());

    let sms: Arc<dyn SmsProviderPort> = Arc::new(MockSmsProvider::default());
    let handle_on = PokerServer::start_production(
        cfg_on,
        ServerServices::in_memory().0,
        ProductionExtras {
            sms_provider: Some(sms),
            ..ProductionExtras::default()
        },
    )
    .unwrap();
    let addr = handle_on.local_addr();

    let (st, body) = send_json(addr, "GET", "/v1/auth/providers", None, None).await;
    assert_eq!(st, 200);
    assert_eq!(body["phone"]["enabled"], true);
    assert_eq!(body["phone"]["otp_length"], 6);
    assert_eq!(body["phone"]["resend_cooldown_secs"], 60);
    assert_eq!(body["phone"]["india_dlt_enabled"], true);
    assert_eq!(
        body["phone"]["allowed_country_codes"],
        serde_json::json!(["44", "91"])
    );
    assert_eq!(body["phone"]["default_country_code"], "44");

    // Disable phone auth dynamically via PUT /v1/admin/config.
    let (st, _, _) = send_json_with_headers(
        addr,
        "PUT",
        "/v1/admin/config",
        None,
        &[("X-Admin-Secret", "admin-secret-for-test")],
        Some(serde_json::json!({
            "patch": {
                "auth": { "providers": { "phone": { "enabled": false } } }
            }
        })),
    )
    .await;
    assert_eq!(st, 200);

    let (st, body) = send_json(addr, "GET", "/v1/auth/providers", None, None).await;
    assert_eq!(st, 200);
    assert_eq!(body["phone"]["enabled"], false);
    handle_on.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn phone_auth_endpoints_fail_closed_503_when_sms_unconfigured_or_remote_disabled() {
    let cfg = ServerConfig::local_dev("127.0.0.1:0");
    let oidc = Arc::new(poker_auth::MockOidcVerifier::new());
    oidc.register_token(
        "tok-link-503-test",
        poker_auth::OidcClaims {
            provider: poker_auth::OidcProvider::Google,
            subject: "sub-503-test".to_owned(),
            email: Some("link503@example.com".to_owned()),
            email_verified: true,
            display_name: Some("Link503User".to_owned()),
            is_private_relay: false,
        },
    );
    let auth_svc = Arc::new(poker_auth::InMemoryAuthService::new(
        Arc::new(MockSmsProvider::default()),
        oidc,
        poker_auth::AuthServiceConfig::default(),
    ));
    let token = auth_svc
        .sign_in_with_oidc(poker_auth::OidcProvider::Google, "tok-link-503-test", None)
        .await
        .unwrap()
        .tokens
        .access_token;
    let clubs = Arc::new(InMemoryClubService::new(
        Arc::clone(&auth_svc),
        ClubLimitsConfig::default(),
    ));
    let services = ServerServices::from_concrete(
        auth_svc as Arc<dyn AuthPort>,
        clubs as Arc<dyn ClubPort>,
        Arc::new(InMemoryClubLedger::default()),
        Arc::new(InMemoryBillingService::new()) as Arc<dyn BillingPort>,
        Arc::new(InMemoryWalStore::new()) as Arc<dyn WalStore>,
        Arc::new(InMemoryHistoryStore::default()),
    );
    let handle = PokerServer::start_production(cfg, services, ProductionExtras::default()).unwrap();
    let addr = handle.local_addr();

    let (st, body) = send_json(
        addr,
        "POST",
        "/v1/auth/phone/request",
        None,
        Some(serde_json::json!({ "phone": "+14155552671" })),
    )
    .await;
    assert_eq!(st, 503);
    assert_eq!(body["error"], "phone_auth_not_configured");

    let (st, body) = send_json(
        addr,
        "POST",
        "/v1/auth/phone/verify",
        None,
        Some(serde_json::json!({ "phone": "+14155552671", "code": "123456" })),
    )
    .await;
    assert_eq!(st, 503);
    assert_eq!(body["error"], "phone_auth_not_configured");

    let (st, body) = send_json(
        addr,
        "POST",
        "/v1/auth/phone/link",
        Some(&token),
        Some(serde_json::json!({ "phone": "+14155552671", "code": "123456" })),
    )
    .await;
    assert_eq!(st, 503);
    assert_eq!(body["error"], "phone_auth_not_configured");
    handle.shutdown();

    // Also verify Remote Config kill switch returns 503 even when SMS provider is wired.
    let mut cfg2 = ServerConfig::local_dev("127.0.0.1:0");
    cfg2.promo_admin_secret = Some("admin-secret-for-test".to_owned());
    let handle2 = PokerServer::start_production(
        cfg2,
        ServerServices::in_memory().0,
        ProductionExtras {
            sms_provider: Some(Arc::new(MockSmsProvider::default())),
            ..ProductionExtras::default()
        },
    )
    .unwrap();
    let addr2 = handle2.local_addr();
    let (st, _, _) = send_json_with_headers(
        addr2,
        "PUT",
        "/v1/admin/config",
        None,
        &[("X-Admin-Secret", "admin-secret-for-test")],
        Some(serde_json::json!({
            "patch": {
                "auth": { "providers": { "phone": { "enabled": false } } }
            }
        })),
    )
    .await;
    assert_eq!(st, 200);

    let (st, body) = send_json(
        addr2,
        "POST",
        "/v1/auth/phone/request",
        None,
        Some(serde_json::json!({ "phone": "+14155552671" })),
    )
    .await;
    assert_eq!(st, 503);
    assert_eq!(body["error"], "phone_auth_not_configured");
    handle2.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn phone_auth_validates_e164_region_allowlist_and_india_dlt_before_db() {
    let mut cfg = ServerConfig::local_dev("127.0.0.1:0");
    cfg.phone_allowed_country_codes = vec!["1".to_owned(), "91".to_owned()];
    // Intentionally leave India DLT unconfigured to verify +91 fails closed.
    let handle = PokerServer::start_production(
        cfg,
        ServerServices::in_memory().0,
        ProductionExtras {
            sms_provider: Some(Arc::new(MockSmsProvider::default())),
            ..ProductionExtras::default()
        },
    )
    .unwrap();
    let addr = handle.local_addr();

    for bad_phone in ["9876543210", "+10123456789", "+11234567890", "+911234567890"] {
        let (st, body) = send_json(
            addr,
            "POST",
            "/v1/auth/phone/request",
            None,
            Some(serde_json::json!({ "phone": bad_phone })),
        )
        .await;
        assert_eq!(st, 400, "expected 400 for {bad_phone}, got {body}");
        assert_eq!(body["error"], "invalid_phone_number");
    }

    // Disallowed calling code (+44) rejected.
    let (st, body) = send_json(
        addr,
        "POST",
        "/v1/auth/phone/request",
        None,
        Some(serde_json::json!({ "phone": "+442079460958" })),
    )
    .await;
    assert_eq!(st, 400);
    assert_eq!(body["error"], "phone_region_unsupported");

    // +91 without India DLT fails closed with 400 phone_region_unsupported.
    let (st, body) = send_json(
        addr,
        "POST",
        "/v1/auth/phone/request",
        None,
        Some(serde_json::json!({ "phone": "+919876543210" })),
    )
    .await;
    assert_eq!(st, 400);
    assert_eq!(body["error"], "phone_region_unsupported");
    handle.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn twilio_sms_provider_mock_http_dispatch_and_sanitized_errors() {
    let mock_state = MockTwilioState::default();
    let (base_url, mock_task) = start_mock_twilio_server(mock_state.clone()).await;

    let provider = TwilioSmsProvider::new(TwilioSmsConfig {
        account_sid: "AC_TEST_SID".to_owned(),
        auth_token: "TWILIO_SECRET_TOKEN_XYZ".to_owned(),
        from_number: Some("+14155550100".to_owned()),
        messaging_service_sid: None,
        api_base_url: base_url,
    });

    let receipt = provider
        .send_otp("+14155552671", "482910", None)
        .await
        .expect("mock Twilio send succeeds");
    assert_eq!(receipt.provider_message_id, "SM00000000000000000000000000000001");
    assert!(receipt.rendered_body.contains("482910"));

    {
        let reqs = mock_state.captured_requests.lock().unwrap();
        assert_eq!(reqs.len(), 1);
        assert!(reqs[0]
            .0
            .as_deref()
            .is_some_and(|h| h.starts_with("Basic ")));
        assert!(reqs[0].1.contains("To=%2B14155552671"));
        assert!(reqs[0].1.contains("From=%2B14155550100"));
        assert!(reqs[0].1.contains("482910"));
    }

    // +91 requires DLT and renders template when provided.
    let err_no_dlt = provider
        .send_otp("+919876543210", "123456", None)
        .await
        .expect_err("missing DLT fails");
    assert!(matches!(
        err_no_dlt,
        poker_auth::AuthError::DltConfigurationMissing(_)
    ));
    let dlt = DltConfig::default_india_sandbox();
    let dlt_receipt = provider
        .send_otp("+919876543210", "123456", Some(&dlt))
        .await
        .expect("DLT +91 send succeeds");
    assert!(dlt_receipt.rendered_body.contains("123456"));

    // Upstream 4xx error sanitizes response (no phone/code/token leaked).
    *mock_state.fail_with_status.lock().unwrap() = Some((
        400,
        serde_json::json!({
            "code": 21211,
            "message": "The 'To' number +14155552671 is not valid with TWILIO_SECRET_TOKEN_XYZ"
        }),
    ));
    let err = provider
        .send_otp("+14155552671", "999888", None)
        .await
        .expect_err("upstream 400 fails");
    let err_str = err.to_string();
    assert!(!err_str.contains("4155552671"), "phone leaked: {err_str}");
    assert!(!err_str.contains("999888"), "otp leaked: {err_str}");
    assert!(
        !err_str.contains("TWILIO_SECRET_TOKEN_XYZ"),
        "secret leaked: {err_str}"
    );
    assert!(err_str.contains("21211"), "expected Twilio code in {err_str}");

    mock_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn privacy_and_data_deletion_pages_include_phone_login_copy() {
    let handle = PokerServer::start_production(
        ServerConfig::local_dev("127.0.0.1:0"),
        ServerServices::in_memory().0,
        ProductionExtras::default(),
    )
    .unwrap();
    let addr = handle.local_addr();

    let (st1, _, privacy_bytes) =
        send_http_raw_with_headers(addr, "GET", "/privacy", &[], None, "").await;
    assert_eq!(st1, 200);
    let privacy_html = String::from_utf8_lossy(&privacy_bytes);
    assert!(privacy_html.contains("phone number"));

    let (st2, _, del_bytes) =
        send_http_raw_with_headers(addr, "GET", "/data-deletion", &[], None, "").await;
    assert_eq!(st2, 200);
    let del_html = String::from_utf8_lossy(&del_bytes);
    assert!(del_html.contains("phone number"));
    handle.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pg_phone_otp_request_verify_new_user_18_plus_gate_refresh_and_existing_login() {
    let sms = Arc::new(MockSmsProvider::default());
    let Some((pg_auth, _billing, handle)) = start_pg_phone_gateway(
        ServerConfig::local_dev("127.0.0.1:0"),
        Some(Arc::clone(&sms) as Arc<dyn SmsProviderPort>),
    )
    .await
    else {
        return;
    };
    let addr = handle.local_addr();
    let e164 = unique_us_e164();
    let last4 = &e164[e164.len() - 4..];
    let formatted = format!(" +1 ({}) {}-{} ", &e164[2..5], &e164[5..8], last4);

    // 1. Request OTP -> 200, masked phone, no raw OTP in HTTP body.
    let (st, req_resp) = send_json(
        addr,
        "POST",
        "/v1/auth/phone/request",
        None,
        Some(serde_json::json!({ "phone": formatted })),
    )
    .await;
    assert_eq!(st, 200, "request failed: {req_resp}");
    assert_eq!(req_resp["sent"], true);
    assert_eq!(req_resp["phone_masked"], mask_phone_e164(&e164));
    assert_eq!(req_resp["expires_in_secs"], 300);
    assert_eq!(req_resp["resend_cooldown_secs"], 60);
    assert!(req_resp.get("code").is_none());

    // Immediate resend within 60s returns 429 rate_limited + Retry-After header.
    let (st_rl, hdrs_rl, body_rl) = send_json_with_headers(
        addr,
        "POST",
        "/v1/auth/phone/request",
        None,
        &[],
        Some(serde_json::json!({ "phone": e164 })),
    )
    .await;
    assert_eq!(st_rl, 429);
    assert_eq!(body_rl["error"], "rate_limited");
    assert!(body_rl["retry_after_secs"].as_u64().unwrap_or(0) >= 1);
    assert!(hdrs_rl.contains_key("retry-after"));

    let sent = sms.sent_messages();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].to_e164, e164);

    // 2. Verify OTP (no display_name) -> new user with 18+ = false & CSPRNG poker alias.
    let (st, _, verify_resp) = send_json_with_headers(
        addr,
        "POST",
        "/v1/auth/phone/verify",
        None,
        &[("x-app-platform", "ios")],
        Some(serde_json::json!({
            "phone": e164,
            "code": sent[0].code,
        })),
    )
    .await;
    assert_eq!(st, 200, "verify failed: {verify_resp}");
    assert_eq!(verify_resp["provider"], "phone_e164");
    assert_eq!(verify_resp["is_new_user"], true);
    assert_eq!(verify_resp["age_verified_18_plus"], false);
    let uid = verify_resp["user_id"].as_u64().unwrap();
    let display_name = verify_resp["display_name"].as_str().unwrap().to_owned();
    assert!(
        !display_name.contains(last4),
        "display_name '{display_name}' must never be derived from phone digits"
    );
    let access1 = verify_resp["access_token"].as_str().unwrap().to_owned();
    let refresh1 = verify_resp["refresh_token"].as_str().unwrap().to_owned();

    // 3. GET /v1/users/me includes phone_masked.
    let (st, me_resp) = send_json(addr, "GET", "/v1/users/me", Some(&access1), None).await;
    assert_eq!(st, 200);
    assert_eq!(me_resp["user_id"], uid);
    assert_eq!(me_resp["phone_masked"], mask_phone_e164(&e164));

    // 4. Confirm 18+ age gate, then refresh -> age_verified_18_plus == true.
    let (st, _) = send_json(
        addr,
        "POST",
        "/v1/auth/age/confirm",
        Some(&access1),
        Some(serde_json::json!({ "confirmed_18_plus": true })),
    )
    .await;
    assert_eq!(st, 200);

    let (st, refresh_resp) = send_json(
        addr,
        "POST",
        "/v1/auth/refresh",
        None,
        Some(serde_json::json!({ "refresh_token": refresh1 })),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(refresh_resp["age_verified_18_plus"], true);
    assert_eq!(refresh_resp["provider"], "phone_e164");

    // 5. Existing user login after cooldown preserves user_id, display_name, and 18+ status.
    let future = Timestamp::from_secs(now_secs() + 65);
    let issued2 = pg_auth
        .issue_phone_otp_challenge(&e164, "127.0.0.1", future)
        .await
        .expect("issue second challenge past cooldown");
    let (st, existing_resp) = send_json(
        addr,
        "POST",
        "/v1/auth/phone/verify",
        None,
        Some(serde_json::json!({
            "phone": e164,
            "code": issued2.code,
            "display_name": "AttemptOverwrite",
        })),
    )
    .await;
    assert_eq!(st, 200, "existing login failed: {existing_resp}");
    assert_eq!(existing_resp["user_id"], uid);
    assert_eq!(existing_resp["is_new_user"], false);
    assert_eq!(existing_resp["display_name"], display_name);
    assert_eq!(existing_resp["age_verified_18_plus"], true);

    // 6. Verify Prometheus counters & funnel event were recorded.
    let (st, _, metrics_bytes) = send_http_raw_with_headers(
        addr,
        "GET",
        "/metrics",
        &[("Authorization", "Bearer test-metrics-token")],
        None,
        "",
    )
    .await;
    assert_eq!(st, 200);
    let metrics_txt = String::from_utf8_lossy(&metrics_bytes);
    assert!(metrics_txt.contains(r#"poker_phone_otp_requests_total{outcome="sent"}"#));
    assert!(metrics_txt.contains(r#"poker_phone_otp_verifies_total{outcome="success"}"#));
    assert!(metrics_txt.contains(r#"poker_funnel_events_total{event="auth_register",platform="ios"}"#));

    handle.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pg_phone_otp_rejects_invalid_replayed_expired_and_locked_out_with_retry_after_header() {
    let sms = Arc::new(MockSmsProvider::default());
    let Some((pg_auth, _billing, handle)) = start_pg_phone_gateway(
        ServerConfig::local_dev("127.0.0.1:0"),
        Some(Arc::clone(&sms) as Arc<dyn SmsProviderPort>),
    )
    .await
    else {
        return;
    };
    let addr = handle.local_addr();

    // 1. Wrong code -> 400 invalid_otp_code; valid code -> 200; replay -> 400 otp_expired.
    let p1 = unique_us_e164();
    let (st, _) = send_json(
        addr,
        "POST",
        "/v1/auth/phone/request",
        None,
        Some(serde_json::json!({ "phone": p1 })),
    )
    .await;
    assert_eq!(st, 200);
    let code1 = sms.sent_messages().last().unwrap().code.clone();
    let wrong_code = if code1 == "000000" { "111111" } else { "000000" };

    let (st, bad_body) = send_json(
        addr,
        "POST",
        "/v1/auth/phone/verify",
        None,
        Some(serde_json::json!({ "phone": p1, "code": wrong_code })),
    )
    .await;
    assert_eq!(st, 400);
    assert_eq!(bad_body["error"], "invalid_otp_code");

    let (st, ok_body) = send_json(
        addr,
        "POST",
        "/v1/auth/phone/verify",
        None,
        Some(serde_json::json!({ "phone": p1, "code": code1 })),
    )
    .await;
    assert_eq!(st, 200, "expected verify success: {ok_body}");

    let (st, replay_body) = send_json(
        addr,
        "POST",
        "/v1/auth/phone/verify",
        None,
        Some(serde_json::json!({ "phone": p1, "code": code1 })),
    )
    .await;
    assert_eq!(st, 400);
    assert_eq!(replay_body["error"], "otp_expired");

    // 2. Expired challenge -> 400 otp_expired.
    let p_exp = unique_us_e164();
    let past = Timestamp::from_secs(now_secs().saturating_sub(400));
    let expired_ch = pg_auth
        .issue_phone_otp_challenge(&p_exp, "127.0.0.1", past)
        .await
        .unwrap();
    let (st, exp_body) = send_json(
        addr,
        "POST",
        "/v1/auth/phone/verify",
        None,
        Some(serde_json::json!({ "phone": p_exp, "code": expired_ch.code })),
    )
    .await;
    assert_eq!(st, 400);
    assert_eq!(exp_body["error"], "otp_expired");

    // 3. 5 failed verifies -> 429 otp_locked_out + Retry-After header.
    let p2 = unique_us_e164();
    let (st, _) = send_json(
        addr,
        "POST",
        "/v1/auth/phone/request",
        None,
        Some(serde_json::json!({ "phone": p2 })),
    )
    .await;
    assert_eq!(st, 200);
    let code2 = sms.sent_messages().last().unwrap().code.clone();
    let wrong2 = if code2 == "000000" { "111111" } else { "000000" };

    for attempt in 1..=4 {
        let (st, body) = send_json(
            addr,
            "POST",
            "/v1/auth/phone/verify",
            None,
            Some(serde_json::json!({ "phone": p2, "code": wrong2 })),
        )
        .await;
        assert_eq!(st, 400, "attempt {attempt} expected 400, got {body}");
        assert_eq!(body["error"], "invalid_otp_code");
    }

    let (st5, hdrs5, body5) = send_json_with_headers(
        addr,
        "POST",
        "/v1/auth/phone/verify",
        None,
        &[],
        Some(serde_json::json!({ "phone": p2, "code": wrong2 })),
    )
    .await;
    assert_eq!(st5, 429);
    assert_eq!(body5["error"], "otp_locked_out");
    assert!(body5["retry_after_secs"].as_u64().unwrap_or(0) >= 800);
    assert!(hdrs5.contains_key("retry-after"));

    // Even a subsequent /request while locked out returns 429 otp_locked_out.
    let (st_req_lock, hdrs_req_lock, body_req_lock) = send_json_with_headers(
        addr,
        "POST",
        "/v1/auth/phone/request",
        None,
        &[],
        Some(serde_json::json!({ "phone": p2 })),
    )
    .await;
    assert_eq!(st_req_lock, 429);
    assert_eq!(body_req_lock["error"], "otp_locked_out");
    assert!(hdrs_req_lock.contains_key("retry-after"));

    handle.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pg_phone_otp_rolls_back_challenge_when_sms_delivery_fails() {
    let mock_state = MockTwilioState::default();
    *mock_state.fail_with_status.lock().unwrap() = Some((
        500,
        serde_json::json!({ "code": 20500, "message": "upstream failure" }),
    ));
    let (base_url, mock_task) = start_mock_twilio_server(mock_state.clone()).await;

    let twilio = Arc::new(TwilioSmsProvider::new(TwilioSmsConfig {
        account_sid: "AC_ROLLBACK_TEST".to_owned(),
        auth_token: "AUTH_TOK_ROLLBACK".to_owned(),
        from_number: None,
        messaging_service_sid: Some("MG_ROLLBACK_TEST".to_owned()),
        api_base_url: base_url,
    }));

    let Some((_pg_auth, _billing, handle)) = start_pg_phone_gateway(
        ServerConfig::local_dev("127.0.0.1:0"),
        Some(twilio as Arc<dyn SmsProviderPort>),
    )
    .await
    else {
        mock_task.abort();
        return;
    };
    let addr = handle.local_addr();
    let e164 = unique_us_e164();

    // First attempt fails at Twilio -> 502 sms_delivery_failed and challenge is rolled back.
    let (st, body) = send_json(
        addr,
        "POST",
        "/v1/auth/phone/request",
        None,
        Some(serde_json::json!({ "phone": e164 })),
    )
    .await;
    assert_eq!(st, 502, "expected 502, got {body}");
    assert_eq!(body["error"], "sms_delivery_failed");

    // Flip Twilio mock to 201 Created and retry immediately -> must NOT hit 60s cooldown!
    *mock_state.fail_with_status.lock().unwrap() = None;
    let (st2, body2) = send_json(
        addr,
        "POST",
        "/v1/auth/phone/request",
        None,
        Some(serde_json::json!({ "phone": e164 })),
    )
    .await;
    assert_eq!(st2, 200, "retry after rollback failed: {body2}");
    assert_eq!(body2["sent"], true);

    // Extract OTP code from the second Twilio HTTP form body and verify login succeeds.
    let reqs = mock_state.captured_requests.lock().unwrap();
    assert_eq!(reqs.len(), 2);
    let form_body = &reqs[1].1;
    let code: String = form_body
        .split('&')
        .find_map(|kv| kv.strip_prefix("Body="))
        .unwrap()
        .chars()
        .filter(|c| c.is_ascii_digit())
        .collect::<String>();
    let otp = &code[code.len() - 6..];

    let (st_v, v_body) = send_json(
        addr,
        "POST",
        "/v1/auth/phone/verify",
        None,
        Some(serde_json::json!({ "phone": e164, "code": otp })),
    )
    .await;
    assert_eq!(st_v, 200, "verify after rollback retry failed: {v_body}");
    assert_eq!(v_body["provider"], "phone_e164");

    handle.shutdown();
    mock_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pg_phone_link_endpoint_requires_auth_handles_idempotency_and_409_conflicts() {
    let sms = Arc::new(MockSmsProvider::default());
    let mut cfg = ServerConfig::local_dev("127.0.0.1:0");
    cfg.allow_dev_login = true;
    let Some((pg_auth, _billing, handle)) =
        start_pg_phone_gateway(cfg, Some(Arc::clone(&sms) as Arc<dyn SmsProviderPort>)).await
    else {
        return;
    };
    let addr = handle.local_addr();

    // Unauthenticated -> 401 unauthorized.
    let (st, unauth) = send_json(
        addr,
        "POST",
        "/v1/auth/phone/link",
        None,
        Some(serde_json::json!({ "phone": "+14155552671", "code": "123456" })),
    )
    .await;
    assert_eq!(st, 401);
    assert_eq!(unauth["error"], "unauthorized");

    // Create User A and User B via /v1/auth/dev (<= 24 chars).
    let seq_a = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let seq_b = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let name_a = format!("LinkA{seq_a}_{}", now_secs() % 100_000);
    let name_b = format!("LinkB{seq_b}_{}", now_secs() % 100_000);
    let (st_a, dev_a) = send_json(
        addr,
        "POST",
        "/v1/auth/dev",
        None,
        Some(serde_json::json!({ "display_name": name_a })),
    )
    .await;
    assert_eq!(st_a, 200);
    let uid_a = dev_a["user_id"].as_u64().unwrap();
    let tok_a = dev_a["access_token"].as_str().unwrap().to_owned();

    let (st_b, dev_b) = send_json(
        addr,
        "POST",
        "/v1/auth/dev",
        None,
        Some(serde_json::json!({ "display_name": name_b })),
    )
    .await;
    assert_eq!(st_b, 200);
    let tok_b = dev_b["access_token"].as_str().unwrap().to_owned();

    let p1 = unique_us_e164();
    let p2 = unique_us_e164();

    // Request OTP for p1 and link to User A -> 200.
    let (st, _) = send_json(
        addr,
        "POST",
        "/v1/auth/phone/request",
        None,
        Some(serde_json::json!({ "phone": p1 })),
    )
    .await;
    assert_eq!(st, 200);
    let code1 = sms.sent_messages().last().unwrap().code.clone();

    let (st, link_ok) = send_json(
        addr,
        "POST",
        "/v1/auth/phone/link",
        Some(&tok_a),
        Some(serde_json::json!({ "phone": p1, "code": code1 })),
    )
    .await;
    assert_eq!(st, 200, "link failed: {link_ok}");
    assert_eq!(link_ok["linked"], true);
    assert_eq!(link_ok["user_id"], uid_a);
    assert_eq!(link_ok["phone_masked"], mask_phone_e164(&p1));

    // GET /v1/users/me reflects linked phone_masked.
    let (st, me_a) = send_json(addr, "GET", "/v1/users/me", Some(&tok_a), None).await;
    assert_eq!(st, 200);
    assert_eq!(me_a["phone_masked"], mask_phone_e164(&p1));

    // Idempotent re-link of same (User A, p1) -> 200.
    let ch_idem = pg_auth
        .issue_phone_otp_challenge(&p1, "127.0.0.1", Timestamp::from_secs(now_secs() + 65))
        .await
        .unwrap();
    let (st, link_idem) = send_json(
        addr,
        "POST",
        "/v1/auth/phone/link",
        Some(&tok_a),
        Some(serde_json::json!({ "phone": p1, "code": ch_idem.code })),
    )
    .await;
    assert_eq!(st, 200, "idempotent link failed: {link_idem}");
    assert_eq!(link_idem["linked"], true);

    // Linking p1 onto User B -> 409 provider_already_bound.
    let ch_conflict_user = pg_auth
        .issue_phone_otp_challenge(&p1, "127.0.0.1", Timestamp::from_secs(now_secs() + 130))
        .await
        .unwrap();
    let (st, conflict_b) = send_json(
        addr,
        "POST",
        "/v1/auth/phone/link",
        Some(&tok_b),
        Some(serde_json::json!({ "phone": p1, "code": ch_conflict_user.code })),
    )
    .await;
    assert_eq!(st, 409);
    assert_eq!(conflict_b["error"], "provider_already_bound");

    // Linking second phone p2 onto User A -> 409 provider_already_bound.
    let (st, _) = send_json(
        addr,
        "POST",
        "/v1/auth/phone/request",
        None,
        Some(serde_json::json!({ "phone": p2 })),
    )
    .await;
    assert_eq!(st, 200);
    let code2 = sms.sent_messages().last().unwrap().code.clone();
    let (st, conflict_p2) = send_json(
        addr,
        "POST",
        "/v1/auth/phone/link",
        Some(&tok_a),
        Some(serde_json::json!({ "phone": p2, "code": code2 })),
    )
    .await;
    assert_eq!(st, 409);
    assert_eq!(conflict_p2["error"], "provider_already_bound");

    handle.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pg_delete_user_account_erases_phone_binding_and_blocks_tombstone_starter_credits() {
    let sms = Arc::new(MockSmsProvider::default());
    let Some((pg_auth, billing, handle)) = start_pg_phone_gateway(
        ServerConfig::local_dev("127.0.0.1:0"),
        Some(Arc::clone(&sms) as Arc<dyn SmsProviderPort>),
    )
    .await
    else {
        return;
    };
    let addr = handle.local_addr();
    let e164 = unique_us_e164();

    // 1. First registration via phone OTP receives starter credits.
    let (st, _) = send_json(
        addr,
        "POST",
        "/v1/auth/phone/request",
        None,
        Some(serde_json::json!({ "phone": e164 })),
    )
    .await;
    assert_eq!(st, 200);
    let code1 = sms.sent_messages().last().unwrap().code.clone();
    let (st, auth1) = send_json(
        addr,
        "POST",
        "/v1/auth/phone/verify",
        None,
        Some(serde_json::json!({ "phone": e164, "code": code1 })),
    )
    .await;
    assert_eq!(st, 200);
    let uid1 = auth1["user_id"].as_u64().unwrap();
    let tok1 = auth1["access_token"].as_str().unwrap().to_owned();
    let bal1 = billing
        .check_runway(BillingUserId::from(uid1.to_string()))
        .await
        .unwrap()
        .balance;
    assert!(bal1 > 0, "expected starter credits for fresh phone account");

    // 2. Delete account via DELETE /v1/users/me -> 200, old token rejected.
    let (st, del_body) = send_json(addr, "DELETE", "/v1/users/me", Some(&tok1), None).await;
    assert_eq!(st, 200);
    assert_eq!(del_body["deleted"], true);

    let (st_me, _) = send_json(addr, "GET", "/v1/users/me", Some(&tok1), None).await;
    assert_eq!(st_me, 401);

    // 3. Re-register with the exact same phone number -> new user_id, tombstoned (0 starter credits).
    let ch2 = pg_auth
        .issue_phone_otp_challenge(&e164, "127.0.0.1", Timestamp::from_secs(now_secs() + 65))
        .await
        .unwrap();
    let (st, auth2) = send_json(
        addr,
        "POST",
        "/v1/auth/phone/verify",
        None,
        Some(serde_json::json!({ "phone": e164, "code": ch2.code })),
    )
    .await;
    assert_eq!(st, 200);
    let uid2 = auth2["user_id"].as_u64().unwrap();
    assert_ne!(uid2, uid1);
    assert_eq!(auth2["is_new_user"], true);

    let bal2 = billing
        .check_runway(BillingUserId::from(uid2.to_string()))
        .await
        .unwrap()
        .balance;
    assert_eq!(
        bal2, 0,
        "recreated tombstoned phone account must not re-receive starter credits"
    );

    handle.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn phone_auth_boundary_inputs_unicode_control_chars_and_e164_lengths() {
    // 1. Non-PG gateway boundary checks: unicode digits, control chars, invalid lengths, country allowlist.
    let mut cfg = ServerConfig::local_dev("127.0.0.1:0");
    cfg.phone_allowed_country_codes = vec!["1".to_owned(), "44".to_owned(), "971".to_owned()];
    let handle = PokerServer::start_production(
        cfg,
        ServerServices::in_memory().0,
        ProductionExtras {
            sms_provider: Some(Arc::new(MockSmsProvider::default())),
            ..ProductionExtras::default()
        },
    )
    .unwrap();
    let addr = handle.local_addr();

    for bad_phone in [
        "+1\u{0664}155552671",      // Arabic-Indic digit
        "+1\u{0000}4155552671",      // NUL byte
        "+1415\n5552671",            // newline control char
        "+441234",                   // 6 digits (< 7 min)
        "+4412345678901234",         // 16 digits (> 15 max)
        "+10123456789",              // NANPA +10 invalid
        "+11123456789",              // NANPA +11 invalid
        "+915123456789",             // India +915 invalid (must start 6..=9)
    ] {
        let (st, body) = send_json(
            addr,
            "POST",
            "/v1/auth/phone/request",
            None,
            Some(serde_json::json!({ "phone": bad_phone })),
        )
        .await;
        assert_eq!(st, 400, "expected 400 for {bad_phone:?}, got {body}");
        assert_eq!(body["error"], "invalid_phone_number");
    }

    for disallowed in ["+6581234567", "+9991234567"] {
        let (st, body) = send_json(
            addr,
            "POST",
            "/v1/auth/phone/request",
            None,
            Some(serde_json::json!({ "phone": disallowed })),
        )
        .await;
        assert_eq!(st, 400, "expected 400 for {disallowed}, got {body}");
        assert_eq!(body["error"], "phone_region_unsupported");
    }
    handle.shutdown();

    // 2. PG boundary checks: 7-digit min E.164, 15-digit max E.164, control/unicode OTP code,
    //    and reserved/control display_name fallback.
    let sms = Arc::new(MockSmsProvider::default());
    let mut pg_cfg = ServerConfig::local_dev("127.0.0.1:0");
    pg_cfg.tls_mode = poker_server::TlsMode::Proxy;
    let Some((_pg_auth, _billing, pg_handle)) =
        start_pg_phone_gateway(pg_cfg, Some(Arc::clone(&sms) as Arc<dyn SmsProviderPort>)).await
    else {
        return;
    };
    let pg_addr = pg_handle.local_addr();
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed) % 9000 + 1000;
    let client_ip = format!("198.51.100.{}", (seq % 250) + 1);

    let min_7 = format!("+683{seq}"); // 7-digit E.164 (Niue)
    let (st, _, resp7) = send_json_with_headers(
        pg_addr,
        "POST",
        "/v1/auth/phone/request",
        None,
        &[("Fly-Client-IP", &client_ip)],
        Some(serde_json::json!({ "phone": min_7 })),
    )
    .await;
    assert_eq!(st, 200, "7-digit E.164 failed: {resp7}");
    assert_eq!(resp7["phone_masked"], format!("+683••{:02}", seq % 100));

    let code7 = sms.sent_messages().last().unwrap().code.clone();
    // Unicode / control char OTP codes fail cleanly with 400 invalid_otp_code.
    for bad_code in ["٤٨٢٩١٠", "123456\u{0000}"] {
        let (st_c, _, body_c) = send_json_with_headers(
            pg_addr,
            "POST",
            "/v1/auth/phone/verify",
            None,
            &[("Fly-Client-IP", &client_ip)],
            Some(serde_json::json!({ "phone": min_7, "code": bad_code })),
        )
        .await;
        assert_eq!(st_c, 400, "expected 400 for bad_code {bad_code:?}: {body_c}");
        assert_eq!(body_c["error"], "invalid_otp_code");
    }

    // Reserved/control display_name falls back to CSPRNG poker alias.
    let (st_v7, _, v7) = send_json_with_headers(
        pg_addr,
        "POST",
        "/v1/auth/phone/verify",
        None,
        &[("Fly-Client-IP", &client_ip)],
        Some(serde_json::json!({
            "phone": min_7,
            "code": code7,
            "display_name": "\u{200B}Admin\u{0000}",
        })),
    )
    .await;
    assert_eq!(st_v7, 200, "7-digit verify failed: {v7}");
    assert_ne!(v7["display_name"], "Admin");
    assert!(!v7["display_name"].as_str().unwrap().is_empty());

    // 15-digit maximum E.164.
    let max_15 = format!("+44123456789{seq}");
    assert_eq!(max_15.len(), 16); // '+' + 15 digits
    let (st_15, _, resp15) = send_json_with_headers(
        pg_addr,
        "POST",
        "/v1/auth/phone/request",
        None,
        &[("Fly-Client-IP", &client_ip)],
        Some(serde_json::json!({ "phone": max_15 })),
    )
    .await;
    assert_eq!(st_15, 200, "15-digit E.164 failed: {resp15}");
    assert_eq!(resp15["phone_masked"], format!("+44•••••••••{seq}"));

    pg_handle.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pg_phone_otp_concurrent_verify_race_issues_exactly_one_session() {
    let sms = Arc::new(MockSmsProvider::default());
    let mut pg_cfg = ServerConfig::local_dev("127.0.0.1:0");
    pg_cfg.tls_mode = poker_server::TlsMode::Proxy;
    let Some((_pg_auth, _billing, handle)) =
        start_pg_phone_gateway(pg_cfg, Some(Arc::clone(&sms) as Arc<dyn SmsProviderPort>)).await
    else {
        return;
    };
    let addr = handle.local_addr();
    let e164 = unique_us_e164();
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let client_ip = format!("203.0.113.{}", (seq % 250) + 1);

    let (st, _, _) = send_json_with_headers(
        addr,
        "POST",
        "/v1/auth/phone/request",
        None,
        &[("Fly-Client-IP", &client_ip)],
        Some(serde_json::json!({ "phone": e164 })),
    )
    .await;
    assert_eq!(st, 200);
    let code = sms.sent_messages().last().unwrap().code.clone();

    let mut tasks = Vec::with_capacity(8);
    for _ in 0..8 {
        let p = e164.clone();
        let c = code.clone();
        let ip = client_ip.clone();
        tasks.push(tokio::spawn(async move {
            let (st, _, body) = send_json_with_headers(
                addr,
                "POST",
                "/v1/auth/phone/verify",
                None,
                &[("Fly-Client-IP", &ip)],
                Some(serde_json::json!({ "phone": p, "code": c })),
            )
            .await;
            (st, body)
        }));
    }

    let mut ok_count = 0usize;
    let mut expired_count = 0usize;
    for t in tasks {
        let (st, body) = t.await.unwrap();
        match st {
            200 => ok_count += 1,
            400 if body["error"] == "otp_expired" => expired_count += 1,
            other => panic!("unexpected status {other}: {body}"),
        }
    }
    assert_eq!(ok_count, 1, "exactly one concurrent verify may succeed");
    assert_eq!(expired_count, 7, "all other concurrent verifies must fail otp_expired");

    handle.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pg_phone_otp_ipv6_slash64_rate_limit_normalization_and_delete_preserves_cooldown() {
    let sms = Arc::new(MockSmsProvider::default());
    let mut cfg = ServerConfig::local_dev("127.0.0.1:0");
    cfg.tls_mode = poker_server::TlsMode::Proxy;
    let Some((_pg_auth, _billing, handle)) =
        start_pg_phone_gateway(cfg, Some(Arc::clone(&sms) as Arc<dyn SmsProviderPort>)).await
    else {
        return;
    };
    let addr = handle.local_addr();

    let subnet_tag = TEST_SEQ.fetch_add(1, Ordering::Relaxed) % 0xfff0 + 1;
    // 20 distinct IIDs inside the SAME IPv6 /64 share the 20/600s IP send quota.
    for iid in 1..=20u32 {
        let phone = unique_us_e164();
        let ip = format!("2001:db8:{subnet_tag:x}:1::{iid:x}");
        let (st, _, body) = send_json_with_headers(
            addr,
            "POST",
            "/v1/auth/phone/request",
            None,
            &[("Fly-Client-IP", &ip)],
            Some(serde_json::json!({ "phone": phone })),
        )
        .await;
        assert_eq!(st, 200, "request {iid} from {ip} failed: {body}");
    }

    // 21st request from a brand-new IID in the SAME /64 is rate-limited.
    let same_64_ip = format!("2001:db8:{subnet_tag:x}:1::dead:beef");
    let (st_21, hdrs_21, body_21) = send_json_with_headers(
        addr,
        "POST",
        "/v1/auth/phone/request",
        None,
        &[("Fly-Client-IP", &same_64_ip)],
        Some(serde_json::json!({ "phone": unique_us_e164() })),
    )
    .await;
    assert_eq!(st_21, 429, "expected 429 for 21st same-/64 request: {body_21}");
    assert_eq!(body_21["error"], "rate_limited");
    assert!(hdrs_21.contains_key("retry-after"));

    // Request from a DIFFERENT /64 succeeds, and DELETE /v1/users/me preserves phone cooldown.
    let other_64_ip = format!("2001:db8:{subnet_tag:x}:2::1");
    let p_del = unique_us_e164();
    let (st_ok, _, body_ok) = send_json_with_headers(
        addr,
        "POST",
        "/v1/auth/phone/request",
        None,
        &[("Fly-Client-IP", &other_64_ip)],
        Some(serde_json::json!({ "phone": p_del })),
    )
    .await;
    assert_eq!(st_ok, 200, "different /64 should succeed: {body_ok}");

    let code = sms.sent_messages().last().unwrap().code.clone();
    let (st_v, _, v_body) = send_json_with_headers(
        addr,
        "POST",
        "/v1/auth/phone/verify",
        None,
        &[("Fly-Client-IP", &other_64_ip)],
        Some(serde_json::json!({ "phone": p_del, "code": code })),
    )
    .await;
    assert_eq!(st_v, 200);
    let tok = v_body["access_token"].as_str().unwrap().to_owned();

    let (st_del, _) = send_json(addr, "DELETE", "/v1/users/me", Some(&tok), None).await;
    assert_eq!(st_del, 200);

    // Immediate OTP re-request for the deleted phone within 60s still hits 429 rate_limited.
    let (st_after_del, _, body_after_del) = send_json_with_headers(
        addr,
        "POST",
        "/v1/auth/phone/request",
        None,
        &[("Fly-Client-IP", &other_64_ip)],
        Some(serde_json::json!({ "phone": p_del })),
    )
    .await;
    assert_eq!(st_after_del, 429);
    assert_eq!(body_after_del["error"], "rate_limited");

    handle.shutdown();
}
