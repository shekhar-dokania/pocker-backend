//! Black-box acceptance tests for production social auth (Google, Apple, Facebook),
//! cryptographic JWKS verification (RS256 & ES256 + kid rotation), OAuth2 PKCE code
//! exchange, Facebook Graph API (`debug_token` + `/me` with `appsecret_proof`),
//! Apple S2S revocation webhook, HTTPS callback relays, refresh-token rotation & reuse
//! detection, single/all-session logout, 18+ scope upgrade, dev-login coexistence, and
//! crate dependency guardrails.

use std::collections::HashMap;
use std::io::BufReader;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use poker_auth::{base64url_decode, base64url_encode, hex_encode, hmac_sha256, sha256, AuthPort};
use poker_billing::{BillingPort, InMemoryBillingService};
use poker_clubs::{ClubLimitsConfig, ClubPort, InMemoryClubService};
use poker_history::InMemoryHistoryStore;
use poker_ledger::InMemoryClubLedger;
use poker_pg::{connect_and_migrate, PgAuthRepo, PgPoolConfig};
use poker_server::{PokerServer, ProductionExtras, ServerConfig, ServerServices};
use poker_wal::{InMemoryWalStore, WalStore};
use rustls::crypto::ring::sign::any_supported_type;
use rustls::sign::SigningKey;
use rustls::SignatureScheme;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const TEST_RSA_PKCS8_PEM_1: &str = "\
-----BEGIN PRIVATE KEY-----\n\
MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQC+104SDFwHyAWe\n\
OdTIfC8IQqddeWu4uU/KDuf9V0Y4Xlq7QlOxfXO+7GKw6pFJZiiz8a3MpWx3Y+Or\n\
RYUJ1Xt/y4BEgAwso4xU8yZcdcHtmIdnY7XCSHMHv+vmgUgjrntLLMzyvmTiiY8D\n\
Dh1VlTKrel0WNyPLRvHQOrDJAt7OKDbtUnKyKqYBAaRMIWo+7YlMQVxeNOcUEcW1\n\
NKjYl6AqANrHLQSXRjHypQu/wTvl+qm4xrAN6lzm5XIHaNPJL+JmTyV4vh2YkrC8\n\
OcKuiBMMEtbUcKOR0iws8R37dJT26YI6revWGqw0/9JAb97S5s9w2hFB99Ao0Q3t\n\
4GF29A9PAgMBAAECggEAAmvolES9fqsDMCj6FJAWhXVZhIqK1lYYPFuemeLqQ8Lq\n\
vAqMS9r72VhMSVyhNdm3HOLySTD52siU4lAK24kf98YxYh5cIc1U/2Yt+XgjDE8X\n\
gQ3+pU5Wa1IZwsNEzgbLLGY2oOoKjUiNBDGjdn7izg2tO9r3y+FnJir7jm5SKYFB\n\
P+lz8DoABAM0uEKToly4VBE7GtjNfA4MKJxcvtJBLH0Chw7fvql9eCPVX7/4C8wF\n\
K/GChixdI804HNHS1w27yGXGnvpdGT7KXA/J9XsSK90dLeXjOPXnPoi2xj0r/dmD\n\
0s7E3w76YxIOINf//DlLAMDBwBTV0IsGiryqEPOXWQKBgQD3n5CTNkqN9MOZKnnG\n\
XFmzJKicr4vXYxbtvpLUbGUXhwSHsXsoVY25m0werBGW7rZwKI4NzVvhjgzO6wAC\n\
A4hHOEOQHKiz7eUd4gE+7MchuTm6w/l32JOrmh52XlIy8CWh12sgCb9nj4icCa6A\n\
ZsHSWv5qVVoccurnn5Gar7ubyQKBgQDFTAB1scSSzfoRT40sjaHkPTXygzkUcphW\n\
WIiSPOIms5OdkziIrS6nyvI08h6mtRsf9sMLqF8keIz66DCETZItmsHM8WgqPXAK\n\
6WDG/33qQFk4gEntYjPdolvA+nz/QnA+BDzGAJJIhuBN/CE+z5a3YQX9+hZyP0vR\n\
9RYiOJQuVwKBgFo8MWkT3bNBQI3uJpYcTSu07iS669C/cTmNut/h6CzcrM/t4x1d\n\
n9nFN8XtmjNQJfdVL/7jmNnm88/rXwNc2ipp3GUFrIx04oszMpUFn8MwRlNC2wPL\n\
TnS4IuWrlXSugmgpogX4x2ErsvJ5rLdpurO3KQMCu2Wmkud5BIxEAa/RAoGAFrqg\n\
uu5V1QvBqUje3KkcY2zh0CRp6P8iqZ/da+tzqj253cdeFfDNlSr+KDdUbKQkkdQd\n\
uDQXcd4pb6ZcIIHHO1W+ydttwp/9TmSAb6xzVw8+uBGfcqeDjh7sLxksWUPQJnTa\n\
g30BXTWclZ9cPR4xIMMeq5mqCFNearuvZxXZjFUCgYBhAjZUsXXcLo0iXOj0aFFf\n\
6R7C9zUdkwUlvGZQ2RverPJjdSAsQDZx/VHAgl5xFtHznKMlALF5dCmNxJZTb+/R\n\
9avXkuF2BVu5oQzHm+J5EdRDEdAr8jA/9An2u8Hhokww+LBsmCCTYATBpR1IeiQC\n\
DiSpV3CKv7g77izTULYZHw==\n\
-----END PRIVATE KEY-----\n";

const TEST_RSA_N_B64_1: &str = "vtdOEgxcB8gFnjnUyHwvCEKnXXlruLlPyg7n_VdGOF5au0JTsX1zvuxisOqRSWYos_GtzKVsd2Pjq0WFCdV7f8uARIAMLKOMVPMmXHXB7ZiHZ2O1wkhzB7_r5oFII657SyzM8r5k4omPAw4dVZUyq3pdFjcjy0bx0DqwyQLezig27VJysiqmAQGkTCFqPu2JTEFcXjTnFBHFtTSo2JegKgDaxy0El0Yx8qULv8E75fqpuMawDepc5uVyB2jTyS_iZk8leL4dmJKwvDnCrogTDBLW1HCjkdIsLPEd-3SU9umCOq3r1hqsNP_SQG_e0ubPcNoRQffQKNEN7eBhdvQPTw";
const TEST_RSA_E_B64: &str = "AQAB";

const TEST_EC_P256_PEM_1: &str = "\
-----BEGIN PRIVATE KEY-----\n\
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg4F0EV+yQMJg5vXVI\n\
gqqfQ5mfWS6PsxWG7xVJMFnFo7ahRANCAASuWsxYzAUkpk8oagLA/L4R35yxKr7z\n\
gSVdlvUdR/D2cu32a0QOIADyfnji0qupVDBcfgiQT/byk0VYEaScW8AW\n\
-----END PRIVATE KEY-----\n";

const TEST_EC_P256_PEM_2: &str = "\
-----BEGIN PRIVATE KEY-----\n\
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgc43fzj4NvAuAMpyD\n\
CCErkIC2R4e4Gpg4mp2X3IqWdVmhRANCAASP4cckxNoya6pnZ5aEinA+VG3IIfRJ\n\
GFOuChzcFu8W6w6JSWeLr1ZFgkztQWOwc0KxqYOkiyq1av3XqbEv/xyE\n\
-----END PRIVATE KEY-----\n";

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn unique_tag(label: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("acc-{label}-{nanos}-{seq}")
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn load_signing_key(pem: &str) -> Arc<dyn SigningKey> {
    let mut reader = BufReader::new(pem.as_bytes());
    let der = rustls_pemfile::private_key(&mut reader)
        .expect("parse PEM")
        .expect("private key present");
    any_supported_type(&der).expect("supported signing key")
}

fn p256_uncompressed_pubkey(key: &Arc<dyn SigningKey>) -> Vec<u8> {
    let spki = key.public_key().expect("SPKI present");
    let bytes = spki.as_ref();
    assert!(bytes.len() >= 65);
    let pubkey = &bytes[bytes.len() - 65..];
    assert_eq!(pubkey[0], 0x04);
    pubkey.to_vec()
}

fn ec_p256_jwk(kid: &str, pem: &str) -> serde_json::Value {
    let key = load_signing_key(pem);
    let pt = p256_uncompressed_pubkey(&key);
    serde_json::json!({
        "kty": "EC",
        "crv": "P-256",
        "alg": "ES256",
        "use": "sig",
        "kid": kid,
        "x": base64url_encode(&pt[1..33]),
        "y": base64url_encode(&pt[33..65]),
    })
}

fn der_ecdsa_to_fixed_rs(der_sig: &[u8]) -> Vec<u8> {
    assert_eq!(der_sig[0], 0x30);
    let mut idx = 2usize;
    if der_sig[1] & 0x80 != 0 {
        idx = 2 + (der_sig[1] & 0x7f) as usize;
    }
    assert_eq!(der_sig[idx], 0x02);
    let r_len = der_sig[idx + 1] as usize;
    let r_slice = &der_sig[idx + 2..idx + 2 + r_len];
    idx += 2 + r_len;
    assert_eq!(der_sig[idx], 0x02);
    let s_len = der_sig[idx + 1] as usize;
    let s_slice = &der_sig[idx + 2..idx + 2 + s_len];

    let mut out = vec![0u8; 64];
    let r_trimmed = r_slice
        .iter()
        .position(|&b| b != 0)
        .map_or(&[][..], |p| &r_slice[p..]);
    let s_trimmed = s_slice
        .iter()
        .position(|&b| b != 0)
        .map_or(&[][..], |p| &s_slice[p..]);
    out[32 - r_trimmed.len()..32].copy_from_slice(r_trimmed);
    out[64 - s_trimmed.len()..64].copy_from_slice(s_trimmed);
    out
}

fn sign_rs256_jwt(header: &serde_json::Value, claims: &serde_json::Value) -> String {
    let key = load_signing_key(TEST_RSA_PKCS8_PEM_1);
    let h_b64 = base64url_encode(header.to_string().as_bytes());
    let p_b64 = base64url_encode(claims.to_string().as_bytes());
    let input = format!("{h_b64}.{p_b64}");
    let sig = key
        .choose_scheme(&[SignatureScheme::RSA_PKCS1_SHA256])
        .expect("RS256 scheme")
        .sign(input.as_bytes())
        .expect("RS256 sign");
    format!("{input}.{}", base64url_encode(&sig))
}

fn sign_es256_jwt(header: &serde_json::Value, claims: &serde_json::Value, pem: &str) -> String {
    let key = load_signing_key(pem);
    let h_b64 = base64url_encode(header.to_string().as_bytes());
    let p_b64 = base64url_encode(claims.to_string().as_bytes());
    let input = format!("{h_b64}.{p_b64}");
    let der_sig = key
        .choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
        .expect("ES256 scheme")
        .sign(input.as_bytes())
        .expect("ES256 sign");
    let fixed = der_ecdsa_to_fixed_rs(&der_sig);
    format!("{input}.{}", base64url_encode(&fixed))
}

fn url_decode_pairs(raw: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for pair in raw.split('&').filter(|s| !s.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        out.insert(percent_decode(k), percent_decode(v));
    }
    out
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
            out.push(bytes[i]);
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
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

async fn start_real_pg_gateway(
    cfg: ServerConfig,
) -> Option<(Arc<PgAuthRepo>, poker_server::ServerHandle)> {
    let Ok(database_url) = std::env::var("DATABASE_URL") else {
        eprintln!("skipping social_auth_acceptance_tests PG test: DATABASE_URL not set");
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
    // Leave social_verifier as None so PokerServer builds the REAL JwksOidcVerifier from ServerConfig!
    let extras = ProductionExtras {
        pg_auth: Some(Arc::clone(&pg_auth)),
        social_verifier: None,
        ..ProductionExtras::default()
    };
    let handle = PokerServer::start_production(cfg, services, extras).unwrap();
    Some((pg_auth, handle))
}

// ---------------------------------------------------------------------------
// Mock Ephemeral Provider Servers (Google, Apple, Facebook)
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct MockGoogleOidcState {
    keys: Arc<Mutex<Vec<serde_json::Value>>>,
    jwks_hits: Arc<AtomicUsize>,
    codes: Arc<Mutex<HashMap<String, MockGoogleCodeGrant>>>,
}

#[derive(Clone)]
struct MockGoogleCodeGrant {
    expected_client_id: String,
    require_secret: Option<String>,
    forbid_secret: bool,
    expected_verifier: String,
    expected_redirect_uri: String,
    id_token: String,
}

async fn mock_google_jwks(State(st): State<MockGoogleOidcState>) -> impl IntoResponse {
    st.jwks_hits.fetch_add(1, Ordering::Relaxed);
    let keys = st.keys.lock().unwrap().clone();
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CACHE_CONTROL,
        "public, max-age=300".parse().unwrap(),
    );
    (
        StatusCode::OK,
        headers,
        Json(serde_json::json!({ "keys": keys })),
    )
}

async fn mock_google_token(
    State(st): State<MockGoogleOidcState>,
    body: String,
) -> (StatusCode, Json<serde_json::Value>) {
    let form = url_decode_pairs(&body);
    assert_eq!(
        form.get("grant_type").map(String::as_str),
        Some("authorization_code")
    );
    let code = form.get("code").cloned().unwrap_or_default();
    let grant = { st.codes.lock().unwrap().get(&code).cloned() };
    let Some(grant) = grant else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "invalid_grant" })),
        );
    };
    assert_eq!(
        form.get("client_id").map(String::as_str),
        Some(grant.expected_client_id.as_str())
    );
    assert_eq!(
        form.get("code_verifier").map(String::as_str),
        Some(grant.expected_verifier.as_str())
    );
    assert_eq!(
        form.get("redirect_uri").map(String::as_str),
        Some(grant.expected_redirect_uri.as_str())
    );
    if let Some(expected_secret) = grant.require_secret {
        assert_eq!(
            form.get("client_secret").map(String::as_str),
            Some(expected_secret.as_str())
        );
    }
    if grant.forbid_secret {
        assert!(
            !form.contains_key("client_secret"),
            "native public client must NOT send client_secret, got: {form:?}"
        );
    }
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "access_token": "mock-google-at",
            "id_token": grant.id_token,
            "token_type": "Bearer",
            "expires_in": 3600,
        })),
    )
}

async fn spawn_mock_google_oidc(state: MockGoogleOidcState) -> String {
    let app = Router::new()
        .route("/jwks", get(mock_google_jwks))
        .route("/token", post(mock_google_token))
        .with_state(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

#[derive(Clone)]
struct MockAppleOidcState {
    keys: Arc<Mutex<Vec<serde_json::Value>>>,
    codes: Arc<Mutex<HashMap<String, MockAppleCodeGrant>>>,
    expected_team_id: String,
    expected_auth_key_id: String,
}

#[derive(Clone)]
struct MockAppleCodeGrant {
    expected_client_id: String,
    expected_verifier: String,
    expected_redirect_uri: String,
    id_token: String,
}

async fn mock_apple_jwks(State(st): State<MockAppleOidcState>) -> impl IntoResponse {
    let keys = st.keys.lock().unwrap().clone();
    (StatusCode::OK, Json(serde_json::json!({ "keys": keys })))
}

async fn mock_apple_token(
    State(st): State<MockAppleOidcState>,
    body: String,
) -> (StatusCode, Json<serde_json::Value>) {
    let form = url_decode_pairs(&body);
    assert_eq!(
        form.get("grant_type").map(String::as_str),
        Some("authorization_code")
    );
    let code = form.get("code").cloned().unwrap_or_default();
    let grant = { st.codes.lock().unwrap().get(&code).cloned() };
    let Some(grant) = grant else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "invalid_grant" })),
        );
    };
    assert_eq!(
        form.get("client_id").map(String::as_str),
        Some(grant.expected_client_id.as_str())
    );
    assert_eq!(
        form.get("code_verifier").map(String::as_str),
        Some(grant.expected_verifier.as_str())
    );
    assert_eq!(
        form.get("redirect_uri").map(String::as_str),
        Some(grant.expected_redirect_uri.as_str())
    );

    // Verify Apple ES256 client_secret JWT structure and claims.
    let client_secret = form
        .get("client_secret")
        .expect("Apple token exchange must include ES256 client_secret");
    let parts: Vec<&str> = client_secret.split('.').collect();
    assert_eq!(parts.len(), 3, "client_secret must be a 3-part JWS");
    let header: serde_json::Value =
        serde_json::from_slice(&base64url_decode(parts[0]).unwrap()).unwrap();
    let claims: serde_json::Value =
        serde_json::from_slice(&base64url_decode(parts[1]).unwrap()).unwrap();
    let sig = base64url_decode(parts[2]).unwrap();
    assert_eq!(header["alg"].as_str(), Some("ES256"));
    assert_eq!(
        header["kid"].as_str(),
        Some(st.expected_auth_key_id.as_str())
    );
    assert_eq!(claims["iss"].as_str(), Some(st.expected_team_id.as_str()));
    assert_eq!(claims["aud"].as_str(), Some("https://appleid.apple.com"));
    assert_eq!(
        claims["sub"].as_str(),
        Some(grant.expected_client_id.as_str())
    );
    assert_eq!(sig.len(), 64, "ES256 fixed R||S signature must be 64 bytes");

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "access_token": "mock-apple-at",
            "id_token": grant.id_token,
            "token_type": "Bearer",
            "expires_in": 3600,
        })),
    )
}

async fn spawn_mock_apple_oidc(state: MockAppleOidcState) -> String {
    let app = Router::new()
        .route("/auth/keys", get(mock_apple_jwks))
        .route("/auth/token", post(mock_apple_token))
        .with_state(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

#[derive(Clone)]
struct MockFacebookState {
    keys: Arc<Mutex<Vec<serde_json::Value>>>,
    app_id: String,
    app_secret: String,
    codes: Arc<Mutex<HashMap<String, MockFbCodeGrant>>>,
    tokens: Arc<Mutex<HashMap<String, MockFbTokenUser>>>,
}

#[derive(Clone)]
struct MockFbCodeGrant {
    expected_redirect_uri: String,
    expected_verifier: String,
    access_token: String,
}

#[derive(Clone)]
struct MockFbTokenUser {
    user_id: String,
    name: String,
    email: Option<String>,
    is_valid: bool,
    expires_at: u64,
}

async fn mock_facebook_jwks(State(st): State<MockFacebookState>) -> impl IntoResponse {
    let keys = st.keys.lock().unwrap().clone();
    (StatusCode::OK, Json(serde_json::json!({ "keys": keys })))
}

async fn mock_facebook_oauth_token(
    State(st): State<MockFacebookState>,
    Query(q): Query<HashMap<String, String>>,
) -> (StatusCode, Json<serde_json::Value>) {
    assert_eq!(
        q.get("client_id").map(String::as_str),
        Some(st.app_id.as_str())
    );
    assert_eq!(
        q.get("client_secret").map(String::as_str),
        Some(st.app_secret.as_str())
    );
    let code = q.get("code").cloned().unwrap_or_default();
    let grant = { st.codes.lock().unwrap().get(&code).cloned() };
    let Some(grant) = grant else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "invalid_code" })),
        );
    };
    assert_eq!(
        q.get("redirect_uri").map(String::as_str),
        Some(grant.expected_redirect_uri.as_str())
    );
    assert_eq!(
        q.get("code_verifier").map(String::as_str),
        Some(grant.expected_verifier.as_str())
    );
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "access_token": grant.access_token,
            "token_type": "bearer",
            "expires_in": 3600,
        })),
    )
}

async fn mock_facebook_debug_token(
    State(st): State<MockFacebookState>,
    Query(q): Query<HashMap<String, String>>,
) -> (StatusCode, Json<serde_json::Value>) {
    let expected_app_tok = format!("{}|{}", st.app_id, st.app_secret);
    assert_eq!(
        q.get("access_token").map(String::as_str),
        Some(expected_app_tok.as_str())
    );
    let input_token = q.get("input_token").cloned().unwrap_or_default();
    let info = { st.tokens.lock().unwrap().get(&input_token).cloned() };
    let Some(info) = info else {
        return (
            StatusCode::OK,
            Json(serde_json::json!({ "data": { "is_valid": false } })),
        );
    };
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "data": {
                "app_id": st.app_id,
                "is_valid": info.is_valid,
                "user_id": info.user_id,
                "expires_at": info.expires_at,
            }
        })),
    )
}

async fn mock_facebook_me(
    State(st): State<MockFacebookState>,
    Query(q): Query<HashMap<String, String>>,
) -> (StatusCode, Json<serde_json::Value>) {
    let user_token = q.get("access_token").cloned().unwrap_or_default();
    let expected_proof = hex_encode(&hmac_sha256(
        st.app_secret.as_bytes(),
        user_token.as_bytes(),
    ));
    assert_eq!(
        q.get("appsecret_proof").map(String::as_str),
        Some(expected_proof.as_str()),
        "Facebook /me call MUST include valid HMAC-SHA256 appsecret_proof"
    );
    let info = { st.tokens.lock().unwrap().get(&user_token).cloned() };
    let Some(info) = info else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "invalid_token" })),
        );
    };
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "id": info.user_id,
            "name": info.name,
            "email": info.email,
        })),
    )
}

async fn spawn_mock_facebook(state: MockFacebookState) -> String {
    let app = Router::new()
        .route("/jwks", get(mock_facebook_jwks))
        .route("/oauth/access_token", get(mock_facebook_oauth_token))
        .route("/debug_token", get(mock_facebook_debug_token))
        .route("/me", get(mock_facebook_me))
        .with_state(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

// ---------------------------------------------------------------------------
// Acceptance Tests
// ---------------------------------------------------------------------------

#[test]
fn acceptance_manifest_crate_dependency_guardrail() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let crates_dir = manifest_dir
        .parent()
        .expect("crates/ directory")
        .to_path_buf();

    for (crate_name, allowed_path_deps) in [
        ("poker-eval", vec![]),
        ("poker-core", vec!["poker-eval"]),
        ("poker-proto", vec![]),
    ] {
        let cargo_toml_path = crates_dir.join(crate_name).join("Cargo.toml");
        let raw = std::fs::read_to_string(&cargo_toml_path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", cargo_toml_path.display()));

        let mut in_deps = false;
        let mut found_deps = Vec::new();
        for line in raw.lines() {
            let trimmed = line.split('#').next().unwrap_or("").trim();
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.starts_with('[') {
                // Pure domain crates must keep zero external runtime/build dependencies;
                // test-only `[dev-dependencies]` (e.g. `proptest`) do not affect shipped binaries.
                in_deps = trimmed == "[dependencies]" || trimmed == "[build-dependencies]";
                continue;
            }
            if in_deps {
                if let Some((dep_name, dep_spec)) = trimmed.split_once('=') {
                    let dep = dep_name.trim();
                    let spec = dep_spec.trim();
                    assert!(
                        allowed_path_deps.contains(&dep) && spec.contains("path ="),
                        "forbidden external dependency '{dep}' in {}: {trimmed}",
                        cargo_toml_path.display()
                    );
                    found_deps.push(dep.to_owned());
                }
            }
        }
        assert_eq!(
            found_deps.len(),
            allowed_path_deps.len(),
            "unexpected dependency count in {}",
            cargo_toml_path.display()
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn acceptance_auth_providers_capability_discovery() {
    // 1. Minimal config: dev login OFF, no social providers configured.
    let cfg_off = ServerConfig::local_dev("127.0.0.1:0");
    let handle_off = PokerServer::start_production(
        cfg_off,
        ServerServices::in_memory().0,
        ProductionExtras::default(),
    )
    .unwrap();
    let (st, body_off) = send_json(
        handle_off.local_addr(),
        "GET",
        "/v1/auth/providers",
        None,
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(body_off["dev_login_enabled"], false);
    assert_eq!(body_off["google"]["enabled"], false);
    assert_eq!(body_off["apple"]["enabled"], false);
    assert_eq!(body_off["facebook"]["enabled"], false);
    handle_off.shutdown();

    // 2. Full social + dev config with POKER_PUBLIC_BASE_URL derivation.
    let mut env = HashMap::new();
    env.insert("POKER_ALLOW_INSECURE_PLAINTEXT", "true");
    env.insert("POKER_JWT_SECRET", "acceptance-test-jwt-secret");
    env.insert("POKER_ALLOW_DEV_LOGIN", "true");
    env.insert("POKER_PUBLIC_BASE_URL", "https://api.clubpoker.local/");
    env.insert("POKER_GOOGLE_CLIENT_ID", "g-web.apps.googleusercontent.com");
    env.insert(
        "POKER_GOOGLE_IOS_CLIENT_ID",
        "g-ios.apps.googleusercontent.com",
    );
    env.insert(
        "POKER_GOOGLE_ANDROID_CLIENT_ID",
        "g-android.apps.googleusercontent.com",
    );
    env.insert("POKER_APPLE_BUNDLE_ID", "com.example.clubpoker");
    env.insert("POKER_APPLE_SERVICES_ID", "com.example.clubpoker.signin");
    env.insert("POKER_FACEBOOK_APP_ID", "fb-99887766");
    env.insert("POKER_FACEBOOK_APP_SECRET", "fb-secret-xyz");

    let mut cfg_on = ServerConfig::from_lookup(|k| env.get(k).map(|v| (*v).to_owned())).unwrap();
    cfg_on.bind_addr = "127.0.0.1:0".to_owned();
    let handle_on = PokerServer::start_production(
        cfg_on,
        ServerServices::in_memory().0,
        ProductionExtras::default(),
    )
    .unwrap();

    let (st, body_on) = send_json(
        handle_on.local_addr(),
        "GET",
        "/v1/auth/providers",
        None,
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(body_on["dev_login_enabled"], true);
    assert_eq!(body_on["google"]["enabled"], true);
    assert_eq!(
        body_on["google"]["client_id"],
        "g-web.apps.googleusercontent.com"
    );
    assert_eq!(
        body_on["google"]["ios_client_id"],
        "g-ios.apps.googleusercontent.com"
    );
    assert_eq!(
        body_on["google"]["android_client_id"],
        "g-android.apps.googleusercontent.com"
    );
    assert_eq!(
        body_on["google"]["redirect_uri"],
        "https://api.clubpoker.local/v1/auth/google/callback"
    );
    assert_eq!(body_on["apple"]["enabled"], true);
    assert_eq!(body_on["apple"]["bundle_id"], "com.example.clubpoker");
    assert_eq!(
        body_on["apple"]["service_id"],
        "com.example.clubpoker.signin"
    );
    assert_eq!(
        body_on["apple"]["redirect_uri"],
        "https://api.clubpoker.local/v1/auth/apple/callback"
    );
    assert_eq!(body_on["facebook"]["enabled"], true);
    assert_eq!(body_on["facebook"]["app_id"], "fb-99887766");
    assert_eq!(body_on["facebook"]["oauth_supported"], true);
    assert_eq!(body_on["facebook"]["limited_login_supported"], true);
    assert_eq!(
        body_on["facebook"]["redirect_uri"],
        "https://api.clubpoker.local/v1/auth/facebook/callback"
    );
    handle_on.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn acceptance_google_jwks_and_pkce_code_exchange_e2e() {
    let rsa_jwk = serde_json::json!({
        "kty": "RSA",
        "alg": "RS256",
        "use": "sig",
        "kid": "g-rsa-1",
        "n": TEST_RSA_N_B64_1,
        "e": TEST_RSA_E_B64,
    });
    let g_keys = Arc::new(Mutex::new(vec![rsa_jwk]));
    let g_hits = Arc::new(AtomicUsize::new(0));
    let g_codes = Arc::new(Mutex::new(HashMap::new()));
    let mock_base = spawn_mock_google_oidc(MockGoogleOidcState {
        keys: Arc::clone(&g_keys),
        jwks_hits: Arc::clone(&g_hits),
        codes: Arc::clone(&g_codes),
    })
    .await;

    let mut cfg = ServerConfig::local_dev("127.0.0.1:0");
    cfg.rate_limit_rpm = 500;
    cfg.google_client_id = Some("g-web-client".to_owned());
    cfg.google_ios_client_id = Some("g-ios-client".to_owned());
    cfg.google_client_secret = Some("g-web-secret-123".to_owned());
    cfg.google_jwks_url = format!("{mock_base}/jwks");
    cfg.google_token_url = format!("{mock_base}/token");

    let Some((_pg_auth, handle)) = start_real_pg_gateway(cfg).await else {
        return;
    };
    let addr = handle.local_addr();
    let now = now_secs();
    let g_sub = unique_tag("google-sub");

    // 1. Valid ID token (RS256 + iss + aud + exp + nonce).
    let valid_jwt = sign_rs256_jwt(
        &serde_json::json!({ "alg": "RS256", "kid": "g-rsa-1" }),
        &serde_json::json!({
            "iss": "https://accounts.google.com",
            "aud": "g-web-client",
            "sub": g_sub,
            "email": format!("{g_sub}@gmail.com"),
            "email_verified": true,
            "name": "GoogleRealJwks",
            "nonce": "nonce-g-1",
            "iat": now.saturating_sub(10),
            "exp": now + 600,
        }),
    );
    let (st, auth1) = send_json(
        addr,
        "POST",
        "/v1/auth/google",
        None,
        Some(serde_json::json!({
            "id_token": valid_jwt,
            "nonce": "nonce-g-1",
        })),
    )
    .await;
    assert_eq!(st, 200, "google valid id_token failed: {auth1}");
    assert_eq!(auth1["provider"], "google");
    assert_eq!(auth1["is_new_user"], true);
    assert_eq!(auth1["display_name"], "GoogleRealJwks");
    assert_eq!(g_hits.load(Ordering::Relaxed), 1);

    // 2. Reject wrong nonce, wrong iss, wrong aud, expired exp, tampered signature, alg=none.
    let (st, _) = send_json(
        addr,
        "POST",
        "/v1/auth/google",
        None,
        Some(serde_json::json!({ "id_token": valid_jwt, "nonce": "wrong-nonce" })),
    )
    .await;
    assert_eq!(st, 401);

    let wrong_aud = sign_rs256_jwt(
        &serde_json::json!({ "alg": "RS256", "kid": "g-rsa-1" }),
        &serde_json::json!({
            "iss": "https://accounts.google.com",
            "aud": "evil-client-id",
            "sub": g_sub,
            "exp": now + 600,
        }),
    );
    let (st, _) = send_json(
        addr,
        "POST",
        "/v1/auth/google",
        None,
        Some(serde_json::json!({ "id_token": wrong_aud })),
    )
    .await;
    assert_eq!(st, 401);

    let wrong_iss = sign_rs256_jwt(
        &serde_json::json!({ "alg": "RS256", "kid": "g-rsa-1" }),
        &serde_json::json!({
            "iss": "https://evil.example.com",
            "aud": "g-web-client",
            "sub": g_sub,
            "exp": now + 600,
        }),
    );
    let (st, _) = send_json(
        addr,
        "POST",
        "/v1/auth/google",
        None,
        Some(serde_json::json!({ "id_token": wrong_iss })),
    )
    .await;
    assert_eq!(st, 401);

    let expired_jwt = sign_rs256_jwt(
        &serde_json::json!({ "alg": "RS256", "kid": "g-rsa-1" }),
        &serde_json::json!({
            "iss": "https://accounts.google.com",
            "aud": "g-web-client",
            "sub": g_sub,
            "exp": now.saturating_sub(300),
        }),
    );
    let (st, _) = send_json(
        addr,
        "POST",
        "/v1/auth/google",
        None,
        Some(serde_json::json!({ "id_token": expired_jwt })),
    )
    .await;
    assert_eq!(st, 401);

    let mut tampered_parts: Vec<&str> = valid_jwt.split('.').collect();
    tampered_parts[2] = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let tampered_jwt = tampered_parts.join(".");
    let (st, _) = send_json(
        addr,
        "POST",
        "/v1/auth/google",
        None,
        Some(serde_json::json!({ "id_token": tampered_jwt })),
    )
    .await;
    assert_eq!(st, 401);

    let alg_none = format!(
        "{}.{}.",
        base64url_encode(br#"{"alg":"none"}"#),
        base64url_encode(
            serde_json::json!({
                "iss": "https://accounts.google.com",
                "aud": "g-web-client",
                "sub": g_sub,
                "exp": now + 600,
            })
            .to_string()
            .as_bytes()
        )
    );
    let (st, _) = send_json(
        addr,
        "POST",
        "/v1/auth/google",
        None,
        Some(serde_json::json!({ "id_token": alg_none })),
    )
    .await;
    assert_eq!(st, 401);

    // JWKS stayed cached across all same-kid checks!
    assert_eq!(g_hits.load(Ordering::Relaxed), 1);

    // 3. Kid rotation forces a single JWKS refresh and succeeds with ES256/new kid.
    g_keys
        .lock()
        .unwrap()
        .push(ec_p256_jwk("g-ec-rotated", TEST_EC_P256_PEM_1));
    let rotated_jwt = sign_es256_jwt(
        &serde_json::json!({ "alg": "ES256", "kid": "g-ec-rotated" }),
        &serde_json::json!({
            "iss": "accounts.google.com",
            "aud": "g-ios-client",
            "sub": g_sub,
            "exp": now + 600,
        }),
        TEST_EC_P256_PEM_1,
    );
    let (st, auth_rot) = send_json(
        addr,
        "POST",
        "/v1/auth/google",
        None,
        Some(serde_json::json!({ "id_token": rotated_jwt })),
    )
    .await;
    assert_eq!(st, 200, "kid rotation failed: {auth_rot}");
    assert_eq!(auth_rot["user_id"], auth1["user_id"]);
    assert_eq!(g_hits.load(Ordering::Relaxed), 2);

    // 4. PKCE code exchange: Web client sends client_secret; native iOS client omits client_secret.
    let web_code = unique_tag("g-web-code");
    let ios_code = unique_tag("g-ios-code");
    {
        let mut codes = g_codes.lock().unwrap();
        codes.insert(
            web_code.clone(),
            MockGoogleCodeGrant {
                expected_client_id: "g-web-client".to_owned(),
                require_secret: Some("g-web-secret-123".to_owned()),
                forbid_secret: false,
                expected_verifier: "pkce-verifier-web".to_owned(),
                expected_redirect_uri: "https://api.clubpoker.local/v1/auth/google/callback"
                    .to_owned(),
                id_token: valid_jwt.clone(),
            },
        );
        codes.insert(
            ios_code.clone(),
            MockGoogleCodeGrant {
                expected_client_id: "g-ios-client".to_owned(),
                require_secret: None,
                forbid_secret: true,
                expected_verifier: "pkce-verifier-ios".to_owned(),
                expected_redirect_uri: "com.googleusercontent.apps.g-ios:/oauthredirect".to_owned(),
                id_token: rotated_jwt.clone(),
            },
        );
    }

    let (st, web_ex) = send_json(
        addr,
        "POST",
        "/v1/auth/google",
        None,
        Some(serde_json::json!({
            "code": web_code,
            "code_verifier": "pkce-verifier-web",
            "redirect_uri": "https://api.clubpoker.local/v1/auth/google/callback",
            "nonce": "nonce-g-1",
        })),
    )
    .await;
    assert_eq!(st, 200, "google web PKCE failed: {web_ex}");
    assert_eq!(web_ex["user_id"], auth1["user_id"]);

    let (st, ios_ex) = send_json(
        addr,
        "POST",
        "/v1/auth/google",
        None,
        Some(serde_json::json!({
            "code": ios_code,
            "code_verifier": "pkce-verifier-ios",
            "redirect_uri": "com.googleusercontent.apps.g-ios:/oauthredirect",
            "client_id": "g-ios-client",
        })),
    )
    .await;
    assert_eq!(st, 200, "google ios PKCE failed: {ios_ex}");
    assert_eq!(ios_ex["user_id"], auth1["user_id"]);

    // Unknown client_id rejected.
    let (st, _) = send_json(
        addr,
        "POST",
        "/v1/auth/google",
        None,
        Some(serde_json::json!({
            "code": "anything",
            "client_id": "unknown-client-id",
        })),
    )
    .await;
    assert_eq!(st, 401);

    // 5. Google callback relay returns 303 See Other with allowlisted query parameters.
    let (st, hdrs, _) = send_http_raw(
        addr,
        "GET",
        "/v1/auth/google/callback?code=g_cb_1&state=st_xyz&scope=openid%20email&evil=drop",
        None,
        None,
        "",
    )
    .await;
    assert_eq!(st, 303);
    assert_eq!(
        hdrs.get("location").map(String::as_str),
        Some("clubpoker://auth/google?code=g_cb_1&state=st_xyz&scope=openid%20email")
    );

    handle.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn acceptance_apple_jwks_es256_client_secret_callbacks_and_revocation_e2e() {
    let apple_keys = Arc::new(Mutex::new(vec![
        serde_json::json!({
            "kty": "RSA",
            "alg": "RS256",
            "use": "sig",
            "kid": "apple-rsa-1",
            "n": TEST_RSA_N_B64_1,
            "e": TEST_RSA_E_B64,
        }),
        ec_p256_jwk("apple-ec-1", TEST_EC_P256_PEM_2),
    ]));
    let apple_codes = Arc::new(Mutex::new(HashMap::new()));
    let mock_apple_base = spawn_mock_apple_oidc(MockAppleOidcState {
        keys: Arc::clone(&apple_keys),
        codes: Arc::clone(&apple_codes),
        expected_team_id: "TEAM9988".to_owned(),
        expected_auth_key_id: "AUTHKEY77".to_owned(),
    })
    .await;

    let mut cfg = ServerConfig::local_dev("127.0.0.1:0");
    cfg.rate_limit_rpm = 500;
    cfg.apple_bundle_id = Some("com.example.clubpoker".to_owned());
    cfg.apple_services_id = Some("com.example.clubpoker.signin".to_owned());
    cfg.apple_team_id = Some("TEAM9988".to_owned());
    cfg.apple_auth_key_id = Some("AUTHKEY77".to_owned());
    cfg.apple_auth_private_key_pem = Some(TEST_EC_P256_PEM_1.to_owned());
    cfg.apple_jwks_url = format!("{mock_apple_base}/auth/keys");
    cfg.apple_token_url = format!("{mock_apple_base}/auth/token");

    let Some((_pg_auth, handle)) = start_real_pg_gateway(cfg).await else {
        return;
    };
    let addr = handle.local_addr();
    let now = now_secs();
    let a_sub = unique_tag("apple-sub");

    // 1. Apple ID token (ES256 JWKS + SHA-256(raw_nonce)) + first-login full_name persistence.
    let raw_nonce = "apple-raw-nonce-123";
    let hashed_nonce = hex_encode(&sha256(raw_nonce.as_bytes()));
    let apple_id_tok = sign_es256_jwt(
        &serde_json::json!({ "alg": "ES256", "kid": "apple-ec-1" }),
        &serde_json::json!({
            "iss": "https://appleid.apple.com",
            "aud": "com.example.clubpoker",
            "sub": a_sub,
            "email": "private123@privaterelay.appleid.com",
            "email_verified": "true",
            "is_private_email": "true",
            "nonce": hashed_nonce,
            "iat": now.saturating_sub(10),
            "exp": now + 600,
        }),
        TEST_EC_P256_PEM_2,
    );

    let (st, a_auth_1) = send_json(
        addr,
        "POST",
        "/v1/auth/apple",
        None,
        Some(serde_json::json!({
            "id_token": apple_id_tok,
            "nonce": raw_nonce,
            "full_name": "Aarav Sharma",
        })),
    )
    .await;
    assert_eq!(st, 200, "apple id_token login failed: {a_auth_1}");
    assert_eq!(a_auth_1["provider"], "apple");
    assert_eq!(a_auth_1["is_new_user"], true);
    assert_eq!(a_auth_1["display_name"], "Aarav Sharma");
    let a_access_1 = a_auth_1["access_token"].as_str().unwrap().to_owned();

    // Subsequent login must NOT overwrite display_name even if full_name is sent again.
    let (st, a_auth_2) = send_json(
        addr,
        "POST",
        "/v1/auth/apple",
        None,
        Some(serde_json::json!({
            "id_token": apple_id_tok,
            "nonce": raw_nonce,
            "full_name": "Different Name",
        })),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(a_auth_2["is_new_user"], false);
    assert_eq!(a_auth_2["user_id"], a_auth_1["user_id"]);
    assert_eq!(a_auth_2["display_name"], "Aarav Sharma");

    // 2. Apple authorization_code exchange with ES256 client_secret JWT (Android Services ID flow).
    let apple_web_tok = sign_rs256_jwt(
        &serde_json::json!({ "alg": "RS256", "kid": "apple-rsa-1" }),
        &serde_json::json!({
            "iss": "https://appleid.apple.com",
            "aud": "com.example.clubpoker.signin",
            "sub": a_sub,
            "email": "private123@privaterelay.appleid.com",
            "email_verified": true,
            "exp": now + 600,
        }),
    );
    let apple_code = unique_tag("apple-code");
    apple_codes.lock().unwrap().insert(
        apple_code.clone(),
        MockAppleCodeGrant {
            expected_client_id: "com.example.clubpoker.signin".to_owned(),
            expected_verifier: "apple-pkce-ver".to_owned(),
            expected_redirect_uri: "https://api.clubpoker.local/v1/auth/apple/callback".to_owned(),
            id_token: apple_web_tok,
        },
    );
    let (st, a_code_resp) = send_json(
        addr,
        "POST",
        "/v1/auth/apple",
        None,
        Some(serde_json::json!({
            "authorization_code": apple_code,
            "code_verifier": "apple-pkce-ver",
            "redirect_uri": "https://api.clubpoker.local/v1/auth/apple/callback",
            "client_id": "com.example.clubpoker.signin",
        })),
    )
    .await;
    assert_eq!(st, 200, "apple code exchange failed: {a_code_resp}");
    assert_eq!(a_code_resp["user_id"], a_auth_1["user_id"]);
    let a_access_code = a_code_resp["access_token"].as_str().unwrap().to_owned();

    // 3. Apple callback relays: POST form_post & GET query both return 303 See Other.
    let (st, hdrs, _) = send_http_raw(
        addr,
        "POST",
        "/v1/auth/apple/callback",
        None,
        Some("application/x-www-form-urlencoded"),
        "code=ac_1&id_token=id_1&state=st_1&user=%7B%22name%22%3A%22Aarav%22%7D&junk=drop",
    )
    .await;
    assert_eq!(st, 303);
    assert_eq!(
        hdrs.get("location").map(String::as_str),
        Some("clubpoker://auth/apple?code=ac_1&id_token=id_1&state=st_1&user=%7B%22name%22%3A%22Aarav%22%7D")
    );

    let (st, hdrs, _) = send_http_raw(
        addr,
        "GET",
        "/v1/auth/apple/callback?code=ac_get&state=st_get",
        None,
        None,
        "",
    )
    .await;
    assert_eq!(st, 303);
    assert_eq!(
        hdrs.get("location").map(String::as_str),
        Some("clubpoker://auth/apple?code=ac_get&state=st_get")
    );

    // 4. Apple S2S revocation webhook (`events` as JSON-encoded string, `consent-revoked`).
    let events_json_str = serde_json::json!({
        "type": "consent-revoked",
        "sub": a_sub,
        "event_time": now,
    })
    .to_string();
    let rev_jws = sign_rs256_jwt(
        &serde_json::json!({ "alg": "RS256", "kid": "apple-rsa-1" }),
        &serde_json::json!({
            "iss": "https://appleid.apple.com",
            "aud": "com.example.clubpoker",
            "iat": now,
            "jti": unique_tag("apple-jti"),
            "events": events_json_str,
        }),
    );
    let (st, rev_resp) = send_json(
        addr,
        "POST",
        "/v1/auth/apple/revocation",
        None,
        Some(serde_json::json!({ "payload": rev_jws })),
    )
    .await;
    assert_eq!(st, 200, "apple revocation failed: {rev_resp}");
    assert_eq!(rev_resp["status"], "ok");
    assert_eq!(rev_resp["user_id"], a_auth_1["user_id"]);

    // Both previously issued Apple access tokens are immediately rejected on /v1/users/me!
    let (st, _) = send_json(addr, "GET", "/v1/users/me", Some(&a_access_1), None).await;
    assert_eq!(st, 401);
    let (st, _) = send_json(addr, "GET", "/v1/users/me", Some(&a_access_code), None).await;
    assert_eq!(st, 401);

    // Unknown subject revocation succeeds idempotently (200 OK, user_id: null).
    let unknown_events = serde_json::json!({
        "type": "account-delete",
        "sub": "nonexistent-apple-sub",
        "event_time": now,
    })
    .to_string();
    let unknown_rev_jws = sign_rs256_jwt(
        &serde_json::json!({ "alg": "RS256", "kid": "apple-rsa-1" }),
        &serde_json::json!({
            "iss": "https://appleid.apple.com",
            "aud": "com.example.clubpoker",
            "iat": now,
            "jti": unique_tag("apple-jti-unknown"),
            "events": unknown_events,
        }),
    );
    let (st, unk_resp) = send_json(
        addr,
        "POST",
        "/v1/auth/apple/revocation",
        None,
        Some(serde_json::json!({ "payload": unknown_rev_jws })),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(unk_resp["status"], "ok");
    assert!(unk_resp["user_id"].is_null());

    // Subsequent login with same a_sub re-binds as a fresh user (since consent-revoked unbound it).
    let (st, a_rebound) = send_json(
        addr,
        "POST",
        "/v1/auth/apple",
        None,
        Some(serde_json::json!({ "id_token": apple_id_tok, "nonce": raw_nonce })),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(a_rebound["is_new_user"], true);
    assert_ne!(a_rebound["user_id"], a_auth_1["user_id"]);

    handle.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn acceptance_facebook_oidc_jwks_graph_api_fail_closed_and_callback_e2e() {
    let fb_keys = Arc::new(Mutex::new(vec![serde_json::json!({
        "kty": "RSA",
        "alg": "RS256",
        "use": "sig",
        "kid": "fb-rsa-1",
        "n": TEST_RSA_N_B64_1,
        "e": TEST_RSA_E_B64,
    })]));
    let fb_codes = Arc::new(Mutex::new(HashMap::new()));
    let fb_tokens = Arc::new(Mutex::new(HashMap::new()));
    let fb_app_id = "fb-app-acceptance".to_owned();
    let fb_secret = "fb-secret-acceptance".to_owned();

    let mock_fb_base = spawn_mock_facebook(MockFacebookState {
        keys: Arc::clone(&fb_keys),
        app_id: fb_app_id.clone(),
        app_secret: fb_secret.clone(),
        codes: Arc::clone(&fb_codes),
        tokens: Arc::clone(&fb_tokens),
    })
    .await;

    let now = now_secs();
    let fb_sub = unique_tag("fb-sub");
    let fb_id_tok = sign_rs256_jwt(
        &serde_json::json!({ "alg": "RS256", "kid": "fb-rsa-1" }),
        &serde_json::json!({
            "iss": "https://www.facebook.com",
            "aud": fb_app_id,
            "sub": fb_sub,
            "name": "FbLimitedPlayer",
            "email": format!("{fb_sub}-limited@example.com"),
            "nonce": "fb-nonce-1",
            "iat": now.saturating_sub(10),
            "exp": now + 600,
        }),
    );

    // 1. Fail-closed check when facebook_app_secret is NOT configured (Limited Login id_token still works).
    let mut cfg_no_secret = ServerConfig::local_dev("127.0.0.1:0");
    cfg_no_secret.rate_limit_rpm = 500;
    cfg_no_secret.facebook_app_id = Some(fb_app_id.clone());
    cfg_no_secret.facebook_app_secret = None;
    cfg_no_secret.facebook_jwks_url = format!("{mock_fb_base}/jwks");
    cfg_no_secret.facebook_graph_url = mock_fb_base.clone();

    let Some((_pg, handle_no_sec)) = start_real_pg_gateway(cfg_no_secret).await else {
        return;
    };
    let addr_ns = handle_no_sec.local_addr();

    let (st, err_code) = send_json(
        addr_ns,
        "POST",
        "/v1/auth/facebook",
        None,
        Some(serde_json::json!({ "code": "any-code" })),
    )
    .await;
    assert_eq!(st, 501);
    assert_eq!(err_code["error"], "facebook_oauth_not_configured");

    let (st, err_tok) = send_json(
        addr_ns,
        "POST",
        "/v1/auth/facebook",
        None,
        Some(serde_json::json!({ "access_token": "any-token" })),
    )
    .await;
    assert_eq!(st, 501);
    assert_eq!(err_tok["error"], "facebook_oauth_not_configured");

    let (st, fb_limited) = send_json(
        addr_ns,
        "POST",
        "/v1/auth/facebook",
        None,
        Some(serde_json::json!({ "id_token": fb_id_tok, "nonce": "fb-nonce-1" })),
    )
    .await;
    assert_eq!(st, 200, "FB limited login failed: {fb_limited}");
    assert_eq!(fb_limited["provider"], "facebook");
    assert_eq!(fb_limited["display_name"], "FbLimitedPlayer");
    handle_no_sec.shutdown();

    // 2. Full Facebook config with app_secret: Graph API code exchange + direct access_token + callback relay.
    let mut cfg_full = ServerConfig::local_dev("127.0.0.1:0");
    cfg_full.rate_limit_rpm = 500;
    cfg_full.facebook_app_id = Some(fb_app_id.clone());
    cfg_full.facebook_app_secret = Some(fb_secret);
    cfg_full.facebook_jwks_url = format!("{mock_fb_base}/jwks");
    cfg_full.facebook_graph_url = mock_fb_base;

    let Some((_pg, handle_full)) = start_real_pg_gateway(cfg_full).await else {
        return;
    };
    let addr = handle_full.local_addr();

    let fb_user_tok = unique_tag("fb-graph-tok");
    let fb_code = unique_tag("fb-graph-code");
    fb_tokens.lock().unwrap().insert(
        fb_user_tok.clone(),
        MockFbTokenUser {
            user_id: fb_sub.clone(),
            name: "FbGraphPlayer".to_owned(),
            email: Some(format!("{fb_sub}-graph@example.com")),
            is_valid: true,
            expires_at: now + 3600,
        },
    );
    fb_codes.lock().unwrap().insert(
        fb_code.clone(),
        MockFbCodeGrant {
            expected_redirect_uri: "https://api.clubpoker.local/v1/auth/facebook/callback"
                .to_owned(),
            expected_verifier: "fb-pkce-ver".to_owned(),
            access_token: fb_user_tok.clone(),
        },
    );

    // Code + PKCE -> /oauth/access_token -> /debug_token -> /me with appsecret_proof.
    let (st, fb_code_res) = send_json(
        addr,
        "POST",
        "/v1/auth/facebook",
        None,
        Some(serde_json::json!({
            "code": fb_code,
            "code_verifier": "fb-pkce-ver",
            "redirect_uri": "https://api.clubpoker.local/v1/auth/facebook/callback",
        })),
    )
    .await;
    assert_eq!(st, 200, "FB code exchange failed: {fb_code_res}");
    assert_eq!(fb_code_res["user_id"], fb_limited["user_id"]);

    // Direct access_token -> /debug_token -> /me with appsecret_proof.
    let (st, fb_tok_res) = send_json(
        addr,
        "POST",
        "/v1/auth/facebook",
        None,
        Some(serde_json::json!({ "access_token": fb_user_tok })),
    )
    .await;
    assert_eq!(st, 200, "FB access_token verify failed: {fb_tok_res}");
    assert_eq!(fb_tok_res["user_id"], fb_limited["user_id"]);

    // Invalid/expired Graph token is rejected with 401.
    let expired_fb_tok = unique_tag("fb-expired-tok");
    fb_tokens.lock().unwrap().insert(
        expired_fb_tok.clone(),
        MockFbTokenUser {
            user_id: fb_sub,
            name: "Expired".to_owned(),
            email: None,
            is_valid: false,
            expires_at: now.saturating_sub(60),
        },
    );
    let (st, _) = send_json(
        addr,
        "POST",
        "/v1/auth/facebook",
        None,
        Some(serde_json::json!({ "access_token": expired_fb_tok })),
    )
    .await;
    assert_eq!(st, 401);

    // Callback relay -> 303 See Other clubpoker://auth/facebook?...
    let (st, hdrs, _) = send_http_raw(
        addr,
        "GET",
        "/v1/auth/facebook/callback?code=fb_c1&state=fb_s1&error_description=none&sneaky=drop",
        None,
        None,
        "",
    )
    .await;
    assert_eq!(st, 303);
    assert_eq!(
        hdrs.get("location").map(String::as_str),
        Some("clubpoker://auth/facebook?code=fb_c1&state=fb_s1&error_description=none")
    );

    handle_full.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn acceptance_refresh_rotation_reuse_logout_age_upgrade_and_dev_coexistence_e2e() {
    let g_keys = Arc::new(Mutex::new(vec![serde_json::json!({
        "kty": "RSA",
        "alg": "RS256",
        "use": "sig",
        "kid": "g-rsa-1",
        "n": TEST_RSA_N_B64_1,
        "e": TEST_RSA_E_B64,
    })]));
    let mock_g = spawn_mock_google_oidc(MockGoogleOidcState {
        keys: g_keys,
        jwks_hits: Arc::new(AtomicUsize::new(0)),
        codes: Arc::new(Mutex::new(HashMap::new())),
    })
    .await;

    let mut cfg = ServerConfig::local_dev("127.0.0.1:0");
    cfg.allow_dev_login = true;
    cfg.rate_limit_rpm = 500;
    cfg.google_client_id = Some("g-web-client".to_owned());
    cfg.google_jwks_url = format!("{mock_g}/jwks");

    let Some((_pg_auth, handle)) = start_real_pg_gateway(cfg).await else {
        return;
    };
    let addr = handle.local_addr();
    let now = now_secs();

    // 1. Coexistence: Dev login works alongside social login.
    let dev_name = unique_tag("Dev").chars().take(24).collect::<String>();
    let (st, dev_auth) = send_json(
        addr,
        "POST",
        "/v1/auth/dev",
        None,
        Some(serde_json::json!({ "display_name": dev_name })),
    )
    .await;
    assert_eq!(st, 200, "dev login failed: {dev_auth}");
    assert_eq!(dev_auth["provider"], "dev");
    assert_eq!(dev_auth["age_verified_18_plus"], true);
    let dev_access = dev_auth["access_token"].as_str().unwrap().to_owned();
    let (st, dev_me) = send_json(addr, "GET", "/v1/users/me", Some(&dev_access), None).await;
    assert_eq!(st, 200);
    assert_eq!(dev_me["user_id"], dev_auth["user_id"]);

    // 2. Create two independent sessions for the same Google user.
    let sub = unique_tag("lifecycle-sub");
    let g_jwt = sign_rs256_jwt(
        &serde_json::json!({ "alg": "RS256", "kid": "g-rsa-1" }),
        &serde_json::json!({
            "iss": "https://accounts.google.com",
            "aud": "g-web-client",
            "sub": sub,
            "name": "LifecycleUser",
            "exp": now + 600,
        }),
    );

    let (st, sess_a1) = send_json(
        addr,
        "POST",
        "/v1/auth/google",
        None,
        Some(serde_json::json!({ "id_token": g_jwt })),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(sess_a1["age_verified_18_plus"], false);
    let a_access_1 = sess_a1["access_token"].as_str().unwrap().to_owned();
    let a_refresh_1 = sess_a1["refresh_token"].as_str().unwrap().to_owned();
    let a_sid = sess_a1["session_id"].as_str().unwrap().to_owned();

    let (st, sess_b1) = send_json(
        addr,
        "POST",
        "/v1/auth/google",
        None,
        Some(serde_json::json!({ "id_token": g_jwt })),
    )
    .await;
    assert_eq!(st, 200);
    let b_access_1 = sess_b1["access_token"].as_str().unwrap().to_owned();
    let b_refresh_1 = sess_b1["refresh_token"].as_str().unwrap().to_owned();
    assert_ne!(sess_b1["session_id"], a_sid);

    // 3. Age confirmation + immediate refresh upgrades JWT scope so gameplay endpoints succeed.
    let table_req = serde_json::json!({
        "table_name": "Age Upgrade Acceptance",
        "max_seats": 6,
        "small_blind": 10,
        "big_blind": 20,
        "min_buyin": 200,
        "max_buyin": 2000,
        "action_clock_ms": 15000
    });
    let (st, err_pre) = send_json(
        addr,
        "POST",
        "/v1/tables/standalone",
        Some(&a_access_1),
        Some(table_req.clone()),
    )
    .await;
    assert_eq!(st, 403);
    assert_eq!(err_pre["error"], "age_verification_required");

    let (st, _) = send_json(
        addr,
        "POST",
        "/v1/auth/age/confirm",
        Some(&a_access_1),
        Some(serde_json::json!({ "confirmed_18_plus": true })),
    )
    .await;
    assert_eq!(st, 200);

    let (st, sess_a2) = send_json(
        addr,
        "POST",
        "/v1/auth/refresh",
        None,
        Some(serde_json::json!({ "refresh_token": a_refresh_1 })),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(sess_a2["age_verified_18_plus"], true);
    assert_eq!(sess_a2["session_id"], a_sid);
    let a_access_2 = sess_a2["access_token"].as_str().unwrap().to_owned();
    let a_refresh_2 = sess_a2["refresh_token"].as_str().unwrap().to_owned();
    assert_ne!(a_refresh_2, a_refresh_1);

    let (st, _) = send_json(
        addr,
        "POST",
        "/v1/tables/standalone",
        Some(&a_access_2),
        Some(table_req),
    )
    .await;
    assert_eq!(st, 201);

    // 4. Refresh token reuse detection revokes entire session A family (leaving session B active).
    let (st, reuse_err) = send_json(
        addr,
        "POST",
        "/v1/auth/refresh",
        None,
        Some(serde_json::json!({ "refresh_token": a_refresh_1 })),
    )
    .await;
    assert_eq!(st, 401);
    assert_eq!(reuse_err["error"], "refresh_token_reused");

    let (st, _) = send_json(addr, "GET", "/v1/users/me", Some(&a_access_2), None).await;
    assert_eq!(st, 401);
    let (st, _) = send_json(
        addr,
        "POST",
        "/v1/auth/refresh",
        None,
        Some(serde_json::json!({ "refresh_token": a_refresh_2 })),
    )
    .await;
    assert_eq!(st, 401);

    // Session B is unaffected by session A reuse revocation.
    let (st, _) = send_json(addr, "GET", "/v1/users/me", Some(&b_access_1), None).await;
    assert_eq!(st, 200);

    // 5. Single-session logout works even with expired/invalid Bearer when refresh_token is given.
    let (st, out_b) = send_json(
        addr,
        "POST",
        "/v1/auth/logout",
        Some("expired.bearer.jwt"),
        Some(serde_json::json!({ "refresh_token": b_refresh_1, "all_sessions": false })),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(out_b["logged_out"], true);
    assert_eq!(out_b["revoked_sessions"], 1);
    let (st, _) = send_json(addr, "GET", "/v1/users/me", Some(&b_access_1), None).await;
    assert_eq!(st, 401);

    // 6. all_sessions=true requires valid Bearer (rejects missing/expired) and revokes all user sessions.
    let (st, _) = send_json(
        addr,
        "POST",
        "/v1/auth/logout",
        None,
        Some(serde_json::json!({ "all_sessions": true })),
    )
    .await;
    assert_eq!(st, 401);

    let (st, sess_c1) = send_json(
        addr,
        "POST",
        "/v1/auth/google",
        None,
        Some(serde_json::json!({ "id_token": g_jwt })),
    )
    .await;
    assert_eq!(st, 200);
    let (st, sess_d1) = send_json(
        addr,
        "POST",
        "/v1/auth/google",
        None,
        Some(serde_json::json!({ "id_token": g_jwt })),
    )
    .await;
    assert_eq!(st, 200);

    let c_access = sess_c1["access_token"].as_str().unwrap().to_owned();
    let d_access = sess_d1["access_token"].as_str().unwrap().to_owned();

    let (st, out_all) = send_json(
        addr,
        "POST",
        "/v1/auth/logout",
        Some(&c_access),
        Some(serde_json::json!({ "all_sessions": true })),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(out_all["logged_out"], true);
    assert!(out_all["revoked_sessions"].as_u64().unwrap() >= 2);

    // Both C and D access JWTs are immediately invalidated on /v1/users/me.
    let (st, _) = send_json(addr, "GET", "/v1/users/me", Some(&c_access), None).await;
    assert_eq!(st, 401);
    let (st, _) = send_json(addr, "GET", "/v1/users/me", Some(&d_access), None).await;
    assert_eq!(st, 401);

    // Dev login user remains completely unaffected!
    let (st, _) = send_json(addr, "GET", "/v1/users/me", Some(&dev_access), None).await;
    assert_eq!(st, 200);

    handle.shutdown();
}
