//! E2E integration tests for production billing hardening, Google Play / Apple IAP
//! receipt verification via local mock Axum HTTP servers, signed Apple/Google refund
//! webhooks, `/v1/billing/redeem` rate limiting, `/v1/billing/promo-codes` admin guard,
//! and safe production defaults.

use std::collections::HashMap;
use std::io::{BufReader, Read, Write};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use poker_auth::{
    base64url_decode, base64url_encode, AuthPort, AuthServiceConfig, InMemoryAuthService,
    JwtConfig, MockOidcVerifier, MockSmsProvider, Timestamp,
};
use poker_billing::{BillingPort, InMemoryBillingService, ReceiptVerifier, TickOutcome};
use poker_clubs::{ClubLimitsConfig, ClubPort, InMemoryClubService};
use poker_core::TableId;
use poker_history::InMemoryHistoryStore;
use poker_infra::{ProductionReceiptVerifier, ReceiptVerifierConfig};
use poker_ledger::InMemoryClubLedger;
use poker_pg::{connect_and_migrate, PgAuthRepo, PgBillingRepo, PgPoolConfig};
use poker_server::{
    base64_encode, block_on, PokerServer, ProductionExtras, ServerConfig, ServerServices, TlsMode,
};
use poker_wal::{InMemoryWalStore, WalStore};
use rustls::crypto::ring::sign::any_supported_type;
use rustls::sign::SigningKey;
use rustls::SignatureScheme;
use tokio::net::TcpListener;

const TEST_RSA_PKCS8_PEM: &str = "\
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

const TEST_RSA_N_B64: &str = "vtdOEgxcB8gFnjnUyHwvCEKnXXlruLlPyg7n_VdGOF5au0JTsX1zvuxisOqRSWYos_GtzKVsd2Pjq0WFCdV7f8uARIAMLKOMVPMmXHXB7ZiHZ2O1wkhzB7_r5oFII657SyzM8r5k4omPAw4dVZUyq3pdFjcjy0bx0DqwyQLezig27VJysiqmAQGkTCFqPu2JTEFcXjTnFBHFtTSo2JegKgDaxy0El0Yx8qULv8E75fqpuMawDepc5uVyB2jTyS_iZk8leL4dmJKwvDnCrogTDBLW1HCjkdIsLPEd-3SU9umCOq3r1hqsNP_SQG_e0ubPcNoRQffQKNEN7eBhdvQPTw";
const TEST_RSA_E_B64: &str = "AQAB";

const TEST_APPLE_ROOT_KEY_PEM: &str = "\
-----BEGIN PRIVATE KEY-----\n\
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgxCmM8ocXrmCbWKF4\n\
4tvBZZgoAloU2i4hbBEMwoDgLyqhRANCAAQjQksYUKq8TkQrRBaliePE9RceX6cG\n\
62xEa3Ul84pFyU8pqQ18btR985iFgPxizPGZDSDEyJu0IIzuimKHmGoH\n\
-----END PRIVATE KEY-----\n";

const TEST_APPLE_INTER_KEY_PEM: &str = "\
-----BEGIN PRIVATE KEY-----\n\
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgwRguJJnsOzFNfUOy\n\
v6irVEwsURGQeOBMl1lnMPGwXIihRANCAAQo3J6Zc1w5fvF7jwYrh0tIpsUweEMk\n\
XbjoGYW51/w3UPPhuT5bW8k1DvVf37v+ixq0DagGttQcUL9GWS+tkt3L\n\
-----END PRIVATE KEY-----\n";

const TEST_APPLE_LEAF_KEY_PEM: &str = "\
-----BEGIN PRIVATE KEY-----\n\
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgc43fzj4NvAuAMpyD\n\
CCErkIC2R4e4Gpg4mp2X3IqWdVmhRANCAASP4cckxNoya6pnZ5aEinA+VG3IIfRJ\n\
GFOuChzcFu8W6w6JSWeLr1ZFgkztQWOwc0KxqYOkiyq1av3XqbEv/xyE\n\
-----END PRIVATE KEY-----\n";

const TEST_APPLE_API_KEY_PEM: &str = "\
-----BEGIN PRIVATE KEY-----\n\
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg4F0EV+yQMJg5vXVI\n\
gqqfQ5mfWS6PsxWG7xVJMFnFo7ahRANCAASuWsxYzAUkpk8oagLA/L4R35yxKr7z\n\
gSVdlvUdR/D2cu32a0QOIADyfnji0qupVDBcfgiQT/byk0VYEaScW8AW\n\
-----END PRIVATE KEY-----\n";

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn send_http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    json_body: Option<&str>,
    extra_headers: &[(&str, &str)],
) -> (u16, serde_json::Value) {
    let mut stream = std::net::TcpStream::connect(addr).expect("connect to local server");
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
    let resp_body = &raw[split + 4..];
    let val = serde_json::from_slice(resp_body).unwrap_or_else(|_| {
        serde_json::Value::String(String::from_utf8_lossy(resp_body).to_string())
    });
    (status, val)
}

// ---------------------------------------------------------------------------
// Offline X.509 DER & JWS / JWT signing helpers using rustls + rustls_pemfile
// ---------------------------------------------------------------------------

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

fn sign_ecdsa_asn1(key: &Arc<dyn SigningKey>, msg: &[u8]) -> Vec<u8> {
    key.choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
        .expect("P-256 scheme")
        .sign(msg)
        .expect("sign P-256")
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

fn sign_rsa_jwt(header: &serde_json::Value, claims: &serde_json::Value) -> String {
    let key = load_signing_key(TEST_RSA_PKCS8_PEM);
    let h_b64 = base64url_encode(header.to_string().as_bytes());
    let p_b64 = base64url_encode(claims.to_string().as_bytes());
    let input = format!("{h_b64}.{p_b64}");
    let sig = key
        .choose_scheme(&[SignatureScheme::RSA_PKCS1_SHA256])
        .expect("RS256 scheme")
        .sign(input.as_bytes())
        .expect("RS256 sign");
    let s_b64 = base64url_encode(&sig);
    format!("{input}.{s_b64}")
}

fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = value.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xff) as u8);
    }
    out.extend_from_slice(value);
    out
}

fn der_seq(items: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for item in items {
        body.extend_from_slice(item);
    }
    der_tlv(0x30, &body)
}

fn der_set(items: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for item in items {
        body.extend_from_slice(item);
    }
    der_tlv(0x31, &body)
}

fn der_oid(bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x06, bytes)
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(1 + bytes.len());
    v.push(0x00);
    v.extend_from_slice(bytes);
    der_tlv(0x03, &v)
}

fn der_name(cn: &str) -> Vec<u8> {
    let attr = der_seq(&[der_oid(&[0x55, 0x04, 0x03]), der_tlv(0x0c, cn.as_bytes())]);
    der_seq(&[der_set(&[attr])])
}

fn build_ecdsa_p256_cert(
    subject_cn: &str,
    issuer_cn: &str,
    subject_pubkey: &[u8],
    issuer_key: &Arc<dyn SigningKey>,
    is_ca: bool,
) -> Vec<u8> {
    let sig_alg = der_seq(&[der_oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02])]);
    let spki_alg = der_seq(&[
        der_oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]),
        der_oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]),
    ]);
    let spki = der_seq(&[spki_alg, der_bit_string(subject_pubkey)]);

    let version = der_tlv(0xa0, &der_tlv(0x02, &[0x02]));
    let serial = der_tlv(0x02, &[0x01]);
    let validity = der_seq(&[
        der_tlv(0x17, b"200101000000Z"),
        der_tlv(0x17, b"350101000000Z"),
    ]);

    let bc_val = if is_ca {
        der_seq(&[der_tlv(0x01, &[0xff])])
    } else {
        der_seq(&[])
    };
    let bc_ext = der_seq(&[
        der_oid(&[0x55, 0x1d, 0x13]),
        der_tlv(0x01, &[0xff]),
        der_tlv(0x04, &bc_val),
    ]);
    let exts = if is_ca {
        der_tlv(0xa3, &der_seq(&[bc_ext]))
    } else {
        // Apple App Store leaf marker OID: 1.2.840.113635.100.6.11.1
        let apple_leaf_ext = der_seq(&[
            der_oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x63, 0x64, 0x06, 0x0b, 0x01]),
            der_tlv(0x04, &[0x05, 0x00]),
        ]);
        der_tlv(0xa3, &der_seq(&[bc_ext, apple_leaf_ext]))
    };

    let tbs = der_seq(&[
        version,
        serial,
        sig_alg.clone(),
        der_name(issuer_cn),
        validity,
        der_name(subject_cn),
        spki,
        exts,
    ]);
    let sig = sign_ecdsa_asn1(issuer_key, &tbs);
    der_seq(&[tbs, sig_alg, der_bit_string(&sig)])
}

struct TestAppleChain {
    root_pem: String,
    x5c: Vec<Vec<u8>>,
    leaf_key: Arc<dyn SigningKey>,
}

impl TestAppleChain {
    fn new() -> Self {
        let root_key = load_signing_key(TEST_APPLE_ROOT_KEY_PEM);
        let inter_key = load_signing_key(TEST_APPLE_INTER_KEY_PEM);
        let leaf_key = load_signing_key(TEST_APPLE_LEAF_KEY_PEM);

        let root_der = build_ecdsa_p256_cert(
            "E2E Apple Root CA",
            "E2E Apple Root CA",
            &p256_uncompressed_pubkey(&root_key),
            &root_key,
            true,
        );
        let inter_der = build_ecdsa_p256_cert(
            "E2E Apple WWDR",
            "E2E Apple Root CA",
            &p256_uncompressed_pubkey(&inter_key),
            &root_key,
            true,
        );
        let leaf_der = build_ecdsa_p256_cert(
            "E2E StoreKit Leaf",
            "E2E Apple WWDR",
            &p256_uncompressed_pubkey(&leaf_key),
            &inter_key,
            false,
        );
        let root_b64 = base64_encode(&root_der);
        let root_pem =
            format!("-----BEGIN CERTIFICATE-----\n{root_b64}\n-----END CERTIFICATE-----\n");

        Self {
            root_pem,
            x5c: vec![leaf_der, inter_der],
            leaf_key,
        }
    }

    fn sign_jws(&self, payload: &serde_json::Value) -> String {
        let x5c: Vec<String> = self.x5c.iter().map(|d| base64_encode(d)).collect();
        let header = serde_json::json!({
            "alg": "ES256",
            "x5c": x5c,
        });
        let h_b64 = base64url_encode(header.to_string().as_bytes());
        let p_b64 = base64url_encode(payload.to_string().as_bytes());
        let input = format!("{h_b64}.{p_b64}");
        let der_sig = sign_ecdsa_asn1(&self.leaf_key, input.as_bytes());
        let fixed_sig = der_ecdsa_to_fixed_rs(&der_sig);
        let s_b64 = base64url_encode(&fixed_sig);
        format!("{input}.{s_b64}")
    }
}

// ---------------------------------------------------------------------------
// Local Axum Mock Storefront HTTP Servers
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct MockGoogleState {
    token_hits: Arc<AtomicUsize>,
    products: Arc<Mutex<HashMap<String, serde_json::Value>>>,
}

async fn mock_google_oauth_token(
    State(st): State<MockGoogleState>,
    body: String,
) -> (StatusCode, Json<serde_json::Value>) {
    st.token_hits.fetch_add(1, Ordering::Relaxed);
    let assertion = body
        .split('&')
        .find_map(|kv| kv.strip_prefix("assertion="))
        .unwrap_or_default();
    let parts: Vec<&str> = assertion.split('.').collect();
    if parts.len() != 3 {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "invalid_assertion" })),
        );
    }
    let claims: serde_json::Value =
        serde_json::from_slice(&base64url_decode(parts[1]).unwrap()).unwrap();
    assert_eq!(
        claims["iss"].as_str(),
        Some("sa@clubpoker-e2e.iam.gserviceaccount.com")
    );
    assert_eq!(
        claims["scope"].as_str(),
        Some("https://www.googleapis.com/auth/androidpublisher")
    );
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "access_token": "gp-e2e-access-token",
            "expires_in": 3600,
        })),
    )
}

async fn mock_google_purchases_get(
    State(st): State<MockGoogleState>,
    headers: HeaderMap,
    Path((pkg, _sku, token)): Path<(String, String, String)>,
) -> (StatusCode, Json<serde_json::Value>) {
    if pkg != "com.example.clubpoker" {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "wrong package" })),
        );
    }
    if headers.get("authorization").and_then(|v| v.to_str().ok())
        != Some("Bearer gp-e2e-access-token")
    {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "missing bearer" })),
        );
    }
    if let Some(json) = st.products.lock().unwrap().get(&token).cloned() {
        (StatusCode::OK, Json(json))
    } else {
        (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "not found" })),
        )
    }
}

async fn mock_google_jwks() -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "keys": [{
            "kty": "RSA",
            "alg": "RS256",
            "use": "sig",
            "kid": "pubsub-e2e-1",
            "n": TEST_RSA_N_B64,
            "e": TEST_RSA_E_B64,
        }]
    }))
}

async fn spawn_mock_google_server(state: MockGoogleState) -> String {
    let app = Router::new()
        .route("/oauth/token", post(mock_google_oauth_token))
        .route(
            "/androidpublisher/v3/applications/{pkg}/purchases/products/{sku}/tokens/{token}",
            get(mock_google_purchases_get),
        )
        .route(
            "/androidpublisher/v3/applications/{pkg}/purchases/subscriptions/{sku}/tokens/{token}",
            get(mock_google_purchases_get),
        )
        .route("/jwks", get(mock_google_jwks))
        .with_state(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

#[derive(Clone)]
struct MockAppleState {
    txs: Arc<Mutex<HashMap<String, String>>>,
}

async fn mock_apple_tx_lookup(
    State(st): State<MockAppleState>,
    headers: HeaderMap,
    Path(tx_id): Path<String>,
) -> (StatusCode, Json<serde_json::Value>) {
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    let Some(jwt) = auth.strip_prefix("Bearer ") else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "missing bearer" })),
        );
    };
    let parts: Vec<&str> = jwt.split('.').collect();
    if parts.len() != 3 {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "bad jwt" })),
        );
    }
    let header: serde_json::Value =
        serde_json::from_slice(&base64url_decode(parts[0]).unwrap()).unwrap();
    let claims: serde_json::Value =
        serde_json::from_slice(&base64url_decode(parts[1]).unwrap()).unwrap();
    assert_eq!(header["alg"].as_str(), Some("ES256"));
    assert_eq!(header["kid"].as_str(), Some("APPLEKEY1"));
    assert_eq!(claims["aud"].as_str(), Some("appstoreconnect-v1"));
    assert_eq!(claims["bid"].as_str(), Some("com.example.clubpoker"));

    if let Some(jws) = st.txs.lock().unwrap().get(&tx_id).cloned() {
        (
            StatusCode::OK,
            Json(serde_json::json!({ "signedTransactionInfo": jws })),
        )
    } else {
        (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "not found" })),
        )
    }
}

async fn spawn_mock_apple_server(state: MockAppleState) -> String {
    let app = Router::new()
        .route("/inApps/v1/transactions/{tx_id}", get(mock_apple_tx_lookup))
        .with_state(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

fn create_verified_user(
    auth: &InMemoryAuthService<MockSmsProvider, MockOidcVerifier>,
    sms: &MockSmsProvider,
    phone: &str,
) -> (u64, String) {
    let _ = block_on(auth.request_phone_otp(phone, "127.0.0.1")).unwrap();
    let code = sms.last_otp_for(phone).unwrap();
    let sess = auth.verify_phone_otp(phone, &code, None).unwrap();
    auth.confirm_age_18_plus(sess.account.user_id).unwrap();
    let refreshed = auth.refresh_session(&sess.tokens.refresh_token).unwrap();
    (sess.account.user_id.0, refreshed.access_token)
}

fn make_google_rtdn_body(payload: serde_json::Value, msg_id: &str) -> String {
    let data = base64_encode(payload.to_string().as_bytes());
    serde_json::json!({
        "message": {
            "data": data,
            "messageId": msg_id,
        }
    })
    .to_string()
}

fn make_google_oidc_header(audience: &str) -> String {
    let jwt = sign_rsa_jwt(
        &serde_json::json!({
            "alg": "RS256",
            "kid": "pubsub-e2e-1",
            "typ": "JWT",
        }),
        &serde_json::json!({
            "iss": "https://accounts.google.com",
            "aud": audience,
            "email": "pubsub-push@clubpoker-e2e.iam.gserviceaccount.com",
            "email_verified": true,
            "exp": now_secs() + 600,
        }),
    );
    format!("Bearer {jwt}")
}

fn run_google_e2e_against_server(
    addr: SocketAddr,
    handle: &poker_server::ServerHandle,
    tok1: &str,
    tok2: &str,
    token_hits: &AtomicUsize,
) {
    let audience = "https://api.example.com/v1/webhooks/google";
    let auth_header = make_google_oidc_header(audience);

    // 1. Submit valid Google Play receipt using purchaseToken as external_tx_id (client pattern).
    let (st, r1) = send_http(
        addr,
        "POST",
        "/v1/billing/receipts",
        Some(tok1),
        Some(
            &serde_json::json!({
                "provider": "google_play",
                "external_tx_id": "tok-gp-1",
                "product_sku": "pack_starter_10",
                "payload_token": "tok-gp-1",
            })
            .to_string(),
        ),
        &[],
    );
    assert_eq!(st, 200, "r1={r1}");
    assert_eq!(r1["credited_centi_credits"], 1000);
    assert_eq!(r1["new_balance_centi_credits"], 1000);
    assert_eq!(r1["already_processed"], false);
    assert_eq!(token_hits.load(Ordering::Relaxed), 1);

    // 2. Re-submitting same purchaseToken with canonical orderId by same owner -> idempotent replay.
    let (st, r1_rep) = send_http(
        addr,
        "POST",
        "/v1/billing/receipts",
        Some(tok1),
        Some(
            &serde_json::json!({
                "provider": "google_play",
                "external_tx_id": "GPA.E2E-1001",
                "product_sku": "pack_starter_10",
                "payload_token": "tok-gp-1",
            })
            .to_string(),
        ),
        &[],
    );
    assert_eq!(st, 200, "r1_rep={r1_rep}");
    assert_eq!(r1_rep["already_processed"], true);
    assert_eq!(r1_rep["credited_centi_credits"], 0);

    // 3. Different owner replaying same purchaseToken -> 409 receipt_conflict.
    let (st, r1_conf) = send_http(
        addr,
        "POST",
        "/v1/billing/receipts",
        Some(tok2),
        Some(
            &serde_json::json!({
                "provider": "google_play",
                "external_tx_id": "tok-gp-1",
                "product_sku": "pack_starter_10",
                "payload_token": "tok-gp-1",
            })
            .to_string(),
        ),
        &[],
    );
    assert_eq!(st, 409, "r1_conf={r1_conf}");
    assert_eq!(r1_conf["error"], "receipt_conflict");

    // 4. Canceled purchaseState == 1 is rejected with 400.
    let (st, r_canceled) = send_http(
        addr,
        "POST",
        "/v1/billing/receipts",
        Some(tok1),
        Some(
            &serde_json::json!({
                "provider": "google_play",
                "external_tx_id": "tok-gp-canceled",
                "product_sku": "pack_starter_10",
                "payload_token": "tok-gp-canceled",
            })
            .to_string(),
        ),
        &[],
    );
    assert_eq!(st, 400, "r_canceled={r_canceled}");
    assert_eq!(r_canceled["error"], "invalid_receipt");

    // 5. Wallet starts non-delinquent; launch table and consume 1 tick (1000 -> 975).
    let (st, w_before) = send_http(addr, "GET", "/v1/billing/wallet", Some(tok1), None, &[]);
    assert_eq!(st, 200);
    assert_eq!(w_before["balance_centi_credits"], 1000);
    assert_eq!(w_before["delinquent"], false);

    let launch_body = serde_json::json!({
        "table_name": "Google Refund Test Table",
        "max_seats": 6,
        "small_blind": 10,
        "big_blind": 20,
        "min_buyin": 200,
        "max_buyin": 2000,
        "action_clock_ms": 15000
    })
    .to_string();
    let (st, launched) = send_http(
        addr,
        "POST",
        "/v1/tables/standalone",
        Some(tok1),
        Some(&launch_body),
        &[],
    );
    assert_eq!(st, 201, "launched={launched}");
    let tid = TableId(launched["table_id"].as_u64().unwrap());
    let tick = handle.trigger_billing_tick(tid, 0, now_secs()).unwrap();
    assert!(matches!(
        tick,
        TickOutcome::Charged {
            remaining_balance: 975,
            ..
        }
    ));

    // 6. Unsigned / wrong-aud / wrong-package Google RTDN webhooks are rejected.
    let rev_body = make_google_rtdn_body(
        serde_json::json!({
            "packageName": "com.example.clubpoker",
            "oneTimeProductNotification": {
                "notificationType": 12,
                "purchaseToken": "tok-gp-1",
                "sku": "pack_starter_10",
            }
        }),
        "msg-rev-1",
    );
    let (st, unauth) = send_http(
        addr,
        "POST",
        "/v1/webhooks/google",
        None,
        Some(&rev_body),
        &[],
    );
    assert_eq!(st, 401, "unauth={unauth}");
    assert_eq!(unauth["error"], "invalid_webhook_signature");

    let wrong_aud_header = make_google_oidc_header("https://wrong.example.com/hook");
    let (st, bad_aud) = send_http(
        addr,
        "POST",
        "/v1/webhooks/google",
        None,
        Some(&rev_body),
        &[("Authorization", &wrong_aud_header)],
    );
    assert_eq!(st, 401, "bad_aud={bad_aud}");
    assert_eq!(bad_aud["error"], "invalid_webhook_signature");

    let wrong_pkg_body = make_google_rtdn_body(
        serde_json::json!({
            "packageName": "com.evil.other",
            "testNotification": { "version": "1.0" }
        }),
        "msg-wrong-pkg",
    );
    let (st, bad_pkg) = send_http(
        addr,
        "POST",
        "/v1/webhooks/google",
        None,
        Some(&wrong_pkg_body),
        &[("Authorization", &auth_header)],
    );
    assert_eq!(st, 400, "bad_pkg={bad_pkg}");

    // 7. Signed Google RTDN notificationType=12 (REVOKED) revokes receipt, zeros wallet, sets delinquent=true.
    let (st, rev_res) = send_http(
        addr,
        "POST",
        "/v1/webhooks/google",
        None,
        Some(&rev_body),
        &[("Authorization", &auth_header)],
    );
    assert_eq!(st, 200, "rev_res={rev_res}");
    assert_eq!(rev_res["status"], "revoked");
    assert_eq!(rev_res["revoked"], true);
    assert_eq!(rev_res["already_processed"], false);
    assert_eq!(rev_res["new_balance"], 0);
    assert_eq!(rev_res["delinquent"], true);

    // Replaying the same signed webhook is idempotent.
    let (st, rev_rep) = send_http(
        addr,
        "POST",
        "/v1/webhooks/google",
        None,
        Some(&rev_body),
        &[("Authorization", &auth_header)],
    );
    assert_eq!(st, 200, "rev_rep={rev_rep}");
    assert_eq!(rev_rep["status"], "already_processed");
    assert_eq!(rev_rep["already_processed"], true);
    assert_eq!(rev_rep["new_balance"], 0);
    assert_eq!(rev_rep["delinquent"], true);

    // 8. Wallet reflects delinquent=true; history?kind=refund_reversal returns -1000 entry.
    let (st, w_after) = send_http(addr, "GET", "/v1/billing/wallet", Some(tok1), None, &[]);
    assert_eq!(st, 200);
    assert_eq!(w_after["balance_centi_credits"], 0);
    assert_eq!(w_after["delinquent"], true);

    let (st, hist) = send_http(
        addr,
        "GET",
        "/v1/billing/history?kind=refund_reversal",
        Some(tok1),
        None,
        &[],
    );
    assert_eq!(st, 200, "hist={hist}");
    let entries = hist["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["kind"], "refund_reversal");
    assert_eq!(entries[0]["delta_centi_credits"], -1000);
    assert_eq!(entries[0]["balance_after_centi_credits"], 0);

    // 9. Even after redeeming HOMEGAME10 (+1000), delinquent=true still blocks launching a new table.
    let (st_cfg, cfg_body) = send_http(
        addr,
        "PUT",
        "/v1/admin/config",
        Some(tok1),
        Some(r#"{"billing":{"promo_redemption_enabled":{"ios":true,"android":true}}}"#),
        &[("X-Admin-Secret", "billing-test-admin")],
    );
    assert_eq!(st_cfg, 200, "cfg={cfg_body}");
    let (st, red) = send_http(
        addr,
        "POST",
        "/v1/billing/redeem",
        Some(tok1),
        Some(r#"{"code":"HOMEGAME10"}"#),
        &[],
    );
    assert_eq!(st, 200, "red={red}");
    let (st, blocked) = send_http(
        addr,
        "POST",
        "/v1/tables/standalone",
        Some(tok1),
        Some(&launch_body),
        &[],
    );
    assert_eq!(st, 402, "blocked={blocked}");

    // 10. Also verify voidedPurchaseNotification & notificationType=2 (CANCELED) on tok2.
    let (st, r2) = send_http(
        addr,
        "POST",
        "/v1/billing/receipts",
        Some(tok2),
        Some(
            &serde_json::json!({
                "provider": "google_play",
                "external_tx_id": "tok-gp-2",
                "product_sku": "pack_regular_45",
                "payload_token": "tok-gp-2",
            })
            .to_string(),
        ),
        &[],
    );
    assert_eq!(st, 200, "r2={r2}");
    assert_eq!(r2["new_balance_centi_credits"], 4500);

    let voided_body = make_google_rtdn_body(
        serde_json::json!({
            "packageName": "com.example.clubpoker",
            "voidedPurchaseNotification": {
                "purchaseToken": "tok-gp-2",
                "orderId": "GPA.E2E-2002",
            }
        }),
        "msg-voided-2",
    );
    let (st, void_res) = send_http(
        addr,
        "POST",
        "/v1/webhooks/google",
        None,
        Some(&voided_body),
        &[("Authorization", &auth_header)],
    );
    assert_eq!(st, 200, "void_res={void_res}");
    assert_eq!(void_res["status"], "revoked");
    assert_eq!(void_res["new_balance"], 0);
    assert_eq!(void_res["delinquent"], false);

    // notificationType=2 (CANCELED) on an unknown token returns status="ignored" cleanly.
    let canceled_unknown_body = make_google_rtdn_body(
        serde_json::json!({
            "packageName": "com.example.clubpoker",
            "oneTimeProductNotification": {
                "notificationType": 2,
                "purchaseToken": "tok-gp-unknown",
                "sku": "pack_starter_10",
            }
        }),
        "msg-canceled-unknown",
    );
    let (st, ign) = send_http(
        addr,
        "POST",
        "/v1/webhooks/google",
        None,
        Some(&canceled_unknown_body),
        &[("Authorization", &auth_header)],
    );
    assert_eq!(st, 200, "ign={ign}");
    assert_eq!(ign["status"], "ignored");
}

#[test]
fn e2e_google_play_receipt_verification_and_signed_rtdn_revocation_webhooks() {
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

    let token_hits = Arc::new(AtomicUsize::new(0));
    let products = Arc::new(Mutex::new(HashMap::new()));
    {
        let mut m = products.lock().unwrap();
        m.insert(
            "tok-gp-1".to_owned(),
            serde_json::json!({
                "purchaseState": 0,
                "productId": "pack_starter_10",
                "orderId": "GPA.E2E-1001",
            }),
        );
        m.insert(
            "tok-gp-2".to_owned(),
            serde_json::json!({
                "purchaseState": 0,
                "productId": "pack_regular_45",
                "orderId": "GPA.E2E-2002",
            }),
        );
        m.insert(
            "tok-gp-canceled".to_owned(),
            serde_json::json!({
                "purchaseState": 1,
                "productId": "pack_starter_10",
                "orderId": "GPA.E2E-CANCELED",
            }),
        );
    }

    let google_base_url = block_on(spawn_mock_google_server(MockGoogleState {
        token_hits: Arc::clone(&token_hits),
        products,
    }));

    let verifier_cfg = ReceiptVerifierConfig {
        google_package_name: Some("com.example.clubpoker".to_owned()),
        google_service_account_email: Some("sa@clubpoker-e2e.iam.gserviceaccount.com".to_owned()),
        google_service_account_private_key_pem: Some(TEST_RSA_PKCS8_PEM.to_owned()),
        google_oauth_token_url: format!("{google_base_url}/oauth/token"),
        google_verify_url: Some(google_base_url.clone()),
        google_pubsub_jwks_url: format!("{google_base_url}/jwks"),
        google_pubsub_audience: Some("https://api.example.com/v1/webhooks/google".to_owned()),
        google_pubsub_service_account_email: Some(
            "pubsub-push@clubpoker-e2e.iam.gserviceaccount.com".to_owned(),
        ),
        ..ReceiptVerifierConfig::default()
    };
    let verifier = Arc::new(ProductionReceiptVerifier::new(verifier_cfg));
    let billing = Arc::new(InMemoryBillingService::with_verifier(
        Arc::clone(&verifier) as Arc<dyn ReceiptVerifier>
    ));

    let (_, tok1) = create_verified_user(&auth, &sms, "+14155551101");
    let (_, tok2) = create_verified_user(&auth, &sms, "+14155551102");

    let services = ServerServices::from_concrete(
        Arc::clone(&auth) as Arc<dyn AuthPort>,
        clubs as Arc<dyn ClubPort>,
        Arc::new(InMemoryClubLedger::default()),
        billing as Arc<dyn BillingPort>,
        Arc::new(InMemoryWalStore::new()) as Arc<dyn WalStore>,
        Arc::new(InMemoryHistoryStore::default()),
    );

    let mut cfg = ServerConfig::local_dev("127.0.0.1:0");
    cfg.rate_limit_rpm = 500;
    cfg.allow_dev_login = true;
    cfg.promo_admin_secret = Some("billing-test-admin".to_owned());
    let extras = ProductionExtras {
        receipt_verifier: Some(verifier),
        ..ProductionExtras::default()
    };

    let handle = PokerServer::start_production(cfg, services, extras).unwrap();
    run_google_e2e_against_server(handle.local_addr(), &handle, &tok1, &tok2, &token_hits);
    handle.shutdown();
}

#[test]
fn e2e_google_play_and_apple_webhooks_against_postgres_when_available() {
    let Ok(database_url) = std::env::var("DATABASE_URL") else {
        return;
    };
    let pool = block_on(connect_and_migrate(&PgPoolConfig::new(database_url)))
        .expect("connect_and_migrate");

    let token_hits = Arc::new(AtomicUsize::new(0));
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let tok_pg = format!("tok-gp-pg-{nanos}");
    let order_pg = format!("GPA.PG-{nanos}");
    let products = Arc::new(Mutex::new(HashMap::new()));
    products.lock().unwrap().insert(
        tok_pg.clone(),
        serde_json::json!({
            "purchaseState": 0,
            "productId": "pack_starter_10",
            "orderId": order_pg,
        }),
    );

    let google_base_url = block_on(spawn_mock_google_server(MockGoogleState {
        token_hits: Arc::clone(&token_hits),
        products,
    }));

    let verifier = Arc::new(ProductionReceiptVerifier::new(ReceiptVerifierConfig {
        google_package_name: Some("com.example.clubpoker".to_owned()),
        google_service_account_email: Some("sa@clubpoker-e2e.iam.gserviceaccount.com".to_owned()),
        google_service_account_private_key_pem: Some(TEST_RSA_PKCS8_PEM.to_owned()),
        google_oauth_token_url: format!("{google_base_url}/oauth/token"),
        google_verify_url: Some(google_base_url.clone()),
        google_pubsub_jwks_url: format!("{google_base_url}/jwks"),
        google_pubsub_audience: Some("https://api.example.com/v1/webhooks/google".to_owned()),
        google_pubsub_service_account_email: Some(
            "pubsub-push@clubpoker-e2e.iam.gserviceaccount.com".to_owned(),
        ),
        ..ReceiptVerifierConfig::default()
    }));
    let billing = Arc::new(PgBillingRepo::new(
        pool.clone(),
        Arc::clone(&verifier) as Arc<dyn ReceiptVerifier>,
    ));

    let mut cfg = ServerConfig::local_dev("127.0.0.1:0");
    cfg.rate_limit_rpm = 500;
    cfg.allow_dev_login = true;
    cfg.promo_admin_secret = Some("billing-test-admin".to_owned());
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
    let (uid, _) = block_on(pg_auth.upsert_user_binding(
        "dev",
        &format!("pg-e2e-{nanos}"),
        "PgE2E",
        None,
        None,
        Timestamp::from_secs(1_700_000_000),
    ))
    .unwrap();
    block_on(pg_auth.confirm_age_18_plus(uid, Timestamp::from_secs(1_700_000_000))).unwrap();
    let tok = pg_auth.issue_access_token(uid, true).unwrap();

    let services = ServerServices::from_concrete(
        Arc::clone(&pg_auth) as Arc<dyn AuthPort>,
        clubs as Arc<dyn ClubPort>,
        Arc::new(InMemoryClubLedger::default()),
        billing as Arc<dyn BillingPort>,
        Arc::new(InMemoryWalStore::new()) as Arc<dyn WalStore>,
        Arc::new(InMemoryHistoryStore::default()),
    );
    let extras = ProductionExtras {
        receipt_verifier: Some(verifier),
        ..ProductionExtras::default()
    };

    let handle = PokerServer::start_production(cfg, services, extras).unwrap();
    let addr = handle.local_addr();

    let (st, r) = send_http(
        addr,
        "POST",
        "/v1/billing/receipts",
        Some(&tok),
        Some(
            &serde_json::json!({
                "provider": "google_play",
                "external_tx_id": tok_pg,
                "product_sku": "pack_starter_10",
                "payload_token": tok_pg,
            })
            .to_string(),
        ),
        &[],
    );
    assert_eq!(st, 200, "r={r}");
    assert_eq!(r["new_balance_centi_credits"], 1000);

    // Spend 25 via tick, then revoke via signed Google RTDN (notificationType=2 CANCELED).
    let (st, launched) = send_http(
        addr,
        "POST",
        "/v1/tables/standalone",
        Some(&tok),
        Some(
            r#"{"table_name":"PG E2E","max_seats":6,"small_blind":10,"big_blind":20,"min_buyin":200,"max_buyin":2000,"action_clock_ms":15000}"#,
        ),
        &[],
    );
    assert_eq!(st, 201);
    let tid = TableId(launched["table_id"].as_u64().unwrap());
    handle.trigger_billing_tick(tid, 0, now_secs()).unwrap();

    let auth_header = make_google_oidc_header("https://api.example.com/v1/webhooks/google");
    let cancel_body = make_google_rtdn_body(
        serde_json::json!({
            "packageName": "com.example.clubpoker",
            "oneTimeProductNotification": {
                "notificationType": 2,
                "purchaseToken": tok_pg,
                "sku": "pack_starter_10",
            }
        }),
        "msg-pg-cancel",
    );
    let (st, rev) = send_http(
        addr,
        "POST",
        "/v1/webhooks/google",
        None,
        Some(&cancel_body),
        &[("Authorization", &auth_header)],
    );
    assert_eq!(st, 200, "rev={rev}");
    assert_eq!(rev["status"], "revoked");
    assert_eq!(rev["new_balance"], 0);
    assert_eq!(rev["delinquent"], true);

    let (st, w) = send_http(addr, "GET", "/v1/billing/wallet", Some(&tok), None, &[]);
    assert_eq!(st, 200);
    assert_eq!(w["delinquent"], true);

    let (st, h) = send_http(
        addr,
        "GET",
        "/v1/billing/history?kind=refund_reversal",
        Some(&tok),
        None,
        &[],
    );
    assert_eq!(st, 200);
    assert_eq!(h["entries"].as_array().unwrap().len(), 1);
    assert_eq!(h["entries"][0]["delta_centi_credits"], -1000);

    handle.shutdown();
}

#[test]
fn e2e_apple_iap_server_api_v2_and_signed_refund_revoke_webhooks() {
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

    let chain = TestAppleChain::new();
    let tx_jws_1 = chain.sign_jws(&serde_json::json!({
        "transactionId": "200000010001",
        "originalTransactionId": "200000010001",
        "bundleId": "com.example.clubpoker",
        "productId": "pack_regular_45",
        "environment": "Production",
    }));
    let tx_jws_2 = chain.sign_jws(&serde_json::json!({
        "transactionId": "200000020002",
        "originalTransactionId": "200000020002",
        "bundleId": "com.example.clubpoker",
        "productId": "pack_starter_10",
        "environment": "Production",
    }));
    let tx_jws_revoked = chain.sign_jws(&serde_json::json!({
        "transactionId": "200000099999",
        "bundleId": "com.example.clubpoker",
        "productId": "pack_starter_10",
        "environment": "Production",
        "revocationDate": 1700000100000u64,
    }));

    let txs = Arc::new(Mutex::new(HashMap::new()));
    {
        let mut m = txs.lock().unwrap();
        m.insert("200000010001".to_owned(), tx_jws_1.clone());
        m.insert("200000020002".to_owned(), tx_jws_2.clone());
        m.insert("200000099999".to_owned(), tx_jws_revoked.clone());
    }
    let apple_base_url = block_on(spawn_mock_apple_server(MockAppleState { txs }));

    let verifier = Arc::new(ProductionReceiptVerifier::new(ReceiptVerifierConfig {
        apple_bundle_id: Some("com.example.clubpoker".to_owned()),
        apple_issuer_id: Some("issuer-e2e-1".to_owned()),
        apple_key_id: Some("APPLEKEY1".to_owned()),
        apple_private_key_pem: Some(TEST_APPLE_API_KEY_PEM.to_owned()),
        apple_verify_url: Some(apple_base_url),
        apple_root_ca_pem: Some(chain.root_pem.clone()),
        apple_allowed_environments: vec!["Production".to_owned()],
        ..ReceiptVerifierConfig::default()
    }));
    let billing = Arc::new(InMemoryBillingService::with_verifier(
        Arc::clone(&verifier) as Arc<dyn ReceiptVerifier>
    ));

    let (_, tok1) = create_verified_user(&auth, &sms, "+14155551201");
    let (_, tok2) = create_verified_user(&auth, &sms, "+14155551202");

    let services = ServerServices::from_concrete(
        Arc::clone(&auth) as Arc<dyn AuthPort>,
        clubs as Arc<dyn ClubPort>,
        Arc::new(InMemoryClubLedger::default()),
        billing as Arc<dyn BillingPort>,
        Arc::new(InMemoryWalStore::new()) as Arc<dyn WalStore>,
        Arc::new(InMemoryHistoryStore::default()),
    );

    let mut cfg = ServerConfig::local_dev("127.0.0.1:0");
    cfg.rate_limit_rpm = 500;
    let extras = ProductionExtras {
        receipt_verifier: Some(verifier),
        ..ProductionExtras::default()
    };
    let handle = PokerServer::start_production(cfg, services, extras).unwrap();
    let addr = handle.local_addr();

    // 1. Valid Apple IAP receipt verified via mock App Store Server API v2 + x5c JWS.
    let (st, r1) = send_http(
        addr,
        "POST",
        "/v1/billing/receipts",
        Some(&tok1),
        Some(
            &serde_json::json!({
                "provider": "apple_iap",
                "external_tx_id": "200000010001",
                "product_sku": "pack_regular_45",
                "payload_token": tx_jws_1,
            })
            .to_string(),
        ),
        &[],
    );
    assert_eq!(st, 200, "r1={r1}");
    assert_eq!(r1["credited_centi_credits"], 4500);
    assert_eq!(r1["new_balance_centi_credits"], 4500);

    // 2. Revoked receipt is rejected at /v1/billing/receipts.
    let (st, r_rev) = send_http(
        addr,
        "POST",
        "/v1/billing/receipts",
        Some(&tok1),
        Some(
            &serde_json::json!({
                "provider": "apple_iap",
                "external_tx_id": "200000099999",
                "product_sku": "pack_starter_10",
                "payload_token": tx_jws_revoked,
            })
            .to_string(),
        ),
        &[],
    );
    assert_eq!(st, 400, "r_rev={r_rev}");
    assert_eq!(r_rev["error"], "invalid_receipt");

    // 3. Malformed Apple webhook JSON -> 400; tampered JWS -> 401.
    let (st, bad_json) = send_http(
        addr,
        "POST",
        "/v1/webhooks/apple",
        None,
        Some("{not-valid-json"),
        &[],
    );
    assert_eq!(st, 400, "bad_json={bad_json}");

    let refund_jws = chain.sign_jws(&serde_json::json!({
        "notificationType": "REFUND",
        "notificationUUID": "notif-refund-1",
        "data": {
            "bundleId": "com.example.clubpoker",
            "environment": "Production",
            "signedTransactionInfo": tx_jws_1,
        }
    }));
    let mut tampered: Vec<String> = refund_jws.split('.').map(str::to_owned).collect();
    tampered[1] = base64url_encode(b"{}");
    let (st, bad_sig) = send_http(
        addr,
        "POST",
        "/v1/webhooks/apple",
        None,
        Some(&serde_json::json!({ "signedPayload": tampered.join(".") }).to_string()),
        &[],
    );
    assert_eq!(st, 401, "bad_sig={bad_sig}");
    assert_eq!(bad_sig["error"], "invalid_webhook_signature");

    // 4. Other signed Apple notificationType (CONSUMPTION_REQUEST) -> 200 status="ignored".
    let other_jws = chain.sign_jws(&serde_json::json!({
        "notificationType": "CONSUMPTION_REQUEST",
        "notificationUUID": "notif-cons-1",
        "data": {
            "bundleId": "com.example.clubpoker",
            "environment": "Production",
            "signedTransactionInfo": tx_jws_1,
        }
    }));
    let (st, ignored) = send_http(
        addr,
        "POST",
        "/v1/webhooks/apple",
        None,
        Some(&serde_json::json!({ "signedPayload": other_jws }).to_string()),
        &[],
    );
    assert_eq!(st, 200, "ignored={ignored}");
    assert_eq!(ignored["status"], "ignored");

    // 5. Signed Apple REFUND notification revokes unspent receipt -> balance 0, delinquent=false.
    let (st, rev_ok) = send_http(
        addr,
        "POST",
        "/v1/webhooks/apple",
        None,
        Some(&serde_json::json!({ "signedPayload": refund_jws }).to_string()),
        &[],
    );
    assert_eq!(st, 200, "rev_ok={rev_ok}");
    assert_eq!(rev_ok["status"], "revoked");
    assert_eq!(rev_ok["new_balance"], 0);
    assert_eq!(rev_ok["delinquent"], false);

    // Replay returns already_processed.
    let (st, rev_dup) = send_http(
        addr,
        "POST",
        "/v1/webhooks/apple",
        None,
        Some(&serde_json::json!({ "signedPayload": refund_jws }).to_string()),
        &[],
    );
    assert_eq!(st, 200, "rev_dup={rev_dup}");
    assert_eq!(rev_dup["status"], "already_processed");
    assert_eq!(rev_dup["already_processed"], true);

    // 6. User 2 buys pack_starter_10, spends 25, then receives signed REVOKE -> delinquent=true.
    let (st, r2) = send_http(
        addr,
        "POST",
        "/v1/billing/receipts",
        Some(&tok2),
        Some(
            &serde_json::json!({
                "provider": "apple_iap",
                "external_tx_id": "200000020002",
                "product_sku": "pack_starter_10",
                "payload_token": tx_jws_2,
            })
            .to_string(),
        ),
        &[],
    );
    assert_eq!(st, 200, "r2={r2}");
    let (st, launched) = send_http(
        addr,
        "POST",
        "/v1/tables/standalone",
        Some(&tok2),
        Some(
            r#"{"table_name":"Apple Revoke Table","max_seats":6,"small_blind":10,"big_blind":20,"min_buyin":200,"max_buyin":2000,"action_clock_ms":15000}"#,
        ),
        &[],
    );
    assert_eq!(st, 201);
    let tid = TableId(launched["table_id"].as_u64().unwrap());
    handle.trigger_billing_tick(tid, 0, now_secs()).unwrap();

    let revoke_jws = chain.sign_jws(&serde_json::json!({
        "notificationType": "REVOKE",
        "notificationUUID": "notif-revoke-2",
        "data": {
            "bundleId": "com.example.clubpoker",
            "environment": "Production",
            "signedTransactionInfo": tx_jws_2,
        }
    }));
    let (st, revoke_res) = send_http(
        addr,
        "POST",
        "/v1/webhooks/apple",
        None,
        Some(&serde_json::json!({ "signedPayload": revoke_jws }).to_string()),
        &[],
    );
    assert_eq!(st, 200, "revoke_res={revoke_res}");
    assert_eq!(revoke_res["status"], "revoked");
    assert_eq!(revoke_res["new_balance"], 0);
    assert_eq!(revoke_res["delinquent"], true);

    let (st, w2) = send_http(addr, "GET", "/v1/billing/wallet", Some(&tok2), None, &[]);
    assert_eq!(st, 200);
    assert_eq!(w2["delinquent"], true);

    let (st, h2) = send_http(
        addr,
        "GET",
        "/v1/billing/history?kind=refund_reversal",
        Some(&tok2),
        None,
        &[],
    );
    assert_eq!(st, 200);
    let entries = h2["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["delta_centi_credits"], -1000);

    handle.shutdown();
}

#[test]
fn e2e_redeem_rate_limit_promo_admin_guard_and_safe_defaults() {
    // 1. Safe production defaults even when dev login & insecure plaintext are enabled.
    let mut env = HashMap::new();
    env.insert("POKER_TLS_MODE", "proxy");
    env.insert("POKER_JWT_SECRET", "prod-secret");
    env.insert("POKER_ALLOW_DEV_LOGIN", "true");
    env.insert("POKER_ALLOW_INSECURE_PLAINTEXT", "true");
    let cfg_defaults = ServerConfig::from_lookup(|k| env.get(k).map(|v| (*v).to_owned())).unwrap();
    assert!(!cfg_defaults.allow_beta_purchase);
    assert!(!cfg_defaults.allow_unverified_iap);
    assert!(!cfg_defaults.allow_stub_web_checkout);
    assert_eq!(cfg_defaults.redeem_rate_limit_rpm, 10);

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
        ProductionReceiptVerifier::new(cfg_defaults.receipt_verifier_config()),
    )));

    let (_, tok1) = create_verified_user(&auth, &sms, "+14155551301");
    let (_, tok2) = create_verified_user(&auth, &sms, "+14155551302");

    let services = ServerServices::from_concrete(
        Arc::clone(&auth) as Arc<dyn AuthPort>,
        clubs as Arc<dyn ClubPort>,
        Arc::new(InMemoryClubLedger::default()),
        billing as Arc<dyn BillingPort>,
        Arc::new(InMemoryWalStore::new()) as Arc<dyn WalStore>,
        Arc::new(InMemoryHistoryStore::default()),
    );

    let mut cfg = ServerConfig::local_dev("127.0.0.1:0");
    cfg.tls_mode = TlsMode::Proxy;
    cfg.allow_insecure_plaintext = false;
    cfg.rate_limit_rpm = 500;
    cfg.redeem_rate_limit_rpm = 3;
    cfg.allow_dev_login = true;
    cfg.allow_beta_purchase = false;
    cfg.allow_unverified_iap = false;
    cfg.promo_admin_secret = Some("strict-admin-secret".to_owned());

    let handle = PokerServer::start_production(cfg, services, ProductionExtras::default()).unwrap();
    let addr = handle.local_addr();

    // 2. Safe defaults enforced over HTTP: catalog beta_purchase_enabled=false, /purchase -> 403, /receipts -> 400.
    let (st, cat) = send_http(addr, "GET", "/v1/billing/catalog", Some(&tok1), None, &[]);
    assert_eq!(st, 200);
    assert_eq!(cat["beta_purchase_enabled"], false);

    let (st, beta_resp) = send_http(
        addr,
        "POST",
        "/v1/billing/purchase",
        Some(&tok1),
        Some(r#"{"product_sku":"pack_starter_10"}"#),
        &[],
    );
    assert_eq!(st, 403, "beta_resp={beta_resp}");
    assert_eq!(beta_resp["error"], "beta_purchase_disabled");

    let (st, unconf_iap) = send_http(
        addr,
        "POST",
        "/v1/billing/receipts",
        Some(&tok1),
        Some(
            r#"{"provider":"google_play","external_tx_id":"tx1","product_sku":"pack_starter_10","payload_token":"tok"}"#,
        ),
        &[],
    );
    assert_eq!(st, 400, "unconf_iap={unconf_iap}");
    assert_eq!(unconf_iap["error"], "invalid_receipt");

    // 3. Admin secret guard on /v1/billing/promo-codes EVEN when allow_dev_login == true.
    let promo_body = r#"{"code":"ADMINONLY10","amount_centi_credits":1000}"#;
    let (st, no_sec) = send_http(
        addr,
        "POST",
        "/v1/billing/promo-codes",
        Some(&tok1),
        Some(promo_body),
        &[],
    );
    assert_eq!(st, 403, "no_sec={no_sec}");
    assert_eq!(no_sec["error"], "forbidden");

    let (st, wrong_sec) = send_http(
        addr,
        "POST",
        "/v1/billing/promo-codes",
        Some(&tok1),
        Some(promo_body),
        &[("X-Admin-Secret", "wrong-secret")],
    );
    assert_eq!(st, 403, "wrong_sec={wrong_sec}");

    let (st, ok_sec) = send_http(
        addr,
        "POST",
        "/v1/billing/promo-codes",
        Some(&tok1),
        Some(promo_body),
        &[("X-Admin-Secret", "strict-admin-secret")],
    );
    assert_eq!(st, 201, "ok_sec={ok_sec}");

    // 4. Dedicated /v1/billing/redeem sliding-window limiter (3 per 60s per owner_id AND IP).
    let (st_cfg, cfg_body) = send_http(
        addr,
        "PUT",
        "/v1/admin/config",
        Some(&tok1),
        Some(r#"{"billing":{"promo_redemption_enabled":{"ios":true,"android":true}}}"#),
        &[("X-Admin-Secret", "strict-admin-secret")],
    );
    assert_eq!(st_cfg, 200, "cfg={cfg_body}");
    for (idx, ip) in ["198.51.100.1", "198.51.100.2", "198.51.100.3"]
        .into_iter()
        .enumerate()
    {
        let (st, _) = send_http(
            addr,
            "POST",
            "/v1/billing/redeem",
            Some(&tok1),
            Some(&serde_json::json!({ "code": format!("UNKNOWN_{idx}") }).to_string()),
            &[("Fly-Client-IP", ip)],
        );
        assert_eq!(st, 404);
    }

    // 4th attempt by user 1 even from a brand new IP is blocked by owner_id bucket -> 429 rate_limited.
    let (st, rate_owner) = send_http(
        addr,
        "POST",
        "/v1/billing/redeem",
        Some(&tok1),
        Some(r#"{"code":"ADMINONLY10"}"#),
        &[("Fly-Client-IP", "198.51.100.4")],
    );
    assert_eq!(st, 429, "rate_owner={rate_owner}");
    assert_eq!(rate_owner["error"], "rate_limited");

    // Global IP limiter is NOT exhausted: user 1 can still call GET /v1/billing/wallet.
    let (st, _) = send_http(
        addr,
        "GET",
        "/v1/billing/wallet",
        Some(&tok1),
        None,
        &[("Fly-Client-IP", "198.51.100.4")],
    );
    assert_eq!(st, 200);

    // User 2 on a fresh IP succeeds up to 3 times, then 4th on same IP hits 429.
    let (st, red_u2) = send_http(
        addr,
        "POST",
        "/v1/billing/redeem",
        Some(&tok2),
        Some(r#"{"code":"ADMINONLY10"}"#),
        &[("Fly-Client-IP", "203.0.113.10")],
    );
    assert_eq!(st, 200, "red_u2={red_u2}");

    // Also verify same IP shared across tok2 (2 more) -> 4th from that IP blocked.
    for idx in 0..2 {
        let (st, _) = send_http(
            addr,
            "POST",
            "/v1/billing/redeem",
            Some(&tok2),
            Some(&serde_json::json!({ "code": format!("NOPE_{idx}") }).to_string()),
            &[("Fly-Client-IP", "203.0.113.10")],
        );
        assert_eq!(st, 404);
    }
    let (st, rate_ip) = send_http(
        addr,
        "POST",
        "/v1/billing/redeem",
        Some(&tok2),
        Some(r#"{"code":"HOMEGAME10"}"#),
        &[("Fly-Client-IP", "203.0.113.10")],
    );
    assert_eq!(st, 429, "rate_ip={rate_ip}");
    assert_eq!(rate_ip["error"], "rate_limited");

    handle.shutdown();
}

#[test]
fn sec22_subscription_verify_and_apple_google_webhooks_e2e() {
    let chain = TestAppleChain::new();
    let sms = Arc::new(MockSmsProvider::default());
    let oidc = Arc::new(MockOidcVerifier::default());
    let auth = Arc::new(InMemoryAuthService::new(
        Arc::clone(&sms),
        oidc,
        AuthServiceConfig {
            jwt: JwtConfig {
                secret: b"sub-webhook-test-secret".to_vec(),
                ..JwtConfig::default()
            },
            ..AuthServiceConfig::default()
        },
    ));
    let clubs = Arc::new(InMemoryClubService::new(
        Arc::clone(&auth),
        ClubLimitsConfig::default(),
    ));

    let (u1_id, tok1) = create_verified_user(&auth, &sms, "+14155551901");
    let (u2_id, tok2) = create_verified_user(&auth, &sms, "+14155551902");
    let u1_apple_token = poker_infra::expected_ios_app_account_token(&u1_id.to_string());
    let u2_google_obf = poker_infra::expected_android_obfuscated_account_id(&u2_id.to_string());

    let now = now_secs();
    let exp1_ms = (now + 30 * 86_400) * 1000;
    let exp2_ms = (now + 60 * 86_400) * 1000;
    let stale_exp_ms = (now + 10 * 86_400) * 1000;

    // Apple JWS receipts: one bound to u1, one missing appAccountToken (rejected in strict mode).
    let apple_sub_jws_ok = chain.sign_jws(&serde_json::json!({
        "transactionId": "500000010001",
        "originalTransactionId": "500000010000",
        "bundleId": "com.example.clubpoker",
        "productId": "com.acekicker.stats.pro.monthly",
        "environment": "Production",
        "expiresDate": exp1_ms,
        "appAccountToken": u1_apple_token,
    }));
    let apple_sub_jws_missing_binding = chain.sign_jws(&serde_json::json!({
        "transactionId": "500000010099",
        "originalTransactionId": "500000010099",
        "bundleId": "com.example.clubpoker",
        "productId": "com.acekicker.stats.pro.monthly",
        "environment": "Production",
        "expiresDate": exp1_ms,
    }));

    let apple_txs = Arc::new(Mutex::new(HashMap::new()));
    {
        let mut m = apple_txs.lock().unwrap();
        m.insert("500000010001".to_owned(), apple_sub_jws_ok.clone());
        m.insert(
            "500000010099".to_owned(),
            apple_sub_jws_missing_binding.clone(),
        );
    }
    let apple_base_url = block_on(spawn_mock_apple_server(MockAppleState { txs: apple_txs }));

    // Google mock responses: one bound to u2, one missing obfuscatedExternalAccountId.
    let gp_purchases = Arc::new(Mutex::new(HashMap::new()));
    {
        let mut m = gp_purchases.lock().unwrap();
        m.insert(
            "gp-sub-tok-ok".to_owned(),
            serde_json::json!({
                "purchaseState": 0,
                "expiryTimeMillis": exp1_ms.to_string(),
                "obfuscatedExternalAccountId": u2_google_obf,
                "orderId": "GPA.SUB-2001",
            }),
        );
        m.insert(
            "gp-sub-tok-unbound".to_owned(),
            serde_json::json!({
                "purchaseState": 0,
                "expiryTimeMillis": exp1_ms.to_string(),
                "orderId": "GPA.SUB-2099",
            }),
        );
    }
    let google_base_url = block_on(spawn_mock_google_server(MockGoogleState {
        token_hits: Arc::new(AtomicUsize::new(0)),
        products: gp_purchases,
    }));

    let verifier = Arc::new(ProductionReceiptVerifier::new(ReceiptVerifierConfig {
        apple_bundle_id: Some("com.example.clubpoker".to_owned()),
        apple_issuer_id: Some("issuer-sub-1".to_owned()),
        apple_key_id: Some("APPLEKEY1".to_owned()),
        apple_private_key_pem: Some(TEST_APPLE_API_KEY_PEM.to_owned()),
        apple_verify_url: Some(apple_base_url),
        apple_root_ca_pem: Some(chain.root_pem.clone()),
        apple_allowed_environments: vec!["Production".to_owned()],
        google_package_name: Some("com.example.clubpoker".to_owned()),
        google_service_account_email: Some("sa@clubpoker-e2e.iam.gserviceaccount.com".to_owned()),
        google_service_account_private_key_pem: Some(TEST_RSA_PKCS8_PEM.to_owned()),
        google_oauth_token_url: format!("{google_base_url}/oauth/token"),
        google_verify_url: Some(google_base_url.clone()),
        google_pubsub_jwks_url: format!("{google_base_url}/jwks"),
        google_pubsub_audience: Some("https://api.example.com/v1/webhooks/google".to_owned()),
        google_pubsub_service_account_email: Some(
            "pubsub-push@clubpoker-test.iam.gserviceaccount.com".to_owned(),
        ),
        strict_iap_account_binding: true,
        ..ReceiptVerifierConfig::default()
    }));
    let billing = Arc::new(InMemoryBillingService::with_verifier(
        Arc::clone(&verifier) as Arc<dyn ReceiptVerifier>
    ));
    let stats = Arc::new(poker_server::StatsService::new(None));

    let services = ServerServices::from_concrete(
        Arc::clone(&auth) as Arc<dyn AuthPort>,
        clubs as Arc<dyn ClubPort>,
        Arc::new(InMemoryClubLedger::default()),
        billing as Arc<dyn BillingPort>,
        Arc::new(InMemoryWalStore::new()) as Arc<dyn WalStore>,
        Arc::new(InMemoryHistoryStore::default()),
    );

    let mut cfg = ServerConfig::local_dev("127.0.0.1:0");
    cfg.rate_limit_rpm = 500;
    cfg.promo_admin_secret = Some("sub-admin-sec".to_owned());
    let extras = ProductionExtras {
        receipt_verifier: Some(verifier),
        stats_service: Some(Arc::clone(&stats)),
        ..ProductionExtras::default()
    };
    let handle = PokerServer::start_production(cfg, services, extras).unwrap();
    let addr = handle.local_addr();

    // Configure Stats Pro subscription SKUs via admin remote config.
    let (st_rc, rc_resp) = send_http(
        addr,
        "PUT",
        "/v1/admin/config",
        None,
        Some(
            &serde_json::json!({
                "stats": {
                    "enabled": true,
                    "pro_monthly_sku": "com.acekicker.stats.pro.monthly",
                    "pro_annual_sku": "com.acekicker.stats.pro.annual",
                }
            })
            .to_string(),
        ),
        &[("X-Admin-Secret", "sub-admin-sec")],
    );
    assert_eq!(st_rc, 200, "rc_resp={rc_resp}");

    // 1. Strict binding rejects Apple & Google subscription receipts missing account binding.
    let (st, miss_apple) = send_http(
        addr,
        "POST",
        "/v1/stats/subscription/verify",
        Some(&tok1),
        Some(
            &serde_json::json!({
                "provider": "apple_sub",
                "product_sku": "com.acekicker.stats.pro.monthly",
                "external_tx_id": "500000010099",
                "payload_token": apple_sub_jws_missing_binding,
            })
            .to_string(),
        ),
        &[],
    );
    assert_eq!(st, 400, "miss_apple={miss_apple}");

    let (st, miss_google) = send_http(
        addr,
        "POST",
        "/v1/stats/subscription/verify",
        Some(&tok2),
        Some(
            &serde_json::json!({
                "provider": "google_sub",
                "product_sku": "com.acekicker.stats.pro.monthly",
                "payload_token": "gp-sub-tok-unbound",
            })
            .to_string(),
        ),
        &[],
    );
    assert_eq!(st, 400, "miss_google={miss_google}");

    // 2. Bound Apple subscription receipt succeeds and activates Pro for u1.
    let (st, sub_u1) = send_http(
        addr,
        "POST",
        "/v1/stats/subscription/verify",
        Some(&tok1),
        Some(
            &serde_json::json!({
                "provider": "apple_sub",
                "product_sku": "com.acekicker.stats.pro.monthly",
                "external_tx_id": "500000010001",
                "payload_token": apple_sub_jws_ok,
            })
            .to_string(),
        ),
        &[],
    );
    assert_eq!(st, 200, "sub_u1={sub_u1}");
    assert_eq!(sub_u1["applied"], true);
    assert_eq!(sub_u1["is_pro"], true);
    assert_eq!(sub_u1["source"], "apple_sub");
    assert_eq!(sub_u1["sub_status"], "active");

    // 3. Apple webhook: DID_FAIL_TO_RENEW (GRACE_PERIOD) -> grace (still Pro).
    let apple_grace_jws = chain.sign_jws(&serde_json::json!({
        "notificationType": "DID_FAIL_TO_RENEW",
        "subtype": "GRACE_PERIOD",
        "notificationUUID": "notif-grace-1",
        "data": {
            "bundleId": "com.example.clubpoker",
            "environment": "Production",
            "signedTransactionInfo": apple_sub_jws_ok,
        }
    }));
    let (st, w_grace) = send_http(
        addr,
        "POST",
        "/v1/webhooks/apple",
        None,
        Some(&serde_json::json!({ "signedPayload": apple_grace_jws }).to_string()),
        &[],
    );
    assert_eq!(st, 200, "w_grace={w_grace}");
    assert_eq!(w_grace["subscription_status"], "grace");
    assert_eq!(w_grace["subscription_updated"], true);
    let (_, ent) = send_http(addr, "GET", "/v1/stats/entitlement", Some(&tok1), None, &[]);
    assert_eq!(ent["is_pro"], true);
    assert_eq!(ent["sub_status"], "grace");

    // 4. Apple webhook: DID_RENEW extends expiry; out-of-order stale DID_RENEW never shortens it.
    let renew_tx_jws = chain.sign_jws(&serde_json::json!({
        "transactionId": "500000010002",
        "originalTransactionId": "500000010000",
        "bundleId": "com.example.clubpoker",
        "productId": "com.acekicker.stats.pro.monthly",
        "environment": "Production",
        "expiresDate": exp2_ms,
    }));
    let apple_renew_jws = chain.sign_jws(&serde_json::json!({
        "notificationType": "DID_RENEW",
        "notificationUUID": "notif-renew-1",
        "data": {
            "bundleId": "com.example.clubpoker",
            "environment": "Production",
            "signedTransactionInfo": renew_tx_jws,
        }
    }));
    let (st, w_renew) = send_http(
        addr,
        "POST",
        "/v1/webhooks/apple",
        None,
        Some(&serde_json::json!({ "signedPayload": apple_renew_jws }).to_string()),
        &[],
    );
    assert_eq!(st, 200, "w_renew={w_renew}");
    assert_eq!(w_renew["subscription_status"], "active");

    let stale_tx_jws = chain.sign_jws(&serde_json::json!({
        "transactionId": "500000010000",
        "originalTransactionId": "500000010000",
        "bundleId": "com.example.clubpoker",
        "productId": "com.acekicker.stats.pro.monthly",
        "environment": "Production",
        "expiresDate": stale_exp_ms,
    }));
    let apple_stale_jws = chain.sign_jws(&serde_json::json!({
        "notificationType": "DID_RENEW",
        "notificationUUID": "notif-renew-stale",
        "data": {
            "bundleId": "com.example.clubpoker",
            "environment": "Production",
            "signedTransactionInfo": stale_tx_jws,
        }
    }));
    let (st, _) = send_http(
        addr,
        "POST",
        "/v1/webhooks/apple",
        None,
        Some(&serde_json::json!({ "signedPayload": apple_stale_jws }).to_string()),
        &[],
    );
    assert_eq!(st, 200);
    let (_, ent) = send_http(addr, "GET", "/v1/stats/entitlement", Some(&tok1), None, &[]);
    assert_eq!(ent["sub_expires_at_secs"], exp2_ms / 1000);

    // 5. Apple webhook: REVOKE revokes u1 subscription and returns revoked=true.
    let revoke_tx_jws = chain.sign_jws(&serde_json::json!({
        "transactionId": "500000010002",
        "originalTransactionId": "500000010000",
        "bundleId": "com.example.clubpoker",
        "productId": "com.acekicker.stats.pro.monthly",
        "environment": "Production",
        "revocationDate": now * 1000,
    }));
    let apple_revoke_jws = chain.sign_jws(&serde_json::json!({
        "notificationType": "REVOKE",
        "notificationUUID": "notif-revoke-1",
        "data": {
            "bundleId": "com.example.clubpoker",
            "environment": "Production",
            "signedTransactionInfo": revoke_tx_jws,
        }
    }));
    let (st, w_revoke) = send_http(
        addr,
        "POST",
        "/v1/webhooks/apple",
        None,
        Some(&serde_json::json!({ "signedPayload": apple_revoke_jws }).to_string()),
        &[],
    );
    assert_eq!(st, 200, "w_revoke={w_revoke}");
    assert_eq!(w_revoke["revoked"], true);
    let (_, ent) = send_http(addr, "GET", "/v1/stats/entitlement", Some(&tok1), None, &[]);
    assert_eq!(ent["is_pro"], false);
    assert_eq!(ent["tier"], "free");
    assert_eq!(ent["sub_status"], "revoked");

    // 6. Bound Google subscription receipt activates Pro for u2.
    let (st, sub_u2) = send_http(
        addr,
        "POST",
        "/v1/stats/subscription/verify",
        Some(&tok2),
        Some(
            &serde_json::json!({
                "provider": "google_sub",
                "product_sku": "com.acekicker.stats.pro.monthly",
                "payload_token": "gp-sub-tok-ok",
            })
            .to_string(),
        ),
        &[],
    );
    assert_eq!(st, 200, "sub_u2={sub_u2}");
    assert_eq!(sub_u2["is_pro"], true);
    assert_eq!(sub_u2["source"], "google_sub");

    let pubsub_jwt = sign_rsa_jwt(
        &serde_json::json!({ "alg": "RS256", "kid": "pubsub-e2e-1", "typ": "JWT" }),
        &serde_json::json!({
            "iss": "https://accounts.google.com",
            "aud": "https://api.example.com/v1/webhooks/google",
            "email": "pubsub-push@clubpoker-test.iam.gserviceaccount.com",
            "email_verified": true,
            "exp": now + 600,
        }),
    );
    let send_google_sub_rtdn = |notif_type: i32| {
        let data = base64_encode(
            serde_json::json!({
                "packageName": "com.example.clubpoker",
                "subscriptionNotification": {
                    "notificationType": notif_type,
                    "purchaseToken": "gp-sub-tok-ok",
                    "subscriptionId": "com.acekicker.stats.pro.monthly",
                }
            })
            .to_string()
            .as_bytes(),
        );
        send_http(
            addr,
            "POST",
            "/v1/webhooks/google",
            Some(&pubsub_jwt),
            Some(&serde_json::json!({ "message": { "data": data } }).to_string()),
            &[],
        )
    };

    // 7. Google RTDN CANCELED (3) is ignored without cutting paid period short.
    let (st, g_cancel) = send_google_sub_rtdn(3);
    assert_eq!(st, 200, "g_cancel={g_cancel}");
    assert_eq!(g_cancel["status"], "ignored");
    let (_, ent2) = send_http(addr, "GET", "/v1/stats/entitlement", Some(&tok2), None, &[]);
    assert_eq!(ent2["is_pro"], true);
    assert_eq!(ent2["sub_status"], "active");

    // 8. Google RTDN IN_GRACE_PERIOD (6) -> grace; EXPIRED (13) -> expired; RECOVERED (1) -> active; REVOKED (12) -> revoked.
    let (st, g_grace) = send_google_sub_rtdn(6);
    assert_eq!(st, 200, "g_grace={g_grace}");
    assert_eq!(g_grace["subscription_status"], "grace");

    let (st, g_exp) = send_google_sub_rtdn(13);
    assert_eq!(st, 200, "g_exp={g_exp}");
    assert_eq!(g_exp["subscription_status"], "expired");
    let (_, ent2) = send_http(addr, "GET", "/v1/stats/entitlement", Some(&tok2), None, &[]);
    assert_eq!(ent2["is_pro"], false);
    assert_eq!(ent2["tier"], "free");

    let (st, g_rec) = send_google_sub_rtdn(1);
    assert_eq!(st, 200, "g_rec={g_rec}");
    assert_eq!(g_rec["subscription_status"], "active");
    let (_, ent2) = send_http(addr, "GET", "/v1/stats/entitlement", Some(&tok2), None, &[]);
    assert_eq!(ent2["is_pro"], true);

    let (st, g_rev) = send_google_sub_rtdn(12);
    assert_eq!(st, 200, "g_rev={g_rev}");
    assert_eq!(g_rev["revoked"], true);
    assert_eq!(g_rev["subscription_status"], "revoked");
    let (_, ent2) = send_http(addr, "GET", "/v1/stats/entitlement", Some(&tok2), None, &[]);
    assert_eq!(ent2["is_pro"], false);
    assert_eq!(ent2["sub_status"], "revoked");

    // 9. Google RTDN VoidedPurchase also revokes a matching subscription when billing has no pack receipt.
    let (st, _) = send_google_sub_rtdn(2); // reactivate first
    assert_eq!(st, 200);
    let voided_data = base64_encode(
        serde_json::json!({
            "packageName": "com.example.clubpoker",
            "voidedPurchaseNotification": {
                "purchaseToken": "gp-sub-tok-ok",
                "orderId": "GPA.SUB-2001",
            }
        })
        .to_string()
        .as_bytes(),
    );
    let (st, g_void) = send_http(
        addr,
        "POST",
        "/v1/webhooks/google",
        Some(&pubsub_jwt),
        Some(&serde_json::json!({ "message": { "data": voided_data } }).to_string()),
        &[],
    );
    assert_eq!(st, 200, "g_void={g_void}");
    assert_eq!(g_void["revoked"], true);
    let (_, ent2) = send_http(addr, "GET", "/v1/stats/entitlement", Some(&tok2), None, &[]);
    assert_eq!(ent2["is_pro"], false);
    assert_eq!(ent2["sub_status"], "revoked");

    handle.shutdown();
}
