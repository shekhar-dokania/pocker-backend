//! Cryptographic JWKS, OAuth2/PKCE code exchange, Facebook Graph API, and Apple S2S
//! revocation JWS tests for `JwksOidcVerifier`.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::{
    STANDARD as B64_STANDARD, URL_SAFE_NO_PAD as B64_URL_NO_PAD,
};
use base64::Engine as _;
use poker_auth::{
    hex_encode, hmac_sha256, sha256, AppleRevocationEventType, AuthError, OAuthCodeExchangeRequest,
    OidcProvider, SocialAuthVerifierPort,
};
use poker_infra::{JwksOidcVerifier, OidcVerifierConfig};
use ring::rand::SystemRandom;
use ring::signature::{
    EcdsaKeyPair, KeyPair, RsaKeyPair, ECDSA_P256_SHA256_FIXED_SIGNING, RSA_PKCS1_SHA256,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Barrier;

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

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn sign_rsa_jwt(header: &serde_json::Value, claims: &serde_json::Value) -> String {
    let pem_der = B64_STANDARD
        .decode(
            TEST_RSA_PKCS8_PEM
                .lines()
                .filter(|l| !l.starts_with("-----"))
                .collect::<String>(),
        )
        .unwrap();
    let rsa_key = RsaKeyPair::from_pkcs8(&pem_der).unwrap();
    let rng = SystemRandom::new();
    let h_b64 = B64_URL_NO_PAD.encode(header.to_string().as_bytes());
    let p_b64 = B64_URL_NO_PAD.encode(claims.to_string().as_bytes());
    let input = format!("{h_b64}.{p_b64}");
    let mut sig = vec![0u8; rsa_key.public().modulus_len()];
    rsa_key
        .sign(&RSA_PKCS1_SHA256, &rng, input.as_bytes(), &mut sig)
        .unwrap();
    let s_b64 = B64_URL_NO_PAD.encode(&sig);
    format!("{input}.{s_b64}")
}

fn generate_ec_p256_jwk_and_key(kid: &str) -> (serde_json::Value, Vec<u8>, String) {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let kp =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng).unwrap();
    let pub_bytes = kp.public_key().as_ref();
    assert_eq!(pub_bytes.len(), 65);
    assert_eq!(pub_bytes[0], 0x04);
    let x_b64 = B64_URL_NO_PAD.encode(&pub_bytes[1..33]);
    let y_b64 = B64_URL_NO_PAD.encode(&pub_bytes[33..65]);
    let jwk = serde_json::json!({
        "kty": "EC",
        "crv": "P-256",
        "alg": "ES256",
        "kid": kid,
        "x": x_b64,
        "y": y_b64,
    });
    let pem = format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
        B64_STANDARD.encode(pkcs8.as_ref())
    );
    (jwk, pkcs8.as_ref().to_vec(), pem)
}

fn sign_es256_jwt(header: &serde_json::Value, claims: &serde_json::Value, pkcs8: &[u8]) -> String {
    let rng = SystemRandom::new();
    let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8, &rng).unwrap();
    let h_b64 = B64_URL_NO_PAD.encode(header.to_string().as_bytes());
    let p_b64 = B64_URL_NO_PAD.encode(claims.to_string().as_bytes());
    let input = format!("{h_b64}.{p_b64}");
    let sig = kp.sign(&rng, input.as_bytes()).unwrap();
    let s_b64 = B64_URL_NO_PAD.encode(sig.as_ref());
    format!("{input}.{s_b64}")
}

fn parse_form(body: &str) -> HashMap<String, String> {
    url_decode_pairs(body)
}

fn parse_query(path: &str) -> (&str, HashMap<String, String>) {
    match path.split_once('?') {
        Some((p, q)) => (p, url_decode_pairs(q)),
        None => (path, HashMap::new()),
    }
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
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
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
    String::from_utf8_lossy(&out).to_string()
}

struct MockResp {
    status: u16,
    body: String,
}

async fn spawn_mock_server<F>(handler: F) -> String
where
    F: Fn(&str, &str, &str) -> MockResp + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handler = Arc::new(handler);

    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let h = Arc::clone(&handler);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let header_end;
                loop {
                    let n = stream.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = pos + 4;
                        break;
                    }
                }
                let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
                let mut lines = head.split("\r\n");
                let req_line = lines.next().unwrap_or_default();
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or("GET");
                let path = parts.next().unwrap_or("/");
                let mut content_len = 0usize;
                for line in lines {
                    if let Some((k, v)) = line.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            content_len = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
                while buf.len() < header_end + content_len {
                    let n = stream.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                let body = String::from_utf8_lossy(
                    &buf[header_end..(header_end + content_len).min(buf.len())],
                )
                .to_string();

                let resp = h(method, path, &body);
                let reason = match resp.status {
                    200 => "OK",
                    400 => "Bad Request",
                    401 => "Unauthorized",
                    _ => "Error",
                };
                let wire = format!(
                    "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCache-Control: max-age=300\r\nConnection: close\r\n\r\n{}",
                    resp.status,
                    reason,
                    resp.body.len(),
                    resp.body
                );
                let _ = stream.write_all(wire.as_bytes()).await;
            });
        }
    });

    format!("http://{addr}")
}

#[tokio::test]
async fn google_jwks_caching_rotation_multi_audience_nonce_and_rejections() {
    let (ec_jwk, ec_pkcs8, _ec_pem) = generate_ec_p256_jwk_and_key("ec-rotated-2");
    let jwks_hits = Arc::new(AtomicUsize::new(0));
    let jwks_hits_c = Arc::clone(&jwks_hits);
    let rotate_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let rotate_flag_c = Arc::clone(&rotate_flag);

    let base_url = spawn_mock_server(move |method, path_with_q, body| {
        let (path, _q) = parse_query(path_with_q);
        if method == "GET" && path == "/google/jwks" {
            jwks_hits_c.fetch_add(1, Ordering::SeqCst);
            let mut keys = vec![serde_json::json!({
                "kty": "RSA",
                "alg": "RS256",
                "kid": "rsa-key-1",
                "n": TEST_RSA_N_B64,
                "e": TEST_RSA_E_B64,
            })];
            if rotate_flag_c.load(Ordering::SeqCst) {
                keys.push(ec_jwk.clone());
            }
            return MockResp {
                status: 200,
                body: serde_json::json!({ "keys": keys }).to_string(),
            };
        }
        if method == "POST" && path == "/google/token" {
            let form = parse_form(body);
            let client_id = form.get("client_id").cloned().unwrap_or_default();
            let now = now_secs();
            if client_id == "web-client-1" {
                assert_eq!(
                    form.get("client_secret").map(String::as_str),
                    Some("web-secret")
                );
                assert_eq!(
                    form.get("code_verifier").map(String::as_str),
                    Some("verifier-web")
                );
            } else if client_id == "ios-client-1" {
                // Public native client ID must NOT receive web client_secret.
                assert!(!form.contains_key("client_secret"));
            } else {
                return MockResp {
                    status: 400,
                    body: r#"{"error":"invalid_client"}"#.to_owned(),
                };
            }
            let id_tok = sign_rsa_jwt(
                &serde_json::json!({ "alg": "RS256", "kid": "rsa-key-1" }),
                &serde_json::json!({
                    "iss": "https://accounts.google.com",
                    "aud": client_id,
                    "sub": "g-code-sub",
                    "email": "code@gmail.com",
                    "email_verified": true,
                    "nonce": "nonce-code-1",
                    "exp": now + 600,
                }),
            );
            return MockResp {
                status: 200,
                body: serde_json::json!({ "id_token": id_tok }).to_string(),
            };
        }
        MockResp {
            status: 404,
            body: "{}".to_owned(),
        }
    })
    .await;

    let verifier = JwksOidcVerifier::new(OidcVerifierConfig {
        google_client_id: Some("web-client-1".to_owned()),
        google_client_ids: vec!["ios-client-1".to_owned(), "android-client-1".to_owned()],
        google_client_secret: Some("web-secret".to_owned()),
        google_jwks_url: format!("{base_url}/google/jwks"),
        google_token_url: format!("{base_url}/google/token"),
        clock_skew_secs: 30,
        ..OidcVerifierConfig::default()
    });

    let now = now_secs();
    let tok_web = sign_rsa_jwt(
        &serde_json::json!({ "alg": "RS256", "kid": "rsa-key-1" }),
        &serde_json::json!({
            "iss": "https://accounts.google.com",
            "aud": "web-client-1",
            "sub": "g-sub-1",
            "email": "alice@gmail.com",
            "email_verified": true,
            "name": "Alice",
            "nonce": "nonce-123",
            "exp": now + 300,
        }),
    );
    let claims = verifier
        .verify_oidc_id_token(OidcProvider::Google, &tok_web, Some("nonce-123"))
        .await
        .expect("valid Google RS256 token");
    assert_eq!(claims.subject, "g-sub-1");
    assert_eq!(claims.display_name.as_deref(), Some("Alice"));
    assert_eq!(jwks_hits.load(Ordering::SeqCst), 1);

    // Second verification with Android client_id reuses cached JWKS (no second HTTP fetch).
    let tok_android = sign_rsa_jwt(
        &serde_json::json!({ "alg": "RS256", "kid": "rsa-key-1" }),
        &serde_json::json!({
            "iss": "accounts.google.com",
            "aud": "android-client-1",
            "sub": "g-sub-2",
            "exp": now + 300,
        }),
    );
    let c2 = verifier
        .verify_oidc_id_token(OidcProvider::Google, &tok_android, None)
        .await
        .expect("multi-audience Android client ID");
    assert_eq!(c2.subject, "g-sub-2");
    assert_eq!(jwks_hits.load(Ordering::SeqCst), 1);

    // Reject alg=none, wrong nonce, expired, wrong aud, future nbf.
    let alg_none = format!(
        "{}.{}.{}",
        B64_URL_NO_PAD.encode(br#"{"alg":"none"}"#),
        B64_URL_NO_PAD.encode(br#"{"iss":"https://accounts.google.com","aud":"web-client-1","sub":"x","exp":9999999999}"#),
        B64_URL_NO_PAD.encode(b"sig")
    );
    assert!(matches!(
        verifier
            .verify_oidc_id_token(OidcProvider::Google, &alg_none, None)
            .await,
        Err(AuthError::InvalidOidcToken(_))
    ));
    assert!(matches!(
        verifier
            .verify_oidc_id_token(OidcProvider::Google, &tok_web, Some("wrong-nonce"))
            .await,
        Err(AuthError::InvalidOidcToken(_))
    ));
    let expired_tok = sign_rsa_jwt(
        &serde_json::json!({ "alg": "RS256", "kid": "rsa-key-1" }),
        &serde_json::json!({
            "iss": "https://accounts.google.com",
            "aud": "web-client-1",
            "sub": "g-sub-exp",
            "exp": now - 120,
        }),
    );
    assert!(matches!(
        verifier
            .verify_oidc_id_token(OidcProvider::Google, &expired_tok, None)
            .await,
        Err(AuthError::InvalidOidcToken(_))
    ));
    let future_nbf = sign_rsa_jwt(
        &serde_json::json!({ "alg": "RS256", "kid": "rsa-key-1" }),
        &serde_json::json!({
            "iss": "https://accounts.google.com",
            "aud": "web-client-1",
            "sub": "g-sub-nbf",
            "nbf": now + 300,
            "exp": now + 600,
        }),
    );
    assert!(matches!(
        verifier
            .verify_oidc_id_token(OidcProvider::Google, &future_nbf, None)
            .await,
        Err(AuthError::InvalidOidcToken(_))
    ));

    // Key rotation: new kid triggers exactly ONE forced JWKS refresh and succeeds.
    rotate_flag.store(true, Ordering::SeqCst);
    let rotated_tok = sign_es256_jwt(
        &serde_json::json!({ "alg": "ES256", "kid": "ec-rotated-2" }),
        &serde_json::json!({
            "iss": "https://accounts.google.com",
            "aud": "web-client-1",
            "sub": "g-rotated",
            "exp": now + 300,
        }),
        &ec_pkcs8,
    );
    let rot_claims = verifier
        .verify_oidc_id_token(OidcProvider::Google, &rotated_tok, None)
        .await
        .expect("rotated key succeeds after single forced refresh");
    assert_eq!(rot_claims.subject, "g-rotated");
    assert_eq!(jwks_hits.load(Ordering::SeqCst), 2);

    // Code exchange: web client includes secret, iOS native client omits secret, unknown rejected.
    let web_code = verifier
        .exchange_oauth_code(
            OidcProvider::Google,
            OAuthCodeExchangeRequest {
                code: "code-web",
                code_verifier: Some("verifier-web"),
                redirect_uri: Some("https://api.example.com/v1/auth/google/callback"),
                client_id: None,
                nonce: Some("nonce-code-1"),
            },
        )
        .await
        .expect("web code exchange");
    assert_eq!(web_code.subject, "g-code-sub");

    let ios_code = verifier
        .exchange_oauth_code(
            OidcProvider::Google,
            OAuthCodeExchangeRequest {
                code: "code-ios",
                code_verifier: Some("verifier-ios"),
                redirect_uri: Some("com.googleusercontent.apps.123:/oauthredirect"),
                client_id: Some("ios-client-1"),
                nonce: Some("nonce-code-1"),
            },
        )
        .await
        .expect("ios code exchange");
    assert_eq!(ios_code.subject, "g-code-sub");

    assert!(matches!(
        verifier
            .exchange_oauth_code(
                OidcProvider::Google,
                OAuthCodeExchangeRequest {
                    code: "code-bad",
                    client_id: Some("attacker-client"),
                    ..Default::default()
                },
            )
            .await,
        Err(AuthError::InvalidOidcToken(_))
    ));

    // Empty client IDs must fail closed.
    let unconfigured = JwksOidcVerifier::new(OidcVerifierConfig {
        google_jwks_url: format!("{base_url}/google/jwks"),
        ..OidcVerifierConfig::default()
    });
    assert!(matches!(
        unconfigured
            .verify_oidc_id_token(OidcProvider::Google, &tok_web, None)
            .await,
        Err(AuthError::InvalidOidcToken(_))
    ));
}

#[tokio::test]
async fn apple_jwks_nonce_code_exchange_and_s2s_revocation_jws() {
    let (apple_jwk, apple_pkcs8, auth_p8_pem) = generate_ec_p256_jwk_and_key("apple-es-1");
    let (_, _, _) = (&apple_jwk, &apple_pkcs8, &auth_p8_pem);
    let pub_key_check = Arc::new(Mutex::new(None::<Vec<u8>>));
    let _ = pub_key_check;

    let apple_jwk_c = apple_jwk.clone();
    let apple_pkcs8_c = apple_pkcs8.clone();

    let base_url = spawn_mock_server(move |method, path_with_q, body| {
        let (path, _) = parse_query(path_with_q);
        if method == "GET" && path == "/apple/keys" {
            return MockResp {
                status: 200,
                body: serde_json::json!({
                    "keys": [
                        {
                            "kty": "RSA",
                            "alg": "RS256",
                            "kid": "apple-rsa-1",
                            "n": TEST_RSA_N_B64,
                            "e": TEST_RSA_E_B64,
                        },
                        apple_jwk_c.clone(),
                    ]
                })
                .to_string(),
            };
        }
        if method == "POST" && path == "/apple/token" {
            let form = parse_form(body);
            let client_secret = form.get("client_secret").expect("apple client_secret JWT");
            let parts: Vec<&str> = client_secret.split('.').collect();
            assert_eq!(parts.len(), 3);
            let hdr: serde_json::Value =
                serde_json::from_slice(&B64_URL_NO_PAD.decode(parts[0]).unwrap()).unwrap();
            assert_eq!(hdr["alg"].as_str(), Some("ES256"));
            assert_eq!(hdr["kid"].as_str(), Some("AUTHKEY99"));
            let claims: serde_json::Value =
                serde_json::from_slice(&B64_URL_NO_PAD.decode(parts[1]).unwrap()).unwrap();
            assert_eq!(claims["iss"].as_str(), Some("TEAMID1234"));
            assert_eq!(claims["aud"].as_str(), Some("https://appleid.apple.com"));
            assert_eq!(claims["sub"].as_str(), Some("com.example.clubpoker.signin"));

            let now = now_secs();
            let id_tok = sign_es256_jwt(
                &serde_json::json!({ "alg": "ES256", "kid": "apple-es-1" }),
                &serde_json::json!({
                    "iss": "https://appleid.apple.com",
                    "aud": "com.example.clubpoker.signin",
                    "sub": "apple-user-code-1",
                    "email": "relay@privaterelay.appleid.com",
                    "email_verified": "true",
                    "is_private_email": "true",
                    "exp": now + 300,
                }),
                &apple_pkcs8_c,
            );
            return MockResp {
                status: 200,
                body: serde_json::json!({ "id_token": id_tok }).to_string(),
            };
        }
        MockResp {
            status: 404,
            body: "{}".to_owned(),
        }
    })
    .await;

    let verifier = JwksOidcVerifier::new(OidcVerifierConfig {
        apple_client_id: Some("com.example.clubpoker".to_owned()),
        apple_client_ids: vec!["com.example.clubpoker.signin".to_owned()],
        apple_team_id: Some("TEAMID1234".to_owned()),
        apple_auth_key_id: Some("AUTHKEY99".to_owned()),
        apple_auth_private_key_pem: Some(auth_p8_pem),
        apple_jwks_url: format!("{base_url}/apple/keys"),
        apple_token_url: format!("{base_url}/apple/token"),
        ..OidcVerifierConfig::default()
    });

    let now = now_secs();
    let raw_nonce = "apple-raw-nonce-xyz";
    let hashed_nonce = hex_encode(&sha256(raw_nonce.as_bytes()));

    // Native Apple RS256 ID token with sha256(rawNonce) embedded.
    let apple_id_tok = sign_rsa_jwt(
        &serde_json::json!({ "alg": "RS256", "kid": "apple-rsa-1" }),
        &serde_json::json!({
            "iss": "https://appleid.apple.com",
            "aud": "com.example.clubpoker",
            "sub": "apple-sub-001",
            "email": "abc@privaterelay.appleid.com",
            "email_verified": "true",
            "is_private_email": "true",
            "nonce": hashed_nonce,
            "exp": now + 300,
        }),
    );
    let claims = verifier
        .verify_oidc_id_token(OidcProvider::Apple, &apple_id_tok, Some(raw_nonce))
        .await
        .expect("Apple RS256 with hashed nonce");
    assert_eq!(claims.subject, "apple-sub-001");
    assert!(claims.is_private_relay);
    assert!(claims.email_verified);

    // Forged unsigned/bad-signature Apple token must fail (unlike old decoder!).
    let forged = format!(
        "{}.{}.{}",
        B64_URL_NO_PAD.encode(br#"{"alg":"RS256","kid":"apple-rsa-1"}"#),
        B64_URL_NO_PAD.encode(
            serde_json::json!({
                "iss": "https://appleid.apple.com",
                "aud": "com.example.clubpoker",
                "sub": "forged",
                "exp": now + 300
            })
            .to_string()
            .as_bytes()
        ),
        B64_URL_NO_PAD.encode(b"bad-signature")
    );
    assert!(matches!(
        verifier
            .verify_oidc_id_token(OidcProvider::Apple, &forged, None)
            .await,
        Err(AuthError::InvalidOidcToken(_))
    ));

    // Apple code exchange with Services ID.
    let code_claims = verifier
        .exchange_oauth_code(
            OidcProvider::Apple,
            OAuthCodeExchangeRequest {
                code: "apple-auth-code-1",
                code_verifier: None,
                redirect_uri: Some("https://api.example.com/v1/auth/apple/callback"),
                client_id: Some("com.example.clubpoker.signin"),
                nonce: None,
            },
        )
        .await
        .expect("Apple code exchange");
    assert_eq!(code_claims.subject, "apple-user-code-1");
    assert!(code_claims.is_private_relay);

    // Apple S2S revocation: both JSON-stringified `events` and direct object `events`.
    let rev_string_payload = sign_rsa_jwt(
        &serde_json::json!({ "alg": "RS256", "kid": "apple-rsa-1" }),
        &serde_json::json!({
            "iss": "https://appleid.apple.com",
            "aud": "com.example.clubpoker",
            "iat": now,
            "events": serde_json::json!({
                "type": "consent-revoked",
                "sub": "apple-sub-001",
                "event_time": now * 1000
            }).to_string(),
        }),
    );
    let ev1 = verifier
        .verify_apple_revocation_jws(&rev_string_payload)
        .await
        .expect("Apple stringified events JWS");
    assert_eq!(ev1.subject, "apple-sub-001");
    assert_eq!(ev1.event_type, AppleRevocationEventType::ConsentRevoked);
    assert_eq!(ev1.event_time.as_secs(), now);

    let rev_obj_payload = sign_es256_jwt(
        &serde_json::json!({ "alg": "ES256", "kid": "apple-es-1" }),
        &serde_json::json!({
            "iss": "https://appleid.apple.com",
            "aud": "com.example.clubpoker.signin",
            "iat": now,
            "events": {
                "type": "account-delete",
                "sub": "apple-sub-002",
                "event_time": now
            },
        }),
        &apple_pkcs8,
    );
    let ev2 = verifier
        .verify_apple_revocation_jws(&rev_obj_payload)
        .await
        .expect("Apple object events JWS");
    assert_eq!(ev2.subject, "apple-sub-002");
    assert_eq!(ev2.event_type, AppleRevocationEventType::AccountDelete);
}

#[tokio::test]
async fn facebook_limited_login_oidc_graph_api_and_pkce_code_exchange() {
    let app_id = "fb-app-12345";
    let app_secret = "fb-secret-xyz";
    let now = now_secs();

    let base_url = spawn_mock_server(move |method, path_with_q, _body| {
        let (path, q) = parse_query(path_with_q);
        if method == "GET" && path == "/fb/jwks" {
            return MockResp {
                status: 200,
                body: serde_json::json!({
                    "keys": [{
                        "kty": "RSA",
                        "alg": "RS256",
                        "kid": "fb-key-1",
                        "n": TEST_RSA_N_B64,
                        "e": TEST_RSA_E_B64,
                    }]
                })
                .to_string(),
            };
        }
        if method == "GET" && path == "/graph/oauth/access_token" {
            assert_eq!(q.get("client_id").map(String::as_str), Some(app_id));
            assert_eq!(q.get("client_secret").map(String::as_str), Some(app_secret));
            assert_eq!(q.get("code").map(String::as_str), Some("fb-code-1"));
            assert_eq!(
                q.get("code_verifier").map(String::as_str),
                Some("fb-pkce-ver")
            );
            return MockResp {
                status: 200,
                body: serde_json::json!({ "access_token": "fb-user-tok-1" }).to_string(),
            };
        }
        if method == "GET" && path == "/graph/debug_token" {
            assert_eq!(
                q.get("access_token").map(String::as_str),
                Some("fb-app-12345|fb-secret-xyz")
            );
            let input_tok = q.get("input_token").map(String::as_str).unwrap_or_default();
            if input_tok == "fb-user-tok-1" {
                return MockResp {
                    status: 200,
                    body: serde_json::json!({
                        "data": {
                            "app_id": app_id,
                            "is_valid": true,
                            "user_id": "fb-uid-999",
                            "expires_at": now + 3600
                        }
                    })
                    .to_string(),
                };
            }
            return MockResp {
                status: 200,
                body: serde_json::json!({
                    "data": {
                        "app_id": app_id,
                        "is_valid": false
                    }
                })
                .to_string(),
            };
        }
        if method == "GET" && path == "/graph/me" {
            let user_tok = q
                .get("access_token")
                .map(String::as_str)
                .unwrap_or_default();
            let expected_proof =
                hex_encode(&hmac_sha256(app_secret.as_bytes(), user_tok.as_bytes()));
            assert_eq!(
                q.get("appsecret_proof").map(String::as_str),
                Some(expected_proof.as_str())
            );
            return MockResp {
                status: 200,
                body: serde_json::json!({
                    "id": "fb-uid-999",
                    "name": "Priya",
                    "email": "priya@example.com"
                })
                .to_string(),
            };
        }
        MockResp {
            status: 404,
            body: "{}".to_owned(),
        }
    })
    .await;

    // 1. Limited Login works with only facebook_app_id (no app_secret), while Graph fails closed.
    let limited_only = JwksOidcVerifier::new(OidcVerifierConfig {
        facebook_app_id: Some(app_id.to_owned()),
        facebook_jwks_url: format!("{base_url}/fb/jwks"),
        facebook_graph_base_url: format!("{base_url}/graph"),
        ..OidcVerifierConfig::default()
    });
    let fb_id_tok = sign_rsa_jwt(
        &serde_json::json!({ "alg": "RS256", "kid": "fb-key-1" }),
        &serde_json::json!({
            "iss": "https://www.facebook.com",
            "aud": app_id,
            "sub": "fb-limited-sub-1",
            "name": "Limited Player",
            "email": "lim@example.com",
            "nonce": "fb-nonce-1",
            "exp": now + 300,
        }),
    );
    let lim_claims = limited_only
        .verify_oidc_id_token(OidcProvider::Facebook, &fb_id_tok, Some("fb-nonce-1"))
        .await
        .expect("Facebook Limited Login OIDC");
    assert_eq!(lim_claims.subject, "fb-limited-sub-1");
    assert!(matches!(
        limited_only
            .verify_facebook_access_token("fb-user-tok-1")
            .await,
        Err(AuthError::InvalidOidcToken(_))
    ));

    // 2. Full Facebook Graph API + PKCE code exchange with appsecret_proof.
    let full_fb = JwksOidcVerifier::new(OidcVerifierConfig {
        facebook_app_id: Some(app_id.to_owned()),
        facebook_app_secret: Some(app_secret.to_owned()),
        facebook_jwks_url: format!("{base_url}/fb/jwks"),
        facebook_graph_base_url: format!("{base_url}/graph"),
        ..OidcVerifierConfig::default()
    });
    let graph_claims = full_fb
        .exchange_oauth_code(
            OidcProvider::Facebook,
            OAuthCodeExchangeRequest {
                code: "fb-code-1",
                code_verifier: Some("fb-pkce-ver"),
                redirect_uri: Some("https://api.example.com/v1/auth/facebook/callback"),
                client_id: None,
                nonce: None,
            },
        )
        .await
        .expect("Facebook PKCE code -> debug_token -> /me");
    assert_eq!(graph_claims.subject, "fb-uid-999");
    assert_eq!(graph_claims.display_name.as_deref(), Some("Priya"));
    assert_eq!(graph_claims.email.as_deref(), Some("priya@example.com"));

    assert!(matches!(
        full_fb.verify_facebook_access_token("bad-fb-token").await,
        Err(AuthError::InvalidOidcToken(_))
    ));
}

#[tokio::test]
async fn ecdsa_p256_short_coordinate_left_padding_and_rsa_leading_zero_jwk() {
    let rng = SystemRandom::new();
    let (short_x_b64, short_y_b64, ec_pkcs8) = loop {
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
        let pub_bytes = kp.public_key().as_ref();
        let x = &pub_bytes[1..33];
        let y = &pub_bytes[33..65];
        if x[0] == 0 || y[0] == 0 {
            let x_trimmed = &x[x.iter().position(|&b| b != 0).unwrap_or(0)..];
            let y_trimmed = &y[y.iter().position(|&b| b != 0).unwrap_or(0)..];
            assert!(x_trimmed.len() < 32 || y_trimmed.len() < 32);
            break (
                B64_URL_NO_PAD.encode(x_trimmed),
                B64_URL_NO_PAD.encode(y_trimmed),
                pkcs8.as_ref().to_vec(),
            );
        }
    };

    let rsa_n_raw = B64_URL_NO_PAD.decode(TEST_RSA_N_B64).unwrap();
    let mut rsa_n_padded = vec![0x00u8];
    rsa_n_padded.extend_from_slice(&rsa_n_raw);
    let rsa_n_padded_b64 = B64_URL_NO_PAD.encode(&rsa_n_padded);

    let rsa_e_raw = B64_URL_NO_PAD.decode(TEST_RSA_E_B64).unwrap();
    let mut rsa_e_padded = vec![0x00u8];
    rsa_e_padded.extend_from_slice(&rsa_e_raw);
    let rsa_e_padded_b64 = B64_URL_NO_PAD.encode(&rsa_e_padded);

    let base_url = spawn_mock_server(move |method, path_with_q, _body| {
        let (path, _) = parse_query(path_with_q);
        if method == "GET" && path == "/jwks" {
            return MockResp {
                status: 200,
                body: serde_json::json!({
                    "keys": [
                        {
                            "kty": "EC",
                            "crv": "P-256",
                            "alg": "ES256",
                            "kid": "ec-short-coord",
                            "x": short_x_b64,
                            "y": short_y_b64,
                        },
                        {
                            "kty": "RSA",
                            "alg": "RS256",
                            "kid": "rsa-zero-padded",
                            "n": rsa_n_padded_b64,
                            "e": rsa_e_padded_b64,
                        }
                    ]
                })
                .to_string(),
            };
        }
        MockResp {
            status: 404,
            body: "{}".to_owned(),
        }
    })
    .await;

    let verifier = JwksOidcVerifier::new(OidcVerifierConfig {
        google_client_id: Some("web-1".to_owned()),
        google_jwks_url: format!("{base_url}/jwks"),
        ..OidcVerifierConfig::default()
    });

    let now = now_secs();
    let ec_tok = sign_es256_jwt(
        &serde_json::json!({ "alg": "ES256", "kid": "ec-short-coord" }),
        &serde_json::json!({
            "iss": "https://accounts.google.com",
            "aud": "web-1",
            "sub": "ec-short-sub",
            "exp": now + 300,
        }),
        &ec_pkcs8,
    );
    let ec_claims = verifier
        .verify_oidc_id_token(OidcProvider::Google, &ec_tok, None)
        .await
        .expect("EC P-256 short coordinate must left-pad with 0x00");
    assert_eq!(ec_claims.subject, "ec-short-sub");

    let rsa_tok = sign_rsa_jwt(
        &serde_json::json!({ "alg": "RS256", "kid": "rsa-zero-padded" }),
        &serde_json::json!({
            "iss": "https://accounts.google.com",
            "aud": "web-1",
            "sub": "rsa-padded-sub",
            "exp": now + 300,
        }),
    );
    let rsa_claims = verifier
        .verify_oidc_id_token(OidcProvider::Google, &rsa_tok, None)
        .await
        .expect("RSA JWK with leading 0x00 must verify");
    assert_eq!(rsa_claims.subject, "rsa-padded-sub");
}

#[tokio::test]
async fn float_nbf_rejection_and_cold_start_jwks_coalescing() {
    let jwks_hits = Arc::new(AtomicUsize::new(0));
    let jwks_hits_c = Arc::clone(&jwks_hits);

    let base_url = spawn_mock_server(move |method, path_with_q, _body| {
        let (path, _) = parse_query(path_with_q);
        if method == "GET" && path == "/jwks" {
            jwks_hits_c.fetch_add(1, Ordering::SeqCst);
            return MockResp {
                status: 200,
                body: serde_json::json!({
                    "keys": [{
                        "kty": "RSA",
                        "alg": "RS256",
                        "kid": "rsa-coalesce-1",
                        "n": TEST_RSA_N_B64,
                        "e": TEST_RSA_E_B64,
                    }]
                })
                .to_string(),
            };
        }
        MockResp {
            status: 404,
            body: "{}".to_owned(),
        }
    })
    .await;

    let verifier = Arc::new(JwksOidcVerifier::new(OidcVerifierConfig {
        google_client_id: Some("web-coalesce".to_owned()),
        google_jwks_url: format!("{base_url}/jwks"),
        clock_skew_secs: 30,
        ..OidcVerifierConfig::default()
    }));

    let now = now_secs();
    let valid_tok = Arc::new(sign_rsa_jwt(
        &serde_json::json!({ "alg": "RS256", "kid": "rsa-coalesce-1" }),
        &serde_json::json!({
            "iss": "https://accounts.google.com",
            "aud": "web-coalesce",
            "sub": "coalesce-user",
            "exp": now + 300,
        }),
    ));

    // 10 concurrent cold-start verifications must coalesce into a single JWKS HTTP GET.
    let barrier = Arc::new(Barrier::new(10));
    let mut tasks = Vec::new();
    for _ in 0..10 {
        let v = Arc::clone(&verifier);
        let b = Arc::clone(&barrier);
        let t = Arc::clone(&valid_tok);
        tasks.push(tokio::spawn(async move {
            b.wait().await;
            v.verify_oidc_id_token(OidcProvider::Google, &t, None).await
        }));
    }
    for task in tasks {
        let c = task
            .await
            .unwrap()
            .expect("coalesced verification succeeds");
        assert_eq!(c.subject, "coalesce-user");
    }
    assert_eq!(jwks_hits.load(Ordering::SeqCst), 1);

    // Floating-point future `nbf` must be enforced (rejected, not silently skipped).
    let float_nbf_tok = sign_rsa_jwt(
        &serde_json::json!({ "alg": "RS256", "kid": "rsa-coalesce-1" }),
        &serde_json::json!({
            "iss": "https://accounts.google.com",
            "aud": "web-coalesce",
            "sub": "float-nbf-user",
            "nbf": 9999999999.5_f64,
            "exp": 10000000999.5_f64,
        }),
    );
    assert!(matches!(
        verifier
            .verify_oidc_id_token(OidcProvider::Google, &float_nbf_tok, None)
            .await,
        Err(AuthError::InvalidOidcToken(_))
    ));
}
