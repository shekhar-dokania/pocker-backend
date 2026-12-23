//! Offline unit & mock-HTTP integration tests for `poker-infra` providers, KMS hex parser,
//! cluster event codecs, Google Play / Apple IAP receipt verifiers, and signed webhook verifiers.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::{
    STANDARD as B64_STANDARD, URL_SAFE_NO_PAD as B64_URL_NO_PAD,
};
use base64::Engine as _;
use poker_auth::{DltConfig, SmsProviderPort};
use poker_billing::{RawReceipt, ReceiptProvider, ReceiptVerifier, UserId as BillingUserId};
use poker_infra::{
    ClusterEvent, EnvMasterKeyProvider, GoogleRtdnEvent, ProductionReceiptVerifier,
    ReceiptVerifierConfig, StubIndiaDltSmsProvider, WebhookVerifyError,
};
use poker_wal::{KeyId, KmsKeyProvider};
use ring::rand::SystemRandom;
use ring::signature::{
    EcdsaKeyPair, KeyPair, RsaKeyPair, RsaPublicKeyComponents, UnparsedPublicKey,
    ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING,
    RSA_PKCS1_2048_8192_SHA256, RSA_PKCS1_SHA256,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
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

fn block_on<F: std::future::Future>(fut: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(fut)
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

// ---------------------------------------------------------------------------
// Minimal DER X.509 certificate chain & JWS builder for offline tests
// ---------------------------------------------------------------------------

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
    // CN OID = 2.5.4.3 -> 55 04 03
    let attr = der_seq(&[der_oid(&[0x55, 0x04, 0x03]), der_tlv(0x0c, cn.as_bytes())]);
    der_seq(&[der_set(&[attr])])
}

fn build_ecdsa_p256_cert(
    subject_cn: &str,
    issuer_cn: &str,
    subject_pubkey: &[u8],
    issuer_pkcs8: &[u8],
    is_ca: bool,
    not_before_utc: &str,
    not_after_utc: &str,
) -> Vec<u8> {
    let rng = SystemRandom::new();
    let issuer_asn1_key =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, issuer_pkcs8, &rng).unwrap();

    // ecdsa-with-SHA256: 1.2.840.10045.4.3.2 -> 2A 86 48 CE 3D 04 03 02
    let sig_alg = der_seq(&[der_oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02])]);
    // id-ecPublicKey: 1.2.840.10045.2.1 -> 2A 86 48 CE 3D 02 01
    // prime256v1: 1.2.840.10045.3.1.7 -> 2A 86 48 CE 3D 03 01 07
    let spki_alg = der_seq(&[
        der_oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]),
        der_oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]),
    ]);
    let spki = der_seq(&[spki_alg, der_bit_string(subject_pubkey)]);

    let version = der_tlv(0xa0, &der_tlv(0x02, &[0x02])); // v3
    let serial = der_tlv(0x02, &[0x01]);
    let validity = der_seq(&[
        der_tlv(0x17, not_before_utc.as_bytes()),
        der_tlv(0x17, not_after_utc.as_bytes()),
    ]);

    // BasicConstraints: 2.5.29.19 -> 55 1D 13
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
    let sig = issuer_asn1_key.sign(&rng, &tbs).unwrap();
    der_seq(&[tbs, sig_alg, der_bit_string(sig.as_ref())])
}

fn der_to_pem(der: &[u8]) -> String {
    let b64 = B64_STANDARD.encode(der);
    format!("-----BEGIN CERTIFICATE-----\n{b64}\n-----END CERTIFICATE-----\n")
}

fn pkcs8_der_to_pem(der: &[u8]) -> String {
    let b64 = B64_STANDARD.encode(der);
    format!("-----BEGIN PRIVATE KEY-----\n{b64}\n-----END PRIVATE KEY-----\n")
}

fn sign_apple_jws(
    payload: &serde_json::Value,
    leaf_pkcs8: &[u8],
    x5c_certs_der: &[Vec<u8>],
) -> String {
    let rng = SystemRandom::new();
    let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, leaf_pkcs8, &rng).unwrap();
    let x5c: Vec<String> = x5c_certs_der
        .iter()
        .map(|d| B64_STANDARD.encode(d))
        .collect();
    let header = serde_json::json!({
        "alg": "ES256",
        "x5c": x5c,
    });
    let h_b64 = B64_URL_NO_PAD.encode(header.to_string().as_bytes());
    let p_b64 = B64_URL_NO_PAD.encode(payload.to_string().as_bytes());
    let input = format!("{h_b64}.{p_b64}");
    let sig = key.sign(&rng, input.as_bytes()).unwrap();
    let s_b64 = B64_URL_NO_PAD.encode(sig.as_ref());
    format!("{input}.{s_b64}")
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

struct TestAppleChain {
    root_pem: String,
    x5c: Vec<Vec<u8>>,
    leaf_pkcs8: Vec<u8>,
    api_key_pem: String,
    api_pubkey: Vec<u8>,
}

fn create_test_apple_chain() -> TestAppleChain {
    let rng = SystemRandom::new();
    let root_pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let root_key =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, root_pkcs8.as_ref(), &rng)
            .unwrap();
    let root_der = build_ecdsa_p256_cert(
        "Test Apple Root CA",
        "Test Apple Root CA",
        root_key.public_key().as_ref(),
        root_pkcs8.as_ref(),
        true,
        "200101000000Z",
        "350101000000Z",
    );

    let inter_pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let inter_key =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, inter_pkcs8.as_ref(), &rng)
            .unwrap();
    let inter_der = build_ecdsa_p256_cert(
        "Test Apple WWDR",
        "Test Apple Root CA",
        inter_key.public_key().as_ref(),
        root_pkcs8.as_ref(),
        true,
        "200101000000Z",
        "350101000000Z",
    );

    let leaf_pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let leaf_key =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, leaf_pkcs8.as_ref(), &rng)
            .unwrap();
    let leaf_der = build_ecdsa_p256_cert(
        "StoreKit Leaf",
        "Test Apple WWDR",
        leaf_key.public_key().as_ref(),
        inter_pkcs8.as_ref(),
        false,
        "200101000000Z",
        "350101000000Z",
    );

    let api_pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let api_key =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, api_pkcs8.as_ref(), &rng)
            .unwrap();

    TestAppleChain {
        root_pem: der_to_pem(&root_der),
        x5c: vec![leaf_der, inter_der],
        leaf_pkcs8: leaf_pkcs8.as_ref().to_vec(),
        api_key_pem: pkcs8_der_to_pem(api_pkcs8.as_ref()),
        api_pubkey: api_key.public_key().as_ref().to_vec(),
    }
}

#[derive(Clone)]
struct MockHttpResponse {
    status: u16,
    content_type: &'static str,
    body: String,
}

async fn spawn_mock_http_server<F>(handler: F) -> String
where
    F: Fn(&str, &str, &HashMap<String, String>, &str) -> MockHttpResponse + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handler = Arc::new(handler);

    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let handler_c = Arc::clone(&handler);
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

                let mut headers = HashMap::new();
                let mut content_len = 0usize;
                for line in lines {
                    if let Some((k, v)) = line.split_once(':') {
                        let k_lower = k.trim().to_ascii_lowercase();
                        let v_trim = v.trim().to_owned();
                        if k_lower == "content-length" {
                            content_len = v_trim.parse().unwrap_or(0);
                        }
                        headers.insert(k_lower, v_trim);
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

                let resp = handler_c(method, path, &headers, &body);
                let reason = match resp.status {
                    200 => "OK",
                    400 => "Bad Request",
                    401 => "Unauthorized",
                    404 => "Not Found",
                    _ => "Error",
                };
                let wire = format!(
                    "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: max-age=300\r\nConnection: close\r\n\r\n{}",
                    resp.status,
                    reason,
                    resp.content_type,
                    resp.body.len(),
                    resp.body
                );
                let _ = stream.write_all(wire.as_bytes()).await;
            });
        }
    });

    format!("http://{addr}")
}

// ---------------------------------------------------------------------------
// Existing tests
// ---------------------------------------------------------------------------

#[test]
fn env_master_key_provider_parses_and_rotates() {
    let hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let mut kms = EnvMasterKeyProvider::from_hex(KeyId(1), hex).unwrap();
    let (id, key) = kms.active_key().unwrap();
    assert_eq!(id, KeyId(1));
    assert_eq!(key[0], 0x01);
    assert_eq!(key[31], 0xef);

    kms.add_key(KeyId(2), [0xAA; 32]);
    assert_eq!(kms.get_key(KeyId(2)).unwrap(), [0xAA; 32]);
    assert!(EnvMasterKeyProvider::from_hex(KeyId(1), "short").is_err());
}

#[test]
fn cluster_event_round_trips_json() {
    let ev = ClusterEvent::ClubMemberBanned {
        club_id: 42,
        user_id: 99,
        timestamp_ms: 123_456,
    };
    let bytes = serde_json::to_vec(&ev).unwrap();
    let decoded: ClusterEvent = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(decoded, ev);
}

#[test]
fn stub_dlt_sms_requires_valid_dlt_for_india_numbers() {
    let sms = StubIndiaDltSmsProvider;
    let err = block_on(sms.send_otp("+919876543210", "OTP: 123456", None)).unwrap_err();
    assert_eq!(
        err,
        poker_auth::AuthError::DltConfigurationMissing(
            "Indian +91 SMS requires DltConfig".to_owned()
        )
    );

    let dlt = DltConfig::default_india_sandbox();
    let ok = block_on(sms.send_otp("+919876543210", "OTP: 123456", Some(&dlt))).unwrap();
    assert!(ok.provider_message_id.contains("stub-dlt-"));
}

#[test]
fn production_receipt_verifier_validates_sku_and_web_deferral() {
    let verifier = ProductionReceiptVerifier::new(ReceiptVerifierConfig {
        allow_unverified_iap: true,
        ..ReceiptVerifierConfig::default()
    });
    let web_err = block_on(verifier.verify_receipt(RawReceipt {
        provider: ReceiptProvider::WebCheckout,
        external_tx_id: "pay_1".into(),
        owner_id: BillingUserId::new("1"),
        product_sku: "pack_starter_10".into(),
        payload_token: "sig".into(),
        issued_at_secs: 100,
    }))
    .unwrap_err();
    assert!(format!("{web_err}").contains("deferred"));

    let ok = block_on(verifier.verify_receipt(RawReceipt {
        provider: ReceiptProvider::AppleIap,
        external_tx_id: "tx_apple_1".into(),
        owner_id: BillingUserId::new("1"),
        product_sku: "pack_club_125".into(),
        payload_token: "jws_blob".into(),
        issued_at_secs: 100,
    }))
    .unwrap();
    assert_eq!(ok.centi_credits, 12_500);
}

#[test]
fn production_receipt_verifier_rejects_beta_sandbox_and_unverified_iap_by_default() {
    let strict = ProductionReceiptVerifier::new(ReceiptVerifierConfig::default());

    let beta_err = block_on(strict.verify_receipt(RawReceipt {
        provider: ReceiptProvider::BetaSandbox,
        external_tx_id: "beta_1".into(),
        owner_id: BillingUserId::new("1"),
        product_sku: "pack_starter_10".into(),
        payload_token: "beta-sandbox".into(),
        issued_at_secs: 100,
    }))
    .unwrap_err();
    assert!(format!("{beta_err}").contains("disabled"));

    let apple_err = block_on(strict.verify_receipt(RawReceipt {
        provider: ReceiptProvider::AppleIap,
        external_tx_id: "tx_apple_2".into(),
        owner_id: BillingUserId::new("1"),
        product_sku: "pack_starter_10".into(),
        payload_token: "jws_blob".into(),
        issued_at_secs: 100,
    }))
    .unwrap_err();
    assert!(format!("{apple_err}").contains("store verification endpoint not configured"));

    let google_err = block_on(strict.verify_receipt(RawReceipt {
        provider: ReceiptProvider::GooglePlay,
        external_tx_id: "GPA.1234".into(),
        owner_id: BillingUserId::new("1"),
        product_sku: "pack_regular_45".into(),
        payload_token: "play_token".into(),
        issued_at_secs: 100,
    }))
    .unwrap_err();
    assert!(format!("{google_err}").contains("store verification endpoint not configured"));

    let beta_enabled = ProductionReceiptVerifier::new(ReceiptVerifierConfig {
        allow_beta_sandbox: true,
        ..ReceiptVerifierConfig::default()
    });
    let beta_ok = block_on(beta_enabled.verify_receipt(RawReceipt {
        provider: ReceiptProvider::BetaSandbox,
        external_tx_id: "beta_2".into(),
        owner_id: BillingUserId::new("1"),
        product_sku: "pack_regular_45".into(),
        payload_token: "beta-sandbox".into(),
        issued_at_secs: 100,
    }))
    .unwrap();
    assert_eq!(beta_ok.centi_credits, 4_500);
    assert_eq!(beta_ok.product_sku.as_deref(), Some("pack_regular_45"));

    let unknown_sku = block_on(beta_enabled.verify_receipt(RawReceipt {
        provider: ReceiptProvider::BetaSandbox,
        external_tx_id: "beta_3".into(),
        owner_id: BillingUserId::new("1"),
        product_sku: "pack_unknown".into(),
        payload_token: "beta-sandbox".into(),
        issued_at_secs: 100,
    }))
    .unwrap_err();
    assert!(format!("{unknown_sku}").contains("unknown SKU"));
}

// ---------------------------------------------------------------------------
// New cryptographic & mock HTTP verification tests
// ---------------------------------------------------------------------------

#[test]
fn google_play_oauth2_and_purchases_products_get_verification() {
    block_on(async {
        let token_hits = Arc::new(AtomicUsize::new(0));
        let token_hits_c = Arc::clone(&token_hits);
        let pub_n = B64_URL_NO_PAD.decode(TEST_RSA_N_B64).unwrap();
        let pub_e = B64_URL_NO_PAD.decode(TEST_RSA_E_B64).unwrap();
        let state_map: Arc<Mutex<HashMap<String, serde_json::Value>>> =
            Arc::new(Mutex::new(HashMap::new()));
        {
            let mut m = state_map.lock().unwrap();
            m.insert(
                "tok-purchased".to_owned(),
                serde_json::json!({
                    "purchaseState": 0,
                    "productId": "pack_starter_10",
                    "orderId": "GPA.3333-4444-5555"
                }),
            );
            m.insert(
                "tok-canceled".to_owned(),
                serde_json::json!({
                    "purchaseState": 1,
                    "orderId": "GPA.9999"
                }),
            );
            m.insert(
                "tok-wrong-sku".to_owned(),
                serde_json::json!({
                    "purchaseState": 0,
                    "productId": "pack_club_125",
                    "orderId": "GPA.7777"
                }),
            );
        }
        let state_map_c = Arc::clone(&state_map);

        let base_url = spawn_mock_http_server(move |method, path, headers, body| {
            if method == "POST" && path == "/oauth/token" {
                token_hits_c.fetch_add(1, Ordering::Relaxed);
                let assertion = body
                    .split('&')
                    .find_map(|kv| kv.strip_prefix("assertion="))
                    .unwrap_or_default();
                let jwt_parts: Vec<&str> = assertion.split('.').collect();
                assert_eq!(jwt_parts.len(), 3);
                let sig = B64_URL_NO_PAD.decode(jwt_parts[2]).unwrap();
                let signing_input = format!("{}.{}", jwt_parts[0], jwt_parts[1]);
                RsaPublicKeyComponents {
                    n: pub_n.as_slice(),
                    e: pub_e.as_slice(),
                }
                .verify(&RSA_PKCS1_2048_8192_SHA256, signing_input.as_bytes(), &sig)
                .expect("OAuth2 RS256 assertion signature");

                let claims: serde_json::Value =
                    serde_json::from_slice(&B64_URL_NO_PAD.decode(jwt_parts[1]).unwrap()).unwrap();
                assert_eq!(
                    claims["iss"].as_str(),
                    Some("sa@clubpoker-test.iam.gserviceaccount.com")
                );
                assert_eq!(
                    claims["scope"].as_str(),
                    Some("https://www.googleapis.com/auth/androidpublisher")
                );

                return MockHttpResponse {
                    status: 200,
                    content_type: "application/json",
                    body: r#"{"access_token":"gp-access-xyz","expires_in":3600}"#.to_owned(),
                };
            }

            if method == "GET"
                && path.starts_with(
                    "/androidpublisher/v3/applications/com.example.clubpoker/purchases/products/",
                )
            {
                assert_eq!(
                    headers.get("authorization").map(String::as_str),
                    Some("Bearer gp-access-xyz")
                );
                let token = path.rsplit('/').next().unwrap_or_default();
                if let Some(json) = state_map_c.lock().unwrap().get(token).cloned() {
                    return MockHttpResponse {
                        status: 200,
                        content_type: "application/json",
                        body: json.to_string(),
                    };
                }
                return MockHttpResponse {
                    status: 404,
                    content_type: "application/json",
                    body: r#"{"error":"not found"}"#.to_owned(),
                };
            }

            MockHttpResponse {
                status: 404,
                content_type: "text/plain",
                body: "not found".to_owned(),
            }
        })
        .await;

        let verifier = ProductionReceiptVerifier::new(ReceiptVerifierConfig {
            google_package_name: Some("com.example.clubpoker".to_owned()),
            google_service_account_email: Some(
                "sa@clubpoker-test.iam.gserviceaccount.com".to_owned(),
            ),
            google_service_account_private_key_pem: Some(TEST_RSA_PKCS8_PEM.to_owned()),
            google_oauth_token_url: format!("{base_url}/oauth/token"),
            google_verify_url: Some(base_url.clone()),
            ..ReceiptVerifierConfig::default()
        });

        // 1. Valid purchase where client sent purchaseToken as external_tx_id -> canonicalized to orderId.
        let ok = verifier
            .verify_receipt(RawReceipt {
                provider: ReceiptProvider::GooglePlay,
                external_tx_id: "tok-purchased".to_owned(),
                owner_id: BillingUserId::new("u1"),
                product_sku: "pack_starter_10".to_owned(),
                payload_token: "tok-purchased".to_owned(),
                issued_at_secs: 1_700_000_000,
            })
            .await
            .expect("valid Google Play receipt");
        assert_eq!(ok.external_tx_id, "GPA.3333-4444-5555");
        assert_eq!(ok.centi_credits, 1_000);

        // 2. Arbitrary external_tx_id mismatch is rejected, and OAuth token was cached (only 1 hit).
        let mismatch = verifier
            .verify_receipt(RawReceipt {
                provider: ReceiptProvider::GooglePlay,
                external_tx_id: "arbitrary-forged-tx".to_owned(),
                owner_id: BillingUserId::new("u1"),
                product_sku: "pack_starter_10".to_owned(),
                payload_token: "tok-purchased".to_owned(),
                issued_at_secs: 1_700_000_001,
            })
            .await
            .unwrap_err();
        assert!(format!("{mismatch}").contains("orderId"));
        assert_eq!(token_hits.load(Ordering::Relaxed), 1);

        // 3. Canceled purchaseState == 1 is rejected.
        let canceled = verifier
            .verify_receipt(RawReceipt {
                provider: ReceiptProvider::GooglePlay,
                external_tx_id: "GPA.9999".to_owned(),
                owner_id: BillingUserId::new("u1"),
                product_sku: "pack_starter_10".to_owned(),
                payload_token: "tok-canceled".to_owned(),
                issued_at_secs: 1_700_000_002,
            })
            .await
            .unwrap_err();
        assert!(format!("{canceled}").contains("purchaseState"));

        // 4. SKU mismatch is rejected.
        let wrong_sku = verifier
            .verify_receipt(RawReceipt {
                provider: ReceiptProvider::GooglePlay,
                external_tx_id: "GPA.7777".to_owned(),
                owner_id: BillingUserId::new("u1"),
                product_sku: "pack_starter_10".to_owned(),
                payload_token: "tok-wrong-sku".to_owned(),
                issued_at_secs: 1_700_000_003,
            })
            .await
            .unwrap_err();
        assert!(format!("{wrong_sku}").contains("productId mismatch"));
    });
}

#[test]
fn apple_app_store_api_v2_and_jws_x5c_verification() {
    block_on(async {
        let chain = create_test_apple_chain();
        let api_pubkey = chain.api_pubkey.clone();
        let valid_jws = sign_apple_jws(
            &serde_json::json!({
                "transactionId": "200000012345",
                "originalTransactionId": "200000012345",
                "bundleId": "com.example.clubpoker",
                "productId": "pack_regular_45",
                "environment": "Production",
            }),
            &chain.leaf_pkcs8,
            &chain.x5c,
        );
        let revoked_jws = sign_apple_jws(
            &serde_json::json!({
                "transactionId": "200000099999",
                "bundleId": "com.example.clubpoker",
                "productId": "pack_regular_45",
                "environment": "Production",
                "revocationDate": 1700000100000u64,
            }),
            &chain.leaf_pkcs8,
            &chain.x5c,
        );

        let valid_jws_c = valid_jws.clone();
        let revoked_jws_c = revoked_jws.clone();
        let base_url = spawn_mock_http_server(move |method, path, headers, _body| {
            assert_eq!(method, "GET");
            let auth = headers.get("authorization").unwrap();
            let jwt = auth.strip_prefix("Bearer ").unwrap();
            let parts: Vec<&str> = jwt.split('.').collect();
            assert_eq!(parts.len(), 3);
            let header: serde_json::Value =
                serde_json::from_slice(&B64_URL_NO_PAD.decode(parts[0]).unwrap()).unwrap();
            assert_eq!(header["alg"].as_str(), Some("ES256"));
            assert_eq!(header["kid"].as_str(), Some("KEYID123"));
            let sig = B64_URL_NO_PAD.decode(parts[2]).unwrap();
            let signing_input = format!("{}.{}", parts[0], parts[1]);
            UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &api_pubkey)
                .verify(signing_input.as_bytes(), &sig)
                .expect("Apple API v2 Bearer ES256 signature");

            if path == "/inApps/v1/transactions/200000012345" {
                MockHttpResponse {
                    status: 200,
                    content_type: "application/json",
                    body: serde_json::json!({ "signedTransactionInfo": valid_jws_c }).to_string(),
                }
            } else if path == "/inApps/v1/transactions/200000099999" {
                MockHttpResponse {
                    status: 200,
                    content_type: "application/json",
                    body: serde_json::json!({ "signedTransactionInfo": revoked_jws_c }).to_string(),
                }
            } else {
                MockHttpResponse {
                    status: 404,
                    content_type: "application/json",
                    body: r#"{"error":"not found"}"#.to_owned(),
                }
            }
        })
        .await;

        let verifier = ProductionReceiptVerifier::new(ReceiptVerifierConfig {
            apple_bundle_id: Some("com.example.clubpoker".to_owned()),
            apple_issuer_id: Some("issuer-uuid-1".to_owned()),
            apple_key_id: Some("KEYID123".to_owned()),
            apple_private_key_pem: Some(chain.api_key_pem),
            apple_verify_url: Some(base_url),
            apple_root_ca_pem: Some(chain.root_pem.clone()),
            apple_allowed_environments: vec!["Production".to_owned()],
            ..ReceiptVerifierConfig::default()
        });

        let ok = verifier
            .verify_receipt(RawReceipt {
                provider: ReceiptProvider::AppleIap,
                external_tx_id: "200000012345".to_owned(),
                owner_id: BillingUserId::new("u1"),
                product_sku: "pack_regular_45".to_owned(),
                payload_token: valid_jws.clone(),
                issued_at_secs: 1_700_000_000,
            })
            .await
            .expect("valid Apple IAP receipt");
        assert_eq!(ok.centi_credits, 4_500);

        // Revoked transaction must be rejected.
        let rev_err = verifier
            .verify_receipt(RawReceipt {
                provider: ReceiptProvider::AppleIap,
                external_tx_id: "200000099999".to_owned(),
                owner_id: BillingUserId::new("u1"),
                product_sku: "pack_regular_45".to_owned(),
                payload_token: revoked_jws,
                issued_at_secs: 1_700_000_001,
            })
            .await
            .unwrap_err();
        assert!(format!("{rev_err}").contains("revoked"));

        // Direct JWS verification (when only bundle_id + root CA are configured) rejects Sandbox when disallowed.
        let jws_only = ProductionReceiptVerifier::new(ReceiptVerifierConfig {
            apple_bundle_id: Some("com.example.clubpoker".to_owned()),
            apple_root_ca_pem: Some(chain.root_pem),
            apple_allowed_environments: vec!["Production".to_owned()],
            ..ReceiptVerifierConfig::default()
        });
        let sandbox_jws = sign_apple_jws(
            &serde_json::json!({
                "transactionId": "200000077777",
                "bundleId": "com.example.clubpoker",
                "productId": "pack_starter_10",
                "environment": "Sandbox",
            }),
            &chain.leaf_pkcs8,
            &chain.x5c,
        );
        let env_err = jws_only
            .verify_receipt(RawReceipt {
                provider: ReceiptProvider::AppleIap,
                external_tx_id: "200000077777".to_owned(),
                owner_id: BillingUserId::new("u1"),
                product_sku: "pack_starter_10".to_owned(),
                payload_token: sandbox_jws,
                issued_at_secs: 1_700_000_002,
            })
            .await
            .unwrap_err();
        assert!(format!("{env_err}").contains("environment"));

        // Embedded authentic Apple Root CA - G3 rejects our ephemeral test CA!
        let strict_embedded_root = ProductionReceiptVerifier::new(ReceiptVerifierConfig {
            apple_bundle_id: Some("com.example.clubpoker".to_owned()),
            ..ReceiptVerifierConfig::default()
        });
        let untrusted_err = strict_embedded_root
            .verify_receipt(RawReceipt {
                provider: ReceiptProvider::AppleIap,
                external_tx_id: "200000012345".to_owned(),
                owner_id: BillingUserId::new("u1"),
                product_sku: "pack_regular_45".to_owned(),
                payload_token: valid_jws,
                issued_at_secs: 1_700_000_003,
            })
            .await
            .unwrap_err();
        assert!(format!("{untrusted_err}").contains("trusted Apple Root CA"));
    });
}

#[test]
fn apple_iap_reverse_dns_product_id_normalizes_to_canonical_sku() {
    block_on(async {
        let chain = create_test_apple_chain();
        let prefixed_jws = sign_apple_jws(
            &serde_json::json!({
                "transactionId": "200000088888",
                "originalTransactionId": "200000088888",
                "bundleId": "com.shekhardokania.clubpoker",
                "productId": "com.shekhardokania.clubpoker.pack_starter_10",
                "environment": "Sandbox",
            }),
            &chain.leaf_pkcs8,
            &chain.x5c,
        );

        let verifier = ProductionReceiptVerifier::new(ReceiptVerifierConfig {
            apple_bundle_id: Some("com.shekhardokania.clubpoker".to_owned()),
            apple_root_ca_pem: Some(chain.root_pem),
            apple_allowed_environments: vec!["Production".to_owned(), "Sandbox".to_owned()],
            ..ReceiptVerifierConfig::default()
        });

        let ok = verifier
            .verify_receipt(RawReceipt {
                provider: ReceiptProvider::AppleIap,
                external_tx_id: "200000088888".to_owned(),
                owner_id: BillingUserId::new("u1"),
                product_sku: "pack_starter_10".to_owned(),
                payload_token: prefixed_jws.clone(),
                issued_at_secs: 1_700_000_004,
            })
            .await
            .expect("reverse-DNS Apple productId should normalize to canonical SKU");
        assert_eq!(ok.centi_credits, 1_000);
        assert_eq!(ok.product_sku.as_deref(), Some("pack_starter_10"));

        let mismatch_err = verifier
            .verify_receipt(RawReceipt {
                provider: ReceiptProvider::AppleIap,
                external_tx_id: "200000088888".to_owned(),
                owner_id: BillingUserId::new("u1"),
                product_sku: "pack_club_125".to_owned(),
                payload_token: prefixed_jws,
                issued_at_secs: 1_700_000_005,
            })
            .await
            .unwrap_err();
        assert!(format!("{mismatch_err}").contains("productId mismatch"));
    });
}

#[test]
fn apple_notification_v2_and_google_pubsub_rtdn_webhook_verification() {
    block_on(async {
        let chain = create_test_apple_chain();
        let tx_jws = sign_apple_jws(
            &serde_json::json!({
                "transactionId": "200000055555",
                "originalTransactionId": "200000011111",
                "bundleId": "com.example.clubpoker",
                "productId": "pack_club_125",
                "environment": "Production",
            }),
            &chain.leaf_pkcs8,
            &chain.x5c,
        );
        let notif_jws = sign_apple_jws(
            &serde_json::json!({
                "notificationType": "REFUND",
                "notificationUUID": "uuid-1234",
                "data": {
                    "bundleId": "com.example.clubpoker",
                    "environment": "Production",
                    "signedTransactionInfo": tx_jws,
                }
            }),
            &chain.leaf_pkcs8,
            &chain.x5c,
        );

        let jwks_url = spawn_mock_http_server(move |method, path, _headers, _body| {
            if method == "GET" && path == "/jwks" {
                MockHttpResponse {
                    status: 200,
                    content_type: "application/json",
                    body: serde_json::json!({
                        "keys": [{
                            "kty": "RSA",
                            "alg": "RS256",
                            "use": "sig",
                            "kid": "pubsub-key-1",
                            "n": TEST_RSA_N_B64,
                            "e": TEST_RSA_E_B64,
                        }]
                    })
                    .to_string(),
                }
            } else {
                MockHttpResponse {
                    status: 404,
                    content_type: "text/plain",
                    body: "not found".to_owned(),
                }
            }
        })
        .await;

        let verifier = ProductionReceiptVerifier::new(ReceiptVerifierConfig {
            apple_bundle_id: Some("com.example.clubpoker".to_owned()),
            apple_root_ca_pem: Some(chain.root_pem),
            apple_allowed_environments: vec!["Production".to_owned()],
            google_package_name: Some("com.example.clubpoker".to_owned()),
            google_pubsub_jwks_url: format!("{jwks_url}/jwks"),
            google_pubsub_audience: Some("https://api.example.com/v1/webhooks/google".to_owned()),
            google_pubsub_service_account_email: Some(
                "pubsub-push@clubpoker-test.iam.gserviceaccount.com".to_owned(),
            ),
            ..ReceiptVerifierConfig::default()
        });

        // 1. Apple Notification V2 valid REFUND.
        let apple_ok = verifier.verify_apple_notification_v2(&notif_jws).unwrap();
        assert_eq!(apple_ok.notification_type, "REFUND");
        assert_eq!(apple_ok.transaction_id, "200000055555");
        assert_eq!(apple_ok.product_id, "pack_club_125");

        // Tampered Apple payload fails with Unauthorized.
        let mut tampered_parts: Vec<String> = notif_jws.split('.').map(str::to_owned).collect();
        tampered_parts[1] = B64_URL_NO_PAD.encode(b"{}");
        let tampered_apple = verifier
            .verify_apple_notification_v2(&tampered_parts.join("."))
            .unwrap_err();
        assert!(matches!(
            tampered_apple,
            WebhookVerifyError::Unauthorized(_)
        ));

        // 2. Google Pub/Sub RTDN valid oneTimeProductNotification (REVOKED = 12) + voidedPurchaseNotification.
        let exp = now_secs() + 600;
        let oidc_jwt = sign_rsa_jwt(
            &serde_json::json!({
                "alg": "RS256",
                "kid": "pubsub-key-1",
                "typ": "JWT",
            }),
            &serde_json::json!({
                "iss": "https://accounts.google.com",
                "aud": "https://api.example.com/v1/webhooks/google",
                "email": "pubsub-push@clubpoker-test.iam.gserviceaccount.com",
                "email_verified": true,
                "exp": exp,
            }),
        );
        let auth_header = format!("Bearer {oidc_jwt}");

        let otp_data = B64_STANDARD.encode(
            serde_json::json!({
                "packageName": "com.example.clubpoker",
                "oneTimeProductNotification": {
                    "notificationType": 12,
                    "purchaseToken": "gp-tok-revoked-1",
                    "sku": "pack_starter_10",
                }
            })
            .to_string(),
        );
        let otp_body = serde_json::json!({
            "message": { "data": otp_data, "messageId": "msg-1" }
        })
        .to_string();
        let gp_ok = verifier
            .verify_google_pubsub_rtdn(Some(&auth_header), otp_body.as_bytes())
            .await
            .expect("valid Google RTDN oneTimeProductNotification");
        assert_eq!(
            gp_ok.event,
            GoogleRtdnEvent::OneTimeProduct {
                notification_type: 12,
                purchase_token: "gp-tok-revoked-1".to_owned(),
                sku: Some("pack_starter_10".to_owned()),
            }
        );

        let voided_data = B64_STANDARD.encode(
            serde_json::json!({
                "packageName": "com.example.clubpoker",
                "voidedPurchaseNotification": {
                    "purchaseToken": "gp-tok-voided-2",
                    "orderId": "GPA.5555-6666",
                }
            })
            .to_string(),
        );
        let voided_body = serde_json::json!({
            "message": { "data": voided_data, "messageId": "msg-2" }
        })
        .to_string();
        let voided_ok = verifier
            .verify_google_pubsub_rtdn(Some(&auth_header), voided_body.as_bytes())
            .await
            .expect("valid Google RTDN voidedPurchaseNotification");
        assert_eq!(
            voided_ok.event,
            GoogleRtdnEvent::VoidedPurchase {
                purchase_token: "gp-tok-voided-2".to_owned(),
                order_id: Some("GPA.5555-6666".to_owned()),
            }
        );

        // Missing auth header -> Unauthorized; wrong packageName -> BadRequest.
        let unauth = verifier
            .verify_google_pubsub_rtdn(None, voided_body.as_bytes())
            .await
            .unwrap_err();
        assert!(matches!(unauth, WebhookVerifyError::Unauthorized(_)));

        let wrong_pkg_data = B64_STANDARD.encode(
            serde_json::json!({
                "packageName": "com.other.app",
                "testNotification": { "version": "1.0" }
            })
            .to_string(),
        );
        let wrong_pkg_body = serde_json::json!({
            "message": { "data": wrong_pkg_data, "messageId": "msg-3" }
        })
        .to_string();
        let bad_req = verifier
            .verify_google_pubsub_rtdn(Some(&auth_header), wrong_pkg_body.as_bytes())
            .await
            .unwrap_err();
        assert!(matches!(bad_req, WebhookVerifyError::BadRequest(_)));
    });
}

#[test]
fn nats_wal_config_defaults_enforce_bounded_free_tier_retention() {
    let cfg = poker_infra::NatsWalConfig::default();
    assert_eq!(cfg.stream_name, "POKER_WAL");
    assert!(cfg.max_bytes > 0 && cfg.max_bytes <= 128 * 1024 * 1024);
    assert!(cfg.max_messages_per_subject > 0 && cfg.max_messages_per_subject <= 5_000);
    assert!(cfg.max_age >= std::time::Duration::from_secs(3600));
}

#[test]
fn sec22_strict_account_binding_and_subscription_webhook_parsing() {
    block_on(async {
        let chain = create_test_apple_chain();
        let owner_token = poker_infra::expected_ios_app_account_token("42");

        // 1. Apple receipt without appAccountToken: accepted when strict=false, rejected when strict=true.
        let apple_no_binding_jws = sign_apple_jws(
            &serde_json::json!({
                "transactionId": "200000077771",
                "originalTransactionId": "200000077771",
                "bundleId": "com.example.clubpoker",
                "productId": "pack_starter_10",
                "environment": "Production",
            }),
            &chain.leaf_pkcs8,
            &chain.x5c,
        );
        let apple_with_binding_jws = sign_apple_jws(
            &serde_json::json!({
                "transactionId": "200000077772",
                "originalTransactionId": "200000077772",
                "bundleId": "com.example.clubpoker",
                "productId": "pack_starter_10",
                "environment": "Production",
                "appAccountToken": owner_token,
            }),
            &chain.leaf_pkcs8,
            &chain.x5c,
        );

        let compat_verifier = ProductionReceiptVerifier::new(ReceiptVerifierConfig {
            apple_bundle_id: Some("com.example.clubpoker".to_owned()),
            apple_root_ca_pem: Some(chain.root_pem.clone()),
            apple_allowed_environments: vec!["Production".to_owned()],
            strict_iap_account_binding: false,
            ..ReceiptVerifierConfig::default()
        });
        assert!(compat_verifier
            .verify_receipt(RawReceipt {
                provider: ReceiptProvider::AppleIap,
                external_tx_id: "200000077771".to_owned(),
                owner_id: BillingUserId::new("42"),
                product_sku: "pack_starter_10".to_owned(),
                payload_token: apple_no_binding_jws.clone(),
                issued_at_secs: 1_700_000_010,
            })
            .await
            .is_ok());

        let strict_verifier = ProductionReceiptVerifier::new(ReceiptVerifierConfig {
            apple_bundle_id: Some("com.example.clubpoker".to_owned()),
            apple_root_ca_pem: Some(chain.root_pem.clone()),
            apple_allowed_environments: vec!["Production".to_owned()],
            strict_iap_account_binding: true,
            ..ReceiptVerifierConfig::default()
        });
        let missing_err = strict_verifier
            .verify_receipt(RawReceipt {
                provider: ReceiptProvider::AppleIap,
                external_tx_id: "200000077771".to_owned(),
                owner_id: BillingUserId::new("42"),
                product_sku: "pack_starter_10".to_owned(),
                payload_token: apple_no_binding_jws,
                issued_at_secs: 1_700_000_010,
            })
            .await
            .unwrap_err();
        assert!(
            format!("{missing_err}").contains("missing required appAccountToken"),
            "unexpected error: {missing_err}"
        );
        assert!(strict_verifier
            .verify_receipt(RawReceipt {
                provider: ReceiptProvider::AppleIap,
                external_tx_id: "200000077772".to_owned(),
                owner_id: BillingUserId::new("42"),
                product_sku: "pack_starter_10".to_owned(),
                payload_token: apple_with_binding_jws,
                issued_at_secs: 1_700_000_010,
            })
            .await
            .is_ok());

        // 2. Apple V2 notification extracts subtype, expiresDate, revocationDate, appAccountToken.
        let sub_tx_jws = sign_apple_jws(
            &serde_json::json!({
                "transactionId": "300000000002",
                "originalTransactionId": "300000000001",
                "bundleId": "com.example.clubpoker",
                "productId": "com.acekicker.stats.pro.monthly",
                "environment": "Production",
                "expiresDate": 1_800_000_000_000u64,
                "revocationDate": 1_799_000_000_000u64,
                "appAccountToken": owner_token,
            }),
            &chain.leaf_pkcs8,
            &chain.x5c,
        );
        let sub_notif_jws = sign_apple_jws(
            &serde_json::json!({
                "notificationType": "DID_FAIL_TO_RENEW",
                "subtype": "GRACE_PERIOD",
                "notificationUUID": "uuid-sub-grace",
                "data": {
                    "bundleId": "com.example.clubpoker",
                    "environment": "Production",
                    "signedTransactionInfo": sub_tx_jws,
                }
            }),
            &chain.leaf_pkcs8,
            &chain.x5c,
        );
        let parsed = strict_verifier
            .verify_apple_notification_v2(&sub_notif_jws)
            .expect("valid Apple subscription notification");
        assert_eq!(parsed.notification_type, "DID_FAIL_TO_RENEW");
        assert_eq!(parsed.subtype.as_deref(), Some("GRACE_PERIOD"));
        assert_eq!(
            parsed.original_transaction_id.as_deref(),
            Some("300000000001")
        );
        assert_eq!(parsed.expires_date_secs, Some(1_800_000_000));
        assert_eq!(parsed.revocation_date_secs, Some(1_799_000_000));
        assert_eq!(
            parsed.app_account_token.as_deref(),
            Some(owner_token.as_str())
        );

        // 3. Google RTDN subscriptionNotification parses into GoogleRtdnEvent::Subscription.
        let jwks_url = spawn_mock_http_server(move |method, path, _headers, _body| {
            if method == "GET" && path == "/jwks" {
                MockHttpResponse {
                    status: 200,
                    content_type: "application/json",
                    body: serde_json::json!({
                        "keys": [{
                            "kty": "RSA",
                            "alg": "RS256",
                            "use": "sig",
                            "kid": "pubsub-key-sub",
                            "n": TEST_RSA_N_B64,
                            "e": TEST_RSA_E_B64,
                        }]
                    })
                    .to_string(),
                }
            } else {
                MockHttpResponse {
                    status: 404,
                    content_type: "text/plain",
                    body: "not found".to_owned(),
                }
            }
        })
        .await;

        let gp_verifier = ProductionReceiptVerifier::new(ReceiptVerifierConfig {
            google_package_name: Some("com.example.clubpoker".to_owned()),
            google_pubsub_jwks_url: format!("{jwks_url}/jwks"),
            google_pubsub_audience: Some("https://api.example.com/v1/webhooks/google".to_owned()),
            google_pubsub_service_account_email: Some(
                "pubsub-push@clubpoker-test.iam.gserviceaccount.com".to_owned(),
            ),
            ..ReceiptVerifierConfig::default()
        });
        let oidc_jwt = sign_rsa_jwt(
            &serde_json::json!({ "alg": "RS256", "kid": "pubsub-key-sub", "typ": "JWT" }),
            &serde_json::json!({
                "iss": "https://accounts.google.com",
                "aud": "https://api.example.com/v1/webhooks/google",
                "email": "pubsub-push@clubpoker-test.iam.gserviceaccount.com",
                "email_verified": true,
                "exp": now_secs() + 600,
            }),
        );
        let sub_data = B64_STANDARD.encode(
            serde_json::json!({
                "packageName": "com.example.clubpoker",
                "subscriptionNotification": {
                    "notificationType": 12,
                    "purchaseToken": "gp-sub-tok-99",
                    "subscriptionId": "com.acekicker.stats.pro.monthly",
                }
            })
            .to_string(),
        );
        let sub_body = serde_json::json!({
            "message": { "data": sub_data, "messageId": "msg-sub-1" }
        })
        .to_string();
        let parsed_gp = gp_verifier
            .verify_google_pubsub_rtdn(Some(&format!("Bearer {oidc_jwt}")), sub_body.as_bytes())
            .await
            .expect("valid Google subscription RTDN");
        assert_eq!(
            parsed_gp.event,
            GoogleRtdnEvent::Subscription {
                notification_type: 12,
                purchase_token: "gp-sub-tok-99".to_owned(),
                subscription_id: Some("com.acekicker.stats.pro.monthly".to_owned()),
            }
        );
    });
}
