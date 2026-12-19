//! Regression test for non-ASCII UTF-8 X.509 time slicing panic in `parse_x509_time`.

use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
use base64::Engine as _;
use poker_infra::{ProductionReceiptVerifier, ReceiptVerifierConfig, WebhookVerifyError};
use ring::rand::SystemRandom;
use ring::signature::{
    EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P256_SHA256_FIXED_SIGNING,
};

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len <= 0xff {
        vec![0x81, len as u8]
    } else {
        vec![0x82, (len >> 8) as u8, (len & 0xff) as u8]
    }
}

fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend_from_slice(&der_len(value.len()));
    out.extend_from_slice(value);
    out
}

fn der_seq(items: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for it in items {
        body.extend_from_slice(it);
    }
    der_tlv(0x30, &body)
}

fn der_set(items: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for it in items {
        body.extend_from_slice(it);
    }
    der_tlv(0x31, &body)
}

fn der_int_small(v: u8) -> Vec<u8> {
    der_tlv(0x02, &[v])
}

fn der_oid(arc_bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x06, arc_bytes)
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut body = vec![0x00];
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

fn der_utf8_name(cn: &str) -> Vec<u8> {
    let oid_cn = der_oid(&[0x55, 0x04, 0x03]);
    let val = der_tlv(0x0c, cn.as_bytes());
    let atv = der_seq(&[oid_cn, val]);
    let rdn = der_set(&[atv]);
    der_seq(&[rdn])
}

fn format_utc_time(secs: u64) -> Vec<u8> {
    let days = (secs / 86400) as i64;
    let rem = secs % 86400;
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    let ss = rem % 60;
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let y = y + if m <= 2 { 1 } else { 0 };
    let s = format!("{:02}{:02}{:02}{:02}{:02}{:02}Z", y % 100, m, d, hh, mm, ss);
    der_tlv(0x17, s.as_bytes())
}

fn p256_spki(pub_bytes: &[u8]) -> Vec<u8> {
    let alg = der_seq(&[
        der_oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]),
        der_oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]),
    ]);
    der_seq(&[alg, der_bit_string(pub_bytes)])
}

fn gen_p256_asn1_pair() -> (EcdsaKeyPair, Vec<u8>) {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let kp =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap();
    (kp, pkcs8.as_ref().to_vec())
}

fn build_x509_cert_custom_validity(
    subject_cn: &str,
    issuer_cn: &str,
    subject_pub: &[u8],
    issuer_key: &EcdsaKeyPair,
    not_before_der: Vec<u8>,
    not_after_der: Vec<u8>,
    basic_constraints_ca: Option<bool>,
) -> Vec<u8> {
    let sig_alg = der_seq(&[der_oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02])]);
    let version = der_tlv(0xa0, &der_int_small(2));
    let serial = der_int_small(1);
    let issuer = der_utf8_name(issuer_cn);
    let validity = der_seq(&[not_before_der, not_after_der]);
    let subject = der_utf8_name(subject_cn);
    let spki = p256_spki(subject_pub);

    let mut tbs_items = vec![
        version,
        serial,
        sig_alg.clone(),
        issuer,
        validity,
        subject,
        spki,
    ];
    if let Some(is_ca) = basic_constraints_ca {
        let bc_val = if is_ca {
            der_seq(&[der_tlv(0x01, &[0xff])])
        } else {
            der_seq(&[])
        };
        let ext = der_seq(&[
            der_oid(&[0x55, 0x1d, 0x13]),
            der_tlv(0x01, &[0xff]),
            der_tlv(0x04, &bc_val),
        ]);
        tbs_items.push(der_tlv(0xa3, &der_seq(&[ext])));
    }

    let tbs = der_seq(&tbs_items);
    let rng = SystemRandom::new();
    let sig = issuer_key.sign(&rng, &tbs).unwrap();
    der_seq(&[tbs, sig_alg, der_bit_string(sig.as_ref())])
}

fn sign_es256_jws(
    header_json: serde_json::Value,
    payload_json: serde_json::Value,
    pkcs8_der: &[u8],
) -> String {
    let rng = SystemRandom::new();
    let fixed_kp =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8_der, &rng).unwrap();
    let h_b64 = B64_URL.encode(header_json.to_string().as_bytes());
    let p_b64 = B64_URL.encode(payload_json.to_string().as_bytes());
    let signing_input = format!("{h_b64}.{p_b64}");
    let sig = fixed_kp.sign(&rng, signing_input.as_bytes()).unwrap();
    format!("{signing_input}.{}", B64_URL.encode(sig.as_ref()))
}

#[test]
fn apple_x5c_non_ascii_utctime_and_generalizedtime_do_not_panic() {
    let now = now_secs();
    let (root_kp, _) = gen_p256_asn1_pair();
    let (inter_kp, _) = gen_p256_asn1_pair();
    let (leaf_kp, leaf_pkcs8) = gen_p256_asn1_pair();

    let nb = format_utc_time(now.saturating_sub(3600));
    let na = format_utc_time(now + 86400);

    let root_der = build_x509_cert_custom_validity(
        "Test Apple Root",
        "Test Apple Root",
        root_kp.public_key().as_ref(),
        &root_kp,
        nb.clone(),
        na.clone(),
        Some(true),
    );
    let inter_der = build_x509_cert_custom_validity(
        "Test Apple Inter",
        "Test Apple Root",
        inter_kp.public_key().as_ref(),
        &root_kp,
        nb,
        na.clone(),
        Some(true),
    );
    let root_pem = format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        B64_STD.encode(&root_der)
    );

    let verifier = ProductionReceiptVerifier::new(ReceiptVerifierConfig {
        apple_bundle_id: Some("com.clubpoker.app".to_owned()),
        apple_root_ca_pem: Some(root_pem),
        apple_allowed_environments: vec!["Production".to_owned()],
        ..Default::default()
    });

    // 13-byte UTF-8 UTCTime ending in 'Z' where index 2 splits inside '€' (E2 82 AC).
    let bad_utc_cert = build_x509_cert_custom_validity(
        "Bad UTCTime",
        "Test Apple Inter",
        leaf_kp.public_key().as_ref(),
        &inter_kp,
        der_tlv(0x17, "€010100000Z".as_bytes()),
        na.clone(),
        Some(false),
    );
    let bad_utc_jws = sign_es256_jws(
        serde_json::json!({
            "alg": "ES256",
            "x5c": [
                B64_STD.encode(&bad_utc_cert),
                B64_STD.encode(&inter_der),
                B64_STD.encode(&root_der),
            ]
        }),
        serde_json::json!({"notificationType": "REFUND"}),
        &leaf_pkcs8,
    );
    let utc_res = verifier.verify_apple_notification_v2(&bad_utc_jws);
    assert!(
        matches!(utc_res, Err(WebhookVerifyError::Unauthorized(_))),
        "non-ASCII UTCTime must return Err(Unauthorized), not panic: {utc_res:?}"
    );

    // 15-byte UTF-8 GeneralizedTime ending in 'Z' where index 4 splits inside '€'.
    let bad_gen_cert = build_x509_cert_custom_validity(
        "Bad GeneralizedTime",
        "Test Apple Inter",
        leaf_kp.public_key().as_ref(),
        &inter_kp,
        der_tlv(0x18, "20€601010000Z".as_bytes()),
        na,
        Some(false),
    );
    let bad_gen_jws = sign_es256_jws(
        serde_json::json!({
            "alg": "ES256",
            "x5c": [
                B64_STD.encode(&bad_gen_cert),
                B64_STD.encode(&inter_der),
                B64_STD.encode(&root_der),
            ]
        }),
        serde_json::json!({"notificationType": "REFUND"}),
        &leaf_pkcs8,
    );
    let gen_res = verifier.verify_apple_notification_v2(&bad_gen_jws);
    assert!(
        matches!(gen_res, Err(WebhookVerifyError::Unauthorized(_))),
        "non-ASCII GeneralizedTime must return Err(Unauthorized), not panic: {gen_res:?}"
    );
}
