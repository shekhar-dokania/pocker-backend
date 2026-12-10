//! Offline unit tests for `poker-infra` providers, KMS hex parser, and cluster event codecs.

use poker_auth::{DltConfig, SmsProviderPort};
use poker_billing::{RawReceipt, ReceiptProvider, ReceiptVerifier, UserId as BillingUserId};
use poker_infra::{
    ClusterEvent, EnvMasterKeyProvider, ProductionReceiptVerifier, ReceiptVerifierConfig,
    StubIndiaDltSmsProvider,
};
use poker_wal::{KeyId, KmsKeyProvider};

fn block_on<F: std::future::Future>(fut: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(fut)
}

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
    let verifier = ProductionReceiptVerifier::new(ReceiptVerifierConfig::default());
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
