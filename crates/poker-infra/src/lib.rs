//! Production infrastructure adapters for Club Poker:
//! - NATS JetStream durable regional WAL (`NatsWalStore`) and snapshot store
//! - Env/KMS master key provider (`EnvMasterKeyProvider`)
//! - NATS Core cross-node cluster event bus (`NatsClusterBus`)
//! - Redis distributed table leases, sliding-window OTP rate limits, and active device registry
//! - Google/Apple OIDC & IAP receipt verifiers + deferred India DLT SMS stub

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod nats_wal;
pub mod providers;
pub mod pubsub;
pub mod push;
pub mod redis_coord;

pub use nats_wal::{EnvMasterKeyProvider, NatsWalConfig, NatsWalStore};
pub use providers::{
    expected_android_obfuscated_account_id, expected_ios_app_account_token, GoogleRtdnEvent,
    JwksOidcVerifier, OidcVerifierConfig, ProductionReceiptVerifier, ReceiptVerifierConfig,
    StubIndiaDltSmsProvider, TwilioSmsConfig, TwilioSmsProvider, VerifiedAppleNotification,
    VerifiedGoogleRtdn, VerifiedSubscriptionReceipt, WebhookVerifyError,
};
pub use pubsub::{ClusterEvent, NatsClusterBus};
pub use push::{
    mint_apns_jwt, mint_fcm_oauth_assertion, ApnsFcmPushDispatcher, NoopPushDispatcher, PushConfig,
    PushDispatcher, PushMessage, PushOutcome, PushTarget,
};
pub use redis_coord::{RedisDeviceRegistry, RedisLeaseCoordinator, RedisOtpRateLimiter};
