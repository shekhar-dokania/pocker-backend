//! Production OIDC/IAP verifiers, Apple/Google webhook signature verifiers, and deferred India DLT SMS stub.

use std::fmt;
use std::io::BufReader;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::{
    STANDARD as B64_STANDARD, URL_SAFE_NO_PAD as B64_URL_NO_PAD,
};
use base64::Engine as _;
use poker_auth::{
    hex_encode, hmac_sha256, sha256, AppleRevocationEvent, AppleRevocationEventType, AuthError,
    BoxFuture as AuthBoxFuture, DltConfig, OAuthCodeExchangeRequest, OidcClaims, OidcProvider,
    OidcVerifierPort, SmsDeliveryReceipt, SmsProviderPort, SocialAuthVerifierPort, Timestamp,
};
use poker_billing::{
    BillingError, BoxFuture as BillingBoxFuture, CreditPack, RawReceipt, ReceiptProvider,
    ReceiptVerifier, VerifiedReceipt, STARTER_GRANT_CENTI_CREDITS,
};
use reqwest::Client;
use ring::rand::SystemRandom;
use ring::signature::{
    self, EcdsaKeyPair, RsaKeyPair, RsaPublicKeyComponents, UnparsedPublicKey,
    ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING,
    ECDSA_P256_SHA384_ASN1, ECDSA_P384_SHA256_ASN1, ECDSA_P384_SHA384_ASN1,
    RSA_PKCS1_2048_8192_SHA256, RSA_PKCS1_2048_8192_SHA384, RSA_PKCS1_2048_8192_SHA512,
    RSA_PKCS1_SHA256,
};
use tokio::sync::Mutex;

/// Authentic embedded Apple Root CA - G3 certificate PEM (SHA-256 fingerprint `63343ABFB89A6A03EBB57E9B3F5FA7BE7C4F5C756F3017B3A8C488C3653E9179`).
pub const APPLE_ROOT_CA_G3_PEM: &str = "\
-----BEGIN CERTIFICATE-----\n\
MIICQzCCAcmgAwIBAgIILcX8iNLFS5UwCgYIKoZIzj0EAwMwZzEbMBkGA1UEAwwS\n\
QXBwbGUgUm9vdCBDQSAtIEczMSYwJAYDVQQLDB1BcHBsZSBDZXJ0aWZpY2F0aW9u\n\
IEF1dGhvcml0eTETMBEGA1UECgwKQXBwbGUgSW5jLjELMAkGA1UEBhMCVVMwHhcN\n\
MTQwNDMwMTgxOTA2WhcNMzkwNDMwMTgxOTA2WjBnMRswGQYDVQQDDBJBcHBsZSBS\n\
b290IENBIC0gRzMxJjAkBgNVBAsMHUFwcGxlIENlcnRpZmljYXRpb24gQXV0aG9y\n\
aXR5MRMwEQYDVQQKDApBcHBsZSBJbmMuMQswCQYDVQQGEwJVUzB2MBAGByqGSM49\n\
AgEGBSuBBAAiA2IABJjpLz1AcqTtkyJygRMc3RCV8cWjTnHcFBbZDuWmBSp3ZHtf\n\
TjjTuxxEtX/1H7YyYl3J6YRbTzBPEVoA/VhYDKX1DyxNB0cTddqXl5dvMVztK517\n\
IDvYuVTZXpmkOlEKMaNCMEAwHQYDVR0OBBYEFLuw3qFYM4iapIqZ3r6966/ayySr\n\
MA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgEGMAoGCCqGSM49BAMDA2gA\n\
MGUCMQCD6cHEFl4aXTQY2e3v9GwOAEZLuN+yRhHFD/3meoyhpmvOwgPUnPWTxnS4\n\
at+qIxUCMG1mihDK1A3UT82NQz60imOlM27jbdoXt2QfyFMm+YhidDkLF1vLUagM\n\
6BgD56KyKA==\n\
-----END CERTIFICATE-----\n";

const APPLE_SANDBOX_API_BASE_URL: &str = "https://api.storekit-sandbox.itunes.apple.com";
const GOOGLE_ANDROID_PUBLISHER_SCOPE: &str = "https://www.googleapis.com/auth/androidpublisher";

/// Configuration for [`JwksOidcVerifier`].
#[derive(Clone)]
pub struct OidcVerifierConfig {
    /// Primary Google OAuth client ID (`aud` claim, legacy single-ID field).
    pub google_client_id: Option<String>,
    /// Primary Apple Services / Bundle ID (`aud` claim, legacy single-ID field).
    pub apple_client_id: Option<String>,
    /// Legacy Google tokeninfo endpoint override (kept for backwards compatibility).
    pub google_tokeninfo_url: String,
    /// Full list of accepted Google OAuth client IDs (Web + iOS + Android).
    pub google_client_ids: Vec<String>,
    /// Google Web OAuth client secret (used only when exchanging codes for the Web client ID).
    pub google_client_secret: Option<String>,
    /// Google OIDC JWKS URL (default: `https://www.googleapis.com/oauth2/v3/certs`).
    pub google_jwks_url: String,
    /// Google OAuth2 token exchange URL (default: `https://oauth2.googleapis.com/token`).
    pub google_token_url: String,
    /// Full list of accepted Apple Bundle / Services IDs (`aud` claim).
    pub apple_client_ids: Vec<String>,
    /// Apple Developer Team ID (`iss` for Apple client_secret ES256 JWT).
    pub apple_team_id: Option<String>,
    /// Sign in with Apple `.p8` Key ID (`kid` for Apple client_secret ES256 JWT).
    pub apple_auth_key_id: Option<String>,
    /// Sign in with Apple `.p8` PKCS#8 ECDSA P-256 private key PEM.
    pub apple_auth_private_key_pem: Option<String>,
    /// Apple OIDC JWKS URL (default: `https://appleid.apple.com/auth/keys`).
    pub apple_jwks_url: String,
    /// Apple OAuth2 token exchange URL (default: `https://appleid.apple.com/auth/token`).
    pub apple_token_url: String,
    /// Facebook App ID (`aud` for Limited Login OIDC & `app_id` for Graph API).
    pub facebook_app_id: Option<String>,
    /// Facebook App Secret (required for OAuth2 code exchange and Graph `debug_token` / `appsecret_proof`).
    pub facebook_app_secret: Option<String>,
    /// Facebook Limited Login OIDC JWKS URL.
    pub facebook_jwks_url: String,
    /// Facebook Graph API base URL (default: `https://graph.facebook.com/v20.0`).
    pub facebook_graph_base_url: String,
    /// Allowed clock skew in seconds for `exp` / `nbf` validation (default: `60`).
    pub clock_skew_secs: u64,
}

impl fmt::Debug for OidcVerifierConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OidcVerifierConfig")
            .field("google_client_id", &self.google_client_id)
            .field("apple_client_id", &self.apple_client_id)
            .field("google_tokeninfo_url", &self.google_tokeninfo_url)
            .field("google_client_ids", &self.google_client_ids)
            .field(
                "google_client_secret",
                &self.google_client_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("google_jwks_url", &self.google_jwks_url)
            .field("google_token_url", &self.google_token_url)
            .field("apple_client_ids", &self.apple_client_ids)
            .field("apple_team_id", &self.apple_team_id)
            .field("apple_auth_key_id", &self.apple_auth_key_id)
            .field(
                "apple_auth_private_key_pem",
                &self
                    .apple_auth_private_key_pem
                    .as_ref()
                    .map(|_| "[REDACTED]"),
            )
            .field("apple_jwks_url", &self.apple_jwks_url)
            .field("apple_token_url", &self.apple_token_url)
            .field("facebook_app_id", &self.facebook_app_id)
            .field(
                "facebook_app_secret",
                &self.facebook_app_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("facebook_jwks_url", &self.facebook_jwks_url)
            .field("facebook_graph_base_url", &self.facebook_graph_base_url)
            .field("clock_skew_secs", &self.clock_skew_secs)
            .finish()
    }
}

impl Default for OidcVerifierConfig {
    fn default() -> Self {
        Self {
            google_client_id: None,
            apple_client_id: None,
            google_tokeninfo_url: "https://oauth2.googleapis.com/tokeninfo".to_owned(),
            google_client_ids: Vec::new(),
            google_client_secret: None,
            google_jwks_url: "https://www.googleapis.com/oauth2/v3/certs".to_owned(),
            google_token_url: "https://oauth2.googleapis.com/token".to_owned(),
            apple_client_ids: Vec::new(),
            apple_team_id: None,
            apple_auth_key_id: None,
            apple_auth_private_key_pem: None,
            apple_jwks_url: "https://appleid.apple.com/auth/keys".to_owned(),
            apple_token_url: "https://appleid.apple.com/auth/token".to_owned(),
            facebook_app_id: None,
            facebook_app_secret: None,
            facebook_jwks_url: "https://www.facebook.com/.well-known/oauth/openid/jwks/".to_owned(),
            facebook_graph_base_url: "https://graph.facebook.com/v20.0".to_owned(),
            clock_skew_secs: 60,
        }
    }
}

impl OidcVerifierConfig {
    /// Returns the deduplicated list of accepted Google OAuth client IDs.
    #[must_use]
    pub fn effective_google_client_ids(&self) -> Vec<String> {
        dedup_non_empty(
            self.google_client_id
                .iter()
                .chain(self.google_client_ids.iter()),
        )
    }

    /// Returns the deduplicated list of accepted Apple Bundle / Services IDs.
    #[must_use]
    pub fn effective_apple_client_ids(&self) -> Vec<String> {
        dedup_non_empty(
            self.apple_client_id
                .iter()
                .chain(self.apple_client_ids.iter()),
        )
    }
}

fn dedup_non_empty<'a>(iter: impl Iterator<Item = &'a String>) -> Vec<String> {
    let mut out = Vec::new();
    for item in iter {
        let trimmed = item.trim();
        if !trimmed.is_empty() && !out.iter().any(|existing| existing == trimmed) {
            out.push(trimmed.to_owned());
        }
    }
    out
}

#[derive(Clone)]
enum CachedSocialJwkKey {
    Rsa { n: Vec<u8>, e: Vec<u8> },
    EcP256 { uncompressed_point: Vec<u8> },
}

#[derive(Clone)]
struct CachedSocialJwk {
    kid: Option<String>,
    alg: Option<String>,
    key: CachedSocialJwkKey,
}

#[derive(Clone)]
struct CachedSocialJwks {
    keys: Vec<CachedSocialJwk>,
    expires_at_secs: u64,
    generation: u64,
}

struct JwksSlot {
    cache: Mutex<Option<CachedSocialJwks>>,
    fetch_lock: Mutex<()>,
}

impl JwksSlot {
    fn new() -> Self {
        Self {
            cache: Mutex::new(None),
            fetch_lock: Mutex::new(()),
        }
    }
}

fn build_http_client() -> Client {
    Client::builder()
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap_or_else(|e| {
            tracing::warn!(error = %e, "failed to build reqwest client with timeouts; falling back to default");
            Client::new()
        })
}

/// Cryptographic JWKS & OAuth2/Graph social auth verifier for Google, Apple, and Facebook.
pub struct JwksOidcVerifier {
    http: Client,
    cfg: OidcVerifierConfig,
    google_jwks_slot: JwksSlot,
    apple_jwks_slot: JwksSlot,
    facebook_jwks_slot: JwksSlot,
}

impl JwksOidcVerifier {
    /// Construct a new [`JwksOidcVerifier`].
    pub fn new(cfg: OidcVerifierConfig) -> Self {
        Self {
            http: build_http_client(),
            cfg,
            google_jwks_slot: JwksSlot::new(),
            apple_jwks_slot: JwksSlot::new(),
            facebook_jwks_slot: JwksSlot::new(),
        }
    }

    fn now_secs() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    }

    async fn fetch_social_jwks(
        &self,
        provider_label: &str,
        jwks_url: &str,
        slot: &JwksSlot,
        force_refresh_after_gen: Option<u64>,
    ) -> Result<(Vec<CachedSocialJwk>, u64), AuthError> {
        let now = Self::now_secs();
        if force_refresh_after_gen.is_none() {
            let guard = slot.cache.lock().await;
            if let Some(cached) = guard.as_ref() {
                if cached.expires_at_secs > now {
                    return Ok((cached.keys.clone(), cached.generation));
                }
            }
        }

        let _fetch_guard = slot.fetch_lock.lock().await;
        let now = Self::now_secs();
        let prev_gen = {
            let guard = slot.cache.lock().await;
            if let Some(cached) = guard.as_ref() {
                if cached.expires_at_secs > now {
                    match force_refresh_after_gen {
                        None => return Ok((cached.keys.clone(), cached.generation)),
                        Some(seen_gen) if cached.generation > seen_gen => {
                            return Ok((cached.keys.clone(), cached.generation));
                        }
                        Some(_) => {}
                    }
                }
                cached.generation
            } else {
                0
            }
        };

        let resp = self.http.get(jwks_url).send().await.map_err(|e| {
            AuthError::InvalidOidcToken(format!("{provider_label} jwks fetch: {e}"))
        })?;
        if !resp.status().is_success() {
            return Err(AuthError::InvalidOidcToken(format!(
                "{provider_label} jwks returned HTTP {}",
                resp.status()
            )));
        }

        let max_age_secs = resp
            .headers()
            .get(reqwest::header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok())
            .and_then(parse_cache_control_max_age)
            .unwrap_or(300)
            .clamp(30, 86_400);

        let json: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| AuthError::InvalidOidcToken(format!("{provider_label} jwks json: {e}")))?;
        let keys_arr = json["keys"].as_array().ok_or_else(|| {
            AuthError::InvalidOidcToken(format!("{provider_label} jwks missing 'keys' array"))
        })?;

        let mut parsed = Vec::with_capacity(keys_arr.len());
        for k in keys_arr {
            let kid = k["kid"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let alg = k["alg"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            match k["kty"].as_str() {
                Some("RSA") => {
                    let (Some(n_str), Some(e_str)) = (k["n"].as_str(), k["e"].as_str()) else {
                        continue;
                    };
                    let Ok(n_raw) = B64_URL_NO_PAD.decode(n_str.trim_end_matches('=')) else {
                        continue;
                    };
                    let Ok(e_raw) = B64_URL_NO_PAD.decode(e_str.trim_end_matches('=')) else {
                        continue;
                    };
                    let (Some(n), Some(e)) =
                        (strip_leading_zeros(&n_raw), strip_leading_zeros(&e_raw))
                    else {
                        continue;
                    };
                    parsed.push(CachedSocialJwk {
                        kid,
                        alg,
                        key: CachedSocialJwkKey::Rsa { n, e },
                    });
                }
                Some("EC") if k["crv"].as_str() == Some("P-256") => {
                    let (Some(x_str), Some(y_str)) = (k["x"].as_str(), k["y"].as_str()) else {
                        continue;
                    };
                    let Ok(x_raw) = B64_URL_NO_PAD.decode(x_str.trim_end_matches('=')) else {
                        continue;
                    };
                    let Ok(y_raw) = B64_URL_NO_PAD.decode(y_str.trim_end_matches('=')) else {
                        continue;
                    };
                    if x_raw.len() > 32 || y_raw.len() > 32 {
                        continue;
                    }
                    let mut point = vec![0u8; 65];
                    point[0] = 0x04;
                    point[1 + (32 - x_raw.len())..33].copy_from_slice(&x_raw);
                    point[33 + (32 - y_raw.len())..65].copy_from_slice(&y_raw);
                    parsed.push(CachedSocialJwk {
                        kid,
                        alg,
                        key: CachedSocialJwkKey::EcP256 {
                            uncompressed_point: point,
                        },
                    });
                }
                _ => continue,
            }
        }

        if parsed.is_empty() {
            return Err(AuthError::InvalidOidcToken(format!(
                "{provider_label} jwks contained no supported RSA/EC keys"
            )));
        }

        let new_gen = prev_gen.saturating_add(1);
        let mut guard = slot.cache.lock().await;
        *guard = Some(CachedSocialJwks {
            keys: parsed.clone(),
            expires_at_secs: now.saturating_add(max_age_secs),
            generation: new_gen,
        });
        Ok((parsed, new_gen))
    }

    fn select_social_jwk<'a>(
        jwks: &'a [CachedSocialJwk],
        kid: Option<&str>,
        token_alg: &str,
    ) -> Option<&'a CachedSocialJwk> {
        let is_compatible = |k: &&CachedSocialJwk| -> bool {
            if let Some(ref jwk_alg) = k.alg {
                if jwk_alg != token_alg {
                    return false;
                }
            }
            matches!(
                (token_alg, &k.key),
                ("RS256" | "RS384" | "RS512", CachedSocialJwkKey::Rsa { .. })
                    | ("ES256", CachedSocialJwkKey::EcP256 { .. })
            )
        };

        match kid {
            Some(expected_kid) => jwks
                .iter()
                .filter(is_compatible)
                .find(|k| k.kid.as_deref() == Some(expected_kid)),
            None => {
                let mut compat = jwks.iter().filter(is_compatible);
                let first = compat.next()?;
                if compat.next().is_some() {
                    None
                } else {
                    Some(first)
                }
            }
        }
    }

    async fn verify_jws_with_jwks(
        &self,
        provider_label: &str,
        jwks_url: &str,
        slot: &JwksSlot,
        token: &str,
    ) -> Result<serde_json::Value, AuthError> {
        let parts: Vec<&str> = token.split('.').collect();
        if parts.len() != 3 || parts.iter().any(|p| p.is_empty()) {
            return Err(AuthError::InvalidOidcToken(format!(
                "malformed {provider_label} JWT structure"
            )));
        }

        let header_bytes = B64_URL_NO_PAD
            .decode(parts[0].trim_end_matches('='))
            .map_err(|e| {
                AuthError::InvalidOidcToken(format!("{provider_label} header b64: {e}"))
            })?;
        let header: serde_json::Value = serde_json::from_slice(&header_bytes).map_err(|e| {
            AuthError::InvalidOidcToken(format!("{provider_label} header json: {e}"))
        })?;

        let alg = header["alg"]
            .as_str()
            .ok_or_else(|| AuthError::InvalidOidcToken(format!("{provider_label} missing alg")))?;
        if !matches!(alg, "RS256" | "RS384" | "RS512" | "ES256") {
            return Err(AuthError::InvalidOidcToken(format!(
                "unsupported {provider_label} JWT alg '{alg}'"
            )));
        }

        let kid = header["kid"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let sig_bytes = B64_URL_NO_PAD
            .decode(parts[2].trim_end_matches('='))
            .map_err(|e| AuthError::InvalidOidcToken(format!("{provider_label} sig b64: {e}")))?;
        let signing_input = format!("{}.{}", parts[0], parts[1]);

        let (mut jwks, gen1) = self
            .fetch_social_jwks(provider_label, jwks_url, slot, None)
            .await?;
        let selected = match Self::select_social_jwk(&jwks, kid, alg) {
            Some(k) => k.clone(),
            None => {
                (jwks, _) = self
                    .fetch_social_jwks(provider_label, jwks_url, slot, Some(gen1))
                    .await?;
                Self::select_social_jwk(&jwks, kid, alg)
                    .ok_or_else(|| {
                        AuthError::InvalidOidcToken(format!(
                            "no matching {provider_label} JWKS key for alg={alg} kid={kid:?}"
                        ))
                    })?
                    .clone()
            }
        };

        match (alg, &selected.key) {
            ("RS256", CachedSocialJwkKey::Rsa { n, e }) => {
                RsaPublicKeyComponents {
                    n: n.as_slice(),
                    e: e.as_slice(),
                }
                .verify(
                    &RSA_PKCS1_2048_8192_SHA256,
                    signing_input.as_bytes(),
                    &sig_bytes,
                )
                .map_err(|_| {
                    AuthError::InvalidOidcToken(format!(
                        "{provider_label} RS256 signature verification failed"
                    ))
                })?;
            }
            ("RS384", CachedSocialJwkKey::Rsa { n, e }) => {
                RsaPublicKeyComponents {
                    n: n.as_slice(),
                    e: e.as_slice(),
                }
                .verify(
                    &RSA_PKCS1_2048_8192_SHA384,
                    signing_input.as_bytes(),
                    &sig_bytes,
                )
                .map_err(|_| {
                    AuthError::InvalidOidcToken(format!(
                        "{provider_label} RS384 signature verification failed"
                    ))
                })?;
            }
            ("RS512", CachedSocialJwkKey::Rsa { n, e }) => {
                RsaPublicKeyComponents {
                    n: n.as_slice(),
                    e: e.as_slice(),
                }
                .verify(
                    &RSA_PKCS1_2048_8192_SHA512,
                    signing_input.as_bytes(),
                    &sig_bytes,
                )
                .map_err(|_| {
                    AuthError::InvalidOidcToken(format!(
                        "{provider_label} RS512 signature verification failed"
                    ))
                })?;
            }
            ("ES256", CachedSocialJwkKey::EcP256 { uncompressed_point }) => {
                UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, uncompressed_point.as_slice())
                    .verify(signing_input.as_bytes(), &sig_bytes)
                    .map_err(|_| {
                        AuthError::InvalidOidcToken(format!(
                            "{provider_label} ES256 signature verification failed"
                        ))
                    })?;
            }
            _ => {
                return Err(AuthError::InvalidOidcToken(format!(
                    "{provider_label} JWK key type does not match alg '{alg}'"
                )));
            }
        }

        let payload_bytes = B64_URL_NO_PAD
            .decode(parts[1].trim_end_matches('='))
            .map_err(|e| {
                AuthError::InvalidOidcToken(format!("{provider_label} payload b64: {e}"))
            })?;
        serde_json::from_slice(&payload_bytes)
            .map_err(|e| AuthError::InvalidOidcToken(format!("{provider_label} payload json: {e}")))
    }

    fn validate_aud_claim(claims: &serde_json::Value, allowed_auds: &[String]) -> bool {
        if let Some(aud_str) = claims["aud"].as_str() {
            return allowed_auds.iter().any(|a| a == aud_str);
        }
        if let Some(aud_arr) = claims["aud"].as_array() {
            return aud_arr
                .iter()
                .filter_map(|v| v.as_str())
                .any(|aud_item| allowed_auds.iter().any(|a| a == aud_item));
        }
        false
    }

    fn validate_exp_and_nbf(
        &self,
        provider_label: &str,
        claims: &serde_json::Value,
        require_exp: bool,
    ) -> Result<(), AuthError> {
        let now = Self::now_secs();
        let skew = self.cfg.clock_skew_secs;

        if let Some(exp) = parse_json_timestamp(&claims["exp"]) {
            if now >= exp.saturating_add(skew) {
                return Err(AuthError::InvalidOidcToken(format!(
                    "{provider_label} token expired"
                )));
            }
        } else if require_exp {
            return Err(AuthError::InvalidOidcToken(format!(
                "{provider_label} token missing exp claim"
            )));
        }

        if let Some(nbf) = parse_json_timestamp(&claims["nbf"]) {
            if now.saturating_add(skew) < nbf {
                return Err(AuthError::InvalidOidcToken(format!(
                    "{provider_label} token not yet valid (nbf)"
                )));
            }
        }

        Ok(())
    }

    fn mint_apple_client_secret_jwt(&self, client_id: &str) -> Result<String, AuthError> {
        let team_id = non_empty_opt(self.cfg.apple_team_id.as_deref()).ok_or_else(|| {
            AuthError::InvalidOidcToken("POKER_APPLE_TEAM_ID is not configured".to_owned())
        })?;
        let key_id = non_empty_opt(self.cfg.apple_auth_key_id.as_deref()).ok_or_else(|| {
            AuthError::InvalidOidcToken("POKER_APPLE_AUTH_KEY_ID is not configured".to_owned())
        })?;
        let pem =
            non_empty_opt(self.cfg.apple_auth_private_key_pem.as_deref()).ok_or_else(|| {
                AuthError::InvalidOidcToken(
                    "POKER_APPLE_AUTH_PRIVATE_KEY_PEM is not configured".to_owned(),
                )
            })?;

        let pkcs8_der = parse_pkcs8_pem(pem).map_err(|e| {
            AuthError::InvalidOidcToken(format!("invalid Apple auth private key: {e}"))
        })?;
        let rng = SystemRandom::new();
        let key_pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &pkcs8_der, &rng)
            .map_err(|e| AuthError::InvalidOidcToken(format!("Apple ES256 key error: {e}")))?;

        let now = Self::now_secs();
        let header = serde_json::json!({
            "alg": "ES256",
            "kid": key_id,
            "typ": "JWT",
        });
        let claims = serde_json::json!({
            "iss": team_id,
            "iat": now,
            "exp": now.saturating_add(300),
            "aud": "https://appleid.apple.com",
            "sub": client_id,
        });
        let header_b64 = B64_URL_NO_PAD.encode(header.to_string().as_bytes());
        let claims_b64 = B64_URL_NO_PAD.encode(claims.to_string().as_bytes());
        let signing_input = format!("{header_b64}.{claims_b64}");

        let sig = key_pair
            .sign(&rng, signing_input.as_bytes())
            .map_err(|e| AuthError::InvalidOidcToken(format!("Apple client_secret sign: {e}")))?;
        let sig_b64 = B64_URL_NO_PAD.encode(sig.as_ref());
        Ok(format!("{signing_input}.{sig_b64}"))
    }
}

fn strip_leading_zeros(bytes: &[u8]) -> Option<Vec<u8>> {
    let first_nonzero = bytes.iter().position(|&b| b != 0)?;
    Some(bytes[first_nonzero..].to_vec())
}

fn parse_json_timestamp(val: &serde_json::Value) -> Option<u64> {
    val.as_u64()
        .or_else(|| val.as_i64().and_then(|v| u64::try_from(v).ok()))
        .or_else(|| {
            val.as_f64().and_then(|f| {
                if f.is_finite() && f >= 0.0 && f <= (i64::MAX as f64) {
                    Some(f as u64)
                } else {
                    None
                }
            })
        })
}

fn parse_boolish(val: &serde_json::Value) -> bool {
    val.as_bool()
        .or_else(|| val.as_str().map(|s| s.eq_ignore_ascii_case("true")))
        .unwrap_or(false)
}

impl SocialAuthVerifierPort for JwksOidcVerifier {
    fn verify_oidc_id_token<'a>(
        &'a self,
        provider: OidcProvider,
        id_token: &'a str,
        nonce: Option<&'a str>,
    ) -> AuthBoxFuture<'a, Result<OidcClaims, AuthError>> {
        Box::pin(async move {
            let trimmed = id_token.trim();
            if trimmed.is_empty() {
                return Err(AuthError::InvalidOidcToken(
                    "empty OIDC id_token".to_owned(),
                ));
            }

            let (provider_label, jwks_url, slot, allowed_auds) = match provider {
                OidcProvider::Google => {
                    let auds = self.cfg.effective_google_client_ids();
                    if auds.is_empty() {
                        return Err(AuthError::InvalidOidcToken(
                            "Google OAuth client ID is not configured".to_owned(),
                        ));
                    }
                    (
                        "google",
                        self.cfg.google_jwks_url.as_str(),
                        &self.google_jwks_slot,
                        auds,
                    )
                }
                OidcProvider::Apple => {
                    let auds = self.cfg.effective_apple_client_ids();
                    if auds.is_empty() {
                        return Err(AuthError::InvalidOidcToken(
                            "Apple client ID is not configured".to_owned(),
                        ));
                    }
                    (
                        "apple",
                        self.cfg.apple_jwks_url.as_str(),
                        &self.apple_jwks_slot,
                        auds,
                    )
                }
                OidcProvider::Facebook => {
                    let app_id = non_empty_opt(self.cfg.facebook_app_id.as_deref())
                        .ok_or_else(|| {
                            AuthError::InvalidOidcToken(
                                "Facebook App ID is not configured".to_owned(),
                            )
                        })?
                        .to_owned();
                    (
                        "facebook",
                        self.cfg.facebook_jwks_url.as_str(),
                        &self.facebook_jwks_slot,
                        vec![app_id],
                    )
                }
            };

            let claims = self
                .verify_jws_with_jwks(provider_label, jwks_url, slot, trimmed)
                .await?;

            let iss = claims["iss"].as_str().unwrap_or_default();
            let iss_ok = match provider {
                OidcProvider::Google => {
                    iss == "https://accounts.google.com" || iss == "accounts.google.com"
                }
                OidcProvider::Apple => iss == "https://appleid.apple.com",
                OidcProvider::Facebook => iss == "https://www.facebook.com",
            };
            if !iss_ok {
                return Err(AuthError::InvalidOidcToken(format!(
                    "invalid {provider_label} iss '{iss}'"
                )));
            }

            if !Self::validate_aud_claim(&claims, &allowed_auds) {
                return Err(AuthError::InvalidOidcToken(format!(
                    "{provider_label} token aud mismatch"
                )));
            }

            self.validate_exp_and_nbf(provider_label, &claims, true)?;

            if let Some(expected_nonce) = nonce.map(str::trim).filter(|s| !s.is_empty()) {
                let token_nonce = claims["nonce"].as_str().unwrap_or_default();
                let nonce_ok = match provider {
                    OidcProvider::Apple => {
                        let expected_sha = hex_encode(&sha256(expected_nonce.as_bytes()));
                        token_nonce == expected_nonce
                            || token_nonce.eq_ignore_ascii_case(&expected_sha)
                    }
                    OidcProvider::Google | OidcProvider::Facebook => token_nonce == expected_nonce,
                };
                if !nonce_ok {
                    return Err(AuthError::InvalidOidcToken(format!(
                        "{provider_label} token nonce mismatch"
                    )));
                }
            }

            let sub = claims["sub"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    AuthError::InvalidOidcToken(format!("missing {provider_label} sub claim"))
                })?
                .to_owned();

            let email = claims["email"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let email_verified = match provider {
                // SEC-06: Facebook does not cryptographically attest email verification for
                // cross-provider linking; never trust email presence or email_verified from FB.
                OidcProvider::Facebook => false,
                OidcProvider::Google | OidcProvider::Apple => {
                    parse_boolish(&claims["email_verified"])
                }
            };
            let display_name = claims["name"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let is_private_relay = if provider == OidcProvider::Apple {
                parse_boolish(&claims["is_private_email"])
            } else {
                false
            };

            Ok(OidcClaims {
                provider,
                subject: sub,
                email,
                email_verified,
                display_name,
                is_private_relay,
            })
        })
    }

    fn exchange_oauth_code<'a>(
        &'a self,
        provider: OidcProvider,
        request: OAuthCodeExchangeRequest<'a>,
    ) -> AuthBoxFuture<'a, Result<OidcClaims, AuthError>> {
        Box::pin(async move {
            let code = request.code.trim();
            if code.is_empty() {
                return Err(AuthError::InvalidOidcToken(
                    "empty OAuth authorization code".to_owned(),
                ));
            }

            match provider {
                OidcProvider::Google => {
                    let effective_ids = self.cfg.effective_google_client_ids();
                    if effective_ids.is_empty() {
                        return Err(AuthError::InvalidOidcToken(
                            "Google OAuth client ID is not configured".to_owned(),
                        ));
                    }
                    let primary_web_id = self
                        .cfg
                        .google_client_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .or_else(|| {
                            self.cfg
                                .google_client_ids
                                .first()
                                .map(String::as_str)
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                        })
                        .unwrap_or_else(|| effective_ids[0].as_str());

                    let exchange_client_id =
                        match request.client_id.map(str::trim).filter(|s| !s.is_empty()) {
                            Some(cid) => {
                                if !effective_ids.iter().any(|allowed| allowed == cid) {
                                    return Err(AuthError::InvalidOidcToken(format!(
                                        "unknown Google OAuth client_id '{cid}'"
                                    )));
                                }
                                cid.to_owned()
                            }
                            None => primary_web_id.to_owned(),
                        };

                    let mut form: Vec<(&str, &str)> = vec![
                        ("grant_type", "authorization_code"),
                        ("code", code),
                        ("client_id", exchange_client_id.as_str()),
                    ];
                    if let Some(verifier) = request
                        .code_verifier
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        form.push(("code_verifier", verifier));
                    }
                    if let Some(redirect) = request
                        .redirect_uri
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        form.push(("redirect_uri", redirect));
                    }
                    if exchange_client_id == primary_web_id {
                        if let Some(secret) =
                            non_empty_opt(self.cfg.google_client_secret.as_deref())
                        {
                            form.push(("client_secret", secret));
                        }
                    }

                    let resp = self
                        .http
                        .post(&self.cfg.google_token_url)
                        .form(&form)
                        .send()
                        .await
                        .map_err(|e| {
                            AuthError::InvalidOidcToken(format!("google code exchange: {e}"))
                        })?;
                    if !resp.status().is_success() {
                        return Err(AuthError::InvalidOidcToken(format!(
                            "google token endpoint rejected code (HTTP {})",
                            resp.status()
                        )));
                    }
                    let json: serde_json::Value = resp.json().await.map_err(|e| {
                        AuthError::InvalidOidcToken(format!("google token response json: {e}"))
                    })?;
                    let id_token = json["id_token"]
                        .as_str()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            AuthError::InvalidOidcToken(
                                "google token response missing id_token".to_owned(),
                            )
                        })?;
                    self.verify_oidc_id_token(OidcProvider::Google, id_token, request.nonce)
                        .await
                }
                OidcProvider::Apple => {
                    let effective_ids = self.cfg.effective_apple_client_ids();
                    if effective_ids.is_empty() {
                        return Err(AuthError::InvalidOidcToken(
                            "Apple client ID is not configured".to_owned(),
                        ));
                    }
                    let exchange_client_id =
                        match request.client_id.map(str::trim).filter(|s| !s.is_empty()) {
                            Some(cid) => {
                                if !effective_ids.iter().any(|allowed| allowed == cid) {
                                    return Err(AuthError::InvalidOidcToken(format!(
                                        "unknown Apple OAuth client_id '{cid}'"
                                    )));
                                }
                                cid.to_owned()
                            }
                            None => effective_ids[0].clone(),
                        };

                    let client_secret = self.mint_apple_client_secret_jwt(&exchange_client_id)?;
                    let mut form: Vec<(&str, &str)> = vec![
                        ("grant_type", "authorization_code"),
                        ("code", code),
                        ("client_id", exchange_client_id.as_str()),
                        ("client_secret", client_secret.as_str()),
                    ];
                    if let Some(verifier) = request
                        .code_verifier
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        form.push(("code_verifier", verifier));
                    }
                    if let Some(redirect) = request
                        .redirect_uri
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        form.push(("redirect_uri", redirect));
                    }

                    let resp = self
                        .http
                        .post(&self.cfg.apple_token_url)
                        .form(&form)
                        .send()
                        .await
                        .map_err(|e| {
                            AuthError::InvalidOidcToken(format!("apple code exchange: {e}"))
                        })?;
                    if !resp.status().is_success() {
                        return Err(AuthError::InvalidOidcToken(format!(
                            "apple token endpoint rejected code (HTTP {})",
                            resp.status()
                        )));
                    }
                    let json: serde_json::Value = resp.json().await.map_err(|e| {
                        AuthError::InvalidOidcToken(format!("apple token response json: {e}"))
                    })?;
                    let id_token = json["id_token"]
                        .as_str()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            AuthError::InvalidOidcToken(
                                "apple token response missing id_token".to_owned(),
                            )
                        })?;
                    self.verify_oidc_id_token(OidcProvider::Apple, id_token, request.nonce)
                        .await
                }
                OidcProvider::Facebook => {
                    let app_id =
                        non_empty_opt(self.cfg.facebook_app_id.as_deref()).ok_or_else(|| {
                            AuthError::InvalidOidcToken(
                                "Facebook App ID is not configured".to_owned(),
                            )
                        })?;
                    let app_secret = non_empty_opt(self.cfg.facebook_app_secret.as_deref())
                        .ok_or_else(|| {
                            AuthError::InvalidOidcToken(
                                "Facebook App Secret is not configured".to_owned(),
                            )
                        })?;

                    let base = self.cfg.facebook_graph_base_url.trim_end_matches('/');
                    let url = format!("{base}/oauth/access_token");
                    let mut query: Vec<(&str, &str)> = vec![
                        ("client_id", app_id),
                        ("client_secret", app_secret),
                        ("code", code),
                    ];
                    if let Some(redirect) = request
                        .redirect_uri
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        query.push(("redirect_uri", redirect));
                    }
                    if let Some(verifier) = request
                        .code_verifier
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        query.push(("code_verifier", verifier));
                    }

                    let resp = self
                        .http
                        .get(&url)
                        .query(&query)
                        .send()
                        .await
                        .map_err(|e| {
                            AuthError::InvalidOidcToken(format!("facebook code exchange: {e}"))
                        })?;
                    if !resp.status().is_success() {
                        return Err(AuthError::InvalidOidcToken(format!(
                            "facebook oauth token endpoint rejected code (HTTP {})",
                            resp.status()
                        )));
                    }
                    let json: serde_json::Value = resp.json().await.map_err(|e| {
                        AuthError::InvalidOidcToken(format!("facebook token response json: {e}"))
                    })?;
                    let access_token = json["access_token"]
                        .as_str()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            AuthError::InvalidOidcToken(
                                "facebook token response missing access_token".to_owned(),
                            )
                        })?;
                    self.verify_facebook_access_token(access_token).await
                }
            }
        })
    }

    fn verify_facebook_access_token<'a>(
        &'a self,
        access_token: &'a str,
    ) -> AuthBoxFuture<'a, Result<OidcClaims, AuthError>> {
        Box::pin(async move {
            let user_token = access_token.trim();
            if user_token.is_empty() {
                return Err(AuthError::InvalidOidcToken(
                    "empty Facebook access token".to_owned(),
                ));
            }
            let app_id = non_empty_opt(self.cfg.facebook_app_id.as_deref()).ok_or_else(|| {
                AuthError::InvalidOidcToken("Facebook App ID is not configured".to_owned())
            })?;
            let app_secret =
                non_empty_opt(self.cfg.facebook_app_secret.as_deref()).ok_or_else(|| {
                    AuthError::InvalidOidcToken("Facebook App Secret is not configured".to_owned())
                })?;

            let base = self.cfg.facebook_graph_base_url.trim_end_matches('/');
            let app_access_token = format!("{app_id}|{app_secret}");
            let debug_url = format!("{base}/debug_token");
            let debug_resp = self
                .http
                .get(&debug_url)
                .query(&[
                    ("input_token", user_token),
                    ("access_token", app_access_token.as_str()),
                ])
                .send()
                .await
                .map_err(|e| AuthError::InvalidOidcToken(format!("facebook debug_token: {e}")))?;
            if !debug_resp.status().is_success() {
                return Err(AuthError::InvalidOidcToken(format!(
                    "facebook debug_token rejected request (HTTP {})",
                    debug_resp.status()
                )));
            }
            let debug_json: serde_json::Value = debug_resp.json().await.map_err(|e| {
                AuthError::InvalidOidcToken(format!("facebook debug_token json: {e}"))
            })?;
            let data = &debug_json["data"];
            if data["is_valid"].as_bool() != Some(true) {
                return Err(AuthError::InvalidOidcToken(
                    "facebook debug_token reports is_valid=false".to_owned(),
                ));
            }
            let token_app_id = data["app_id"].as_str().unwrap_or_default();
            if token_app_id != app_id {
                return Err(AuthError::InvalidOidcToken(
                    "facebook debug_token app_id mismatch".to_owned(),
                ));
            }
            let now = Self::now_secs();
            if let Some(exp) = parse_json_timestamp(&data["expires_at"]) {
                if exp != 0 && exp.saturating_add(self.cfg.clock_skew_secs) <= now {
                    return Err(AuthError::InvalidOidcToken(
                        "facebook access token expired".to_owned(),
                    ));
                }
            }
            let debug_uid = data["user_id"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    AuthError::InvalidOidcToken("facebook debug_token missing user_id".to_owned())
                })?;

            let proof = hex_encode(&hmac_sha256(app_secret.as_bytes(), user_token.as_bytes()));
            let me_url = format!("{base}/me");
            let me_resp = self
                .http
                .get(&me_url)
                .query(&[
                    ("fields", "id,name,email"),
                    ("access_token", user_token),
                    ("appsecret_proof", proof.as_str()),
                ])
                .send()
                .await
                .map_err(|e| AuthError::InvalidOidcToken(format!("facebook /me: {e}")))?;
            if !me_resp.status().is_success() {
                return Err(AuthError::InvalidOidcToken(format!(
                    "facebook /me rejected token (HTTP {})",
                    me_resp.status()
                )));
            }
            let me_json: serde_json::Value = me_resp
                .json()
                .await
                .map_err(|e| AuthError::InvalidOidcToken(format!("facebook /me json: {e}")))?;
            let me_id = me_json["id"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| AuthError::InvalidOidcToken("facebook /me missing id".to_owned()))?;
            if me_id != debug_uid {
                return Err(AuthError::InvalidOidcToken(
                    "facebook /me id does not match debug_token user_id".to_owned(),
                ));
            }

            let email = me_json["email"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let display_name = me_json["name"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);

            Ok(OidcClaims {
                provider: OidcProvider::Facebook,
                subject: me_id.to_owned(),
                // SEC-06: Never infer email_verified from presence of Facebook Graph /me email.
                email_verified: false,
                email,
                display_name,
                is_private_relay: false,
            })
        })
    }

    fn verify_apple_revocation_jws<'a>(
        &'a self,
        payload: &'a str,
    ) -> AuthBoxFuture<'a, Result<AppleRevocationEvent, AuthError>> {
        Box::pin(async move {
            let trimmed = payload.trim();
            if trimmed.is_empty() {
                return Err(AuthError::InvalidOidcToken(
                    "empty Apple revocation JWS".to_owned(),
                ));
            }
            let allowed_auds = self.cfg.effective_apple_client_ids();
            if allowed_auds.is_empty() {
                return Err(AuthError::InvalidOidcToken(
                    "Apple client ID is not configured".to_owned(),
                ));
            }

            let claims = self
                .verify_jws_with_jwks(
                    "apple-revocation",
                    &self.cfg.apple_jwks_url,
                    &self.apple_jwks_slot,
                    trimmed,
                )
                .await?;

            let iss = claims["iss"].as_str().unwrap_or_default();
            if iss != "https://appleid.apple.com" {
                return Err(AuthError::InvalidOidcToken(format!(
                    "invalid Apple revocation iss '{iss}'"
                )));
            }
            if !Self::validate_aud_claim(&claims, &allowed_auds) {
                return Err(AuthError::InvalidOidcToken(
                    "Apple revocation aud mismatch".to_owned(),
                ));
            }
            self.validate_exp_and_nbf("apple-revocation", &claims, false)?;

            let events_val: serde_json::Value = match &claims["events"] {
                serde_json::Value::String(raw_json) => {
                    serde_json::from_str(raw_json).map_err(|e| {
                        AuthError::InvalidOidcToken(format!(
                            "invalid Apple events JSON string: {e}"
                        ))
                    })?
                }
                obj @ serde_json::Value::Object(_) => obj.clone(),
                _ => {
                    return Err(AuthError::InvalidOidcToken(
                        "Apple revocation payload missing events".to_owned(),
                    ));
                }
            };

            let event_type = match events_val["type"].as_str() {
                Some("consent-revoked") => AppleRevocationEventType::ConsentRevoked,
                Some("account-delete") => AppleRevocationEventType::AccountDelete,
                Some("email-disabled") => AppleRevocationEventType::EmailDisabled,
                Some("email-enabled") => AppleRevocationEventType::EmailEnabled,
                Some(other) => {
                    return Err(AuthError::InvalidOidcToken(format!(
                        "unsupported Apple revocation event type '{other}'"
                    )));
                }
                None => {
                    return Err(AuthError::InvalidOidcToken(
                        "Apple revocation events missing type".to_owned(),
                    ));
                }
            };

            let subject = events_val["sub"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    AuthError::InvalidOidcToken("Apple revocation events missing sub".to_owned())
                })?
                .to_owned();

            let raw_event_time = parse_json_timestamp(&events_val["event_time"])
                .or_else(|| parse_json_timestamp(&claims["iat"]))
                .unwrap_or_else(Self::now_secs);
            let event_secs = if raw_event_time > 10_000_000_000 {
                raw_event_time / 1000
            } else {
                raw_event_time
            };

            Ok(AppleRevocationEvent {
                subject,
                event_type,
                event_time: Timestamp::from_secs(event_secs),
            })
        })
    }
}

impl OidcVerifierPort for JwksOidcVerifier {
    fn verify_id_token<'a>(
        &'a self,
        provider: OidcProvider,
        id_token: &'a str,
    ) -> AuthBoxFuture<'a, Result<OidcClaims, AuthError>> {
        self.verify_oidc_id_token(provider, id_token, None)
    }
}

/// Configuration for [`TwilioSmsProvider`] (Twilio Programmable Messaging REST API).
#[derive(Clone)]
pub struct TwilioSmsConfig {
    /// Twilio Account SID (`AC...`).
    pub account_sid: String,
    /// Twilio Auth Token (redacted in `Debug` output).
    pub auth_token: String,
    /// Optional E.164 sender phone number (`From` parameter).
    pub from_number: Option<String>,
    /// Optional Twilio Messaging Service SID (`MG...`, `MessagingServiceSid` parameter).
    pub messaging_service_sid: Option<String>,
    /// Twilio REST API base URL (default: `"https://api.twilio.com"`).
    pub api_base_url: String,
}

impl Default for TwilioSmsConfig {
    fn default() -> Self {
        Self {
            account_sid: String::new(),
            auth_token: String::new(),
            from_number: None,
            messaging_service_sid: None,
            api_base_url: "https://api.twilio.com".to_owned(),
        }
    }
}

impl fmt::Debug for TwilioSmsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TwilioSmsConfig")
            .field("account_sid", &self.account_sid)
            .field(
                "auth_token",
                &if self.auth_token.trim().is_empty() {
                    "[EMPTY]"
                } else {
                    "[REDACTED]"
                },
            )
            .field("from_number", &self.from_number)
            .field("messaging_service_sid", &self.messaging_service_sid)
            .field("api_base_url", &self.api_base_url)
            .finish()
    }
}

/// Production SMS OTP delivery adapter backed by Twilio Programmable Messaging REST API.
pub struct TwilioSmsProvider {
    http: Client,
    cfg: TwilioSmsConfig,
}

impl TwilioSmsProvider {
    /// Constructs a new [`TwilioSmsProvider`] with explicit 5s connect / 10s request timeouts.
    #[must_use]
    pub fn new(cfg: TwilioSmsConfig) -> Self {
        Self {
            http: build_http_client(),
            cfg,
        }
    }
}

impl SmsProviderPort for TwilioSmsProvider {
    fn send_otp<'a>(
        &'a self,
        phone_e164: &'a str,
        code: &'a str,
        dlt_config: Option<&'a DltConfig>,
    ) -> AuthBoxFuture<'a, Result<SmsDeliveryReceipt, AuthError>> {
        Box::pin(async move {
            let rendered_body = if poker_auth::is_india_phone(phone_e164) {
                let dlt = dlt_config.ok_or_else(|| {
                    AuthError::DltConfigurationMissing(
                        "Indian +91 SMS requires DltConfig".to_owned(),
                    )
                })?;
                dlt.validate()?;
                dlt.render_otp_message(code)
            } else if let Some(dlt) = dlt_config {
                dlt.validate()?;
                dlt.render_otp_message(code)
            } else {
                format!("Your Ace Kicker verification code is {code}.")
            };

            let account_sid = non_empty_opt(Some(self.cfg.account_sid.as_str())).ok_or_else(|| {
                AuthError::SmsDeliveryFailed("Twilio account_sid is not configured".to_owned())
            })?;
            let auth_token = non_empty_opt(Some(self.cfg.auth_token.as_str())).ok_or_else(|| {
                AuthError::SmsDeliveryFailed("Twilio auth_token is not configured".to_owned())
            })?;
            let messaging_service_sid = non_empty_opt(self.cfg.messaging_service_sid.as_deref());
            let from_number = non_empty_opt(self.cfg.from_number.as_deref());
            if messaging_service_sid.is_none() && from_number.is_none() {
                return Err(AuthError::SmsDeliveryFailed(
                    "Twilio sender (from_number or messaging_service_sid) is not configured"
                        .to_owned(),
                ));
            }

            let mut form: Vec<(&str, &str)> = vec![
                ("To", phone_e164),
                ("Body", rendered_body.as_str()),
            ];
            if let Some(ms_sid) = messaging_service_sid {
                form.push(("MessagingServiceSid", ms_sid));
            } else if let Some(from) = from_number {
                form.push(("From", from));
            }

            let base = self.cfg.api_base_url.trim_end_matches('/');
            let url = format!(
                "{base}/2010-04-01/Accounts/{}/Messages.json",
                url_encode_segment(account_sid)
            );
            let masked_phone = poker_auth::mask_phone_e164(phone_e164);

            let resp = self
                .http
                .post(&url)
                .basic_auth(account_sid, Some(auth_token))
                .form(&form)
                .send()
                .await
                .map_err(|e| {
                    let kind = if e.is_timeout() {
                        "timeout"
                    } else if e.is_connect() {
                        "connect_error"
                    } else {
                        "request_error"
                    };
                    tracing::warn!(
                        target: "poker_auth::sms",
                        phone = %masked_phone,
                        error_kind = kind,
                        "Twilio SMS request failed"
                    );
                    AuthError::SmsDeliveryFailed(format!("Twilio SMS request failed ({kind})"))
                })?;

            let status = resp.status();
            if !status.is_success() {
                let err_json: Option<serde_json::Value> = resp.json().await.ok();
                let twilio_code = err_json.as_ref().and_then(|v| {
                    v["code"]
                        .as_i64()
                        .or_else(|| v["code"].as_u64().and_then(|n| i64::try_from(n).ok()))
                });
                tracing::warn!(
                    target: "poker_auth::sms",
                    phone = %masked_phone,
                    http_status = status.as_u16(),
                    twilio_code = ?twilio_code,
                    "Twilio SMS API rejected delivery"
                );
                let msg = match twilio_code {
                    Some(c) => format!("Twilio SMS API returned HTTP {} (code {c})", status.as_u16()),
                    None => format!("Twilio SMS API returned HTTP {}", status.as_u16()),
                };
                return Err(AuthError::SmsDeliveryFailed(msg));
            }

            let json: serde_json::Value = resp.json().await.map_err(|_| {
                tracing::warn!(
                    target: "poker_auth::sms",
                    phone = %masked_phone,
                    "Twilio SMS API returned invalid JSON"
                );
                AuthError::SmsDeliveryFailed("Twilio SMS API returned invalid JSON".to_owned())
            })?;
            let sid = json["sid"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    AuthError::SmsDeliveryFailed("Twilio SMS API response missing sid".to_owned())
                })?
                .to_owned();

            tracing::info!(
                target: "poker_auth::sms",
                phone = %masked_phone,
                message_sid = %sid,
                "Twilio SMS OTP dispatched"
            );

            Ok(SmsDeliveryReceipt {
                provider_message_id: sid,
                rendered_body,
                accepted_at: Timestamp::now(),
            })
        })
    }
}

/// Deferred India DLT SMS provider stub validating DLT entity/template rules without calling external telecom APIs yet.
#[derive(Default)]
pub struct StubIndiaDltSmsProvider;

impl SmsProviderPort for StubIndiaDltSmsProvider {
    fn send_otp<'a>(
        &'a self,
        phone_e164: &'a str,
        code: &'a str,
        dlt_config: Option<&'a DltConfig>,
    ) -> AuthBoxFuture<'a, Result<SmsDeliveryReceipt, AuthError>> {
        Box::pin(async move {
            let rendered_body = if poker_auth::is_india_phone(phone_e164) {
                let dlt = dlt_config.ok_or_else(|| {
                    AuthError::DltConfigurationMissing(
                        "Indian +91 SMS requires DltConfig".to_owned(),
                    )
                })?;
                dlt.validate()?;
                dlt.render_otp_message(code)
            } else if let Some(dlt) = dlt_config {
                dlt.validate()?;
                dlt.render_otp_message(code)
            } else {
                format!("Your Ace Kicker verification code is {code}.")
            };
            let masked = poker_auth::mask_phone_e164(phone_e164);
            let digest = hex_encode(&sha256(phone_e164.as_bytes()));
            tracing::info!(target: "poker_auth::sms", phone = %masked, "DLT SMS provider stub dispatched OTP");
            Ok(SmsDeliveryReceipt {
                provider_message_id: format!("stub-dlt-{}", &digest[..12]),
                rendered_body,
                accepted_at: Timestamp::now(),
            })
        })
    }
}

/// Configuration for [`ProductionReceiptVerifier`].
#[derive(Clone)]
pub struct ReceiptVerifierConfig {
    /// Optional Apple App Store Server API base URL override.
    pub apple_verify_url: Option<String>,
    /// Optional Google Play Developer API base URL override.
    pub google_verify_url: Option<String>,
    /// Whether deferred Web Checkout stub verification is allowed in non-prod/beta.
    pub allow_stub_web_checkout: bool,
    /// Whether `ReceiptProvider::BetaSandbox` pack top-up receipts are accepted.
    pub allow_beta_sandbox: bool,
    /// Whether Apple/Google IAP receipts are accepted without a configured verification endpoint.
    pub allow_unverified_iap: bool,
    /// Android package name for Google Play Developer API & RTDN validation.
    pub google_package_name: Option<String>,
    /// Google service account email (`iss` claim in OAuth2 JWT assertion).
    pub google_service_account_email: Option<String>,
    /// Google service account PKCS#8 RSA private key PEM for OAuth2 JWT signing.
    pub google_service_account_private_key_pem: Option<String>,
    /// Google OAuth2 token exchange endpoint URL.
    pub google_oauth_token_url: String,
    /// Google Play AndroidPublisher API base URL (overridden by `google_verify_url` if set).
    pub google_play_api_base_url: String,
    /// Google Cloud Pub/Sub OIDC JWKS URL for verifying push webhook bearer JWTs.
    pub google_pubsub_jwks_url: String,
    /// Expected `aud` claim on Google Cloud Pub/Sub OIDC push JWTs.
    pub google_pubsub_audience: Option<String>,
    /// Expected `email` claim on Google Cloud Pub/Sub OIDC push JWTs (with `email_verified == true`).
    pub google_pubsub_service_account_email: Option<String>,
    /// Expected Apple App Store bundle ID (`bundleId` claim).
    pub apple_bundle_id: Option<String>,
    /// App Store Connect API Issuer ID (`iss` claim for App Store Server API v2 JWT).
    pub apple_issuer_id: Option<String>,
    /// App Store Connect API Key ID (`kid` header for App Store Server API v2 JWT).
    pub apple_key_id: Option<String>,
    /// App Store Connect API PKCS#8 ECDSA P-256 `.p8` private key PEM.
    pub apple_private_key_pem: Option<String>,
    /// Apple App Store Server API base URL (overridden by `apple_verify_url` if set).
    pub apple_api_base_url: String,
    /// Optional PEM trust anchor override for Apple `x5c` certificate verification (defaults to embedded Apple Root CA - G3).
    pub apple_root_ca_pem: Option<String>,
    /// Allowed Apple environments (`["Production"]` by default; add `"Sandbox"` for testing/TestFlight).
    pub apple_allowed_environments: Vec<String>,
    /// When `true`, reject Apple/Google IAP receipts that omit `appAccountToken` /
    /// `obfuscatedExternalAccountId` (default `false` for `N-1` client compatibility).
    pub strict_iap_account_binding: bool,
}

impl fmt::Debug for ReceiptVerifierConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReceiptVerifierConfig")
            .field("apple_verify_url", &self.apple_verify_url)
            .field("google_verify_url", &self.google_verify_url)
            .field("allow_stub_web_checkout", &self.allow_stub_web_checkout)
            .field("allow_beta_sandbox", &self.allow_beta_sandbox)
            .field("allow_unverified_iap", &self.allow_unverified_iap)
            .field("google_package_name", &self.google_package_name)
            .field(
                "google_service_account_email",
                &self.google_service_account_email,
            )
            .field(
                "google_service_account_private_key_pem",
                &self
                    .google_service_account_private_key_pem
                    .as_ref()
                    .map(|_| "[REDACTED]"),
            )
            .field("google_oauth_token_url", &self.google_oauth_token_url)
            .field("google_play_api_base_url", &self.google_play_api_base_url)
            .field("google_pubsub_jwks_url", &self.google_pubsub_jwks_url)
            .field("google_pubsub_audience", &self.google_pubsub_audience)
            .field(
                "google_pubsub_service_account_email",
                &self.google_pubsub_service_account_email,
            )
            .field("apple_bundle_id", &self.apple_bundle_id)
            .field("apple_issuer_id", &self.apple_issuer_id)
            .field("apple_key_id", &self.apple_key_id)
            .field(
                "apple_private_key_pem",
                &self.apple_private_key_pem.as_ref().map(|_| "[REDACTED]"),
            )
            .field("apple_api_base_url", &self.apple_api_base_url)
            .field(
                "apple_root_ca_pem",
                &self.apple_root_ca_pem.as_ref().map(|_| "[PEM]"),
            )
            .field(
                "apple_allowed_environments",
                &self.apple_allowed_environments,
            )
            .field(
                "strict_iap_account_binding",
                &self.strict_iap_account_binding,
            )
            .finish()
    }
}

impl Default for ReceiptVerifierConfig {
    fn default() -> Self {
        Self {
            apple_verify_url: None,
            google_verify_url: None,
            allow_stub_web_checkout: false,
            allow_beta_sandbox: false,
            allow_unverified_iap: false,
            google_package_name: None,
            google_service_account_email: None,
            google_service_account_private_key_pem: None,
            google_oauth_token_url: "https://oauth2.googleapis.com/token".to_owned(),
            google_play_api_base_url: "https://androidpublisher.googleapis.com".to_owned(),
            google_pubsub_jwks_url: "https://www.googleapis.com/oauth2/v3/certs".to_owned(),
            google_pubsub_audience: None,
            google_pubsub_service_account_email: None,
            apple_bundle_id: None,
            apple_issuer_id: None,
            apple_key_id: None,
            apple_private_key_pem: None,
            apple_api_base_url: "https://api.storekit.itunes.apple.com".to_owned(),
            apple_root_ca_pem: None,
            apple_allowed_environments: vec!["Production".to_owned()],
            strict_iap_account_binding: false,
        }
    }
}

/// Verified Apple App Store Server Notifications V2 payload and inner transaction details.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedAppleNotification {
    /// Apple `notificationType` (e.g. `"REFUND"`, `"REVOKE"`, `"EXPIRED"`, `"DID_FAIL_TO_RENEW"`, `"DID_RENEW"`).
    pub notification_type: String,
    /// Apple `subtype` (e.g. `"GRACE_PERIOD"`, `"VOLUNTARY"`, `"BILLING_RETRY"`), if present.
    pub subtype: Option<String>,
    /// Apple `notificationUUID`, if present.
    pub notification_uuid: String,
    /// Verified `bundleId`.
    pub bundle_id: String,
    /// Verified `environment` (`"Production"` or `"Sandbox"`).
    pub environment: String,
    /// Verified inner `transactionId`.
    pub transaction_id: String,
    /// Verified inner `originalTransactionId`, if present.
    pub original_transaction_id: Option<String>,
    /// Verified inner `productId`.
    pub product_id: String,
    /// Verified inner `expiresDate` converted to epoch seconds, if present.
    pub expires_date_secs: Option<u64>,
    /// Verified inner `revocationDate` converted to epoch seconds, if present.
    pub revocation_date_secs: Option<u64>,
    /// Verified inner `appAccountToken` UUID, if present.
    pub app_account_token: Option<String>,
}

/// Result of cryptographically verifying an Apple App Store or Google Play subscription receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedSubscriptionReceipt {
    /// Store provider (`ReceiptProvider::AppleIap` or `ReceiptProvider::GooglePlay`).
    pub provider: ReceiptProvider,
    /// Canonical original transaction identifier or purchase token.
    pub original_tx_id: String,
    /// Store-verified subscription expiration timestamp (epoch seconds), if returned.
    pub expires_at_secs: Option<u64>,
}

/// Parsed Google Play Real-time Developer Notification (RTDN) event payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GoogleRtdnEvent {
    /// `oneTimeProductNotification` (e.g. `notificationType = 2` CANCELED or `12` REVOKED).
    OneTimeProduct {
        /// Notification type code (`1` = purchased, `2` = canceled, `12` = revoked, etc.).
        notification_type: i32,
        /// Purchase token identifying the order.
        purchase_token: String,
        /// Product SKU (`productId`).
        sku: Option<String>,
    },
    /// `voidedPurchaseNotification` (refund/chargeback/void).
    VoidedPurchase {
        /// Purchase token identifying the voided purchase.
        purchase_token: String,
        /// Google Play order ID, if present.
        order_id: Option<String>,
    },
    /// `subscriptionNotification` (`1` RECOVERED, `2` RENEWED, `5` ON_HOLD, `6` IN_GRACE_PERIOD,
    /// `7` RESTARTED, `10` PAUSED, `12` REVOKED, `13` EXPIRED, etc.).
    Subscription {
        /// Notification type code.
        notification_type: i32,
        /// Purchase token identifying the subscription.
        purchase_token: String,
        /// Subscription product SKU (`subscriptionId`), if present.
        subscription_id: Option<String>,
    },
    /// Any other valid signed RTDN notification (e.g. `testNotification`).
    Other {
        /// Top-level notification kind key.
        kind: String,
    },
}

/// Verified Google Cloud Pub/Sub push notification containing a Google Play RTDN payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedGoogleRtdn {
    /// Pub/Sub `message.messageId`, if present.
    pub message_id: Option<String>,
    /// Android `packageName` from `DeveloperNotification`.
    pub package_name: String,
    /// Decoded RTDN event.
    pub event: GoogleRtdnEvent,
}

/// Error returned when cryptographically verifying an Apple or Google webhook payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WebhookVerifyError {
    /// Missing/invalid signature, untrusted certificate chain, invalid JWT/OIDC claims, or missing auth config (`401 Unauthorized`).
    Unauthorized(String),
    /// Malformed JSON envelope, invalid base64 payload, or package/payload structure mismatch (`400 Bad Request`).
    BadRequest(String),
}

impl fmt::Display for WebhookVerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unauthorized(msg) => write!(f, "unauthorized webhook: {msg}"),
            Self::BadRequest(msg) => write!(f, "bad webhook request: {msg}"),
        }
    }
}

impl std::error::Error for WebhookVerifyError {}

#[derive(Clone)]
struct CachedOAuthToken {
    access_token: String,
    expires_at_secs: u64,
}

#[derive(Clone)]
struct CachedJwkRsa {
    kid: Option<String>,
    n: Vec<u8>,
    e: Vec<u8>,
}

#[derive(Clone)]
struct CachedJwks {
    keys: Vec<CachedJwkRsa>,
    expires_at_secs: u64,
}

/// Storefront IAP & Starter Grant receipt and webhook verifier implementing [`poker_billing::ReceiptVerifier`].
pub struct ProductionReceiptVerifier {
    http: Client,
    cfg: ReceiptVerifierConfig,
    google_oauth_cache: Mutex<Option<CachedOAuthToken>>,
    google_jwks_cache: Mutex<Option<CachedJwks>>,
}

impl ProductionReceiptVerifier {
    /// Construct a new [`ProductionReceiptVerifier`].
    pub fn new(cfg: ReceiptVerifierConfig) -> Self {
        Self {
            http: build_http_client(),
            cfg,
            google_oauth_cache: Mutex::new(None),
            google_jwks_cache: Mutex::new(None),
        }
    }

    fn resolve_exact_sku_credits(sku: &str) -> Option<u64> {
        CreditPack::mvp_catalog()
            .into_iter()
            .find(|p| p.sku == sku)
            .map(|p| p.centi_credits)
    }

    fn canonicalize_sku<'a>(sku: &'a str, apple_bundle_id: Option<&str>) -> &'a str {
        if let Some(bid) = apple_bundle_id.and_then(|s| non_empty_opt(Some(s))) {
            if let Some(rest) = sku.strip_prefix(bid).and_then(|r| r.strip_prefix('.')) {
                if Self::resolve_exact_sku_credits(rest).is_some() {
                    return rest;
                }
            }
        }
        if let Some(rest) = sku.strip_prefix("com.shekhardokania.clubpoker.") {
            if Self::resolve_exact_sku_credits(rest).is_some() {
                return rest;
            }
        }
        sku
    }

    fn resolve_sku_credits(sku: &str) -> Option<u64> {
        let canonical = Self::canonicalize_sku(sku, None);
        Self::resolve_exact_sku_credits(canonical)
    }

    fn now_secs() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    }

    fn trust_anchors_der(&self) -> Result<Vec<Vec<u8>>, String> {
        let pem = self
            .cfg
            .apple_root_ca_pem
            .as_deref()
            .unwrap_or(APPLE_ROOT_CA_G3_PEM);
        let mut reader = BufReader::new(pem.as_bytes());
        let certs = rustls_pemfile::certs(&mut reader)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("failed to parse Apple trust anchor PEM: {e}"))?;
        if certs.is_empty() {
            return Err("Apple trust anchor PEM contained no certificates".to_owned());
        }
        Ok(certs.into_iter().map(|c| c.to_vec()).collect())
    }

    fn is_apple_env_allowed(&self, env: &str) -> bool {
        self.cfg
            .apple_allowed_environments
            .iter()
            .any(|e| e.eq_ignore_ascii_case(env))
    }

    async fn get_google_oauth_token(&self) -> Result<String, String> {
        let now = Self::now_secs();
        {
            let guard = self.google_oauth_cache.lock().await;
            if let Some(cached) = guard.as_ref() {
                if cached.expires_at_secs > now.saturating_add(60) {
                    return Ok(cached.access_token.clone());
                }
            }
        }

        let email = non_empty_opt(self.cfg.google_service_account_email.as_deref())
            .ok_or_else(|| "google_service_account_email not configured".to_owned())?;
        let pem = non_empty_opt(self.cfg.google_service_account_private_key_pem.as_deref())
            .ok_or_else(|| "google_service_account_private_key_pem not configured".to_owned())?;

        let pkcs8_der = parse_pkcs8_pem(pem)?;
        let rsa_key = RsaKeyPair::from_pkcs8(&pkcs8_der)
            .map_err(|e| format!("invalid Google service account RSA PKCS#8 key: {e}"))?;

        let header = serde_json::json!({
            "alg": "RS256",
            "typ": "JWT",
        });
        let claims = serde_json::json!({
            "iss": email,
            "scope": GOOGLE_ANDROID_PUBLISHER_SCOPE,
            "aud": self.cfg.google_oauth_token_url,
            "iat": now,
            "exp": now.saturating_add(3600),
        });
        let header_b64 = B64_URL_NO_PAD.encode(header.to_string().as_bytes());
        let claims_b64 = B64_URL_NO_PAD.encode(claims.to_string().as_bytes());
        let signing_input = format!("{header_b64}.{claims_b64}");

        let rng = SystemRandom::new();
        let mut sig = vec![0u8; rsa_key.public().modulus_len()];
        rsa_key
            .sign(&RSA_PKCS1_SHA256, &rng, signing_input.as_bytes(), &mut sig)
            .map_err(|e| format!("failed to sign Google OAuth2 JWT: {e}"))?;
        let sig_b64 = B64_URL_NO_PAD.encode(&sig);
        let assertion = format!("{signing_input}.{sig_b64}");

        let resp = self
            .http
            .post(&self.cfg.google_oauth_token_url)
            .form(&[
                ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
                ("assertion", assertion.as_str()),
            ])
            .send()
            .await
            .map_err(|e| format!("google oauth token request error: {e}"))?;

        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(format!(
                "google oauth token exchange failed ({status}): {body}"
            ));
        }

        let json: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| format!("google oauth token response json error: {e}"))?;
        let access_token = json["access_token"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "google oauth response missing access_token".to_owned())?
            .to_owned();
        let expires_in = json["expires_in"].as_u64().unwrap_or(3600);
        let expires_at_secs = now.saturating_add(expires_in);

        let mut guard = self.google_oauth_cache.lock().await;
        *guard = Some(CachedOAuthToken {
            access_token: access_token.clone(),
            expires_at_secs,
        });
        Ok(access_token)
    }

    fn mint_apple_server_api_jwt(
        issuer_id: &str,
        key_id: &str,
        bundle_id: &str,
        private_key_pem: &str,
        now_secs: u64,
    ) -> Result<String, String> {
        let pkcs8_der = parse_pkcs8_pem(private_key_pem)?;
        let rng = SystemRandom::new();
        let key_pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &pkcs8_der, &rng)
            .map_err(|e| format!("invalid Apple ES256 PKCS#8 private key: {e}"))?;

        let header = serde_json::json!({
            "alg": "ES256",
            "kid": key_id,
            "typ": "JWT",
        });
        let claims = serde_json::json!({
            "iss": issuer_id,
            "iat": now_secs,
            "exp": now_secs.saturating_add(300),
            "aud": "appstoreconnect-v1",
            "bid": bundle_id,
        });
        let header_b64 = B64_URL_NO_PAD.encode(header.to_string().as_bytes());
        let claims_b64 = B64_URL_NO_PAD.encode(claims.to_string().as_bytes());
        let signing_input = format!("{header_b64}.{claims_b64}");

        let sig = key_pair
            .sign(&rng, signing_input.as_bytes())
            .map_err(|e| format!("failed to sign Apple App Store Server API JWT: {e}"))?;
        let sig_b64 = B64_URL_NO_PAD.encode(sig.as_ref());
        Ok(format!("{signing_input}.{sig_b64}"))
    }

    async fn fetch_google_pubsub_jwks(
        &self,
        force_refresh: bool,
    ) -> Result<Vec<CachedJwkRsa>, String> {
        let now = Self::now_secs();
        if !force_refresh {
            let guard = self.google_jwks_cache.lock().await;
            if let Some(cached) = guard.as_ref() {
                if cached.expires_at_secs > now {
                    return Ok(cached.keys.clone());
                }
            }
        }

        let resp = self
            .http
            .get(&self.cfg.google_pubsub_jwks_url)
            .send()
            .await
            .map_err(|e| format!("failed to fetch Google Pub/Sub JWKS: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!(
                "Google Pub/Sub JWKS returned HTTP {}",
                resp.status()
            ));
        }

        let max_age_secs = resp
            .headers()
            .get(reqwest::header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok())
            .and_then(parse_cache_control_max_age)
            .unwrap_or(300)
            .clamp(30, 86_400);

        let json: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| format!("invalid Google Pub/Sub JWKS JSON: {e}"))?;
        let keys_arr = json["keys"]
            .as_array()
            .ok_or_else(|| "Google Pub/Sub JWKS missing 'keys' array".to_owned())?;

        let mut parsed = Vec::with_capacity(keys_arr.len());
        for k in keys_arr {
            if k["kty"].as_str() != Some("RSA") {
                continue;
            }
            let Some(n_str) = k["n"].as_str() else {
                continue;
            };
            let Some(e_str) = k["e"].as_str() else {
                continue;
            };
            let n_raw = B64_URL_NO_PAD
                .decode(n_str.trim_end_matches('='))
                .map_err(|e| format!("invalid JWK n: {e}"))?;
            let e_raw = B64_URL_NO_PAD
                .decode(e_str.trim_end_matches('='))
                .map_err(|e| format!("invalid JWK e: {e}"))?;
            let (Some(n), Some(e)) = (strip_leading_zeros(&n_raw), strip_leading_zeros(&e_raw))
            else {
                continue;
            };
            parsed.push(CachedJwkRsa {
                kid: k["kid"].as_str().map(str::to_owned),
                n,
                e,
            });
        }
        if parsed.is_empty() {
            return Err("Google Pub/Sub JWKS contained no RSA keys".to_owned());
        }

        let mut guard = self.google_jwks_cache.lock().await;
        *guard = Some(CachedJwks {
            keys: parsed.clone(),
            expires_at_secs: now.saturating_add(max_age_secs),
        });
        Ok(parsed)
    }

    /// Cryptographically verifies an Apple App Store Server Notifications V2 `signedPayload` JWS
    /// and its inner `data.signedTransactionInfo` JWS against the configured trust anchor (`Apple Root CA - G3` by default).
    pub fn verify_apple_notification_v2(
        &self,
        signed_payload: &str,
    ) -> Result<VerifiedAppleNotification, WebhookVerifyError> {
        let expected_bundle = non_empty_opt(self.cfg.apple_bundle_id.as_deref());
        if expected_bundle.is_none() && !self.cfg.allow_unverified_iap {
            return Err(WebhookVerifyError::Unauthorized(
                "apple_bundle_id is not configured".to_owned(),
            ));
        }

        let anchors = self
            .trust_anchors_der()
            .map_err(WebhookVerifyError::Unauthorized)?;
        let now = Self::now_secs();

        let outer = verify_apple_jws(signed_payload, &anchors, now)
            .map_err(WebhookVerifyError::Unauthorized)?;

        let notification_type = outer["notificationType"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                WebhookVerifyError::Unauthorized(
                    "missing notificationType in Apple payload".to_owned(),
                )
            })?
            .to_owned();
        let notification_uuid = outer["notificationUUID"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        let subtype = outer
            .get("subtype")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        let data = outer
            .get("data")
            .and_then(|v| v.as_object())
            .ok_or_else(|| {
                WebhookVerifyError::Unauthorized("missing data object in Apple payload".to_owned())
            })?;

        let bundle_id = data
            .get("bundleId")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                WebhookVerifyError::Unauthorized(
                    "missing data.bundleId in Apple payload".to_owned(),
                )
            })?
            .to_owned();
        if let Some(expected) = expected_bundle {
            if bundle_id != expected {
                return Err(WebhookVerifyError::Unauthorized(format!(
                    "Apple notification bundleId mismatch: expected '{expected}', got '{bundle_id}'"
                )));
            }
        }

        let environment = data
            .get("environment")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                WebhookVerifyError::Unauthorized(
                    "missing data.environment in Apple payload".to_owned(),
                )
            })?
            .to_owned();
        if !self.is_apple_env_allowed(&environment) {
            return Err(WebhookVerifyError::Unauthorized(format!(
                "Apple notification environment '{environment}' is not allowed"
            )));
        }

        let Some(signed_tx_info) = data
            .get("signedTransactionInfo")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            if notification_type == "TEST" {
                return Ok(VerifiedAppleNotification {
                    notification_type,
                    subtype,
                    notification_uuid,
                    bundle_id,
                    environment,
                    transaction_id: String::new(),
                    original_transaction_id: None,
                    product_id: String::new(),
                    expires_date_secs: None,
                    revocation_date_secs: None,
                    app_account_token: None,
                });
            }
            return Err(WebhookVerifyError::Unauthorized(
                "missing data.signedTransactionInfo in Apple payload".to_owned(),
            ));
        };

        let tx_claims = verify_apple_jws(signed_tx_info, &anchors, now)
            .map_err(WebhookVerifyError::Unauthorized)?;

        let tx_bundle_id = tx_claims["bundleId"].as_str().unwrap_or_default();
        if tx_bundle_id != bundle_id {
            return Err(WebhookVerifyError::Unauthorized(
                "Apple signedTransactionInfo bundleId mismatch".to_owned(),
            ));
        }
        let tx_env = tx_claims["environment"].as_str().unwrap_or_default();
        if tx_env != environment {
            return Err(WebhookVerifyError::Unauthorized(
                "Apple signedTransactionInfo environment mismatch".to_owned(),
            ));
        }
        if let Some(expected) = expected_bundle {
            if tx_bundle_id != expected {
                return Err(WebhookVerifyError::Unauthorized(
                    "Apple signedTransactionInfo bundleId does not match configured bundleId"
                        .to_owned(),
                ));
            }
        }
        if !self.is_apple_env_allowed(tx_env) {
            return Err(WebhookVerifyError::Unauthorized(format!(
                "Apple signedTransactionInfo environment '{tx_env}' is not allowed"
            )));
        }

        let transaction_id =
            parse_apple_id_claim(&tx_claims["transactionId"]).ok_or_else(|| {
                WebhookVerifyError::Unauthorized(
                    "missing transactionId in Apple signedTransactionInfo".to_owned(),
                )
            })?;
        let original_transaction_id = parse_apple_id_claim(&tx_claims["originalTransactionId"]);
        let product_id = tx_claims["productId"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                WebhookVerifyError::Unauthorized(
                    "missing productId in Apple signedTransactionInfo".to_owned(),
                )
            })?
            .to_owned();
        let expires_date_secs = parse_epoch_millis_to_secs(&tx_claims["expiresDate"]);
        let revocation_date_secs = parse_epoch_millis_to_secs(&tx_claims["revocationDate"]);
        let app_account_token = tx_claims
            .get("appAccountToken")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        Ok(VerifiedAppleNotification {
            notification_type,
            subtype,
            notification_uuid,
            bundle_id,
            environment,
            transaction_id,
            original_transaction_id,
            product_id,
            expires_date_secs,
            revocation_date_secs,
            app_account_token,
        })
    }

    /// Cryptographically verifies a Google Cloud Pub/Sub push OIDC Bearer JWT via JWKS (`RS256`)
    /// and decodes the enclosed Google Play `DeveloperNotification` RTDN payload.
    pub async fn verify_google_pubsub_rtdn(
        &self,
        auth_header: Option<&str>,
        body: &[u8],
    ) -> Result<VerifiedGoogleRtdn, WebhookVerifyError> {
        let raw_header = auth_header.ok_or_else(|| {
            WebhookVerifyError::Unauthorized("missing Authorization header".to_owned())
        })?;
        let token = raw_header
            .strip_prefix("Bearer ")
            .or_else(|| raw_header.strip_prefix("bearer "))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| WebhookVerifyError::Unauthorized("expected Bearer token".to_owned()))?;

        let parts: Vec<&str> = token.split('.').collect();
        if parts.len() != 3 {
            return Err(WebhookVerifyError::Unauthorized(
                "malformed Pub/Sub OIDC JWT".to_owned(),
            ));
        }

        let header_bytes = B64_URL_NO_PAD.decode(parts[0]).map_err(|e| {
            WebhookVerifyError::Unauthorized(format!("invalid JWT header b64: {e}"))
        })?;
        let header_json: serde_json::Value =
            serde_json::from_slice(&header_bytes).map_err(|e| {
                WebhookVerifyError::Unauthorized(format!("invalid JWT header json: {e}"))
            })?;
        if header_json["alg"].as_str() != Some("RS256") {
            return Err(WebhookVerifyError::Unauthorized(
                "Pub/Sub OIDC JWT alg must be RS256".to_owned(),
            ));
        }
        let kid = header_json["kid"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let sig_bytes = B64_URL_NO_PAD
            .decode(parts[2])
            .map_err(|e| WebhookVerifyError::Unauthorized(format!("invalid JWT sig b64: {e}")))?;
        let signing_input = format!("{}.{}", parts[0], parts[1]);

        let mut jwks = self
            .fetch_google_pubsub_jwks(false)
            .await
            .map_err(WebhookVerifyError::Unauthorized)?;
        let matching_key = select_jwk(&jwks, kid);
        let jwk = match matching_key {
            Some(k) => k,
            None => {
                jwks = self
                    .fetch_google_pubsub_jwks(true)
                    .await
                    .map_err(WebhookVerifyError::Unauthorized)?;
                select_jwk(&jwks, kid).ok_or_else(|| {
                    WebhookVerifyError::Unauthorized(
                        "no matching RSA key in Google Pub/Sub JWKS".to_owned(),
                    )
                })?
            }
        };

        let pub_key = RsaPublicKeyComponents {
            n: jwk.n.as_slice(),
            e: jwk.e.as_slice(),
        };
        pub_key
            .verify(
                &RSA_PKCS1_2048_8192_SHA256,
                signing_input.as_bytes(),
                &sig_bytes,
            )
            .map_err(|_| {
                WebhookVerifyError::Unauthorized(
                    "Pub/Sub OIDC JWT RS256 signature verification failed".to_owned(),
                )
            })?;

        let claims_bytes = B64_URL_NO_PAD.decode(parts[1]).map_err(|e| {
            WebhookVerifyError::Unauthorized(format!("invalid JWT claims b64: {e}"))
        })?;
        let claims: serde_json::Value = serde_json::from_slice(&claims_bytes).map_err(|e| {
            WebhookVerifyError::Unauthorized(format!("invalid JWT claims json: {e}"))
        })?;

        let iss = claims["iss"].as_str().unwrap_or_default();
        if iss != "https://accounts.google.com" && iss != "accounts.google.com" {
            return Err(WebhookVerifyError::Unauthorized(format!(
                "invalid Pub/Sub OIDC iss '{iss}'"
            )));
        }

        let now = Self::now_secs();
        let exp = claims["exp"].as_u64().ok_or_else(|| {
            WebhookVerifyError::Unauthorized("missing exp in Pub/Sub OIDC JWT".to_owned())
        })?;
        if exp <= now {
            return Err(WebhookVerifyError::Unauthorized(
                "expired Pub/Sub OIDC JWT".to_owned(),
            ));
        }

        if let Some(expected_aud) = non_empty_opt(self.cfg.google_pubsub_audience.as_deref()) {
            let aud = claims["aud"].as_str().unwrap_or_default();
            if aud != expected_aud {
                return Err(WebhookVerifyError::Unauthorized(
                    "Pub/Sub OIDC JWT aud mismatch".to_owned(),
                ));
            }
        } else if !self.cfg.allow_unverified_iap {
            return Err(WebhookVerifyError::Unauthorized(
                "google_pubsub_audience is not configured".to_owned(),
            ));
        }

        if let Some(expected_email) =
            non_empty_opt(self.cfg.google_pubsub_service_account_email.as_deref())
        {
            let email = claims["email"].as_str().unwrap_or_default();
            let email_verified = claims["email_verified"].as_bool().unwrap_or(false);
            if email != expected_email || !email_verified {
                return Err(WebhookVerifyError::Unauthorized(
                    "Pub/Sub OIDC JWT email or email_verified mismatch".to_owned(),
                ));
            }
        } else if !self.cfg.allow_unverified_iap {
            tracing::warn!(
                "POKER_GOOGLE_PUBSUB_SERVICE_ACCOUNT_EMAIL is unset in production; Pub/Sub JWT email claim is not pinned"
            );
        }

        let envelope: serde_json::Value = serde_json::from_slice(body)
            .map_err(|e| WebhookVerifyError::BadRequest(format!("invalid Pub/Sub JSON: {e}")))?;
        let message = envelope
            .get("message")
            .and_then(|v| v.as_object())
            .ok_or_else(|| {
                WebhookVerifyError::BadRequest("Pub/Sub payload missing 'message'".to_owned())
            })?;
        let message_id = message
            .get("messageId")
            .and_then(|v| v.as_str())
            .map(str::to_owned);
        let data_b64 = message
            .get("data")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                WebhookVerifyError::BadRequest("Pub/Sub message missing 'data'".to_owned())
            })?;
        let data_bytes = B64_STANDARD.decode(data_b64).map_err(|e| {
            WebhookVerifyError::BadRequest(format!("invalid base64 in Pub/Sub message.data: {e}"))
        })?;
        let dev_notif: serde_json::Value = serde_json::from_slice(&data_bytes).map_err(|e| {
            WebhookVerifyError::BadRequest(format!("invalid DeveloperNotification JSON: {e}"))
        })?;

        let package_name = dev_notif["packageName"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                WebhookVerifyError::BadRequest(
                    "DeveloperNotification missing packageName".to_owned(),
                )
            })?
            .to_owned();
        if let Some(expected_pkg) = non_empty_opt(self.cfg.google_package_name.as_deref()) {
            if package_name != expected_pkg {
                return Err(WebhookVerifyError::BadRequest(format!(
                    "packageName mismatch: expected '{expected_pkg}', got '{package_name}'"
                )));
            }
        }

        let event = if let Some(otp) = dev_notif
            .get("oneTimeProductNotification")
            .and_then(|v| v.as_object())
        {
            let notification_type = otp
                .get("notificationType")
                .and_then(|v| v.as_i64())
                .and_then(|n| i32::try_from(n).ok())
                .ok_or_else(|| {
                    WebhookVerifyError::BadRequest(
                        "oneTimeProductNotification missing notificationType".to_owned(),
                    )
                })?;
            let purchase_token = otp
                .get("purchaseToken")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    WebhookVerifyError::BadRequest(
                        "oneTimeProductNotification missing purchaseToken".to_owned(),
                    )
                })?
                .to_owned();
            let sku = otp
                .get("sku")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            GoogleRtdnEvent::OneTimeProduct {
                notification_type,
                purchase_token,
                sku,
            }
        } else if let Some(voided) = dev_notif
            .get("voidedPurchaseNotification")
            .and_then(|v| v.as_object())
        {
            let purchase_token = voided
                .get("purchaseToken")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    WebhookVerifyError::BadRequest(
                        "voidedPurchaseNotification missing purchaseToken".to_owned(),
                    )
                })?
                .to_owned();
            let order_id = voided
                .get("orderId")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            GoogleRtdnEvent::VoidedPurchase {
                purchase_token,
                order_id,
            }
        } else if let Some(sub) = dev_notif
            .get("subscriptionNotification")
            .and_then(|v| v.as_object())
        {
            let notification_type = sub
                .get("notificationType")
                .and_then(|v| v.as_i64())
                .and_then(|n| i32::try_from(n).ok())
                .ok_or_else(|| {
                    WebhookVerifyError::BadRequest(
                        "subscriptionNotification missing notificationType".to_owned(),
                    )
                })?;
            let purchase_token = sub
                .get("purchaseToken")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    WebhookVerifyError::BadRequest(
                        "subscriptionNotification missing purchaseToken".to_owned(),
                    )
                })?
                .to_owned();
            let subscription_id = sub
                .get("subscriptionId")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            GoogleRtdnEvent::Subscription {
                notification_type,
                purchase_token,
                subscription_id,
            }
        } else if dev_notif.get("testNotification").is_some() {
            GoogleRtdnEvent::Other {
                kind: "testNotification".to_owned(),
            }
        } else {
            GoogleRtdnEvent::Other {
                kind: "unknown".to_owned(),
            }
        };

        Ok(VerifiedGoogleRtdn {
            message_id,
            package_name,
            event,
        })
    }

    async fn verify_google_play_receipt(
        &self,
        raw: &RawReceipt,
    ) -> Result<(String, u64), BillingError> {
        let pkg = non_empty_opt(self.cfg.google_package_name.as_deref());
        let sa_email = non_empty_opt(self.cfg.google_service_account_email.as_deref());
        let sa_pem = non_empty_opt(self.cfg.google_service_account_private_key_pem.as_deref());

        if let (Some(package_name), Some(_email), Some(_pem)) = (pkg, sa_email, sa_pem) {
            let access_token = self.get_google_oauth_token().await.map_err(|reason| {
                BillingError::InvalidReceipt {
                    provider: raw.provider,
                    reason,
                }
            })?;

            let base_url = self
                .cfg
                .google_verify_url
                .as_deref()
                .unwrap_or(&self.cfg.google_play_api_base_url)
                .trim_end_matches('/');
            let url = format!(
                "{base_url}/androidpublisher/v3/applications/{}/purchases/products/{}/tokens/{}",
                url_encode_segment(package_name),
                url_encode_segment(&raw.product_sku),
                url_encode_segment(&raw.payload_token),
            );

            let resp = self
                .http
                .get(&url)
                .bearer_auth(&access_token)
                .send()
                .await
                .map_err(|e| BillingError::InvalidReceipt {
                    provider: raw.provider,
                    reason: format!("google play api error: {e}"),
                })?;

            if !resp.status().is_success() {
                return Err(BillingError::InvalidReceipt {
                    provider: raw.provider,
                    reason: format!("google play api rejected token (HTTP {})", resp.status()),
                });
            }

            let json: serde_json::Value =
                resp.json()
                    .await
                    .map_err(|e| BillingError::InvalidReceipt {
                        provider: raw.provider,
                        reason: format!("google play response json error: {e}"),
                    })?;

            if json["purchaseState"].as_i64() != Some(0) {
                return Err(BillingError::InvalidReceipt {
                    provider: raw.provider,
                    reason: "google play purchaseState is not purchased (0)".to_owned(),
                });
            }

            if let Some(resp_sku) = json.get("productId").and_then(|v| v.as_str()) {
                if resp_sku != raw.product_sku {
                    return Err(BillingError::InvalidReceipt {
                        provider: raw.provider,
                        reason: format!(
                            "google play productId mismatch: expected '{}', got '{resp_sku}'",
                            raw.product_sku
                        ),
                    });
                }
            }

            self.validate_google_account_binding(&json, raw)?;

            let order_id = json["orderId"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty());

            let canonical_tx_id = match order_id {
                Some(oid) => {
                    if raw.external_tx_id != oid && raw.external_tx_id != raw.payload_token {
                        return Err(BillingError::InvalidReceipt {
                            provider: raw.provider,
                            reason:
                                "google play external_tx_id does not match orderId or purchaseToken"
                                    .to_owned(),
                        });
                    }
                    oid.to_owned()
                }
                None => {
                    if raw.external_tx_id != raw.payload_token {
                        return Err(BillingError::InvalidReceipt {
                            provider: raw.provider,
                            reason: "google play external_tx_id must match purchaseToken when orderId is absent"
                                .to_owned(),
                        });
                    }
                    raw.external_tx_id.clone()
                }
            };

            let credits = Self::resolve_sku_credits(&raw.product_sku).ok_or_else(|| {
                BillingError::InvalidReceipt {
                    provider: raw.provider,
                    reason: format!("unknown SKU '{}'", raw.product_sku),
                }
            })?;
            return Ok((canonical_tx_id, credits));
        }

        if self.cfg.allow_unverified_iap {
            let credits = Self::resolve_sku_credits(&raw.product_sku).ok_or_else(|| {
                BillingError::InvalidReceipt {
                    provider: raw.provider,
                    reason: format!("unknown SKU '{}'", raw.product_sku),
                }
            })?;
            return Ok((raw.external_tx_id.clone(), credits));
        }

        Err(BillingError::InvalidReceipt {
            provider: raw.provider,
            reason: "store verification endpoint not configured".to_owned(),
        })
    }

    async fn verify_apple_iap_receipt(
        &self,
        raw: &RawReceipt,
    ) -> Result<(String, u64), BillingError> {
        let bundle_id = non_empty_opt(self.cfg.apple_bundle_id.as_deref());
        let issuer_id = non_empty_opt(self.cfg.apple_issuer_id.as_deref());
        let key_id = non_empty_opt(self.cfg.apple_key_id.as_deref());
        let priv_pem = non_empty_opt(self.cfg.apple_private_key_pem.as_deref());

        let now = Self::now_secs();

        if let (Some(bid), Some(iss), Some(kid), Some(pem)) =
            (bundle_id, issuer_id, key_id, priv_pem)
        {
            let anchors =
                self.trust_anchors_der()
                    .map_err(|reason| BillingError::InvalidReceipt {
                        provider: raw.provider,
                        reason,
                    })?;

            let jwt =
                Self::mint_apple_server_api_jwt(iss, kid, bid, pem, now).map_err(|reason| {
                    BillingError::InvalidReceipt {
                        provider: raw.provider,
                        reason,
                    }
                })?;

            let encoded_tx = url_encode_segment(&raw.external_tx_id);
            let resp = if let Some(override_url) =
                non_empty_opt(self.cfg.apple_verify_url.as_deref())
            {
                let url = format!(
                    "{}/inApps/v1/transactions/{encoded_tx}",
                    override_url.trim_end_matches('/')
                );
                self.http
                    .get(&url)
                    .bearer_auth(&jwt)
                    .send()
                    .await
                    .map_err(|e| BillingError::InvalidReceipt {
                        provider: raw.provider,
                        reason: format!("apple store api error: {e}"),
                    })?
            } else {
                let payload_claims_sandbox = peek_jws_environment(&raw.payload_token)
                    .is_some_and(|env| env.eq_ignore_ascii_case("Sandbox"))
                    && self.is_apple_env_allowed("Sandbox");
                let primary_base = if payload_claims_sandbox {
                    APPLE_SANDBOX_API_BASE_URL
                } else {
                    self.cfg.apple_api_base_url.trim_end_matches('/')
                };
                let primary_url = format!("{primary_base}/inApps/v1/transactions/{encoded_tx}");
                let mut res = self
                    .http
                    .get(&primary_url)
                    .bearer_auth(&jwt)
                    .send()
                    .await
                    .map_err(|e| BillingError::InvalidReceipt {
                        provider: raw.provider,
                        reason: format!("apple store api error: {e}"),
                    })?;

                if !payload_claims_sandbox
                    && matches!(
                        res.status(),
                        reqwest::StatusCode::NOT_FOUND | reqwest::StatusCode::UNAUTHORIZED
                    )
                    && self.is_apple_env_allowed("Sandbox")
                {
                    let sandbox_url =
                        format!("{APPLE_SANDBOX_API_BASE_URL}/inApps/v1/transactions/{encoded_tx}");
                    res = self
                        .http
                        .get(&sandbox_url)
                        .bearer_auth(&jwt)
                        .send()
                        .await
                        .map_err(|e| BillingError::InvalidReceipt {
                            provider: raw.provider,
                            reason: format!("apple sandbox api error: {e}"),
                        })?;
                }
                res
            };

            if !resp.status().is_success() {
                return Err(BillingError::InvalidReceipt {
                    provider: raw.provider,
                    reason: format!(
                        "apple store api rejected transaction (HTTP {})",
                        resp.status()
                    ),
                });
            }

            let body: serde_json::Value =
                resp.json()
                    .await
                    .map_err(|e| BillingError::InvalidReceipt {
                        provider: raw.provider,
                        reason: format!("apple store api json error: {e}"),
                    })?;
            let signed_tx_info = body["signedTransactionInfo"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| BillingError::InvalidReceipt {
                    provider: raw.provider,
                    reason: "apple response missing signedTransactionInfo".to_owned(),
                })?;

            let claims = verify_apple_jws(signed_tx_info, &anchors, now).map_err(|reason| {
                BillingError::InvalidReceipt {
                    provider: raw.provider,
                    reason,
                }
            })?;
            self.validate_apple_tx_claims(&claims, bid, raw)?;

            if is_three_part_jws(&raw.payload_token) {
                let payload_claims =
                    verify_apple_jws(&raw.payload_token, &anchors, now).map_err(|reason| {
                        BillingError::InvalidReceipt {
                            provider: raw.provider,
                            reason: format!("invalid payload_token JWS: {reason}"),
                        }
                    })?;
                self.validate_apple_tx_claims(&payload_claims, bid, raw)?;
            }

            let credits = Self::resolve_sku_credits(&raw.product_sku).ok_or_else(|| {
                BillingError::InvalidReceipt {
                    provider: raw.provider,
                    reason: format!("unknown SKU '{}'", raw.product_sku),
                }
            })?;
            return Ok((raw.external_tx_id.clone(), credits));
        }

        if let Some(bid) = bundle_id {
            if is_three_part_jws(&raw.payload_token) {
                let anchors =
                    self.trust_anchors_der()
                        .map_err(|reason| BillingError::InvalidReceipt {
                            provider: raw.provider,
                            reason,
                        })?;
                let claims =
                    verify_apple_jws(&raw.payload_token, &anchors, now).map_err(|reason| {
                        BillingError::InvalidReceipt {
                            provider: raw.provider,
                            reason,
                        }
                    })?;
                self.validate_apple_tx_claims(&claims, bid, raw)?;
                let credits = Self::resolve_sku_credits(&raw.product_sku).ok_or_else(|| {
                    BillingError::InvalidReceipt {
                        provider: raw.provider,
                        reason: format!("unknown SKU '{}'", raw.product_sku),
                    }
                })?;
                return Ok((raw.external_tx_id.clone(), credits));
            }
        }

        if self.cfg.allow_unverified_iap {
            let credits = Self::resolve_sku_credits(&raw.product_sku).ok_or_else(|| {
                BillingError::InvalidReceipt {
                    provider: raw.provider,
                    reason: format!("unknown SKU '{}'", raw.product_sku),
                }
            })?;
            return Ok((raw.external_tx_id.clone(), credits));
        }

        Err(BillingError::InvalidReceipt {
            provider: raw.provider,
            reason: "store verification endpoint not configured".to_owned(),
        })
    }

    fn validate_apple_tx_claims(
        &self,
        claims: &serde_json::Value,
        expected_bundle_id: &str,
        raw: &RawReceipt,
    ) -> Result<(), BillingError> {
        let bundle_id = claims["bundleId"].as_str().unwrap_or_default();
        if bundle_id != expected_bundle_id {
            return Err(BillingError::InvalidReceipt {
                provider: raw.provider,
                reason: format!(
                    "apple bundleId mismatch: expected '{expected_bundle_id}', got '{bundle_id}'"
                ),
            });
        }
        let product_id = claims["productId"].as_str().unwrap_or_default();
        let expected_canonical = Self::canonicalize_sku(&raw.product_sku, Some(expected_bundle_id));
        let claimed_canonical = Self::canonicalize_sku(product_id, Some(expected_bundle_id));
        if product_id.is_empty() || claimed_canonical != expected_canonical {
            return Err(BillingError::InvalidReceipt {
                provider: raw.provider,
                reason: format!(
                    "apple productId mismatch: expected '{}', got '{product_id}'",
                    raw.product_sku
                ),
            });
        }
        let tx_id_owned;
        let tx_id = if let Some(s) = claims["transactionId"].as_str() {
            s
        } else if let Some(n) = claims["transactionId"].as_u64() {
            tx_id_owned = n.to_string();
            tx_id_owned.as_str()
        } else {
            ""
        };
        if tx_id != raw.external_tx_id {
            return Err(BillingError::InvalidReceipt {
                provider: raw.provider,
                reason: format!(
                    "apple transactionId mismatch: expected '{}', got '{tx_id}'",
                    raw.external_tx_id
                ),
            });
        }
        let env = claims["environment"].as_str().unwrap_or_default();
        if !self.is_apple_env_allowed(env) {
            return Err(BillingError::InvalidReceipt {
                provider: raw.provider,
                reason: format!("apple environment '{env}' is not allowed"),
            });
        }
        if let Some(rev) = claims.get("revocationDate") {
            if !rev.is_null() {
                return Err(BillingError::InvalidReceipt {
                    provider: raw.provider,
                    reason: "apple transaction has been revoked".to_owned(),
                });
            }
        }
        if let Some(app_account_token) = claims
            .get("appAccountToken")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let expected = expected_ios_app_account_token(raw.owner_id.as_str());
            if !constant_time_str_eq(&app_account_token.to_ascii_lowercase(), &expected) {
                return Err(BillingError::InvalidReceipt {
                    provider: raw.provider,
                    reason: "apple appAccountToken does not match authenticated user".to_owned(),
                });
            }
        } else if self.cfg.strict_iap_account_binding {
            return Err(BillingError::InvalidReceipt {
                provider: raw.provider,
                reason: "apple transaction missing required appAccountToken".to_owned(),
            });
        }
        Ok(())
    }

    fn validate_google_account_binding(
        &self,
        json: &serde_json::Value,
        raw: &RawReceipt,
    ) -> Result<(), BillingError> {
        if let Some(obfuscated) = json
            .get("obfuscatedExternalAccountId")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let expected = expected_android_obfuscated_account_id(raw.owner_id.as_str());
            if !constant_time_str_eq(&obfuscated.to_ascii_lowercase(), &expected) {
                return Err(BillingError::InvalidReceipt {
                    provider: raw.provider,
                    reason:
                        "google play obfuscatedExternalAccountId does not match authenticated user"
                            .to_owned(),
                });
            }
        } else if self.cfg.strict_iap_account_binding {
            return Err(BillingError::InvalidReceipt {
                provider: raw.provider,
                reason: "google play receipt missing required obfuscatedExternalAccountId"
                    .to_owned(),
            });
        }
        Ok(())
    }

    /// Cryptographically verifies an Apple App Store or Google Play subscription receipt,
    /// enforcing store signatures, bundle/package IDs, SKU matching, and `appAccountToken` /
    /// `obfuscatedExternalAccountId` account binding (including `strict_iap_account_binding`).
    pub async fn verify_subscription_receipt(
        &self,
        raw: RawReceipt,
    ) -> Result<VerifiedSubscriptionReceipt, BillingError> {
        if raw.payload_token.trim().is_empty() {
            return Err(BillingError::InvalidReceipt {
                provider: raw.provider,
                reason: "missing payload_token".to_owned(),
            });
        }

        match raw.provider {
            ReceiptProvider::AppleIap => self.verify_apple_subscription_receipt(&raw).await,
            ReceiptProvider::GooglePlay => self.verify_google_subscription_receipt(&raw).await,
            other => Err(BillingError::InvalidReceipt {
                provider: other,
                reason: "subscription verification supports only AppleIap or GooglePlay".to_owned(),
            }),
        }
    }

    async fn verify_apple_subscription_receipt(
        &self,
        raw: &RawReceipt,
    ) -> Result<VerifiedSubscriptionReceipt, BillingError> {
        let bundle_id = non_empty_opt(self.cfg.apple_bundle_id.as_deref());
        let issuer_id = non_empty_opt(self.cfg.apple_issuer_id.as_deref());
        let key_id = non_empty_opt(self.cfg.apple_key_id.as_deref());
        let priv_pem = non_empty_opt(self.cfg.apple_private_key_pem.as_deref());
        let now = Self::now_secs();

        if let (Some(bid), Some(iss), Some(kid), Some(pem)) =
            (bundle_id, issuer_id, key_id, priv_pem)
        {
            if raw.external_tx_id.trim().is_empty() {
                return Err(BillingError::InvalidReceipt {
                    provider: raw.provider,
                    reason: "missing external_tx_id for Apple Store Server API lookup".to_owned(),
                });
            }
            let anchors =
                self.trust_anchors_der()
                    .map_err(|reason| BillingError::InvalidReceipt {
                        provider: raw.provider,
                        reason,
                    })?;
            let jwt =
                Self::mint_apple_server_api_jwt(iss, kid, bid, pem, now).map_err(|reason| {
                    BillingError::InvalidReceipt {
                        provider: raw.provider,
                        reason,
                    }
                })?;

            let encoded_tx = url_encode_segment(&raw.external_tx_id);
            let resp = if let Some(override_url) =
                non_empty_opt(self.cfg.apple_verify_url.as_deref())
            {
                let url = format!(
                    "{}/inApps/v1/transactions/{encoded_tx}",
                    override_url.trim_end_matches('/')
                );
                self.http
                    .get(&url)
                    .bearer_auth(&jwt)
                    .send()
                    .await
                    .map_err(|e| BillingError::InvalidReceipt {
                        provider: raw.provider,
                        reason: format!("apple store api error: {e}"),
                    })?
            } else {
                let payload_claims_sandbox = peek_jws_environment(&raw.payload_token)
                    .is_some_and(|env| env.eq_ignore_ascii_case("Sandbox"))
                    && self.is_apple_env_allowed("Sandbox");
                let primary_base = if payload_claims_sandbox {
                    APPLE_SANDBOX_API_BASE_URL
                } else {
                    self.cfg.apple_api_base_url.trim_end_matches('/')
                };
                let primary_url = format!("{primary_base}/inApps/v1/transactions/{encoded_tx}");
                let mut res = self
                    .http
                    .get(&primary_url)
                    .bearer_auth(&jwt)
                    .send()
                    .await
                    .map_err(|e| BillingError::InvalidReceipt {
                        provider: raw.provider,
                        reason: format!("apple store api error: {e}"),
                    })?;

                if !payload_claims_sandbox
                    && matches!(
                        res.status(),
                        reqwest::StatusCode::NOT_FOUND | reqwest::StatusCode::UNAUTHORIZED
                    )
                    && self.is_apple_env_allowed("Sandbox")
                {
                    let sandbox_url =
                        format!("{APPLE_SANDBOX_API_BASE_URL}/inApps/v1/transactions/{encoded_tx}");
                    res = self
                        .http
                        .get(&sandbox_url)
                        .bearer_auth(&jwt)
                        .send()
                        .await
                        .map_err(|e| BillingError::InvalidReceipt {
                            provider: raw.provider,
                            reason: format!("apple sandbox api error: {e}"),
                        })?;
                }
                res
            };

            if !resp.status().is_success() {
                return Err(BillingError::InvalidReceipt {
                    provider: raw.provider,
                    reason: format!(
                        "apple store api rejected transaction (HTTP {})",
                        resp.status()
                    ),
                });
            }

            let body: serde_json::Value =
                resp.json()
                    .await
                    .map_err(|e| BillingError::InvalidReceipt {
                        provider: raw.provider,
                        reason: format!("apple store api json error: {e}"),
                    })?;
            let signed_tx_info = body["signedTransactionInfo"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| BillingError::InvalidReceipt {
                    provider: raw.provider,
                    reason: "apple response missing signedTransactionInfo".to_owned(),
                })?;

            let claims = verify_apple_jws(signed_tx_info, &anchors, now).map_err(|reason| {
                BillingError::InvalidReceipt {
                    provider: raw.provider,
                    reason,
                }
            })?;
            self.validate_apple_tx_claims(&claims, bid, raw)?;

            if is_three_part_jws(&raw.payload_token) {
                let payload_claims =
                    verify_apple_jws(&raw.payload_token, &anchors, now).map_err(|reason| {
                        BillingError::InvalidReceipt {
                            provider: raw.provider,
                            reason: format!("invalid payload_token JWS: {reason}"),
                        }
                    })?;
                self.validate_apple_tx_claims(&payload_claims, bid, raw)?;
            }

            let original_tx_id = parse_apple_id_claim(&claims["originalTransactionId"])
                .unwrap_or_else(|| raw.external_tx_id.clone());
            let expires_at_secs = parse_epoch_millis_to_secs(&claims["expiresDate"]);
            return Ok(VerifiedSubscriptionReceipt {
                provider: raw.provider,
                original_tx_id,
                expires_at_secs,
            });
        }

        if let Some(bid) = bundle_id {
            if is_three_part_jws(&raw.payload_token) {
                let anchors =
                    self.trust_anchors_der()
                        .map_err(|reason| BillingError::InvalidReceipt {
                            provider: raw.provider,
                            reason,
                        })?;
                let claims =
                    verify_apple_jws(&raw.payload_token, &anchors, now).map_err(|reason| {
                        BillingError::InvalidReceipt {
                            provider: raw.provider,
                            reason,
                        }
                    })?;
                let mut check_raw = raw.clone();
                if check_raw.external_tx_id.trim().is_empty() {
                    if let Some(tx_id) = parse_apple_id_claim(&claims["transactionId"]) {
                        check_raw.external_tx_id = tx_id;
                    }
                }
                self.validate_apple_tx_claims(&claims, bid, &check_raw)?;
                let original_tx_id = parse_apple_id_claim(&claims["originalTransactionId"])
                    .or_else(|| parse_apple_id_claim(&claims["transactionId"]))
                    .unwrap_or_else(|| check_raw.external_tx_id.clone());
                let expires_at_secs = parse_epoch_millis_to_secs(&claims["expiresDate"]);
                return Ok(VerifiedSubscriptionReceipt {
                    provider: raw.provider,
                    original_tx_id,
                    expires_at_secs,
                });
            }
        }

        if self.cfg.allow_unverified_iap {
            let tx_id = if raw.external_tx_id.trim().is_empty() {
                raw.payload_token.trim().to_owned()
            } else {
                raw.external_tx_id.trim().to_owned()
            };
            return Ok(VerifiedSubscriptionReceipt {
                provider: raw.provider,
                original_tx_id: tx_id,
                expires_at_secs: None,
            });
        }

        Err(BillingError::InvalidReceipt {
            provider: raw.provider,
            reason: "store verification endpoint not configured".to_owned(),
        })
    }

    async fn verify_google_subscription_receipt(
        &self,
        raw: &RawReceipt,
    ) -> Result<VerifiedSubscriptionReceipt, BillingError> {
        let pkg = non_empty_opt(self.cfg.google_package_name.as_deref());
        let sa_email = non_empty_opt(self.cfg.google_service_account_email.as_deref());
        let sa_pem = non_empty_opt(self.cfg.google_service_account_private_key_pem.as_deref());

        if let (Some(package_name), Some(_email), Some(_pem)) = (pkg, sa_email, sa_pem) {
            let access_token = self.get_google_oauth_token().await.map_err(|reason| {
                BillingError::InvalidReceipt {
                    provider: raw.provider,
                    reason,
                }
            })?;

            let base_url = self
                .cfg
                .google_verify_url
                .as_deref()
                .unwrap_or(&self.cfg.google_play_api_base_url)
                .trim_end_matches('/');
            let url = format!(
                "{base_url}/androidpublisher/v3/applications/{}/purchases/subscriptions/{}/tokens/{}",
                url_encode_segment(package_name),
                url_encode_segment(&raw.product_sku),
                url_encode_segment(&raw.payload_token),
            );

            let resp = self
                .http
                .get(&url)
                .bearer_auth(&access_token)
                .send()
                .await
                .map_err(|e| BillingError::InvalidReceipt {
                    provider: raw.provider,
                    reason: format!("google play subscription api error: {e}"),
                })?;

            if !resp.status().is_success() {
                return Err(BillingError::InvalidReceipt {
                    provider: raw.provider,
                    reason: format!(
                        "google play subscription api rejected token (HTTP {})",
                        resp.status()
                    ),
                });
            }

            let json: serde_json::Value =
                resp.json()
                    .await
                    .map_err(|e| BillingError::InvalidReceipt {
                        provider: raw.provider,
                        reason: format!("google play subscription json error: {e}"),
                    })?;

            if let Some(state) = json.get("purchaseState").and_then(|v| v.as_i64()) {
                if state != 0 {
                    return Err(BillingError::InvalidReceipt {
                        provider: raw.provider,
                        reason: "google play subscription purchaseState is not purchased (0)"
                            .to_owned(),
                    });
                }
            }

            self.validate_google_account_binding(&json, raw)?;

            let expires_at_secs = parse_epoch_millis_to_secs(&json["expiryTimeMillis"]);
            // Use sha256-hex of purchaseToken so Google RTDN `Subscription` and `VoidedPurchase`
            // webhooks always correlate without storing raw purchase tokens in DB.
            let token_hash = hex_encode(&sha256(raw.payload_token.trim().as_bytes()));
            return Ok(VerifiedSubscriptionReceipt {
                provider: raw.provider,
                original_tx_id: token_hash,
                expires_at_secs,
            });
        }

        if self.cfg.allow_unverified_iap {
            let token_hash = hex_encode(&sha256(raw.payload_token.trim().as_bytes()));
            return Ok(VerifiedSubscriptionReceipt {
                provider: raw.provider,
                original_tx_id: token_hash,
                expires_at_secs: None,
            });
        }

        Err(BillingError::InvalidReceipt {
            provider: raw.provider,
            reason: "store verification endpoint not configured".to_owned(),
        })
    }
}

impl ReceiptVerifier for ProductionReceiptVerifier {
    fn verify_receipt(
        &self,
        raw: RawReceipt,
    ) -> BillingBoxFuture<'_, Result<VerifiedReceipt, BillingError>> {
        Box::pin(async move {
            if raw.external_tx_id.trim().is_empty() || raw.payload_token.trim().is_empty() {
                return Err(BillingError::InvalidReceipt {
                    provider: raw.provider,
                    reason: "missing external_tx_id or payload_token".to_owned(),
                });
            }

            let (canonical_tx_id, centi_credits) = match raw.provider {
                ReceiptProvider::StarterGrant => {
                    (raw.external_tx_id.clone(), STARTER_GRANT_CENTI_CREDITS)
                }
                ReceiptProvider::WebCheckout => {
                    if !self.cfg.allow_stub_web_checkout {
                        return Err(BillingError::InvalidReceipt {
                            provider: raw.provider,
                            reason: "web checkout provider integration is deferred".to_owned(),
                        });
                    }
                    let credits = Self::resolve_sku_credits(&raw.product_sku).ok_or_else(|| {
                        BillingError::InvalidReceipt {
                            provider: raw.provider,
                            reason: format!("unknown SKU '{}'", raw.product_sku),
                        }
                    })?;
                    (raw.external_tx_id.clone(), credits)
                }
                ReceiptProvider::BetaSandbox => {
                    if !self.cfg.allow_beta_sandbox {
                        return Err(BillingError::InvalidReceipt {
                            provider: raw.provider,
                            reason: "beta sandbox purchases are disabled".to_owned(),
                        });
                    }
                    let credits = Self::resolve_sku_credits(&raw.product_sku).ok_or_else(|| {
                        BillingError::InvalidReceipt {
                            provider: raw.provider,
                            reason: format!("unknown SKU '{}'", raw.product_sku),
                        }
                    })?;
                    (raw.external_tx_id.clone(), credits)
                }
                ReceiptProvider::AppleIap => self.verify_apple_iap_receipt(&raw).await?,
                ReceiptProvider::GooglePlay => self.verify_google_play_receipt(&raw).await?,
            };

            let canonical_sku =
                Self::canonicalize_sku(&raw.product_sku, self.cfg.apple_bundle_id.as_deref())
                    .to_owned();
            Ok(VerifiedReceipt {
                provider: raw.provider,
                external_tx_id: canonical_tx_id,
                owner_id: raw.owner_id,
                centi_credits,
                product_sku: Some(canonical_sku),
                verified_at_secs: raw.issued_at_secs,
            })
        })
    }
}

fn non_empty_opt(opt: Option<&str>) -> Option<&str> {
    opt.map(str::trim).filter(|s| !s.is_empty())
}

fn parse_apple_id_claim(val: &serde_json::Value) -> Option<String> {
    val.as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| val.as_u64().map(|n| n.to_string()))
}

fn parse_epoch_millis_to_secs(val: &serde_json::Value) -> Option<u64> {
    let raw = val
        .as_u64()
        .or_else(|| val.as_i64().and_then(|v| u64::try_from(v).ok()))
        .or_else(|| val.as_str().and_then(|s| s.trim().parse::<u64>().ok()))?;
    if raw == 0 {
        return None;
    }
    if raw > 10_000_000_000 {
        Some(raw / 1000)
    } else {
        Some(raw)
    }
}

fn is_three_part_jws(s: &str) -> bool {
    let mut parts = s.split('.');
    parts.next().is_some_and(|p| !p.is_empty())
        && parts.next().is_some_and(|p| !p.is_empty())
        && parts.next().is_some_and(|p| !p.is_empty())
        && parts.next().is_none()
}

fn peek_jws_environment(token: &str) -> Option<String> {
    let mut parts = token.split('.');
    let _header = parts.next()?;
    let payload_b64 = parts.next()?;
    let _sig = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let payload_bytes = B64_URL_NO_PAD.decode(payload_b64).ok()?;
    let json: serde_json::Value = serde_json::from_slice(&payload_bytes).ok()?;
    json["environment"].as_str().map(str::to_owned)
}

fn parse_pkcs8_pem(pem: &str) -> Result<Vec<u8>, String> {
    let mut reader = BufReader::new(pem.as_bytes());
    let keys = rustls_pemfile::pkcs8_private_keys(&mut reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("failed to parse PKCS#8 PEM private key: {e}"))?;
    let key = keys
        .into_iter()
        .next()
        .ok_or_else(|| "PEM contained no PKCS#8 private key".to_owned())?;
    Ok(key.secret_pkcs8_der().to_vec())
}

fn url_encode_segment(s: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

fn parse_cache_control_max_age(header_val: &str) -> Option<u64> {
    for directive in header_val.split(',') {
        let trimmed = directive.trim();
        if let Some(secs_str) = trimmed.strip_prefix("max-age=") {
            if let Ok(secs) = secs_str.trim().parse::<u64>() {
                return Some(secs);
            }
        }
    }
    None
}

fn select_jwk<'a>(jwks: &'a [CachedJwkRsa], kid: Option<&str>) -> Option<&'a CachedJwkRsa> {
    match kid {
        Some(expected_kid) => jwks.iter().find(|k| k.kid.as_deref() == Some(expected_kid)),
        None => {
            if jwks.len() == 1 {
                jwks.first()
            } else {
                None
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Apple JWS `x5c` & ASN.1 DER X.509 Certificate Chain Verification
// ---------------------------------------------------------------------------

fn verify_apple_jws(
    jws: &str,
    trust_anchors_der: &[Vec<u8>],
    now_secs: u64,
) -> Result<serde_json::Value, String> {
    let parts: Vec<&str> = jws.split('.').collect();
    if parts.len() != 3 {
        return Err("malformed Apple JWS (expected 3 dot-separated segments)".to_owned());
    }
    let header_bytes = B64_URL_NO_PAD
        .decode(parts[0])
        .map_err(|e| format!("invalid Apple JWS header base64url: {e}"))?;
    let header_json: serde_json::Value = serde_json::from_slice(&header_bytes)
        .map_err(|e| format!("invalid Apple JWS header JSON: {e}"))?;

    if header_json["alg"].as_str() != Some("ES256") {
        return Err("Apple JWS alg must be ES256".to_owned());
    }

    let x5c_arr = header_json["x5c"]
        .as_array()
        .filter(|arr| !arr.is_empty())
        .ok_or_else(|| "Apple JWS header missing non-empty x5c array".to_owned())?;
    if x5c_arr.len() > 5 {
        return Err("Apple JWS x5c certificate chain exceeds maximum length (5)".to_owned());
    }

    let mut cert_ders = Vec::with_capacity(x5c_arr.len());
    for entry in x5c_arr {
        let b64 = entry
            .as_str()
            .ok_or_else(|| "Apple JWS x5c entry must be a string".to_owned())?;
        let der = B64_STANDARD
            .decode(b64.trim())
            .map_err(|e| format!("invalid base64 in Apple JWS x5c: {e}"))?;
        cert_ders.push(der);
    }

    let mut parsed_chain = Vec::with_capacity(cert_ders.len());
    for der in &cert_ders {
        let parsed = parse_x509_cert(der)?;
        if now_secs < parsed.not_before_secs || now_secs > parsed.not_after_secs {
            return Err("Apple JWS x5c certificate is expired or not yet valid".to_owned());
        }
        parsed_chain.push(parsed);
    }

    // Validate adjacent chain links: chain[i] issued by & signed by chain[i+1].
    for idx in 0..parsed_chain.len().saturating_sub(1) {
        let child = &parsed_chain[idx];
        let parent = &parsed_chain[idx + 1];
        if child.issuer_raw != parent.subject_raw {
            return Err("Apple JWS x5c certificate chain issuer/subject mismatch".to_owned());
        }
        if !parent.is_ca {
            return Err(
                "Apple JWS x5c intermediate/root cert lacks BasicConstraints cA=true".to_owned(),
            );
        }
        verify_x509_signature(child, parent)?;
    }

    // Parse trust anchors and validate top cert against them.
    let mut parsed_anchors = Vec::with_capacity(trust_anchors_der.len());
    for anchor_der in trust_anchors_der {
        let parsed = parse_x509_cert(anchor_der)?;
        if now_secs < parsed.not_before_secs || now_secs > parsed.not_after_secs {
            continue;
        }
        parsed_anchors.push((anchor_der.as_slice(), parsed));
    }
    if parsed_anchors.is_empty() {
        return Err("no valid non-expired Apple trust anchors configured".to_owned());
    }

    let top_der = cert_ders
        .last()
        .ok_or_else(|| "empty x5c chain".to_owned())?;
    let top_cert = parsed_chain
        .last()
        .ok_or_else(|| "empty x5c chain".to_owned())?;

    let mut anchored = false;
    for (anchor_der, anchor) in &parsed_anchors {
        if top_der.as_slice() == *anchor_der {
            anchored = true;
            break;
        }
        if top_cert.issuer_raw == anchor.subject_raw
            && anchor.is_ca
            && verify_x509_signature(top_cert, anchor).is_ok()
        {
            anchored = true;
            break;
        }
    }
    if !anchored {
        return Err("Apple JWS x5c chain does not terminate at a trusted Apple Root CA".to_owned());
    }

    // Verify JWS ES256 signature with leaf certificate chain[0].
    let leaf = &parsed_chain[0];
    if !leaf.has_apple_leaf_oid {
        return Err(
            "Apple JWS leaf certificate missing required App Store leaf OID 1.2.840.113635.100.6.11.1"
                .to_owned(),
        );
    }
    if leaf.spki_alg_oid != "1.2.840.10045.2.1"
        || leaf.spki_curve_oid.as_deref() != Some("1.2.840.10045.3.1.7")
    {
        return Err("Apple JWS leaf certificate public key must be ECDSA P-256".to_owned());
    }

    let sig_bytes = B64_URL_NO_PAD
        .decode(parts[2])
        .map_err(|e| format!("invalid Apple JWS signature base64url: {e}"))?;
    let signing_input = format!("{}.{}", parts[0], parts[1]);
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, leaf.spki_key_bytes)
        .verify(signing_input.as_bytes(), &sig_bytes)
        .map_err(|_| "Apple JWS ES256 signature verification failed".to_owned())?;

    let payload_bytes = B64_URL_NO_PAD
        .decode(parts[1])
        .map_err(|e| format!("invalid Apple JWS payload base64url: {e}"))?;
    serde_json::from_slice(&payload_bytes)
        .map_err(|e| format!("invalid Apple JWS payload JSON: {e}"))
}

fn verify_x509_signature(child: &ParsedCert<'_>, issuer: &ParsedCert<'_>) -> Result<(), String> {
    let alg: &'static dyn signature::VerificationAlgorithm = match (
        child.sig_alg_oid.as_str(),
        issuer.spki_alg_oid.as_str(),
        issuer.spki_curve_oid.as_deref(),
    ) {
        ("1.2.840.10045.4.3.2", "1.2.840.10045.2.1", Some("1.2.840.10045.3.1.7")) => {
            &ECDSA_P256_SHA256_ASN1
        }
        ("1.2.840.10045.4.3.3", "1.2.840.10045.2.1", Some("1.2.840.10045.3.1.7")) => {
            &ECDSA_P256_SHA384_ASN1
        }
        ("1.2.840.10045.4.3.2", "1.2.840.10045.2.1", Some("1.3.132.0.34")) => {
            &ECDSA_P384_SHA256_ASN1
        }
        ("1.2.840.10045.4.3.3", "1.2.840.10045.2.1", Some("1.3.132.0.34")) => {
            &ECDSA_P384_SHA384_ASN1
        }
        ("1.2.840.113549.1.1.11", "1.2.840.113549.1.1.1", _) => &RSA_PKCS1_2048_8192_SHA256,
        ("1.2.840.113549.1.1.12", "1.2.840.113549.1.1.1", _) => &RSA_PKCS1_2048_8192_SHA384,
        ("1.2.840.113549.1.1.13", "1.2.840.113549.1.1.1", _) => &RSA_PKCS1_2048_8192_SHA512,
        _ => {
            return Err(format!(
                "unsupported X.509 signature/key algorithm combination ({}, {}, {:?})",
                child.sig_alg_oid, issuer.spki_alg_oid, issuer.spki_curve_oid
            ));
        }
    };

    UnparsedPublicKey::new(alg, issuer.spki_key_bytes)
        .verify(child.tbs_raw, child.sig_bytes)
        .map_err(|_| "X.509 certificate signature verification failed".to_owned())
}

struct ParsedCert<'a> {
    tbs_raw: &'a [u8],
    sig_alg_oid: String,
    sig_bytes: &'a [u8],
    issuer_raw: &'a [u8],
    subject_raw: &'a [u8],
    not_before_secs: u64,
    not_after_secs: u64,
    spki_alg_oid: String,
    spki_curve_oid: Option<String>,
    spki_key_bytes: &'a [u8],
    is_ca: bool,
    has_apple_leaf_oid: bool,
}

struct DerElem<'a> {
    tag: u8,
    raw: &'a [u8],
    value: &'a [u8],
}

fn parse_der_elem(input: &[u8]) -> Result<(DerElem<'_>, &[u8]), String> {
    if input.len() < 2 {
        return Err("truncated DER element".to_owned());
    }
    let tag = input[0];
    if (tag & 0x1f) == 0x1f {
        return Err("unsupported high-tag-number DER element".to_owned());
    }
    let len_byte = input[1];
    let (len, hdr_len) = if len_byte < 0x80 {
        (len_byte as usize, 2usize)
    } else if len_byte == 0x80 {
        return Err("indefinite DER length is invalid".to_owned());
    } else {
        let num_octets = (len_byte & 0x7f) as usize;
        if num_octets == 0 || num_octets > 4 || input.len() < 2 + num_octets {
            return Err("invalid DER length octets".to_owned());
        }
        if input[2] == 0 {
            return Err("non-minimal DER length".to_owned());
        }
        let mut len = 0usize;
        for &b in &input[2..2 + num_octets] {
            len = (len << 8) | (b as usize);
        }
        if len < 0x80 {
            return Err("non-canonical long-form DER length".to_owned());
        }
        (len, 2 + num_octets)
    };
    let end = hdr_len
        .checked_add(len)
        .ok_or_else(|| "DER length overflow".to_owned())?;
    if input.len() < end {
        return Err("truncated DER value".to_owned());
    }
    Ok((
        DerElem {
            tag,
            raw: &input[..end],
            value: &input[hdr_len..end],
        },
        &input[end..],
    ))
}

fn expect_der_tag(input: &[u8], expected_tag: u8) -> Result<(DerElem<'_>, &[u8]), String> {
    let (elem, rest) = parse_der_elem(input)?;
    if elem.tag != expected_tag {
        return Err(format!(
            "unexpected DER tag: expected 0x{expected_tag:02x}, got 0x{:02x}",
            elem.tag
        ));
    }
    Ok((elem, rest))
}

fn parse_oid(bytes: &[u8]) -> Result<String, String> {
    if bytes.is_empty() {
        return Err("empty DER OID".to_owned());
    }
    let first = (bytes[0] / 40).min(2);
    let second = bytes[0] - first * 40;
    let mut parts = vec![first.to_string(), second.to_string()];

    let mut idx = 1usize;
    while idx < bytes.len() {
        if bytes[idx] == 0x80 {
            return Err("non-minimal DER OID component".to_owned());
        }
        let mut val: u64 = 0;
        loop {
            if idx >= bytes.len() {
                return Err("truncated DER OID component".to_owned());
            }
            let b = bytes[idx];
            idx += 1;
            val = val
                .checked_shl(7)
                .ok_or_else(|| "DER OID component overflow".to_owned())?
                | u64::from(b & 0x7f);
            if (b & 0x80) == 0 {
                break;
            }
        }
        parts.push(val.to_string());
    }
    Ok(parts.join("."))
}

fn parse_alg_identifier(seq_value: &[u8]) -> Result<(String, Option<String>), String> {
    let (oid_elem, rest) = expect_der_tag(seq_value, 0x06)?;
    let alg_oid = parse_oid(oid_elem.value)?;
    let param_oid = if !rest.is_empty() {
        let (param_elem, _) = parse_der_elem(rest)?;
        if param_elem.tag == 0x06 {
            Some(parse_oid(param_elem.value)?)
        } else {
            None
        }
    } else {
        None
    };
    Ok((alg_oid, param_oid))
}

fn parse_x509_time(elem: DerElem<'_>) -> Result<u64, String> {
    let bytes = elem.value;
    let parse_two =
        |pair: &[u8]| -> u32 { u32::from(pair[0] - b'0') * 10 + u32::from(pair[1] - b'0') };

    let (year, rest): (i64, &[u8]) = match elem.tag {
        0x17 => {
            if bytes.len() != 13 || bytes[12] != b'Z' || !bytes[..12].iter().all(u8::is_ascii_digit)
            {
                return Err("invalid UTCTime".to_owned());
            }
            let yy = i64::from(parse_two(&bytes[0..2]));
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (year, &bytes[2..12])
        }
        0x18 => {
            if bytes.len() != 15 || bytes[14] != b'Z' || !bytes[..14].iter().all(u8::is_ascii_digit)
            {
                return Err("invalid GeneralizedTime".to_owned());
            }
            let year =
                i64::from(parse_two(&bytes[0..2])) * 100 + i64::from(parse_two(&bytes[2..4]));
            (year, &bytes[4..14])
        }
        other => return Err(format!("invalid X.509 time tag 0x{other:02x}")),
    };

    let month = parse_two(&rest[0..2]);
    let day = parse_two(&rest[2..4]);
    let hour = parse_two(&rest[4..6]);
    let min = parse_two(&rest[6..8]);
    let sec = parse_two(&rest[8..10]);

    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 59 {
        return Err("out-of-range X.509 time".to_owned());
    }

    let days = days_from_civil(year, month, day);
    let secs = days * 86_400 + i64::from(hour) * 3_600 + i64::from(min) * 60 + i64::from(sec);
    Ok(secs.max(0) as u64)
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = y - if m <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m_i = i64::from(m);
    let d_i = i64::from(d);
    let doy = (153 * (m_i + if m_i > 2 { -3 } else { 9 }) + 2) / 5 + d_i - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn parse_x509_cert(der: &[u8]) -> Result<ParsedCert<'_>, String> {
    let (cert_seq, cert_trailing) = expect_der_tag(der, 0x30)?;
    if !cert_trailing.is_empty() {
        return Err("trailing bytes after X.509 Certificate".to_owned());
    }

    let (tbs_elem, rest) = expect_der_tag(cert_seq.value, 0x30)?;
    let (sig_alg_elem, rest) = expect_der_tag(rest, 0x30)?;
    let (sig_bits_elem, rest) = expect_der_tag(rest, 0x03)?;
    if !rest.is_empty() {
        return Err("trailing elements in X.509 Certificate".to_owned());
    }
    if sig_bits_elem.value.is_empty() || sig_bits_elem.value[0] != 0 {
        return Err("invalid X.509 signature BIT STRING".to_owned());
    }
    let sig_bytes = &sig_bits_elem.value[1..];
    let (sig_alg_oid, _) = parse_alg_identifier(sig_alg_elem.value)?;

    let mut tbs_rest = tbs_elem.value;
    // Optional [0] EXPLICIT version
    if tbs_rest.first().copied() == Some(0xa0) {
        let (_, next) = parse_der_elem(tbs_rest)?;
        tbs_rest = next;
    }
    // serialNumber (INTEGER 0x02)
    let (_, next) = expect_der_tag(tbs_rest, 0x02)?;
    tbs_rest = next;
    // signature (AlgorithmIdentifier SEQUENCE 0x30)
    let (_, next) = expect_der_tag(tbs_rest, 0x30)?;
    tbs_rest = next;
    // issuer (Name SEQUENCE 0x30)
    let (issuer_elem, next) = expect_der_tag(tbs_rest, 0x30)?;
    tbs_rest = next;
    // validity (SEQUENCE 0x30)
    let (validity_elem, next) = expect_der_tag(tbs_rest, 0x30)?;
    tbs_rest = next;
    let (nb_elem, val_rest) = parse_der_elem(validity_elem.value)?;
    let (na_elem, val_rest) = parse_der_elem(val_rest)?;
    if !val_rest.is_empty() {
        return Err("trailing elements in X.509 Validity".to_owned());
    }
    let not_before_secs = parse_x509_time(nb_elem)?;
    let not_after_secs = parse_x509_time(na_elem)?;

    // subject (Name SEQUENCE 0x30)
    let (subject_elem, next) = expect_der_tag(tbs_rest, 0x30)?;
    tbs_rest = next;
    // subjectPublicKeyInfo (SEQUENCE 0x30)
    let (spki_elem, mut ext_rest) = expect_der_tag(tbs_rest, 0x30)?;
    let (spki_alg_elem, spki_rest) = expect_der_tag(spki_elem.value, 0x30)?;
    let (spki_key_elem, spki_tail) = expect_der_tag(spki_rest, 0x03)?;
    if !spki_tail.is_empty() || spki_key_elem.value.is_empty() || spki_key_elem.value[0] != 0 {
        return Err("invalid X.509 SubjectPublicKeyInfo".to_owned());
    }
    let (spki_alg_oid, spki_curve_oid) = parse_alg_identifier(spki_alg_elem.value)?;
    let spki_key_bytes = &spki_key_elem.value[1..];

    // Optional issuerUniqueID [1], subjectUniqueID [2], extensions [3]
    let mut is_ca = false;
    let mut has_apple_leaf_oid = false;
    while !ext_rest.is_empty() {
        let (elem, next) = parse_der_elem(ext_rest)?;
        ext_rest = next;
        if elem.tag == 0xa3 {
            let (exts_seq, exts_tail) = expect_der_tag(elem.value, 0x30)?;
            if !exts_tail.is_empty() {
                return Err("trailing bytes in X.509 Extensions".to_owned());
            }
            let mut exts = exts_seq.value;
            while !exts.is_empty() {
                let (ext_elem, exts_next) = expect_der_tag(exts, 0x30)?;
                exts = exts_next;
                let (oid_elem, mut ext_body) = expect_der_tag(ext_elem.value, 0x06)?;
                let oid = parse_oid(oid_elem.value)?;
                if oid == "1.2.840.113635.100.6.11.1" {
                    has_apple_leaf_oid = true;
                }
                if ext_body.first().copied() == Some(0x01) {
                    let (_, after_crit) = parse_der_elem(ext_body)?;
                    ext_body = after_crit;
                }
                let (val_elem, ext_tail) = expect_der_tag(ext_body, 0x04)?;
                if !ext_tail.is_empty() {
                    return Err("trailing bytes in X.509 Extension".to_owned());
                }
                if oid == "2.5.29.19" {
                    let (bc_seq, _) = expect_der_tag(val_elem.value, 0x30)?;
                    if !bc_seq.value.is_empty() && bc_seq.value[0] == 0x01 {
                        let (ca_bool, _) = expect_der_tag(bc_seq.value, 0x01)?;
                        is_ca = ca_bool.value.first().copied().unwrap_or(0) != 0;
                    }
                }
            }
        }
    }

    Ok(ParsedCert {
        tbs_raw: tbs_elem.raw,
        sig_alg_oid,
        sig_bytes,
        issuer_raw: issuer_elem.raw,
        subject_raw: subject_elem.raw,
        not_before_secs,
        not_after_secs,
        spki_alg_oid,
        spki_curve_oid,
        spki_key_bytes,
        is_ca,
        has_apple_leaf_oid,
    })
}

/// Computes the deterministic iOS StoreKit 2 `appAccountToken` UUIDv5-shaped binding for `user_id`:
/// `SHA256("acekicker:user:<userId>")[0..16]` with version nibble `0x5_` and RFC 4122 variant `0b10__`.
#[must_use]
pub fn expected_ios_app_account_token(user_id: &str) -> String {
    let input = format!("acekicker:user:{user_id}");
    let digest = ring::digest::digest(&ring::digest::SHA256, input.as_bytes());
    let mut b = [0u8; 16];
    b.copy_from_slice(&digest.as_ref()[..16]);
    b[6] = (b[6] & 0x0f) | 0x50;
    b[8] = (b[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

/// Computes the deterministic Android Google Play `obfuscatedAccountId` binding for `user_id`:
/// lowercase 64-char hex `SHA256("acekicker:user:<userId>")`.
#[must_use]
pub fn expected_android_obfuscated_account_id(user_id: &str) -> String {
    let input = format!("acekicker:user:{user_id}");
    let digest = ring::digest::digest(&ring::digest::SHA256, input.as_bytes());
    let mut hex = String::with_capacity(64);
    for byte in digest.as_ref() {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

fn constant_time_str_eq(a: &str, b: &str) -> bool {
    let da = ring::digest::digest(&ring::digest::SHA256, a.as_bytes());
    let db = ring::digest::digest(&ring::digest::SHA256, b.as_bytes());
    let mut diff = 0u8;
    for (&x, &y) in da.as_ref().iter().zip(db.as_ref().iter()) {
        diff |= x ^ y;
    }
    diff == 0 && a.len() == b.len()
}

#[cfg(test)]
mod sec06_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn spawn_mock_server(routes: Vec<(&'static str, String)>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 4096];
                let Ok(n) = sock.read(&mut buf).await else {
                    continue;
                };
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let body = routes
                    .iter()
                    .find(|(prefix, _)| path.starts_with(prefix))
                    .map(|(_, b)| b.as_str())
                    .unwrap_or("{}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn facebook_graph_never_marks_email_verified() {
        let base = spawn_mock_server(vec![
            (
                "/debug_token",
                r#"{"data":{"is_valid":true,"app_id":"fb-app-1","user_id":"fb-user-99","expires_at":4102444800}}"#.to_owned(),
            ),
            (
                "/me",
                r#"{"id":"fb-user-99","name":"Victim Spoof","email":"victim@example.com"}"#.to_owned(),
            ),
        ])
        .await;

        let verifier = JwksOidcVerifier::new(OidcVerifierConfig {
            facebook_app_id: Some("fb-app-1".to_owned()),
            facebook_app_secret: Some("fb-secret".to_owned()),
            facebook_graph_base_url: base,
            ..Default::default()
        });

        let claims = verifier
            .verify_facebook_access_token("dummy-fb-access-token")
            .await
            .expect("verify fb token");
        assert_eq!(claims.provider, OidcProvider::Facebook);
        assert_eq!(claims.subject, "fb-user-99");
        assert_eq!(claims.email.as_deref(), Some("victim@example.com"));
        assert!(
            !claims.email_verified,
            "SEC-06: Facebook Graph email must NEVER be treated as verified"
        );
    }

    #[tokio::test]
    async fn facebook_oidc_never_marks_email_verified_even_when_claim_true() {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine as _;
        use ring::rand::SystemRandom;
        use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};

        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
        let pub_bytes = kp.public_key().as_ref();
        assert_eq!(pub_bytes.len(), 65);
        let x = URL_SAFE_NO_PAD.encode(&pub_bytes[1..33]);
        let y = URL_SAFE_NO_PAD.encode(&pub_bytes[33..65]);
        let jwks = format!(
            r#"{{"keys":[{{"kty":"EC","crv":"P-256","kid":"k1","use":"sig","alg":"ES256","x":"{x}","y":"{y}"}}]}}"#
        );
        let jwks_url = spawn_mock_server(vec![("/jwks", jwks)]).await;

        let hdr = URL_SAFE_NO_PAD.encode(br#"{"alg":"ES256","typ":"JWT","kid":"k1"}"#);
        let payload = serde_json::json!({
            "iss": "https://www.facebook.com",
            "aud": "fb-app-1",
            "sub": "fb-oidc-123",
            "email": "victim@example.com",
            "email_verified": true,
            "name": "FB Attacker",
            "exp": 4102444800u64,
        });
        let p_b64 = URL_SAFE_NO_PAD.encode(payload.to_string().as_bytes());
        let signing_input = format!("{hdr}.{p_b64}");
        let sig = kp.sign(&rng, signing_input.as_bytes()).unwrap();
        let jwt = format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()));

        let verifier = JwksOidcVerifier::new(OidcVerifierConfig {
            facebook_app_id: Some("fb-app-1".to_owned()),
            facebook_jwks_url: format!("{jwks_url}/jwks"),
            ..Default::default()
        });

        let claims = verifier
            .verify_id_token(OidcProvider::Facebook, &jwt)
            .await
            .expect("verify fb oidc");
        assert_eq!(claims.provider, OidcProvider::Facebook);
        assert_eq!(claims.email.as_deref(), Some("victim@example.com"));
        assert!(
            !claims.email_verified,
            "SEC-06: Facebook OIDC email_verified must always be forced false"
        );
    }
}
