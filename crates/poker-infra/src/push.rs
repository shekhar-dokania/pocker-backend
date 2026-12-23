//! Outbound native mobile push delivery for Apple Push Notification service (APNs HTTP/2 ES256
//! JWT) and Firebase Cloud Messaging (FCM HTTP v1 RS256 OAuth2).

use std::future::Future;
use std::io::BufReader;
use std::pin::Pin;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64_URL_NO_PAD;
use base64::Engine as _;
use ring::rand::SystemRandom;
use ring::signature::{
    EcdsaKeyPair, RsaKeyPair, ECDSA_P256_SHA256_FIXED_SIGNING, RSA_PKCS1_SHA256,
};
use serde::Deserialize;
use tokio::sync::Mutex;

const FCM_OAUTH_SCOPE: &str = "https://www.googleapis.com/auth/firebase.messaging";
const DEFAULT_GOOGLE_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";

/// Configuration for APNs and FCM push delivery.
#[derive(Clone, Debug)]
pub struct PushConfig {
    /// Apple 10-char APNs Key ID (from Apple Developer -> Keys).
    pub apns_key_id: Option<String>,
    /// Apple 10-char Team ID.
    pub apns_team_id: Option<String>,
    /// PKCS#8 ES256 private key PEM contents (`.p8`).
    pub apns_private_key_pem: Option<String>,
    /// iOS App Bundle Identifier used as `apns-topic`.
    pub apns_bundle_id: String,
    /// Default APNs environment (`"production"` or `"sandbox"`).
    pub apns_default_env: String,
    /// Firebase / Google Cloud Project ID for FCM HTTP v1.
    pub fcm_project_id: Option<String>,
    /// Full Google service account JSON credentials (`client_email` + `private_key`).
    pub fcm_service_account_json: Option<String>,
}

impl Default for PushConfig {
    fn default() -> Self {
        Self {
            apns_key_id: None,
            apns_team_id: None,
            apns_private_key_pem: None,
            apns_bundle_id: "com.shekhardokania.clubpoker".to_owned(),
            apns_default_env: "production".to_owned(),
            fcm_project_id: None,
            fcm_service_account_json: None,
        }
    }
}

impl PushConfig {
    /// Load push dispatcher configuration from process environment variables.
    #[must_use]
    pub fn from_env() -> Self {
        let read_opt = |key: &str| {
            std::env::var(key)
                .ok()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
        };
        let apns_private_key_pem = read_opt("APNS_PRIVATE_KEY_PEM").or_else(|| {
            read_opt("APNS_PRIVATE_KEY_PATH").and_then(|p| std::fs::read_to_string(p).ok())
        });
        let fcm_service_account_json = read_opt("FCM_SERVICE_ACCOUNT_JSON").or_else(|| {
            read_opt("FCM_SERVICE_ACCOUNT_PATH").and_then(|p| std::fs::read_to_string(p).ok())
        });
        Self {
            apns_key_id: read_opt("APNS_KEY_ID"),
            apns_team_id: read_opt("APNS_TEAM_ID"),
            apns_private_key_pem,
            apns_bundle_id: read_opt("APNS_BUNDLE_ID")
                .unwrap_or_else(|| "com.shekhardokania.clubpoker".to_owned()),
            apns_default_env: read_opt("APNS_ENVIRONMENT")
                .unwrap_or_else(|| "production".to_owned()),
            fcm_project_id: read_opt("FCM_PROJECT_ID"),
            fcm_service_account_json,
        }
    }

    /// Whether Apple Push Notification delivery has all required credentials.
    #[must_use]
    pub fn apns_configured(&self) -> bool {
        self.apns_key_id.is_some()
            && self.apns_team_id.is_some()
            && self.apns_private_key_pem.is_some()
    }

    /// Whether Firebase Cloud Messaging v1 delivery has required credentials.
    #[must_use]
    pub fn fcm_configured(&self) -> bool {
        self.fcm_service_account_json.is_some()
    }
}

/// Registered device target for push notification delivery.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PushTarget {
    /// Platform (`"android"` or `"ios"`).
    pub platform: String,
    /// FCM registration token or APNs hex token.
    pub token: String,
    /// APNs target environment (`"sandbox"` or `"production"`).
    pub apns_environment: String,
}

/// Push notification content + deep-link metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PushMessage {
    /// Server-assigned in-app notification ID, when persisted before push dispatch.
    pub notification_id: Option<i64>,
    /// Notification title.
    pub title: String,
    /// Notification body text.
    pub body: String,
    /// Notification category kind (`CLUB_TABLE_STARTED`, etc.).
    pub kind: String,
    /// Optional club ID for deep-linking.
    pub club_id: Option<u64>,
    /// Optional table ID for deep-linking.
    pub table_id: Option<u64>,
    /// Optional tournament ID for deep-linking.
    pub tournament_id: Option<u64>,
    /// Current unread badge count for iOS.
    pub badge: Option<u64>,
    /// Android notification channel ID (`club_games`, `club_requests`, `club_updates`).
    pub channel_id: String,
}

/// Outcome of a push dispatch attempt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PushOutcome {
    /// Accepted by APNs/FCM.
    Sent,
    /// Device token is no longer valid and should be deleted from storage.
    Unregistered,
    /// Push credentials are not configured for this platform.
    SkippedNotConfigured,
    /// Transient or transport failure with diagnostic message.
    Failed(String),
}

/// Trait abstracting outbound push dispatch (`Send + Sync`).
pub trait PushDispatcher: Send + Sync {
    /// Send `msg` to `target`.
    fn send<'a>(
        &'a self,
        target: &'a PushTarget,
        msg: &'a PushMessage,
    ) -> Pin<Box<dyn Future<Output = PushOutcome> + Send + 'a>>;
}

/// No-op push dispatcher used in unit tests and local setups without push credentials.
#[derive(Default)]
pub struct NoopPushDispatcher;

impl PushDispatcher for NoopPushDispatcher {
    fn send<'a>(
        &'a self,
        _target: &'a PushTarget,
        _msg: &'a PushMessage,
    ) -> Pin<Box<dyn Future<Output = PushOutcome> + Send + 'a>> {
        Box::pin(async { PushOutcome::SkippedNotConfigured })
    }
}

struct CachedToken {
    token: String,
    issued_at_secs: u64,
    expires_at_secs: u64,
}

#[derive(Deserialize)]
struct ServiceAccountJson {
    client_email: String,
    private_key: String,
    #[serde(default)]
    project_id: Option<String>,
    #[serde(default)]
    token_uri: Option<String>,
}

/// Production APNs (HTTP/2 ES256 JWT) + FCM HTTP v1 (RS256 OAuth2) push dispatcher.
pub struct ApnsFcmPushDispatcher {
    cfg: PushConfig,
    http: reqwest::Client,
    apns_jwt_cache: Mutex<Option<CachedToken>>,
    fcm_oauth_cache: Mutex<Option<CachedToken>>,
}

impl ApnsFcmPushDispatcher {
    /// Construct a new dispatcher with the supplied [`PushConfig`].
    #[must_use]
    pub fn new(cfg: PushConfig) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .http2_adaptive_window(true)
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            cfg,
            http,
            apns_jwt_cache: Mutex::new(None),
            fcm_oauth_cache: Mutex::new(None),
        }
    }

    async fn send_apns(&self, target: &PushTarget, msg: &PushMessage) -> PushOutcome {
        if !self.cfg.apns_configured() {
            return PushOutcome::SkippedNotConfigured;
        }
        let jwt = match self.get_apns_jwt().await {
            Ok(t) => t,
            Err(e) => return PushOutcome::Failed(e),
        };
        let env_str = if target.apns_environment.trim().is_empty() {
            self.cfg.apns_default_env.as_str()
        } else {
            target.apns_environment.as_str()
        };
        let host = if env_str.eq_ignore_ascii_case("sandbox") {
            "https://api.sandbox.push.apple.com"
        } else {
            "https://api.push.apple.com"
        };
        let clean_token = target.token.trim();
        let url = format!("{host}/3/device/{clean_token}");

        let mut payload = serde_json::json!({
            "aps": {
                "alert": {
                    "title": msg.title,
                    "body": msg.body,
                },
                "sound": "default",
                "badge": msg.badge.unwrap_or(1),
            },
            "kind": msg.kind,
        });
        if let Some(cid) = msg.club_id {
            payload["club_id"] = serde_json::json!(cid);
        }
        if let Some(tid) = msg.table_id {
            payload["table_id"] = serde_json::json!(tid);
        }
        if let Some(tourney_id) = msg.tournament_id {
            payload["tournament_id"] = serde_json::json!(tourney_id);
        }
        if let Some(nid) = msg.notification_id {
            payload["notification_id"] = serde_json::json!(nid.to_string());
        }

        let resp = match self
            .http
            .post(&url)
            .header("authorization", format!("bearer {jwt}"))
            .header("apns-topic", &self.cfg.apns_bundle_id)
            .header("apns-push-type", "alert")
            .header("apns-priority", "10")
            .json(&payload)
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => return PushOutcome::Failed(format!("apns send error: {e}")),
        };

        let status = resp.status();
        if status.is_success() {
            return PushOutcome::Sent;
        }
        let body = resp.text().await.unwrap_or_default();
        tracing::warn!(
            status = %status,
            apns_env = env_str,
            body = %body,
            "apns rejected device token"
        );
        if status.as_u16() == 410
            || body.contains("BadDeviceToken")
            || body.contains("Unregistered")
        {
            return PushOutcome::Unregistered;
        }
        PushOutcome::Failed(format!("apns status {status}: {body}"))
    }

    async fn send_fcm(&self, target: &PushTarget, msg: &PushMessage) -> PushOutcome {
        let Some(sa_raw) = self.cfg.fcm_service_account_json.as_deref() else {
            return PushOutcome::SkippedNotConfigured;
        };
        let normalized_json = normalize_json_env(sa_raw);
        let sa: ServiceAccountJson = match serde_json::from_str(&normalized_json) {
            Ok(s) => s,
            Err(e) => return PushOutcome::Failed(format!("invalid fcm service account json: {e}")),
        };
        let Some(project_id) = self
            .cfg
            .fcm_project_id
            .as_deref()
            .filter(|s| !s.is_empty())
            .or(sa.project_id.as_deref().filter(|s| !s.is_empty()))
        else {
            return PushOutcome::SkippedNotConfigured;
        };

        let access_token = match self.get_fcm_oauth_token(&sa).await {
            Ok(t) => t,
            Err(e) => return PushOutcome::Failed(e),
        };

        let mut data = serde_json::Map::new();
        data.insert(
            "kind".to_owned(),
            serde_json::Value::String(msg.kind.clone()),
        );
        if let Some(cid) = msg.club_id {
            data.insert(
                "club_id".to_owned(),
                serde_json::Value::String(cid.to_string()),
            );
        }
        if let Some(tid) = msg.table_id {
            data.insert(
                "table_id".to_owned(),
                serde_json::Value::String(tid.to_string()),
            );
        }
        if let Some(tourney_id) = msg.tournament_id {
            data.insert(
                "tournament_id".to_owned(),
                serde_json::Value::String(tourney_id.to_string()),
            );
        }
        if let Some(nid) = msg.notification_id {
            data.insert(
                "notification_id".to_owned(),
                serde_json::Value::String(nid.to_string()),
            );
        }

        let payload = serde_json::json!({
            "message": {
                "token": target.token.trim(),
                "notification": {
                    "title": msg.title,
                    "body": msg.body,
                },
                "data": data,
                "android": {
                    "priority": "HIGH",
                    "notification": {
                        "channel_id": msg.channel_id,
                    }
                }
            }
        });

        let url = format!("https://fcm.googleapis.com/v1/projects/{project_id}/messages:send");
        let resp = match self
            .http
            .post(&url)
            .bearer_auth(&access_token)
            .json(&payload)
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => return PushOutcome::Failed(format!("fcm send error: {e}")),
        };

        let status = resp.status();
        if status.is_success() {
            return PushOutcome::Sent;
        }
        let body = resp.text().await.unwrap_or_default();
        if status.as_u16() == 404 || body.contains("UNREGISTERED") {
            return PushOutcome::Unregistered;
        }
        PushOutcome::Failed(format!("fcm status {status}: {body}"))
    }

    async fn get_apns_jwt(&self) -> Result<String, String> {
        let now = current_unix_secs();
        {
            let guard = self.apns_jwt_cache.lock().await;
            if let Some(cached) = guard.as_ref() {
                // Apple accepts APNs provider tokens for up to 60 minutes; rotate every 45m.
                if now.saturating_sub(cached.issued_at_secs) < 45 * 60 {
                    return Ok(cached.token.clone());
                }
            }
        }
        let key_id = self
            .cfg
            .apns_key_id
            .as_deref()
            .ok_or_else(|| "apns_key_id missing".to_owned())?;
        let team_id = self
            .cfg
            .apns_team_id
            .as_deref()
            .ok_or_else(|| "apns_team_id missing".to_owned())?;
        let pem = self
            .cfg
            .apns_private_key_pem
            .as_deref()
            .ok_or_else(|| "apns_private_key_pem missing".to_owned())?;

        let token = mint_apns_jwt(key_id, team_id, pem, now)?;
        let mut guard = self.apns_jwt_cache.lock().await;
        *guard = Some(CachedToken {
            token: token.clone(),
            issued_at_secs: now,
            expires_at_secs: now + 50 * 60,
        });
        Ok(token)
    }

    async fn get_fcm_oauth_token(&self, sa: &ServiceAccountJson) -> Result<String, String> {
        let now = current_unix_secs();
        {
            let guard = self.fcm_oauth_cache.lock().await;
            if let Some(cached) = guard.as_ref() {
                if cached.expires_at_secs > now.saturating_add(60) {
                    return Ok(cached.token.clone());
                }
            }
        }

        let token_uri = sa
            .token_uri
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_GOOGLE_TOKEN_URL);
        let assertion =
            mint_fcm_oauth_assertion(&sa.client_email, &sa.private_key, token_uri, now)?;

        let resp = self
            .http
            .post(token_uri)
            .form(&[
                ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
                ("assertion", assertion.as_str()),
            ])
            .send()
            .await
            .map_err(|e| format!("fcm oauth exchange error: {e}"))?;

        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(format!("fcm oauth status {status}: {body}"));
        }
        let json: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| format!("fcm oauth json error: {e}"))?;
        let access_token = json["access_token"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "fcm oauth response missing access_token".to_owned())?
            .to_owned();
        let expires_in = json["expires_in"].as_u64().unwrap_or(3600);
        let mut guard = self.fcm_oauth_cache.lock().await;
        *guard = Some(CachedToken {
            token: access_token.clone(),
            issued_at_secs: now,
            expires_at_secs: now.saturating_add(expires_in),
        });
        Ok(access_token)
    }
}

impl PushDispatcher for ApnsFcmPushDispatcher {
    fn send<'a>(
        &'a self,
        target: &'a PushTarget,
        msg: &'a PushMessage,
    ) -> Pin<Box<dyn Future<Output = PushOutcome> + Send + 'a>> {
        Box::pin(async move {
            if target.platform.eq_ignore_ascii_case("ios") {
                self.send_apns(target, msg).await
            } else if target.platform.eq_ignore_ascii_case("android") {
                self.send_fcm(target, msg).await
            } else {
                PushOutcome::Failed(format!("unsupported push platform: {}", target.platform))
            }
        })
    }
}

/// Sign an ES256 APNs provider JWT (`alg: ES256`, `kid`, `iss`, `iat`).
pub fn mint_apns_jwt(
    key_id: &str,
    team_id: &str,
    private_key_pem: &str,
    now_secs: u64,
) -> Result<String, String> {
    let der = parse_pkcs8_pem(private_key_pem)?;
    let rng = SystemRandom::new();
    let key_pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &der, &rng)
        .map_err(|e| format!("invalid APNs ES256 PKCS#8 private key: {e}"))?;

    let header = serde_json::json!({
        "alg": "ES256",
        "kid": key_id,
    });
    let claims = serde_json::json!({
        "iss": team_id,
        "iat": now_secs,
    });
    let signing_input = format!(
        "{}.{}",
        B64_URL_NO_PAD.encode(header.to_string().as_bytes()),
        B64_URL_NO_PAD.encode(claims.to_string().as_bytes())
    );
    let sig = key_pair
        .sign(&rng, signing_input.as_bytes())
        .map_err(|e| format!("apns jwt sign error: {e}"))?;
    Ok(format!(
        "{signing_input}.{}",
        B64_URL_NO_PAD.encode(sig.as_ref())
    ))
}

/// Sign an RS256 Google OAuth2 assertion JWT for FCM HTTP v1.
pub fn mint_fcm_oauth_assertion(
    client_email: &str,
    private_key_pem: &str,
    token_uri: &str,
    now_secs: u64,
) -> Result<String, String> {
    let der = parse_pkcs8_pem(private_key_pem)?;
    let rsa = RsaKeyPair::from_pkcs8(&der)
        .map_err(|e| format!("invalid FCM RSA PKCS#8 private key: {e}"))?;
    let header = serde_json::json!({
        "alg": "RS256",
        "typ": "JWT",
    });
    let claims = serde_json::json!({
        "iss": client_email,
        "scope": FCM_OAUTH_SCOPE,
        "aud": token_uri,
        "iat": now_secs,
        "exp": now_secs.saturating_add(3600),
    });
    let signing_input = format!(
        "{}.{}",
        B64_URL_NO_PAD.encode(header.to_string().as_bytes()),
        B64_URL_NO_PAD.encode(claims.to_string().as_bytes())
    );
    let rng = SystemRandom::new();
    let mut sig = vec![0u8; rsa.public().modulus_len()];
    rsa.sign(&RSA_PKCS1_SHA256, &rng, signing_input.as_bytes(), &mut sig)
        .map_err(|e| format!("fcm oauth sign error: {e}"))?;
    Ok(format!("{signing_input}.{}", B64_URL_NO_PAD.encode(&sig)))
}

fn parse_pkcs8_pem(raw: &str) -> Result<Vec<u8>, String> {
    let normalized = raw.replace("\\n", "\n");
    let mut reader = BufReader::new(normalized.as_bytes());
    let keys = rustls_pemfile::pkcs8_private_keys(&mut reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("failed to parse PKCS#8 PEM private key: {e}"))?;
    let key = keys
        .into_iter()
        .next()
        .ok_or_else(|| "PEM contained no PKCS#8 private key".to_owned())?;
    Ok(key.secret_pkcs8_der().to_vec())
}

fn normalize_json_env(raw: &str) -> String {
    raw.trim().to_owned()
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::EcdsaKeyPair as RingEcKey;

    #[test]
    fn noop_push_dispatcher_skips_cleanly() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let d = NoopPushDispatcher;
        let out = rt.block_on(d.send(
            &PushTarget {
                platform: "ios".to_owned(),
                token: "abc".to_owned(),
                apns_environment: "sandbox".to_owned(),
            },
            &PushMessage {
                notification_id: Some(99),
                title: "Test".to_owned(),
                body: "Body".to_owned(),
                kind: "CLUB_TABLE_STARTED".to_owned(),
                club_id: Some(1),
                table_id: Some(2),
                tournament_id: Some(42),
                badge: Some(1),
                channel_id: "club_games".to_owned(),
            },
        ));
        assert_eq!(out, PushOutcome::SkippedNotConfigured);
    }

    #[test]
    fn mint_apns_jwt_produces_three_part_es256_token() {
        let rng = SystemRandom::new();
        let pkcs8 = RingEcKey::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let b64 = base64::engine::general_purpose::STANDARD.encode(pkcs8.as_ref());
        let pem = format!("-----BEGIN PRIVATE KEY-----\\n{b64}\\n-----END PRIVATE KEY-----");

        let jwt =
            mint_apns_jwt("KEY1234567", "TEAM123456", &pem, 1_700_000_000).expect("mint_apns_jwt");
        let parts: Vec<&str> = jwt.split('.').collect();
        assert_eq!(parts.len(), 3);
        let header_json: serde_json::Value =
            serde_json::from_slice(&B64_URL_NO_PAD.decode(parts[0]).unwrap()).unwrap();
        assert_eq!(header_json["alg"], "ES256");
        assert_eq!(header_json["kid"], "KEY1234567");
        let claims_json: serde_json::Value =
            serde_json::from_slice(&B64_URL_NO_PAD.decode(parts[1]).unwrap()).unwrap();
        assert_eq!(claims_json["iss"], "TEAM123456");
        assert_eq!(claims_json["iat"], 1_700_000_000u64);
    }
}
