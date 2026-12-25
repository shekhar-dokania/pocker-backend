//! Backend-controlled remote configuration builder, JSON merge-patch, and TTL cache.

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Bytes;
use poker_auth::crypto::hex_encode;
use poker_auth::sha256;
use poker_billing::{
    CatalogPack, BILLING_TICK_DURATION_SECS, STANDARD_HOURLY_CENTI_CREDITS,
    STANDARD_TICK_CENTI_CREDITS, STARTER_GRANT_CENTI_CREDITS,
};
use poker_clubs::ClubGuardrails;
use poker_pg::PgRemoteConfigRepo;
use serde_json::{json, Value};
use tokio::sync::RwLock;

use crate::config::ServerConfig;
use crate::executor::now_secs;

/// Default key in `remote_config` table.
pub const REMOTE_CONFIG_KEY: &str = "global";

/// Default cache TTL for materialized remote config JSON.
pub const REMOTE_CONFIG_CACHE_TTL: Duration = Duration::from_secs(30);

/// Governance metadata for a runtime Remote Config feature flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FeatureFlagMeta {
    /// Dotted JSON path inside the remote config document.
    pub key: &'static str,
    /// Owning role/team accountable for this flag.
    pub owner: &'static str,
    /// ISO-8601 expiry or next review date (`YYYY-MM-DD`).
    pub review_date: &'static str,
    /// Safe baseline default state when no env/DB override is configured.
    pub default_enabled: bool,
    /// Concise summary of the flag's runtime behavior.
    pub description: &'static str,
}

/// Authoritative registry of all 8 runtime Remote Config feature flags.
pub const REMOTE_CONFIG_FLAG_REGISTRY: &[FeatureFlagMeta] = &[
    FeatureFlagMeta {
        key: "maintenance.enabled",
        owner: "platform-oncall",
        review_date: "2027-06-30",
        default_enabled: false,
        description: "Global kill-switch displaying scheduled maintenance banner to clients.",
    },
    FeatureFlagMeta {
        key: "auth.providers.facebook.enabled",
        owner: "auth-owner",
        review_date: "2027-03-31",
        default_enabled: false,
        description: "Facebook Login toggle (kept false by default pending Meta Business Verification).",
    },
    FeatureFlagMeta {
        key: "auth.providers.phone.enabled",
        owner: "auth-owner",
        review_date: "2027-06-30",
        default_enabled: false,
        description: "Controls phone number OTP sign-in availability.",
    },
    FeatureFlagMeta {
        key: "billing.promo_redemption_enabled",
        owner: "billing-owner",
        review_date: "2027-03-31",
        default_enabled: false,
        description: "Server-enforced toggle for Hosting Credits promo code redemption (iOS/Android).",
    },
    FeatureFlagMeta {
        key: "quick_seat.enabled",
        owner: "gameplay-owner",
        review_date: "2027-06-30",
        default_enabled: true,
        description: "Controls availability of instant 10/20 Play Chips Quick Seat tables.",
    },
    FeatureFlagMeta {
        key: "tournaments.enabled",
        owner: "tournaments-owner",
        review_date: "2027-03-31",
        default_enabled: false,
        description: "Master feature gate for Club Tournaments (multi-table MTT & SNG).",
    },
    FeatureFlagMeta {
        key: "stats.enabled",
        owner: "stats-owner",
        review_date: "2027-03-31",
        default_enabled: false,
        description: "Master feature gate for Player & Opponent Stats (Virtual Chip Win Rate / BB/100).",
    },
    FeatureFlagMeta {
        key: "stats.opponent_hud_enabled",
        owner: "stats-owner",
        review_date: "2027-03-31",
        default_enabled: true,
        description: "Global switch for opponent HUD & scouting (club guardrails may disable per club).",
    },
];

/// Remote feature gate and capacity limits for Club Tournaments (Multi-Table MTT & SNG).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RemoteTournamentsConfig {
    /// Master enable flag for Club Tournaments (`false` by default).
    pub enabled: bool,
    /// Maximum players allowed per tournament (`90` by default).
    pub max_players: u16,
    /// Maximum child tables allowed per tournament (`10` by default).
    pub max_tables_per_tournament: u16,
}

impl Default for RemoteTournamentsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_players: 90,
            max_tables_per_tournament: 10,
        }
    }
}

/// Remote feature gate and pricing configuration for Player & Opponent Stats ("Table Intel & Smart HUD").
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct RemoteStatsConfig {
    /// Master enable flag for Player & Opponent Stats (`false` by default).
    pub enabled: bool,
    /// Global switch for opponent HUD & opponent scouting (`true` by default; club guardrails may disable).
    pub opponent_hud_enabled: bool,
    /// Minimum hands required before classifying an archetype or emitting tips/leaks (`30` by default).
    pub min_hands_for_archetype: u64,
    /// Minimum hands required for `reliable` sample confidence (`100` by default).
    pub min_hands_for_reliable: u64,
    /// One-time free Pro trial length in days (`7` by default).
    pub pro_trial_days: u64,
    /// Hosting Credit cost in centi-credits for a 24-hour Pro pass (`200` by default).
    pub credit_pass_24h_cost_centi: u64,
    /// Hosting Credit cost in centi-credits for a 7-day Pro pass (`500` by default).
    pub credit_pass_7d_cost_centi: u64,
    /// Hosting Credit cost in centi-credits for a 30-day Pro pass (`1500` by default).
    pub credit_pass_30d_cost_centi: u64,
    /// Reserved store SKU for monthly Pro subscription.
    pub pro_monthly_sku: String,
    /// Reserved store SKU for annual Pro subscription.
    pub pro_annual_sku: String,
}

impl Default for RemoteStatsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            opponent_hud_enabled: true,
            min_hands_for_archetype: 30,
            min_hands_for_reliable: 100,
            pro_trial_days: 7,
            credit_pass_24h_cost_centi: 200,
            credit_pass_7d_cost_centi: 500,
            credit_pass_30d_cost_centi: 1_500,
            pro_monthly_sku: String::new(),
            pro_annual_sku: String::new(),
        }
    }
}

/// Materialized remote configuration response snapshot.
#[derive(Debug, Clone)]
pub struct CachedRemoteConfig {
    /// Serialized UTF-8 JSON bytes ready for HTTP response.
    pub json_bytes: Bytes,
    /// Quoted HTTP `ETag` (`"..."`) derived from SHA-256 of `json_bytes`.
    pub etag: String,
    /// Monotonic configuration version (`1` for baseline, incremented per DB/in-memory patch).
    pub version: i64,
    /// Instant after which the snapshot should be rebuilt.
    pub expires_at: Instant,
    /// Effective phone-auth toggle when an SMS provider adapter is wired (ignores `ServerConfig`
    /// default `false` so `MockSmsProvider` on `local_dev` works unless explicitly patched `false`).
    pub phone_enabled_with_provider: bool,
}

/// Service that materializes, caches, and updates remote configuration.
pub struct RemoteConfigService {
    pg_repo: Option<Arc<PgRemoteConfigRepo>>,
    in_memory_patch: RwLock<(i64, Value)>,
    cache: RwLock<Option<CachedRemoteConfig>>,
    cache_ttl: Duration,
}

impl RemoteConfigService {
    /// Creates a new [`RemoteConfigService`] backed optionally by PostgreSQL.
    pub fn new(pg_repo: Option<Arc<PgRemoteConfigRepo>>) -> Self {
        Self {
            pg_repo,
            in_memory_patch: RwLock::new((1, Value::Object(serde_json::Map::new()))),
            cache: RwLock::new(None),
            cache_ttl: REMOTE_CONFIG_CACHE_TTL,
        }
    }

    /// Returns the cached remote config snapshot, rebuilding it if missing or expired.
    pub async fn get_cached(&self, config: &ServerConfig) -> CachedRemoteConfig {
        {
            let guard = self.cache.read().await;
            if let Some(cached) = guard.as_ref() {
                if Instant::now() < cached.expires_at {
                    return cached.clone();
                }
            }
        }

        let built = self.rebuild(config).await;
        let mut guard = self.cache.write().await;
        *guard = Some(built.clone());
        built
    }

    /// Returns the effective [`RemoteTournamentsConfig`] from the cached remote configuration.
    pub async fn tournaments_config(&self, config: &ServerConfig) -> RemoteTournamentsConfig {
        let cached = self.get_cached(config).await;
        let Ok(doc) = serde_json::from_slice::<Value>(&cached.json_bytes) else {
            return RemoteTournamentsConfig::default();
        };
        let Some(t_val) = doc.get("tournaments") else {
            return RemoteTournamentsConfig::default();
        };
        serde_json::from_value::<RemoteTournamentsConfig>(t_val.clone())
            .unwrap_or_default()
    }

    /// Returns the effective [`RemoteStatsConfig`] from the cached remote configuration.
    pub async fn stats_config(&self, config: &ServerConfig) -> RemoteStatsConfig {
        let cached = self.get_cached(config).await;
        let Ok(doc) = serde_json::from_slice::<Value>(&cached.json_bytes) else {
            return RemoteStatsConfig::default();
        };
        let Some(s_val) = doc.get("stats") else {
            return RemoteStatsConfig::default();
        };
        serde_json::from_value::<RemoteStatsConfig>(s_val.clone()).unwrap_or_default()
    }

    /// Returns whether phone number OTP sign-in is enabled given `has_sms_provider` and any
    /// explicit `env`/`db` Remote Config patch for `auth.providers.phone.enabled`.
    pub async fn is_phone_auth_enabled(
        &self,
        config: &ServerConfig,
        has_sms_provider: bool,
    ) -> bool {
        if !has_sms_provider {
            return false;
        }
        self.get_cached(config).await.phone_enabled_with_provider
    }

    /// Returns whether promo code redemption is enabled for `platform` (`"ios"`, `"android"`,
    /// or `None` requiring both platforms enabled) (SEC-07). Defaults to `false` (fail-closed).
    pub async fn promo_redemption_enabled(
        &self,
        config: &ServerConfig,
        platform: Option<&str>,
    ) -> bool {
        let cached = self.get_cached(config).await;
        let Ok(doc) = serde_json::from_slice::<Value>(&cached.json_bytes) else {
            return false;
        };
        let Some(flag) = doc.get("billing").and_then(|b| b.get("promo_redemption_enabled")) else {
            return false;
        };
        match flag {
            Value::Bool(b) => *b,
            Value::Object(map) => match platform.map(|p| p.trim().to_ascii_lowercase()).as_deref() {
                Some("ios") => map.get("ios").and_then(Value::as_bool).unwrap_or(false),
                Some("android") => map.get("android").and_then(Value::as_bool).unwrap_or(false),
                _ => {
                    map.get("ios").and_then(Value::as_bool).unwrap_or(false)
                        && map.get("android").and_then(Value::as_bool).unwrap_or(false)
                }
            },
            _ => false,
        }
    }

    /// Persists a new JSON merge-patch object and immediately refreshes the cache.
    pub async fn update_patch(
        &self,
        config: &ServerConfig,
        patch: Value,
        updated_by: Option<&str>,
    ) -> Result<CachedRemoteConfig, String> {
        if !patch.is_object() {
            return Err("patch must be a JSON object".to_owned());
        }
        validate_remote_config_patch(&patch)?;

        let ts = now_secs() as i64;
        let new_version = if let Some(repo) = &self.pg_repo {
            repo.upsert_patch(REMOTE_CONFIG_KEY, patch.clone(), updated_by, ts)
                .await
                .map_err(|e| format!("failed to persist remote config patch: {e}"))?
        } else {
            let mut guard = self.in_memory_patch.write().await;
            guard.0 += 1;
            guard.1 = patch.clone();
            guard.0
        };

        let built = Self::materialize(config, new_version, &patch, self.cache_ttl);
        let mut guard = self.cache.write().await;
        *guard = Some(built.clone());
        Ok(built)
    }

    async fn rebuild(&self, config: &ServerConfig) -> CachedRemoteConfig {
        let (version, db_patch) = if let Some(repo) = &self.pg_repo {
            match repo.get_patch(REMOTE_CONFIG_KEY).await {
                Ok(Some((v, p))) => (v.max(1), p),
                Ok(None) => (1, Value::Object(serde_json::Map::new())),
                Err(e) => {
                    tracing::warn!(error = %e, "failed to load remote_config patch; falling back to defaults");
                    // Preserve last-known-good snapshot if one exists.
                    if let Some(prev) = self.cache.read().await.clone() {
                        let mut extended = prev;
                        extended.expires_at = Instant::now() + Duration::from_secs(5);
                        return extended;
                    }
                    (1, Value::Object(serde_json::Map::new()))
                }
            }
        } else {
            self.in_memory_patch.read().await.clone()
        };

        Self::materialize(config, version, &db_patch, self.cache_ttl)
    }

    fn materialize(
        config: &ServerConfig,
        version: i64,
        db_patch: &Value,
        ttl: Duration,
    ) -> CachedRemoteConfig {
        let mut doc = build_base_remote_config_json(config, version, now_secs());
        let mut phone_override_doc = json!({
            "auth": { "providers": { "phone": { "enabled": true } } }
        });

        if let Some(env_patch) = load_env_override_patch() {
            merge_json_patch(&mut doc, &env_patch);
            merge_json_patch(&mut phone_override_doc, &env_patch);
        }
        if db_patch.is_object() {
            merge_json_patch(&mut doc, db_patch);
            merge_json_patch(&mut phone_override_doc, db_patch);
        }

        // Security invariant: never allow env/DB patches to bypass ServerConfig gates.
        enforce_security_boundaries(&mut doc, config);
        crate::telemetry::tag_sentry_remote_config(&doc);

        let phone_enabled_with_provider = phone_override_doc
            .pointer("/auth/providers/phone/enabled")
            .and_then(Value::as_bool)
            .unwrap_or(true);

        let serialized = serde_json::to_vec(&doc).unwrap_or_else(|_| b"{}".to_vec());
        let digest = sha256(&serialized);
        let etag = format!("\"{}\"", &hex_encode(&digest)[..16]);

        CachedRemoteConfig {
            json_bytes: Bytes::from(serialized),
            etag,
            version,
            expires_at: Instant::now() + ttl,
            phone_enabled_with_provider,
        }
    }
}

/// Recursively applies an RFC 7396 JSON merge patch onto `target`.
pub fn merge_json_patch(target: &mut Value, patch: &Value) {
    match (target, patch) {
        (Value::Object(target_map), Value::Object(patch_map)) => {
            for (k, v) in patch_map {
                if v.is_null() {
                    target_map.remove(k);
                } else {
                    match target_map.get_mut(k) {
                        Some(existing) if existing.is_object() && v.is_object() => {
                            merge_json_patch(existing, v);
                        }
                        _ => {
                            target_map.insert(k.clone(), v.clone());
                        }
                    }
                }
            }
        }
        (target_slot, patch_val) => {
            *target_slot = patch_val.clone();
        }
    }
}

/// Validates remote config merge patches against URL allowlists and safe numeric bounds (`SEC-24`).
pub fn validate_remote_config_patch(patch: &Value) -> Result<(), String> {
    if let Some(urls) = patch.get("urls") {
        let obj = urls
            .as_object()
            .ok_or_else(|| "urls must be a JSON object".to_owned())?;
        for (key, val) in obj {
            if val.is_null() {
                continue;
            }
            let s = val
                .as_str()
                .ok_or_else(|| format!("urls.{key} must be a string"))?;
            validate_allowlisted_https_url(key, s)?;
        }
    }
    if let Some(stats) = patch.get("stats").and_then(Value::as_object) {
        for price_key in [
            "credit_pass_24h_cost_centi",
            "credit_pass_7d_cost_centi",
            "credit_pass_30d_cost_centi",
        ] {
            if let Some(v) = stats.get(price_key).filter(|v| !v.is_null()) {
                let n = v
                    .as_u64()
                    .ok_or_else(|| format!("stats.{price_key} must be a positive integer"))?;
                if !(1..=100_000).contains(&n) {
                    return Err(format!("stats.{price_key} must be between 1 and 100000"));
                }
            }
        }
        for hand_key in ["min_hands_for_reliable", "min_hands_for_archetype"] {
            if let Some(v) = stats.get(hand_key).filter(|v| !v.is_null()) {
                let n = v
                    .as_u64()
                    .ok_or_else(|| format!("stats.{hand_key} must be a positive integer"))?;
                if !(1..=100_000).contains(&n) {
                    return Err(format!("stats.{hand_key} must be between 1 and 100000"));
                }
            }
        }
    }
    if let Some(tourneys) = patch.get("tournaments").and_then(Value::as_object) {
        if let Some(v) = tourneys.get("max_players_limit").filter(|v| !v.is_null()) {
            let n = v
                .as_u64()
                .ok_or_else(|| "tournaments.max_players_limit must be an integer".to_owned())?;
            if !(2..=1_000).contains(&n) {
                return Err("tournaments.max_players_limit must be between 2 and 1000".to_owned());
            }
        }
        if let Some(v) = tourneys.get("max_tables_limit").filter(|v| !v.is_null()) {
            let n = v
                .as_u64()
                .ok_or_else(|| "tournaments.max_tables_limit must be an integer".to_owned())?;
            if !(1..=200).contains(&n) {
                return Err("tournaments.max_tables_limit must be between 1 and 200".to_owned());
            }
        }
    }
    Ok(())
}

fn validate_allowlisted_https_url(field: &str, raw: &str) -> Result<(), String> {
    let trimmed = raw.trim();
    let Some(rest) = trimmed.strip_prefix("https://") else {
        return Err(format!("urls.{field} must use https://"));
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.is_empty() || authority.contains('@') {
        return Err(format!("urls.{field} has invalid host"));
    }
    let host = authority
        .split(':')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let allowed = matches!(
        host.as_str(),
        "acekicker.app" | "apps.apple.com" | "play.google.com"
    ) || host.ends_with(".acekicker.app");
    if !allowed {
        return Err(format!(
            "urls.{field} host '{host}' is not in the allowed domain list"
        ));
    }
    Ok(())
}

/// Enforces hard server-side security boundaries that cannot be weakened via config patches.
pub fn enforce_security_boundaries(doc: &mut Value, config: &ServerConfig) {
    if let Some(auth) = doc.get_mut("auth").and_then(Value::as_object_mut) {
        auth.insert(
            "dev_login_enabled".to_owned(),
            Value::Bool(config.allow_dev_login),
        );
    }
    if let Some(billing) = doc.get_mut("billing").and_then(Value::as_object_mut) {
        billing.insert(
            "beta_purchase_enabled".to_owned(),
            Value::Bool(config.allow_beta_purchase),
        );
    }
}

fn load_env_override_patch() -> Option<Value> {
    if let Ok(raw) = std::env::var("POKER_REMOTE_CONFIG_JSON") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            match serde_json::from_str::<Value>(trimmed) {
                Ok(v) if v.is_object() => return Some(v),
                Ok(_) => tracing::warn!("POKER_REMOTE_CONFIG_JSON must be a JSON object"),
                Err(e) => tracing::warn!(error = %e, "invalid POKER_REMOTE_CONFIG_JSON"),
            }
        }
    }
    if let Ok(path) = std::env::var("POKER_REMOTE_CONFIG_PATH") {
        let trimmed = path.trim();
        if !trimmed.is_empty() {
            match std::fs::read_to_string(trimmed) {
                Ok(raw) => match serde_json::from_str::<Value>(&raw) {
                    Ok(v) if v.is_object() => return Some(v),
                    Ok(_) => tracing::warn!("POKER_REMOTE_CONFIG_PATH JSON must be an object"),
                    Err(e) => tracing::warn!(error = %e, path = trimmed, "invalid remote config JSON file"),
                },
                Err(e) => tracing::warn!(error = %e, path = trimmed, "failed to read POKER_REMOTE_CONFIG_PATH"),
            }
        }
    }
    None
}

fn support_email_from_env() -> String {
    std::env::var("POKER_SUPPORT_EMAIL")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "support@acekicker.app".to_owned())
}

fn share_web_base_url(config: &ServerConfig) -> String {
    let base = config
        .public_base_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("https://acekicker.app");
    base.trim_end_matches('/')
        .replace("://staging-api.acekicker.app", "://staging.acekicker.app")
        .replace("://api.acekicker.app", "://acekicker.app")
}

/// Builds the baseline `schema_version: 1` remote configuration JSON document.
pub fn build_base_remote_config_json(
    config: &ServerConfig,
    config_version: i64,
    generated_at_secs: u64,
) -> Value {
    let support_email = support_email_from_env();
    let web_base = share_web_base_url(config);
    let guardrails = ClubGuardrails::default();
    let packs: Vec<Value> = CatalogPack::mvp_catalog()
        .into_iter()
        .map(|p| {
            json!({
                "sku": p.sku,
                "title": p.title,
                "subtitle": p.subtitle,
                "centi_credits": p.centi_credits,
                "credits": p.credits,
                "estimated_hours": p.estimated_hours,
                "display_price": p.display_price,
                "currency": p.currency,
                "badge": p.badge,
            })
        })
        .collect();

    let google_enabled = config.google_client_id.is_some() || !config.google_client_ids.is_empty();
    let apple_enabled = config.apple_bundle_id.is_some() || !config.apple_client_ids.is_empty();
    // Keep Facebook Login disabled by default in release builds while Meta Business Verification
    // is pending; can be re-enabled anytime via Remote Config (`PUT /v1/admin/config`).
    let facebook_enabled = false;
    let phone_enabled = config.phone_auth_enabled();

    json!({
        "schema_version": 1,
        "config_version": config_version,
        "generated_at_secs": generated_at_secs,
        "ttl_secs": 60,
        "maintenance": {
            "enabled": false,
            "title": "Scheduled Maintenance",
            "message": "Ace Kicker is undergoing a brief upgrade. Please check back in a few minutes.",
            "allow_active_tables": true
        },
        "platforms": {
            "ios": {
                "min_supported_build": 1,
                "recommended_build": 50,
                "min_supported_version": "1.0",
                "latest_version": "1.0",
                "force_update_title": "Update Required",
                "force_update_message": "Please update Ace Kicker from the App Store to continue playing.",
                "soft_update_message": "A newer version of Ace Kicker is available.",
                "store_url": "https://apps.apple.com/app/id6846965652"
            },
            "android": {
                "min_supported_build": 1,
                "recommended_build": 42,
                "min_supported_version": "1.0.37",
                "latest_version": "1.0.41",
                "force_update_title": "Update Required",
                "force_update_message": "Please update Ace Kicker from Google Play to continue playing.",
                "soft_update_message": "A newer version of Ace Kicker is available.",
                "store_url": "https://play.google.com/store/apps/details?id=com.shekhardokania.clubpoker"
            }
        },
        "urls": {
            "terms_url": format!("{web_base}/terms"),
            "privacy_url": format!("{web_base}/privacy"),
            "data_deletion_url": format!("{web_base}/data-deletion"),
            "support_url": format!("mailto:{support_email}"),
            "support_email": support_email,
            "share_web_base_url": web_base,
            "connectivity_probe_url": "https://cp.cloudflare.com/generate_204"
        },
        "auth": {
            "dev_login_enabled": config.allow_dev_login,
            "age_gate_copy": "Ace Kicker hosts private play-chip poker games with zero real-world cash value. By continuing, you confirm you are at least 18 years old and agree to our Terms of Service and Privacy Policy, including zero tolerance for objectionable content or abusive behavior.",
            "providers": {
                "google": { "enabled": google_enabled },
                "apple": { "enabled": apple_enabled },
                "facebook": {
                    "enabled": facebook_enabled,
                    "oauth_dialog_url": "https://www.facebook.com/v21.0/dialog/oauth"
                },
                "phone": { "enabled": phone_enabled }
            }
        },
        "billing": {
            "iap_enabled": { "ios": true, "android": true },
            "beta_purchase_enabled": config.allow_beta_purchase,
            "promo_redemption_enabled": { "ios": false, "android": false },
            "promo_hints": [],
            "promo_placeholder": "Enter promo code",
            "promo_banner_copy": "Have a promo or voucher code? Redeem it below to add Hosting Credits.",
            "iap_unavailable_copy": {
                "ios": "App Store in-app purchases are temporarily unavailable. Please check your connection and pull to refresh.",
                "android": "Google Play Billing is temporarily unavailable on this device. Please ensure you are signed in to Google Play and try refreshing."
            },
            "iap_unavailable_button_label": "Unavailable",
            "hosting_credits_disclosure": "Hosting Credits pay for private table hosting time only; no cash value, cannot be exchanged for chips or cash",
            "rates": {
                "hourly_rate_centi_credits": STANDARD_HOURLY_CENTI_CREDITS,
                "tick_cost_centi_credits": STANDARD_TICK_CENTI_CREDITS,
                "tick_duration_secs": BILLING_TICK_DURATION_SECS,
                "starter_grant_centi_credits": STARTER_GRANT_CENTI_CREDITS,
                "preflight_min_centi_credits": STANDARD_HOURLY_CENTI_CREDITS
            },
            "packs": packs,
            "history_page_size": 30
        },
        "quick_seat": {
            "enabled": true,
            "variants": ["NLH", "PLO4", "PLO5", "ROE"],
            "default_variant": "NLH",
            "allowed_seat_counts": [9],
            "default_max_seats": 9,
            "small_blind": 10,
            "big_blind": 20,
            "min_buyin": 400,
            "max_buyin": 4000,
            "default_buyin": 2000,
            "reload_amount": 2000,
            "subtitle_copy": "Jump straight into a 10/20 table — no invite needed",
            "lookup_min_ms": 4000,
            "lookup_max_ms": 6800
        },
        "tables": {
            "club_pool_enabled": false,
            "limits": {
                "club_pool_max_bps": 1000,
                "min_seats": 2,
                "max_seats": 9,
                "min_buyin_floor": guardrails.min_buyin_floor,
                "max_buyin_ceiling": guardrails.max_buyin_ceiling,
                "timebank_max_ms": 120_000,
                "timebank_max_chips": 10,
                "timebank_replenish_hands": 10,
                "club_name_max_len": 64,
                "table_name_max_len": 48,
                "display_name_max_len": 32
            },
            "presets": {
                "blinds": [[10, 20], [25, 50], [50, 100]],
                "seat_counts": [2, 6, 9],
                "action_clock_secs": [15, 20, 30, 0],
                "timebank_secs": [0, 15, 30, 60],
                "timebank_chips": [1, 2, 3, 5],
                "disconnect_grace_secs": [30, 60]
            }
        },
        "tournaments": {
            "enabled": false,
            "max_players": 90,
            "max_tables_per_tournament": 10
        },
        "stats": {
            "enabled": false,
            "opponent_hud_enabled": true,
            "min_hands_for_archetype": 30,
            "min_hands_for_reliable": 100,
            "pro_trial_days": 7,
            "credit_pass_24h_cost_centi": 200,
            "credit_pass_7d_cost_centi": 500,
            "credit_pass_30d_cost_centi": 1500,
            "pro_monthly_sku": "",
            "pro_annual_sku": ""
        },
        "limits": {
            "hand_history_page_size": 50,
            "notifications_page_size": 40,
            "club_tables_page_size": 150,
            "chat_max_length": 120,
            "grievance_categories": [
                { "id": "Gameplay", "label": "Gameplay" },
                { "id": "Billing", "label": "Billing" },
                { "id": "Moderation", "label": "Moderation" },
                { "id": "Account", "label": "Account" },
                { "id": "Other", "label": "Other" }
            ],
            "grievance_subject_max_len": 120,
            "grievance_description_max_len": 2000,
            "ws": {
                "heartbeat_interval_ms": 5000,
                "stale_timeout_ms": 20000,
                "foreground_stale_ms": 12000,
                "reconnect_max_backoff_ms": 8000
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ServerConfig;

    #[test]
    fn base_remote_config_disables_facebook_login_by_default_even_when_app_id_configured() {
        let mut cfg = ServerConfig::local_dev("127.0.0.1:0");
        cfg.facebook_app_id = Some("1905327113830538".to_owned());
        let json = build_base_remote_config_json(&cfg, 1, 1_700_000_000);
        assert_eq!(
            json["auth"]["providers"]["facebook"]["enabled"],
            serde_json::json!(false)
        );
        assert_eq!(json["platforms"]["ios"]["recommended_build"], 50);
        assert_eq!(json["platforms"]["ios"]["latest_version"], "1.0");
        assert_eq!(json["platforms"]["android"]["recommended_build"], 42);
        assert_eq!(json["platforms"]["android"]["latest_version"], "1.0.41");
    }

    #[test]
    fn flag_registry_covers_all_eight_runtime_flags_with_metadata() {
        assert_eq!(REMOTE_CONFIG_FLAG_REGISTRY.len(), 8);
        let expected_keys = [
            "maintenance.enabled",
            "auth.providers.facebook.enabled",
            "auth.providers.phone.enabled",
            "billing.promo_redemption_enabled",
            "quick_seat.enabled",
            "tournaments.enabled",
            "stats.enabled",
            "stats.opponent_hud_enabled",
        ];
        for key in expected_keys {
            let meta = REMOTE_CONFIG_FLAG_REGISTRY
                .iter()
                .find(|m| m.key == key)
                .unwrap_or_else(|| panic!("missing flag metadata for {key}"));
            assert!(!meta.owner.is_empty());
            assert_eq!(meta.review_date.len(), 10);
            assert!(!meta.description.is_empty());
        }
        let fb = REMOTE_CONFIG_FLAG_REGISTRY
            .iter()
            .find(|m| m.key == "auth.providers.facebook.enabled")
            .unwrap();
        assert!(!fb.default_enabled);
        let phone = REMOTE_CONFIG_FLAG_REGISTRY
            .iter()
            .find(|m| m.key == "auth.providers.phone.enabled")
            .unwrap();
        assert!(!phone.default_enabled);
    }

    #[tokio::test]
    async fn dual_state_matrix_roundtrips_every_registered_flag() {
        let cfg = ServerConfig::local_dev("127.0.0.1:0");
        let svc = RemoteConfigService::new(None);

        // Verify baseline defaults match registry.
        let base = svc.get_cached(&cfg).await;
        let base_doc: Value = serde_json::from_slice(&base.json_bytes).expect("valid json");
        for meta in REMOTE_CONFIG_FLAG_REGISTRY {
            let actual = match meta.key {
                "billing.promo_redemption_enabled" => {
                    base_doc["billing"]["promo_redemption_enabled"]["ios"]
                        .as_bool()
                        .unwrap()
                        && base_doc["billing"]["promo_redemption_enabled"]["android"]
                            .as_bool()
                            .unwrap()
                }
                _ => {
                    let ptr = format!("/{}", meta.key.replace('.', "/"));
                    base_doc.pointer(&ptr).and_then(Value::as_bool).unwrap()
                }
            };
            assert_eq!(
                actual, meta.default_enabled,
                "default mismatch for {}",
                meta.key
            );
        }

        // With no explicit phone patch, is_phone_auth_enabled follows has_sms_provider.
        assert!(!svc.is_phone_auth_enabled(&cfg, false).await);
        assert!(svc.is_phone_auth_enabled(&cfg, true).await);

        // Exercise both true and false states for all 8 flags.
        for enabled in [false, true] {
            let patch = json!({
                "maintenance": { "enabled": enabled },
                "auth": {
                    "providers": {
                        "facebook": { "enabled": enabled },
                        "phone": { "enabled": enabled }
                    }
                },
                "billing": { "promo_redemption_enabled": { "ios": enabled, "android": enabled } },
                "quick_seat": { "enabled": enabled },
                "tournaments": { "enabled": enabled },
                "stats": { "enabled": enabled, "opponent_hud_enabled": enabled }
            });
            let updated = svc
                .update_patch(&cfg, patch, Some("dual-state-test"))
                .await
                .expect("valid patch");
            let doc: Value = serde_json::from_slice(&updated.json_bytes).expect("valid json");
            let roundtripped: Value =
                serde_json::from_str(&serde_json::to_string(&doc).expect("serialize"))
                    .expect("deserialize");

            assert_eq!(roundtripped["maintenance"]["enabled"], enabled);
            assert_eq!(
                roundtripped["auth"]["providers"]["facebook"]["enabled"],
                enabled
            );
            assert_eq!(
                roundtripped["auth"]["providers"]["phone"]["enabled"],
                enabled
            );
            assert_eq!(svc.is_phone_auth_enabled(&cfg, true).await, enabled);
            assert!(!svc.is_phone_auth_enabled(&cfg, false).await);
            assert_eq!(
                svc.promo_redemption_enabled(&cfg, Some("ios")).await,
                enabled
            );
            assert_eq!(
                svc.promo_redemption_enabled(&cfg, Some("android")).await,
                enabled
            );
            assert_eq!(svc.promo_redemption_enabled(&cfg, None).await, enabled);
            assert_eq!(roundtripped["quick_seat"]["enabled"], enabled);
            assert_eq!(svc.tournaments_config(&cfg).await.enabled, enabled);
            let stats = svc.stats_config(&cfg).await;
            assert_eq!(stats.enabled, enabled);
            assert_eq!(stats.opponent_hud_enabled, enabled);
        }
    }
}
