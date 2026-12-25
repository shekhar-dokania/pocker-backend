//! Structured `tracing` logging initialization and Prometheus metric exposition.

use std::sync::{Once, OnceLock};

use metrics_exporter_prometheus::{Matcher, PrometheusBuilder, PrometheusHandle};
use sentry_tracing::EventFilter;
use tracing::Level;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::EnvFilter;

static TRACING_INIT: Once = Once::new();
static PROMETHEUS_HANDLE: OnceLock<PrometheusHandle> = OnceLock::new();

fn sentry_error_layer<S>() -> impl tracing_subscriber::Layer<S>
where
    S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
{
    sentry_tracing::layer().event_filter(|md| match *md.level() {
        Level::ERROR => EventFilter::Event,
        Level::WARN => EventFilter::Breadcrumb,
        _ => EventFilter::Ignore,
    })
}

/// Initialize global structured `tracing` subscriber once per process.
///
/// Respects `RUST_LOG`, defaulting to `info,poker_server=info,poker_pg=info,poker_infra=info`.
/// Forwards `ERROR`-level events to Sentry when `SENTRY_DSN` is configured.
pub fn init_tracing(json: bool) {
    TRACING_INIT.call_once(|| {
        let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| {
            EnvFilter::new("info,poker_server=info,poker_pg=info,poker_infra=info")
        });
        if json {
            let _ = tracing_subscriber::registry()
                .with(filter)
                .with(
                    tracing_subscriber::fmt::layer()
                        .json()
                        .with_current_span(true),
                )
                .with(sentry_error_layer())
                .try_init();
        } else {
            let _ = tracing_subscriber::registry()
                .with(filter)
                .with(tracing_subscriber::fmt::layer().compact())
                .with(sentry_error_layer())
                .try_init();
        }
    });
}

const MS_BUCKETS: &[f64] = &[
    1.0, 2.0, 5.0, 10.0, 25.0, 50.0, 100.0, 250.0, 500.0, 1000.0, 2500.0, 5000.0,
];

/// Install (once per process) and return a clone of the Prometheus scrape handle.
#[must_use]
pub fn init_prometheus() -> PrometheusHandle {
    PROMETHEUS_HANDLE
        .get_or_init(|| {
            let builder = PrometheusBuilder::new()
                .set_buckets_for_metric(Matcher::Suffix("_ms".to_string()), MS_BUCKETS)
                .unwrap_or_else(|_| PrometheusBuilder::new());
            builder
                .install_recorder()
                .unwrap_or_else(|_| PrometheusBuilder::new().build_recorder().handle())
        })
        .clone()
}

/// Render current Prometheus exposition text (`GET /metrics`).
#[must_use]
pub fn render_metrics(handle: &PrometheusHandle) -> String {
    handle.render()
}

/// Update `poker_tables_active` gauge.
pub fn record_tables_active(count: usize) {
    metrics::gauge!("poker_tables_active").set(count as f64);
}

/// Update `poker_quick_seat_tables_active` gauge.
pub fn record_quick_seat_tables_active(count: usize) {
    metrics::gauge!("poker_quick_seat_tables_active").set(count as f64);
}

/// Increment `poker_hands_completed_total{variant=...}` counter.
pub fn inc_hands_completed(variant: &str) {
    metrics::counter!("poker_hands_completed_total", "variant" => variant.to_owned()).increment(1);
}

/// Increment `poker_quick_seat_hands_completed_total{variant=...}` counter.
pub fn inc_quick_seat_hands_completed(variant: &str) {
    metrics::counter!(
        "poker_quick_seat_hands_completed_total",
        "variant" => variant.to_owned()
    )
    .increment(1);
}

/// Record client-action-to-broadcast latency (`poker_action_latency_ms`).
pub fn observe_action_latency_ms(ms: f64) {
    metrics::histogram!("poker_action_latency_ms").record(ms);
}

/// Record WebSocket session reconnect/resume duration (`poker_ws_reconnect_duration_ms`).
pub fn observe_ws_reconnect_duration_ms(ms: f64) {
    metrics::histogram!("poker_ws_reconnect_duration_ms").record(ms);
}

/// Record NATS WAL flush duration (`poker_wal_flush_ms`).
pub fn observe_wal_flush_ms(ms: f64) {
    metrics::histogram!("poker_wal_flush_ms").record(ms);
}

/// Increment `poker_billing_tick_failures_total` counter.
pub fn inc_billing_tick_failure() {
    metrics::counter!("poker_billing_tick_failures_total").increment(1);
}

/// Increment `poker_ws_connections` gauge.
pub fn inc_ws_connections() {
    metrics::gauge!("poker_ws_connections").increment(1.0);
}

/// Decrement `poker_ws_connections` gauge.
pub fn dec_ws_connections() {
    metrics::gauge!("poker_ws_connections").decrement(1.0);
}

/// Increment `poker_ws_drops_total{reason=...}` counter.
pub fn inc_ws_drop(reason: &str) {
    metrics::counter!("poker_ws_drops_total", "reason" => reason.to_owned()).increment(1);
}

/// Record an HTTP request counter and duration histogram using a bounded route template.
pub fn record_http_request(method: &str, route: &str, status: u16, duration_ms: f64) {
    let status_class = match status {
        200..=299 => "2xx",
        300..=399 => "3xx",
        400..=499 => "4xx",
        500..=599 => "5xx",
        _ => "other",
    };
    metrics::counter!(
        "poker_http_requests_total",
        "method" => method.to_owned(),
        "route" => route.to_owned(),
        "status_class" => status_class
    )
    .increment(1);
    metrics::histogram!(
        "poker_http_request_duration_ms",
        "method" => method.to_owned(),
        "route" => route.to_owned()
    )
    .record(duration_ms);
}

/// Normalize client platform header (`x-app-platform` / `x-platform`) to a bounded label.
#[must_use]
pub fn normalize_client_platform(raw: Option<&str>) -> &'static str {
    let Some(val) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return "unknown";
    };
    if val.eq_ignore_ascii_case("android") {
        "android"
    } else if val.eq_ignore_ascii_case("ios") {
        "ios"
    } else if val.eq_ignore_ascii_case("web") {
        "web"
    } else {
        "unknown"
    }
}

/// Sanitize `x-app-version` into a bounded cardinality label (`X.Y`, `X.Y.Z`, `"other"`, or `"unknown"`).
#[must_use]
pub fn sanitize_app_version(raw: Option<&str>) -> String {
    let Some(val) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return "unknown".to_owned();
    };
    if val.len() > 24 || !val.is_ascii() {
        return "other".to_owned();
    }
    let parts: Vec<&str> = val.split('.').collect();
    if !(parts.len() == 2 || parts.len() == 3) {
        return "other".to_owned();
    }
    let valid = parts
        .iter()
        .all(|p| !p.is_empty() && p.len() <= 6 && p.bytes().all(|b| b.is_ascii_digit()));
    if valid {
        val.to_owned()
    } else {
        "other".to_owned()
    }
}

/// Sanitize `x-app-build` header (digits only, length `<= 16`), returning `None` if absent or invalid.
#[must_use]
pub fn sanitize_app_build(raw: Option<&str>) -> Option<String> {
    let val = raw.map(str::trim).filter(|s| !s.is_empty())?;
    if val.len() <= 16 && val.bytes().all(|b| b.is_ascii_digit()) {
        Some(val.to_owned())
    } else {
        None
    }
}

/// Increment `poker_http_client_requests_total{platform,app_version}` with bounded labels.
pub fn record_http_client_request(platform: &str, app_version: &str) {
    metrics::counter!(
        "poker_http_client_requests_total",
        "platform" => platform.to_owned(),
        "app_version" => app_version.to_owned()
    )
    .increment(1);
}

/// Extract bounded Sentry scope tag pairs reflecting active Remote Config feature flags.
#[must_use]
pub fn extract_sentry_rc_tags(doc: &serde_json::Value) -> [(&'static str, &'static str); 5] {
    let flag = |pointer: &str| -> &'static str {
        if doc.pointer(pointer).and_then(serde_json::Value::as_bool) == Some(true) {
            "true"
        } else {
            "false"
        }
    };
    [
        ("rc_tournaments", flag("/tournaments/enabled")),
        ("rc_stats", flag("/stats/enabled")),
        ("rc_opponent_hud", flag("/stats/opponent_hud_enabled")),
        ("rc_quick_seat", flag("/quick_seat/enabled")),
        ("rc_maintenance", flag("/maintenance/enabled")),
    ]
}

/// Tag the current Sentry scope with active Remote Config feature flags.
pub fn tag_sentry_remote_config(doc: &serde_json::Value) {
    let tags = extract_sentry_rc_tags(doc);
    sentry::configure_scope(|scope| {
        for (k, v) in tags {
            scope.set_tag(k, v);
        }
    });
}

/// Parse serialized Remote Config JSON bytes and tag the Sentry scope.
pub fn tag_sentry_remote_config_bytes(json_bytes: &[u8]) {
    if let Ok(doc) = serde_json::from_slice::<serde_json::Value>(json_bytes) {
        tag_sentry_remote_config(&doc);
    }
}

/// Increment `poker_llm_budget_rejected_total{window=...}` counter (`"daily"` or `"monthly"`).
pub fn inc_llm_budget_rejected(window: &'static str) {
    metrics::counter!("poker_llm_budget_rejected_total", "window" => window).increment(1);
}

/// Increment `poker_rate_limit_rejected_total{limiter=...}` counter (`"ip"` or `"redeem"`).
pub fn inc_rate_limit_rejected(limiter: &'static str) {
    metrics::counter!("poker_rate_limit_rejected_total", "limiter" => limiter).increment(1);
}

/// Increment `poker_anti_collusion_signals_total{signal=...}` counter (`"same_subnet"` or `"same_device"`).
pub fn inc_anti_collusion_signal(signal: &'static str) {
    metrics::counter!("poker_anti_collusion_signals_total", "signal" => signal).increment(1);
}

/// Increment `poker_phone_otp_requests_total{outcome=...}` counter
/// (`"sent"`, `"rate_limited"`, `"invalid"`, or `"failed"`).
pub fn inc_phone_otp_request(outcome: &'static str) {
    metrics::counter!("poker_phone_otp_requests_total", "outcome" => outcome).increment(1);
}

/// Increment `poker_phone_otp_verifies_total{outcome=...}` counter
/// (`"success"`, `"invalid_code"`, `"expired"`, or `"locked_out"`).
pub fn inc_phone_otp_verify(outcome: &'static str) {
    metrics::counter!("poker_phone_otp_verifies_total", "outcome" => outcome).increment(1);
}

/// Bounded product funnel KPI events exported via `poker_funnel_events_total{event,platform}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FunnelEvent {
    /// New user account created via authentication.
    AuthRegister,
    /// New club created.
    ClubCreated,
    /// User joined a club (direct, code, or tournament recruitment).
    ClubJoined,
    /// Club or standalone table created.
    TableCreated,
    /// Quick Seat table created or joined.
    QuickSeatJoined,
    /// Player registered for a tournament.
    TournamentRegistered,
    /// Player started a Stats Pro free trial.
    StatsTrialStarted,
    /// Player unlocked Stats Pro via credit pass or verified subscription.
    StatsProUnlocked,
}

impl FunnelEvent {
    /// Static bounded Prometheus label value for this funnel event.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AuthRegister => "auth_register",
            Self::ClubCreated => "club_created",
            Self::ClubJoined => "club_joined",
            Self::TableCreated => "table_created",
            Self::QuickSeatJoined => "quick_seat_joined",
            Self::TournamentRegistered => "tournament_registered",
            Self::StatsTrialStarted => "stats_trial_started",
            Self::StatsProUnlocked => "stats_pro_unlocked",
        }
    }
}

/// Increment `poker_funnel_events_total{event,platform}` with bounded labels.
pub fn record_funnel_event(event: FunnelEvent, platform: &str) {
    let normalized_platform = normalize_client_platform(Some(platform));
    metrics::counter!(
        "poker_funnel_events_total",
        "event" => event.as_str(),
        "platform" => normalized_platform
    )
    .increment(1);
}

/// Increment `poker_ws_upgrade_errors_total{reason=...}` counter.
pub fn inc_ws_upgrade_error(reason: &'static str) {
    metrics::counter!("poker_ws_upgrade_errors_total", "reason" => reason).increment(1);
}

/// Update PostgreSQL connection pool gauges from in-memory pool atomics (zero DB queries).
pub fn record_pg_pool_stats(total: u32, idle: usize, max_connections: u32) {
    let idle_u32 = idle as u32;
    let active = total.saturating_sub(idle_u32);
    metrics::gauge!("poker_pg_pool_connections_total").set(total as f64);
    metrics::gauge!("poker_pg_pool_connections_idle").set(idle_u32 as f64);
    metrics::gauge!("poker_pg_pool_connections_active").set(active as f64);
    metrics::gauge!("poker_pg_pool_max_connections").set(max_connections as f64);
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn normalize_client_platform_bounds_values() {
        assert_eq!(normalize_client_platform(Some("android")), "android");
        assert_eq!(normalize_client_platform(Some("  iOS ")), "ios");
        assert_eq!(normalize_client_platform(Some("WEB")), "web");
        assert_eq!(normalize_client_platform(Some("desktop")), "unknown");
        assert_eq!(normalize_client_platform(Some("")), "unknown");
        assert_eq!(normalize_client_platform(None), "unknown");
    }

    #[test]
    fn sanitize_app_version_bounds_cardinality() {
        assert_eq!(sanitize_app_version(None), "unknown");
        assert_eq!(sanitize_app_version(Some("   ")), "unknown");
        assert_eq!(sanitize_app_version(Some("1.0")), "1.0");
        assert_eq!(sanitize_app_version(Some(" 1.0.40 ")), "1.0.40");
        assert_eq!(sanitize_app_version(Some("1")), "other");
        assert_eq!(sanitize_app_version(Some("1.2.3.4")), "other");
        assert_eq!(sanitize_app_version(Some("1.0.40-beta")), "other");
        assert_eq!(sanitize_app_version(Some("1..2")), "other");
        assert_eq!(sanitize_app_version(Some("1234567.0")), "other");
        assert_eq!(
            sanitize_app_version(Some("999999.999999.999999")),
            "999999.999999.999999"
        );
        assert_eq!(sanitize_app_version(Some(&"1.".repeat(20))), "other");
    }

    #[test]
    fn sanitize_app_build_accepts_bounded_digits_only() {
        assert_eq!(sanitize_app_build(None), None);
        assert_eq!(sanitize_app_build(Some("")), None);
        assert_eq!(sanitize_app_build(Some(" 49 ")), Some("49".to_owned()));
        assert_eq!(
            sanitize_app_build(Some("1234567890123456")),
            Some("1234567890123456".to_owned())
        );
        assert_eq!(sanitize_app_build(Some("12345678901234567")), None);
        assert_eq!(sanitize_app_build(Some("49a")), None);
        assert_eq!(sanitize_app_build(Some("1.0.49")), None);
    }

    #[test]
    fn extract_sentry_rc_tags_maps_all_five_flags() {
        let empty = json!({});
        assert_eq!(
            extract_sentry_rc_tags(&empty),
            [
                ("rc_tournaments", "false"),
                ("rc_stats", "false"),
                ("rc_opponent_hud", "false"),
                ("rc_quick_seat", "false"),
                ("rc_maintenance", "false"),
            ]
        );

        let mixed = json!({
            "tournaments": { "enabled": true },
            "stats": { "enabled": false, "opponent_hud_enabled": true },
            "quick_seat": { "enabled": true },
            "maintenance": { "enabled": "yes" }
        });
        assert_eq!(
            extract_sentry_rc_tags(&mixed),
            [
                ("rc_tournaments", "true"),
                ("rc_stats", "false"),
                ("rc_opponent_hud", "true"),
                ("rc_quick_seat", "true"),
                ("rc_maintenance", "false"),
            ]
        );
    }

    #[test]
    fn funnel_events_and_collusion_metrics_render_bounded_labels() {
        let cases = [
            (FunnelEvent::AuthRegister, "auth_register"),
            (FunnelEvent::ClubCreated, "club_created"),
            (FunnelEvent::ClubJoined, "club_joined"),
            (FunnelEvent::TableCreated, "table_created"),
            (FunnelEvent::QuickSeatJoined, "quick_seat_joined"),
            (FunnelEvent::TournamentRegistered, "tournament_registered"),
            (FunnelEvent::StatsTrialStarted, "stats_trial_started"),
            (FunnelEvent::StatsProUnlocked, "stats_pro_unlocked"),
        ];
        for (ev, expected) in cases {
            assert_eq!(ev.as_str(), expected);
        }

        let handle = init_prometheus();
        record_funnel_event(FunnelEvent::AuthRegister, "iOS");
        record_funnel_event(FunnelEvent::ClubCreated, "desktop_untrusted");
        inc_anti_collusion_signal("same_subnet");
        inc_phone_otp_request("sent");
        inc_phone_otp_verify("success");
        let rendered = render_metrics(&handle);
        assert!(
            rendered.contains(
                r#"poker_funnel_events_total{event="auth_register",platform="ios"}"#
            ),
            "missing auth_register ios metric in:\n{rendered}"
        );
        assert!(
            rendered.contains(
                r#"poker_funnel_events_total{event="club_created",platform="unknown"}"#
            ),
            "unbounded platform was not normalized to unknown in:\n{rendered}"
        );
        assert!(
            rendered.contains(r#"poker_anti_collusion_signals_total{signal="same_subnet"}"#),
            "missing anti-collusion metric in:\n{rendered}"
        );
        assert!(
            rendered.contains(r#"poker_phone_otp_requests_total{outcome="sent"}"#),
            "missing phone otp request metric in:\n{rendered}"
        );
        assert!(
            rendered.contains(r#"poker_phone_otp_verifies_total{outcome="success"}"#),
            "missing phone otp verify metric in:\n{rendered}"
        );
    }
}
