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

/// Increment `poker_rate_limit_rejected_total{limiter=...}` counter (`"ip"` or `"redeem"`).
pub fn inc_rate_limit_rejected(limiter: &'static str) {
    metrics::counter!("poker_rate_limit_rejected_total", "limiter" => limiter).increment(1);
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
