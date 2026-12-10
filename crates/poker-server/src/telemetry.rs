//! Structured `tracing` logging initialization and Prometheus metric exposition.

use std::sync::{Once, OnceLock};

use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};
use tracing_subscriber::EnvFilter;

static TRACING_INIT: Once = Once::new();
static PROMETHEUS_HANDLE: OnceLock<PrometheusHandle> = OnceLock::new();

/// Initialize global structured `tracing` subscriber once per process.
///
/// Respects `RUST_LOG`, defaulting to `info,poker_server=info,poker_pg=info,poker_infra=info`.
pub fn init_tracing(json: bool) {
    TRACING_INIT.call_once(|| {
        let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| {
            EnvFilter::new("info,poker_server=info,poker_pg=info,poker_infra=info")
        });
        if json {
            let _ = tracing_subscriber::fmt()
                .with_env_filter(filter)
                .json()
                .with_current_span(true)
                .try_init();
        } else {
            let _ = tracing_subscriber::fmt()
                .with_env_filter(filter)
                .compact()
                .try_init();
        }
    });
}

/// Install (once per process) and return a clone of the Prometheus scrape handle.
#[must_use]
pub fn init_prometheus() -> PrometheusHandle {
    PROMETHEUS_HANDLE
        .get_or_init(|| {
            PrometheusBuilder::new()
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

/// Increment `poker_hands_completed_total{variant=...}` counter.
pub fn inc_hands_completed(variant: &str) {
    metrics::counter!("poker_hands_completed_total", "variant" => variant.to_owned()).increment(1);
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
