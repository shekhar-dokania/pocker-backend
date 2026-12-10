//! Production Tokio runtime helpers and system clock utilities.

use std::future::Future;
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

use tokio::runtime::{Builder, Handle, Runtime};
use tokio::task::JoinHandle;

static SHARED_RUNTIME: OnceLock<Runtime> = OnceLock::new();

fn shared_runtime() -> &'static Runtime {
    SHARED_RUNTIME.get_or_init(|| {
        Builder::new_multi_thread()
            .enable_all()
            .thread_name("poker-rt")
            .build()
            .expect("failed to build shared tokio runtime")
    })
}

/// Return the current Tokio runtime [`Handle`], or initialize/borrow the shared multi-threaded runtime.
pub fn runtime_handle() -> Handle {
    Handle::try_current().unwrap_or_else(|_| shared_runtime().handle().clone())
}

/// Spawn a task onto the active or shared Tokio runtime.
pub fn spawn_task<F>(fut: F) -> JoinHandle<F::Output>
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    runtime_handle().spawn(fut)
}

/// Run an async future to completion using the Tokio I/O & timer reactor.
///
/// Safe to call from synchronous callers (tests, CLI) as well as inside a multi-threaded Tokio
/// worker thread (via `tokio::task::block_in_place`).
pub fn block_on<F: Future>(fut: F) -> F::Output {
    if let Ok(handle) = Handle::try_current() {
        tokio::task::block_in_place(|| handle.block_on(fut))
    } else {
        shared_runtime().block_on(fut)
    }
}

/// Current wall-clock timestamp in milliseconds since Unix epoch.
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Current wall-clock timestamp in seconds since Unix epoch.
pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
