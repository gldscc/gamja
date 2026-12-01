//! Shared MSA stateless gateway execution harness: configuration contract, CLI dispatch,
//! signal handling, Tokio runtime lifecycle, and bootstrap/metrics shutdown helpers.

mod cli;
mod config;
mod lifecycle;
mod runtime;
#[cfg(test)]
mod tests;

pub use cli::{GatewayCliSpec, run_daemon_main, run_gateway_cli};
pub use config::{
    GatewayBaseConfig, GatewayBaseSpec, GatewayBaseView, GatewayBaseViewMut, GatewayConfig,
    GatewayRuntimeLimits, MAX_DRAIN_TIMEOUT_SECS, MAX_IO_WORKER_THREADS, MIN_DRAIN_TIMEOUT_SECS,
    load_gateway_config_from_env, read_gateway_config_file,
};
pub use lifecycle::{
    bootstrap_gateway_async, bootstrap_gateway_sync, capture_error, remaining_drain,
    shutdown_bootstrap_and_metrics, shutdown_bootstrap_and_metrics_async, start_gateway_metrics,
};
pub use runtime::{
    GatewayRuntime, default_io_worker_threads, run_async_gateway, run_async_gateway_with_exit,
    run_sync_gateway, wait_shutdown_signal,
};
