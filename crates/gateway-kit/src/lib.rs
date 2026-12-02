#![forbid(unsafe_code)]
//! Shared MSA stateless gateway and daemon execution harness: configuration contracts,
//! declarative env defaults, CLI dispatch, Tokio runtime & signal handling,
//! bootstrap/metrics lifecycle helpers, and cooperative OS-thread worker supervision.

pub mod cli;
pub mod config;
pub mod defaults;
pub mod lifecycle;
pub mod runtime;
pub mod supervisor;

#[cfg(test)]
mod tests;

pub use cli::{GatewayCliSpec, run_daemon_main, run_gateway_cli};
pub use config::{
    GatewayBaseConfig, GatewayBaseSpec, GatewayBaseView, GatewayBaseViewMut, GatewayConfig,
    GatewayRuntimeLimits, MAX_DRAIN_TIMEOUT_SECS, MAX_IO_WORKER_THREADS, MAX_STREAM_BUFFER_BYTES,
    MAX_STREAM_BUFFER_COUNT, MIN_DRAIN_TIMEOUT_SECS, MIN_STREAM_BUFFER_BYTES,
    MIN_STREAM_BUFFER_COUNT, OriginSecurityConfig, OriginSecurityView, OriginSecurityViewMut,
    StreamTransferBounds, StreamTransferLimits, load_gateway_config_from_env,
    read_gateway_config_file,
};
pub use defaults::{
    DEFAULT_METRICS_PORT, EnvReader, default_agent_wait_secs, default_connections,
    default_drain_secs, default_metrics_bind, default_nfs_host, default_nfs_port,
    default_public_origin, default_spool_bytes, default_stream_bytes, default_stream_count,
    default_timeout_secs, default_true, default_workers, loopback_addr, parse_bool_env,
    read_bounded_utf8_config, resolve_relative_path, split_csv_entries,
    validate_distinct_metrics_port,
};
pub use lifecycle::{
    bootstrap_gateway_async, bootstrap_gateway_sync, capture_error, remaining_drain,
    shutdown_bootstrap_and_metrics, shutdown_runtime_async, start_gateway_metrics,
};
pub use runtime::{
    GatewayRuntime, default_io_worker_threads, run_async_gateway, run_async_gateway_with_exit,
    run_sync_gateway, wait_shutdown_signal,
};
pub use supervisor::{
    BackgroundWorker, ShutdownSignal, SupervisedWorker, TaskSupervisor, WaitOutcome,
};
