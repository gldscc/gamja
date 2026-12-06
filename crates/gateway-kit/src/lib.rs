#![forbid(unsafe_code)]
//! Shared MSA stateless gateway and daemon execution harness: configuration contracts,
//! declarative env defaults, CLI dispatch, Tokio runtime & signal handling,
//! bootstrap/metrics lifecycle helpers, and cooperative OS-thread worker supervision.

pub mod cli;
pub mod config;
pub mod defaults;
pub mod lifecycle;
pub mod runtime;
pub mod security;
pub mod supervisor;

#[cfg(test)]
mod tests;

pub use cli::{CliSpec, run_cli, run_daemon};
pub use config::{
    BaseConfig, BaseConfigWire, BaseSpec, BaseView, BaseViewMut, GatewayConfig,
    MAX_DRAIN_TIMEOUT_SECS, MAX_IO_WORKER_THREADS, MAX_STREAM_BUFFER_BYTES,
    MAX_STREAM_BUFFER_COUNT, MIN_DRAIN_TIMEOUT_SECS, MIN_STREAM_BUFFER_BYTES,
    MIN_STREAM_BUFFER_COUNT, OriginSecurity, OriginSecurityView, OriginSecurityViewMut,
    RuntimeLimits, TransferBounds, TransferLimits, TransferLimitsWire, load_env, read_config,
};
pub use defaults::{
    DEFAULT_METRICS_PORT, DEFAULT_SECURITY_MAX_STALENESS_SECS, EnvReader, check_distinct_port,
    default_agent_wait_secs, default_connections, default_drain_secs, default_metrics_bind,
    default_nfs_host, default_nfs_port, default_public_origin, default_security_max_staleness_secs,
    default_spool_bytes, default_stream_bytes, default_stream_count, default_timeout_secs,
    default_true, default_workers, loopback_addr, parse_bool_env, resolve_relative_path,
    split_csv_entries,
};
pub use lifecycle::{
    bootstrap_gateway_async, bootstrap_gateway_sync, capture_error, remaining_drain, shutdown_all,
    shutdown_runtime_async, start_gateway_metrics,
};
pub use runtime::{
    AsyncGateway, GatewayRuntime, SyncGateway, default_io_worker_threads, listener_exit_future,
    log_gateway_ready, run_async, run_async_gateway, run_sync_gateway, serve_async_gateway,
    serve_sync_gateway, spawn_periodic_blocking_task, wait_shutdown_signal,
};
pub use security::{
    DEFAULT_SECURITY_SYNC_INTERVAL, SecuritySyncStatus, SecuritySyncTracker, sync_security_state,
    sync_security_state_tracked,
};
pub use supervisor::{
    BackgroundWorker, ShutdownSignal, SupervisedWorker, TaskSupervisor, WaitOutcome,
};
