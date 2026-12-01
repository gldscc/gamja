//! Gateway bootstrap readiness, `:9090` probes/metrics startup, and drain/shutdown helpers.

use crate::{
    ActiveBootstrapMode, AgentPool, BootstrapConfig, BootstrapHandle, MetricsServerHandle,
    MetricsSnapshot, bootstrap, start_metrics_server,
};
use contracts::agent::NodeState;
use model::{Error, Result};
use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

/// Synchronously bootstrap `transport` in Cluster or Direct mode and wait for initial cluster readiness.
pub fn bootstrap_gateway_sync(
    boot_cfg: BootstrapConfig,
    wait_timeout: Duration,
) -> Result<BootstrapHandle> {
    let handle = bootstrap(boot_cfg, None)?;
    if handle.mode() == ActiveBootstrapMode::Cluster {
        handle.agent_pool().wait_ready(wait_timeout)?;
    }
    Ok(handle)
}

/// Asynchronously bootstrap `transport` on a blocking thread and wait for initial cluster readiness.
pub async fn bootstrap_gateway_async(
    boot_cfg: BootstrapConfig,
    wait_timeout: Duration,
) -> Result<BootstrapHandle> {
    tokio::task::spawn_blocking(move || bootstrap_gateway_sync(boot_cfg, wait_timeout))
        .await
        .map_err(|_| Error::ResourceExhausted("bootstrap worker failed".into()))?
}

/// Start the optional `:9090` probes/metrics server backed by `ready` and `pool.endpoints()`.
pub fn start_gateway_metrics(
    metrics_bind: Option<SocketAddr>,
    ready: Arc<AtomicBool>,
    pool: AgentPool,
) -> Result<(Option<MetricsServerHandle>, Option<SocketAddr>)> {
    let metrics = if let Some(bind) = metrics_bind {
        Some(start_metrics_server(
            bind,
            Arc::new(move || {
                let flag = ready.load(Ordering::Acquire);
                let is_ready = flag && !pool.endpoints().is_empty();
                MetricsSnapshot {
                    ready: is_ready,
                    fenced: false,
                    node_state: if flag {
                        NodeState::Active
                    } else {
                        NodeState::Draining
                    },
                    telemetry: None,
                    rpc: None,
                    table: None,
                }
            }),
        )?)
    } else {
        None
    };
    let addr = metrics.as_ref().map(MetricsServerHandle::address);
    Ok((metrics, addr))
}

/// Compute remaining drain budget clamped to at least 100ms.
pub fn remaining_drain(deadline: Instant) -> Duration {
    deadline
        .saturating_duration_since(Instant::now())
        .max(Duration::from_millis(100))
}

/// Record the first `Err` encountered during multi-step shutdown without overwriting earlier errors.
pub fn capture_error(failure: &mut Option<Error>, result: Result<()>) {
    if let Err(err) = result
        && failure.is_none()
    {
        *failure = Some(err);
    }
}

/// Shut down optional `BootstrapHandle` and `MetricsServerHandle` synchronously, capturing errors.
pub fn shutdown_bootstrap_and_metrics(
    boot: Option<BootstrapHandle>,
    metrics: Option<MetricsServerHandle>,
    failure: &mut Option<Error>,
) {
    if let Some(boot) = boot {
        boot.shutdown();
    }
    if let Some(metrics) = metrics {
        capture_error(failure, metrics.shutdown());
    }
}

/// Shut down optional `BootstrapHandle` and `MetricsServerHandle` from an async context.
pub async fn shutdown_bootstrap_and_metrics_async(
    boot: Option<BootstrapHandle>,
    metrics: Option<MetricsServerHandle>,
    failure: &mut Option<Error>,
) {
    if let Some(boot) = boot {
        let _ = tokio::task::spawn_blocking(move || boot.shutdown()).await;
    }
    if let Some(metrics) = metrics {
        let res = tokio::task::spawn_blocking(move || metrics.shutdown())
            .await
            .map_err(|_| Error::ResourceExhausted("metrics shutdown worker failed".into()))
            .and_then(|r| r);
        capture_error(failure, res);
    }
}
