//! Gateway bootstrap readiness, `:9090` probes/metrics startup, and drain/shutdown helpers.

use contracts::agent::NodeState;
use model::{Error, Result};
#[cfg(feature = "authority")]
use std::sync::OnceLock;
use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use transport::{
    ActiveBootstrapMode, AgentPool, BootstrapConfig, BootstrapHandle, MetricsServerHandle,
    MetricsSnapshot, MetricsSource, bootstrap, start_metrics_server,
};

/// Synchronously bootstrap `transport` in Cluster or Direct mode and wait for initial cluster readiness.
pub fn bootstrap_gateway_sync(
    boot_cfg: BootstrapConfig,
    wait_timeout: Duration,
) -> Result<BootstrapHandle> {
    bootstrap_ready(boot_cfg, wait_timeout, None)
}

fn bootstrap_ready(
    boot_cfg: BootstrapConfig,
    wait_timeout: Duration,
    on_tls_reload: Option<transport::TlsReloadCallback>,
) -> Result<BootstrapHandle> {
    let handle = bootstrap(boot_cfg, on_tls_reload)?;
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

/// Bootstrap like [`bootstrap_gateway_async`] and build the hot-reloadable `h2` + `http/1.1`
/// cluster mTLS listener slot (`None` when the active mode carries no cluster PKI).
#[cfg(feature = "http-mtls")]
pub async fn bootstrap_gateway_mtls_async(
    boot_cfg: BootstrapConfig,
    wait_timeout: Duration,
) -> Result<(BootstrapHandle, Option<crate::http::ClusterTlsSlot>)> {
    let reloader = crate::http::ClusterTlsReloader::new();
    let on_tls_reload = reloader.callback();
    let handle = tokio::task::spawn_blocking(move || {
        bootstrap_ready(boot_cfg, wait_timeout, Some(on_tls_reload))
    })
    .await
    .map_err(|_| Error::ResourceExhausted("bootstrap worker failed".into()))??;
    let tls = reloader.install(&handle)?;
    Ok((handle, tls))
}

/// Optional callback supplying additional Prometheus/OpenMetrics lines appended to `/metrics`.
pub type ExtraMetricsProvider = Arc<dyn Fn() -> String + Send + Sync>;

/// A bound probe listener whose readiness is published by the gateway after startup.
#[cfg(feature = "authority")]
pub struct GatewayProbes {
    ready: Arc<AtomicBool>,
    metrics: Option<MetricsServerHandle>,
    extra_metrics: Arc<OnceLock<ExtraMetricsProvider>>,
}

#[cfg(feature = "authority")]
impl GatewayProbes {
    pub(crate) fn bind(metrics_bind: Option<SocketAddr>, pool: AgentPool) -> Result<Self> {
        let ready = Arc::new(AtomicBool::new(false));
        let extra_metrics = Arc::new(OnceLock::<ExtraMetricsProvider>::new());
        let provider = Arc::clone(&extra_metrics);
        let (metrics, _) = start_gateway_metrics_with_extra(
            metrics_bind,
            Arc::clone(&ready),
            pool,
            Some(Arc::new(move || {
                provider.get().map_or_else(String::new, |render| render())
            })),
        )?;
        Ok(Self {
            ready,
            metrics,
            extra_metrics,
        })
    }

    /// Install optional gateway-specific metrics and take ownership of the probe handles.
    pub fn into_handles(
        self,
        extra_metrics: Option<ExtraMetricsProvider>,
    ) -> (
        Arc<AtomicBool>,
        Option<MetricsServerHandle>,
        Option<SocketAddr>,
    ) {
        if let Some(provider) = extra_metrics {
            let _ = self.extra_metrics.set(provider);
        }
        let addr = self.metrics.as_ref().map(MetricsServerHandle::address);
        (self.ready, self.metrics, addr)
    }
}

struct GatewayMetricsSource {
    ready: Arc<AtomicBool>,
    pool: Option<AgentPool>,
    extra_metrics: Option<ExtraMetricsProvider>,
}

impl MetricsSource for GatewayMetricsSource {
    fn snapshot(&self) -> MetricsSnapshot {
        let flag = self.ready.load(Ordering::Acquire);
        let is_ready = flag
            && self
                .pool
                .as_ref()
                .is_none_or(|pool| !pool.endpoints().is_empty());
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
    }

    fn extra_openmetrics(&self) -> Option<String> {
        self.extra_metrics.as_ref().map(|provider| provider())
    }
}

/// Start the optional `:9090` probes/metrics server backed by `ready` and `pool.endpoints()`.
pub fn start_gateway_metrics(
    metrics_bind: Option<SocketAddr>,
    ready: Arc<AtomicBool>,
    pool: AgentPool,
) -> Result<(Option<MetricsServerHandle>, Option<SocketAddr>)> {
    start_gateway_metrics_with_extra(metrics_bind, ready, pool, None)
}

/// Start the optional `:9090` probes/metrics server backed by `ready`, optional `pool.endpoints()`,
/// and an optional `extra_metrics` OpenMetrics callback appended to `/metrics`.
pub fn start_gateway_metrics_with_extra(
    metrics_bind: Option<SocketAddr>,
    ready: Arc<AtomicBool>,
    pool: impl Into<Option<AgentPool>>,
    extra_metrics: Option<ExtraMetricsProvider>,
) -> Result<(Option<MetricsServerHandle>, Option<SocketAddr>)> {
    let pool = pool.into();
    let metrics = if let Some(bind) = metrics_bind {
        Some(start_metrics_server(
            bind,
            Arc::new(GatewayMetricsSource {
                ready,
                pool,
                extra_metrics,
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
pub fn shutdown_all(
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
pub async fn shutdown_runtime_async(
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

/// Shared handle bundle for graceful SIGTERM drain across stateless async gateways (`#272`).
pub struct GatewayDrainSpec {
    pub drain_timeout: Duration,
    pub ready: Arc<AtomicBool>,
    pub metrics: Option<MetricsServerHandle>,
    pub stop: tokio::sync::watch::Sender<bool>,
    pub sync_task: Option<tokio::task::JoinHandle<()>>,
    pub listener_task: Option<tokio::task::JoinHandle<Result<()>>>,
    pub listener_label: &'static str,
    pub bootstrap: Option<BootstrapHandle>,
}

/// Canonical SIGTERM drain harness shared across stateless HTTP gateways (`#272`):
/// marks readiness false, signals stop, drains background sync and listener tasks within
/// `drain_timeout`, invokes protocol-specific quiesce hooks, and shuts down runtime/metrics.
pub async fn drain_async_gateway<Q, QFut>(mut spec: GatewayDrainSpec, quiesce: Q) -> Result<()>
where
    Q: FnOnce(Instant) -> QFut,
    QFut: std::future::Future<Output = Result<()>>,
{
    let deadline = Instant::now() + spec.drain_timeout;
    let mut failure = None;

    spec.ready.store(false, Ordering::Release);
    if let Some(metrics) = &spec.metrics {
        metrics.set_ready(false);
    }
    let _ = spec.stop.send(true);
    if let Some(mut sync_task) = spec.sync_task.take()
        && tokio::time::timeout(remaining_drain(deadline), &mut sync_task)
            .await
            .is_err()
    {
        sync_task.abort();
        let _ = sync_task.await;
    }

    if let Some(mut task) = spec.listener_task.take() {
        match tokio::time::timeout(remaining_drain(deadline), &mut task).await {
            Ok(Ok(res)) => capture_error(&mut failure, res),
            Ok(Err(_)) => capture_error(
                &mut failure,
                Err(Error::ResourceExhausted(
                    format!("{} task panicked", spec.listener_label).into(),
                )),
            ),
            Err(_) => {
                task.abort();
                let _ = task.await;
                capture_error(
                    &mut failure,
                    Err(Error::ResourceExhausted(
                        format!("{} exceeded drain deadline", spec.listener_label).into(),
                    )),
                );
            }
        }
    }
    capture_error(&mut failure, quiesce(deadline).await);
    shutdown_runtime_async(spec.bootstrap.take(), spec.metrics.take(), &mut failure).await;
    failure.map_or(Ok(()), Err)
}
