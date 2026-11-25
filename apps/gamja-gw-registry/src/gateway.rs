//! Live stateless `gamja-gw-registry` runtime: `:5000` OCI Distribution HTTP + `:9090` probes.

use crate::{config::RegistryGatewayConfig, identity::IdentityAuthorizer};
use contracts::{ObjectService, agent::NodeState};
use model::{Error, Result};
use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    net::TcpListener,
    sync::{oneshot, watch},
    task::JoinHandle,
};
use transport::{
    ActiveBootstrapMode, BootstrapHandle, MetricsServerHandle, MetricsSnapshot, bootstrap,
    start_metrics_server,
};

/// Running stateless `gamja-gw-registry` server handle.
pub struct RegistryGatewayNode {
    registry_addr: SocketAddr,
    metrics_addr: Option<SocketAddr>,
    drain_timeout: Duration,
    ready: Arc<AtomicBool>,
    stop: watch::Sender<bool>,
    exited: oneshot::Receiver<()>,
    task: Option<JoinHandle<Result<()>>>,
    gateway: Option<registry::Gateway>,
    authority: Option<Arc<auth::Authority>>,
    metrics: Option<MetricsServerHandle>,
    bootstrap: Option<BootstrapHandle>,
}

impl RegistryGatewayNode {
    /// Bootstrap via `GAMJA_CONTROLLER` or `GAMJA_AGENT`, wire `ObjectClient(protocol:registry)`,
    /// `StateClient(registry)`, `auth::Authority(StateClient(identity))`, and start `:5000` + `:9090`.
    pub async fn start(config: RegistryGatewayConfig) -> Result<Self> {
        Self::start_with_authorizer(config, None).await
    }

    /// Start with an optional custom [`registry::Authorizer`] (useful for integration tests).
    pub async fn start_with_authorizer(
        config: RegistryGatewayConfig,
        custom_authorizer: Option<Arc<dyn registry::Authorizer>>,
    ) -> Result<Self> {
        config.validate()?;
        std::fs::create_dir_all(&config.work_directory)?;

        let boot_cfg = config.build_bootstrap_config()?;
        let wait_timeout = Duration::from_secs(config.agent_wait_seconds);
        let bootstrap_handle = tokio::task::spawn_blocking(move || {
            let handle = bootstrap(boot_cfg, None)?;
            if handle.mode() == ActiveBootstrapMode::Cluster {
                handle.agent_pool().wait_ready(wait_timeout)?;
            }
            Ok::<_, Error>(handle)
        })
        .await
        .map_err(|_| Error::ResourceExhausted("bootstrap worker failed".into()))??;

        let pool = bootstrap_handle.agent_pool().clone();
        let objects: Arc<dyn ObjectService> =
            Arc::new(pool.pooled_objects(None, Some("protocol:registry"))?);
        let records = Arc::new(pool.pooled_state("registry")?);
        let identity_state = Arc::new(pool.pooled_state("identity")?);

        let auth_cfg = config.build_auth_config()?;
        let authority = auth::Authority::new(identity_state, auth_cfg).await?;
        let authorizer: Arc<dyn registry::Authorizer> = match custom_authorizer {
            Some(authz) => authz,
            None => Arc::new(IdentityAuthorizer::new(authority.clone(), &config)?),
        };

        let reg_cfg = config.build_registry_config();
        let gateway = registry::Gateway::new(objects, records, reg_cfg, authorizer)?;

        let listener = TcpListener::bind(config.bind).await?;
        let registry_addr = listener.local_addr()?;

        let (stop, mut stopping) = watch::channel(false);
        let (exited_tx, exited) = oneshot::channel();
        let gw_clone = gateway.clone();
        let task = tokio::spawn(async move {
            let res = gw_clone
                .serve(listener, async move {
                    if !*stopping.borrow() {
                        let _ = stopping.changed().await;
                    }
                })
                .await;
            let _ = exited_tx.send(());
            res
        });

        let ready = Arc::new(AtomicBool::new(true));
        let metrics = if let Some(metrics_bind) = config.metrics_bind {
            let ready_flag = ready.clone();
            let pool_ref = pool.clone();
            Some(start_metrics_server(
                metrics_bind,
                Arc::new(move || {
                    let is_ready =
                        ready_flag.load(Ordering::Acquire) && !pool_ref.endpoints().is_empty();
                    MetricsSnapshot {
                        ready: is_ready,
                        fenced: false,
                        node_state: if ready_flag.load(Ordering::Acquire) {
                            NodeState::Active
                        } else {
                            NodeState::Draining
                        },
                        telemetry: None,
                        rpc: None,
                    }
                }),
            )?)
        } else {
            None
        };
        let metrics_addr = metrics.as_ref().map(MetricsServerHandle::address);

        Ok(Self {
            registry_addr,
            metrics_addr,
            drain_timeout: Duration::from_secs(config.drain_timeout_seconds),
            ready,
            stop,
            exited,
            task: Some(task),
            gateway: Some(gateway),
            authority: Some(authority),
            metrics,
            bootstrap: Some(bootstrap_handle),
        })
    }

    pub fn registry_addr(&self) -> SocketAddr {
        self.registry_addr
    }

    pub fn metrics_addr(&self) -> Option<SocketAddr> {
        self.metrics_addr
    }

    pub async fn wait_exit(&mut self) -> Result<()> {
        let _ = (&mut self.exited).await;
        Err(Error::ResourceExhausted(
            "registry listener stopped unexpectedly".into(),
        ))
    }

    /// Graceful SIGTERM shutdown: fail `/readyz`, stop listener, quiesce Registry & Authority.
    pub async fn shutdown(mut self) -> Result<()> {
        let deadline = Instant::now() + self.drain_timeout;
        let mut failure = None;

        self.ready.store(false, Ordering::Release);
        if let Some(metrics) = &self.metrics {
            metrics.set_ready(false);
        }
        let _ = self.stop.send(true);

        if let Some(mut task) = self.task.take() {
            match tokio::time::timeout(remaining(deadline), &mut task).await {
                Ok(Ok(res)) => capture(&mut failure, res),
                Ok(Err(_)) => capture(
                    &mut failure,
                    Err(Error::ResourceExhausted(
                        "registry listener task panicked".into(),
                    )),
                ),
                Err(_) => {
                    task.abort();
                    let _ = task.await;
                    capture(
                        &mut failure,
                        Err(Error::ResourceExhausted(
                            "registry listener exceeded drain deadline".into(),
                        )),
                    );
                }
            }
        }
        if let Some(gw) = self.gateway.take() {
            capture(&mut failure, gw.quiesce(remaining(deadline)).await);
            drop(gw);
        }
        if let Some(auth) = self.authority.take() {
            capture(&mut failure, auth.quiesce(remaining(deadline)).await);
            drop(auth);
        }
        if let Some(boot) = self.bootstrap.take() {
            let _ = tokio::task::spawn_blocking(move || boot.shutdown()).await;
        }
        if let Some(metrics) = self.metrics.take() {
            let res = tokio::task::spawn_blocking(move || metrics.shutdown())
                .await
                .map_err(|_| Error::ResourceExhausted("metrics shutdown worker failed".into()))
                .and_then(|r| r);
            capture(&mut failure, res);
        }
        failure.map_or(Ok(()), Err)
    }
}

fn remaining(deadline: Instant) -> Duration {
    deadline
        .saturating_duration_since(Instant::now())
        .max(Duration::from_millis(100))
}

fn capture(failure: &mut Option<Error>, result: Result<()>) {
    if let Err(err) = result
        && failure.is_none()
    {
        *failure = Some(err);
    }
}
