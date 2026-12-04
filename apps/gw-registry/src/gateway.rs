//! Live stateless `gamja-gw-registry` runtime: `:5000` OCI Distribution HTTP + `:9090` probes.

use crate::{config::RegistryGatewayConfig, identity::IdentityAuthorizer};
use contracts::ObjectService;
use gateway_kit::{
    bootstrap_gateway_async, capture_error, remaining_drain, shutdown_runtime_async,
    start_gateway_metrics,
};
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
use transport::{BootstrapHandle, MetricsServerHandle};

/// Running stateless `gamja-gw-registry` server handle.
pub struct RegistryGatewayNode {
    registry_addr: SocketAddr,
    metrics_addr: Option<SocketAddr>,
    drain_timeout: Duration,
    ready: Arc<AtomicBool>,
    stop: watch::Sender<bool>,
    exited: Option<oneshot::Receiver<()>>,
    task: Option<JoinHandle<Result<()>>>,
    sync_task: Option<JoinHandle<()>>,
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

        let boot_cfg = config.build_bootstrap_config()?;
        let wait_timeout = Duration::from_secs(config.base.agent_wait_seconds);
        let bootstrap_handle = bootstrap_gateway_async(boot_cfg, wait_timeout).await?;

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
        let persistent_state = registry::PersistentState::new(objects, records);
        let gateway =
            registry::Gateway::with_persistent_state(persistent_state, reg_cfg, authorizer)?;

        let listener = TcpListener::bind(config.base.bind).await?;
        let registry_addr = listener.local_addr()?;

        let (stop, mut stopping) = watch::channel(false);
        let (exited_tx, exited) = oneshot::channel();
        let sync_task =
            spawn_quarantine_sync_task(pool.clone(), Arc::clone(&authority), stop.subscribe());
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
        let (metrics, metrics_addr) =
            start_gateway_metrics(config.base.metrics_bind, ready.clone(), pool)?;

        Ok(Self {
            registry_addr,
            metrics_addr,
            drain_timeout: Duration::from_secs(config.base.drain_timeout_seconds),
            ready,
            stop,
            exited: Some(exited),
            task: Some(task),
            sync_task: Some(sync_task),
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

    pub fn gateway(&self) -> Option<&registry::Gateway> {
        self.gateway.as_ref()
    }

    pub fn authority(&self) -> Option<&Arc<auth::Authority>> {
        self.authority.as_ref()
    }

    pub fn sync_quarantine_now(&self) -> Result<()> {
        let (Some(boot), Some(auth)) = (&self.bootstrap, &self.authority) else {
            return Ok(());
        };
        sync_authority_quarantine(boot.agent_pool(), auth)
    }

    pub(crate) fn exit_future(
        &mut self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send>> {
        let rx = self.exited.take();
        Box::pin(async move {
            match rx {
                Some(rx) => {
                    let _ = rx.await;
                }
                None => std::future::pending::<()>().await,
            }
            Err(Error::ResourceExhausted(
                "registry listener stopped unexpectedly".into(),
            ))
        })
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
        if let Some(mut sync_task) = self.sync_task.take()
            && tokio::time::timeout(remaining_drain(deadline), &mut sync_task)
                .await
                .is_err()
        {
            sync_task.abort();
            let _ = sync_task.await;
        }

        if let Some(mut task) = self.task.take() {
            match tokio::time::timeout(remaining_drain(deadline), &mut task).await {
                Ok(Ok(res)) => capture_error(&mut failure, res),
                Ok(Err(_)) => capture_error(
                    &mut failure,
                    Err(Error::ResourceExhausted(
                        "registry listener task panicked".into(),
                    )),
                ),
                Err(_) => {
                    task.abort();
                    let _ = task.await;
                    capture_error(
                        &mut failure,
                        Err(Error::ResourceExhausted(
                            "registry listener exceeded drain deadline".into(),
                        )),
                    );
                }
            }
        }
        if let Some(gw) = self.gateway.take() {
            capture_error(&mut failure, gw.quiesce(remaining_drain(deadline)).await);
            drop(gw);
        }
        if let Some(auth) = self.authority.take() {
            capture_error(&mut failure, auth.quiesce(remaining_drain(deadline)).await);
            drop(auth);
        }
        shutdown_runtime_async(self.bootstrap.take(), self.metrics.take(), &mut failure).await;
        failure.map_or(Ok(()), Err)
    }
}

fn spawn_quarantine_sync_task(
    pool: transport::AgentPool,
    authority: Arc<auth::Authority>,
    mut stopping: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let p = pool.clone();
            let a = Arc::clone(&authority);
            let _ = tokio::task::spawn_blocking(move || {
                if let Err(err) = sync_authority_quarantine(&p, &a) {
                    model::log::warn(
                        "gamja-gw-registry",
                        "quarantine sync failed; preserving last-known list",
                        &[model::log::Field::display("error", &err)],
                    );
                }
            })
            .await;
            tokio::select! {
                _ = stopping.changed() => {
                    if *stopping.borrow() {
                        break;
                    }
                }
                _ = tokio::time::sleep(Duration::from_secs(2)) => {}
            }
        }
    })
}

fn sync_authority_quarantine(
    pool: &transport::AgentPool,
    authority: &auth::Authority,
) -> Result<()> {
    if let Some(records) = pool.load_quarantine_list()? {
        authority.replace_quarantine_list(records)?;
    }
    Ok(())
}
