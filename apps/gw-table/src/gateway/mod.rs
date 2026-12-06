//! Live stateless `gamja-gw-table` runtime: `:8000` DynamoDB JSON 1.0 + Vector HTTP + `:9090` probes.

#[path = "../gateway_backend.rs"]
pub(crate) mod gateway_backend;
pub mod router;
pub mod validate;

pub use gateway_backend::LiveTableBackend;
pub use router::{GatewayApp, serve_http};

use crate::{
    admission::TableAdmissionController, auth_sigv4::SigV4Verifier, config::TableGatewayConfig,
};
use gateway_kit::{
    bootstrap_gateway_async, capture_error, remaining_drain, shutdown_runtime_async,
    start_gateway_metrics,
};
use model::{Error, Result};
use std::{
    net::SocketAddr,
    pin::Pin,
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

const COMPONENT: &str = "gamja-gw-table";
const SECURITY_SYNC_INTERVAL: Duration = Duration::from_secs(1);

/// Running stateless `gamja-gw-table` server handle.
pub struct TableGatewayNode {
    http_addr: SocketAddr,
    metrics_addr: Option<SocketAddr>,
    drain_timeout: Duration,
    ready: Arc<AtomicBool>,
    stop: watch::Sender<bool>,
    exited: Option<oneshot::Receiver<()>>,
    task: Option<JoinHandle<Result<()>>>,
    sync_task: Option<JoinHandle<()>>,
    authority: Option<Arc<auth::Authority>>,
    metrics: Option<MetricsServerHandle>,
    bootstrap: Option<BootstrapHandle>,
}

impl TableGatewayNode {
    /// Bootstrap against `gamja-controller` / `gamja-agent` and start `:8000` + `:9090`.
    pub async fn start(config: TableGatewayConfig) -> Result<Self> {
        config.validate()?;
        tokio::fs::create_dir_all(&config.work_directory).await?;

        let boot_cfg = config.build_bootstrap_config()?;
        let wait_timeout = Duration::from_secs(config.agent_wait_seconds);
        let bootstrap_handle = bootstrap_gateway_async(boot_cfg, wait_timeout).await?;

        let pool = bootstrap_handle.agent_pool().clone();
        let controller = bootstrap_handle.controller().cloned();

        let authority = if config.use_identity_authority && config.static_credentials.is_empty() {
            let identity_state = Arc::new(pool.pooled_state(contracts::state::IDENTITY_STATE_NS)?);
            let authz_state = Arc::new(pool.pooled_state(contracts::state::AUTHZ_STATE_NS)?);
            let authz_resource_state =
                Arc::new(pool.pooled_state(contracts::state::AUTHZ_RESOURCE_STATE_NS)?);
            let mut auth_cfg = config.auth.to_auth_config()?;
            auth_cfg.ports.authz_state = Some(authz_state);
            auth_cfg.ports.authz_resource_state = Some(authz_resource_state);
            auth_cfg.authz.bootstrap_file = config.authz.bootstrap_file.clone();
            auth_cfg.authz.security_max_staleness_secs = config.authz.security_max_staleness_secs;
            Some(auth::Authority::new(identity_state, auth_cfg).await?)
        } else {
            None
        };
        let sync_tracker = Arc::new(gateway_kit::security::SecuritySyncTracker::new(
            model::time::now_ms(),
            config
                .authz
                .security_max_staleness_secs
                .saturating_mul(1_000),
        ));

        let backend = Arc::new(LiveTableBackend::with_cache_capacity(
            pool.clone(),
            controller,
            config.directory_cache_capacity,
        ));
        let admission = Arc::new(TableAdmissionController::new(
            config.max_active_requests,
            config
                .max_body_bytes
                .saturating_mul(config.max_active_requests),
            config.default_rcu,
            config.default_wcu,
            config.burst_seconds,
        )?);
        let verifier = Arc::new(
            SigV4Verifier::new(
                config.region,
                config.require_sigv4,
                config.max_clock_skew_seconds,
                &config.static_credentials,
                authority.as_ref().map(Arc::clone),
            )?
            .with_sync_tracker(Arc::clone(&sync_tracker)),
        );

        let app = GatewayApp::new(
            Arc::clone(&backend) as _,
            Arc::clone(&backend) as _,
            backend,
            admission,
            verifier,
            config.max_body_bytes,
            Duration::from_secs(config.request_timeout_seconds),
        );

        let listener = TcpListener::bind(config.bind).await?;
        let http_addr = listener.local_addr()?;

        let (stop, stopping) = watch::channel(false);
        let (exited_tx, exited) = oneshot::channel();
        let sync_task = authority.as_ref().map(|auth| {
            let sync_pool = pool.clone();
            let sync_auth = Arc::clone(auth);
            let sync_tracker = Arc::clone(&sync_tracker);
            gateway_kit::runtime::spawn_periodic_blocking_task(
                COMPONENT,
                "security-sync",
                SECURITY_SYNC_INTERVAL,
                stop.subscribe(),
                move || {
                    let (_status, res) = gateway_kit::security::sync_security_state_tracked(
                        &sync_tracker,
                        &sync_pool,
                        |records| sync_auth.replace_quarantine_list(records),
                        || sync_auth.sync_revocation_epoch().map(|_| ()),
                        || {
                            sync_auth.sync_authz_epoch()?;
                            sync_auth.authorizer().record_security_sync();
                            Ok(())
                        },
                    );
                    res
                },
            )
        });
        let max_conns = config.max_connections;
        let req_timeout = Duration::from_secs(config.request_timeout_seconds);
        let task = tokio::spawn(async move {
            let res = serve_http(listener, app, max_conns, req_timeout, stopping).await;
            let _ = exited_tx.send(());
            res
        });

        let ready = Arc::new(AtomicBool::new(true));
        let (metrics, metrics_addr) =
            start_gateway_metrics(config.metrics_bind, Arc::clone(&ready), pool)?;

        Ok(Self {
            http_addr,
            metrics_addr,
            drain_timeout: Duration::from_secs(config.drain_timeout_seconds),
            ready,
            stop,
            exited: Some(exited),
            task: Some(task),
            sync_task,
            authority,
            metrics,
            bootstrap: Some(bootstrap_handle),
        })
    }

    pub fn http_addr(&self) -> SocketAddr {
        self.http_addr
    }

    pub fn metrics_addr(&self) -> Option<SocketAddr> {
        self.metrics_addr
    }

    #[cfg(test)]
    pub(crate) fn authority(&self) -> Option<&Arc<auth::Authority>> {
        self.authority.as_ref()
    }

    #[cfg(test)]
    pub(crate) fn sync_quarantine_now(&self) -> Result<()> {
        let (Some(boot), Some(auth)) = (&self.bootstrap, &self.authority) else {
            return Ok(());
        };
        gateway_kit::security::sync_security_state(
            boot.agent_pool(),
            |records| auth.replace_quarantine_list(records),
            || Ok(()),
            || Ok(()),
        )
    }

    pub(crate) fn exit_future(
        &mut self,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<()>> + Send>> {
        let rx = self.exited.take();
        Box::pin(async move {
            match rx {
                Some(rx) => {
                    let _ = rx.await;
                }
                None => std::future::pending::<()>().await,
            }
            Err(Error::ResourceExhausted(
                "Table HTTP listener stopped unexpectedly".into(),
            ))
        })
    }

    /// Graceful SIGTERM shutdown: fail `/readyz`, stop listener, quiesce Authority, stop probes.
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
                        "Table HTTP listener task panicked".into(),
                    )),
                ),
                Err(_) => {
                    task.abort();
                    let _ = task.await;
                    capture_error(
                        &mut failure,
                        Err(Error::ResourceExhausted(
                            "Table HTTP listener exceeded drain deadline".into(),
                        )),
                    );
                }
            }
        }
        if let Some(auth) = self.authority.take() {
            capture_error(&mut failure, auth.quiesce(remaining_drain(deadline)).await);
            drop(auth);
        }
        shutdown_runtime_async(self.bootstrap.take(), self.metrics.take(), &mut failure).await;
        failure.map_or(Ok(()), Err)
    }
}
