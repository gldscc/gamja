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
use transport::{
    BootstrapHandle, MetricsServerHandle, bootstrap_gateway_async, capture_error, remaining_drain,
    shutdown_bootstrap_and_metrics_async, start_gateway_metrics,
};

/// Running stateless `gamja-gw-table` server handle.
pub struct TableGatewayNode {
    http_addr: SocketAddr,
    metrics_addr: Option<SocketAddr>,
    drain_timeout: Duration,
    ready: Arc<AtomicBool>,
    stop: watch::Sender<bool>,
    exited: Option<oneshot::Receiver<()>>,
    task: Option<JoinHandle<Result<()>>>,
    authority: Option<Arc<auth::Authority>>,
    metrics: Option<MetricsServerHandle>,
    bootstrap: Option<BootstrapHandle>,
}

impl TableGatewayNode {
    /// Bootstrap against `gamja-controller` / `gamja-agent` and start `:8000` + `:9090`.
    pub async fn start(config: TableGatewayConfig) -> Result<Self> {
        config.validate()?;
        std::fs::create_dir_all(&config.work_directory)?;

        let boot_cfg = config.build_bootstrap_config()?;
        let wait_timeout = Duration::from_secs(config.agent_wait_seconds);
        let bootstrap_handle = bootstrap_gateway_async(boot_cfg, wait_timeout).await?;

        let pool = bootstrap_handle.agent_pool().clone();
        let controller = bootstrap_handle.controller().cloned();

        let authority = if config.use_identity_authority && config.static_credentials.is_empty() {
            let identity_state = Arc::new(pool.pooled_state("identity")?);
            let auth_cfg = config.auth.to_auth_config()?;
            Some(auth::Authority::new(identity_state, auth_cfg).await?)
        } else {
            None
        };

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
        let verifier = Arc::new(SigV4Verifier::new(
            config.region,
            config.require_sigv4,
            config.max_clock_skew_seconds,
            &config.static_credentials,
            &config.iam_policies,
            authority.as_ref().map(Arc::clone),
        )?);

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

    pub async fn wait_exit(&mut self) -> Result<()> {
        self.exit_future().await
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
        shutdown_bootstrap_and_metrics_async(
            self.bootstrap.take(),
            self.metrics.take(),
            &mut failure,
        )
        .await;
        failure.map_or(Ok(()), Err)
    }
}
