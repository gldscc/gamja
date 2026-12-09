//! Live stateless `gamja-gw-sqs` runtime (`:8085` HTTP/1.1 + `:9090` probes).

mod response;
pub mod router;

use crate::{
    auth_sigv4::SigV4Verifier,
    config::SqsGatewayConfig,
    gateway::router::{SqsGatewayApp, SqsGatewayLimits},
};
use contracts::sqs::SqsPort;
use gateway_kit::{
    GatewayDrainSpec, bootstrap_gateway_mtls_async, drain_async_gateway, open_gateway_authority,
    remaining_drain, start_gateway_metrics,
};
use model::Result;
use std::{
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, atomic::AtomicBool},
    time::Duration,
};
use tokio::{
    net::TcpListener,
    sync::{oneshot, watch},
    task::JoinHandle,
};
use transport::{BootstrapHandle, MetricsServerHandle};

const COMPONENT: &str = "gamja-gw-sqs";

/// Running stateless `gamja-gw-sqs` server handle.
pub struct SqsGatewayNode {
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

impl SqsGatewayNode {
    /// Bootstrap against `gamja-controller` / `gamja-agent` and start `:8085` + `:9090`.
    pub async fn start(config: SqsGatewayConfig) -> Result<Self> {
        config.validate()?;

        let boot_cfg = config.build_bootstrap_config()?;
        let wait_timeout = Duration::from_secs(config.agent_wait_seconds);
        let (bootstrap_handle, tls) = bootstrap_gateway_mtls_async(boot_cfg, wait_timeout).await?;

        let pool = bootstrap_handle.agent_pool().clone();

        let mut auth_cfg = config.auth.to_auth_config()?;
        auth_cfg.authz.bootstrap_file = config.authz.bootstrap_file.clone();
        auth_cfg.authz.security_max_staleness_secs = config.authz.security_max_staleness_secs;
        let (authority, sync_tracker) = open_gateway_authority(
            &pool,
            config.authz.security_max_staleness_secs,
            |tables| async move { auth::Authority::new(tables, auth_cfg).await },
        )
        .await?;

        let backend: Arc<dyn SqsPort> = Arc::new(pool.sqs_client()?);
        let verifier = Arc::new(
            SigV4Verifier::new(
                config.region.clone(),
                config.max_clock_skew_seconds,
                Some(Arc::clone(&authority)),
            )?
            .with_sync_tracker(Arc::clone(&sync_tracker)),
        );

        let app = SqsGatewayApp::new(
            backend,
            verifier,
            SqsGatewayLimits {
                max_active_requests: config.max_active_requests,
                max_body_bytes: config.max_body_bytes,
                max_inflight_body_bytes: config.max_inflight_body_bytes,
                max_inflight_response_bytes: config.max_inflight_response_bytes,
                body_read_timeout: Duration::from_secs(config.body_read_timeout_seconds),
                request_timeout: Duration::from_secs(config.request_timeout_seconds),
            },
        );

        let listener = TcpListener::bind(config.bind).await?;
        let http_addr = listener.local_addr()?;

        let (stop, stopping) = watch::channel(false);
        let (exited_tx, exited) = oneshot::channel();
        let sync_task = {
            let sync_pool = pool.clone();
            let sync_auth = Arc::clone(&authority);
            let sync_tracker = Arc::clone(&sync_tracker);
            Some(gateway_kit::runtime::spawn_periodic_blocking_task(
                COMPONENT,
                "security-sync",
                gateway_kit::DEFAULT_SECURITY_SYNC_INTERVAL,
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
            ))
        };

        let max_conns = config.max_connections;
        let req_timeout = Duration::from_secs(config.request_timeout_seconds);
        let drain = Duration::from_secs(config.drain_timeout_seconds);
        let task = tokio::spawn(async move {
            let res =
                router::serve_http(listener, tls, app, max_conns, req_timeout, drain, stopping)
                    .await;
            let _ = exited_tx.send(());
            res
        });

        let ready = Arc::new(AtomicBool::new(true));
        let (metrics, metrics_addr) =
            start_gateway_metrics(config.metrics_bind, Arc::clone(&ready), pool)?;

        Ok(Self {
            http_addr,
            metrics_addr,
            drain_timeout: drain,
            ready,
            stop,
            exited: Some(exited),
            task: Some(task),
            sync_task,
            authority: Some(authority),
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
        gateway_kit::listener_exit_future(
            self.exited.take(),
            "SQS HTTP listener stopped unexpectedly",
        )
    }

    /// Graceful SIGTERM shutdown: fail `/readyz`, stop listener, quiesce Authority, stop probes.
    pub async fn shutdown(mut self) -> Result<()> {
        let auth = self.authority.take();
        drain_async_gateway(
            GatewayDrainSpec {
                drain_timeout: self.drain_timeout,
                ready: self.ready,
                metrics: self.metrics.take(),
                stop: self.stop,
                sync_task: self.sync_task.take(),
                listener_task: self.task.take(),
                listener_label: "SQS HTTP listener",
                bootstrap: self.bootstrap.take(),
            },
            |deadline| async move {
                if let Some(auth) = auth {
                    auth.quiesce(remaining_drain(deadline)).await?;
                }
                Ok(())
            },
        )
        .await
    }
}
