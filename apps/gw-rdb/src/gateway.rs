//! Live stateless `gamja-gw-rdb` runtime (`:5432` PostgreSQL v3 + `:8086` RDS Data API + `:9090` probes).

use crate::{
    auth::{RdsDataVerifier, RdsIamVerifier},
    config::RdbGatewayConfig,
    data_api::{
        DataApiOptions, RdsDataApiApp, TX_TOKEN_DOMAIN,
        secret::{HttpSecretsManagerResolver, SecretResolver},
        serve_data_api,
    },
    pgwire::{PgWireLimits, PgWireServer, serve_pgwire},
};
use contracts::rdb::RdbPort;
use gateway_kit::{
    ExtraMetricsProvider, GatewayDrainSpec, PlaneIsolation, bootstrap_gateway_mtls_async,
    drain_async_gateway, open_readonly_gateway_authority, remaining_drain,
    start_gateway_metrics_with_extra,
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

const COMPONENT: &str = "gamja-gw-rdb";

/// Running stateless `gamja-gw-rdb` server handle.
pub struct RdbGatewayNode {
    pg_addr: SocketAddr,
    data_api_addr: SocketAddr,
    metrics_addr: Option<SocketAddr>,
    drain_timeout: Duration,
    ready: Arc<AtomicBool>,
    stop: watch::Sender<bool>,
    exited: Option<oneshot::Receiver<()>>,
    task: Option<JoinHandle<Result<()>>>,
    sync_task: Option<JoinHandle<()>>,
    plane: Arc<PlaneIsolation>,
    authority: Option<Arc<auth::Authority>>,
    metrics: Option<MetricsServerHandle>,
    bootstrap: Option<BootstrapHandle>,
}

impl RdbGatewayNode {
    /// Bootstrap against `gamja-controller` / `gamja-agent` and start `:5432` + `:8086` + `:9090`.
    pub async fn start(config: RdbGatewayConfig) -> Result<Self> {
        config.validate()?;
        let boot_cfg = config.build_bootstrap_config()?;
        let wait_timeout = Duration::from_secs(config.base.agent_wait_seconds);
        let (bootstrap_handle, data_tls) =
            bootstrap_gateway_mtls_async(boot_cfg, wait_timeout).await?;

        let pool = bootstrap_handle.agent_pool().clone();

        let mut auth_cfg = config.auth.to_auth_config()?;
        auth_cfg.authz.bootstrap_file = config.authz.bootstrap_file.clone();
        auth_cfg.authz.security_max_staleness_secs = config.authz.security_max_staleness_secs;
        let (authority, sync_tracker) = open_readonly_gateway_authority(
            &pool,
            config.authz.security_max_staleness_secs,
            auth_cfg,
        )
        .await?;

        let backend: Arc<dyn RdbPort> = Arc::new(pool.rdb_client()?);
        let iam_verifier = Arc::new(
            RdsIamVerifier::new(
                config.region.clone(),
                config.cluster.clone(),
                config.max_clock_skew_seconds,
                config.auth.allow_insecure_loopback,
                Some(Arc::clone(&authority)),
            )
            .with_sync_tracker(Arc::clone(&sync_tracker)),
        );
        let data_verifier = Arc::new(
            RdsDataVerifier::new(
                config.region.clone(),
                config.max_clock_skew_seconds,
                Some(Arc::clone(&authority)),
            )
            .with_sync_tracker(Arc::clone(&sync_tracker)),
        );

        let req_timeout = Duration::from_secs(config.request_timeout_seconds);
        let pg_server = PgWireServer::new(
            Arc::clone(&backend),
            iam_verifier,
            config.cluster.clone(),
            config.pg_tls.mode,
            data_tls.clone(),
            PgWireLimits::new(req_timeout),
        )?;
        let secret_resolver: Option<Arc<dyn SecretResolver>> = config
            .id_vault_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|url| {
                HttpSecretsManagerResolver::new(url, &config.region, data_tls.clone())
                    .map(|r| Arc::new(r) as Arc<dyn SecretResolver>)
            })
            .transpose()?;
        let tx_token_key = authority.derive_domain_key(TX_TOKEN_DOMAIN);
        let plane = PlaneIsolation::new(
            config
                .base
                .effective_plane_isolation(config.max_active_requests),
        )?;
        let data_app = RdsDataApiApp::new(
            backend,
            data_verifier,
            secret_resolver,
            DataApiOptions {
                default_cluster: config.cluster.clone(),
                tx_token_key,
                plane: Arc::clone(&plane),
                max_body_bytes: config.max_body_bytes,
                max_inflight_body_bytes: config.effective_max_inflight_body_bytes(),
                body_read_timeout: Duration::from_secs(
                    config.effective_body_read_timeout_seconds(),
                ),
                request_timeout: req_timeout,
            },
        );

        let pg_listener = TcpListener::bind(config.base.bind).await?;
        let pg_addr = pg_listener.local_addr()?;
        let data_listener = TcpListener::bind(config.data_api_bind).await?;
        let data_api_addr = data_listener.local_addr()?;

        let (stop, stopping) = watch::channel(false);
        let (exited_tx, exited) = oneshot::channel();
        let sync_task = Some(gateway_kit::security::spawn_authority_security_sync(
            COMPONENT,
            stop.subscribe(),
            sync_tracker,
            pool.clone(),
            Arc::clone(&authority),
            auth::Authority::replace_quarantine_list,
        ));

        let max_conns = config.max_connections;
        let drain = Duration::from_secs(config.base.drain_timeout_seconds);
        let stop_pg = stopping.clone();
        let stop_data = stopping;
        let task = tokio::spawn(async move {
            let pg_fut = serve_pgwire(pg_listener, pg_server, max_conns, drain, stop_pg);
            let data_fut = serve_data_api(
                data_listener,
                data_tls,
                data_app,
                max_conns,
                req_timeout,
                drain,
                stop_data,
            );
            let (pg_res, data_res) = tokio::join!(pg_fut, data_fut);
            let _ = exited_tx.send(());
            pg_res.and(data_res)
        });

        let ready = Arc::new(AtomicBool::new(true));
        let (metrics, metrics_addr) = start_metrics_listener(
            config.base.metrics_bind,
            Arc::clone(&ready),
            Some(pool),
            Arc::clone(&plane),
        )?;

        Ok(Self {
            pg_addr,
            data_api_addr,
            metrics_addr,
            drain_timeout: drain,
            ready,
            stop,
            exited: Some(exited),
            task: Some(task),
            sync_task,
            plane,
            authority: Some(authority),
            metrics,
            bootstrap: Some(bootstrap_handle),
        })
    }

    pub fn pg_addr(&self) -> SocketAddr {
        self.pg_addr
    }

    pub fn data_api_addr(&self) -> SocketAddr {
        self.data_api_addr
    }

    pub fn metrics_addr(&self) -> Option<SocketAddr> {
        self.metrics_addr
    }

    pub fn authority(&self) -> Option<&Arc<auth::Authority>> {
        self.authority.as_ref()
    }

    pub(crate) fn exit_future(
        &mut self,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<()>> + Send>> {
        gateway_kit::listener_exit_future(
            self.exited.take(),
            "RDB gateway listeners stopped unexpectedly",
        )
    }

    /// Graceful SIGTERM shutdown: fail `/readyz`, stop listeners, drain planes, quiesce Authority, stop probes.
    pub async fn shutdown(mut self) -> Result<()> {
        let auth = self.authority.take();
        let plane = Arc::clone(&self.plane);
        drain_async_gateway(
            GatewayDrainSpec {
                drain_timeout: self.drain_timeout,
                ready: self.ready,
                metrics: self.metrics.take(),
                stop: self.stop,
                sync_task: self.sync_task.take(),
                listener_task: self.task.take(),
                listener_label: "RDB gateway listeners",
                bootstrap: self.bootstrap.take(),
            },
            |deadline| async move {
                let _ = tokio::time::timeout(remaining_drain(deadline), plane.drain()).await;
                if let Some(auth) = auth {
                    auth.quiesce(remaining_drain(deadline)).await?;
                }
                Ok(())
            },
        )
        .await
    }
}

/// Start the production `:9090` probes/metrics listener exporting plane isolation OpenMetrics.
pub fn start_metrics_listener(
    metrics_bind: Option<SocketAddr>,
    ready: Arc<AtomicBool>,
    pool: Option<transport::AgentPool>,
    plane: Arc<PlaneIsolation>,
) -> Result<(Option<MetricsServerHandle>, Option<SocketAddr>)> {
    let extra_metrics: ExtraMetricsProvider = Arc::new(move || plane.render_openmetrics());
    start_gateway_metrics_with_extra(metrics_bind, ready, pool, Some(extra_metrics))
}
