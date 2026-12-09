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
    tls::load_pg_tls,
};
use contracts::rdb::RdbPort;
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
    authority: Option<Arc<auth::Authority>>,
    metrics: Option<MetricsServerHandle>,
    bootstrap: Option<BootstrapHandle>,
}

impl RdbGatewayNode {
    /// Bootstrap against `gamja-controller` / `gamja-agent` and start `:5432` + `:8086` + `:9090`.
    pub async fn start(config: RdbGatewayConfig) -> Result<Self> {
        config.validate()?;
        let pg_tls = load_pg_tls(&config.pg_tls)?;

        let boot_cfg = config.build_bootstrap_config()?;
        let wait_timeout = Duration::from_secs(config.agent_wait_seconds);
        let (bootstrap_handle, data_tls) =
            bootstrap_gateway_mtls_async(boot_cfg, wait_timeout).await?;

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
            pg_tls,
            PgWireLimits::new(req_timeout),
        );
        let secret_resolver: Option<Arc<dyn SecretResolver>> = config
            .id_vault_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|url| {
                HttpSecretsManagerResolver::new(
                    url,
                    &config.region,
                    config.auth.allow_insecure_loopback,
                )
                .map(|r| Arc::new(r) as Arc<dyn SecretResolver>)
            })
            .transpose()?;
        let tx_token_key = authority.derive_domain_key(TX_TOKEN_DOMAIN);
        let data_app = RdsDataApiApp::new(
            backend,
            data_verifier,
            secret_resolver,
            DataApiOptions {
                default_cluster: config.cluster.clone(),
                tx_token_key,
                max_active_requests: config.max_active_requests,
                max_body_bytes: config.max_body_bytes,
                max_inflight_body_bytes: config.effective_max_inflight_body_bytes(),
                body_read_timeout: Duration::from_secs(
                    config.effective_body_read_timeout_seconds(),
                ),
                request_timeout: req_timeout,
            },
        );

        let pg_listener = TcpListener::bind(config.bind).await?;
        let pg_addr = pg_listener.local_addr()?;
        let data_listener = TcpListener::bind(config.data_api_bind).await?;
        let data_api_addr = data_listener.local_addr()?;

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
        let drain = Duration::from_secs(config.drain_timeout_seconds);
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
        let (metrics, metrics_addr) =
            start_gateway_metrics(config.metrics_bind, Arc::clone(&ready), pool)?;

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

    /// Graceful SIGTERM shutdown: fail `/readyz`, stop listeners, quiesce Authority, stop probes.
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
                listener_label: "RDB gateway listeners",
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
