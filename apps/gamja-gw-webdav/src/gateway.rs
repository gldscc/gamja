//! Live stateless `gamja-gw-webdav` runtime: `:8081` WebDAV HTTP + `:9090` probes.

use crate::{config::WebdavGatewayConfig, storage::RemoteFilesStorage};
use contracts::files::FilesPort;
use model::{DatasetId, Result};
use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use transport::{
    BootstrapHandle, MetricsServerHandle, bootstrap_gateway_async, capture_error, remaining_drain,
    shutdown_bootstrap_and_metrics_async, start_gateway_metrics,
};

/// Running stateless `gamja-gw-webdav` server handle.
pub struct WebdavGatewayNode {
    webdav_addr: SocketAddr,
    metrics_addr: Option<SocketAddr>,
    drain_timeout: Duration,
    ready: Arc<AtomicBool>,
    server: Option<auth::http::RunningServer>,
    authority: Option<Arc<auth::Authority>>,
    metrics: Option<MetricsServerHandle>,
    bootstrap: Option<BootstrapHandle>,
}

impl WebdavGatewayNode {
    /// Bootstrap via `GAMJA_CONTROLLER` or `GAMJA_AGENT`, wire `RemoteFilesStorage` (`FilesClient`
    /// and `CatalogClient`), `StateClient(webdav-locks)`, `auth::Authority(StateClient(identity))`,
    /// and start `:8081` WebDAV HTTP + optional `:9090` probes.
    pub async fn start(config: WebdavGatewayConfig) -> Result<Self> {
        config.validate()?;
        let boot_cfg = config.build_bootstrap_config()?;
        let wait_timeout = Duration::from_secs(config.agent_wait_seconds);
        let bootstrap_handle = bootstrap_gateway_async(boot_cfg, wait_timeout).await?;

        let pool = bootstrap_handle.agent_pool().clone();
        let catalog = Arc::new(pool.pooled_catalog());
        let locks = Arc::new(pool.pooled_state("webdav-locks")?);
        let identity_state = Arc::new(pool.pooled_state("identity")?);

        let pool_for_files = pool.clone();
        let remote_storage = Arc::new(RemoteFilesStorage::new(
            catalog.clone(),
            Arc::new(move |dataset: DatasetId| {
                Arc::new(pool_for_files.pooled_files(Some(dataset))) as Arc<dyn FilesPort>
            }),
            config.share_public_host.clone(),
            config.share_public_port,
            config.read_only,
        ));

        let dav_gateway = Arc::new(webdav::Gateway::new(
            remote_storage.clone(),
            locks,
            webdav::Config {
                max_file_bytes: config.max_file_bytes,
                memory_reserve: None,
            },
        )?);

        let mut auth_cfg = config.build_auth_config()?;
        auth_cfg.containers = Some(catalog);
        auth_cfg.user_files = Some(remote_storage);
        auth_cfg.webdav = Some(dav_gateway);

        let authority = auth::Authority::new(identity_state, auth_cfg).await?;
        let drain_timeout = Duration::from_secs(config.drain_timeout_seconds);
        let server = authority
            .clone()
            .serve_with_shutdown_timeout(config.bind, drain_timeout)
            .await?;
        let webdav_addr = server.local_addr();

        let ready = Arc::new(AtomicBool::new(true));
        let (metrics, metrics_addr) =
            start_gateway_metrics(config.metrics_bind, ready.clone(), pool)?;

        Ok(Self {
            webdav_addr,
            metrics_addr,
            drain_timeout,
            ready,
            server: Some(server),
            authority: Some(authority),
            metrics,
            bootstrap: Some(bootstrap_handle),
        })
    }

    pub fn webdav_addr(&self) -> SocketAddr {
        self.webdav_addr
    }

    pub fn metrics_addr(&self) -> Option<SocketAddr> {
        self.metrics_addr
    }

    /// Graceful SIGTERM shutdown: fail `/readyz`, drain HTTP listener & `webdav::Gateway` + `Authority`.
    pub async fn shutdown(mut self) -> Result<()> {
        let deadline = Instant::now() + self.drain_timeout;
        let mut failure = None;

        self.ready.store(false, Ordering::Release);
        if let Some(metrics) = &self.metrics {
            metrics.set_ready(false);
        }
        if let Some(server) = self.server.take() {
            capture_error(&mut failure, server.shutdown().await);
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
