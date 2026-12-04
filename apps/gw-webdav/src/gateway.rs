//! Live stateless `gamja-gw-webdav` runtime: `:8081` WebDAV HTTP + `:9090` probes.

use crate::{config::WebdavGatewayConfig, storage::RemoteFilesStorage};
use contracts::files::FilesPort;
use gateway_kit::{
    bootstrap_gateway_async, capture_error, remaining_drain, shutdown_runtime_async,
    start_gateway_metrics,
};
use model::{DatasetId, Result};
use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{sync::watch, task::JoinHandle};
use transport::{BootstrapHandle, MetricsServerHandle};

/// Running stateless `gamja-gw-webdav` server handle.
pub struct WebdavGatewayNode {
    webdav_addr: SocketAddr,
    metrics_addr: Option<SocketAddr>,
    drain_timeout: Duration,
    ready: Arc<AtomicBool>,
    stop: watch::Sender<bool>,
    sync_task: Option<JoinHandle<()>>,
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
        auth_cfg.ports.containers = Some(catalog);
        auth_cfg.ports.user_files = Some(remote_storage);
        auth_cfg.ports.webdav = Some(dav_gateway);

        let authority = auth::Authority::new(identity_state, auth_cfg).await?;
        let drain_timeout = Duration::from_secs(config.drain_timeout_seconds);
        let server = authority
            .clone()
            .serve_with_shutdown_timeout(config.bind, drain_timeout)
            .await?;
        let webdav_addr = server.local_addr();

        let (stop, stopping) = watch::channel(false);
        let sync_task = spawn_quarantine_sync_task(pool.clone(), Arc::clone(&authority), stopping);

        let ready = Arc::new(AtomicBool::new(true));
        let (metrics, metrics_addr) =
            start_gateway_metrics(config.metrics_bind, ready.clone(), pool)?;

        Ok(Self {
            webdav_addr,
            metrics_addr,
            drain_timeout,
            ready,
            stop,
            sync_task: Some(sync_task),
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

    pub fn authority(&self) -> Option<&Arc<auth::Authority>> {
        self.authority.as_ref()
    }

    pub fn sync_quarantine_now(&self) -> Result<()> {
        let (Some(boot), Some(auth)) = (&self.bootstrap, &self.authority) else {
            return Ok(());
        };
        sync_authority_quarantine(boot.agent_pool(), auth)
    }

    /// Graceful SIGTERM shutdown: fail `/readyz`, drain HTTP listener & `webdav::Gateway` + `Authority`.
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
        if let Some(server) = self.server.take() {
            capture_error(&mut failure, server.shutdown().await);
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
                        "gamja-gw-webdav",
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
