//! Live `gamja-gw-nfs` NFSv4.0 server backed remotely by `gamja-agent:7000` (`FilesClient`,
//! `CatalogClient`, `StateClient(nfs-<dataset>)`) and `nfs::remote::RemoteExports`.

use crate::{
    config::NfsGatewayConfig,
    projection::{ProjectionMountContext, UnifiedExports},
    quarantine::{QuarantineFilesDecorator, share_principals},
};
use contracts::{
    QuarantineSet,
    containers::{Directory, Kind as ContainerKind},
    files::FilesPort,
    security_shield::QuarantinedPrincipal,
};
use gateway_kit::{bootstrap_gateway_sync, capture_error, shutdown_all, start_gateway_metrics};
use model::{DatasetId, Error, Result};
use nfs::remote::RemoteMountRouter;
use parking_lot::{Condvar, Mutex};
use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use transport::{BootstrapHandle, MetricsServerHandle};

/// Running `gamja-gw-nfs` server preserving NFSv4 client/lease state locally with remote persistence.
pub struct NfsGatewayNode {
    nfs_addr: SocketAddr,
    metrics_addr: Option<SocketAddr>,
    drain_timeout: Duration,
    ready: Arc<AtomicBool>,
    quarantine: Arc<QuarantineSet>,
    sync_stop: Arc<(Mutex<bool>, Condvar)>,
    sync_thread: Option<std::thread::JoinHandle<()>>,
    server: Option<nfs::RunningServer>,
    metrics: Option<MetricsServerHandle>,
    bootstrap: Option<BootstrapHandle>,
}

impl NfsGatewayNode {
    /// Bootstrap via `GAMJA_CONTROLLER` or `GAMJA_AGENT`, wire `RemoteExports` + `StateClient`,
    /// enforce explicit `allowed_peers` IP/CIDR allowlist, and start `:2049` + optional `:9090`.
    pub fn start(config: NfsGatewayConfig, handoff: Option<nfs::HandoffToken>) -> Result<Self> {
        Self::start_with_projections(config, handoff, None)
    }

    /// Start `gamja-gw-nfs` with optional zero-copy [`ProjectionMountContext`] exports under `/proj/<id>`.
    pub fn start_with_projections(
        config: NfsGatewayConfig,
        handoff: Option<nfs::HandoffToken>,
        projections: Option<ProjectionMountContext>,
    ) -> Result<Self> {
        config.validate()?;
        let (exact_peers, peer_cidrs) = config.parse_allowed_peers()?;
        let boot_cfg = config.build_bootstrap_config()?;
        let bootstrap_handle =
            bootstrap_gateway_sync(boot_cfg, Duration::from_secs(config.agent_wait_seconds))?;

        let pool = bootstrap_handle.agent_pool().clone();
        let catalog = Arc::new(pool.pooled_catalog());
        let quarantine = Arc::new(QuarantineSet::default());
        let gateway_principal = config.principal.clone();
        let projection_principal = projections.as_ref().map(|p| p.principal.clone());
        let root_files: Option<Arc<dyn FilesPort>> = config.root_dataset.map(|ds| {
            let dataset = DatasetId(ds);
            let share_name = lookup_share_name(catalog.as_ref(), dataset);
            let principals = share_principals(
                gateway_principal.as_deref(),
                projection_principal.as_deref(),
                dataset,
                share_name.as_deref(),
                true,
            );
            Arc::new(QuarantineFilesDecorator::for_principals(
                pool.pooled_files(Some(dataset)),
                principals,
                Arc::clone(&quarantine),
            )) as Arc<dyn FilesPort>
        });

        let export_id = if root_files.is_some() {
            [0u8; 16]
        } else {
            derive_export_id(config.state_dataset)
        };

        let pool_for_shares = pool.clone();
        let catalog_for_shares = Arc::clone(&catalog);
        let quarantine_for_shares = Arc::clone(&quarantine);
        let base_exports = RemoteMountRouter::into_routed(
            export_id,
            catalog,
            root_files,
            Arc::new(move |dataset: DatasetId| {
                let share_name = lookup_share_name(catalog_for_shares.as_ref(), dataset);
                let principals = share_principals(
                    gateway_principal.as_deref(),
                    projection_principal.as_deref(),
                    dataset,
                    share_name.as_deref(),
                    false,
                );
                Ok(Arc::new(QuarantineFilesDecorator::for_principals(
                    pool_for_shares.pooled_files(Some(dataset)),
                    principals,
                    Arc::clone(&quarantine_for_shares),
                )) as Arc<dyn FilesPort>)
            }),
        )?;
        let exports = Arc::new(UnifiedExports::new_with_quarantine(
            base_exports,
            projections,
            config.read_only,
            Arc::clone(&quarantine),
        )?);

        let state_ns = format!("nfs-{}", config.state_dataset);
        let state_store = Arc::new(pool.pooled_state(&state_ns)?);
        let mut nfs_cfg = nfs::Config::with_state_store(state_store);
        nfs_cfg.allowed_peers = exact_peers;
        nfs_cfg.allowed_peer_cidrs = peer_cidrs;
        nfs_cfg.root_squash = config.root_squash;
        nfs_cfg.read_only = config.read_only;
        nfs_cfg.cross_inode_write_groups = config.cross_inode_write_groups;
        nfs_cfg.max_connections = config.max_connections;
        nfs_cfg.max_clients = config.max_clients;
        nfs_cfg.max_states = config.max_states;
        nfs_cfg.max_io_bytes = config.max_io_bytes;
        nfs_cfg.max_record_bytes = config.max_io_bytes as usize + 4096;
        nfs_cfg.max_reply_bytes = config.max_io_bytes as usize + 4096;
        nfs_cfg.max_replay_bytes = config.max_replay_bytes;
        nfs_cfg.lease = Duration::from_secs(config.lease_seconds);

        let bound = if let Some(token) = handoff {
            nfs::Server::bind_handoff(config.bind, exports, nfs_cfg, token)?
        } else {
            nfs::Server::bind(config.bind, exports, nfs_cfg)?
        };
        let server = bound.start()?;
        let nfs_addr = server.local_addr();

        let ready = Arc::new(AtomicBool::new(true));
        let (metrics, metrics_addr) =
            start_gateway_metrics(config.metrics_bind, ready.clone(), pool.clone())?;

        let sync_stop = Arc::new((Mutex::new(false), Condvar::new()));
        let sync_stop_bg = Arc::clone(&sync_stop);
        let sync_q_bg = Arc::clone(&quarantine);
        let sync_thread = std::thread::Builder::new()
            .name("gw-nfs-shield-sync".into())
            .spawn(move || {
                loop {
                    let _ = pool.sync_quarantine_set(&sync_q_bg);
                    let mut guard = sync_stop_bg.0.lock();
                    if *guard {
                        break;
                    }
                    let _ = sync_stop_bg.1.wait_for(&mut guard, Duration::from_secs(2));
                    if *guard {
                        break;
                    }
                }
            })
            .ok();

        Ok(Self {
            nfs_addr,
            metrics_addr,
            drain_timeout: Duration::from_secs(config.drain_timeout_seconds),
            ready,
            quarantine,
            sync_stop,
            sync_thread,
            server: Some(server),
            metrics,
            bootstrap: Some(bootstrap_handle),
        })
    }

    pub fn nfs_addr(&self) -> SocketAddr {
        self.nfs_addr
    }

    pub fn metrics_addr(&self) -> Option<SocketAddr> {
        self.metrics_addr
    }

    pub fn unquarantine_principal(&self, principal_id: &str) -> Option<QuarantinedPrincipal> {
        self.quarantine.unquarantine(principal_id)
    }

    pub fn is_quarantined(&self, principal_id: &str) -> bool {
        self.quarantine.is_quarantined(principal_id)
    }

    pub fn set_quarantine_block_reads(&self, block: bool) {
        self.quarantine.set_block_reads(block);
    }

    pub fn sync_quarantine_now(&self) -> Result<()> {
        let Some(boot) = &self.bootstrap else {
            return Ok(());
        };
        let _ = boot.agent_pool().sync_quarantine_set(&self.quarantine)?;
        Ok(())
    }

    /// Graceful drain without handoff freeze.
    pub fn shutdown(mut self) -> Result<()> {
        self.shutdown_inner(false).map(|_| ())
    }

    /// Planned freeze + graceful drain returning an NFSv4.0 `HandoffToken` for zero-downtime replacement.
    pub fn freeze_and_shutdown(mut self) -> Result<nfs::HandoffToken> {
        self.shutdown_inner(true)?
            .ok_or_else(|| Error::Conflict("NFS server was already shut down".into()))
    }

    fn shutdown_inner(&mut self, freeze: bool) -> Result<Option<nfs::HandoffToken>> {
        let mut failure = None;
        let mut token = None;
        self.ready.store(false, Ordering::Release);
        if let Some(metrics) = &self.metrics {
            metrics.set_ready(false);
        }
        {
            let mut guard = self.sync_stop.0.lock();
            *guard = true;
            self.sync_stop.1.notify_all();
        }
        if let Some(handle) = self.sync_thread.take() {
            let _ = handle.join();
        }
        if let Some(server) = self.server.take() {
            if freeze {
                match server.freeze(self.drain_timeout) {
                    Ok(tok) => token = Some(tok),
                    Err(err) => capture_error(&mut failure, Err(Error::Io(err))),
                }
            }
            capture_error(&mut failure, server.shutdown().map_err(Error::Io));
        }
        shutdown_all(self.bootstrap.take(), self.metrics.take(), &mut failure);
        match failure {
            Some(err) => Err(err),
            None => Ok(token),
        }
    }
}

impl Drop for NfsGatewayNode {
    fn drop(&mut self) {
        if self.server.is_some() || self.metrics.is_some() || self.bootstrap.is_some() {
            let _ = self.shutdown_inner(false);
        }
    }
}

fn lookup_share_name(catalog: &dyn Directory, dataset: DatasetId) -> Option<String> {
    catalog
        .containers(ContainerKind::Share)
        .ok()?
        .into_iter()
        .find(|c| c.dataset == dataset.0)
        .map(|c| c.name)
}

fn derive_export_id(dataset: u64) -> [u8; 16] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"gamja-gw-nfs/export-id/v1");
    hasher.update(&dataset.to_le_bytes());
    let mut out = [0u8; 16];
    out.copy_from_slice(&hasher.finalize().as_bytes()[..16]);
    if out == [0u8; 16] {
        out[15] = 1;
    }
    out
}
