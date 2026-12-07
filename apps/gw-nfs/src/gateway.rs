//! Live `gamja-gw-nfs` NFSv4.0 server backed remotely by `gamja-agent:7000` (`FilesClient`,
//! `CatalogClient`, `PlatformTableClient`) and `nfs::remote::RemoteExports`.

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
    table::{AttributeValue, GetItemReq, KeyScalar, TableKey, platform_specs::auth_policies_spec},
};
use gateway_kit::{
    bootstrap_gateway_sync, capture_error, security::SecuritySyncTracker, shutdown_all,
    start_gateway_metrics,
};
use model::{DatasetId, Error, Result};
use nfs::remote::RemoteMountRouter;
use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{sync::watch, task::JoinHandle};
use transport::{BootstrapHandle, MetricsServerHandle};

const COMPONENT: &str = "gamja-gw-nfs";

/// Running `gamja-gw-nfs` server preserving NFSv4 client/lease state locally with remote persistence.
pub struct NfsGatewayNode {
    nfs_addr: SocketAddr,
    metrics_addr: Option<SocketAddr>,
    drain_timeout: Duration,
    ready: Arc<AtomicBool>,
    quarantine: Arc<QuarantineSet>,
    security_sync_tracker: Arc<SecuritySyncTracker>,
    authz_epoch: Arc<AtomicU64>,
    sync_worker: Option<SecuritySyncHandle>,
    server: Option<nfs::RunningServer>,
    metrics: Option<MetricsServerHandle>,
    bootstrap: Option<BootstrapHandle>,
}

impl NfsGatewayNode {
    /// Bootstrap via `GAMJA_CONTROLLER` or `GAMJA_AGENT`, wire `RemoteExports` + `PlatformTableClient`,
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
        let security_sync_tracker = Arc::new(SecuritySyncTracker::new(
            model::time::now_ms(),
            config
                .authz
                .security_max_staleness_secs
                .saturating_mul(1_000),
        ));
        let authz_epoch = Arc::new(AtomicU64::new(0));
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
            Arc::new(
                QuarantineFilesDecorator::for_principals(
                    pool.pooled_files(Some(dataset)),
                    principals,
                    Arc::clone(&quarantine),
                )
                .with_sync_tracker(Arc::clone(&security_sync_tracker)),
            ) as Arc<dyn FilesPort>
        });

        let export_id = if root_files.is_some() {
            [0u8; 16]
        } else {
            derive_export_id(config.state_dataset)
        };

        let pool_for_shares = pool.clone();
        let catalog_for_shares = Arc::clone(&catalog);
        let quarantine_for_shares = Arc::clone(&quarantine);
        let tracker_for_shares = Arc::clone(&security_sync_tracker);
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
                Ok(Arc::new(
                    QuarantineFilesDecorator::for_principals(
                        pool_for_shares.pooled_files(Some(dataset)),
                        principals,
                        Arc::clone(&quarantine_for_shares),
                    )
                    .with_sync_tracker(Arc::clone(&tracker_for_shares)),
                ) as Arc<dyn FilesPort>)
            }),
        )?;
        let exports = Arc::new(UnifiedExports::new_with_quarantine(
            base_exports,
            projections,
            config.read_only,
            Arc::clone(&quarantine),
        )?);

        let mut nfs_cfg = nfs::Config::with_tables(pool.platform_tables());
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

        let sync_worker = spawn_security_sync_worker(
            pool,
            Arc::clone(&quarantine),
            Arc::clone(&security_sync_tracker),
            Arc::clone(&authz_epoch),
            gateway_kit::DEFAULT_SECURITY_SYNC_INTERVAL,
        )?;

        Ok(Self {
            nfs_addr,
            metrics_addr,
            drain_timeout: Duration::from_secs(config.drain_timeout_seconds),
            ready,
            quarantine,
            security_sync_tracker,
            authz_epoch,
            sync_worker: Some(sync_worker),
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
        sync_security_once(
            boot.agent_pool(),
            &self.quarantine,
            &self.security_sync_tracker,
            &self.authz_epoch,
        )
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
        if let Some(mut worker) = self.sync_worker.take() {
            capture_error(&mut failure, worker.shutdown(self.drain_timeout));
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
        if self.sync_worker.is_some()
            || self.server.is_some()
            || self.metrics.is_some()
            || self.bootstrap.is_some()
        {
            let _ = self.shutdown_inner(false);
        }
    }
}

struct SecuritySyncHandle {
    stop: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
    runtime: Option<tokio::runtime::Runtime>,
}

impl SecuritySyncHandle {
    fn spawn(
        pool: transport::AgentPool,
        quarantine: Arc<QuarantineSet>,
        tracker: Arc<SecuritySyncTracker>,
        authz_epoch: Arc<AtomicU64>,
        interval: Duration,
    ) -> Result<Self> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .max_blocking_threads(2)
            .thread_name("gw-nfs-security-sync")
            .enable_time()
            .build()
            .map_err(Error::Io)?;
        let (stop, stopping) = watch::channel(false);
        let _guard = runtime.enter();
        let task = gateway_kit::runtime::spawn_periodic_blocking_task(
            COMPONENT,
            "security-sync",
            interval,
            stopping,
            move || sync_security_once(&pool, &quarantine, &tracker, &authz_epoch),
        );
        Ok(Self {
            stop,
            task: Some(task),
            runtime: Some(runtime),
        })
    }

    #[cfg(test)]
    fn is_finished(&self) -> bool {
        self.task.as_ref().is_none_or(JoinHandle::is_finished)
    }

    fn shutdown(&mut self, drain_timeout: Duration) -> Result<()> {
        let _ = self.stop.send(true);
        let drain = drain_timeout.max(Duration::from_millis(100));
        let mut outcome = Ok(());
        if let (Some(mut task), Some(runtime)) = (self.task.take(), self.runtime.as_ref()) {
            if tokio::runtime::Handle::try_current().is_ok() {
                task.abort();
            } else {
                outcome = runtime.block_on(async move {
                    match tokio::time::timeout(drain, &mut task).await {
                        Ok(Ok(())) => Ok(()),
                        Ok(Err(join_err)) => Err(Error::ResourceExhausted(
                            format!("gw-nfs security sync task failed: {join_err}").into(),
                        )),
                        Err(_) => {
                            task.abort();
                            let _ = task.await;
                            Err(Error::ResourceExhausted(
                                "gw-nfs security sync task exceeded drain deadline".into(),
                            ))
                        }
                    }
                });
            }
        }
        if let Some(runtime) = self.runtime.take() {
            if tokio::runtime::Handle::try_current().is_ok() {
                runtime.shutdown_background();
            } else {
                runtime.shutdown_timeout(drain);
            }
        }
        outcome
    }
}

impl Drop for SecuritySyncHandle {
    fn drop(&mut self) {
        if self.task.is_some() || self.runtime.is_some() {
            let _ = self.shutdown(Duration::from_secs(1));
        }
    }
}

fn sync_security_once(
    pool: &transport::AgentPool,
    quarantine: &QuarantineSet,
    tracker: &SecuritySyncTracker,
    authz_epoch: &AtomicU64,
) -> Result<()> {
    let (_status, res) = gateway_kit::security::sync_security_state_tracked(
        tracker,
        pool,
        |records| quarantine.replace_list(records),
        || Ok(()),
        || poll_authz_epoch(pool, authz_epoch),
    );
    res
}

fn poll_authz_epoch(pool: &transport::AgentPool, authz_epoch: &AtomicU64) -> Result<()> {
    let tables = pool.platform_tables();
    let Some(table_id) = tables.resolve_readonly(&auth_policies_spec().name)? else {
        return Ok(());
    };
    let resp = tables.tables().get_item(&GetItemReq {
        table_id,
        key: TableKey {
            pk: KeyScalar::String("meta".to_owned()),
            sk: Some(KeyScalar::String("epoch".to_owned())),
        },
        consistent_read: false,
        projection_expr: None,
        expr_attr_names: std::collections::BTreeMap::new(),
    })?;
    if let Some(item) = resp.item
        && let Some(AttributeValue::B(bytes)) = item.get("val")
        && let Ok(arr) = <[u8; 8]>::try_from(bytes.as_slice())
    {
        authz_epoch.store(u64::from_be_bytes(arr), Ordering::Release);
    }
    Ok(())
}

fn spawn_security_sync_worker(
    pool: transport::AgentPool,
    quarantine: Arc<QuarantineSet>,
    tracker: Arc<SecuritySyncTracker>,
    authz_epoch: Arc<AtomicU64>,
    interval: Duration,
) -> Result<SecuritySyncHandle> {
    SecuritySyncHandle::spawn(pool, quarantine, tracker, authz_epoch, interval)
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

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::{
        security_shield::QuarantineTarget,
        table::{
            AbortTransactReq, AttributeValue, BatchGetReq, BatchGetResp, BatchWriteReq,
            BatchWriteResp, CommitTransactReq, DeleteItemReq, DeleteItemResp,
            EnsurePlatformTablesReply, EnsurePlatformTablesRequest, GetItemReq, GetItemResp,
            MAX_QUERY_LIMIT, PartitionDirectoryPort, PartitionDirectorySnapshot, PartitionRange,
            PlatformTableClient, PlatformTableEnsurePort, PrepareTransactReq, PrepareTransactResp,
            PutItemReq, PutItemResp, QueryReq, QueryResp, ReturnValues, ScanReq, ScanResp, TableId,
            TableKey, TableMetricsSnapshot, TableName, TablePort, TableSchema, TransactWriteReq,
            TransactWriteResp, UpdateItemReq, UpdateItemResp,
            platform_specs::shield_quarantine_spec,
        },
        test_support::MemTable,
    };
    use std::{
        collections::BTreeMap,
        sync::atomic::{AtomicBool, AtomicUsize, Ordering},
        time::Instant,
    };
    use transport::{
        AgentEndpoint, AgentPool, AgentPoolConfig, MultiplexServices, ServerConfig, TableServices,
        start_multiplex_tls,
    };

    type TestMtlsPems = (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>);

    fn test_mtls_pems() -> Result<TestMtlsPems> {
        let now = pki::now_secs();
        let (mat, ca) = pki::CaAuthority::generate("gw-nfs-sec-test", now)?;
        let dns = ["localhost".to_owned()];
        let ips = [std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)];
        let issue =
            |serial: u64, role: pki::PeerRole, node_id: &str| -> Result<(Vec<u8>, Vec<u8>)> {
                let kp = pki::generate_keypair_and_pop(|_| b"pop".to_vec())?;
                let signed = ca.sign_leaf(&pki::LeafCertSpec {
                    serial,
                    role,
                    node_id,
                    dns_names: &dns,
                    ip_addrs: &ips,
                    pubkey_sec1: &kp.pubkey_sec1,
                    now_unix_secs: now,
                    ttl_secs: 3600,
                })?;
                Ok((signed.cert_pem.into_bytes(), kp.key_pem.as_bytes().to_vec()))
            };
        let (sc, sk) = issue(10, pki::PeerRole::Agent, "agent-1")?;
        let (cc, ck) = issue(11, pki::PeerRole::GatewayNfs, "gw-nfs-1")?;
        Ok((mat.cert_pem.into_bytes(), sc, sk, cc, ck))
    }

    #[derive(Default)]
    struct ToggleShieldTable {
        inner: MemTable,
        fail_scans: AtomicBool,
        scan_calls: AtomicUsize,
    }

    impl ToggleShieldTable {
        fn set_quarantine_list(&self, list: &[QuarantinedPrincipal]) -> Result<()> {
            let platform = PlatformTableClient::from_unified(Arc::new(MemTable::new()));
            let _ = platform;
            let tid = self
                .inner
                .ensure_platform_tables(&EnsurePlatformTablesRequest {
                    tables: vec![shield_quarantine_spec()],
                })?
                .tables[0]
                .table_id;
            let existing = self.inner.scan(&ScanReq {
                table_id: tid,
                index_name: None,
                filter: None,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
                consistent_read: true,
                limit: MAX_QUERY_LIMIT,
                segment: 0,
                total_segments: 1,
                exclusive_start_key: None,
            })?;
            for item in existing.items {
                if let Some(AttributeValue::S(pid)) = item.get("principal_id") {
                    self.inner.delete_item(&DeleteItemReq {
                        table_id: tid,
                        key: TableKey {
                            pk: KeyScalar::String(pid.clone()),
                            sk: None,
                        },
                        condition: None,
                        return_values: ReturnValues::None,
                    })?;
                }
            }
            for rec in list {
                let raw = serde_json::to_vec(rec).map_err(Error::backend)?;
                self.inner.put_item(&PutItemReq {
                    table_id: tid,
                    item: BTreeMap::from([
                        (
                            "principal_id".to_owned(),
                            AttributeValue::S(rec.target.principal_id.clone()),
                        ),
                        ("record".to_owned(), AttributeValue::B(raw)),
                    ]),
                    condition: None,
                    return_values: ReturnValues::None,
                })?;
            }
            Ok(())
        }
    }

    impl TablePort for ToggleShieldTable {
        fn put_item(&self, req: &PutItemReq) -> Result<PutItemResp> {
            self.inner.put_item(req)
        }
        fn get_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
            self.inner.get_item(req)
        }
        fn update_item(&self, req: &UpdateItemReq) -> Result<UpdateItemResp> {
            self.inner.update_item(req)
        }
        fn delete_item(&self, req: &DeleteItemReq) -> Result<DeleteItemResp> {
            self.inner.delete_item(req)
        }
        fn query(&self, req: &QueryReq) -> Result<QueryResp> {
            self.inner.query(req)
        }
        fn scan(&self, req: &ScanReq) -> Result<ScanResp> {
            self.scan_calls.fetch_add(1, Ordering::AcqRel);
            if self.fail_scans.load(Ordering::Acquire) {
                return Err(Error::backend_message("transient shield store error"));
            }
            self.inner.scan(req)
        }
        fn batch_get(&self, req: &BatchGetReq) -> Result<BatchGetResp> {
            self.inner.batch_get(req)
        }
        fn batch_write(&self, req: &BatchWriteReq) -> Result<BatchWriteResp> {
            self.inner.batch_write(req)
        }
        fn transact_write(&self, req: &TransactWriteReq) -> Result<TransactWriteResp> {
            self.inner.transact_write(req)
        }
        fn prepare_transact_item(&self, req: &PrepareTransactReq) -> Result<PrepareTransactResp> {
            self.inner.prepare_transact_item(req)
        }
        fn commit_transact(&self, req: &CommitTransactReq) -> Result<()> {
            self.inner.commit_transact(req)
        }
        fn abort_transact(&self, req: &AbortTransactReq) -> Result<()> {
            self.inner.abort_transact(req)
        }
        fn table_metrics(&self, table_id: TableId) -> Result<TableMetricsSnapshot> {
            self.inner.table_metrics(table_id)
        }
    }

    impl PartitionDirectoryPort for ToggleShieldTable {
        fn get_table_schema(&self, table_id: TableId) -> Result<TableSchema> {
            self.inner.get_table_schema(table_id)
        }
        fn get_table_schema_by_name(&self, name: &TableName) -> Result<TableSchema> {
            self.inner.get_table_schema_by_name(name)
        }
        fn get_directory(&self, table_id: TableId) -> Result<PartitionDirectorySnapshot> {
            self.inner.get_directory(table_id)
        }
        fn route_key(&self, table_id: TableId, pk_bytes: &[u8]) -> Result<PartitionRange> {
            self.inner.route_key(table_id, pk_bytes)
        }
        fn is_platform_managed_table(&self, table_id: TableId) -> Option<bool> {
            self.inner.is_platform_managed_table(table_id)
        }
    }

    impl PlatformTableEnsurePort for ToggleShieldTable {
        fn ensure_platform_tables(
            &self,
            req: &EnsurePlatformTablesRequest,
        ) -> Result<EnsurePlatformTablesReply> {
            self.inner.ensure_platform_tables(req)
        }
    }

    #[allow(clippy::disallowed_methods)] // Synchronous test polling helper for OS-thread worker.
    fn wait_until(timeout: Duration, mut pred: impl FnMut() -> bool) -> bool {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if pred() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        pred()
    }

    #[test]
    fn periodic_security_sync_preserves_state_on_transient_errors_and_shuts_down_promptly()
    -> Result<()> {
        let shield = Arc::new(ToggleShieldTable::default());
        let initial = vec![QuarantinedPrincipal {
            target: QuarantineTarget {
                principal_id: "nfs:share:finance".into(),
                reason: "ransomware".into(),
                worm_lock_id: None,
            },
            incident_id: "inc-nfs-1".into(),
            quarantined_at_ms: 1,
            quarantined_by: "controller".into(),
        }];
        shield.set_quarantine_list(&initial)?;

        let mut table_svc = TableServices::new(Arc::clone(&shield) as Arc<dyn TablePort>);
        table_svc.directory = Some(Arc::clone(&shield) as Arc<dyn PartitionDirectoryPort>);
        table_svc.platform_ensure = Some(Arc::clone(&shield) as Arc<dyn PlatformTableEnsurePort>);
        let (ca, sc, sk, cc, ck) = test_mtls_pems()?;
        let agent = start_multiplex_tls(
            ServerConfig::mtls(std::net::SocketAddr::from((
                std::net::Ipv4Addr::LOCALHOST,
                0,
            ))),
            MultiplexServices::default().with_table(table_svc),
            &sc,
            &sk,
            &ca,
        )?;
        let pool = AgentPool::direct(
            AgentEndpoint::direct(agent.address()),
            AgentPoolConfig::mtls(&ca, &cc, &ck)?,
        )?;
        let quarantine = Arc::new(QuarantineSet::default());
        let tracker = Arc::new(SecuritySyncTracker::default());
        let authz_epoch = Arc::new(AtomicU64::new(0));

        let mut worker = spawn_security_sync_worker(
            pool.clone(),
            Arc::clone(&quarantine),
            Arc::clone(&tracker),
            Arc::clone(&authz_epoch),
            Duration::from_millis(20),
        )?;

        // 1. Initial tick populates quarantine set automatically.
        assert!(wait_until(Duration::from_secs(2), || {
            quarantine.is_quarantined("nfs:share:finance")
        }));

        // 2. Transient backend errors log warning, do NOT fail the worker, and preserve last-known state.
        let before_err_calls = shield.scan_calls.load(Ordering::Acquire);
        shield.fail_scans.store(true, Ordering::Release);
        assert!(wait_until(Duration::from_secs(2), || {
            shield.scan_calls.load(Ordering::Acquire) >= before_err_calls + 2
        }));
        assert!(quarantine.is_quarantined("nfs:share:finance"));
        assert!(!worker.is_finished());

        // 3. Recovery: once backend succeeds again, periodic sync applies updated quarantine state.
        let updated = vec![QuarantinedPrincipal {
            target: QuarantineTarget {
                principal_id: "nfs:default".into(),
                reason: "escalated".into(),
                worm_lock_id: None,
            },
            incident_id: "inc-nfs-2".into(),
            quarantined_at_ms: 2,
            quarantined_by: "controller".into(),
        }];
        shield.set_quarantine_list(&updated)?;
        shield.fail_scans.store(false, Ordering::Release);
        assert!(wait_until(Duration::from_secs(2), || {
            quarantine.is_quarantined("nfs:default")
                && !quarantine.is_quarantined("nfs:share:finance")
        }));

        worker.shutdown(Duration::from_secs(2))?;
        assert!(worker.is_finished());

        // 4. Long sync interval still exits immediately on cooperative shutdown.
        let mut long_worker = spawn_security_sync_worker(
            pool,
            quarantine,
            tracker,
            authz_epoch,
            Duration::from_secs(60),
        )?;
        let started = Instant::now();
        long_worker.shutdown(Duration::from_secs(2))?;
        assert!(started.elapsed() < Duration::from_secs(1));
        assert!(long_worker.is_finished());

        agent.shutdown()?;
        Ok(())
    }
}
