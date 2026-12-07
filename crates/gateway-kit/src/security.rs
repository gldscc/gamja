//! DIP-clean stateless gateway security synchronization SSOT.
//!
//! Keeps `gateway-kit` decoupled from `auth` while providing one canonical authority for:
//! - loading and applying principal quarantine lists from [`transport::AgentPool`];
//! - running quarantine sync alongside an injected revocation-epoch sync hook so transient
//!   quarantine load failures never short-circuit revocation-epoch invalidation.

use contracts::{
    security_shield::QuarantinedPrincipal,
    table::{
        AttributeValue, MAX_QUERY_LIMIT, PlatformTableClient, ScanReq,
        platform_specs::shield_quarantine_spec,
    },
};
use model::{Error, Result, time::now_secs};
use std::{
    collections::BTreeMap,
    future::Future,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use transport::AgentPool;

#[cfg(feature = "sigv4")]
pub use auth::http::front_door::{FrontDoorTransport, TrustedProxy};

/// Default interval between stateless gateway security sync ticks (`1s`).
pub const DEFAULT_SECURITY_SYNC_INTERVAL: Duration = Duration::from_secs(1);

/// Default maximum allowable gap between security state syncs (`120s`).
pub const DEFAULT_SECURITY_MAX_STALENESS_MS: u64 = 120_000;

/// Per-component result status returned from a unified security sync pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecuritySyncStatus {
    pub quarantine_ok: bool,
    pub revocation_ok: bool,
    pub authz_epoch_ok: bool,
}

impl SecuritySyncStatus {
    /// True only when quarantine, revocation epoch, and authz epoch all synchronized cleanly.
    pub const fn all_ok(self) -> bool {
        self.quarantine_ok && self.revocation_ok && self.authz_epoch_ok
    }
}

/// Lock-free tracker monitoring gateway security sync freshness (default `120s` threshold).
#[derive(Debug)]
pub struct SecuritySyncTracker {
    last_sync_at_ms: AtomicU64,
    max_staleness_ms: u64,
}

impl SecuritySyncTracker {
    pub fn new(now_ms: u64, max_staleness_ms: u64) -> Self {
        Self {
            last_sync_at_ms: AtomicU64::new(now_ms),
            max_staleness_ms,
        }
    }

    pub fn with_default_staleness(now_ms: u64) -> Self {
        Self::new(now_ms, DEFAULT_SECURITY_MAX_STALENESS_MS)
    }

    pub fn last_sync_at_ms(&self) -> u64 {
        self.last_sync_at_ms.load(Ordering::Acquire)
    }

    pub const fn max_staleness_ms(&self) -> u64 {
        self.max_staleness_ms
    }

    pub fn record_success(&self, now_ms: u64) {
        self.last_sync_at_ms.fetch_max(now_ms, Ordering::AcqRel);
    }

    /// True if `now_ms - last_sync_at_ms > max_staleness_ms`.
    pub fn is_stale(&self, now_ms: u64, max_staleness_ms: u64) -> bool {
        now_ms.saturating_sub(self.last_sync_at_ms()) > max_staleness_ms
    }

    /// True if stale against this tracker's configured `max_staleness_ms`.
    pub fn is_stale_configured(&self, now_ms: u64) -> bool {
        self.is_stale(now_ms, self.max_staleness_ms)
    }
}

impl Default for SecuritySyncTracker {
    fn default() -> Self {
        Self::with_default_staleness(model::time::now_ms())
    }
}

/// Open the canonical [`PlatformTableClient`] handle for `auth::Authority`
/// alongside a [`SecuritySyncTracker`] configured with `security_max_staleness_secs` (`#273`).
pub async fn open_gateway_authority<T, Fut>(
    pool: &AgentPool,
    security_max_staleness_secs: u64,
    init: impl FnOnce(PlatformTableClient) -> Fut,
) -> Result<(T, Arc<SecuritySyncTracker>)>
where
    Fut: Future<Output = Result<T>>,
{
    let authority = init(pool.platform_tables()).await?;
    let sync_tracker = Arc::new(SecuritySyncTracker::new(
        model::time::now_ms(),
        security_max_staleness_secs.saturating_mul(1_000),
    ));
    Ok((authority, sync_tracker))
}

fn sync_quarantine_records(
    pool: &AgentPool,
    apply_quarantine: impl FnOnce(Vec<QuarantinedPrincipal>) -> Result<()>,
) -> Result<()> {
    let tables = pool.platform_tables();
    let spec = shield_quarantine_spec();
    let Some(table_id) = tables.resolve_readonly(&spec.name)? else {
        return Ok(());
    };
    let mut records = Vec::new();
    let mut cursor = None;
    let now = now_secs();
    loop {
        let page = tables.tables().scan(&ScanReq {
            table_id,
            index_name: None,
            filter: None,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: false,
            limit: MAX_QUERY_LIMIT,
            segment: 0,
            total_segments: 1,
            exclusive_start_key: cursor,
        })?;
        for item in &page.items {
            if let Some(AttributeValue::N(ttl)) = item.get("ttl_secs")
                && ttl.parse::<u64>().is_ok_and(|exp| exp <= now)
            {
                continue;
            }
            if let Some(AttributeValue::B(raw)) = item.get("record") {
                let rec: QuarantinedPrincipal = serde_json::from_slice(raw)
                    .map_err(|_| Error::Corruption("invalid shield quarantine row JSON".into()))?;
                records.push(rec);
            }
        }
        if page.last_evaluated_key.is_none() {
            break;
        }
        cursor = page.last_evaluated_key;
    }
    apply_quarantine(records)?;
    Ok(())
}

/// Resiliently synchronize quarantine state, revocation epoch, and authz policy epoch in one pass.
///
/// All three hooks execute unconditionally so a transient failure in one never masks or starves
/// invalidation in the others. Returns the first error encountered, if any.
pub fn sync_security_state(
    pool: &AgentPool,
    apply_quarantine: impl FnOnce(Vec<QuarantinedPrincipal>) -> Result<()>,
    sync_revocation: impl FnOnce() -> Result<()>,
    sync_authz_epoch: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let quarantine_res = sync_quarantine_records(pool, apply_quarantine);
    let revocation_res = sync_revocation();
    let authz_res = sync_authz_epoch();
    quarantine_res.and(revocation_res).and(authz_res)
}

/// Run [`sync_security_state`] and update `tracker` only when all three hooks succeed.
pub fn sync_security_state_tracked(
    tracker: &SecuritySyncTracker,
    pool: &AgentPool,
    apply_quarantine: impl FnOnce(Vec<QuarantinedPrincipal>) -> Result<()>,
    sync_revocation: impl FnOnce() -> Result<()>,
    sync_authz_epoch: impl FnOnce() -> Result<()>,
) -> (SecuritySyncStatus, Result<()>) {
    let quarantine_res = sync_quarantine_records(pool, apply_quarantine);
    let revocation_res = sync_revocation();
    let authz_res = sync_authz_epoch();
    let now_ms = model::time::now_ms();
    let status = SecuritySyncStatus {
        quarantine_ok: quarantine_res.is_ok(),
        revocation_ok: revocation_res.is_ok(),
        authz_epoch_ok: authz_res.is_ok(),
    };
    if status.all_ok() {
        tracker.record_success(now_ms);
    }
    (status, quarantine_res.and(revocation_res).and(authz_res))
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::{
        QuarantineSet,
        table::{
            AbortTransactReq, AttributeValue, BatchGetReq, BatchGetResp, BatchWriteReq,
            BatchWriteResp, CommitTransactReq, DeleteItemReq, DeleteItemResp,
            EnsurePlatformTablesReply, EnsurePlatformTablesRequest, GetItemReq, GetItemResp,
            PartitionDirectoryPort, PartitionDirectorySnapshot, PartitionRange,
            PlatformTableEnsurePort, PrepareTransactReq, PrepareTransactResp, PutItemReq,
            PutItemResp, QueryReq, QueryResp, ScanReq, ScanResp, TableId, TableMetricsSnapshot,
            TableName, TablePort, TableSchema, TransactWriteReq, TransactWriteResp, UpdateItemReq,
            UpdateItemResp, platform_specs::shield_quarantine_spec,
        },
        test_support::MemTable,
    };
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };
    use transport::{
        AgentEndpoint, AgentPoolConfig, MultiplexServices, ServerConfig, TableServices,
        start_multiplex_tls,
    };

    struct TestMtls {
        ca: Vec<u8>,
        srv_cert: Vec<u8>,
        srv_key: Vec<u8>,
        cli_cert: Vec<u8>,
        cli_key: Vec<u8>,
    }

    fn test_mtls() -> Result<TestMtls> {
        let now = pki::now_secs();
        let (mat, ca) = pki::CaAuthority::generate("gateway-kit-sec-test", now)?;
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
        let (srv_cert, srv_key) = issue(10, pki::PeerRole::Agent, "agent-1")?;
        let (cli_cert, cli_key) = issue(11, pki::PeerRole::GatewayS3, "gw-s3-1")?;
        Ok(TestMtls {
            ca: mat.cert_pem.into_bytes(),
            srv_cert,
            srv_key,
            cli_cert,
            cli_key,
        })
    }

    #[derive(Default)]
    struct ToggleShieldTable {
        inner: MemTable,
        fail_scans: AtomicBool,
    }

    impl ToggleShieldTable {
        fn set_quarantine_list(&self, list: Vec<QuarantinedPrincipal>) -> Result<()> {
            let spec = shield_quarantine_spec();
            let tid = self
                .inner
                .ensure_platform_tables(&EnsurePlatformTablesRequest { tables: vec![spec] })?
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
                        key: contracts::table::TableKey {
                            pk: contracts::table::KeyScalar::String(pid.clone()),
                            sk: None,
                        },
                        condition: None,
                        return_values: contracts::table::ReturnValues::None,
                    })?;
                }
            }
            for rec in list {
                let raw = serde_json::to_vec(&rec).map_err(Error::backend)?;
                self.inner.put_item(&PutItemReq {
                    table_id: tid,
                    item: BTreeMap::from([
                        (
                            "principal_id".to_owned(),
                            AttributeValue::S(rec.target.principal_id),
                        ),
                        ("record".to_owned(), AttributeValue::B(raw)),
                    ]),
                    condition: None,
                    return_values: contracts::table::ReturnValues::None,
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
            if self.fail_scans.load(Ordering::Acquire) {
                return Err(Error::backend_message("transient shield table failure"));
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

    fn mount_shield_table(shield_table: Arc<ToggleShieldTable>) -> TableServices {
        let mut svc = TableServices::new(Arc::clone(&shield_table) as Arc<dyn TablePort>);
        svc.directory = Some(Arc::clone(&shield_table) as Arc<dyn PartitionDirectoryPort>);
        svc.platform_ensure = Some(shield_table as Arc<dyn PlatformTableEnsurePort>);
        svc
    }

    #[test]
    fn sync_security_state_updates_and_preserves_state_resiliently() -> Result<()> {
        let shield_table = Arc::new(ToggleShieldTable::default());
        let mtls = test_mtls()?;
        let agent = start_multiplex_tls(
            ServerConfig::mtls(std::net::SocketAddr::from((
                std::net::Ipv4Addr::LOCALHOST,
                0,
            ))),
            MultiplexServices::default().with_table(mount_shield_table(Arc::clone(&shield_table))),
            &mtls.srv_cert,
            &mtls.srv_key,
            &mtls.ca,
        )?;
        let pool = AgentPool::direct(
            AgentEndpoint::direct(agent.address()),
            AgentPoolConfig::mtls(&mtls.ca, &mtls.cli_cert, &mtls.cli_key)?,
        )?;
        let quarantine = QuarantineSet::new();

        // 1. Absent quarantine table is a clean no-op.
        sync_security_state(
            &pool,
            |records| quarantine.replace_list(records),
            || Ok(()),
            || Ok(()),
        )?;
        assert!(!quarantine.is_quarantined("alice"));

        // 2. Populated quarantine row updates target via sync_security_state and revocation hook runs.
        let payload = br#"[{"principal_id":"alice","reason":"ransomware","worm_lock_id":null,"incident_id":"inc-gk-1","quarantined_at_ms":10,"quarantined_by":"controller"}]"#;
        shield_table.set_quarantine_list(serde_json::from_slice(payload).unwrap())?;

        let revocations = AtomicUsize::new(0);
        sync_security_state(
            &pool,
            |records| quarantine.replace_list(records),
            || {
                revocations.fetch_add(1, Ordering::AcqRel);
                Ok(())
            },
            || Ok(()),
        )?;
        assert!(quarantine.is_quarantined("alice"));
        assert_eq!(revocations.load(Ordering::Acquire), 1);

        // 3. Transient quarantine failure preserves last-known quarantine AND still runs revocation.
        shield_table.fail_scans.store(true, Ordering::Release);
        let err = sync_security_state(
            &pool,
            |records| quarantine.replace_list(records),
            || {
                revocations.fetch_add(1, Ordering::AcqRel);
                Ok(())
            },
            || Ok(()),
        );
        assert!(err.is_err());
        assert!(quarantine.is_quarantined("alice"));
        assert_eq!(revocations.load(Ordering::Acquire), 2);

        // 4. Revocation failure still lets quarantine update succeed and returns Err.
        shield_table.set_quarantine_list(Vec::new())?;
        shield_table.fail_scans.store(false, Ordering::Release);
        let rev_err = sync_security_state(
            &pool,
            |records| quarantine.replace_list(records),
            || Err(Error::backend_message("transient identity state failure")),
            || Ok(()),
        );
        assert!(rev_err.is_err());
        assert!(!quarantine.is_quarantined("alice"));

        agent.shutdown()?;
        Ok(())
    }

    #[test]
    fn sync_security_state_runs_all_three_hooks_unconditionally_and_tracks_120s_staleness()
    -> Result<()> {
        let tracker = SecuritySyncTracker::with_default_staleness(10_000);
        assert_eq!(
            tracker.max_staleness_ms(),
            DEFAULT_SECURITY_MAX_STALENESS_MS
        );
        assert!(!tracker.is_stale(130_000, DEFAULT_SECURITY_MAX_STALENESS_MS));
        assert!(tracker.is_stale(130_001, DEFAULT_SECURITY_MAX_STALENESS_MS));

        let shield_table = Arc::new(ToggleShieldTable::default());
        let mtls = test_mtls()?;
        let agent = start_multiplex_tls(
            ServerConfig::mtls(std::net::SocketAddr::from((
                std::net::Ipv4Addr::LOCALHOST,
                0,
            ))),
            MultiplexServices::default().with_table(mount_shield_table(Arc::clone(&shield_table))),
            &mtls.srv_cert,
            &mtls.srv_key,
            &mtls.ca,
        )?;
        let pool = AgentPool::direct(
            AgentEndpoint::direct(agent.address()),
            AgentPoolConfig::mtls(&mtls.ca, &mtls.cli_cert, &mtls.cli_key)?,
        )?;
        let payload = br#"[{"principal_id":"bob","reason":"anomaly","worm_lock_id":null,"incident_id":"inc-gk-2","quarantined_at_ms":1,"quarantined_by":"controller"}]"#;
        shield_table.set_quarantine_list(serde_json::from_slice(payload).unwrap())?;
        let quarantine = QuarantineSet::new();
        let revocations = AtomicUsize::new(0);
        let authz_syncs = AtomicUsize::new(0);

        // Fail quarantine load: revocation and authz_epoch still execute unconditionally.
        shield_table.fail_scans.store(true, Ordering::Release);
        let (status, err) = sync_security_state_tracked(
            &tracker,
            &pool,
            |records| quarantine.replace_list(records),
            || {
                revocations.fetch_add(1, Ordering::AcqRel);
                Ok(())
            },
            || {
                authz_syncs.fetch_add(1, Ordering::AcqRel);
                Ok(())
            },
        );
        assert!(err.is_err());
        assert!(!status.quarantine_ok);
        assert!(status.revocation_ok);
        assert!(status.authz_epoch_ok);
        assert!(!status.all_ok());
        assert_eq!(revocations.load(Ordering::Acquire), 1);
        assert_eq!(authz_syncs.load(Ordering::Acquire), 1);
        assert_eq!(tracker.last_sync_at_ms(), 10_000);

        // Fail authz_epoch: quarantine still updates cleanly.
        shield_table.fail_scans.store(false, Ordering::Release);
        let err = sync_security_state(
            &pool,
            |records| quarantine.replace_list(records),
            || {
                revocations.fetch_add(1, Ordering::AcqRel);
                Ok(())
            },
            || {
                authz_syncs.fetch_add(1, Ordering::AcqRel);
                Err(Error::backend_message("transient authz epoch failure"))
            },
        );
        assert!(err.is_err());
        assert!(quarantine.is_quarantined("bob"));
        assert_eq!(revocations.load(Ordering::Acquire), 2);
        assert_eq!(authz_syncs.load(Ordering::Acquire), 2);

        // All succeed -> tracker updates timestamp.
        let (status, ok) = sync_security_state_tracked(
            &tracker,
            &pool,
            |records| quarantine.replace_list(records),
            || {
                revocations.fetch_add(1, Ordering::AcqRel);
                Ok(())
            },
            || {
                authz_syncs.fetch_add(1, Ordering::AcqRel);
                Ok(())
            },
        );
        ok?;
        assert!(status.all_ok());
        assert!(tracker.last_sync_at_ms() >= 10_000);

        agent.shutdown()?;
        Ok(())
    }
}
