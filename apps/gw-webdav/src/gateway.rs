//! Live stateless `gamja-gw-webdav` runtime: `:8081` WebDAV HTTP + `:9090` probes.

use crate::{
    config::WebdavGatewayConfig, role_auth::WebdavRoleGateway, storage::RemoteFilesStorage,
};
use contracts::files::FilesPort;
use gateway_kit::{
    GatewayDrainSpec, bootstrap_gateway_async, drain_async_gateway, open_gateway_authority,
    remaining_drain, start_gateway_metrics,
};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use model::{DatasetId, Error, Result};
use std::{
    convert::Infallible,
    net::SocketAddr,
    sync::{Arc, atomic::AtomicBool},
    time::Duration,
};
use tokio::{
    net::TcpListener,
    sync::{Semaphore, watch},
    task::JoinHandle,
};
use transport::{BootstrapHandle, MetricsServerHandle};

const COMPONENT: &str = "gamja-gw-webdav";

/// Running stateless `gamja-gw-webdav` server handle.
pub struct WebdavGatewayNode {
    webdav_addr: SocketAddr,
    metrics_addr: Option<SocketAddr>,
    drain_timeout: Duration,
    ready: Arc<AtomicBool>,
    stop: watch::Sender<bool>,
    sync_task: Option<JoinHandle<()>>,
    http_task: Option<JoinHandle<Result<()>>>,
    authority: Option<Arc<auth::Authority>>,
    metrics: Option<MetricsServerHandle>,
    bootstrap: Option<BootstrapHandle>,
}

impl WebdavGatewayNode {
    /// Bootstrap via `GAMJA_CONTROLLER` or `GAMJA_AGENT`, wire `RemoteFilesStorage` (`FilesClient`
    /// and `CatalogClient`), `_gamja.webdav.locks` and `_gamja.auth.*` platform tables,
    /// and start `:8081` WebDAV HTTP + optional `:9090` probes.
    pub async fn start(config: WebdavGatewayConfig) -> Result<Self> {
        config.validate()?;
        let boot_cfg = config.build_bootstrap_config()?;
        let wait_timeout = Duration::from_secs(config.agent_wait_seconds);
        let bootstrap_handle = bootstrap_gateway_async(boot_cfg, wait_timeout).await?;

        let pool = bootstrap_handle.agent_pool().clone();
        let catalog = Arc::new(pool.pooled_catalog());
        let tables = pool.platform_tables();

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
            tables,
            webdav::Config {
                max_file_bytes: config.max_file_bytes,
                memory_reserve: None,
            },
        )?);

        let mut auth_cfg = config.build_auth_config()?;
        auth_cfg.ports.containers = Some(catalog);
        auth_cfg.ports.user_files = Some(remote_storage);
        auth_cfg.ports.webdav = Some(Arc::clone(&dav_gateway) as _);
        auth_cfg.authz.bootstrap_file = config.authz.bootstrap_file.clone();
        auth_cfg.authz.security_max_staleness_secs = config.authz.security_max_staleness_secs;
        let (authority, sync_tracker) = open_gateway_authority(
            &pool,
            config.authz.security_max_staleness_secs,
            |auth_tables| async move { auth::Authority::new(auth_tables, auth_cfg).await },
        )
        .await?;
        let role_gateway = Arc::new(WebdavRoleGateway::new(
            Arc::clone(&authority),
            dav_gateway,
            &config,
            Arc::clone(&sync_tracker),
        )?);
        let drain_timeout = Duration::from_secs(config.drain_timeout_seconds);
        let (stop, stopping) = watch::channel(false);
        let (webdav_addr, http_task) = serve_webdav_http(
            config.bind,
            &config,
            Arc::clone(&authority),
            role_gateway,
            drain_timeout,
            stopping.clone(),
        )
        .await?;

        let sync_pool = pool.clone();
        let sync_auth = Arc::clone(&authority);
        let sync_task = gateway_kit::runtime::spawn_periodic_blocking_task(
            COMPONENT,
            "security-sync",
            gateway_kit::DEFAULT_SECURITY_SYNC_INTERVAL,
            stopping,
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
        );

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
            http_task: Some(http_task),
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
        gateway_kit::security::sync_security_state(
            boot.agent_pool(),
            |records| auth.replace_quarantine_list(records),
            || Ok(()),
            || Ok(()),
        )
    }

    /// Graceful SIGTERM shutdown: fail `/readyz`, drain HTTP listener & `webdav::Gateway` + `Authority`.
    pub async fn shutdown(mut self) -> Result<()> {
        let auth = self.authority.take();
        drain_async_gateway(
            GatewayDrainSpec {
                drain_timeout: self.drain_timeout,
                ready: self.ready,
                metrics: self.metrics.take(),
                stop: self.stop,
                sync_task: self.sync_task.take(),
                listener_task: self.http_task.take(),
                listener_label: "WebDAV HTTP listener",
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

async fn serve_webdav_http(
    address: SocketAddr,
    config: &WebdavGatewayConfig,
    authority: Arc<auth::Authority>,
    role_gateway: Arc<WebdavRoleGateway>,
    shutdown_timeout: Duration,
    mut stopping: watch::Receiver<bool>,
) -> Result<(SocketAddr, JoinHandle<Result<()>>)> {
    if !address.ip().is_loopback()
        && (!config.public_origin.starts_with("https://")
            || (config.trusted_proxy_ips.is_empty() && config.trusted_proxy_cidrs.is_empty()))
    {
        return Err(Error::InvalidArgument(
            "nonloopback webdav listener requires HTTPS public_origin and trusted proxy networks"
                .into(),
        ));
    }
    let listener = TcpListener::bind(address).await.map_err(Error::backend)?;
    let bound = listener.local_addr().map_err(Error::backend)?;
    let slots = Arc::new(Semaphore::new(32));
    let task = tokio::spawn(async move {
        let mut tasks = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                _ = transport::wait_for_shutdown_signal(&mut stopping) => break,
                (stream, peer) = streaming::net::accept_resilient(&listener), if tasks.len() < 32 => {
                    let Ok(permit) = slots.clone().try_acquire_owned() else { continue };
                    let authority = Arc::clone(&authority);
                    let role_gateway = Arc::clone(&role_gateway);
                    let mut conn_stop = stopping.clone();
                    tasks.spawn(async move {
                        let _permit = permit;
                        let service = service_fn(move |request| {
                            let authority = Arc::clone(&authority);
                            let role_gateway = Arc::clone(&role_gateway);
                            async move {
                                let resp = if WebdavRoleGateway::is_role_first_dav_request(&request) {
                                    role_gateway.handle_role_dav(request, peer.ip()).await
                                } else {
                                    authority.handle_http_request(request, peer.ip()).await
                                };
                                Ok::<_, Infallible>(resp)
                            }
                        });
                        let builder = transport::hardened_http1_api_builder();
                        let connection = builder.serve_connection(TokioIo::new(stream), service);
                        tokio::pin!(connection);
                        tokio::select! {
                            _ = tokio::time::sleep(Duration::from_secs(600)) => {},
                            _ = connection.as_mut() => {},
                            _ = transport::wait_for_shutdown_signal(&mut conn_stop) => {
                                connection.as_mut().graceful_shutdown();
                                let _ = tokio::time::timeout(shutdown_timeout, connection.as_mut()).await;
                            },
                        }
                    });
                },
                Some(_) = tasks.join_next(), if !tasks.is_empty() => {},
            }
        }
        while tasks.join_next().await.is_some() {}
        Ok(())
    });
    Ok((bound, task))
}

#[cfg(test)]
#[allow(clippy::disallowed_types)]
mod tests {
    use super::*;
    use contracts::{
        security_shield::{QuarantineTarget, QuarantinedPrincipal},
        table::{
            AbortTransactReq, AttributeValue, BatchGetReq, BatchGetResp, BatchWriteReq,
            BatchWriteResp, CommitTransactReq, DeleteItemReq, DeleteItemResp,
            EnsurePlatformTablesReply, EnsurePlatformTablesRequest, GetItemReq, GetItemResp,
            KeyScalar, MAX_QUERY_LIMIT, PartitionDirectoryPort, PartitionDirectorySnapshot,
            PartitionRange, PlatformTableEnsurePort, PrepareTransactReq, PrepareTransactResp,
            PutItemReq, PutItemResp, QueryReq, QueryResp, ReturnValues, ScanReq, ScanResp, TableId,
            TableKey, TableMetricsSnapshot, TableName, TablePort, TableSchema, TransactWriteReq,
            TransactWriteResp, UpdateItemReq, UpdateItemResp,
            platform_specs::{auth_sessions_spec, shield_quarantine_spec},
        },
        test_support::MemTable,
    };
    use model::Error;
    use std::{
        collections::BTreeMap,
        sync::atomic::{AtomicBool, Ordering},
        time::Instant,
    };
    use transport::{
        AgentEndpoint, AgentPool, AgentPoolConfig, MultiplexServices, ServerConfig, TableServices,
        start_multiplex_tls,
    };

    type TestMtlsPems = (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>);

    fn test_mtls_pems() -> Result<TestMtlsPems> {
        let now = pki::now_secs();
        let (mat, ca) = pki::CaAuthority::generate("gw-webdav-sec-test", now)?;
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
        let (cc, ck) = issue(11, pki::PeerRole::GatewayWebdav, "gw-webdav-1")?;
        Ok((mat.cert_pem.into_bytes(), sc, sk, cc, ck))
    }

    #[derive(Default)]
    struct ToggleTables {
        inner: MemTable,
        fail_quarantine: AtomicBool,
    }

    impl ToggleTables {
        fn set_quarantine_list(&self, records: &[QuarantinedPrincipal]) -> Result<()> {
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
            for rec in records {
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

        fn set_revocation_epoch(&self, epoch: u64) -> Result<()> {
            let tid = self
                .inner
                .ensure_platform_tables(&EnsurePlatformTablesRequest {
                    tables: vec![auth_sessions_spec()],
                })?
                .tables[0]
                .table_id;
            let bytes = epoch.to_be_bytes().to_vec();
            let rev = model::ChunkId::from_bytes(&bytes).0.to_vec();
            self.inner.put_item(&PutItemReq {
                table_id: tid,
                item: BTreeMap::from([
                    ("pk".to_owned(), AttributeValue::S("meta".to_owned())),
                    (
                        "sk".to_owned(),
                        AttributeValue::S("revocation_epoch".to_owned()),
                    ),
                    (
                        "full_key".to_owned(),
                        AttributeValue::S(auth::AUTH_REVOCATION_EPOCH_KEY.to_owned()),
                    ),
                    ("val".to_owned(), AttributeValue::B(bytes)),
                    ("rev".to_owned(), AttributeValue::B(rev)),
                ]),
                condition: None,
                return_values: ReturnValues::None,
            })?;
            Ok(())
        }
    }

    impl TablePort for ToggleTables {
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
            if self.fail_quarantine.load(Ordering::Acquire) {
                return Err(Error::backend_message("transient state failure"));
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

    impl PartitionDirectoryPort for ToggleTables {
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

    impl PlatformTableEnsurePort for ToggleTables {
        fn ensure_platform_tables(
            &self,
            req: &EnsurePlatformTablesRequest,
        ) -> Result<EnsurePlatformTablesReply> {
            self.inner.ensure_platform_tables(req)
        }
    }

    #[tokio::test]
    async fn sync_security_state_updates_resiliently() -> Result<()> {
        let tables = Arc::new(ToggleTables::default());
        let mut table_svc = TableServices::new(Arc::clone(&tables) as Arc<dyn TablePort>);
        table_svc.directory = Some(Arc::clone(&tables) as Arc<dyn PartitionDirectoryPort>);
        table_svc.platform_ensure = Some(Arc::clone(&tables) as Arc<dyn PlatformTableEnsurePort>);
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
        let mut auth_cfg = auth::Config::new("http://127.0.0.1:8081")?;
        auth_cfg.network.allow_insecure_loopback = true;
        let authority = auth::Authority::new(pool.platform_tables(), auth_cfg).await?;

        assert!(!authority.is_quarantined("alice"));
        assert_eq!(authority.local_revocation_epoch(), 0);

        // 1. Publish both quarantine list and revocation epoch -> single sync updates both.
        let records = vec![QuarantinedPrincipal {
            target: QuarantineTarget {
                principal_id: "alice".into(),
                reason: "ransomware".into(),
                worm_lock_id: None,
            },
            incident_id: "inc-dav-unit-1".into(),
            quarantined_at_ms: 10,
            quarantined_by: "controller".into(),
        }];
        tables.set_quarantine_list(&records)?;
        tables.set_revocation_epoch(3)?;

        let sync_pool = pool.clone();
        let sync_auth = Arc::clone(&authority);
        tokio::task::spawn_blocking(move || {
            gateway_kit::security::sync_security_state(
                &sync_pool,
                |records| sync_auth.replace_quarantine_list(records),
                || sync_auth.sync_revocation_epoch().map(|_| ()),
                || Ok(()),
            )
        })
        .await
        .expect("join")?;
        assert!(authority.is_quarantined("alice"));
        assert_eq!(authority.local_revocation_epoch(), 3);

        // 2. When quarantine sync fails transiently, last-known quarantine is preserved AND
        //    revocation epoch sync STILL runs instead of being short-circuited.
        tables.fail_quarantine.store(true, Ordering::Release);
        tables.set_revocation_epoch(5)?;

        let sync_pool2 = pool.clone();
        let sync_auth2 = Arc::clone(&authority);
        let err = tokio::task::spawn_blocking(move || {
            gateway_kit::security::sync_security_state(
                &sync_pool2,
                |records| sync_auth2.replace_quarantine_list(records),
                || sync_auth2.sync_revocation_epoch().map(|_| ()),
                || Ok(()),
            )
        })
        .await
        .expect("join");
        assert!(err.is_err());
        assert!(authority.is_quarantined("alice"));
        assert_eq!(authority.local_revocation_epoch(), 5);

        // 3. Periodic background task recovers once shield store is healthy again.
        tables.set_quarantine_list(&[])?;
        tables.fail_quarantine.store(false, Ordering::Release);
        tables.set_revocation_epoch(7)?;

        let (stop_tx, stop_rx) = watch::channel(false);
        let bg_pool = pool.clone();
        let bg_auth = Arc::clone(&authority);
        let task = gateway_kit::runtime::spawn_periodic_blocking_task(
            COMPONENT,
            "security-sync",
            Duration::from_millis(20),
            stop_rx,
            move || {
                gateway_kit::security::sync_security_state(
                    &bg_pool,
                    |records| bg_auth.replace_quarantine_list(records),
                    || bg_auth.sync_revocation_epoch().map(|_| ()),
                    || Ok(()),
                )
            },
        );

        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline
            && (authority.is_quarantined("alice") || authority.local_revocation_epoch() < 7)
        {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(!authority.is_quarantined("alice"));
        assert_eq!(authority.local_revocation_epoch(), 7);

        let _ = stop_tx.send(true);
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("periodic task stops promptly")
            .expect("join");

        authority.quiesce(Duration::from_secs(2)).await?;
        agent.shutdown()?;
        Ok(())
    }
}
