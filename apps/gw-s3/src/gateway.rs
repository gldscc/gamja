//! Live stateless `gamja-gw-s3` runtime: remote `AgentPool` wiring, `:9000` S3 HTTP, `:9090` probes.

use crate::{
    config::S3GatewayConfig,
    outbox::{
        AUTO_RAG_STATE_NS, DEFAULT_OUTBOX_CAPACITY, OutboxObjectService, OutboxSink,
        S3OutboxEmitter, S3OutboxStatsSnapshot, StateStoreOutboxSink,
    },
    shield::{GatewayShieldDetector, RecentWriterTracker},
    shield_auth::{GatewayCredentialProvider, sync_quarantine_from_agent},
};
use contracts::{ObjectService, events::CloudEvent, security_shield::QuarantinedPrincipal};
use model::{DatasetId, Error, Result};
use std::{
    collections::BTreeMap,
    net::SocketAddr,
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

/// Running stateless `gamja-gw-s3` server handle.
pub struct S3GatewayNode {
    s3_addr: SocketAddr,
    metrics_addr: Option<SocketAddr>,
    drain_timeout: Duration,
    ready: Arc<AtomicBool>,
    stop: watch::Sender<bool>,
    exited: Option<oneshot::Receiver<()>>,
    task: Option<JoinHandle<Result<()>>>,
    sync_task: Option<JoinHandle<()>>,
    gateway: Option<s3::Gateway>,
    authority: Option<Arc<auth::Authority>>,
    quarantine: Arc<auth::QuarantineSet>,
    shield: Arc<GatewayShieldDetector>,
    outbox: Arc<S3OutboxEmitter>,
    metrics: Option<MetricsServerHandle>,
    bootstrap: Option<BootstrapHandle>,
}

impl S3GatewayNode {
    /// Bootstrap via `GAMJA_CONTROLLER` or `GAMJA_AGENT`, wire remote `ObjectClient`/`StateClient`/
    /// `CatalogClient` + `auth::Authority`, and start `:9000` S3 HTTP + optional `:9090` probes.
    pub async fn start(config: S3GatewayConfig) -> Result<Self> {
        config.validate()?;
        std::fs::create_dir_all(&config.work_directory)?;

        let boot_cfg = config.build_bootstrap_config()?;
        let wait_timeout = Duration::from_secs(config.agent_wait_seconds);
        let bootstrap_handle = bootstrap_gateway_async(boot_cfg, wait_timeout).await?;

        let pool = bootstrap_handle.agent_pool().clone();
        let raw_objects: Arc<dyn ObjectService> =
            Arc::new(pool.pooled_objects(None, Some("user"))?);
        let s3_parts: Arc<dyn ObjectService> =
            Arc::new(pool.pooled_objects(None, Some("tenant:s3-parts"))?);
        let s3_state = Arc::new(pool.pooled_state("s3-state")?);
        let outbox_state: Arc<dyn contracts::StateStore> =
            Arc::new(pool.pooled_state(AUTO_RAG_STATE_NS)?);
        let catalog = Arc::new(pool.pooled_catalog());

        let initial_buckets: BTreeMap<String, DatasetId> = config
            .buckets
            .iter()
            .map(|(k, &v)| (k.clone(), DatasetId(v)))
            .collect();
        let outbox_sink: Arc<dyn OutboxSink> = Arc::new(StateStoreOutboxSink::new(outbox_state));
        let outbox = S3OutboxEmitter::start(
            DEFAULT_OUTBOX_CAPACITY,
            &initial_buckets,
            Some(catalog.clone()),
            outbox_sink,
        );
        let shield = Arc::new(GatewayShieldDetector::with_defaults());
        let quarantine = Arc::new(auth::QuarantineSet::new());
        let writers = Arc::new(RecentWriterTracker::default());
        let outbox_objects: Arc<dyn ObjectService> = Arc::new(
            OutboxObjectService::new(raw_objects, Arc::clone(&outbox))
                .with_shield(Arc::clone(&shield), Arc::clone(&writers)),
        );
        let objects: Arc<dyn ObjectService> = Arc::new(node::LocalObjects::new(Arc::new(
            node::Owner::new(outbox_objects),
        )));

        let authority = if config.use_identity_authority && config.static_credentials.is_empty() {
            let identity_state = Arc::new(pool.pooled_state("identity")?);
            let auth_cfg = config.auth.to_auth_config()?;
            Some(auth::Authority::new(identity_state, auth_cfg).await?)
        } else {
            None
        };

        let mut s3_cfg = s3::Config::new(config.work_directory.clone());
        s3_cfg.buckets = config
            .buckets
            .iter()
            .map(|(k, &v)| (k.clone(), DatasetId(v)))
            .collect();
        if !config.static_credentials.is_empty() {
            let cat = catalog.clone();
            let listed = tokio::task::spawn_blocking(move || {
                contracts::containers::Directory::containers(
                    cat.as_ref(),
                    contracts::containers::Kind::Bucket,
                )
            })
            .await
            .map_err(|_| Error::ResourceExhausted("catalog list worker failed".into()))??;
            for entry in listed {
                s3_cfg
                    .buckets
                    .entry(entry.name)
                    .or_insert(DatasetId(entry.dataset));
            }
            outbox.seed_buckets(&s3_cfg.buckets);
        }
        s3_cfg.bucket_directory = Some(catalog.clone());
        s3_cfg.persistent_state = Some(s3::PersistentState {
            records: s3_state,
            parts: s3_parts,
        });
        s3_cfg.credentials = config
            .static_credentials
            .iter()
            .map(|c| s3::Credential {
                access_key: c.access_key.clone(),
                secret_key: c.secret_key.clone(),
                buckets: c.buckets.clone(),
                read: c.read,
                write: c.write,
            })
            .collect();
        s3_cfg.credential_provider = Some(Arc::new(GatewayCredentialProvider {
            authority: authority.clone(),
            static_credentials: s3_cfg.credentials.clone(),
            quarantine: Arc::clone(&quarantine),
            writers: Arc::clone(&writers),
            shield: Arc::clone(&shield),
        }));
        s3_cfg.max_connections = config.max_connections;
        s3_cfg.max_active_requests = config.max_active_requests;
        s3_cfg.storage_workers = config.storage_workers;
        s3_cfg.read_workers = config.read_workers;
        s3_cfg.stream_buffer_bytes = config.stream_buffer_bytes;
        s3_cfg.stream_buffer_count = config.stream_buffer_count;
        s3_cfg.max_object_bytes = config.max_object_bytes;
        s3_cfg.max_spool_bytes = config.max_spool_bytes;
        s3_cfg.max_multipart_uploads = config.max_multipart_uploads;
        s3_cfg.request_timeout = Duration::from_secs(config.request_timeout_seconds);
        s3_cfg.multipart_ttl = Duration::from_secs(config.multipart_ttl_seconds);

        let proxy_objects = Arc::clone(&objects);
        let static_creds_clone = s3_cfg.credentials.clone();
        let buckets_clone = s3_cfg.buckets.clone();
        let gateway = s3::Gateway::new(objects, s3_cfg)?;
        let inner_listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
        let inner_s3_addr = inner_listener.local_addr()?;
        let listener = TcpListener::bind(config.bind).await?;
        let s3_addr = listener.local_addr()?;

        let (stop, mut stopping) = watch::channel(false);
        let proxy_stopping = stopping.clone();
        let (exited_tx, exited) = oneshot::channel();
        let gw_clone = gateway.clone();
        let inner_task = tokio::spawn(async move {
            gw_clone
                .serve(inner_listener, async move {
                    if !*stopping.borrow() {
                        let _ = stopping.changed().await;
                    }
                })
                .await
        });
        let proxy_state = Arc::new(crate::branch::BranchProxyState {
            objects: proxy_objects,
            catalog,
            buckets: buckets_clone,
            static_credentials: static_creds_clone,
            authority: authority.clone(),
            quarantine: Arc::clone(&quarantine),
            writers,
            shield: Arc::clone(&shield),
            inner_s3_addr,
        });
        let mut sync_stopping = stop.subscribe();
        let sync_pool = pool.clone();
        let sync_quarantine = Arc::clone(&quarantine);
        let sync_auth = authority.clone();
        let sync_task = tokio::spawn(async move {
            loop {
                let p = sync_pool.clone();
                let q = Arc::clone(&sync_quarantine);
                let a = sync_auth.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    let _ = sync_quarantine_from_agent(&p, &q, a.as_deref());
                })
                .await;
                tokio::select! {
                    _ = sync_stopping.changed() => {
                        if *sync_stopping.borrow() {
                            break;
                        }
                    }
                    _ = tokio::time::sleep(Duration::from_secs(2)) => {}
                }
            }
        });
        let task = tokio::spawn(async move {
            let res =
                crate::branch::serve_branch_proxy(listener, proxy_state, proxy_stopping).await;
            let _ = inner_task.await;
            let _ = exited_tx.send(());
            res
        });

        let ready = Arc::new(AtomicBool::new(true));
        let (metrics, metrics_addr) =
            start_gateway_metrics(config.metrics_bind, ready.clone(), pool)?;

        Ok(Self {
            s3_addr,
            metrics_addr,
            drain_timeout: Duration::from_secs(config.drain_timeout_seconds),
            ready,
            stop,
            exited: Some(exited),
            task: Some(task),
            sync_task: Some(sync_task),
            gateway: Some(gateway),
            authority,
            quarantine,
            shield,
            outbox,
            metrics,
            bootstrap: Some(bootstrap_handle),
        })
    }

    pub fn s3_addr(&self) -> SocketAddr {
        self.s3_addr
    }

    pub fn metrics_addr(&self) -> Option<SocketAddr> {
        self.metrics_addr
    }

    pub fn outbox(&self) -> &Arc<S3OutboxEmitter> {
        &self.outbox
    }

    pub fn outbox_stats(&self) -> S3OutboxStatsSnapshot {
        self.outbox.stats()
    }

    pub fn subscribe_outbox(&self) -> tokio::sync::broadcast::Receiver<CloudEvent> {
        self.outbox.subscribe()
    }

    pub fn shield(&self) -> &Arc<GatewayShieldDetector> {
        &self.shield
    }

    pub fn quarantine_set(&self) -> &Arc<auth::QuarantineSet> {
        &self.quarantine
    }

    pub fn authority(&self) -> Option<&Arc<auth::Authority>> {
        self.authority.as_ref()
    }

    pub fn quarantine_principal(&self, record: QuarantinedPrincipal) -> Result<()> {
        self.quarantine.quarantine(record.clone())?;
        if let Some(auth) = &self.authority {
            auth.quarantine_principal(record)?;
        }
        Ok(())
    }

    pub fn unquarantine_principal(&self, principal_id: &str) -> Option<QuarantinedPrincipal> {
        let local = self.quarantine.unquarantine(principal_id);
        let auth = self
            .authority
            .as_ref()
            .and_then(|a| a.unquarantine_principal(principal_id));
        local.or(auth)
    }

    pub fn replace_quarantine_list(&self, records: Vec<QuarantinedPrincipal>) -> Result<()> {
        self.quarantine.replace_list(records.clone())?;
        if let Some(auth) = &self.authority {
            auth.replace_quarantine_list(records)?;
        }
        Ok(())
    }

    pub fn is_quarantined(&self, principal_id: &str) -> bool {
        self.quarantine.is_quarantined(principal_id)
            || self
                .authority
                .as_ref()
                .is_some_and(|a| a.is_quarantined(principal_id))
    }

    pub fn sync_quarantine_now(&self) -> Result<()> {
        let Some(boot) = &self.bootstrap else {
            return Ok(());
        };
        sync_quarantine_from_agent(
            boot.agent_pool(),
            &self.quarantine,
            self.authority.as_deref(),
        )
    }

    pub(crate) fn exit_future(
        &mut self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send>> {
        let rx = self.exited.take();
        Box::pin(async move {
            match rx {
                Some(rx) => {
                    let _ = rx.await;
                }
                None => std::future::pending::<()>().await,
            }
            Err(Error::ResourceExhausted(
                "S3 listener stopped unexpectedly".into(),
            ))
        })
    }

    pub async fn wait_exit(&mut self) -> Result<()> {
        self.exit_future().await
    }

    /// Graceful SIGTERM shutdown: fail `/readyz`, stop listener, quiesce S3 & Authority, stop probes.
    pub async fn shutdown(mut self) -> Result<()> {
        let deadline = Instant::now() + self.drain_timeout;
        let mut failure = None;

        self.ready.store(false, Ordering::Release);
        if let Some(metrics) = &self.metrics {
            metrics.set_ready(false);
        }
        let _ = self.stop.send(true);
        if let Some(mut sync_task) = self.sync_task.take() {
            let _ = tokio::time::timeout(remaining_drain(deadline), &mut sync_task).await;
        }

        if let Some(mut task) = self.task.take() {
            match tokio::time::timeout(remaining_drain(deadline), &mut task).await {
                Ok(Ok(res)) => capture_error(&mut failure, res),
                Ok(Err(_)) => capture_error(
                    &mut failure,
                    Err(Error::ResourceExhausted("S3 listener task panicked".into())),
                ),
                Err(_) => {
                    task.abort();
                    let _ = task.await;
                    capture_error(
                        &mut failure,
                        Err(Error::ResourceExhausted(
                            "S3 listener exceeded drain deadline".into(),
                        )),
                    );
                }
            }
        }
        if let Some(gw) = self.gateway.take() {
            capture_error(&mut failure, gw.quiesce(remaining_drain(deadline)).await);
            drop(gw);
        }
        if let Some(auth) = self.authority.take() {
            capture_error(&mut failure, auth.quiesce(remaining_drain(deadline)).await);
            drop(auth);
        }
        self.outbox.shutdown(remaining_drain(deadline)).await;
        shutdown_bootstrap_and_metrics_async(
            self.bootstrap.take(),
            self.metrics.take(),
            &mut failure,
        )
        .await;
        failure.map_or(Ok(()), Err)
    }
}
