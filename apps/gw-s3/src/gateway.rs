//! Live stateless `gamja-gw-s3` runtime: remote `AgentPool` wiring, `:9000` S3 HTTP, `:9090` probes.

use crate::{
    config::S3GatewayConfig,
    outbox::{
        AUTO_RAG_STATE_NS, DEFAULT_OUTBOX_CAPACITY, OutboxObjectService, OutboxSink,
        S3OutboxEmitter, S3OutboxStatsSnapshot, StateStoreOutboxSink,
    },
    shield::{GatewayShieldDetector, RecentWriterTracker},
    shield_auth::GatewayCredentialProvider,
};
use contracts::{ObjectService, events::CloudEvent, security_shield::QuarantinedPrincipal};
use gateway_kit::{
    bootstrap_gateway_async, capture_error, remaining_drain, shutdown_runtime_async,
    start_gateway_metrics,
};
use model::{DatasetId, Error, Result};
use std::{
    collections::BTreeMap,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    net::TcpListener,
    sync::{oneshot, watch},
    task::JoinHandle,
};
use transport::{BootstrapHandle, MetricsServerHandle};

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
    quarantine: Arc<contracts::QuarantineSet>,
    shield: Arc<GatewayShieldDetector>,
    outbox: Arc<S3OutboxEmitter>,
    metrics: Option<MetricsServerHandle>,
    bootstrap: Option<BootstrapHandle>,
}

struct S3ObjectPipeline {
    objects: Arc<dyn ObjectService>,
    s3_parts: Arc<dyn ObjectService>,
    s3_state: Arc<dyn contracts::StateStore>,
    catalog: Arc<dyn contracts::containers::Directory>,
    outbox: Arc<S3OutboxEmitter>,
    shield: Arc<GatewayShieldDetector>,
    quarantine: Arc<contracts::QuarantineSet>,
    writers: Arc<RecentWriterTracker>,
}

fn build_object_pipeline(
    pool: &transport::AgentPool,
    config: &S3GatewayConfig,
) -> Result<S3ObjectPipeline> {
    let raw_objects: Arc<dyn ObjectService> = Arc::new(pool.pooled_objects(None, Some("user"))?);
    let s3_parts: Arc<dyn ObjectService> =
        Arc::new(pool.pooled_objects(None, Some("tenant:s3-parts"))?);
    let s3_state: Arc<dyn contracts::StateStore> = Arc::new(pool.pooled_state("s3-state")?);
    let outbox_state: Arc<dyn contracts::StateStore> =
        Arc::new(pool.pooled_state(AUTO_RAG_STATE_NS)?);
    let catalog: Arc<dyn contracts::containers::Directory> = Arc::new(pool.pooled_catalog());

    let initial_buckets: BTreeMap<String, DatasetId> = config
        .access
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
    let quarantine = Arc::new(contracts::QuarantineSet::new());
    let writers = Arc::new(RecentWriterTracker::default());
    let outbox_objects: Arc<dyn ObjectService> = Arc::new(
        OutboxObjectService::new(raw_objects, Arc::clone(&outbox))
            .with_shield(Arc::clone(&shield), Arc::clone(&writers)),
    );
    let objects: Arc<dyn ObjectService> =
        Arc::new(crate::branch::BranchingObjectService::new(outbox_objects));

    Ok(S3ObjectPipeline {
        objects,
        s3_parts,
        s3_state,
        catalog,
        outbox,
        shield,
        quarantine,
        writers,
    })
}

async fn build_identity_authority(
    pool: &transport::AgentPool,
    config: &S3GatewayConfig,
) -> Result<Option<Arc<auth::Authority>>> {
    if !config.access.use_identity_authority || !config.access.static_credentials.is_empty() {
        return Ok(None);
    }
    let identity_state = Arc::new(pool.pooled_state(contracts::state::IDENTITY_STATE_NS)?);
    let authz_state = Arc::new(pool.pooled_state(contracts::state::AUTHZ_STATE_NS)?);
    let authz_resource_state =
        Arc::new(pool.pooled_state(contracts::state::AUTHZ_RESOURCE_STATE_NS)?);
    let mut auth_cfg = config.access.auth.to_auth_config()?;
    auth_cfg.ports.authz_state = Some(authz_state);
    auth_cfg.ports.authz_resource_state = Some(authz_resource_state);
    auth_cfg.authz.bootstrap_file = config.authz.bootstrap_file.clone();
    auth_cfg.authz.security_max_staleness_secs = config.authz.security_max_staleness_secs;
    Ok(Some(auth::Authority::new(identity_state, auth_cfg).await?))
}

const COMPONENT: &str = "gamja-gw-s3";
const SECURITY_SYNC_INTERVAL: Duration = Duration::from_secs(1);
const MAX_GATEWAY_BUFFER_RESERVE_BYTES: usize = 64 * 1024 * 1024;

struct GatewayMemoryCharge {
    used: Arc<AtomicUsize>,
    bytes: usize,
}

impl Drop for GatewayMemoryCharge {
    fn drop(&mut self) {
        self.used.fetch_sub(self.bytes, Ordering::AcqRel);
    }
}

fn bounded_gateway_memory_reserve(limit_bytes: usize) -> Arc<s3::MemoryReserve> {
    let used = Arc::new(AtomicUsize::new(0));
    Arc::new(move |bytes: usize| {
        let mut cur = used.load(Ordering::Acquire);
        loop {
            let next = cur
                .checked_add(bytes)
                .filter(|&n| n <= limit_bytes)
                .ok_or_else(|| {
                    Error::ResourceExhausted("gateway staging memory reserve exhausted".into())
                })?;
            match used.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => {
                    return Ok(Box::new(GatewayMemoryCharge {
                        used: Arc::clone(&used),
                        bytes,
                    }) as Box<dyn Send>);
                }
                Err(actual) => cur = actual,
            }
        }
    })
}

async fn build_s3_config(
    config: &S3GatewayConfig,
    pipeline: &S3ObjectPipeline,
    authority: Option<Arc<auth::Authority>>,
    sync_tracker: Arc<gateway_kit::security::SecuritySyncTracker>,
) -> Result<s3::Config> {
    let mut s3_cfg = s3::Config::new(
        config.work_directory.clone(),
        s3::PersistentState {
            records: Arc::clone(&pipeline.s3_state),
            parts: Arc::clone(&pipeline.s3_parts),
        },
    );
    s3_cfg.security.buckets = config
        .access
        .buckets
        .iter()
        .map(|(k, &v)| (k.clone(), DatasetId(v)))
        .collect();
    if !config.access.static_credentials.is_empty() {
        let cat = Arc::clone(&pipeline.catalog);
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
                .security
                .buckets
                .entry(entry.name)
                .or_insert(DatasetId(entry.dataset));
        }
        pipeline.outbox.seed_buckets(&s3_cfg.security.buckets);
    }
    s3_cfg.security.bucket_directory = Some(Arc::clone(&pipeline.catalog));
    s3_cfg.security.credentials = config.access.static_credentials.clone();
    s3_cfg.security.authorizer = authority.as_ref().map(|auth| Arc::clone(auth.authorizer()));
    s3_cfg.security.trusted_proxy_ips = config.access.auth.trusted_proxy_ips.clone();
    s3_cfg.security.trusted_proxy_cidrs = config.access.auth.trusted_proxy_cidrs.clone();
    s3_cfg.security.credential_provider = Some(Arc::new(GatewayCredentialProvider::new(
        authority,
        &s3_cfg.security.credentials,
        Arc::clone(&pipeline.quarantine),
        Arc::clone(&pipeline.writers),
        Arc::clone(&pipeline.shield),
        sync_tracker,
    )));
    let reserve_limit = usize::try_from(config.limits.stream.max_spool_bytes)
        .unwrap_or(MAX_GATEWAY_BUFFER_RESERVE_BYTES)
        .min(MAX_GATEWAY_BUFFER_RESERVE_BYTES);
    if reserve_limit > 0 {
        s3_cfg.admission.memory_reserve = Some(bounded_gateway_memory_reserve(reserve_limit));
    }
    s3_cfg.limits.max_connections = config.limits.stream.max_connections;
    s3_cfg.limits.max_active_requests = config.limits.stream.max_active_requests;
    s3_cfg.limits.storage_workers = config.limits.stream.storage_workers;
    s3_cfg.limits.read_workers = config.limits.read_workers;
    s3_cfg.limits.stream_buffer_bytes = config.limits.stream.stream_buffer_bytes;
    s3_cfg.limits.stream_buffer_count = config.limits.stream.stream_buffer_count;
    s3_cfg.limits.max_object_bytes = config.limits.max_object_bytes;
    s3_cfg.limits.max_spool_bytes = config.limits.stream.max_spool_bytes;
    s3_cfg.limits.request_timeout =
        Duration::from_secs(config.limits.stream.request_timeout_seconds);
    s3_cfg.multipart.max_multipart_uploads = config.limits.max_multipart_uploads;
    s3_cfg.multipart.multipart_ttl = Duration::from_secs(config.limits.multipart_ttl_seconds);
    Ok(s3_cfg)
}

fn spawn_s3_listener_task(
    gateway: s3::Gateway,
    listener: TcpListener,
    mut stopping: watch::Receiver<bool>,
    exited_tx: oneshot::Sender<()>,
) -> JoinHandle<Result<()>> {
    let middleware: Arc<dyn s3::HttpMiddleware> = Arc::new(crate::branch::BranchMiddleware);
    tokio::spawn(async move {
        let res = gateway
            .serve_with_middleware(
                listener,
                async move {
                    if !*stopping.borrow() {
                        let _ = stopping.changed().await;
                    }
                },
                Some(middleware),
            )
            .await;
        let _ = exited_tx.send(());
        res
    })
}

impl S3GatewayNode {
    /// Bootstrap via `GAMJA_CONTROLLER` or `GAMJA_AGENT`, wire remote `ObjectClient`/`StateClient`/
    /// `CatalogClient` + `auth::Authority`, and start `:9000` S3 HTTP + optional `:9090` probes.
    pub async fn start(config: S3GatewayConfig) -> Result<Self> {
        config.validate()?;
        tokio::fs::create_dir_all(&config.work_directory).await?;

        let boot_cfg = config.build_bootstrap_config()?;
        let wait_timeout = Duration::from_secs(config.base.agent_wait_seconds);
        let bootstrap_handle = bootstrap_gateway_async(boot_cfg, wait_timeout).await?;

        let pool = bootstrap_handle.agent_pool().clone();
        let pipeline = build_object_pipeline(&pool, &config)?;
        let authority = build_identity_authority(&pool, &config).await?;
        let sync_tracker = Arc::new(gateway_kit::security::SecuritySyncTracker::new(
            model::time::now_ms(),
            config
                .authz
                .security_max_staleness_secs
                .saturating_mul(1_000),
        ));
        let s3_cfg = build_s3_config(
            &config,
            &pipeline,
            authority.clone(),
            Arc::clone(&sync_tracker),
        )
        .await?;

        let gateway = s3::Gateway::new(pipeline.objects, s3_cfg)?;
        let listener = TcpListener::bind(config.base.bind).await?;
        let s3_addr = listener.local_addr()?;

        let (stop, stopping) = watch::channel(false);
        let (exited_tx, exited) = oneshot::channel();
        let sync_pool = pool.clone();
        let quarantine_state = Arc::clone(&pipeline.quarantine);
        let sync_authority = authority.clone();
        let sync_task = gateway_kit::runtime::spawn_periodic_blocking_task(
            COMPONENT,
            "security-sync",
            SECURITY_SYNC_INTERVAL,
            stop.subscribe(),
            move || {
                let (_status, res) = gateway_kit::security::sync_security_state_tracked(
                    &sync_tracker,
                    &sync_pool,
                    |records| {
                        apply_quarantine_targets(
                            &quarantine_state,
                            sync_authority.as_deref(),
                            records,
                        )
                    },
                    || {
                        sync_authority
                            .as_deref()
                            .map_or(Ok(()), |auth| auth.sync_revocation_epoch().map(|_| ()))
                    },
                    || {
                        if let Some(auth) = sync_authority.as_deref() {
                            auth.sync_authz_epoch()?;
                            auth.authorizer().record_security_sync();
                        }
                        Ok(())
                    },
                );
                res
            },
        );
        let task = spawn_s3_listener_task(gateway.clone(), listener, stopping, exited_tx);

        let ready = Arc::new(AtomicBool::new(true));
        let (metrics, metrics_addr) =
            start_gateway_metrics(config.base.metrics_bind, ready.clone(), pool)?;

        Ok(Self {
            s3_addr,
            metrics_addr,
            drain_timeout: Duration::from_secs(config.base.drain_timeout_seconds),
            ready,
            stop,
            exited: Some(exited),
            task: Some(task),
            sync_task: Some(sync_task),
            gateway: Some(gateway),
            authority,
            quarantine: pipeline.quarantine,
            shield: pipeline.shield,
            outbox: pipeline.outbox,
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
        apply_quarantine_targets(&self.quarantine, self.authority.as_deref(), records)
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
        gateway_kit::security::sync_security_state(
            boot.agent_pool(),
            |records| self.replace_quarantine_list(records),
            || Ok(()),
            || Ok(()),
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

    /// Graceful SIGTERM shutdown: fail `/readyz`, stop listener, quiesce S3 & Authority, stop probes.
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
        shutdown_runtime_async(self.bootstrap.take(), self.metrics.take(), &mut failure).await;
        failure.map_or(Ok(()), Err)
    }
}

fn apply_quarantine_targets(
    quarantine: &contracts::QuarantineSet,
    authority: Option<&auth::Authority>,
    records: Vec<QuarantinedPrincipal>,
) -> Result<()> {
    quarantine.replace_list(records.clone())?;
    if let Some(auth) = authority {
        auth.replace_quarantine_list(records)?;
    }
    Ok(())
}
