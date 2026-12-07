//! Live stateless `gamja-gw-s3` runtime: remote `AgentPool` wiring, `:9000` S3 HTTP, `:9090` probes.

#[cfg(test)]
use crate::outbox::S3OutboxStatsSnapshot;
use crate::{
    config::S3GatewayConfig,
    outbox::{
        AUTO_RAG_STATE_NS, DEFAULT_OUTBOX_CAPACITY, OutboxObjectService, OutboxSink,
        S3OutboxEmitter, StateStoreOutboxSink,
    },
    shield::{GatewayShieldDetector, RecentWriterTracker},
    shield_auth::GatewayCredentialProvider,
};
#[cfg(test)]
use contracts::events::CloudEvent;
use contracts::{ObjectService, security_shield::QuarantinedPrincipal};
use gateway_kit::{
    GatewayDrainSpec, bootstrap_gateway_async, bounded_memory_reserve, capture_error,
    drain_async_gateway, open_gateway_authority, remaining_drain, start_gateway_metrics,
};
use model::{DatasetId, Result};
use std::{
    collections::BTreeMap,
    net::SocketAddr,
    sync::{Arc, atomic::AtomicBool},
    time::Duration,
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
    authority: Arc<auth::Authority>,
    #[cfg(test)]
    quarantine: Arc<contracts::QuarantineSet>,
    #[cfg(test)]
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

const COMPONENT: &str = "gamja-gw-s3";
const MAX_GATEWAY_BUFFER_RESERVE_BYTES: usize = 64 * 1024 * 1024;

async fn build_s3_config(
    config: &S3GatewayConfig,
    pipeline: &S3ObjectPipeline,
    authority: Arc<auth::Authority>,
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
    if !s3_cfg.security.buckets.is_empty() {
        pipeline.outbox.seed_buckets(&s3_cfg.security.buckets);
    }
    s3_cfg.security.bucket_directory = Some(Arc::clone(&pipeline.catalog));
    s3_cfg.security.authorizer = Some(Arc::clone(authority.authorizer()));
    if let Some(kms) = crate::kms::HttpSseKmsAdapter::from_settings(&config.kms)? {
        s3_cfg.security.sse_kms = Some(Arc::new(kms) as Arc<dyn s3::SseKmsPort>);
    }
    s3_cfg.security.trusted_proxy_ips = config.access.auth.trusted_proxy_ips.clone();
    s3_cfg.security.trusted_proxy_cidrs = config.access.auth.trusted_proxy_cidrs.clone();
    s3_cfg.security.credential_provider = Some(Arc::new(GatewayCredentialProvider::new(
        authority,
        Arc::clone(&pipeline.quarantine),
        Arc::clone(&pipeline.writers),
        Arc::clone(&pipeline.shield),
        sync_tracker,
    )));
    let reserve_limit = usize::try_from(config.limits.stream.max_spool_bytes)
        .unwrap_or(MAX_GATEWAY_BUFFER_RESERVE_BYTES)
        .min(MAX_GATEWAY_BUFFER_RESERVE_BYTES);
    if reserve_limit > 0 {
        s3_cfg.admission.memory_reserve = Some(bounded_memory_reserve(reserve_limit));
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
        let mut auth_cfg = config.access.auth.to_auth_config()?;
        auth_cfg.authz.bootstrap_file = config.authz.bootstrap_file.clone();
        auth_cfg.authz.security_max_staleness_secs = config.authz.security_max_staleness_secs;
        let (authority, sync_tracker) = open_gateway_authority(
            &pool,
            config.authz.security_max_staleness_secs,
            |states| async move {
                auth_cfg.ports.authz_state = Some(states.authz_state);
                auth_cfg.ports.authz_resource_state = Some(states.authz_resource_state);
                auth::Authority::new(states.identity_state, auth_cfg).await
            },
        )
        .await?;
        let mut s3_cfg = build_s3_config(
            &config,
            &pipeline,
            authority.clone(),
            Arc::clone(&sync_tracker),
        )
        .await?;
        if let Ok((notif_store, notif_sink)) =
            crate::notification::build_notification_adapters(&pool)
        {
            s3_cfg.security.notification_store = Some(notif_store);
            s3_cfg.security.notification_sink = Some(notif_sink);
        }

        let gateway = s3::Gateway::new(pipeline.objects, s3_cfg)?;
        let listener = TcpListener::bind(config.base.bind).await?;
        let s3_addr = listener.local_addr()?;

        let (stop, stopping) = watch::channel(false);
        let (exited_tx, exited) = oneshot::channel();
        let sync_pool = pool.clone();
        let quarantine_state = Arc::clone(&pipeline.quarantine);
        let sync_authority = Arc::clone(&authority);
        let sync_task = gateway_kit::runtime::spawn_periodic_blocking_task(
            COMPONENT,
            "security-sync",
            gateway_kit::DEFAULT_SECURITY_SYNC_INTERVAL,
            stop.subscribe(),
            move || {
                let (_status, res) = gateway_kit::security::sync_security_state_tracked(
                    &sync_tracker,
                    &sync_pool,
                    |records| {
                        apply_quarantine_targets(
                            &quarantine_state,
                            Some(sync_authority.as_ref()),
                            records,
                        )
                    },
                    || sync_authority.sync_revocation_epoch().map(|_| ()),
                    || {
                        sync_authority.sync_authz_epoch()?;
                        sync_authority.authorizer().record_security_sync();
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
            #[cfg(test)]
            quarantine: pipeline.quarantine,
            #[cfg(test)]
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

    #[cfg(test)]
    pub(crate) fn outbox_stats(&self) -> S3OutboxStatsSnapshot {
        self.outbox.stats()
    }

    #[cfg(test)]
    pub(crate) fn subscribe_outbox(&self) -> tokio::sync::broadcast::Receiver<CloudEvent> {
        self.outbox.subscribe()
    }

    #[cfg(test)]
    pub(crate) fn shield(&self) -> &Arc<GatewayShieldDetector> {
        &self.shield
    }

    #[cfg(test)]
    pub(crate) fn quarantine_principal(&self, record: QuarantinedPrincipal) -> Result<()> {
        self.quarantine.quarantine(record.clone())?;
        self.authority.quarantine_principal(record)?;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn unquarantine_principal(
        &self,
        principal_id: &str,
    ) -> Option<QuarantinedPrincipal> {
        let local = self.quarantine.unquarantine(principal_id);
        let auth = self.authority.unquarantine_principal(principal_id);
        local.or(auth)
    }

    #[cfg(test)]
    pub(crate) fn is_quarantined(&self, principal_id: &str) -> bool {
        self.quarantine.is_quarantined(principal_id) || self.authority.is_quarantined(principal_id)
    }

    #[cfg(test)]
    pub(crate) fn sync_quarantine_now(&self) -> Result<()> {
        let Some(boot) = &self.bootstrap else {
            return Ok(());
        };
        gateway_kit::security::sync_security_state(
            boot.agent_pool(),
            |records| {
                apply_quarantine_targets(&self.quarantine, Some(self.authority.as_ref()), records)
            },
            || Ok(()),
            || Ok(()),
        )
    }

    pub(crate) fn exit_future(
        &mut self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send>> {
        gateway_kit::listener_exit_future(self.exited.take(), "S3 listener stopped unexpectedly")
    }

    /// Graceful SIGTERM shutdown: fail `/readyz`, stop listener, quiesce S3 & Authority, stop probes.
    pub async fn shutdown(mut self) -> Result<()> {
        let gw = self.gateway.take();
        let auth = self.authority;
        let outbox = self.outbox;
        drain_async_gateway(
            GatewayDrainSpec {
                drain_timeout: self.drain_timeout,
                ready: self.ready,
                metrics: self.metrics.take(),
                stop: self.stop,
                sync_task: self.sync_task.take(),
                listener_task: self.task.take(),
                listener_label: "S3 listener",
                bootstrap: self.bootstrap.take(),
            },
            |deadline| async move {
                let mut err = None;
                if let Some(gw) = gw {
                    capture_error(&mut err, gw.quiesce(remaining_drain(deadline)).await);
                    drop(gw);
                }
                capture_error(&mut err, auth.quiesce(remaining_drain(deadline)).await);
                outbox.shutdown(remaining_drain(deadline)).await;
                err.map_or(Ok(()), Err)
            },
        )
        .await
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
