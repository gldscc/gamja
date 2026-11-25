//! Live `gamja-agent` node runtime: `:7000` mTLS multiplex, `AgentAdmin`, `:9090` metrics,
//! controller 5s heartbeat loop, live `ServerHandle::reload_tls`, and clean shutdown drain.

use crate::{
    block::BlockHandle,
    catalog::{AdmittedObjects, Catalog, StateUploadActivity, UserObjectRouter},
    config::{AgentConfig, derive_replica_id, encode_hex, parse_hex16},
    lifecycle::{
        ApprovalWorkers, AutoSealWorker, HealerWorker, OrphanGcTickReport, OrphanGcWorker,
        ReplicationCluster,
    },
};
use contracts::{
    ObjectService, StateStore,
    agent::{
        AgentAdmin, AgentStatus, AgentTelemetry, CapacityAnalysisDto, DeviceOpOutcome,
        DeviceOpRequest, DeviceTelemetry, DiskGcStats, ElasticMemoryStats, IoTelemetryCounters,
        NodeState, NodeStateRequest, OnlineGcReport, OnlineGcRequest, PromoteTermReply,
        PromoteTermRequest, SealSegmentReport, SealSegmentRequest, StepDownReply, StepDownRequest,
        StoreActivity,
    },
    containers::{Directory, Kind as ContainerKind},
    controller::HeartbeatRequest,
    replication::{
        AuthorityTerm, ErasureScheme, ReconcileReport, ReplicaId, ReplicaRole, ReplicationStatus,
        SegmentId, StripeManifest,
    },
    routing::ShardId,
};
use model::{DatasetId, Error, Result};
use std::{
    collections::BTreeMap,
    net::SocketAddr,
    path::PathBuf,
    sync::{
        Arc, Condvar, Mutex, RwLock,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use transport::{
    AuthMode, BlockAdminPeer, BlockServices, BootstrapHandle, CatalogServices, ControllerClient,
    FilesServices, MetricsServerHandle, MetricsSnapshot, MultiplexServices, ObjectServices,
    RpcMetrics, ServerConfig, ServerHandle, StateServices, TlsReloadCallback, bootstrap,
    start_metrics_server, start_multiplex, start_multiplex_tls,
};

const MAX_CACHED_STATE_NAMESPACES: usize = 256;
const ONLINE_GC_WORKER_STATE_BYTES: usize = 4096;

/// Live implementation of [`AgentAdmin`] backed by local `pool::approval::Owner` & `volume::Store`.
pub struct AgentAdminService {
    node_id: String,
    rack: String,
    replica_id: ReplicaId,
    pool_id_hex: String,
    pool: Arc<pool::approval::Owner>,
    store: Arc<volume::Store>,
    online_gc: Arc<pool::gc::OnlineGcEngine>,
    replication: Option<Arc<ReplicationCluster>>,
    join_candidates: Vec<PathBuf>,
    started: Instant,
    node_state: RwLock<NodeState>,
    rpc_addr: RwLock<String>,
    metrics_addr: RwLock<Option<String>>,
    heartbeat_wake: Arc<(Mutex<bool>, Condvar)>,
}

impl AgentAdminService {
    fn set_rpc_addr(&self, addr: String) {
        *self.rpc_addr.write().unwrap_or_else(|e| e.into_inner()) = addr;
    }

    fn set_metrics_addr(&self, addr: Option<String>) {
        *self.metrics_addr.write().unwrap_or_else(|e| e.into_inner()) = addr;
    }

    fn wake_heartbeat(&self) {
        if let Ok(mut pending) = self.heartbeat_wake.0.lock() {
            *pending = true;
            self.heartbeat_wake.1.notify_all();
        }
    }

    pub fn current_node_state(&self) -> NodeState {
        *self.node_state.read().unwrap_or_else(|e| e.into_inner())
    }

    pub fn set_state_local(&self, state: NodeState) {
        *self.node_state.write().unwrap_or_else(|e| e.into_inner()) = state;
        self.wake_heartbeat();
    }

    pub fn online_gc_snapshot(&self) -> pool::gc::OnlineGcSnapshot {
        self.online_gc.snapshot()
    }

    fn build_telemetry(&self) -> Result<AgentTelemetry> {
        let stats = self.store.probe_stats()?;
        let mem = self.store.memory_telemetry();
        let activity = self.store.activity();
        let io_raw = self.store.telemetry();
        let gc_snap = self.online_gc.snapshot();
        let oldest_pinned = gc_snap.oldest_pinned_snapshot_age_secs;
        let pending_free = gc_snap.pending_free_segments;
        let reusable_free = self.store.reusable_free_segments();
        let repl_status = self.replication.as_ref().map(|r| r.status()).transpose()?;

        let mut capacity_bytes = 0u64;
        let mut committed_bytes = 0u64;
        let mut devices = Vec::with_capacity(stats.devices.len());
        for d in stats.devices {
            capacity_bytes = capacity_bytes.saturating_add(d.capacity);
            committed_bytes = committed_bytes.saturating_add(d.committed_tail.min(d.capacity));
            devices.push(DeviceTelemetry {
                id: d.id,
                uuid: encode_hex(&d.uuid),
                path: Some(d.path.to_string_lossy().into_owned()),
                error: d.probe_error,
                kind: if d.image { "image" } else { "block" }.into(),
                state: if d.observed_capacity == 0 {
                    "unreachable"
                } else if d.observed_capacity < d.capacity {
                    "shrunk"
                } else if d.observed_capacity > d.capacity {
                    "growth_detected"
                } else {
                    "ready"
                }
                .into(),
                capacity_bytes: d.capacity,
                observed_capacity_bytes: d.observed_capacity,
                committed_bytes: d.committed_tail,
                pending_bytes: d.append_tail.saturating_sub(d.committed_tail),
                logical_sector_bytes: d.logical_sector,
                physical_sector_bytes: d.physical_sector,
            });
        }
        let reusable_bytes = reusable_free.saturating_mul(volume::SEGMENT_BYTES);
        let unallocated_bytes = capacity_bytes.saturating_sub(committed_bytes);

        let is_fenced = self.store.is_fenced()
            || stats.fenced
            || repl_status.as_ref().is_some_and(|r| r.fenced);
        let node_state = if is_fenced {
            NodeState::Fenced
        } else {
            self.current_node_state()
        };

        let (role, group_id, last_term, last_order, committed_order, applied_order) =
            if let Some(ref r) = repl_status {
                (
                    r.role,
                    Some(r.group),
                    r.term,
                    r.committed_order.max(r.applied_order),
                    r.committed_order,
                    r.applied_order,
                )
            } else {
                let runtime = self.pool.runtime();
                (
                    ReplicaRole::Standalone,
                    None,
                    AuthorityTerm(runtime.last_term()),
                    runtime.last_order(),
                    runtime.last_order(),
                    runtime.last_order(),
                )
            };

        let status = AgentStatus {
            replica_id: self.replica_id,
            pool_id: self.pool_id_hex.clone(),
            node_id: self.node_id.clone(),
            rack: self.rack.clone(),
            node_state,
            role,
            group_id,
            last_term,
            last_order,
            committed_order,
            applied_order,
            generation: stats.generation,
            uptime_secs: self.started.elapsed().as_secs(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
            disk: DiskGcStats {
                capacity_bytes,
                committed_bytes,
                reusable_bytes,
                unallocated_bytes,
                append_only: stats.append_only,
                oldest_pinned_snapshot_age_secs: oldest_pinned,
                pending_free_segments: pending_free,
                gc_runs_total: gc_snap.runs_total,
                gc_reclaimed_bytes_total: gc_snap.reclaimed_bytes_total,
                gc_adaptive_threshold_percent: gc_snap
                    .adaptive_threshold_tier
                    .live_ratio_threshold_pct(),
            },
            memory: ElasticMemoryStats {
                budget_bytes: mem.budget.budget_bytes,
                used_bytes: mem.budget.used_bytes,
                peak_bytes: mem.budget.peak_bytes,
                cache_bytes: mem.budget.cache_bytes,
                rss_bytes: process_rss_bytes(),
                s3_fifo_small_entries: mem.cache.small_entries,
                s3_fifo_main_entries: mem.cache.main_entries,
                s3_fifo_ghost_entries: mem.cache.ghost_entries,
                s3_fifo_hits_total: mem.cache.hits_total,
                s3_fifo_misses_total: mem.cache.misses_total,
                s3_fifo_promotions_total: mem.cache.promotions_total,
                elastic_reclaims_total: mem.budget.elastic_reclaims_total,
                elastic_reclaimed_bytes_total: mem.budget.elastic_reclaimed_bytes_total,
                memory_denials_total: mem.budget.memory_denials_total,
            },
            replication: repl_status,
            activity: StoreActivity {
                transactions: activity.transactions,
                journal_appends: activity.journal_appends,
                journal_waiters: activity.journal_waiters,
                read_views: activity.read_views,
                write_waiters: activity.write_waiters,
                draining: activity.draining || node_state == NodeState::Draining,
            },
            rpc_addr: self
                .rpc_addr
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
            metrics_addr: self
                .metrics_addr
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
        };
        let io = IoTelemetryCounters {
            reads: io_raw.reads,
            writes: io_raw.writes,
            read_bytes: io_raw.read_bytes,
            write_bytes: io_raw.write_bytes,
            errors: io_raw.errors,
            latency: io_raw.latency,
        };
        Ok(AgentTelemetry {
            status,
            io,
            devices,
        })
    }
}

impl AgentAdmin for AgentAdminService {
    fn status(&self) -> Result<AgentStatus> {
        Ok(self.build_telemetry()?.status)
    }

    fn telemetry(&self) -> Result<AgentTelemetry> {
        self.build_telemetry()
    }

    fn replication_status(&self) -> Result<Option<ReplicationStatus>> {
        self.replication.as_ref().map(|r| r.status()).transpose()
    }

    fn trigger_online_gc(&self, request: OnlineGcRequest) -> Result<OnlineGcReport> {
        request.validate()?;
        if self.store.is_fenced() {
            return Err(Error::Conflict("storage store is fenced".into()));
        }
        self.online_gc.run_once(request)
    }

    fn trigger_reconcile(&self) -> Result<ReconcileReport> {
        let repl = self
            .replication
            .as_ref()
            .ok_or(Error::InvalidArgument("replication is not configured"))?;
        repl.trigger_reconcile()
    }

    fn set_node_state(&self, request: NodeStateRequest) -> Result<NodeState> {
        request.validate()?;
        if self.store.is_fenced() && request.state != NodeState::Fenced {
            return Err(Error::Conflict(
                "fenced storage store cannot return to active state without recovery".into(),
            ));
        }
        self.set_state_local(request.state);
        Ok(request.state)
    }

    fn planned_step_down(&self, request: StepDownRequest) -> Result<StepDownReply> {
        let repl = self
            .replication
            .as_ref()
            .ok_or(Error::InvalidArgument("replication is not configured"))?;
        let reply = repl.planned_step_down(request)?;
        self.set_state_local(NodeState::Fenced);
        Ok(reply)
    }

    fn promote_term(&self, request: PromoteTermRequest) -> Result<PromoteTermReply> {
        let repl = self
            .replication
            .as_ref()
            .ok_or(Error::InvalidArgument("replication is not configured"))?;
        let reply = repl.promote_term(request)?;
        if !self.store.is_fenced() && self.current_node_state() == NodeState::Fenced {
            *self.node_state.write().unwrap_or_else(|e| e.into_inner()) = NodeState::Active;
        }
        self.wake_heartbeat();
        Ok(reply)
    }

    fn seal_segment(&self, request: SealSegmentRequest) -> Result<SealSegmentReport> {
        let repl = self
            .replication
            .as_ref()
            .ok_or(Error::InvalidArgument("replication is not configured"))?;
        repl.seal_segment(request)
    }

    fn analyze_capacity(&self) -> Result<CapacityAnalysisDto> {
        let stats = self.pool.pool().blob().stats_with_check(|| Ok(()))?;
        let captured_at_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        Ok(CapacityAnalysisDto {
            allocated_extent_bytes: stats.space.allocated_extent_bytes,
            reusable_extent_bytes: stats.space.reusable_extent_bytes,
            unallocated_extent_bytes: stats.space.unallocated_extent_bytes,
            reserved_bytes: stats.space.reserved_bytes,
            captured_at_ms,
            generation: stats.generation,
            unique_logical_bytes: stats.logical_chunk_bytes,
            stored_payload_bytes: stats.stored_chunk_bytes,
            manifest_references: stats.manifest_references,
            unique_chunks: stats.unique_chunks,
            referenced_logical_bytes: stats.referenced_logical_bytes,
            metadata_record_bytes: stats.metadata_record_bytes,
        })
    }

    fn device_op(&self, request: DeviceOpRequest) -> Result<DeviceOpOutcome> {
        match request {
            DeviceOpRequest::Grow {
                device,
                capacity_bytes,
            } => {
                let generation = if let Some(cap) = capacity_bytes {
                    self.store.grow_online_image(device, cap)?
                } else {
                    self.store.grow_online_device(device)?
                };
                Ok(DeviceOpOutcome {
                    detail: format!("Device {device} expanded at generation {generation}"),
                    analysis: None,
                    submitted: false,
                })
            }
            DeviceOpRequest::Join {
                candidate,
                capacity_bytes,
            } => {
                let path = self
                    .join_candidates
                    .get(candidate)
                    .ok_or(Error::InvalidArgument("candidate index is not configured"))?;
                let id = if let Some(cap) = capacity_bytes {
                    if path.exists() {
                        return Err(Error::Conflict("image creation requires a new path".into()));
                    }
                    self.store.join_online_image(path, cap)?
                } else {
                    self.store.join_online_blank_device(path)?
                };
                Ok(DeviceOpOutcome {
                    detail: format!("Device {id} joined from {}", path.display()),
                    analysis: None,
                    submitted: false,
                })
            }
            DeviceOpRequest::Drain { .. } => {
                self.set_state_local(NodeState::Draining);
                Ok(DeviceOpOutcome {
                    detail: "Agent transitioned to draining state".into(),
                    analysis: None,
                    submitted: true,
                })
            }
            DeviceOpRequest::Replace {
                device, candidate, ..
            } => {
                let path = self
                    .join_candidates
                    .get(candidate)
                    .ok_or(Error::InvalidArgument(
                        "replacement candidate is not approved",
                    ))?;
                self.pool.validate_device_replacement(device)?;
                Ok(DeviceOpOutcome {
                    detail: format!(
                        "Device {device} replacement validated against {}; perform offline maintenance",
                        path.display()
                    ),
                    analysis: None,
                    submitted: false,
                })
            }
            DeviceOpRequest::Remove { device } => {
                if device == 0 {
                    return Err(Error::InvalidArgument(
                        "control member 0 requires replacement rather than removal",
                    ));
                }
                if !self.store.stats()?.devices.iter().any(|d| d.id == device) {
                    return Err(Error::NotFound);
                }
                Ok(DeviceOpOutcome {
                    detail: format!(
                        "Device {device} eligible for offline removal after agent drain"
                    ),
                    analysis: None,
                    submitted: false,
                })
            }
        }
    }
}

/// Running standalone `gamja-agent` process/node handle.
pub struct AgentNode {
    node_id: String,
    pool_id: [u8; 16],
    replica_id: ReplicaId,
    rpc_addr: SocketAddr,
    metrics_addr: Option<SocketAddr>,
    drain_timeout: Duration,
    pool: Option<Arc<pool::approval::Owner>>,
    catalog: Option<Arc<Catalog>>,
    root_files: Option<Arc<pool::Files>>,
    block_handle: Option<BlockHandle>,
    admin: Arc<AgentAdminService>,
    replication: Option<Arc<ReplicationCluster>>,
    healer: Option<HealerWorker>,
    auto_seal_worker: Option<AutoSealWorker>,
    orphan_gc_worker: Option<OrphanGcWorker>,
    approval_workers: Option<ApprovalWorkers>,
    server_slot: Arc<Mutex<Option<ServerHandle>>>,
    metrics: Option<MetricsServerHandle>,
    bootstrap: Option<BootstrapHandle>,
    heartbeat_stop: Arc<AtomicBool>,
    heartbeat_wake: Arc<(Mutex<bool>, Condvar)>,
    heartbeat_thread: Option<JoinHandle<()>>,
    maintenance_stop: Arc<(Mutex<bool>, Condvar)>,
    maintenance_thread: Option<JoinHandle<()>>,
    online_gc_stop: Arc<(Mutex<bool>, Condvar)>,
    online_gc_thread: Option<JoinHandle<()>>,
}

impl AgentNode {
    /// Open local storage without implicit formatting, enroll/load mTLS credentials, mount all
    /// owner services onto a single `:7000` multiplexed listener, and start `:9090` probes/metrics.
    pub fn start(config: AgentConfig) -> Result<Self> {
        config.validate()?;
        let limits = config.limits.build()?;

        let server_slot: Arc<Mutex<Option<ServerHandle>>> = Arc::new(Mutex::new(None));
        let repl_slot: Arc<Mutex<Option<Arc<ReplicationCluster>>>> = Arc::new(Mutex::new(None));
        let reload_slot = server_slot.clone();
        let reload_repl = repl_slot.clone();
        let on_tls_reload: TlsReloadCallback = Arc::new(move |cert, key, ca| {
            let guard = reload_slot
                .lock()
                .map_err(|_| Error::ResourceExhausted("agent server slot poisoned".into()))?;
            if let Some(server) = guard.as_ref() {
                server.reload_tls(cert, key, ca)?;
            }
            if let Ok(rguard) = reload_repl.lock()
                && let Some(repl) = rguard.as_ref()
            {
                repl.update_tls(ca, cert, key);
            }
            Ok(())
        });

        let bootstrap_handle = match config.build_bootstrap_config()? {
            Some(boot_cfg) => Some(bootstrap(boot_cfg, Some(on_tls_reload))?),
            None => None,
        };
        let static_tls = config.read_static_tls()?;
        let bearer_token = config.read_bearer_token()?;

        let owner = Arc::new(pool::approval::Owner::open_for_serving(
            &config.devices,
            config.approval_directory.as_deref(),
            limits.clone(),
        )?);
        let pool_id = owner.id();
        if let Some(expected) = config.expected_group()?
            && pool_id != expected
        {
            return Err(Error::Conflict(
                "opened Pool identity does not match expected_pool_id".into(),
            ));
        }

        if config.storage.journal_wait_ms != 0 {
            let admission = owner.raw_store().create_node_journal_admission(
                limits.max_write_waiters,
                Duration::from_millis(config.storage.journal_wait_ms),
            )?;
            owner.raw_store().attach_node_journal_admission(admission)?;
        }
        let credits = if config.storage.coordinated_io {
            let store = owner.raw_store();
            store.enable_device_queue_with_limits(&limits)?;
            store.enable_commit_queue()?;
            Some(contracts::admission::Credits::new(
                config.max_blocking_workers,
                limits.memory_bytes,
                limits.max_transfer_bytes,
                [
                    config.block.is_some(),
                    config.buckets_enabled,
                    config.shares_enabled || config.nfs_root.is_some(),
                ],
            )?)
        } else {
            None
        };

        // Determine active TLS credential bytes for server + replication peer clients.
        let pki_material = bootstrap_handle.as_ref().and_then(|h| h.pki());
        let tls_tuple = if let Some(ref pki) = pki_material {
            Some((
                pki.ca_pem.as_slice(),
                pki.cert_pem.as_slice(),
                pki.key_pem.as_slice(),
            ))
        } else {
            static_tls
                .as_ref()
                .map(|s| (s.ca.as_slice(), s.cert.as_slice(), s.key.as_slice()))
        };

        let heartbeat_wake = Arc::new((Mutex::new(false), Condvar::new()));
        let replication = config
            .replication
            .as_ref()
            .map(|repl_cfg| {
                ReplicationCluster::open(
                    &config.node_id,
                    &config.rack,
                    repl_cfg,
                    &config.ec,
                    owner.as_ref(),
                    tls_tuple,
                    bearer_token.as_deref().map(String::as_str),
                    heartbeat_wake.clone(),
                )
            })
            .transpose()?;
        if let Some(repl) = &replication {
            *repl_slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(repl.clone());
        }

        let approval_workers =
            ApprovalWorkers::start(&[(owner.as_ref(), config.max_blocking_workers)])?;

        let root_files = if let Some(nfs_cfg) = &config.nfs_root {
            let files = owner.filesystem(DatasetId(nfs_cfg.dataset), nfs_cfg.create)?;
            files.suspend_reclamation();
            if nfs_cfg.root_mode.is_some()
                || nfs_cfg.root_uid.is_some()
                || nfs_cfg.root_gid.is_some()
            {
                files
                    .setattr(
                        files.root(),
                        &filesystem::model::SetAttributes {
                            mode: nfs_cfg.root_mode,
                            uid: nfs_cfg.root_uid,
                            gid: nfs_cfg.root_gid,
                            ..Default::default()
                        },
                    )
                    .map_err(|e| Error::Backend(Box::new(e)))?;
            }
            Some(files)
        } else {
            None
        };

        let uploads = StateUploadActivity::open(owner.as_ref())?;
        let catalog = Catalog::open(owner.clone(), &config, root_files.clone(), uploads.clone())?;

        // Build scoped object services.
        let local_objects =
            owner.user_objects_with_threshold(config.storage.small_object_threshold_bytes)?;
        let shared_root = root_files
            .as_ref()
            .map(|files| -> Result<_> {
                let svc: Arc<dyn ObjectService> =
                    Arc::new(objects::FileObjects::new(files.clone())?);
                Ok((files.dataset_id(), svc))
            })
            .transpose()?;
        let user_router: Arc<dyn ObjectService> = Arc::new(UserObjectRouter {
            ordinary: local_objects,
            shared: shared_root,
        });
        let admitted_user: Arc<dyn ObjectService> = Arc::new(AdmittedObjects {
            catalog: catalog.clone(),
            inner: user_router,
        });
        let user_objects: Arc<dyn ObjectService> = Arc::new(node::LocalObjects::new(Arc::new(
            node::Owner::new(admitted_user),
        )));
        let s3_parts = owner.tenant_protocol_objects("s3-parts")?;
        let web_parts = owner.tenant_protocol_objects("web-multipart-parts")?;
        let registry_objects = owner.protocol_objects("registry")?;

        let object_services = ObjectServices::scoped()
            .with_scope("user", user_objects)
            .with_scope("tenant:s3-parts", s3_parts)
            .with_scope("tenant:web-multipart-parts", web_parts)
            .with_scope("protocol:registry", registry_objects);

        // Cached state namespace resolver.
        let state_owner = owner.clone();
        let state_cache: Arc<Mutex<BTreeMap<String, Arc<dyn StateStore>>>> =
            Arc::new(Mutex::new(BTreeMap::new()));
        let state_services = StateServices::new().with_resolver(Arc::new(move |ns: &str| {
            let mut cache = state_cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = cache.get(ns) {
                return Ok(existing.clone());
            }
            let opened = state_owner.protocol_records(ns)?;
            if cache.len() >= MAX_CACHED_STATE_NAMESPACES {
                cache.clear();
            }
            cache.insert(ns.to_owned(), opened.clone());
            Ok(opened)
        }));

        // Files resolver + catalog admission hook.
        let files_catalog = catalog.clone();
        let admit_catalog = catalog.clone();
        let mut files_services = FilesServices::new()
            .with_resolver(Arc::new(move |dataset| files_catalog.files_port(dataset)))
            .with_admission(Arc::new(move |dataset| admit_catalog.enter(dataset)));
        if let Some(root) = &root_files {
            files_services = files_services.with_default(root.clone());
        }

        let catalog_services = CatalogServices::new(catalog.clone()).with_upload_activity(uploads);

        let replica_id = config
            .replication
            .as_ref()
            .map(|r| r.replica_id)
            .or(config.replica_id)
            .unwrap_or_else(|| derive_replica_id(pool_id, &config.node_id));

        let online_gc = Arc::new(pool::gc::OnlineGcEngine::for_runtime(
            owner.runtime().clone(),
            config.gc.to_online_gc_config(),
        )?);

        let admin = Arc::new(AgentAdminService {
            node_id: config.node_id.clone(),
            rack: config.rack.clone(),
            replica_id,
            pool_id_hex: encode_hex(&pool_id),
            pool: owner.clone(),
            store: owner.raw_store(),
            online_gc: online_gc.clone(),
            replication: replication.clone(),
            join_candidates: config.join_candidates.clone(),
            started: Instant::now(),
            node_state: RwLock::new(NodeState::Active),
            rpc_addr: RwLock::new(config.rpc_bind.to_string()),
            metrics_addr: RwLock::new(config.metrics_bind.map(|a| a.to_string())),
            heartbeat_wake: heartbeat_wake.clone(),
        });

        let mut services = MultiplexServices::default()
            .with_objects(object_services)
            .with_state(state_services)
            .with_files(files_services)
            .with_catalog(catalog_services)
            .with_agent_admin(admin.clone());

        // Block owner + BlockAdmin.
        let mut block_handle_slot = None;
        if let Some(block_cfg) = &config.block {
            let cold = block_cfg.cold.as_ref().map(|c| c.resolve()).transpose()?;
            let block_handle = BlockHandle::open(
                owner.as_ref(),
                ShardId(block_cfg.shard),
                cold,
                block_cfg.standalone_attachment_recovery,
            )?;
            let local_writer = block_cfg
                .local_writer
                .as_deref()
                .map(parse_hex16)
                .transpose()?;
            services = services.with_block(BlockServices {
                owner: block_handle.block_owner(),
                local_writer: if tls_tuple.is_some() {
                    None
                } else {
                    local_writer
                },
            });
            if tls_tuple.is_some() {
                let block_admin_peer = if let Some(admin_id) = block_cfg.admin_identity.as_deref() {
                    BlockAdminPeer {
                        identity: parse_hex16(admin_id)?,
                        owner: block_handle.block_admin(),
                        input_reserved: true,
                    }
                } else {
                    BlockAdminPeer::role_authorized(block_handle.block_admin(), true)
                };
                services = services.with_block_admin(block_admin_peer);
            }
            block_handle_slot = Some(block_handle);
        }

        if let Some(repl) = &replication {
            services = services
                .with_quorum(repl.quorum_service())
                .with_shards(repl.shard_service());
        }

        let store_for_mem = owner.raw_store();
        let mut server_cfg = if tls_tuple.is_some() {
            let mut cfg = ServerConfig::mtls(config.rpc_bind);
            if let Some(ref tok) = bearer_token {
                cfg.auth_mode = AuthMode::MtlsAndBearer;
                cfg.token = tok.to_string();
            }
            cfg
        } else {
            let tok = bearer_token
                .as_deref()
                .map(String::as_str)
                .ok_or(Error::InvalidArgument(
                    "loopback gamja-agent requires bearer token",
                ))?;
            let mut cfg = ServerConfig::loopback(config.rpc_bind.port(), tok);
            cfg.bind = config.rpc_bind;
            cfg
        };
        server_cfg.allow_console_admin = config.allow_console_admin;
        server_cfg.max_workers = (config.max_blocking_workers * 2).clamp(4, 32);
        server_cfg.max_connections = 128;
        server_cfg.node_credits = credits;
        server_cfg.memory_reserve = Some(Arc::new(move |bytes| {
            Ok(Box::new(store_for_mem.reserve_memory(bytes)?))
        }));

        if let Some(repl) = &replication {
            repl.startup_follower_catchup()?;
        }

        let server = if let Some((ca, cert, key)) = tls_tuple {
            start_multiplex_tls(server_cfg, services, cert, key, ca)?
        } else {
            start_multiplex(server_cfg, services)?
        };
        let rpc_addr = server.address();
        let rpc_metrics: Arc<RpcMetrics> = server.rpc_metrics();
        let advertised = config
            .advertise_addr
            .clone()
            .unwrap_or_else(|| rpc_addr.to_string());
        admin.set_rpc_addr(advertised);
        *server_slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(server);

        let healer = match &replication {
            Some(repl) => repl
                .sweep_interval()
                .map(|interval| HealerWorker::start(repl.clone(), &owner.raw_store(), interval))
                .transpose()?,
            None => None,
        };
        let auto_seal_worker = match &replication {
            Some(repl) => repl
                .auto_seal_interval()
                .map(|interval| AutoSealWorker::start(repl.clone(), &owner.raw_store(), interval))
                .transpose()?,
            None => None,
        };
        let orphan_gc_worker = match &replication {
            Some(repl) => repl
                .orphan_scrub_interval()
                .map(|interval| OrphanGcWorker::start(repl.clone(), &owner.raw_store(), interval))
                .transpose()?,
            None => None,
        };

        let metrics = if let Some(metrics_bind) = config.metrics_bind {
            let admin_for_metrics = admin.clone();
            let store_for_metrics = owner.raw_store();
            let rpc_for_metrics = rpc_metrics.clone();
            let handle = start_metrics_server(
                metrics_bind,
                Arc::new(move || {
                    let telemetry = admin_for_metrics.telemetry().ok();
                    let fenced = store_for_metrics.is_fenced()
                        || telemetry
                            .as_ref()
                            .and_then(|t| t.status.replication.as_ref())
                            .is_some_and(|r| r.fenced);
                    let node_state = telemetry.as_ref().map_or_else(
                        || admin_for_metrics.current_node_state(),
                        |t| t.status.node_state,
                    );
                    MetricsSnapshot {
                        ready: !fenced && node_state != NodeState::Maintenance,
                        fenced,
                        node_state,
                        telemetry,
                        rpc: Some(rpc_for_metrics.snapshot()),
                    }
                }),
            )?;
            let bound = handle.address();
            admin.set_metrics_addr(Some(bound.to_string()));
            Some(handle)
        } else {
            None
        };
        let metrics_addr = metrics.as_ref().map(MetricsServerHandle::address);

        // Background 5s heartbeat thread when enrolled with gamja-controller.
        let heartbeat_stop = Arc::new(AtomicBool::new(false));
        let heartbeat_thread = if let Some(ctrl) = bootstrap_handle
            .as_ref()
            .and_then(|h| h.controller().cloned())
        {
            let hb_admin = admin.clone();
            let hb_stop = heartbeat_stop.clone();
            let hb_wake = heartbeat_wake.clone();
            let interval = Duration::from_millis(config.heartbeat_interval_ms);
            // Send first heartbeat synchronously (best-effort) so discovery sees the agent immediately.
            if let Ok(status) = hb_admin.status() {
                let _ = ctrl.heartbeat(&HeartbeatRequest { status });
            }
            Some(
                thread::Builder::new()
                    .name("gamja-agent-hb".into())
                    .spawn(move || heartbeat_loop(ctrl, hb_admin, hb_stop, hb_wake, interval))?,
            )
        } else {
            None
        };

        // Background catalog retirement & share orphan maintenance thread.
        let maintenance_stop = Arc::new((Mutex::new(false), Condvar::new()));
        let maint_stop = maintenance_stop.clone();
        let maint_catalog = catalog.clone();
        let maint_root = root_files.clone();
        let maintenance_thread = Some(
            thread::Builder::new()
                .name("gamja-agent-maint".into())
                .spawn(move || maintenance_loop(maint_catalog, maint_root, maint_stop))?,
        );

        // Bounded background non-blocking epoch-guarded online GC thread (`gamja-online-gc`).
        let online_gc_stop = Arc::new((Mutex::new(false), Condvar::new()));
        let online_gc_thread = if config.gc.interval_secs > 0 {
            let gc_lease = owner
                .raw_store()
                .reserve_memory(ONLINE_GC_WORKER_STATE_BYTES)?;
            let gc_engine = online_gc.clone();
            let gc_stop = online_gc_stop.clone();
            let interval = Duration::from_secs(config.gc.interval_secs);
            Some(
                thread::Builder::new()
                    .name("gamja-online-gc".into())
                    .spawn(move || online_gc_loop(gc_engine, gc_stop, interval, gc_lease))?,
            )
        } else {
            None
        };

        Ok(Self {
            node_id: config.node_id,
            pool_id,
            replica_id,
            rpc_addr,
            metrics_addr,
            drain_timeout: Duration::from_secs(config.drain_timeout_seconds),
            pool: Some(owner),
            catalog: Some(catalog),
            root_files,
            block_handle: block_handle_slot,
            admin,
            replication,
            healer,
            auto_seal_worker,
            orphan_gc_worker,
            approval_workers: Some(approval_workers),
            server_slot,
            metrics,
            bootstrap: bootstrap_handle,
            heartbeat_stop,
            heartbeat_wake,
            heartbeat_thread,
            maintenance_stop,
            maintenance_thread,
            online_gc_stop,
            online_gc_thread,
        })
    }

    pub fn node_id(&self) -> &str {
        &self.node_id
    }

    pub fn pool_id(&self) -> [u8; 16] {
        self.pool_id
    }

    pub fn pool_id_hex(&self) -> String {
        encode_hex(&self.pool_id)
    }

    pub fn replica_id(&self) -> ReplicaId {
        self.replica_id
    }

    pub fn rpc_addr(&self) -> SocketAddr {
        self.rpc_addr
    }

    pub fn metrics_addr(&self) -> Option<SocketAddr> {
        self.metrics_addr
    }

    pub fn agent_admin(&self) -> Arc<AgentAdminService> {
        self.admin.clone()
    }

    pub fn raw_store(&self) -> Option<Arc<volume::Store>> {
        self.pool.as_ref().map(|owner| owner.raw_store())
    }

    pub fn online_gc_snapshot(&self) -> pool::gc::OnlineGcSnapshot {
        self.admin.online_gc_snapshot()
    }

    pub fn cold_stats(&self) -> Option<pool::block::ColdStats> {
        self.block_handle.as_ref().and_then(BlockHandle::cold_stats)
    }

    pub fn seal_segment_bytes(
        &self,
        segment: SegmentId,
        bytes: &[u8],
        scheme: Option<ErasureScheme>,
    ) -> Result<StripeManifest> {
        let repl = self
            .replication
            .as_ref()
            .ok_or_else(|| Error::Conflict("replication is not enabled on this agent".into()))?;
        repl.seal_segment_bytes(segment, bytes, scheme)
    }

    pub fn auto_seal_stats(&self) -> Option<contracts::replication::AutoSealStats> {
        self.replication.as_ref().map(|r| r.auto_seal_stats())
    }

    pub fn orphan_gc_stats(&self) -> Option<contracts::replication::OrphanShardGcStats> {
        self.replication.as_ref().map(|r| r.orphan_gc_stats())
    }

    pub fn trigger_auto_seal(&self) -> Result<pool::replication::AutoSealReport> {
        let repl = self
            .replication
            .as_ref()
            .ok_or_else(|| Error::Conflict("replication is not enabled on this agent".into()))?;
        repl.trigger_auto_seal()
    }

    pub fn trigger_orphan_gc(&self) -> Result<OrphanGcTickReport> {
        let repl = self
            .replication
            .as_ref()
            .ok_or_else(|| Error::Conflict("replication is not enabled on this agent".into()))?;
        repl.trigger_orphan_gc()
    }

    pub fn retire_stripe(
        &self,
        segment: SegmentId,
    ) -> Result<pool::replication::RetireStripeReport> {
        let repl = self
            .replication
            .as_ref()
            .ok_or_else(|| Error::Conflict("replication is not enabled on this agent".into()))?;
        repl.retire_stripe(segment)
    }

    pub fn local_shards(&self) -> Option<Arc<pool::replication::LocalShardStore>> {
        self.replication.as_ref().map(|r| r.local_shards().clone())
    }

    pub fn pool_runtime(&self) -> Option<Arc<pool::approval::Runtime>> {
        self.pool.as_ref().map(|owner| owner.runtime().clone())
    }

    pub fn fatal_error(&self) -> Option<Error> {
        if self
            .approval_workers
            .as_ref()
            .is_some_and(ApprovalWorkers::has_failed)
        {
            return Some(Error::OutcomeUnknown(
                "shared approval worker stopped; reopen the Store".into(),
            ));
        }
        if let Ok(guard) = self.server_slot.lock()
            && guard.as_ref().is_some_and(ServerHandle::is_finished)
        {
            return Some(Error::ResourceExhausted(
                "agent multiplexed RPC server stopped unexpectedly".into(),
            ));
        }
        None
    }

    /// Deterministic clean shutdown drain:
    /// 1. Flip `/readyz` -> 503 & transition state to `Draining`
    /// 2. Stop heartbeat, self-healer, and catalog maintenance
    /// 3. Drain & shut down `:7000` multiplexed RPC listener
    /// 4. Drain `ApprovalWorkers`
    /// 5. Shut down `ReplicationCluster` coordinator and drop all store refs
    /// 6. `Owner::drain_arc_for_maintenance`
    /// 7. Stop bootstrap workers and `:9090` metrics server
    pub fn shutdown(mut self) -> Result<()> {
        self.shutdown_inner()
    }

    fn shutdown_inner(&mut self) -> Result<()> {
        let mut failure = None;
        let deadline = Instant::now() + self.drain_timeout;

        self.admin.set_state_local(NodeState::Draining);
        if let Some(metrics) = &self.metrics {
            metrics.set_ready(false);
        }
        if let Some(catalog) = &self.catalog {
            catalog.suspend_reclamation();
        }
        if let Some(root) = &self.root_files {
            root.suspend_reclamation();
        }

        // Stop heartbeat thread.
        self.heartbeat_stop.store(true, Ordering::Release);
        if let Ok(mut pending) = self.heartbeat_wake.0.lock() {
            *pending = true;
            self.heartbeat_wake.1.notify_all();
        }
        if let Some(handle) = self.heartbeat_thread.take() {
            let _ = handle.join();
        }

        // Stop catalog maintenance thread.
        if let Ok(mut stopped) = self.maintenance_stop.0.lock() {
            *stopped = true;
            self.maintenance_stop.1.notify_all();
        }
        if let Some(handle) = self.maintenance_thread.take() {
            let _ = handle.join();
        }

        // Stop & join background online GC worker cleanly before closing ingress and draining Store.
        self.admin.online_gc.request_stop();
        if let Ok(mut stopped) = self.online_gc_stop.0.lock() {
            *stopped = true;
            self.online_gc_stop.1.notify_all();
        }
        if let Some(handle) = self.online_gc_thread.take() {
            let _ = handle.join();
        }

        // Stop replication auto-sealer, orphan shard GC, and self-healer cleanly before closing RPC ingress.
        if let Some(repl) = &self.replication {
            repl.request_auto_seal_stop();
        }
        if let Some(mut worker) = self.auto_seal_worker.take() {
            worker.stop();
        }
        if let Some(mut worker) = self.orphan_gc_worker.take() {
            worker.stop();
        }
        if let Some(mut healer) = self.healer.take() {
            healer.stop();
        }

        // Stop :7000 multiplexed RPC server so no new operations enter the Pool.
        let server = self
            .server_slot
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(server) = server {
            capture(&mut failure, server.shutdown());
        }

        // Stop bootstrap workers & :9090 metrics server BEFORE dropping Owner so metrics cannot
        // hold Arc<Owner> references during Owner::drain_arc_for_maintenance.
        if let Some(boot) = self.bootstrap.take() {
            boot.shutdown();
        }
        if let Some(metrics) = self.metrics.take() {
            capture(&mut failure, metrics.shutdown());
        }

        drop(self.block_handle.take());
        drop(self.root_files.take());
        drop(self.catalog.take());

        if let Some(mut workers) = self.approval_workers.take() {
            capture(&mut failure, workers.shutdown());
        }
        if let Some(repl) = self.replication.take() {
            repl.shutdown_coordinator();
            drop(repl);
        }

        // Drain the primary Pool owner cleanly (note `self.admin` still holds an Arc<Owner>, so
        // only drain via `drain_arc_for_maintenance` when refcount allows, otherwise `pool.drain`).
        if let Some(owner) = self.pool.take() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            capture(
                &mut failure,
                owner
                    .raw_store()
                    .drain(remaining.max(Duration::from_secs(1)))
                    .map(|_| ()),
            );
            drop(owner);
        }

        failure.map_or(Ok(()), Err)
    }
}

impl Drop for AgentNode {
    fn drop(&mut self) {
        if self.pool.is_some()
            || self.metrics.is_some()
            || self.bootstrap.is_some()
            || self.heartbeat_thread.is_some()
            || self.maintenance_thread.is_some()
            || self.online_gc_thread.is_some()
            || self.auto_seal_worker.is_some()
            || self.orphan_gc_worker.is_some()
        {
            let _ = self.shutdown_inner();
        }
    }
}

fn heartbeat_loop(
    controller: ControllerClient,
    admin: Arc<AgentAdminService>,
    stop: Arc<AtomicBool>,
    wake: Arc<(Mutex<bool>, Condvar)>,
    interval: Duration,
) {
    let (lock, cvar) = &*wake;
    while !stop.load(Ordering::Acquire) {
        if let Ok(mut pending) = lock.lock() {
            if !*pending {
                let (guard, _) = match cvar.wait_timeout(pending, interval) {
                    Ok(r) => r,
                    Err(_) => break,
                };
                pending = guard;
            }
            *pending = false;
        }
        if stop.load(Ordering::Acquire) {
            break;
        }
        if let Ok(status) = admin.status() {
            let _ = controller.heartbeat(&HeartbeatRequest { status });
        }
    }
}

fn maintenance_loop(
    catalog: Arc<Catalog>,
    root_files: Option<Arc<pool::Files>>,
    stop: Arc<(Mutex<bool>, Condvar)>,
) {
    let (lock, cvar) = &*stop;
    let mut share_cursors: BTreeMap<u32, Option<u64>> = BTreeMap::new();
    let mut root_cursor: Option<u64> = None;
    let mut idx = 0usize;
    loop {
        if let Ok(guard) = lock.lock() {
            if *guard {
                break;
            }
            let (guard, _) = match cvar.wait_timeout(guard, Duration::from_secs(1)) {
                Ok(r) => r,
                Err(_) => break,
            };
            if *guard {
                break;
            }
        } else {
            break;
        }
        let _ = catalog.retire_step();
        if let Ok(shares) = catalog.containers(ContainerKind::Share) {
            share_cursors.retain(|slot, _| shares.iter().any(|c| c.slot == *slot));
            let managed: Vec<_> = shares.into_iter().filter(|c| c.slot != 0).collect();
            if !managed.is_empty() {
                let c = &managed[idx % managed.len()];
                idx = idx.wrapping_add(1);
                if let Ok(_lease) = catalog.enter(DatasetId(c.dataset))
                    && let Ok(fs) = catalog.filesystem(c)
                {
                    let cursor = share_cursors.get(&c.slot).copied().flatten();
                    let _ = fs.reconcile();
                    fs.resume_reclamation();
                    if let Ok(next) = fs.reap_orphans(cursor, 32) {
                        share_cursors.insert(c.slot, next);
                    }
                }
            }
        }
        if let Some(root) = &root_files {
            let _ = root.reconcile();
            root.resume_reclamation();
            if let Ok(next) = root.reap_orphans(root_cursor, 32) {
                root_cursor = next;
            }
        }
    }
    catalog.suspend_reclamation();
    if let Some(root) = &root_files {
        root.suspend_reclamation();
    }
}

fn online_gc_loop(
    engine: Arc<pool::gc::OnlineGcEngine>,
    stop: Arc<(Mutex<bool>, Condvar)>,
    interval: Duration,
    _lease: volume::budget::MemoryLease,
) {
    let (lock, cvar) = &*stop;
    loop {
        let guard = match lock.lock() {
            Ok(g) => g,
            Err(_) => break,
        };
        if *guard {
            break;
        }
        let (guard, wait_res) = match cvar.wait_timeout(guard, interval) {
            Ok(r) => r,
            Err(_) => break,
        };
        if *guard {
            break;
        }
        drop(guard);
        if !wait_res.timed_out() {
            continue;
        }
        if let Err(err) = engine.try_run_once(OnlineGcRequest::default()) {
            eprintln!("gamja-agent: background online GC sweep skipped: {err}");
        }
    }
}

fn capture(failure: &mut Option<Error>, result: Result<()>) {
    if let Err(error) = result
        && failure.is_none()
    {
        *failure = Some(error);
    }
}

#[cfg(target_os = "linux")]
fn process_rss_bytes() -> Option<u64> {
    use std::io::Read;
    let mut value = String::new();
    std::fs::File::open("/proc/self/status")
        .ok()?
        .take(16 * 1024)
        .read_to_string(&mut value)
        .ok()?;
    let line = value.lines().find(|line| line.starts_with("VmRSS:"))?;
    let mut parts = line.split_whitespace();
    parts.next()?;
    let kib = parts.next()?.parse::<u64>().ok()?;
    if parts.next()? != "kB" {
        return None;
    }
    kib.checked_mul(1024)
}

#[cfg(not(target_os = "linux"))]
fn process_rss_bytes() -> Option<u64> {
    None
}
