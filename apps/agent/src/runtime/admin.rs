use super::maintenance::ActiveMaintenanceTracker;
use crate::{config::encode_hex, lifecycle::ReplicationCluster, table_runtime::TableRuntime};
use arc_swap::{ArcSwap, ArcSwapOption};
use contracts::{
    agent::{
        AgentAdmin, AgentStatus, AgentTelemetry, CapacityAnalysisDto, DeviceOpOutcome,
        DeviceOpRequest, DeviceTelemetry, DiskGcStats, ElasticMemoryStats, IoTelemetryCounters,
        MaintenanceKind, NodeState, NodeStateRequest, OnlineGcReport, OnlineGcRequest,
        PromoteTermReply, PromoteTermRequest, SealSegmentReport, SealSegmentRequest, StepDownReply,
        StepDownRequest, StoreActivity,
    },
    replication::{AuthorityTerm, ReconcileReport, ReplicaId, ReplicaRole, ReplicationStatus},
    table::TableTelemetrySummary,
};
use gateway_kit::ShutdownSignal;
use model::{Error, MutexExt, Result};
use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU32, Ordering},
    },
    time::{Instant, SystemTime, UNIX_EPOCH},
};
use transport::RpcMetrics;

/// Live implementation of [`AgentAdmin`] backed by local `pool::approval::Owner` & `volume::Store`.
pub struct AgentAdminService {
    pub(super) node_id: String,
    pub(super) rack: String,
    pub(super) replica_id: ReplicaId,
    pub(super) pool_id_hex: String,
    pub(super) zone: Option<String>,
    pub(super) media_class: Option<String>,
    pub(super) tier_role: Option<String>,
    pub(super) labels: BTreeMap<String, String>,
    pub(super) primary_affinity: Option<u8>,
    pub(super) pool: Arc<pool::approval::Owner>,
    pub(super) store: Arc<volume::Store>,
    pub(super) online_gc: Arc<pool::gc::OnlineGcEngine>,
    pub(super) replication: Option<Arc<ReplicationCluster>>,
    pub(super) maintenance: Arc<ActiveMaintenanceTracker>,
    pub(super) join_candidates: Vec<PathBuf>,
    pub(super) started: Instant,
    pub(super) node_state: ArcSwap<NodeState>,
    pub(super) node_state_lock: Mutex<()>,
    pub(super) rpc_addr: ArcSwap<String>,
    pub(super) metrics_addr: ArcSwapOption<String>,
    pub(super) heartbeat_wake: ShutdownSignal,
    pub(super) scrub_iops_limit: AtomicU32,
}

impl AgentAdminService {
    pub(super) fn set_rpc_addr(&self, addr: String) {
        self.rpc_addr.store(Arc::new(addr));
    }

    pub(super) fn set_metrics_addr(&self, addr: Option<String>) {
        self.metrics_addr.store(addr.map(Arc::new));
    }

    pub(super) fn node_id(&self) -> &str {
        &self.node_id
    }

    pub(super) fn wake_heartbeat(&self) {
        self.heartbeat_wake.wake();
    }

    pub fn current_node_state(&self) -> NodeState {
        **self.node_state.load()
    }

    pub fn set_state_local(&self, state: NodeState) {
        {
            let _guard = self.node_state_lock.lock_or_recover();
            self.node_state.store(Arc::new(state));
        }
        self.wake_heartbeat();
    }

    pub(super) fn sync_desired_state(&self, desired: NodeState) {
        if self.store.is_fenced() && desired != NodeState::Fenced {
            return;
        }
        if **self.node_state.load() == desired {
            return;
        }
        let _guard = self.node_state_lock.lock_or_recover();
        if **self.node_state.load() != desired {
            self.node_state.store(Arc::new(desired));
        }
    }

    pub(super) fn set_scrub_iops_limit(&self, limit: Option<u32>) {
        self.scrub_iops_limit
            .store(limit.unwrap_or(0), Ordering::Release);
    }

    pub fn online_gc_snapshot(&self) -> pool::gc::OnlineGcSnapshot {
        self.online_gc.snapshot()
    }

    pub(super) fn build_heartbeat_request(
        &self,
        status: AgentStatus,
    ) -> contracts::controller::HeartbeatRequest {
        contracts::controller::HeartbeatRequest {
            in_flight_maintenance: status.in_flight_maintenance.clone(),
            status,
            zone: self.zone.clone(),
            media_class: self.media_class.clone(),
            tier_role: self.tier_role.clone(),
            labels: self.labels.clone(),
            primary_affinity: self.primary_affinity,
        }
    }

    fn resolve_replication_view(&self, repl_status: Option<&ReplicationStatus>) -> ReplicationView {
        if let Some(r) = repl_status {
            ReplicationView {
                role: r.role,
                group_id: Some(r.group),
                last_term: r.term,
                last_order: r.committed_order.max(r.applied_order),
                committed_order: r.committed_order,
                applied_order: r.applied_order,
            }
        } else {
            let runtime = self.pool.runtime();
            let last_order = runtime.last_order();
            ReplicationView {
                role: ReplicaRole::Standalone,
                group_id: None,
                last_term: AuthorityTerm(runtime.last_term()),
                last_order,
                committed_order: last_order,
                applied_order: last_order,
            }
        }
    }

    fn build_telemetry(&self) -> Result<AgentTelemetry> {
        let stats = self.store.probe_stats()?;
        let mem = self.store.memory_telemetry();
        let activity = self.store.activity();
        let io_raw = self.store.telemetry();
        let gc_snap = self.online_gc.snapshot();
        let reusable_free = self.store.reusable_free_segments();
        let repl_status = self.replication.as_ref().map(|r| r.status()).transpose()?;

        let (devices, capacity_bytes, committed_bytes) = collect_device_telemetry(stats.devices);
        let is_fenced = self.store.is_fenced()
            || stats.fenced
            || repl_status.as_ref().is_some_and(|r| r.fenced);
        let node_state = if is_fenced {
            NodeState::Fenced
        } else {
            self.current_node_state()
        };
        let repl_view = self.resolve_replication_view(repl_status.as_ref());

        let status = AgentStatus {
            replica_id: self.replica_id,
            pool_id: self.pool_id_hex.clone(),
            node_id: self.node_id.clone(),
            rack: self.rack.clone(),
            node_state,
            role: repl_view.role,
            group_id: repl_view.group_id,
            last_term: repl_view.last_term,
            last_order: repl_view.last_order,
            committed_order: repl_view.committed_order,
            applied_order: repl_view.applied_order,
            generation: stats.generation,
            uptime_secs: self.started.elapsed().as_secs(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
            disk: build_disk_gc_stats(
                capacity_bytes,
                committed_bytes,
                reusable_free,
                stats.append_only,
                &gc_snap,
            ),
            memory: build_elastic_memory_stats(&mem),
            replication: repl_status,
            activity: StoreActivity {
                transactions: activity.transactions,
                journal_appends: activity.journal_appends,
                journal_waiters: activity.journal_waiters,
                read_views: activity.read_views,
                write_waiters: activity.write_waiters,
                draining: activity.draining || node_state == NodeState::Draining,
            },
            rpc_addr: (**self.rpc_addr.load()).clone(),
            metrics_addr: self.metrics_addr.load().as_deref().cloned(),
            in_flight_maintenance: self.maintenance.snapshot(),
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
            table: None,
        })
    }
}

struct ReplicationView {
    role: ReplicaRole,
    group_id: Option<contracts::replication::ReplicaGroupId>,
    last_term: AuthorityTerm,
    last_order: u64,
    committed_order: u64,
    applied_order: u64,
}

fn device_state_label(observed_capacity: u64, capacity: u64) -> &'static str {
    if observed_capacity == 0 {
        "unreachable"
    } else if observed_capacity < capacity {
        "shrunk"
    } else if observed_capacity > capacity {
        "growth_detected"
    } else {
        "ready"
    }
}

fn collect_device_telemetry(
    raw_devices: Vec<volume::device::DeviceStats>,
) -> (Vec<DeviceTelemetry>, u64, u64) {
    let mut capacity_bytes = 0u64;
    let mut committed_bytes = 0u64;
    let mut devices = Vec::with_capacity(raw_devices.len());
    for d in raw_devices {
        capacity_bytes = capacity_bytes.saturating_add(d.capacity);
        committed_bytes = committed_bytes.saturating_add(d.committed_tail.min(d.capacity));
        devices.push(DeviceTelemetry {
            id: d.id,
            uuid: encode_hex(&d.uuid),
            path: Some(d.path.to_string_lossy().into_owned()),
            error: d.probe_error,
            kind: if d.image { "image" } else { "block" }.into(),
            state: device_state_label(d.observed_capacity, d.capacity).into(),
            capacity_bytes: d.capacity,
            observed_capacity_bytes: d.observed_capacity,
            committed_bytes: d.committed_tail,
            pending_bytes: d.append_tail.saturating_sub(d.committed_tail),
            logical_sector_bytes: d.logical_sector,
            physical_sector_bytes: d.physical_sector,
        });
    }
    (devices, capacity_bytes, committed_bytes)
}

fn build_disk_gc_stats(
    capacity_bytes: u64,
    committed_bytes: u64,
    reusable_free: u64,
    append_only: bool,
    gc_snap: &pool::gc::OnlineGcSnapshot,
) -> DiskGcStats {
    DiskGcStats {
        capacity_bytes,
        committed_bytes,
        reusable_bytes: reusable_free.saturating_mul(volume::SEGMENT_BYTES),
        unallocated_bytes: capacity_bytes.saturating_sub(committed_bytes),
        append_only,
        oldest_pinned_snapshot_age_secs: gc_snap.oldest_pinned_snapshot_age_secs,
        pending_free_segments: gc_snap.pending_free_segments,
        gc_runs_total: gc_snap.runs_total,
        gc_reclaimed_bytes_total: gc_snap.reclaimed_bytes_total,
        gc_adaptive_threshold_percent: gc_snap.adaptive_threshold_tier.live_ratio_threshold_pct(),
    }
}

fn build_elastic_memory_stats(mem: &volume::MemoryTelemetry) -> ElasticMemoryStats {
    ElasticMemoryStats {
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
        let _maint = (!request.dry_run).then(|| self.maintenance.enter(MaintenanceKind::OnlineGc));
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
            let _guard = self.node_state_lock.lock_or_recover();
            if !self.store.is_fenced() && **self.node_state.load() == NodeState::Fenced {
                self.node_state.store(Arc::new(NodeState::Active));
            }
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

/// Decorator around [`AgentAdminService`] that enriches authenticated `/v1/agent/telemetry`
/// responses with live [`TableTelemetrySummary`] from [`TableRuntime`] and `:7000` [`RpcMetrics`].
pub(super) struct TableTelemetryAgentAdmin {
    inner: Arc<AgentAdminService>,
    table_runtime: Arc<TableRuntime>,
    rpc_metrics: ArcSwapOption<RpcMetrics>,
}

impl TableTelemetryAgentAdmin {
    pub(super) fn new(inner: Arc<AgentAdminService>, table_runtime: Arc<TableRuntime>) -> Self {
        Self {
            inner,
            table_runtime,
            rpc_metrics: ArcSwapOption::empty(),
        }
    }

    pub(super) fn attach_rpc_metrics(&self, rpc_metrics: Arc<RpcMetrics>) {
        self.rpc_metrics.store(Some(rpc_metrics));
    }
}

impl AgentAdmin for TableTelemetryAgentAdmin {
    fn status(&self) -> Result<AgentStatus> {
        self.inner.status()
    }

    fn telemetry(&self) -> Result<AgentTelemetry> {
        let mut telemetry = self.inner.telemetry()?;
        let rpc_table = self
            .rpc_metrics
            .load()
            .as_deref()
            .map_or_else(TableTelemetrySummary::default, RpcMetrics::table_snapshot);
        telemetry.table = Some(self.table_runtime.telemetry_snapshot(rpc_table));
        Ok(telemetry)
    }

    fn replication_status(&self) -> Result<Option<ReplicationStatus>> {
        self.inner.replication_status()
    }

    fn trigger_online_gc(&self, request: OnlineGcRequest) -> Result<OnlineGcReport> {
        self.inner.trigger_online_gc(request)
    }

    fn trigger_reconcile(&self) -> Result<ReconcileReport> {
        self.inner.trigger_reconcile()
    }

    fn set_node_state(&self, request: NodeStateRequest) -> Result<NodeState> {
        self.inner.set_node_state(request)
    }

    fn planned_step_down(&self, request: StepDownRequest) -> Result<StepDownReply> {
        self.inner.planned_step_down(request)
    }

    fn promote_term(&self, request: PromoteTermRequest) -> Result<PromoteTermReply> {
        self.inner.promote_term(request)
    }

    fn seal_segment(&self, request: SealSegmentRequest) -> Result<SealSegmentReport> {
        self.inner.seal_segment(request)
    }

    fn analyze_capacity(&self) -> Result<CapacityAnalysisDto> {
        self.inner.analyze_capacity()
    }

    fn device_op(&self, request: DeviceOpRequest) -> Result<DeviceOpOutcome> {
        self.inner.device_op(request)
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
