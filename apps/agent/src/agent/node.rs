use super::{
    admin::AgentAdminService, capture, maintenance::ActiveMaintenanceTracker,
    shield::AgentShieldRuntime, telemetry_engine::AgentTelemetryEngine, tree::TreeSyncState,
};
use crate::{
    block::BlockHandle,
    catalog::Catalog,
    config::{ZeroKnobRuntimeTuning, encode_hex},
    lifecycle::{ApprovalWorkers, OrphanGcTickReport, ReplicationCluster},
    table_runtime::TableRuntime,
};
use contracts::{
    agent::{MaintenanceKind, NodeState},
    controller::TreePosition,
    replication::{ErasureScheme, ReplicaId, SegmentId, StripeManifest},
};
use model::{Error, Result};
use pool::{
    BitRotScrubber, DiskSpec, MicroStoreConfig, MicroStoreRouter, MicroStoreShard, ScrubReport,
};
use std::{
    net::SocketAddr,
    sync::{Arc, Mutex, RwLock},
    time::{Duration, Instant},
};
use transport::{BootstrapHandle, MetricsServerHandle, ServerHandle, TaskSupervisor};

/// Static network and cluster identity of an [`AgentNode`].
pub(super) struct AgentIdentity {
    pub(super) node_id: String,
    pub(super) pool_id: [u8; 16],
    pub(super) replica_id: ReplicaId,
    pub(super) rpc_addr: SocketAddr,
    pub(super) metrics_addr: Option<SocketAddr>,
}

/// Owned data-plane storage engines, catalogs, and replication handles.
pub(super) struct DataPlaneHandles {
    pub(super) pool: Option<Arc<pool::approval::Owner>>,
    pub(super) microstore_config: MicroStoreConfig,
    pub(super) microstore: RwLock<Option<Arc<MicroStoreRouter>>>,
    pub(super) catalog: Option<Arc<Catalog>>,
    pub(super) root_files: Option<Arc<pool::Files>>,
    pub(super) block_handle: Option<BlockHandle>,
    pub(super) table_runtime: Option<Arc<TableRuntime>>,
    pub(super) shield: Arc<AgentShieldRuntime>,
    pub(super) replication: Option<Arc<ReplicationCluster>>,
}

/// Lifecycle, supervision, telemetry, and server handles for an [`AgentNode`].
pub(super) struct RuntimeSupervision {
    pub(super) drain_timeout: Duration,
    pub(super) zero_knob: ZeroKnobRuntimeTuning,
    pub(super) scrubber: Arc<BitRotScrubber>,
    pub(super) maintenance: Arc<ActiveMaintenanceTracker>,
    pub(super) tree_state: Arc<TreeSyncState>,
    pub(super) telemetry_engine: Option<Arc<AgentTelemetryEngine>>,
    pub(super) admin: Arc<AgentAdminService>,
    pub(super) approval_workers: Option<ApprovalWorkers>,
    pub(super) server_slot: Arc<Mutex<Option<ServerHandle>>>,
    pub(super) metrics: Option<MetricsServerHandle>,
    pub(super) bootstrap: Option<BootstrapHandle>,
    pub(super) workers: TaskSupervisor,
}

/// Running standalone `gamja-agent` process/node handle.
pub struct AgentNode {
    pub(super) identity: AgentIdentity,
    pub(super) data: DataPlaneHandles,
    pub(super) runtime: RuntimeSupervision,
}

impl AgentNode {
    fn replication_ref(&self) -> Result<&Arc<ReplicationCluster>> {
        self.data
            .replication
            .as_ref()
            .ok_or_else(|| Error::Conflict("replication is not enabled on this agent".into()))
    }

    fn block_and_store(&self) -> Result<(Arc<volume::Store>, &BlockHandle)> {
        let store = self
            .raw_store()
            .ok_or_else(|| Error::Conflict("agent pool store is stopped".into()))?;
        let block = self.data.block_handle.as_ref().ok_or_else(|| {
            Error::Conflict("block handle is not configured on this agent".into())
        })?;
        Ok((store, block))
    }

    pub fn node_id(&self) -> &str {
        &self.identity.node_id
    }

    pub fn pool_id(&self) -> [u8; 16] {
        self.identity.pool_id
    }

    pub fn pool_id_hex(&self) -> String {
        encode_hex(&self.identity.pool_id)
    }

    pub fn replica_id(&self) -> ReplicaId {
        self.identity.replica_id
    }

    pub fn rpc_addr(&self) -> SocketAddr {
        self.identity.rpc_addr
    }

    pub fn metrics_addr(&self) -> Option<SocketAddr> {
        self.identity.metrics_addr
    }

    pub fn agent_admin(&self) -> Arc<AgentAdminService> {
        self.runtime.admin.clone()
    }

    pub fn raw_store(&self) -> Option<Arc<volume::Store>> {
        self.data.pool.as_ref().map(|owner| owner.raw_store())
    }

    pub fn online_gc_snapshot(&self) -> pool::gc::OnlineGcSnapshot {
        self.runtime.admin.online_gc_snapshot()
    }

    pub fn cold_stats(&self) -> Option<pool::block::ColdStats> {
        self.data
            .block_handle
            .as_ref()
            .and_then(BlockHandle::cold_stats)
    }

    pub fn seal_segment_bytes(
        &self,
        segment: SegmentId,
        bytes: &[u8],
        scheme: Option<ErasureScheme>,
    ) -> Result<StripeManifest> {
        self.replication_ref()?
            .seal_segment_bytes(segment, bytes, scheme)
    }

    pub fn auto_seal_stats(&self) -> Option<contracts::replication::AutoSealStats> {
        self.data.replication.as_ref().map(|r| r.auto_seal_stats())
    }

    pub fn orphan_gc_stats(&self) -> Option<contracts::replication::OrphanShardGcStats> {
        self.data.replication.as_ref().map(|r| r.orphan_gc_stats())
    }

    pub fn trigger_auto_seal(&self) -> Result<pool::replication::AutoSealReport> {
        self.replication_ref()?.trigger_auto_seal()
    }

    pub fn trigger_orphan_gc(&self) -> Result<OrphanGcTickReport> {
        self.replication_ref()?.trigger_orphan_gc()
    }

    pub fn retire_stripe(
        &self,
        segment: SegmentId,
    ) -> Result<pool::replication::RetireStripeReport> {
        self.replication_ref()?.retire_stripe(segment)
    }

    pub fn local_shards(&self) -> Option<Arc<pool::replication::LocalShardStore>> {
        self.data
            .replication
            .as_ref()
            .map(|r| r.local_shards().clone())
    }

    pub fn pool_runtime(&self) -> Option<Arc<pool::approval::Runtime>> {
        self.data.pool.as_ref().map(|owner| owner.runtime().clone())
    }

    pub fn table_runtime(&self) -> Option<Arc<TableRuntime>> {
        self.data.table_runtime.clone()
    }

    pub fn shield_detector(&self) -> &Arc<pool::shield::ShieldDetector> {
        self.data.shield.detector()
    }

    pub fn shield_runtime(&self) -> &Arc<AgentShieldRuntime> {
        &self.data.shield
    }

    pub fn subscribe_shield_events(
        &self,
    ) -> tokio::sync::broadcast::Receiver<contracts::events::CloudEvent> {
        self.data.shield.subscribe_events()
    }

    pub fn shield_events(&self) -> Vec<contracts::events::CloudEvent> {
        self.data.shield.recent_events()
    }

    pub fn attach_shield_event_sink(&self, sink: Arc<dyn super::shield::ShieldEventSink>) {
        self.data.shield.attach_event_sink(sink);
    }

    pub fn quarantine_principal(
        &self,
        record: contracts::security_shield::QuarantinedPrincipal,
    ) -> Result<()> {
        self.data.shield.quarantine().quarantine(record)
    }

    pub fn unquarantine_principal(
        &self,
        principal_id: &str,
    ) -> Option<contracts::security_shield::QuarantinedPrincipal> {
        self.data.shield.quarantine().unquarantine(principal_id)
    }

    pub fn is_quarantined(&self, principal_id: &str) -> bool {
        self.data.shield.quarantine().is_quarantined(principal_id)
    }

    pub fn shield_status(&self) -> contracts::security_shield::ShieldStatusReply {
        self.data.shield.status_reply()
    }

    pub fn branch_store(&self) -> Result<pool::branch::BranchStore> {
        let store = self
            .raw_store()
            .ok_or_else(|| Error::Conflict("agent pool store is stopped".into()))?;
        Ok(pool::branch::BranchStore::new(store))
    }

    pub fn block_owner(&self) -> Option<Arc<dyn contracts::block::BlockOwner>> {
        self.data
            .block_handle
            .as_ref()
            .map(BlockHandle::block_owner)
    }

    pub fn block_admin(&self) -> Option<Arc<dyn contracts::block::BlockAdmin>> {
        self.data
            .block_handle
            .as_ref()
            .map(BlockHandle::block_admin)
    }

    pub fn clone_volume_cow_branch(
        &self,
        volume: contracts::block::VolumeId,
        branch_id: contracts::branch::BranchId,
        as_of: Option<contracts::branch::AsOfPoint>,
    ) -> Result<pool::block::BlockBranchVolume> {
        let (store, block) = self.block_and_store()?;
        block.clone_volume_cow_branch(store, volume, branch_id, as_of)
    }

    pub fn open_volume_cow_branch(
        &self,
        volume: contracts::block::VolumeId,
        branch_id: contracts::branch::BranchId,
        as_of: Option<contracts::branch::AsOfPoint>,
    ) -> Result<pool::block::BlockBranchVolume> {
        let (store, block) = self.block_and_store()?;
        block.open_volume_cow_branch(store, volume, branch_id, as_of)
    }

    pub fn replication_cluster(&self) -> Option<&Arc<ReplicationCluster>> {
        self.data.replication.as_ref()
    }

    pub fn maintenance_tracker(&self) -> &Arc<ActiveMaintenanceTracker> {
        &self.runtime.maintenance
    }

    pub fn tree_state(&self) -> &Arc<TreeSyncState> {
        &self.runtime.tree_state
    }

    pub fn tree_position(&self) -> Option<TreePosition> {
        self.runtime.tree_state.position()
    }

    pub fn zero_knob_tuning(&self) -> &ZeroKnobRuntimeTuning {
        &self.runtime.zero_knob
    }

    pub fn telemetry_ring(&self) -> Option<&Arc<pool::TelemetryRingBuffer>> {
        self.runtime.telemetry_engine.as_ref().map(|t| t.ring())
    }

    pub fn telemetry_rollups(&self) -> Option<&Arc<pool::TelemetryRollupStore>> {
        self.runtime.telemetry_engine.as_ref().map(|t| t.rollups())
    }

    pub fn sample_telemetry_once(&self) -> Result<pool::DownsampleReport> {
        let engine = self
            .runtime
            .telemetry_engine
            .as_ref()
            .ok_or_else(|| Error::Conflict("telemetry engine is stopped".into()))?;
        engine.sample_once()
    }

    pub fn microstore_router(&self) -> Option<Arc<MicroStoreRouter>> {
        self.data
            .microstore
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn microstore_shard_for_key(&self, key: &[u8]) -> Option<Arc<MicroStoreShard>> {
        self.microstore_router().map(|r| r.shard_for_key(key))
    }

    pub fn microstore_shard_for_dataset(
        &self,
        id: model::DatasetId,
    ) -> Option<Arc<MicroStoreShard>> {
        self.microstore_router().map(|r| r.shard_for_dataset(id))
    }

    /// Dynamically attach a physical disk to the live [`MicroStoreRouter`] without downtime.
    pub fn add_microstore_disk(&self, disk: DiskSpec) -> Result<Vec<u32>> {
        if let Some(router) = self.microstore_router() {
            return router.add_disk(disk);
        }
        let mut guard = self
            .data
            .microstore
            .write()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(router) = guard.as_ref() {
            return router.add_disk(disk);
        }
        let router = Arc::new(MicroStoreRouter::open(
            self.data.microstore_config.clone(),
            vec![disk],
        )?);
        let ids = router.shards().iter().map(|s| s.shard_id).collect();
        *guard = Some(router);
        Ok(ids)
    }

    /// Execute one bounded `P2` idle bit-rot scrub pass across local extents and Tier 2 stripes.
    pub fn trigger_scrub(&self) -> Result<ScrubReport> {
        let _guard = self.runtime.maintenance.enter(MaintenanceKind::Scrub);
        if let Some(repl) = &self.data.replication {
            let stores = repl.shard_store_map();
            self.runtime
                .scrubber
                .scrub_once(Some(repl.runtime().as_ref()), Some(&stores))
        } else {
            self.runtime.scrubber.scrub_once(None, None)
        }
    }

    pub fn fatal_error(&self) -> Option<Error> {
        if self
            .runtime
            .approval_workers
            .as_ref()
            .is_some_and(ApprovalWorkers::has_failed)
        {
            return Some(Error::OutcomeUnknown(
                "shared approval worker stopped; reopen the Store".into(),
            ));
        }
        if let Ok(guard) = self.runtime.server_slot.lock()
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
    /// 2. Stop heartbeat, catalog maintenance, online GC, auto-sealer, orphan GC, and self-healer (LIFO)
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
        let deadline = Instant::now() + self.runtime.drain_timeout;

        self.runtime.admin.set_state_local(NodeState::Draining);
        if let Some(metrics) = &self.runtime.metrics {
            metrics.set_ready(false);
        }
        if let Some(catalog) = &self.data.catalog {
            catalog.suspend_reclamation();
        }
        if let Some(root) = &self.data.root_files {
            root.suspend_reclamation();
        }

        // Stop & join supervised background threads in LIFO order:
        // heartbeat -> maintenance -> online_gc -> auto_seal -> orphan_gc -> healer.
        capture(&mut failure, self.runtime.workers.shutdown());

        // Stop :7000 multiplexed RPC server so no new operations enter the Pool.
        let server = self
            .runtime
            .server_slot
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(server) = server {
            capture(&mut failure, server.shutdown());
        }

        // Stop bootstrap workers & :9090 metrics server BEFORE dropping Owner so metrics cannot
        // hold Arc<Owner> references during Owner::drain_arc_for_maintenance.
        if let Some(boot) = self.runtime.bootstrap.take() {
            boot.shutdown();
        }
        if let Some(metrics) = self.runtime.metrics.take() {
            capture(&mut failure, metrics.shutdown());
        }

        drop(self.runtime.telemetry_engine.take());
        drop(self.data.table_runtime.take());
        drop(self.data.block_handle.take());
        drop(self.data.root_files.take());
        drop(self.data.catalog.take());

        if let Some(router) = self
            .data
            .microstore
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            let remaining = deadline.saturating_duration_since(Instant::now());
            for shard in router.shards().iter() {
                let _ = shard.store.drain(remaining.max(Duration::from_millis(100)));
            }
        }

        if let Some(mut workers) = self.runtime.approval_workers.take() {
            capture(&mut failure, workers.shutdown());
        }
        if let Some(repl) = self.data.replication.take() {
            repl.shutdown_coordinator();
            drop(repl);
        }

        // Drain the primary Pool owner cleanly (note `self.runtime.admin` still holds an Arc<Owner>, so
        // only drain via `drain_arc_for_maintenance` when refcount allows, otherwise `pool.drain`).
        if let Some(owner) = self.data.pool.take() {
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
        if self.data.pool.is_some()
            || self.runtime.metrics.is_some()
            || self.runtime.bootstrap.is_some()
            || !self.runtime.workers.is_empty()
        {
            let _ = self.shutdown_inner();
        }
    }
}
