use super::{admin::AgentAdminService, capture};
use crate::{
    block::BlockHandle,
    catalog::Catalog,
    config::encode_hex,
    lifecycle::{ApprovalWorkers, OrphanGcTickReport, ReplicationCluster},
    table_runtime::TableRuntime,
};
use contracts::{
    agent::NodeState,
    replication::{ErasureScheme, ReplicaId, SegmentId, StripeManifest},
};
use model::{Error, Result};
use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use transport::{BootstrapHandle, MetricsServerHandle, ServerHandle, TaskSupervisor};

/// Running standalone `gamja-agent` process/node handle.
pub struct AgentNode {
    pub(super) node_id: String,
    pub(super) pool_id: [u8; 16],
    pub(super) replica_id: ReplicaId,
    pub(super) rpc_addr: SocketAddr,
    pub(super) metrics_addr: Option<SocketAddr>,
    pub(super) drain_timeout: Duration,
    pub(super) pool: Option<Arc<pool::approval::Owner>>,
    pub(super) catalog: Option<Arc<Catalog>>,
    pub(super) root_files: Option<Arc<pool::Files>>,
    pub(super) block_handle: Option<BlockHandle>,
    pub(super) table_runtime: Option<Arc<TableRuntime>>,
    pub(super) admin: Arc<AgentAdminService>,
    pub(super) replication: Option<Arc<ReplicationCluster>>,
    pub(super) approval_workers: Option<ApprovalWorkers>,
    pub(super) server_slot: Arc<Mutex<Option<ServerHandle>>>,
    pub(super) metrics: Option<MetricsServerHandle>,
    pub(super) bootstrap: Option<BootstrapHandle>,
    pub(super) workers: TaskSupervisor,
}

impl AgentNode {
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

    pub fn table_runtime(&self) -> Option<Arc<TableRuntime>> {
        self.table_runtime.clone()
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

        // Stop & join supervised background threads in LIFO order:
        // heartbeat -> maintenance -> online_gc -> auto_seal -> orphan_gc -> healer.
        capture(&mut failure, self.workers.shutdown());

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

        drop(self.table_runtime.take());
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
            || !self.workers.is_empty()
        {
            let _ = self.shutdown_inner();
        }
    }
}
