use crate::client::{
    AgentClient, AgentPool, CatalogClient, StateClient,
    catalog::{RemoteCatalogLease, SharedDatasetLease},
    pool::{CachedClient, resolve_cached},
};
use contracts::{
    StateMutation, StatePage, StateStore, StateValue,
    agent::{
        AgentAdmin, AgentStatus, AgentTelemetry, CapacityAnalysisDto, DeviceOpOutcome,
        DeviceOpRequest, NodeState, NodeStateRequest, OnlineGcReport, OnlineGcRequest,
        PromoteTermReply, PromoteTermRequest, SealSegmentReport, SealSegmentRequest, StepDownReply,
        StepDownRequest,
    },
    containers::{Container, Create, Directory, Kind as ContainerKind, UploadActivity},
    replication::{ReconcileReport, ReplicationStatus},
    state::RecordVisit,
};
use model::{DatasetId, Result};
use std::sync::Arc;

/// Live hot-swapping [`StateStore`] backed by [`AgentPool`].
#[derive(Clone)]
pub struct PooledStateClient {
    pub(in crate::client) pool: AgentPool,
    pub(in crate::client) namespace: String,
    pub(in crate::client) cached: CachedClient<StateClient>,
}

impl PooledStateClient {
    fn current(&self) -> Result<Arc<StateClient>> {
        resolve_cached(&self.pool, &self.cached, || {
            self.pool.state_client(&self.namespace)
        })
    }

    pub fn read_inline_batch(&self, keys: &[&str]) -> Result<Vec<Option<StateValue>>> {
        self.current()?.read_inline_batch(keys)
    }
}

impl StateStore for PooledStateClient {
    fn load(&self, key: &str) -> Result<Option<StateValue>> {
        self.current()?.load(key)
    }

    fn read_inline(&self, visit: &mut RecordVisit<'_>) -> Result<()> {
        self.current()?.read_inline(visit)
    }

    fn save(&self, key: &str, bytes: &[u8]) -> Result<()> {
        self.current()?.save(key, bytes)
    }

    fn remove(&self, key: &str) -> Result<()> {
        self.current()?.remove(key)
    }

    fn list(&self, prefix: &str, after: Option<&str>, limit: usize) -> Result<StatePage> {
        self.current()?.list(prefix, after, limit)
    }

    fn apply(&self, changes: &[StateMutation]) -> Result<()> {
        self.current()?.apply(changes)
    }
}

/// Live hot-swapping [`Directory`] + [`UploadActivity`] backed by [`AgentPool`].
#[derive(Clone)]
pub struct PooledCatalogClient {
    pub(in crate::client) pool: AgentPool,
    pub(in crate::client) cached: CachedClient<CatalogClient>,
}

impl PooledCatalogClient {
    fn current(&self) -> Result<Arc<CatalogClient>> {
        resolve_cached(&self.pool, &self.cached, || self.pool.catalog_client())
    }

    pub fn resolve(&self, kind: ContainerKind, name: &str) -> Result<DatasetId> {
        self.current()?.resolve(kind, name)
    }

    pub fn enter_with_ttl(&self, dataset: DatasetId, ttl_ms: u32) -> Result<RemoteCatalogLease> {
        self.current()?.enter_with_ttl(dataset, ttl_ms)
    }

    pub fn enter_shared(&self, dataset: DatasetId) -> Result<SharedDatasetLease> {
        self.current()?.enter_shared(dataset)
    }
}

impl Directory for PooledCatalogClient {
    fn containers(&self, kind: ContainerKind) -> Result<Vec<Container>> {
        self.current()?.containers(kind)
    }

    fn create(&self, request: Create) -> Result<Container> {
        self.current()?.create(request)
    }

    fn delete(&self, kind: ContainerKind, name: &str, revision: u64) -> Result<()> {
        self.current()?.delete(kind, name, revision)
    }

    fn enter(&self, dataset: DatasetId) -> Result<Box<dyn Send + Sync>> {
        Ok(Box::new(self.current()?.enter_shared(dataset)?))
    }

    fn bucket(&self, name: &str) -> Result<DatasetId> {
        self.current()?.bucket(name)
    }
}

impl UploadActivity for PooledCatalogClient {
    fn has_pending(&self, dataset: DatasetId) -> Result<bool> {
        self.current()?.has_pending(dataset)
    }
}

/// Live hot-swapping [`AgentAdmin`] backed by [`AgentPool`].
#[derive(Clone)]
pub struct PooledAgentClient {
    pub(in crate::client) pool: AgentPool,
    pub(in crate::client) cached: CachedClient<AgentClient>,
}

impl PooledAgentClient {
    fn current(&self) -> Result<Arc<AgentClient>> {
        resolve_cached(&self.pool, &self.cached, || self.pool.agent_client())
    }
}

impl AgentAdmin for PooledAgentClient {
    fn status(&self) -> Result<AgentStatus> {
        self.current()?.status()
    }

    fn telemetry(&self) -> Result<AgentTelemetry> {
        self.current()?.telemetry()
    }

    fn replication_status(&self) -> Result<Option<ReplicationStatus>> {
        self.current()?.replication_status()
    }

    fn trigger_online_gc(&self, request: OnlineGcRequest) -> Result<OnlineGcReport> {
        self.current()?.trigger_online_gc(request)
    }

    fn trigger_reconcile(&self) -> Result<ReconcileReport> {
        self.current()?.trigger_reconcile()
    }

    fn set_node_state(&self, request: NodeStateRequest) -> Result<NodeState> {
        self.current()?.set_node_state(request)
    }

    fn planned_step_down(&self, request: StepDownRequest) -> Result<StepDownReply> {
        self.current()?.planned_step_down(request)
    }

    fn promote_term(&self, request: PromoteTermRequest) -> Result<PromoteTermReply> {
        self.current()?.promote_term(request)
    }

    fn seal_segment(&self, request: SealSegmentRequest) -> Result<SealSegmentReport> {
        self.current()?.seal_segment(request)
    }

    fn analyze_capacity(&self) -> Result<CapacityAnalysisDto> {
        self.current()?.analyze_capacity()
    }

    fn device_op(&self, request: DeviceOpRequest) -> Result<DeviceOpOutcome> {
        self.current()?.device_op(request)
    }
}
