//! Deterministic fake drivers and shared cluster harness for testing the reconcile engine.

use async_trait::async_trait;
use model::AtomicPeak;
use parking_lot::Mutex;
use serde_json::{Map, Value};
use stack::engine::driver::{Driver, DriverRegistry};
use stack::engine::error::DriverError;
use stack::engine::types::{
    FieldChange, FieldDiff, Live, PhysicalId, PhysicalName, ReplaceStrategy, ResourceAddr,
    ResourceKind, ResourceNode,
};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;
use tokio::sync::Notify;

/// Kind of mutating operation recorded in [`FakeCluster::events`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FakeOp {
    Create,
    Update,
    Delete,
}

/// Chronological mutation log entry recorded by [`FakeCluster`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FakeEvent {
    pub op: FakeOp,
    pub kind: ResourceKind,
    pub addr: Option<ResourceAddr>,
    pub physical: Option<PhysicalName>,
    pub id: PhysicalId,
}

/// Live resource record stored inside [`FakeCluster`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FakeLiveResource {
    pub kind: ResourceKind,
    pub addr: Option<ResourceAddr>,
    pub physical: PhysicalName,
    pub observed: Value,
    pub owned_marker: Option<String>,
    pub seq: u64,
}

/// Crash-injection trigger that suspends the driver immediately after mutation `target_seq`
/// succeeds, letting a test abort the apply task before journaling `Committed`/`Removed`.
#[derive(Clone)]
pub struct CrashTrigger {
    pub target_seq: usize,
    pub reached: Arc<Notify>,
}

#[derive(Default)]
struct ClusterState {
    resources: BTreeMap<PhysicalId, FakeLiveResource>,
    events: Vec<FakeEvent>,
    create_counts: BTreeMap<ResourceAddr, usize>,
    update_counts: BTreeMap<ResourceAddr, usize>,
    delete_counts: BTreeMap<PhysicalId, usize>,
    fail_create_once: BTreeSet<ResourceAddr>,
    fail_update_once: BTreeSet<ResourceAddr>,
    fail_delete_once: BTreeSet<PhysicalId>,
    describe_latency: Duration,
    mutation_latency: Duration,
    crash_trigger: Option<CrashTrigger>,
}

/// Shared in-memory live cloud backend backing a set of [`FakeDriver`] instances.
pub struct FakeCluster {
    next_id: AtomicU64,
    total_mutations: AtomicUsize,
    in_flight_describes: AtomicUsize,
    peak_describes: AtomicPeak,
    state: Mutex<ClusterState>,
}

impl Default for FakeCluster {
    fn default() -> Self {
        Self::new()
    }
}

impl FakeCluster {
    pub fn new() -> Self {
        Self {
            next_id: AtomicU64::new(1),
            total_mutations: AtomicUsize::new(0),
            in_flight_describes: AtomicUsize::new(0),
            peak_describes: AtomicPeak::new(0),
            state: Mutex::new(ClusterState::default()),
        }
    }

    /// Builds a [`DriverRegistry`] containing a [`FakeDriver`] for all 12 [`ResourceKind`]s.
    pub fn registry(self: &Arc<Self>) -> DriverRegistry {
        let mut reg = DriverRegistry::new();
        for kind in ResourceKind::ALL {
            reg.register(Arc::new(FakeDriver::new(Arc::clone(self), kind)));
        }
        reg
    }

    /// Sets artificial latency injected into every `describe` call.
    pub fn set_describe_latency(&self, latency: Duration) {
        self.state.lock().describe_latency = latency;
    }

    /// Sets artificial latency injected into every mutating driver call.
    pub fn set_mutation_latency(&self, latency: Duration) {
        self.state.lock().mutation_latency = latency;
    }

    /// Arms a crash trigger that halts immediately after the `target_seq`-th mutation completes.
    pub fn set_crash_trigger(&self, trigger: Option<CrashTrigger>) {
        self.state.lock().crash_trigger = trigger;
    }

    /// Injects a single transient `create` failure for `addr`.
    pub fn fail_next_create(&self, addr: ResourceAddr) {
        self.state.lock().fail_create_once.insert(addr);
    }

    /// Injects a single transient `update` failure for `addr`.
    pub fn fail_next_update(&self, addr: ResourceAddr) {
        self.state.lock().fail_update_once.insert(addr);
    }

    /// Injects a single transient `delete` failure for `id`.
    pub fn fail_next_delete(&self, id: PhysicalId) {
        self.state.lock().fail_delete_once.insert(id);
    }

    /// Pre-seeds an out-of-band live resource (useful for `NotOwned`, `Adopt`, and drift tests).
    pub fn seed_live(
        &self,
        kind: ResourceKind,
        physical: impl Into<PhysicalName>,
        id: impl Into<PhysicalId>,
        observed: Value,
    ) {
        let seq = self.next_id.fetch_add(1, Ordering::Relaxed);
        let physical = physical.into();
        let id = id.into();
        self.state.lock().resources.insert(
            id,
            FakeLiveResource {
                kind,
                addr: None,
                physical,
                observed,
                owned_marker: None,
                seq,
            },
        );
    }

    /// Mutates a live resource out-of-band to simulate external drift.
    pub fn mutate_live(&self, id: &PhysicalId, observed: Value) -> bool {
        let mut guard = self.state.lock();
        if let Some(res) = guard.resources.get_mut(id) {
            res.observed = observed;
            true
        } else {
            false
        }
    }

    /// Deletes a live resource out-of-band to simulate external deletion drift.
    pub fn delete_live(&self, id: &PhysicalId) -> bool {
        self.state.lock().resources.remove(id).is_some()
    }

    /// Returns a snapshot of all live resources currently present in the fake cluster.
    pub fn live_resources(&self) -> BTreeMap<PhysicalId, FakeLiveResource> {
        self.state.lock().resources.clone()
    }

    /// Returns the chronological mutation log.
    pub fn events(&self) -> Vec<FakeEvent> {
        self.state.lock().events.clone()
    }

    /// Clears the chronological mutation log and resets total mutation counter.
    pub fn clear_events(&self) {
        self.state.lock().events.clear();
    }

    /// Total count of driver mutations (`create` + `update` + `delete`) executed so far.
    pub fn total_mutations(&self) -> usize {
        self.total_mutations.load(Ordering::SeqCst)
    }

    /// Number of `create` calls executed for `addr`.
    pub fn create_count(&self, addr: &ResourceAddr) -> usize {
        self.state
            .lock()
            .create_counts
            .get(addr)
            .copied()
            .unwrap_or(0)
    }

    /// Map of all per-address `create` counts.
    pub fn all_create_counts(&self) -> BTreeMap<ResourceAddr, usize> {
        self.state.lock().create_counts.clone()
    }

    /// Peak concurrent `describe` calls observed across the cluster.
    pub fn peak_describes(&self) -> usize {
        usize::try_from(self.peak_describes.load()).unwrap_or(usize::MAX)
    }

    /// Resets the observed peak `describe` concurrency watermark.
    pub fn reset_peak_describes(&self) {
        self.peak_describes.reset();
    }

    async fn maybe_trigger_crash(&self, seq: usize) {
        let trigger = {
            let guard = self.state.lock();
            guard
                .crash_trigger
                .as_ref()
                .filter(|t| t.target_seq == seq)
                .cloned()
        };
        if let Some(trigger) = trigger {
            trigger.reached.notify_one();
            std::future::pending::<()>().await;
        }
    }
}

struct InFlightGuard<'a> {
    counter: &'a AtomicUsize,
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Configurable fake [`Driver`] backed by a shared [`FakeCluster`].
pub struct FakeDriver {
    cluster: Arc<FakeCluster>,
    kind: ResourceKind,
    replace_strategy: ReplaceStrategy,
    immutable_fields: BTreeSet<String>,
}

impl FakeDriver {
    /// Creates a fake driver with sensible default strategy and immutable fields for `kind`.
    pub fn new(cluster: Arc<FakeCluster>, kind: ResourceKind) -> Self {
        let replace_strategy = match kind {
            ResourceKind::Function | ResourceKind::Trigger => ReplaceStrategy::CreateBeforeDelete,
            _ => ReplaceStrategy::DeleteBeforeCreate,
        };
        let immutable_fields: BTreeSet<String> = [
            "immutable",
            "engine",
            "partitionKey",
            "runtime",
            "fifo",
            "name",
        ]
        .into_iter()
        .map(ToOwned::to_owned)
        .collect();

        Self {
            cluster,
            kind,
            replace_strategy,
            immutable_fields,
        }
    }

    /// Overrides the driver's [`ReplaceStrategy`].
    pub fn with_replace_strategy(mut self, strategy: ReplaceStrategy) -> Self {
        self.replace_strategy = strategy;
        self
    }
}

#[async_trait]
impl Driver for FakeDriver {
    fn kind(&self) -> ResourceKind {
        self.kind
    }

    async fn describe(
        &self,
        node: &ResourceNode,
        id: Option<&PhysicalId>,
    ) -> Result<Live, DriverError> {
        let current = self
            .cluster
            .in_flight_describes
            .fetch_add(1, Ordering::SeqCst)
            + 1;
        let _ = self
            .cluster
            .peak_describes
            .observe(u64::try_from(current).unwrap_or(u64::MAX));
        let _guard = InFlightGuard {
            counter: &self.cluster.in_flight_describes,
        };

        let latency = self.cluster.state.lock().describe_latency;
        if !latency.is_zero() {
            tokio::time::sleep(latency).await;
        }

        let guard = self.cluster.state.lock();
        if let Some(pid) = id {
            if let Some(res) = guard.resources.get(pid)
                && res.kind == self.kind
            {
                return Ok(Live::Present {
                    id: pid.clone(),
                    observed: res.observed.clone(),
                    owned_marker: res.owned_marker.clone(),
                });
            }
            return Ok(Live::Absent);
        }

        // Lookup by (kind, physical) returning the most recently created matching resource.
        let found = guard
            .resources
            .iter()
            .filter(|(_, res)| res.kind == self.kind && res.physical == node.physical)
            .max_by_key(|(_, res)| res.seq);

        match found {
            Some((pid, res)) => Ok(Live::Present {
                id: pid.clone(),
                observed: res.observed.clone(),
                owned_marker: res.owned_marker.clone(),
            }),
            None => Ok(Live::Absent),
        }
    }

    fn diff(&self, node: &ResourceNode, live: &Value) -> FieldDiff {
        let empty = Map::new();
        let desired_obj = node.desired.as_object().unwrap_or(&empty);
        let live_obj = live.as_object().unwrap_or(&empty);

        let mut keys: BTreeSet<&str> = BTreeSet::new();
        for k in desired_obj.keys() {
            keys.insert(k.as_str());
        }
        for k in live_obj.keys() {
            keys.insert(k.as_str());
        }

        let mut changes = Vec::new();
        for key in keys {
            let before = live_obj.get(key).cloned().unwrap_or(Value::Null);
            let after = desired_obj.get(key).cloned().unwrap_or(Value::Null);
            if before != after {
                changes.push(FieldChange {
                    path: format!("/{key}"),
                    before,
                    after,
                    immutable: self.immutable_fields.contains(key),
                });
            }
        }
        FieldDiff::from_changes(changes)
    }

    fn replace_strategy(&self) -> ReplaceStrategy {
        self.replace_strategy
    }

    async fn create(&self, node: &ResourceNode) -> Result<PhysicalId, DriverError> {
        let latency = self.cluster.state.lock().mutation_latency;
        if !latency.is_zero() {
            tokio::time::sleep(latency).await;
        }

        let (id, seq) = {
            let mut guard = self.cluster.state.lock();
            if guard.fail_create_once.remove(&node.addr) {
                return Err(DriverError::retryable(format!(
                    "injected create failure for {}",
                    node.addr
                )));
            }

            let id_seq = self.cluster.next_id.fetch_add(1, Ordering::Relaxed);
            let id = match self.replace_strategy {
                ReplaceStrategy::CreateBeforeDelete => PhysicalId(format!(
                    "{}:{}:{id_seq}",
                    self.kind.as_str(),
                    node.physical.as_str()
                )),
                ReplaceStrategy::DeleteBeforeCreate => {
                    let candidate =
                        PhysicalId(format!("{}:{}", self.kind.as_str(), node.physical.as_str()));
                    if guard.resources.contains_key(&candidate) {
                        return Err(DriverError::failed(format!(
                            "resource `{candidate}` already exists (DeleteBeforeCreate conflict)"
                        )));
                    }
                    candidate
                }
            };

            guard.resources.insert(
                id.clone(),
                FakeLiveResource {
                    kind: self.kind,
                    addr: Some(node.addr.clone()),
                    physical: node.physical.clone(),
                    observed: node.desired.clone(),
                    owned_marker: Some(node.addr.to_key()),
                    seq: id_seq,
                },
            );
            *guard.create_counts.entry(node.addr.clone()).or_insert(0) += 1;
            guard.events.push(FakeEvent {
                op: FakeOp::Create,
                kind: self.kind,
                addr: Some(node.addr.clone()),
                physical: Some(node.physical.clone()),
                id: id.clone(),
            });
            let mut_seq = self.cluster.total_mutations.fetch_add(1, Ordering::SeqCst) + 1;
            (id, mut_seq)
        };

        self.cluster.maybe_trigger_crash(seq).await;
        Ok(id)
    }

    async fn update(
        &self,
        node: &ResourceNode,
        id: &PhysicalId,
        _diff: &FieldDiff,
    ) -> Result<(), DriverError> {
        let latency = self.cluster.state.lock().mutation_latency;
        if !latency.is_zero() {
            tokio::time::sleep(latency).await;
        }

        let seq = {
            let mut guard = self.cluster.state.lock();
            if guard.fail_update_once.remove(&node.addr) {
                return Err(DriverError::retryable(format!(
                    "injected update failure for {}",
                    node.addr
                )));
            }

            let res = guard
                .resources
                .get_mut(id)
                .ok_or_else(|| DriverError::NotFound(id.0.clone()))?;
            res.observed = node.desired.clone();
            res.owned_marker = Some(node.addr.to_key());
            *guard.update_counts.entry(node.addr.clone()).or_insert(0) += 1;
            guard.events.push(FakeEvent {
                op: FakeOp::Update,
                kind: self.kind,
                addr: Some(node.addr.clone()),
                physical: Some(node.physical.clone()),
                id: id.clone(),
            });
            self.cluster.total_mutations.fetch_add(1, Ordering::SeqCst) + 1
        };

        self.cluster.maybe_trigger_crash(seq).await;
        Ok(())
    }

    async fn delete(&self, id: &PhysicalId) -> Result<(), DriverError> {
        let latency = self.cluster.state.lock().mutation_latency;
        if !latency.is_zero() {
            tokio::time::sleep(latency).await;
        }

        let seq = {
            let mut guard = self.cluster.state.lock();
            if guard.fail_delete_once.remove(id) {
                return Err(DriverError::retryable(format!(
                    "injected delete failure for {id}"
                )));
            }

            // Absent counts as success per Driver contract.
            let removed = guard.resources.remove(id);
            *guard.delete_counts.entry(id.clone()).or_insert(0) += 1;
            guard.events.push(FakeEvent {
                op: FakeOp::Delete,
                kind: self.kind,
                addr: removed.as_ref().and_then(|r| r.addr.clone()),
                physical: removed.as_ref().map(|r| r.physical.clone()),
                id: id.clone(),
            });
            self.cluster.total_mutations.fetch_add(1, Ordering::SeqCst) + 1
        };

        self.cluster.maybe_trigger_crash(seq).await;
        Ok(())
    }
}
