mod agent_index;
mod catalog;
mod db_load;
mod delta_helpers;
mod ops;
mod security;
mod topology;

#[allow(unused_imports)]
pub(in crate::store) use catalog::{CatalogSnapshot, CatalogSnapshotDelta};
pub use catalog::{PartitionDirectory, TableCatalog};
pub(in crate::store) use db_load::build_snapshot_from_db;
#[allow(unused_imports)]
pub(in crate::store) use ops::{OpsSnapshot, OpsSnapshotDelta};
#[allow(unused_imports)]
pub(in crate::store) use security::{SecuritySnapshot, SecuritySnapshotDelta};
#[allow(unused_imports)]
pub(in crate::store) use topology::{EphemeralDeltaRing, TopologySnapshot, TopologySnapshotDelta};

use super::{catchup::CatchupLog, commands::RaftMeta};
use contracts::ops::ClusterFeatureGate;

pub fn default_cluster_feature_gate() -> ClusterFeatureGate {
    ClusterFeatureGate {
        min_node_version: env!("CARGO_PKG_VERSION").to_owned(),
        supported_features: vec![
            "cluster_map_epoch_v1".into(),
            "events_outbox_v1".into(),
            "hooks_v1".into(),
            "zero_knob_v1".into(),
            "telemetry_ring_v1".into(),
        ],
        active_features: vec!["cluster_map_epoch_v1".into()],
    }
}

/// Immutable wait-free read projection published atomically via `ArcSwap` after committed mutations.
/// All collection fields and entries use `Arc` structural sharing (`Arc::make_mut`) so untouched
/// maps, rings, and records incur zero deep-copy heap allocations on commit.
#[derive(Clone, Debug, Default, PartialEq)]
pub(in crate::store) struct ControllerReadSnapshot {
    pub(in crate::store) topology: TopologySnapshot,
    pub(in crate::store) catalog: CatalogSnapshot,
    pub(in crate::store) ops: OpsSnapshot,
    pub(in crate::store) security: SecuritySnapshot,
}

/// Incremental state changes produced by a single committed `WriteTransaction`.
#[derive(Clone, Debug, Default, PartialEq)]
pub(in crate::store) struct SnapshotDelta {
    pub(in crate::store) topology: TopologySnapshotDelta,
    pub(in crate::store) catalog: CatalogSnapshotDelta,
    pub(in crate::store) ops: OpsSnapshotDelta,
    pub(in crate::store) security: SecuritySnapshotDelta,
}

impl SnapshotDelta {
    pub(in crate::store) fn merge(&mut self, other: Self) {
        self.topology.merge(other.topology);
        self.catalog.merge(other.catalog);
        self.ops.merge(other.ops);
        self.security.merge(other.security);
    }
}

impl ControllerReadSnapshot {
    pub(in crate::store) fn with_cursor_and_meta(&self, meta: &RaftMeta, log: &CatchupLog) -> Self {
        let mut next = self.clone();
        next.topology.meta = meta.clone();
        next.topology.last_cursor = log.last_cursor(meta.applied_order, meta.applied_term);
        next.topology.earliest_order = log.earliest_order();
        next
    }

    pub(in crate::store) fn apply_delta(
        &self,
        meta: &RaftMeta,
        log: &CatchupLog,
        delta: SnapshotDelta,
    ) -> Self {
        let prev_revision = self.topology.meta.revision;
        let record_ring = meta.revision > prev_revision;
        let mut next = self.with_cursor_and_meta(meta, log);
        next.topology
            .apply_delta(prev_revision, meta, delta.topology, record_ring);
        next.catalog.apply_delta(delta.catalog);
        next.ops.apply_delta(delta.ops);
        next.security.apply_delta(delta.security);
        next
    }
}
