mod agent_index;
mod db_load;
mod delta_helpers;

use agent_index::{
    find_agent_pos, insert_agent_into_sorted_and_index, remove_agent_from_sorted,
    sync_node_index_after_removal,
};
pub(in crate::store) use db_load::build_snapshot_from_db;
use delta_helpers::{apply_arc_map_delta, apply_group_delta};

use super::{
    MAX_DELTA_RING, MAX_OUTBOX_EVENTS,
    catchup::CatchupLog,
    commands::{RaftMeta, StoredExternalAuthConfig, StoredHookConfig},
};
use crate::ca::{CaRootRecord, JoinTokenRecord};
use contracts::{
    auto_rag::{AutoRagDlqEntry, AutoRagPolicy, AutoRagStats},
    branch::BranchRef,
    controller::{
        AgentRecord, JoinTokenSummary, PlacementPolicyRecord, ReplicaGroupRecord, TopologyDelta,
    },
    events::{HookDlqEntry, OutboxEventRecord},
    ops::{ClusterFeatureGate, IlmPolicy, SnapshotSchedule, TenantQuota},
    replication::{AuthorityTerm, ReplicaGroupId, ReplicaId},
    security_shield::{QuarantinedPrincipal, ShieldPolicy, WormLockRecord},
    table::{PartitionDirectorySnapshot, TableId, TableSchema},
    unified_view::ProjectionRef,
};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    sync::Arc,
};
use transport::control::{Placement, RebalanceThrottleRecord, ScrubIopsLimitRecord};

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

/// Wait-free read projection of all quorum-committed table schemas.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TableCatalog {
    pub tables: BTreeMap<String, TableSchema>,
    pub table_ids: BTreeMap<TableId, String>,
}

/// Wait-free read projection of all quorum-committed table partition directories.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PartitionDirectory {
    pub partitions: BTreeMap<TableId, PartitionDirectorySnapshot>,
}

/// Immutable wait-free read projection published atomically via `ArcSwap` after committed mutations.
/// All collection fields and entries use `Arc` structural sharing (`Arc::make_mut`) so untouched
/// maps, rings, and records incur zero deep-copy heap allocations on commit.
#[derive(Clone, Debug)]
pub(in crate::store) struct ControllerReadSnapshot {
    pub(in crate::store) meta: RaftMeta,
    pub(in crate::store) last_cursor: (u64, AuthorityTerm),
    pub(in crate::store) earliest_order: u64,
    pub(in crate::store) ca_root: Option<Arc<CaRootRecord>>,
    pub(in crate::store) join_tokens: Arc<BTreeMap<[u8; 16], Arc<JoinTokenRecord>>>,
    pub(in crate::store) join_token_summaries: Arc<Vec<Arc<JoinTokenSummary>>>,
    pub(in crate::store) agents_by_replica: Arc<BTreeMap<ReplicaId, Arc<AgentRecord>>>,
    pub(in crate::store) agents_by_node: Arc<BTreeMap<Arc<str>, ReplicaId>>,
    pub(in crate::store) agents_sorted: Arc<Vec<Arc<AgentRecord>>>,
    pub(in crate::store) replica_groups: Arc<BTreeMap<ReplicaGroupId, Arc<ReplicaGroupRecord>>>,
    pub(in crate::store) placements: Arc<BTreeMap<[u8; 28], Arc<Placement>>>,
    pub(in crate::store) issued_certs_count: usize,
    pub(in crate::store) table_catalog: Arc<TableCatalog>,
    pub(in crate::store) partition_directory: Arc<PartitionDirectory>,
    pub(in crate::store) placement_policies: Arc<BTreeMap<Arc<str>, Arc<PlacementPolicyRecord>>>,
    pub(in crate::store) delta_ring: Arc<VecDeque<Arc<TopologyDelta>>>,
    pub(in crate::store) max_delta_ring: usize,
    pub(in crate::store) outbox: Arc<VecDeque<Arc<OutboxEventRecord>>>,
    pub(in crate::store) hooks: Arc<BTreeMap<Arc<str>, Arc<StoredHookConfig>>>,
    pub(in crate::store) hook_dlq: Arc<BTreeMap<Arc<str>, Arc<HookDlqEntry>>>,
    pub(in crate::store) quotas: Arc<BTreeMap<Arc<str>, Arc<TenantQuota>>>,
    pub(in crate::store) ilm_policies: Arc<BTreeMap<Arc<str>, Arc<IlmPolicy>>>,
    pub(in crate::store) snapshot_schedules: Arc<BTreeMap<Arc<str>, Arc<SnapshotSchedule>>>,
    pub(in crate::store) feature_gate: Arc<ClusterFeatureGate>,
    pub(in crate::store) external_auth: Arc<StoredExternalAuthConfig>,
    pub(in crate::store) branches: Arc<BTreeMap<Arc<str>, Arc<BranchRef>>>,
    pub(in crate::store) branch_timestamps: Arc<BTreeMap<u64, u64>>,
    pub(in crate::store) projections: Arc<BTreeMap<Arc<str>, Arc<ProjectionRef>>>,
    pub(in crate::store) autorag_policies: Arc<BTreeMap<Arc<str>, Arc<AutoRagPolicy>>>,
    pub(in crate::store) autorag_stats: Arc<BTreeMap<Arc<str>, Arc<AutoRagStats>>>,
    pub(in crate::store) autorag_dlq: Arc<BTreeMap<Arc<str>, Arc<AutoRagDlqEntry>>>,
    pub(in crate::store) shield_policy: Arc<ShieldPolicy>,
    pub(in crate::store) worm_locks: Arc<BTreeMap<Arc<str>, Arc<WormLockRecord>>>,
    pub(in crate::store) quarantined_principals: Arc<BTreeMap<Arc<str>, Arc<QuarantinedPrincipal>>>,
    pub(in crate::store) shield_suspected_alerts_total: u64,
    pub(in crate::store) scrub_iops_limits: Arc<BTreeMap<Arc<str>, Arc<ScrubIopsLimitRecord>>>,
    pub(in crate::store) rebalance_throttles: Arc<BTreeMap<Arc<str>, Arc<RebalanceThrottleRecord>>>,
}

impl Default for ControllerReadSnapshot {
    fn default() -> Self {
        Self {
            meta: RaftMeta::default(),
            last_cursor: (0, AuthorityTerm::ZERO),
            earliest_order: 0,
            ca_root: None,
            join_tokens: Arc::new(BTreeMap::new()),
            join_token_summaries: Arc::new(Vec::new()),
            agents_by_replica: Arc::new(BTreeMap::new()),
            agents_by_node: Arc::new(BTreeMap::new()),
            agents_sorted: Arc::new(Vec::new()),
            replica_groups: Arc::new(BTreeMap::new()),
            placements: Arc::new(BTreeMap::new()),
            issued_certs_count: 0,
            table_catalog: Arc::new(TableCatalog::default()),
            partition_directory: Arc::new(PartitionDirectory::default()),
            placement_policies: Arc::new(BTreeMap::new()),
            delta_ring: Arc::new(VecDeque::new()),
            max_delta_ring: MAX_DELTA_RING,
            outbox: Arc::new(VecDeque::new()),
            hooks: Arc::new(BTreeMap::new()),
            hook_dlq: Arc::new(BTreeMap::new()),
            quotas: Arc::new(BTreeMap::new()),
            ilm_policies: Arc::new(BTreeMap::new()),
            snapshot_schedules: Arc::new(BTreeMap::new()),
            feature_gate: Arc::new(default_cluster_feature_gate()),
            external_auth: Arc::new(StoredExternalAuthConfig::default()),
            branches: Arc::new(BTreeMap::new()),
            branch_timestamps: Arc::new(BTreeMap::new()),
            projections: Arc::new(BTreeMap::new()),
            autorag_policies: Arc::new(BTreeMap::new()),
            autorag_stats: Arc::new(BTreeMap::new()),
            autorag_dlq: Arc::new(BTreeMap::new()),
            shield_policy: Arc::new(ShieldPolicy::default()),
            worm_locks: Arc::new(BTreeMap::new()),
            quarantined_principals: Arc::new(BTreeMap::new()),
            shield_suspected_alerts_total: 0,
            scrub_iops_limits: Arc::new(BTreeMap::new()),
            rebalance_throttles: Arc::new(BTreeMap::new()),
        }
    }
}

impl PartialEq for ControllerReadSnapshot {
    fn eq(&self, other: &Self) -> bool {
        self.meta == other.meta
            && self.last_cursor == other.last_cursor
            && self.earliest_order == other.earliest_order
            && self.ca_root == other.ca_root
            && self.join_tokens == other.join_tokens
            && self.join_token_summaries == other.join_token_summaries
            && self.agents_by_replica == other.agents_by_replica
            && self.agents_by_node == other.agents_by_node
            && self.agents_sorted == other.agents_sorted
            && self.replica_groups == other.replica_groups
            && self.placements == other.placements
            && self.issued_certs_count == other.issued_certs_count
            && self.table_catalog == other.table_catalog
            && self.partition_directory == other.partition_directory
            && self.placement_policies == other.placement_policies
            && self.outbox == other.outbox
            && self.hooks == other.hooks
            && self.hook_dlq == other.hook_dlq
            && self.quotas == other.quotas
            && self.ilm_policies == other.ilm_policies
            && self.snapshot_schedules == other.snapshot_schedules
            && self.feature_gate == other.feature_gate
            && self.external_auth == other.external_auth
            && self.branches == other.branches
            && self.branch_timestamps == other.branch_timestamps
            && self.projections == other.projections
            && self.autorag_policies == other.autorag_policies
            && self.autorag_stats == other.autorag_stats
            && self.autorag_dlq == other.autorag_dlq
            && self.shield_policy == other.shield_policy
            && self.worm_locks == other.worm_locks
            && self.quarantined_principals == other.quarantined_principals
            && self.shield_suspected_alerts_total == other.shield_suspected_alerts_total
            && self.scrub_iops_limits == other.scrub_iops_limits
            && self.rebalance_throttles == other.rebalance_throttles
    }
}

impl Eq for ControllerReadSnapshot {}

/// Incremental state changes produced by a single committed `WriteTransaction`.
#[derive(Default)]
pub(in crate::store) struct SnapshotDelta {
    pub(in crate::store) ca_root: Option<CaRootRecord>,
    pub(in crate::store) join_tokens: Vec<JoinTokenRecord>,
    pub(in crate::store) evicted_tokens: Vec<[u8; 16]>,
    pub(in crate::store) agents: Vec<AgentRecord>,
    pub(in crate::store) removed_agents: Vec<ReplicaId>,
    pub(in crate::store) replica_groups: Vec<ReplicaGroupRecord>,
    pub(in crate::store) removed_groups: Vec<ReplicaGroupId>,
    pub(in crate::store) unavailable_replicas: Vec<ReplicaId>,
    pub(in crate::store) placements: Vec<([u8; 28], Placement)>,
    pub(in crate::store) issued_certs_count: Option<usize>,
    pub(in crate::store) upsert_tables: Vec<TableSchema>,
    pub(in crate::store) delete_tables: Vec<(TableId, String)>,
    pub(in crate::store) upsert_directories: Vec<PartitionDirectorySnapshot>,
    pub(in crate::store) delete_directories: Vec<TableId>,
    pub(in crate::store) upsert_policies: Vec<PlacementPolicyRecord>,
    pub(in crate::store) outbox_events: Vec<OutboxEventRecord>,
    pub(in crate::store) upsert_hooks: Vec<StoredHookConfig>,
    pub(in crate::store) delete_hooks: Vec<String>,
    pub(in crate::store) upsert_hook_dlq: Vec<HookDlqEntry>,
    pub(in crate::store) delete_hook_dlq: Vec<String>,
    pub(in crate::store) upsert_quotas: Vec<TenantQuota>,
    pub(in crate::store) upsert_ilm_policies: Vec<IlmPolicy>,
    pub(in crate::store) upsert_snapshot_schedules: Vec<SnapshotSchedule>,
    pub(in crate::store) feature_gate: Option<ClusterFeatureGate>,
    pub(in crate::store) external_auth: Option<StoredExternalAuthConfig>,
    pub(in crate::store) upsert_branches: Vec<BranchRef>,
    pub(in crate::store) delete_branches: Vec<String>,
    pub(in crate::store) upsert_branch_timestamps: Vec<(u64, u64)>,
    pub(in crate::store) upsert_projections: Vec<ProjectionRef>,
    pub(in crate::store) delete_projections: Vec<String>,
    pub(in crate::store) upsert_autorag_policies: Vec<AutoRagPolicy>,
    pub(in crate::store) delete_autorag_policies: Vec<String>,
    pub(in crate::store) upsert_autorag_stats: Vec<AutoRagStats>,
    pub(in crate::store) delete_autorag_stats: Vec<String>,
    pub(in crate::store) upsert_autorag_dlq: Vec<AutoRagDlqEntry>,
    pub(in crate::store) delete_autorag_dlq: Vec<String>,
    pub(in crate::store) shield_policy: Option<ShieldPolicy>,
    pub(in crate::store) upsert_worm_locks: Vec<WormLockRecord>,
    pub(in crate::store) delete_worm_locks: Vec<String>,
    pub(in crate::store) upsert_quarantined: Vec<QuarantinedPrincipal>,
    pub(in crate::store) delete_quarantined: Vec<String>,
    pub(in crate::store) shield_suspected_alerts_delta: u64,
    pub(in crate::store) upsert_scrub_iops: Vec<ScrubIopsLimitRecord>,
    pub(in crate::store) upsert_rebalance_throttles: Vec<RebalanceThrottleRecord>,
}

impl SnapshotDelta {
    pub(in crate::store) fn merge(&mut self, other: Self) {
        if let Some(ca) = other.ca_root {
            self.ca_root = Some(ca);
        }
        self.join_tokens.extend(other.join_tokens);
        self.evicted_tokens.extend(other.evicted_tokens);
        self.agents.extend(other.agents);
        self.removed_agents.extend(other.removed_agents);
        self.replica_groups.extend(other.replica_groups);
        self.removed_groups.extend(other.removed_groups);
        self.unavailable_replicas.extend(other.unavailable_replicas);
        self.placements.extend(other.placements);
        if let Some(cnt) = other.issued_certs_count {
            self.issued_certs_count = Some(cnt);
        }
        self.upsert_tables.extend(other.upsert_tables);
        self.delete_tables.extend(other.delete_tables);
        self.upsert_directories.extend(other.upsert_directories);
        self.delete_directories.extend(other.delete_directories);
        self.upsert_policies.extend(other.upsert_policies);
        self.outbox_events.extend(other.outbox_events);
        self.upsert_hooks.extend(other.upsert_hooks);
        self.delete_hooks.extend(other.delete_hooks);
        self.upsert_hook_dlq.extend(other.upsert_hook_dlq);
        self.delete_hook_dlq.extend(other.delete_hook_dlq);
        self.upsert_quotas.extend(other.upsert_quotas);
        self.upsert_ilm_policies.extend(other.upsert_ilm_policies);
        self.upsert_snapshot_schedules
            .extend(other.upsert_snapshot_schedules);
        if let Some(gate) = other.feature_gate {
            self.feature_gate = Some(gate);
        }
        if let Some(auth) = other.external_auth {
            self.external_auth = Some(auth);
        }
        self.upsert_branches.extend(other.upsert_branches);
        self.delete_branches.extend(other.delete_branches);
        self.upsert_branch_timestamps
            .extend(other.upsert_branch_timestamps);
        self.upsert_projections.extend(other.upsert_projections);
        self.delete_projections.extend(other.delete_projections);
        self.upsert_autorag_policies
            .extend(other.upsert_autorag_policies);
        self.delete_autorag_policies
            .extend(other.delete_autorag_policies);
        self.upsert_autorag_stats.extend(other.upsert_autorag_stats);
        self.delete_autorag_stats.extend(other.delete_autorag_stats);
        self.upsert_autorag_dlq.extend(other.upsert_autorag_dlq);
        self.delete_autorag_dlq.extend(other.delete_autorag_dlq);
        if let Some(policy) = other.shield_policy {
            self.shield_policy = Some(policy);
        }
        self.upsert_worm_locks.extend(other.upsert_worm_locks);
        self.delete_worm_locks.extend(other.delete_worm_locks);
        self.upsert_quarantined.extend(other.upsert_quarantined);
        self.delete_quarantined.extend(other.delete_quarantined);
        self.shield_suspected_alerts_delta = self
            .shield_suspected_alerts_delta
            .saturating_add(other.shield_suspected_alerts_delta);
        self.upsert_scrub_iops.extend(other.upsert_scrub_iops);
        self.upsert_rebalance_throttles
            .extend(other.upsert_rebalance_throttles);
    }
}

impl ControllerReadSnapshot {
    pub(in crate::store) fn with_cursor_and_meta(&self, meta: &RaftMeta, log: &CatchupLog) -> Self {
        Self {
            meta: meta.clone(),
            last_cursor: log.last_cursor(meta.applied_order, meta.applied_term),
            earliest_order: log.earliest_order(),
            ca_root: self.ca_root.as_ref().map(Arc::clone),
            join_tokens: Arc::clone(&self.join_tokens),
            join_token_summaries: Arc::clone(&self.join_token_summaries),
            agents_by_replica: Arc::clone(&self.agents_by_replica),
            agents_by_node: Arc::clone(&self.agents_by_node),
            agents_sorted: Arc::clone(&self.agents_sorted),
            replica_groups: Arc::clone(&self.replica_groups),
            placements: Arc::clone(&self.placements),
            issued_certs_count: self.issued_certs_count,
            table_catalog: Arc::clone(&self.table_catalog),
            partition_directory: Arc::clone(&self.partition_directory),
            placement_policies: Arc::clone(&self.placement_policies),
            delta_ring: Arc::clone(&self.delta_ring),
            max_delta_ring: self.max_delta_ring,
            outbox: Arc::clone(&self.outbox),
            hooks: Arc::clone(&self.hooks),
            hook_dlq: Arc::clone(&self.hook_dlq),
            quotas: Arc::clone(&self.quotas),
            ilm_policies: Arc::clone(&self.ilm_policies),
            snapshot_schedules: Arc::clone(&self.snapshot_schedules),
            feature_gate: Arc::clone(&self.feature_gate),
            external_auth: Arc::clone(&self.external_auth),
            branches: Arc::clone(&self.branches),
            branch_timestamps: Arc::clone(&self.branch_timestamps),
            projections: Arc::clone(&self.projections),
            autorag_policies: Arc::clone(&self.autorag_policies),
            autorag_stats: Arc::clone(&self.autorag_stats),
            autorag_dlq: Arc::clone(&self.autorag_dlq),
            shield_policy: Arc::clone(&self.shield_policy),
            worm_locks: Arc::clone(&self.worm_locks),
            quarantined_principals: Arc::clone(&self.quarantined_principals),
            shield_suspected_alerts_total: self.shield_suspected_alerts_total,
            scrub_iops_limits: Arc::clone(&self.scrub_iops_limits),
            rebalance_throttles: Arc::clone(&self.rebalance_throttles),
        }
    }

    pub(in crate::store) fn apply_delta(
        &self,
        meta: &RaftMeta,
        log: &CatchupLog,
        delta: SnapshotDelta,
    ) -> Self {
        let prev_revision = self.meta.revision;
        let record_ring = meta.revision > prev_revision;
        let mut next = self.with_cursor_and_meta(meta, log);

        if let Some(ca_root) = delta.ca_root {
            next.ca_root = Some(Arc::new(ca_root));
        }

        next.apply_join_token_delta(delta.join_tokens, delta.evicted_tokens);
        let dedup_agents = next.apply_agent_delta(delta.agents, &delta.removed_agents, record_ring);
        let dedup_groups = apply_group_delta(
            &mut next.replica_groups,
            delta.replica_groups,
            &delta.removed_groups,
            record_ring,
        );

        if !delta.placements.is_empty() {
            let placements = Arc::make_mut(&mut next.placements);
            for (key, placement) in delta.placements {
                placements.insert(key, Arc::new(placement));
            }
        }
        if let Some(count) = delta.issued_certs_count {
            next.issued_certs_count = count;
        }
        if !delta.delete_tables.is_empty() || !delta.upsert_tables.is_empty() {
            let catalog = Arc::make_mut(&mut next.table_catalog);
            for (table_id, name) in delta.delete_tables {
                catalog.tables.remove(&name);
                catalog.table_ids.remove(&table_id);
            }
            for schema in delta.upsert_tables {
                catalog.table_ids.insert(schema.id, schema.name.clone());
                catalog.tables.insert(schema.name.clone(), schema);
            }
        }
        if !delta.delete_directories.is_empty() || !delta.upsert_directories.is_empty() {
            let dirs = Arc::make_mut(&mut next.partition_directory);
            for table_id in delta.delete_directories {
                dirs.partitions.remove(&table_id);
            }
            for dir in delta.upsert_directories {
                dirs.partitions.insert(dir.table_id, dir);
            }
        }
        apply_arc_map_delta(
            &mut next.placement_policies,
            delta.upsert_policies,
            Vec::new(),
            |p| p.policy_id.as_str(),
        );
        if !delta.outbox_events.is_empty() {
            let outbox = Arc::make_mut(&mut next.outbox);
            for evt in delta.outbox_events {
                outbox.push_back(Arc::new(evt));
                while outbox.len() > MAX_OUTBOX_EVENTS {
                    outbox.pop_front();
                }
            }
        }
        apply_arc_map_delta(
            &mut next.hooks,
            delta.upsert_hooks,
            delta.delete_hooks,
            |h| h.id.as_str(),
        );
        apply_arc_map_delta(
            &mut next.hook_dlq,
            delta.upsert_hook_dlq,
            delta.delete_hook_dlq,
            |e| e.entry_id.as_str(),
        );
        apply_arc_map_delta(&mut next.quotas, delta.upsert_quotas, Vec::new(), |q| {
            q.tenant_id.as_str()
        });
        apply_arc_map_delta(
            &mut next.ilm_policies,
            delta.upsert_ilm_policies,
            Vec::new(),
            |p| p.policy_id.as_str(),
        );
        apply_arc_map_delta(
            &mut next.snapshot_schedules,
            delta.upsert_snapshot_schedules,
            Vec::new(),
            |s| s.schedule_id.as_str(),
        );
        if let Some(gate) = delta.feature_gate {
            next.feature_gate = Arc::new(gate);
        }
        if let Some(auth) = delta.external_auth {
            next.external_auth = Arc::new(auth);
        }
        apply_arc_map_delta(
            &mut next.branches,
            delta.upsert_branches,
            delta.delete_branches,
            |b| b.branch_id.as_str(),
        );
        apply_arc_map_delta(
            &mut next.projections,
            delta.upsert_projections,
            delta.delete_projections,
            |p| p.projection_id.as_str(),
        );
        apply_arc_map_delta(
            &mut next.autorag_policies,
            delta.upsert_autorag_policies,
            delta.delete_autorag_policies,
            |p| p.policy_id.as_str(),
        );
        apply_arc_map_delta(
            &mut next.autorag_stats,
            delta.upsert_autorag_stats,
            delta.delete_autorag_stats,
            |s| s.policy_id.as_str(),
        );
        if !delta.delete_autorag_dlq.is_empty() || !delta.upsert_autorag_dlq.is_empty() {
            let map = Arc::make_mut(&mut next.autorag_dlq);
            for key in delta.delete_autorag_dlq {
                map.remove(key.as_str());
            }
            for item in delta.upsert_autorag_dlq {
                let k: Arc<str> = Arc::from(format!("{}/{}", item.policy_id, item.entry_id));
                map.insert(k, Arc::new(item));
            }
        }
        if let Some(policy) = delta.shield_policy {
            next.shield_policy = Arc::new(policy);
        }
        apply_arc_map_delta(
            &mut next.worm_locks,
            delta.upsert_worm_locks,
            delta.delete_worm_locks,
            |l| l.lock_id.as_str(),
        );
        apply_arc_map_delta(
            &mut next.quarantined_principals,
            delta.upsert_quarantined,
            delta.delete_quarantined,
            |q| q.principal_id.as_str(),
        );
        next.shield_suspected_alerts_total = next
            .shield_suspected_alerts_total
            .saturating_add(delta.shield_suspected_alerts_delta);
        apply_arc_map_delta(
            &mut next.scrub_iops_limits,
            delta.upsert_scrub_iops,
            Vec::new(),
            |r| r.target_node_id.as_str(),
        );
        apply_arc_map_delta(
            &mut next.rebalance_throttles,
            delta.upsert_rebalance_throttles,
            Vec::new(),
            |r| r.target.as_str(),
        );
        if !delta.upsert_branch_timestamps.is_empty() {
            let ts_map = Arc::make_mut(&mut next.branch_timestamps);
            for (ts, gen_num) in delta.upsert_branch_timestamps {
                ts_map
                    .entry(ts)
                    .and_modify(|cur| *cur = (*cur).max(gen_num))
                    .or_insert(gen_num);
            }
        }

        if record_ring {
            let mut unavailable = delta.unavailable_replicas;
            unavailable.sort();
            unavailable.dedup();
            let topo_delta = TopologyDelta {
                from_revision: prev_revision,
                to_revision: meta.revision,
                epoch: meta.cluster_epoch,
                upserted_agents: dedup_agents.into_values().map(|a| (*a).clone()).collect(),
                removed_agents: delta.removed_agents,
                upserted_groups: dedup_groups.into_values().map(|g| (*g).clone()).collect(),
                removed_groups: delta.removed_groups,
                unavailable_replicas: unavailable,
                requires_full_resync: false,
            };
            let max_ring = next.max_delta_ring.max(1);
            let ring = Arc::make_mut(&mut next.delta_ring);
            ring.push_back(Arc::new(topo_delta));
            while ring.len() > max_ring {
                ring.pop_front();
            }
        }
        next
    }

    fn apply_join_token_delta(&mut self, upsert: Vec<JoinTokenRecord>, evict: Vec<[u8; 16]>) {
        if upsert.is_empty() && evict.is_empty() {
            return;
        }
        let tokens = Arc::make_mut(&mut self.join_tokens);
        let mut changed_ids = BTreeSet::new();
        let mut upserted_ids = BTreeSet::new();
        for tok in upsert {
            changed_ids.insert(tok.token_id);
            upserted_ids.insert(tok.token_id);
            tokens.insert(tok.token_id, Arc::new(tok));
        }
        for tok_id in evict {
            if tokens.remove(&tok_id).is_some() {
                changed_ids.insert(tok_id);
                upserted_ids.remove(&tok_id);
            }
        }
        if !changed_ids.is_empty() {
            let summaries = Arc::make_mut(&mut self.join_token_summaries);
            summaries.retain(|s| !changed_ids.contains(&s.token_id));
            for tok_id in upserted_ids {
                if let Some(rec) = tokens.get(&tok_id) {
                    let summary = Arc::new(rec.summary());
                    let pos = summaries.partition_point(|s| {
                        (s.created_at_ms, s.token_id) < (summary.created_at_ms, summary.token_id)
                    });
                    summaries.insert(pos, summary);
                }
            }
        }
    }

    fn apply_agent_delta(
        &mut self,
        agents: Vec<AgentRecord>,
        removed: &[ReplicaId],
        record_ring: bool,
    ) -> BTreeMap<ReplicaId, Arc<AgentRecord>> {
        let mut dedup_agents = BTreeMap::new();
        if removed.is_empty() && agents.is_empty() {
            return dedup_agents;
        }
        let by_replica = Arc::make_mut(&mut self.agents_by_replica);
        let sorted = Arc::make_mut(&mut self.agents_sorted);
        let agents_by_node = &mut self.agents_by_node;

        for replica_id in removed {
            if let Some(old) = by_replica.remove(replica_id) {
                remove_agent_from_sorted(sorted, &old);
                sync_node_index_after_removal(agents_by_node, sorted, &old.node_id, old.replica_id);
            }
        }
        for agent in agents {
            let arc_agent = Arc::new(agent);
            if record_ring {
                dedup_agents.insert(arc_agent.replica_id, Arc::clone(&arc_agent));
            }
            if let Some(old) = by_replica.insert(arc_agent.replica_id, Arc::clone(&arc_agent)) {
                if old.node_id == arc_agent.node_id {
                    if let Ok(idx) = find_agent_pos(sorted, &old.node_id, old.replica_id) {
                        sorted[idx] = arc_agent;
                    }
                    continue;
                }
                remove_agent_from_sorted(sorted, &old);
                sync_node_index_after_removal(agents_by_node, sorted, &old.node_id, old.replica_id);
            }
            insert_agent_into_sorted_and_index(sorted, agents_by_node, arc_agent);
        }
        dedup_agents
    }

    pub(super) fn rebuild_join_token_summaries(&mut self) {
        let mut out: Vec<Arc<JoinTokenSummary>> = self
            .join_tokens
            .values()
            .map(|rec| Arc::new(rec.summary()))
            .collect();
        out.sort_by_key(|s| (s.created_at_ms, s.token_id));
        self.join_token_summaries = Arc::new(out);
    }

    pub(super) fn rebuild_agent_projections(&mut self) {
        let mut sorted: Vec<Arc<AgentRecord>> =
            self.agents_by_replica.values().map(Arc::clone).collect();
        sorted.sort_by(|a, b| a.node_id.cmp(&b.node_id));
        let mut by_node: BTreeMap<Arc<str>, ReplicaId> = BTreeMap::new();
        for agent in &sorted {
            if !by_node.contains_key(agent.node_id.as_str()) {
                by_node.insert(Arc::from(agent.node_id.as_str()), agent.replica_id);
            }
        }
        self.agents_sorted = Arc::new(sorted);
        self.agents_by_node = Arc::new(by_node);
    }
}
