use super::{
    agent_index::{
        find_agent_pos, insert_agent_into_sorted_and_index, remove_agent_from_sorted,
        sync_node_index_after_removal,
    },
    default_cluster_feature_gate,
    delta_helpers::{apply_arc_map_delta, apply_group_delta},
};
use crate::{
    ca::{CaRootRecord, JoinTokenRecord},
    store::{MAX_DELTA_RING, commands::RaftMeta},
};
use contracts::{
    controller::{
        AgentRecord, JoinTokenSummary, PlacementPolicyRecord, ReplicaGroupRecord, TopologyDelta,
    },
    ops::ClusterFeatureGate,
    replication::{AuthorityTerm, ReplicaGroupId, ReplicaId},
};
use model::BoundedRing;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};
use transport::control::Placement;

/// Ephemeral in-memory `TopologyDelta` ring buffer.
///
/// This ring is intentionally excluded from `PartialEq` because it is not persisted
/// to KV storage and therefore starts empty when rebuilding a snapshot from disk.
#[derive(Clone, Debug, Eq)]
pub(in crate::store) struct EphemeralDeltaRing {
    pub(in crate::store) entries: Arc<BoundedRing<Arc<TopologyDelta>>>,
    pub(in crate::store) max_entries: usize,
}

impl Default for EphemeralDeltaRing {
    fn default() -> Self {
        Self {
            entries: Arc::new(BoundedRing::new(MAX_DELTA_RING)),
            max_entries: MAX_DELTA_RING,
        }
    }
}

impl PartialEq for EphemeralDeltaRing {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

/// Core cluster topology, membership, placements, Raft cursors, PKI state, and runtime feature gate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::store) struct TopologySnapshot {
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
    pub(in crate::store) placement_policies: Arc<BTreeMap<Arc<str>, Arc<PlacementPolicyRecord>>>,
    pub(in crate::store) issued_certs_count: usize,
    pub(in crate::store) feature_gate: Arc<ClusterFeatureGate>,
    pub(in crate::store) delta_ring: EphemeralDeltaRing,
}

impl Default for TopologySnapshot {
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
            placement_policies: Arc::new(BTreeMap::new()),
            issued_certs_count: 0,
            feature_gate: Arc::new(default_cluster_feature_gate()),
            delta_ring: EphemeralDeltaRing::default(),
        }
    }
}

/// Incremental topology, PKI, placement, and runtime metadata mutations from a transaction.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(in crate::store) struct TopologySnapshotDelta {
    pub(in crate::store) ca_root: Option<CaRootRecord>,
    pub(in crate::store) join_tokens: Vec<JoinTokenRecord>,
    pub(in crate::store) evicted_tokens: Vec<[u8; 16]>,
    pub(in crate::store) agents: Vec<AgentRecord>,
    pub(in crate::store) removed_agents: Vec<ReplicaId>,
    pub(in crate::store) replica_groups: Vec<ReplicaGroupRecord>,
    pub(in crate::store) removed_groups: Vec<ReplicaGroupId>,
    pub(in crate::store) unavailable_replicas: Vec<ReplicaId>,
    pub(in crate::store) placements: Vec<([u8; 28], Placement)>,
    pub(in crate::store) upsert_policies: Vec<PlacementPolicyRecord>,
    pub(in crate::store) issued_certs_count: Option<usize>,
    pub(in crate::store) feature_gate: Option<ClusterFeatureGate>,
}

impl TopologySnapshotDelta {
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
        self.upsert_policies.extend(other.upsert_policies);
        if let Some(cnt) = other.issued_certs_count {
            self.issued_certs_count = Some(cnt);
        }
        if let Some(gate) = other.feature_gate {
            self.feature_gate = Some(gate);
        }
    }
}

impl TopologySnapshot {
    pub(in crate::store) fn apply_delta(
        &mut self,
        prev_revision: u64,
        meta: &RaftMeta,
        delta: TopologySnapshotDelta,
        record_ring: bool,
    ) {
        if let Some(ca_root) = delta.ca_root {
            self.ca_root = Some(Arc::new(ca_root));
        }

        self.apply_join_token_delta(delta.join_tokens, delta.evicted_tokens);
        let dedup_agents = self.apply_agent_delta(delta.agents, &delta.removed_agents, record_ring);
        let dedup_groups = apply_group_delta(
            &mut self.replica_groups,
            delta.replica_groups,
            &delta.removed_groups,
            record_ring,
        );

        if !delta.placements.is_empty() {
            let placements = Arc::make_mut(&mut self.placements);
            for (key, placement) in delta.placements {
                placements.insert(key, Arc::new(placement));
            }
        }
        if let Some(count) = delta.issued_certs_count {
            self.issued_certs_count = count;
        }
        apply_arc_map_delta(
            &mut self.placement_policies,
            delta.upsert_policies,
            Vec::new(),
            |p| p.policy_id.as_str(),
        );
        if let Some(gate) = delta.feature_gate {
            self.feature_gate = Arc::new(gate);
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
            let max_ring = self.delta_ring.max_entries.max(1);
            let ring = Arc::make_mut(&mut self.delta_ring.entries);
            if ring.capacity() != max_ring {
                ring.set_capacity(max_ring);
            }
            ring.push_back(Arc::new(topo_delta));
        }
    }

    fn apply_join_token_delta(&mut self, upsert: Vec<JoinTokenRecord>, evict: Vec<[u8; 16]>) {
        if upsert.is_empty() && evict.is_empty() {
            return;
        }
        let tokens = Arc::make_mut(&mut self.join_tokens);
        let mut changed_ids = BTreeSet::new();
        let mut upserted_ids = BTreeSet::new();
        for tok in upsert {
            let token_id = tok.summary.token_id;
            changed_ids.insert(token_id);
            upserted_ids.insert(token_id);
            tokens.insert(token_id, Arc::new(tok));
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
