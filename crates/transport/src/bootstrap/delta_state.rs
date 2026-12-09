//! Local incrementally maintained [`ClusterMapState`] fed by binary `/v1/ctrl/watch-delta`.
//!
//! Replaces repeated full-snapshot control-plane fetches: consumers keep one bounded local map,
//! apply `O(|delta|)` [`TopologyDelta`]s in strict revision order, and rebuild a
//! [`ClusterMapEpoch`] view locally only when something changed. Any revision gap, epoch
//! regression, `requires_full_resync`, partial paged snapshot, or bound violation fails closed:
//! the state resets so the next [`ClusterMapState::watch_request`] asks for `since_revision = 0`.

use contracts::{
    agent::NodeState,
    controller::{
        AgentRecord, ClusterMapEpoch, MAX_FULL_RESYNC_RECORDS, ReplicaGroupRecord, TopologyDelta,
        WatchTopologyDeltaReply, WatchTopologyDeltaRequest,
    },
    replication::{ReplicaGroupId, ReplicaId},
};
use model::{Error, Result};
use std::collections::{BTreeMap, BTreeSet};

/// Bounded local cluster map maintained from `watch_topology_delta` replies.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClusterMapState {
    loaded: bool,
    revision: u64,
    cluster_epoch: u64,
    agents: BTreeMap<ReplicaId, AgentRecord>,
    replica_groups: BTreeMap<ReplicaGroupId, ReplicaGroupRecord>,
    unavailable_replicas: BTreeSet<ReplicaId>,
}

impl ClusterMapState {
    /// `true` once a complete full snapshot has been applied and no resync is pending.
    pub fn is_loaded(&self) -> bool {
        self.loaded
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }

    pub fn cluster_epoch(&self) -> u64 {
        self.cluster_epoch
    }

    pub fn agents(&self) -> impl ExactSizeIterator<Item = &AgentRecord> {
        self.agents.values()
    }

    pub fn replica_groups(&self) -> impl ExactSizeIterator<Item = &ReplicaGroupRecord> {
        self.replica_groups.values()
    }

    pub fn unavailable_replicas(&self) -> impl ExactSizeIterator<Item = &ReplicaId> {
        self.unavailable_replicas.iter()
    }

    /// Next long-poll request: `since_revision = 0` (full resync) until a snapshot is loaded.
    pub fn watch_request(&self, wait_timeout_ms: u64) -> WatchTopologyDeltaRequest {
        WatchTopologyDeltaRequest {
            since_revision: if self.loaded { self.revision } else { 0 },
            wait_timeout_ms,
            max_delta_entries: None,
            snapshot_cursor: None,
        }
    }

    /// Fail-closed reset forcing the next watch request into a full resync.
    pub fn reset(&mut self) {
        *self = Self::default();
    }

    /// Apply one watch reply. Returns `Ok(true)` when local state changed, `Ok(false)` for an
    /// unchanged no-op (allocation-free), and `Err` after resetting on any gap or violation.
    pub fn apply_watch_reply(&mut self, reply: WatchTopologyDeltaReply) -> Result<bool> {
        if reply.next_snapshot_cursor.is_some() {
            return Err(Error::Corruption(
                "cluster map watch reply is an incomplete paged snapshot".into(),
            ));
        }
        if let Some(full) = reply.full_snapshot {
            return self.replace_from_snapshot(full).map(|()| true);
        }
        let outcome = match reply.delta {
            Some(delta) => self.apply_delta(delta),
            None if self.loaded
                && reply.revision == self.revision
                && reply.epoch == self.cluster_epoch =>
            {
                Ok(false)
            }
            None => Err(Error::Conflict(
                "cluster map no-op reply does not match local revision/epoch".into(),
            )),
        };
        if outcome.is_err() {
            self.reset();
        }
        outcome
    }

    fn replace_from_snapshot(&mut self, full: ClusterMapEpoch) -> Result<()> {
        full.validate()?;
        check_bound(full.agents.len(), "agents")?;
        check_bound(full.replica_groups.len(), "replica_groups")?;
        check_bound(full.unavailable_replicas.len(), "unavailable_replicas")?;
        let agents = full
            .agents
            .into_iter()
            .map(|agent| (agent.replica_id, agent))
            .collect();
        let replica_groups = full
            .replica_groups
            .into_iter()
            .map(|group| (group.group_id, group))
            .collect();
        *self = Self {
            loaded: true,
            revision: full.revision,
            cluster_epoch: full.epoch,
            agents,
            replica_groups,
            unavailable_replicas: full.unavailable_replicas.into_iter().collect(),
        };
        Ok(())
    }

    fn apply_delta(&mut self, delta: TopologyDelta) -> Result<bool> {
        if !self.loaded || delta.requires_full_resync {
            return Err(Error::Conflict(
                "cluster map delta requires full resync".into(),
            ));
        }
        if delta.from_revision != self.revision {
            return Err(Error::Conflict(
                format!(
                    "cluster map delta revision gap: local={} from={}",
                    self.revision, delta.from_revision
                )
                .into(),
            ));
        }
        if delta.epoch < self.cluster_epoch || delta.to_revision < self.revision {
            return Err(Error::Conflict("cluster map delta regresses epoch".into()));
        }
        if delta.is_noop_for(self.revision, self.cluster_epoch) {
            return Ok(false);
        }
        delta.validate()?;
        check_bound(
            self.agents
                .len()
                .saturating_add(delta.upserted_agents.len()),
            "agents",
        )?;
        check_bound(
            self.replica_groups
                .len()
                .saturating_add(delta.upserted_groups.len()),
            "replica_groups",
        )?;
        check_bound(
            self.unavailable_replicas
                .len()
                .saturating_add(delta.upserted_agents.len())
                .saturating_add(delta.unavailable_replicas.len()),
            "unavailable_replicas",
        )?;
        for replica in &delta.removed_agents {
            self.agents.remove(replica);
            self.unavailable_replicas.remove(replica);
        }
        for agent in delta.upserted_agents {
            if is_unavailable_state(agent.node_state) {
                self.unavailable_replicas.insert(agent.replica_id);
            } else {
                self.unavailable_replicas.remove(&agent.replica_id);
            }
            self.agents.insert(agent.replica_id, agent);
        }
        for group_id in &delta.removed_groups {
            self.replica_groups.remove(group_id);
        }
        for group in delta.upserted_groups {
            self.replica_groups.insert(group.group_id, group);
        }
        let known = &self.agents;
        self.unavailable_replicas.extend(
            delta
                .unavailable_replicas
                .iter()
                .copied()
                .filter(|replica| known.contains_key(replica)),
        );
        self.revision = delta.to_revision;
        self.cluster_epoch = delta.epoch;
        Ok(true)
    }

    /// Materialize a canonical (replica/group-id ordered) [`ClusterMapEpoch`] view.
    ///
    /// `min_term` mirrors the controller's `min_term = epoch` fencing rule.
    pub fn to_cluster_map_epoch(&self) -> ClusterMapEpoch {
        ClusterMapEpoch {
            epoch: self.cluster_epoch,
            revision: self.revision,
            min_term: self.cluster_epoch,
            agents: self.agents.values().cloned().collect(),
            replica_groups: self.replica_groups.values().cloned().collect(),
            unavailable_replicas: self.unavailable_replicas.iter().copied().collect(),
        }
    }
}

fn is_unavailable_state(state: NodeState) -> bool {
    matches!(state, NodeState::Fenced | NodeState::Maintenance)
}

fn check_bound(len: usize, field: &str) -> Result<()> {
    if len > MAX_FULL_RESYNC_RECORDS {
        return Err(Error::ResourceExhausted(
            format!("cluster map {field} exceeds MAX_FULL_RESYNC_RECORDS").into(),
        ));
    }
    Ok(())
}
