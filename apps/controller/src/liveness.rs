//! Volatile Leader-RAM `LivenessLeaseTable` for 10,000+ node heartbeat absorption
//! with **0 Raft WAL fsyncs** and **0 revision bumps** in steady state, plus
//! `leader_grace_window` (`2 * heartbeat_interval`) protection after leader election.

use contracts::{
    agent::{AgentStatus, MaintenanceKind, NodeState},
    controller::AgentRecord,
    replication::ReplicaId,
};
use std::{
    collections::BTreeMap,
    sync::RwLock,
    time::{Duration, Instant},
};

/// Ephemeral per-agent liveness & telemetry lease held exclusively in Leader RAM.
#[derive(Clone, Debug)]
pub struct VolatileAgentLease {
    pub replica_id: ReplicaId,
    pub node_id: String,
    pub last_heartbeat_ms: u64,
    pub in_flight_maintenance: Vec<MaintenanceKind>,
    pub last_status: Option<AgentStatus>,
    pub reported_degraded: bool,
}

struct LivenessState {
    leases: BTreeMap<ReplicaId, VolatileAgentLease>,
    by_node: BTreeMap<String, ReplicaId>,
    leader_elected_at: Option<Instant>,
    leader_elected_at_ms: u64,
}

/// Leader-local volatile lease table keeping steady-state agent heartbeats off Raft WAL.
pub struct LivenessLeaseTable {
    leader_grace_window_ms: u64,
    inner: RwLock<LivenessState>,
}

impl LivenessLeaseTable {
    pub fn new(leader_grace_window_ms: u64) -> Self {
        Self {
            leader_grace_window_ms,
            inner: RwLock::new(LivenessState {
                leases: BTreeMap::new(),
                by_node: BTreeMap::new(),
                leader_elected_at: None,
                leader_elected_at_ms: 0,
            }),
        }
    }

    /// Reset volatile leases and start the `leader_grace_window` (`2 * heartbeat_interval`)
    /// when this controller assumes leadership.
    pub fn on_become_leader(&self, now_ms: u64) {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        guard.leases.clear();
        guard.by_node.clear();
        guard.leader_elected_at = Some(Instant::now());
        guard.leader_elected_at_ms = now_ms;
    }

    /// Clear volatile leader state when stepping down to Follower/Candidate.
    pub fn on_step_down(&self) {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        guard.leases.clear();
        guard.by_node.clear();
        guard.leader_elected_at = None;
        guard.leader_elected_at_ms = 0;
    }

    pub fn leader_grace_window_ms(&self) -> u64 {
        self.leader_grace_window_ms
    }

    pub fn leader_elected_at_ms(&self) -> u64 {
        self.inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .leader_elected_at_ms
    }

    /// Returns `true` while newly elected leader is inside `2 * heartbeat_interval`
    /// accepting re-heartbeats to rebuild `LivenessLeaseTable` with 0 false failovers.
    pub fn in_leader_grace_window(&self) -> bool {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        guard.leader_elected_at.is_some_and(|elected| {
            elected.elapsed() < Duration::from_millis(self.leader_grace_window_ms)
        })
    }

    /// Record a steady-state heartbeat in RAM only (0 Raft fsyncs, 0 revision bumps).
    pub fn record_heartbeat(
        &self,
        replica_id: ReplicaId,
        node_id: &str,
        now_ms: u64,
        in_flight_maintenance: Vec<MaintenanceKind>,
        last_status: Option<AgentStatus>,
        reported_degraded: bool,
    ) {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        guard.by_node.insert(node_id.to_owned(), replica_id);
        guard.leases.insert(
            replica_id,
            VolatileAgentLease {
                replica_id,
                node_id: node_id.to_owned(),
                last_heartbeat_ms: now_ms,
                in_flight_maintenance,
                last_status,
                reported_degraded,
            },
        );
    }

    /// Refresh volatile liveness for a node reported alive via upward tree aggregation.
    pub fn record_alive(&self, replica_id: ReplicaId, node_id: &str, now_ms: u64) {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        guard.by_node.insert(node_id.to_owned(), replica_id);
        let entry = guard
            .leases
            .entry(replica_id)
            .or_insert_with(|| VolatileAgentLease {
                replica_id,
                node_id: node_id.to_owned(),
                last_heartbeat_ms: now_ms,
                in_flight_maintenance: Vec::new(),
                last_status: None,
                reported_degraded: false,
            });
        entry.last_heartbeat_ms = entry.last_heartbeat_ms.max(now_ms);
        entry.reported_degraded = false;
    }

    pub fn lease_count(&self) -> usize {
        self.inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .leases
            .len()
    }

    pub fn get_lease(&self, replica_id: ReplicaId) -> Option<VolatileAgentLease> {
        self.inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .leases
            .get(&replica_id)
            .cloned()
    }

    /// Effective last-seen timestamp for failover/liveness checks:
    /// clamps agents without a volatile lease yet on this leader to `leader_elected_at_ms`
    /// so stale persisted timestamps from before failover never trigger false failovers.
    pub fn effective_heartbeat_ms(
        &self,
        replica_id: ReplicaId,
        durable_last_heartbeat_ms: u64,
    ) -> u64 {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        let volatile = guard
            .leases
            .get(&replica_id)
            .map_or(0, |lease| lease.last_heartbeat_ms);
        volatile
            .max(durable_last_heartbeat_ms)
            .max(guard.leader_elected_at_ms)
    }

    /// Merge volatile RAM heartbeat timestamps & status onto durable `AgentRecord`s.
    pub fn merge_agents(&self, mut agents: Vec<AgentRecord>) -> Vec<AgentRecord> {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        if guard.leases.is_empty() {
            return agents;
        }
        for agent in &mut agents {
            if let Some(lease) = guard.leases.get(&agent.replica_id) {
                apply_lease_to_record(agent, lease);
            }
        }
        agents
    }

    /// Merge volatile RAM heartbeat timestamp & status onto a single durable `AgentRecord`.
    pub fn merge_agent(&self, mut agent: AgentRecord) -> AgentRecord {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        if let Some(lease) = guard.leases.get(&agent.replica_id) {
            apply_lease_to_record(&mut agent, lease);
        }
        agent
    }
}

fn apply_lease_to_record(agent: &mut AgentRecord, lease: &VolatileAgentLease) {
    if lease.last_heartbeat_ms > agent.last_heartbeat_ms {
        agent.last_heartbeat_ms = lease.last_heartbeat_ms;
    }
    if let Some(mut live_status) = lease.last_status.clone() {
        // Durable authority remains authoritative for fenced/maintenance/role transitions.
        live_status.node_state = agent.node_state;
        live_status.role = agent.role;
        if live_status.in_flight_maintenance.is_empty() && !lease.in_flight_maintenance.is_empty() {
            live_status.in_flight_maintenance = lease.in_flight_maintenance.clone();
        }
        agent.last_status = Some(live_status);
    } else if let Some(st) = agent.last_status.as_mut()
        && !lease.in_flight_maintenance.is_empty()
    {
        st.in_flight_maintenance = lease.in_flight_maintenance.clone();
    }
    if lease.reported_degraded && agent.node_state == NodeState::Active {
        // Volatile signal only; durable state stays authoritative unless transitioned.
    }
}
