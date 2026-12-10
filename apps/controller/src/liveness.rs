//! Volatile Leader-RAM `LivenessLeaseTable` for 10,000+ node heartbeat absorption
//! with **0 Raft WAL fsyncs** and **0 revision bumps** in steady state, plus
//! `leader_grace_window` (`2 * heartbeat_interval`) protection after leader election.

use crate::store::AgentsSnapshot;
use arc_swap::{ArcSwap, ArcSwapOption};
use contracts::{
    agent::{AgentStatus, MaintenanceKind, NodeState},
    controller::AgentRecord,
    replication::ReplicaId,
};
use model::CachePadded;
use parking_lot::RwLock;
use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

const LIVENESS_SHARDS: usize = 16;

fn liveness_shard_index(replica_id: ReplicaId) -> usize {
    let raw = replica_id.0;
    let lo = u64::from_le_bytes(raw[..8].try_into().unwrap_or([0; 8]));
    let hi = u64::from_le_bytes(raw[8..].try_into().unwrap_or([0; 8]));
    let mixed = (lo ^ hi).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    ((mixed ^ (mixed >> 32)) as usize) & (LIVENESS_SHARDS - 1)
}

#[derive(Clone, Default)]
struct LeaseMeta {
    in_flight_maintenance: Vec<MaintenanceKind>,
    last_status: Option<AgentStatus>,
}

struct LeaseEntry {
    node_id: String,
    last_heartbeat_ms: AtomicU64,
    reported_degraded: AtomicBool,
    meta: ArcSwap<LeaseMeta>,
}

impl LeaseEntry {
    fn new(
        node_id: String,
        last_heartbeat_ms: u64,
        in_flight_maintenance: Vec<MaintenanceKind>,
        last_status: Option<AgentStatus>,
        reported_degraded: bool,
    ) -> Self {
        Self {
            node_id,
            last_heartbeat_ms: AtomicU64::new(last_heartbeat_ms),
            reported_degraded: AtomicBool::new(reported_degraded),
            meta: ArcSwap::from_pointee(LeaseMeta {
                in_flight_maintenance,
                last_status,
            }),
        }
    }
}

/// Leader-local volatile lease table keeping steady-state agent heartbeats off Raft WAL.
pub struct LivenessLeaseTable {
    leader_grace_window_ms: u64,
    leader_elected_at: ArcSwapOption<Instant>,
    leader_elected_at_ms: AtomicU64,
    shards: [CachePadded<RwLock<BTreeMap<ReplicaId, LeaseEntry>>>; LIVENESS_SHARDS],
}

impl LivenessLeaseTable {
    pub fn new(leader_grace_window_ms: u64) -> Self {
        Self {
            leader_grace_window_ms,
            leader_elected_at: ArcSwapOption::empty(),
            leader_elected_at_ms: AtomicU64::new(0),
            shards: std::array::from_fn(|_| CachePadded::new(RwLock::new(BTreeMap::new()))),
        }
    }

    fn shard(&self, replica_id: ReplicaId) -> &RwLock<BTreeMap<ReplicaId, LeaseEntry>> {
        &self.shards[liveness_shard_index(replica_id)]
    }

    /// Reset volatile leases and start the `leader_grace_window` (`2 * heartbeat_interval`)
    /// when this controller assumes leadership.
    pub fn on_become_leader(&self, now_ms: u64) {
        self.leader_elected_at.store(Some(Arc::new(Instant::now())));
        self.leader_elected_at_ms.store(now_ms, Ordering::Release);
        for shard in &self.shards {
            shard.write().clear();
        }
    }

    /// Clear volatile leader state when stepping down to Follower/Candidate.
    pub fn on_step_down(&self) {
        self.leader_elected_at.store(None);
        self.leader_elected_at_ms.store(0, Ordering::Release);
        for shard in &self.shards {
            shard.write().clear();
        }
    }

    pub fn leader_grace_window_ms(&self) -> u64 {
        self.leader_grace_window_ms
    }

    pub fn leader_elected_at_ms(&self) -> u64 {
        self.leader_elected_at_ms.load(Ordering::Acquire)
    }

    /// Returns `true` while newly elected leader is inside `2 * heartbeat_interval`
    /// accepting re-heartbeats to rebuild `LivenessLeaseTable` with 0 false failovers.
    pub fn in_leader_grace_window(&self) -> bool {
        self.leader_elected_at
            .load()
            .as_ref()
            .is_some_and(|elected| {
                elected.elapsed() < Duration::from_millis(self.leader_grace_window_ms)
            })
    }

    /// Returns `true` if `now_ms` falls within `leader_grace_window_ms` of `leader_elected_at_ms`.
    /// Used by deterministic time-controlled reconciliation; production wall-clock checks
    /// continue using monotonic [`Self::in_leader_grace_window`].
    pub fn in_leader_grace_window_at(&self, now_ms: u64) -> bool {
        let elected_ms = self.leader_elected_at_ms.load(Ordering::Acquire);
        elected_ms != 0 && now_ms.saturating_sub(elected_ms) < self.leader_grace_window_ms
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
        let shard = self.shard(replica_id);
        {
            let guard = shard.read();
            if let Some(entry) = guard.get(&replica_id)
                && entry.node_id == node_id
            {
                entry.last_heartbeat_ms.store(now_ms, Ordering::Release);
                entry
                    .reported_degraded
                    .store(reported_degraded, Ordering::Release);
                entry.meta.store(Arc::new(LeaseMeta {
                    in_flight_maintenance,
                    last_status,
                }));
                return;
            }
        }
        let mut guard = shard.write();
        if let Some(entry) = guard.get_mut(&replica_id) {
            if entry.node_id != node_id {
                entry.node_id = node_id.to_owned();
            }
            entry.last_heartbeat_ms.store(now_ms, Ordering::Release);
            entry
                .reported_degraded
                .store(reported_degraded, Ordering::Release);
            entry.meta.store(Arc::new(LeaseMeta {
                in_flight_maintenance,
                last_status,
            }));
            return;
        }
        guard.insert(
            replica_id,
            LeaseEntry::new(
                node_id.to_owned(),
                now_ms,
                in_flight_maintenance,
                last_status,
                reported_degraded,
            ),
        );
    }

    /// Refresh volatile liveness for a node reported alive via upward tree aggregation.
    pub fn record_alive(&self, replica_id: ReplicaId, node_id: &str, now_ms: u64) {
        let shard = self.shard(replica_id);
        {
            let guard = shard.read();
            if let Some(entry) = guard.get(&replica_id) {
                entry.last_heartbeat_ms.fetch_max(now_ms, Ordering::AcqRel);
                entry.reported_degraded.store(false, Ordering::Release);
                return;
            }
        }
        let mut guard = shard.write();
        let entry = guard.entry(replica_id).or_insert_with(|| {
            LeaseEntry::new(node_id.to_owned(), now_ms, Vec::new(), None, false)
        });
        entry.last_heartbeat_ms.fetch_max(now_ms, Ordering::AcqRel);
        entry.reported_degraded.store(false, Ordering::Release);
    }

    pub fn lease_count(&self) -> usize {
        self.shards.iter().map(|s| s.read().len()).sum()
    }

    /// Effective last-seen timestamp for failover/liveness checks:
    /// clamps agents without a volatile lease yet on this leader to `leader_elected_at_ms`
    /// so stale persisted timestamps from before failover never trigger false failovers.
    pub fn effective_heartbeat_ms(
        &self,
        replica_id: ReplicaId,
        durable_last_heartbeat_ms: u64,
    ) -> u64 {
        let volatile = self
            .shard(replica_id)
            .read()
            .get(&replica_id)
            .map_or(0, |entry| entry.last_heartbeat_ms.load(Ordering::Acquire));
        volatile
            .max(durable_last_heartbeat_ms)
            .max(self.leader_elected_at_ms.load(Ordering::Acquire))
    }

    /// Merge volatile RAM heartbeat timestamps & status onto durable `AgentRecord`s,
    /// borrowing directly from the persistent snapshot view without an intermediate `Vec`
    /// and sharing unchanged `Arc<AgentRecord>` handles without cloning.
    pub fn merge_agents(&self, agents: &AgentsSnapshot) -> Vec<Arc<AgentRecord>> {
        let guards: [_; LIVENESS_SHARDS] = std::array::from_fn(|idx| self.shards[idx].read());
        if guards.iter().all(|g| g.is_empty()) {
            return agents.to_vec();
        }
        let mut out = Vec::with_capacity(agents.len());
        for agent in agents.iter() {
            let idx = liveness_shard_index(agent.replica_id);
            match guards[idx].get(&agent.replica_id) {
                Some(entry) => out.push(overlay_entry_arc(agent, entry)),
                None => out.push(Arc::clone(agent)),
            }
        }
        out
    }

    /// Merge volatile RAM heartbeat timestamp & status onto a single durable `AgentRecord`.
    pub fn merge_agent(&self, mut agent: AgentRecord) -> AgentRecord {
        let guard = self.shard(agent.replica_id).read();
        if let Some(entry) = guard.get(&agent.replica_id) {
            apply_entry_to_record(&mut agent, entry);
        }
        agent
    }
}

fn compute_overlaid_status(agent: &AgentRecord, meta: &LeaseMeta) -> Option<AgentStatus> {
    if let Some(live) = meta.last_status.as_ref() {
        let needs_maint_fill =
            live.in_flight_maintenance.is_empty() && !meta.in_flight_maintenance.is_empty();
        if live.node_state == agent.node_state && live.role == agent.role && !needs_maint_fill {
            return (agent.last_status.as_ref() != Some(live)).then(|| live.clone());
        }
        let mut live_status = live.clone();
        // Durable authority remains authoritative for fenced/maintenance/role transitions.
        live_status.node_state = agent.node_state;
        live_status.role = agent.role;
        if needs_maint_fill {
            live_status.in_flight_maintenance = meta.in_flight_maintenance.clone();
        }
        (agent.last_status.as_ref() != Some(&live_status)).then_some(live_status)
    } else if let Some(st) = agent.last_status.as_ref()
        && !meta.in_flight_maintenance.is_empty()
        && st.in_flight_maintenance != meta.in_flight_maintenance
    {
        let mut updated = st.clone();
        updated.in_flight_maintenance = meta.in_flight_maintenance.clone();
        Some(updated)
    } else {
        None
    }
}

fn overlay_entry_arc(agent: &Arc<AgentRecord>, entry: &LeaseEntry) -> Arc<AgentRecord> {
    let last_heartbeat_ms = entry.last_heartbeat_ms.load(Ordering::Acquire);
    let new_hb = (last_heartbeat_ms > agent.last_heartbeat_ms).then_some(last_heartbeat_ms);
    let meta = entry.meta.load();
    let new_status = compute_overlaid_status(agent, &meta);
    if entry.reported_degraded.load(Ordering::Acquire) && agent.node_state == NodeState::Active {
        // Volatile signal only; durable state stays authoritative unless transitioned.
    }
    if new_hb.is_none() && new_status.is_none() {
        return Arc::clone(agent);
    }
    let mut updated = (**agent).clone();
    if let Some(hb) = new_hb {
        updated.last_heartbeat_ms = hb;
    }
    if let Some(status) = new_status {
        updated.last_status = Some(status);
    }
    Arc::new(updated)
}

fn apply_entry_to_record(agent: &mut AgentRecord, entry: &LeaseEntry) {
    let last_heartbeat_ms = entry.last_heartbeat_ms.load(Ordering::Acquire);
    if last_heartbeat_ms > agent.last_heartbeat_ms {
        agent.last_heartbeat_ms = last_heartbeat_ms;
    }
    let meta = entry.meta.load();
    if let Some(status) = compute_overlaid_status(agent, &meta) {
        agent.last_status = Some(status);
    }
    if entry.reported_degraded.load(Ordering::Acquire) && agent.node_state == NodeState::Active {
        // Volatile signal only; durable state stays authoritative unless transitioned.
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::replication::ReplicaRole;

    fn mk_rep(id: u32) -> ReplicaId {
        let mut raw = [0u8; 16];
        raw[12..16].copy_from_slice(&id.to_be_bytes());
        ReplicaId(raw)
    }

    fn mk_agent(id: u32) -> AgentRecord {
        AgentRecord {
            replica_id: mk_rep(id),
            pool_id: "01".repeat(16),
            node_id: format!("node-{id:04}"),
            rack: "rack-a".into(),
            rpc_addr: format!("10.0.0.{}:7000", (id % 250) + 1),
            metrics_addr: None,
            role: ReplicaRole::Standalone,
            node_state: NodeState::Active,
            last_heartbeat_ms: 500,
            last_status: None,
            zone: None,
            media_class: None,
            tier_role: None,
            labels: BTreeMap::new(),
            primary_affinity: None,
        }
    }

    #[test]
    fn sharded_liveness_concurrent_updates_and_grace_window() {
        let table = LivenessLeaseTable::new(5_000);
        assert!(!table.in_leader_grace_window() && table.lease_count() == 0);
        table.on_become_leader(1_000);
        assert!(
            table.in_leader_grace_window()
                && table.in_leader_grace_window_at(1_000)
                && table.in_leader_grace_window_at(5_999)
                && !table.in_leader_grace_window_at(6_000)
                && table.effective_heartbeat_ms(mk_rep(1), 500) == 1_000
        );

        std::thread::scope(|s| {
            for w in 0..4u32 {
                let t = &table;
                s.spawn(move || {
                    for o in 0..32u32 {
                        let id = w * 32 + o + 1;
                        let (r, nid) = (mk_rep(id), format!("node-{id:04}"));
                        t.record_heartbeat(
                            r,
                            &nid,
                            2_000 + u64::from(id),
                            vec![MaintenanceKind::Scrub],
                            None,
                            false,
                        );
                        t.record_alive(r, &nid, 3_000 + u64::from(id));
                    }
                });
            }
        });

        assert_eq!(table.lease_count(), 128);
        let inputs = AgentsSnapshot::from_agents((1..=128).map(|id| Arc::new(mk_agent(id))));
        let merged = table.merge_agents(&inputs);
        assert_eq!(merged.len(), 128);
        assert!(merged.iter().enumerate().all(|(i, a)| {
            let exp = 3_001 + i as u64;
            a.last_heartbeat_ms == exp && table.effective_heartbeat_ms(a.replica_id, 500) == exp
        }));
        assert_eq!(table.merge_agent(mk_agent(42)).last_heartbeat_ms, 3_042);

        table.on_step_down();
        assert!(
            !table.in_leader_grace_window()
                && !table.in_leader_grace_window_at(1_000)
                && table.leader_elected_at_ms() == 0
                && table.lease_count() == 0
        );
    }
}
