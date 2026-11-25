//! HA `gamja-controller`-driven Tier 1 RPO=0 Auto-Failover Reconciler,
//! strict sub-quorum fail-closed guard, and manual emergency break-glass `force-recover`.
//!
//! Runs exclusively on the active controller leader. Monitors every `ReplicaGroupRecord`
//! against recent `AgentRecord` heartbeats, probes surviving replicas live over mTLS `:7000`,
//! enforces strict majority quorum (`members.len() / 2 + 1`), commits monotonic `AuthorityTerm`
//! bumps with immutable BLAKE3 audit entries, promotes the strictly highest-log survivor via
//! `AgentAdmin::promote_term` (`ReadFence` + `FetchLog`), and immediately updates discovery
//! roles/revision so stateless gateways re-route to the new Primary.

use crate::{
    admin_proxy::{build_agent_client_with_timeout, parse_agent_addr},
    audit::AuditInput,
    consensus::{ConsensusEngine, ProposeError},
    store::{AgentRoleUpdate, ControllerCommand},
};
use contracts::{
    agent::{AgentAdmin, AgentStatus, NodeState, PromotePeer, PromoteTermRequest},
    controller::{
        AgentRecord, ForceRecoverReply, ForceRecoverRequest, PeerRole, ReplicaGroupRecord,
    },
    replication::{AuthorityTerm, ReplicaId, ReplicaRole, quorum_size},
};
use model::{ChunkId, Error, Result};
use std::{
    cmp::Reverse,
    collections::BTreeMap,
    sync::{Arc, Condvar, Mutex},
    thread::{self, JoinHandle},
    time::Duration,
};
use transport::pki::{PeerPrincipal, unix_now_ms};

const LIVE_PROBE_TIMEOUT: Duration = Duration::from_millis(1_500);
const PROMOTE_RPC_TIMEOUT: Duration = Duration::from_secs(10);

struct ProbedMember {
    replica_id: ReplicaId,
    agent: AgentRecord,
    status: AgentStatus,
}

/// Background Tier 1 auto-failover reconciler hosted by [`crate::ControllerNode`].
pub struct FailoverReconciler {
    stop: Arc<(Mutex<bool>, Condvar)>,
    handle: Mutex<Option<JoinHandle<()>>>,
}

impl FailoverReconciler {
    /// Start the leader-gated background Tier 1 failover reconciler thread.
    /// When `failover_grace_ms == 0`, automatic failover is disabled (manual ops still work).
    pub fn start(consensus: Arc<ConsensusEngine>) -> Result<Self> {
        let stop = Arc::new((Mutex::new(false), Condvar::new()));
        if consensus.config().failover_grace_ms == 0 {
            return Ok(Self {
                stop,
                handle: Mutex::new(None),
            });
        }
        let interval = Duration::from_millis(consensus.config().failover_check_interval_ms);
        let worker_stop = stop.clone();
        let node_id = consensus.config().node_id.clone();
        let handle = thread::Builder::new()
            .name(format!("gamja-ctrl-failover-{node_id}"))
            .spawn(move || {
                let (lock, cvar) = &*worker_stop;
                loop {
                    let guard = match lock.lock() {
                        Ok(g) => g,
                        Err(_) => break,
                    };
                    if *guard {
                        break;
                    }
                    let (guard, wait_res) = match cvar.wait_timeout(guard, interval) {
                        Ok(r) => r,
                        Err(_) => break,
                    };
                    if *guard {
                        break;
                    }
                    drop(guard);
                    if !wait_res.timed_out() {
                        continue;
                    }
                    if let Err(err) = reconcile_once(&consensus) {
                        eprintln!("gamja-controller: Tier 1 failover check skipped: {err}");
                    }
                }
            })?;
        Ok(Self {
            stop,
            handle: Mutex::new(Some(handle)),
        })
    }

    pub fn shutdown(&self) {
        if let Ok(mut stopped) = self.stop.0.lock() {
            *stopped = true;
            self.stop.1.notify_all();
        }
        if let Some(handle) = self.handle.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = handle.join();
        }
    }
}

impl Drop for FailoverReconciler {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Run one deterministic Tier 1 failover reconciliation pass across all tracked replica groups.
/// No-op when this controller is not the active quorum leader.
pub fn reconcile_once(consensus: &ConsensusEngine) -> Result<()> {
    if !consensus.is_leader() || !consensus.has_active_quorum() {
        return Ok(());
    }
    let grace_ms = consensus.config().failover_grace_ms;
    if grace_ms == 0 {
        return Ok(());
    }
    let groups = consensus.store().list_replica_groups()?;
    if groups.is_empty() {
        return Ok(());
    }
    let agents_vec = consensus.store().list_agents()?;
    let agents: BTreeMap<ReplicaId, AgentRecord> = agents_vec
        .into_iter()
        .map(|rec| (rec.replica_id, rec))
        .collect();
    let now_ms = unix_now_ms();

    for group in groups {
        if group.members.len() <= 1 {
            continue;
        }
        if let Err(err) = reconcile_group(consensus, &group, &agents, now_ms, grace_ms) {
            eprintln!(
                "gamja-controller: failover reconciliation for group {} failed: {err}",
                group.group_id
            );
        }
    }
    Ok(())
}

fn reconcile_group(
    consensus: &ConsensusEngine,
    group: &ReplicaGroupRecord,
    agents: &BTreeMap<ReplicaId, AgentRecord>,
    now_ms: u64,
    grace_ms: u64,
) -> Result<()> {
    let quorum = quorum_size(group.members.len());
    let leader_agent = agents.get(&group.leader_replica);
    let leader_unhealthy = match leader_agent {
        None => true,
        Some(a) => {
            matches!(a.node_state, NodeState::Fenced | NodeState::Maintenance)
                || a.role != ReplicaRole::Primary
                || now_ms.saturating_sub(a.last_heartbeat_ms) > grace_ms
        }
    };
    let fresh_healthy_count = group
        .members
        .iter()
        .filter(|id| {
            agents.get(id).is_some_and(|a| {
                !matches!(a.node_state, NodeState::Fenced | NodeState::Maintenance)
                    && now_ms.saturating_sub(a.last_heartbeat_ms) <= grace_ms
            })
        })
        .count();

    if !leader_unhealthy && fresh_healthy_count >= quorum && !group.sub_quorum_fail_closed {
        return Ok(());
    }

    // Live-probe every group member over mTLS :7000 to verify real reachability & (term, order).
    let (probed, unreachable_or_fenced) = probe_group_members(consensus, group, agents);

    // STRICT SUB-QUORUM SAFETY: NEVER auto-promote when reachable < quorum!
    if probed.len() < quorum {
        if !group.sub_quorum_fail_closed {
            let mut blocked_group = group.clone();
            blocked_group.sub_quorum_fail_closed = true;
            let agent_updates: Vec<AgentRoleUpdate> = unreachable_or_fenced
                .iter()
                .filter_map(|id| {
                    let rec = agents.get(id)?;
                    Some(AgentRoleUpdate {
                        replica_id: *id,
                        role: rec.role,
                        node_state: Some(NodeState::Fenced),
                        term: None,
                        durable_order: None,
                        heartbeat_ms: None,
                    })
                })
                .collect();
            let audit = AuditInput {
                timestamp_ms: now_ms,
                actor: consensus.config().node_id.clone(),
                actor_role: PeerRole::Controller,
                action: "auto_failover_blocked_subquorum".into(),
                target: group.group_id.to_hex(),
                confirmation_digest: None,
                outcome: "blocked".into(),
                detail: format!(
                    "reachable={}/{} quorum={} leader={}; fail-closed awaiting quorum or manual force-recover",
                    probed.len(),
                    group.members.len(),
                    quorum,
                    group.leader_replica
                ),
            };
            let _ = consensus.propose(ControllerCommand::CommitFailoverUpdate {
                group_update: Some(blocked_group),
                agent_updates,
                audit: Some(audit),
            });
        }
        return Ok(());
    }

    // Quorum is reachable! If current Primary is live and healthy at >= group.term, do not demote.
    let leader_live_healthy = probed.iter().any(|p| {
        p.replica_id == group.leader_replica
            && p.status.role == ReplicaRole::Primary
            && p.status.last_term >= group.term
    });
    if leader_live_healthy {
        if group.sub_quorum_fail_closed {
            let mut restored = group.clone();
            restored.sub_quorum_fail_closed = false;
            let audit = AuditInput {
                timestamp_ms: now_ms,
                actor: consensus.config().node_id.clone(),
                actor_role: PeerRole::Controller,
                action: "auto_failover_quorum_restored".into(),
                target: group.group_id.to_hex(),
                confirmation_digest: None,
                outcome: "ok".into(),
                detail: format!(
                    "quorum restored ({}/{} reachable, quorum={}) with active leader {}",
                    probed.len(),
                    group.members.len(),
                    quorum,
                    group.leader_replica
                ),
            };
            let _ = consensus.propose(ControllerCommand::CommitFailoverUpdate {
                group_update: Some(restored),
                agent_updates: Vec::new(),
                audit: Some(audit),
            });
        }
        return Ok(());
    }

    // Primary is unreachable / Fenced / Maintenance / stepped down AND >= quorum survivors are up.
    // Pick candidate with strictly highest (last_term, last_order), deterministic ReplicaId tie-break.
    let Some(candidate) = probed.iter().max_by_key(|p| {
        (
            p.status.last_term,
            p.status.last_order,
            Reverse(p.replica_id),
        )
    }) else {
        return Ok(());
    };

    let max_seen_term = probed
        .iter()
        .map(|p| p.status.last_term)
        .max()
        .unwrap_or(group.term)
        .max(group.term);
    let new_term = max_seen_term.next()?;
    let min_required_order = candidate.status.last_order;

    // Include ALL other group members in `peers` so quorum size remains `quorum_size(members.len())`
    // and the newly promoted Primary fences/backfills returning stale replicas.
    let mut peers = Vec::with_capacity(group.members.len().saturating_sub(1));
    for &member_id in &group.members {
        if member_id == candidate.replica_id {
            continue;
        }
        if let Some(rec) = agents.get(&member_id) {
            peers.push(PromotePeer {
                replica: member_id,
                node: rec.node_id.clone(),
                rpc_addr: rec.rpc_addr.clone(),
            });
        }
    }

    // Phase 1: Quorum-commit the strictly higher term + leader assignment + BLAKE3 audit entry
    // BEFORE invoking `AgentAdmin::promote_term` so no split-brain controller can reuse `new_term`.
    let promoted_group = ReplicaGroupRecord {
        group_id: group.group_id,
        leader_replica: candidate.replica_id,
        term: new_term,
        members: group.members.clone(),
        erasure: group.erasure,
        last_promotion_ms: now_ms,
        sub_quorum_fail_closed: false,
    };
    let promote_audit = AuditInput {
        timestamp_ms: now_ms,
        actor: consensus.config().node_id.clone(),
        actor_role: PeerRole::Controller,
        action: "auto_failover_promote".into(),
        target: format!("{}:{}", group.group_id, candidate.agent.node_id),
        confirmation_digest: None,
        outcome: "ok".into(),
        detail: format!(
            "promoted replica={} node={} term={} min_order={} reachable={}/{}",
            candidate.replica_id,
            candidate.agent.node_id,
            new_term,
            min_required_order,
            probed.len(),
            group.members.len()
        ),
    };
    let commit = consensus.propose(ControllerCommand::CommitFailoverUpdate {
        group_update: Some(promoted_group),
        agent_updates: Vec::new(),
        audit: Some(promote_audit),
    });
    match commit {
        Ok(outcome) => {
            let _ = outcome.into_result()?;
        }
        Err(ProposeError::NotLeader(_) | ProposeError::NoQuorum(_)) => return Ok(()),
        Err(ProposeError::Other(e)) => return Err(e),
    }

    // Phase 2: Invoke `AgentAdmin::promote_term` on the winning candidate (persists term,
    // runs FetchLog catch-up + quorum ReadFence, attaches Runtime quorum, flips role to Primary).
    let candidate_addr = parse_agent_addr(&candidate.agent.rpc_addr)?;
    let candidate_client =
        build_agent_client_with_timeout(consensus, candidate_addr, PROMOTE_RPC_TIMEOUT)?;
    let promote_req = PromoteTermRequest {
        group: group.group_id,
        new_term,
        min_required_order,
        peers,
        force_subquorum: false,
    };
    match candidate_client.promote_term(promote_req) {
        Ok(reply) => {
            // Phase 3: Atomically flip discovered agent roles (`Primary`/`Follower`) and bump
            // discovery revision so `/v1/ctrl/discover` immediately re-routes stateless gateways.
            let promoted_at_ms = unix_now_ms();
            let mut agent_updates = Vec::with_capacity(group.members.len());
            agent_updates.push(AgentRoleUpdate {
                replica_id: candidate.replica_id,
                role: ReplicaRole::Primary,
                node_state: Some(NodeState::Active),
                term: Some(reply.term),
                durable_order: Some(reply.durable_order),
                heartbeat_ms: Some(promoted_at_ms),
            });
            for &member_id in &group.members {
                if member_id == candidate.replica_id {
                    continue;
                }
                let is_unreachable = unreachable_or_fenced.contains(&member_id);
                agent_updates.push(AgentRoleUpdate {
                    replica_id: member_id,
                    role: ReplicaRole::Follower,
                    node_state: is_unreachable.then_some(NodeState::Fenced),
                    term: None,
                    durable_order: None,
                    heartbeat_ms: None,
                });
            }
            let _ = consensus.propose(ControllerCommand::CommitFailoverUpdate {
                group_update: None,
                agent_updates,
                audit: None,
            });
            Ok(())
        }
        Err(err) => {
            let fail_audit = AuditInput {
                timestamp_ms: unix_now_ms(),
                actor: consensus.config().node_id.clone(),
                actor_role: PeerRole::Controller,
                action: "auto_failover_promote_failed".into(),
                target: format!("{}:{}", group.group_id, candidate.agent.node_id),
                confirmation_digest: None,
                outcome: "failed".into(),
                detail: format!("promote_term(term={new_term}) failed: {err}"),
            };
            let _ = consensus.propose(ControllerCommand::CommitFailoverUpdate {
                group_update: None,
                agent_updates: Vec::new(),
                audit: Some(fail_audit),
            });
            Err(err)
        }
    }
}

/// Execute explicit operator break-glass sub-quorum manual recovery (`POST /v1/ctrl/admin/force-recover`).
pub fn execute_force_recover(
    consensus: &ConsensusEngine,
    caller: &PeerPrincipal,
    req: ForceRecoverRequest,
) -> std::result::Result<ForceRecoverReply, ProposeError> {
    req.validate()?;
    let _ = consensus.require_leader()?;
    let now_ms = unix_now_ms();

    let group = consensus
        .store()
        .find_replica_group(req.group_id)?
        .ok_or(Error::NotFound)?;
    if !group.members.contains(&req.target_replica) {
        return Err(Error::InvalidArgument(
            "force-recover target replica is not a member of the specified group",
        )
        .into());
    }

    let agents_vec = consensus.store().list_agents()?;
    let agents: BTreeMap<ReplicaId, AgentRecord> = agents_vec
        .into_iter()
        .map(|rec| (rec.replica_id, rec))
        .collect();
    let target_agent = agents
        .get(&req.target_replica)
        .cloned()
        .ok_or(Error::NotFound)?;

    // Probe the target live to confirm reachability and obtain its current (term, order).
    let target_addr = parse_agent_addr(&target_agent.rpc_addr)?;
    let target_client =
        build_agent_client_with_timeout(consensus, target_addr, PROMOTE_RPC_TIMEOUT)?;
    let target_status = target_client.status()?;

    // Probe any other group members so surviving reachable peers join the recovered group.
    let (probed, unreachable_or_fenced) = probe_group_members(consensus, &group, &agents);
    let mut surviving_members = vec![req.target_replica];
    let mut promote_peers = Vec::new();
    for p in &probed {
        if p.replica_id != req.target_replica && !surviving_members.contains(&p.replica_id) {
            surviving_members.push(p.replica_id);
            promote_peers.push(PromotePeer {
                replica: p.replica_id,
                node: p.agent.node_id.clone(),
                rpc_addr: p.agent.rpc_addr.clone(),
            });
        }
    }
    surviving_members.sort();

    let max_term = probed
        .iter()
        .map(|p| p.status.last_term)
        .max()
        .unwrap_or(AuthorityTerm::ZERO)
        .max(target_status.last_term)
        .max(group.term);
    let new_term = max_term.next()?;

    let actor = if req.actor.is_empty() {
        caller.node_id.clone()
    } else {
        req.actor.clone()
    };
    let req_bytes = serde_json::to_vec(&req).map_err(|e| Error::Backend(Box::new(e)))?;
    let confirmation_digest = hex_encode(&ChunkId::from_bytes(&req_bytes).0);

    let reply = target_client.promote_term(PromoteTermRequest {
        group: req.group_id,
        new_term,
        min_required_order: target_status.last_order,
        peers: promote_peers,
        force_subquorum: true,
    })?;

    let recovered_group = ReplicaGroupRecord {
        group_id: group.group_id,
        leader_replica: req.target_replica,
        term: reply.term,
        members: surviving_members.clone(),
        erasure: group.erasure,
        last_promotion_ms: now_ms,
        sub_quorum_fail_closed: false,
    };

    let mut agent_updates = Vec::with_capacity(group.members.len());
    agent_updates.push(AgentRoleUpdate {
        replica_id: req.target_replica,
        role: ReplicaRole::Primary,
        node_state: Some(NodeState::Active),
        term: Some(reply.term),
        durable_order: Some(reply.durable_order),
        heartbeat_ms: Some(unix_now_ms()),
    });
    for &member_id in &group.members {
        if member_id == req.target_replica {
            continue;
        }
        let is_dead =
            unreachable_or_fenced.contains(&member_id) || !surviving_members.contains(&member_id);
        agent_updates.push(AgentRoleUpdate {
            replica_id: member_id,
            role: ReplicaRole::Follower,
            node_state: is_dead.then_some(NodeState::Fenced),
            term: None,
            durable_order: None,
            heartbeat_ms: None,
        });
    }

    let detail = format!(
        "manual sub-quorum force-recover promoted replica={} node={} term={} durable_order={} surviving={}/{}{}",
        req.target_replica,
        target_agent.node_id,
        reply.term,
        reply.durable_order,
        surviving_members.len(),
        group.members.len(),
        if req.reason.is_empty() {
            String::new()
        } else {
            format!(" reason={}", req.reason)
        }
    );
    let audit = AuditInput {
        timestamp_ms: now_ms,
        actor,
        actor_role: caller.role,
        action: "force_recover_subquorum".into(),
        target: format!("{}:{}", req.group_id, target_agent.node_id),
        confirmation_digest: Some(confirmation_digest),
        outcome: "ok".into(),
        detail: detail.clone(),
    };
    let committed = consensus.propose(ControllerCommand::CommitFailoverUpdate {
        group_update: Some(recovered_group.clone()),
        agent_updates,
        audit: Some(audit),
    })?;
    let (_, entry) = committed.into_result()?;
    let entry = entry.ok_or_else(|| {
        Error::Corruption("missing audit entry after force-recover commit".into())
    })?;

    Ok(ForceRecoverReply {
        ok: true,
        group: recovered_group,
        durable_order: reply.durable_order,
        audit_seq: entry.seq,
        audit_hash: entry.entry_hash,
        detail,
    })
}

fn probe_group_members(
    consensus: &ConsensusEngine,
    group: &ReplicaGroupRecord,
    agents: &BTreeMap<ReplicaId, AgentRecord>,
) -> (Vec<ProbedMember>, Vec<ReplicaId>) {
    let results: Vec<(ReplicaId, Option<ProbedMember>)> = thread::scope(|scope| {
        let handles: Vec<_> = group
            .members
            .iter()
            .copied()
            .map(|member_id| {
                let agent = agents.get(&member_id).cloned();
                scope.spawn(move || {
                    let Some(agent) = agent else {
                        return (member_id, None);
                    };
                    if matches!(agent.node_state, NodeState::Maintenance) {
                        return (member_id, None);
                    }
                    let Ok(addr) = parse_agent_addr(&agent.rpc_addr) else {
                        return (member_id, None);
                    };
                    let Ok(client) =
                        build_agent_client_with_timeout(consensus, addr, LIVE_PROBE_TIMEOUT)
                    else {
                        return (member_id, None);
                    };
                    match client.status() {
                        Ok(status)
                            if !matches!(
                                status.node_state,
                                NodeState::Fenced | NodeState::Maintenance
                            ) && !status.replication.as_ref().is_some_and(|r| r.fenced) =>
                        {
                            (
                                member_id,
                                Some(ProbedMember {
                                    replica_id: member_id,
                                    agent,
                                    status,
                                }),
                            )
                        }
                        _ => (member_id, None),
                    }
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap_or((ReplicaId([0; 16]), None)))
            .collect()
    });

    let mut probed = Vec::new();
    let mut unreachable_or_fenced = Vec::new();
    for (id, maybe) in results {
        match maybe {
            Some(p) => probed.push(p),
            None if id != ReplicaId([0; 16]) => unreachable_or_fenced.push(id),
            None => {}
        }
    }
    (probed, unreachable_or_fenced)
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}
