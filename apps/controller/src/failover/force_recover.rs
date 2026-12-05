//! Manual emergency break-glass sub-quorum recovery (`POST /v1/ctrl/admin/force-recover`).

use crate::{
    admin_proxy::{build_agent_client_with_timeout, parse_agent_addr},
    audit::AuditInput,
    consensus::{ConsensusEngine, ProposeError},
    store::{AgentRoleUpdate, ControllerCommand},
};
use contracts::{
    agent::{AgentAdmin, AgentStatus, NodeState, PromotePeer, PromoteTermRequest},
    controller::{AgentRecord, ForceRecoverReply, ForceRecoverRequest, ReplicaGroupRecord},
    replication::{AuthorityTerm, ReplicaId, ReplicaRole},
};
use model::{ChunkId, Error};
use pki::{PeerPrincipal, now_ms};
use std::{collections::BTreeMap, sync::Arc, thread, time::Duration};

const LIVE_PROBE_TIMEOUT: Duration = Duration::from_millis(1_500);
const PROMOTE_RPC_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CONCURRENT_PEER_PROBES: usize = 8;

struct ProbedMember {
    replica_id: ReplicaId,
    agent: Arc<AgentRecord>,
    status: AgentStatus,
}

/// Execute explicit operator break-glass sub-quorum manual recovery (`POST /v1/ctrl/admin/force-recover`).
pub fn execute_force_recover(
    consensus: &ConsensusEngine,
    caller: &PeerPrincipal,
    req: ForceRecoverRequest,
) -> std::result::Result<ForceRecoverReply, ProposeError> {
    req.validate()?;
    let _ = consensus.require_leader()?;
    let now_ms = now_ms();

    let ForceRecoverTarget {
        group,
        agents,
        target_agent,
    } = load_force_recover_target(consensus, &req)?;
    let target_addr = parse_agent_addr(&target_agent.rpc_addr)?;
    let target_client =
        build_agent_client_with_timeout(consensus, target_addr, PROMOTE_RPC_TIMEOUT)?;
    let target_status = target_client.status()?;

    // Probe any other group members so surviving reachable peers join the recovered group.
    let (probed, unreachable_or_fenced) =
        probe_manual_recover_peers(consensus, &group, &agents, req.target_replica);
    let (surviving_members, promote_peers) = collect_surviving_peers(req.target_replica, &probed);

    let max_term = probed
        .iter()
        .map(|p| p.status.last_term)
        .max()
        .unwrap_or(AuthorityTerm::ZERO)
        .max(target_status.last_term)
        .max(group.term);
    let reply = promote_target_with_term_retry(
        consensus,
        &target_client,
        &req,
        &target_status,
        max_term,
        promote_peers,
    )?;

    let recovered_group = ReplicaGroupRecord {
        group_id: group.group_id,
        leader_replica: req.target_replica,
        term: reply.term,
        members: surviving_members.clone(),
        erasure: group.erasure,
        last_promotion_ms: now_ms,
        sub_quorum_fail_closed: false,
    };
    let agent_updates = build_force_recover_agent_updates(
        &group,
        req.target_replica,
        &reply,
        &surviving_members,
        &unreachable_or_fenced,
    );

    let actor = if req.actor.is_empty() {
        caller.node_id.clone()
    } else {
        req.actor.clone()
    };
    let req_bytes = serde_json::to_vec(&req).map_err(Error::backend)?;
    let confirmation_digest = model::hex::encode(&ChunkId::from_bytes(&req_bytes).0);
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
        group_update: Some(Box::new(recovered_group.clone())),
        agent_updates,
        audit: Some(Box::new(audit)),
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

struct ForceRecoverTarget {
    group: Arc<ReplicaGroupRecord>,
    agents: BTreeMap<ReplicaId, Arc<AgentRecord>>,
    target_agent: Arc<AgentRecord>,
}

fn load_force_recover_target(
    consensus: &ConsensusEngine,
    req: &ForceRecoverRequest,
) -> std::result::Result<ForceRecoverTarget, ProposeError> {
    let group = consensus
        .store()
        .find_replica_group(req.group_id)?
        .ok_or(Error::NotFound)?;
    if !group.members.contains(&req.target_replica) {
        return Err(Error::InvalidArgument(
            "force-recover target replica is not a member of the specified group".into(),
        )
        .into());
    }
    let agents: BTreeMap<ReplicaId, Arc<AgentRecord>> = consensus
        .store()
        .list_agents_arc()
        .iter()
        .map(|rec| (rec.replica_id, Arc::clone(rec)))
        .collect();
    let target_agent = agents
        .get(&req.target_replica)
        .cloned()
        .ok_or(Error::NotFound)?;
    Ok(ForceRecoverTarget {
        group,
        agents,
        target_agent,
    })
}

fn collect_surviving_peers(
    target_replica: ReplicaId,
    probed: &[ProbedMember],
) -> (Vec<ReplicaId>, Vec<PromotePeer>) {
    let mut surviving_members = vec![target_replica];
    let mut promote_peers = Vec::new();
    for p in probed {
        if p.replica_id != target_replica && !surviving_members.contains(&p.replica_id) {
            surviving_members.push(p.replica_id);
            promote_peers.push(PromotePeer {
                replica: p.replica_id,
                node: p.agent.node_id.clone(),
                rpc_addr: p.agent.rpc_addr.clone(),
            });
        }
    }
    surviving_members.sort();
    (surviving_members, promote_peers)
}

fn promote_target_with_term_retry(
    consensus: &ConsensusEngine,
    target_client: &dyn AgentAdmin,
    req: &ForceRecoverRequest,
    target_status: &AgentStatus,
    max_term: AuthorityTerm,
    promote_peers: Vec<PromotePeer>,
) -> std::result::Result<contracts::agent::PromoteTermReply, ProposeError> {
    let new_term = max_term.next()?;
    match target_client.promote_term(PromoteTermRequest {
        group: req.group_id,
        new_term,
        min_required_order: target_status.last_order,
        peers: promote_peers.clone(),
        force_subquorum: true,
    }) {
        Ok(reply) => Ok(reply),
        Err(err) if PromoteTermRequest::is_stale_term_error(&err) => {
            let refreshed = target_client.status()?;
            let cluster_epoch_term =
                AuthorityTerm(consensus.store().raft_meta().cluster_epoch.max(1));
            let retry_term = max_term
                .max(refreshed.last_term)
                .max(cluster_epoch_term)
                .next()?;
            Ok(target_client.promote_term(PromoteTermRequest {
                group: req.group_id,
                new_term: retry_term,
                min_required_order: refreshed.last_order,
                peers: promote_peers,
                force_subquorum: true,
            })?)
        }
        Err(err) => Err(err.into()),
    }
}

fn build_force_recover_agent_updates(
    group: &ReplicaGroupRecord,
    target_replica: ReplicaId,
    reply: &contracts::agent::PromoteTermReply,
    surviving_members: &[ReplicaId],
    unreachable_or_fenced: &[ReplicaId],
) -> Vec<AgentRoleUpdate> {
    let mut agent_updates = Vec::with_capacity(group.members.len());
    agent_updates.push(AgentRoleUpdate {
        replica_id: target_replica,
        role: ReplicaRole::Primary,
        node_state: Some(NodeState::Active),
        term: Some(reply.term),
        durable_order: Some(reply.durable_order),
        heartbeat_ms: Some(now_ms()),
    });
    for &member_id in &group.members {
        if member_id == target_replica {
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
    agent_updates
}

fn probe_manual_recover_peers(
    consensus: &ConsensusEngine,
    group: &ReplicaGroupRecord,
    agents: &BTreeMap<ReplicaId, Arc<AgentRecord>>,
    target_replica: ReplicaId,
) -> (Vec<ProbedMember>, Vec<ReplicaId>) {
    let peers: Vec<ReplicaId> = group
        .members
        .iter()
        .copied()
        .filter(|member_id| *member_id != target_replica)
        .collect();
    let run_probes = || {
        let mut results = Vec::with_capacity(peers.len());
        for chunk in peers.chunks(MAX_CONCURRENT_PEER_PROBES) {
            thread::scope(|scope| {
                let handles: Vec<_> = chunk
                    .iter()
                    .copied()
                    .map(|member_id| {
                        let agent = agents.get(&member_id).cloned();
                        let handle = scope.spawn(move || {
                            let agent = agent?;
                            if matches!(agent.node_state, NodeState::Maintenance) {
                                return None;
                            }
                            let addr = parse_agent_addr(&agent.rpc_addr).ok()?;
                            let client = build_agent_client_with_timeout(
                                consensus,
                                addr,
                                LIVE_PROBE_TIMEOUT,
                            )
                            .ok()?;
                            match client.status() {
                                Ok(status)
                                    if !matches!(
                                        status.node_state,
                                        NodeState::Fenced | NodeState::Maintenance
                                    ) && !status
                                        .replication
                                        .as_ref()
                                        .is_some_and(|r| r.fenced) =>
                                {
                                    Some(ProbedMember {
                                        replica_id: member_id,
                                        agent,
                                        status,
                                    })
                                }
                                _ => None,
                            }
                        });
                        (member_id, handle)
                    })
                    .collect();
                for (member_id, handle) in handles {
                    results.push((member_id, handle.join().unwrap_or(None)));
                }
            });
        }
        results
    };
    let results = match tokio::runtime::Handle::try_current() {
        Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(run_probes)
        }
        _ => run_probes(),
    };

    let mut probed = Vec::new();
    let mut unreachable_or_fenced = Vec::new();
    for (id, maybe) in results {
        match maybe {
            Some(p) => probed.push(p),
            None => unreachable_or_fenced.push(id),
        }
    }
    (probed, unreachable_or_fenced)
}
