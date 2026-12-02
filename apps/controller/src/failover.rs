//! 1-Commit `ClusterMapEpoch` Failover (`E -> E+1`, `min_term = E+1`),
//! async promotion audit recording (`POST /v1/ctrl/promotion-audit`),
//! and manual emergency break-glass `force-recover` (`POST /v1/ctrl/admin/force-recover`).
//!
//! Runs exclusively on the active controller leader. Instead of probing every group one-by-one,
//! `reconcile_once` respects `leader_grace_window` (`2 * heartbeat_interval`), detects agents
//! unreachable beyond `failover_grace_ms`, and commits ONE `ControllerCommand::AdvanceClusterEpoch`
//! to Raft so all affected surviving agents perform parallel RPO=0 quorum self-promotion.

use crate::{
    admin_proxy::{build_agent_client_with_timeout, parse_agent_addr},
    api::{error_response, ok_json, propose_error_response},
    audit::AuditInput,
    consensus::{ConsensusEngine, ProposeError},
    store::{AdvanceClusterEpochCmd, AgentRoleUpdate, ControllerCommand, RecordPromotionAuditCmd},
};
use contracts::{
    agent::{AgentAdmin, AgentStatus, NodeState, PromotePeer, PromoteTermRequest},
    controller::{
        AgentRecord, ForceRecoverReply, ForceRecoverRequest, PeerRole, ReplicaGroupRecord,
    },
    events::{CloudEvent, EventSeverity},
    replication::{AuthorityTerm, ReplicaId, ReplicaRole, quorum_size},
};
use gateway_kit::SupervisedWorker;
use model::{ChunkId, Error, Result};
use pki::{PeerPrincipal, unix_now_ms};
use std::{collections::BTreeMap, sync::Arc, thread, time::Duration};
use transport::{
    ControllerHttpResponse, control::PromotionAuditReply, control::PromotionAuditRequest,
};

const LIVE_PROBE_TIMEOUT: Duration = Duration::from_millis(1_500);
const PROMOTE_RPC_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CONCURRENT_PEER_PROBES: usize = 8;

struct ProbedMember {
    replica_id: ReplicaId,
    agent: AgentRecord,
    status: AgentStatus,
}

/// Background 1-commit epoch failover detector hosted by [`crate::ControllerNode`].
pub struct FailoverReconciler {
    worker: Option<SupervisedWorker>,
}

impl FailoverReconciler {
    /// Start the leader-gated background failover detector thread.
    /// When `failover_grace_ms == 0`, automatic failover is disabled (manual ops still work).
    pub fn start(consensus: Arc<ConsensusEngine>) -> Result<Self> {
        if consensus.config().failover_grace_ms == 0 {
            return Ok(Self { worker: None });
        }
        let interval = Duration::from_millis(consensus.config().failover_check_interval_ms);
        let node_id = consensus.config().node_id.clone();
        let worker =
            SupervisedWorker::spawn(format!("gamja-ctrl-failover-{node_id}"), move |signal| {
                while signal.wait_interval(interval) {
                    if let Err(err) = reconcile_once(&consensus) {
                        model::log::warn(
                            "gamja-controller",
                            "epoch failover check skipped",
                            &[model::log::Field::display("error", &err)],
                        );
                    }
                }
                Ok(())
            })?;
        Ok(Self {
            worker: Some(worker),
        })
    }

    pub fn shutdown(&self) {
        if let Some(worker) = &self.worker {
            let _ = worker.shutdown();
        }
    }
}

impl Drop for FailoverReconciler {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Run one 1-commit `ClusterMapEpoch` (`E -> E+1`) failover detection pass.
/// No-op when not leader, inside `leader_grace_window`, or when `failover_grace_ms == 0`.
pub fn reconcile_once(consensus: &ConsensusEngine) -> Result<()> {
    if !consensus.is_leader() || !consensus.has_active_quorum() {
        return Ok(());
    }
    let grace_ms = consensus.config().failover_grace_ms;
    if grace_ms == 0 {
        return Ok(());
    }
    // Enforce leader_grace_window (2 * heartbeat_interval) so newly elected leaders rebuild
    // volatile liveness leases from re-heartbeats with 0 false failovers.
    if consensus.ephemeral().in_leader_grace_window() {
        return Ok(());
    }

    let store = consensus.store();
    let groups = store.list_replica_groups_arc()?;
    let agents = consensus.ephemeral().merge_agents(store.list_agents()?);
    if agents.is_empty() {
        return Ok(());
    }

    let now_ms = unix_now_ms();
    let mut failed_agents: Vec<ReplicaId> = agents
        .iter()
        .filter(|a| !matches!(a.node_state, NodeState::Fenced | NodeState::Maintenance))
        .filter(|a| {
            let eff_hb = consensus
                .ephemeral()
                .effective_heartbeat_ms(a.replica_id, a.last_heartbeat_ms);
            now_ms.saturating_sub(eff_hb) > grace_ms
        })
        .map(|a| a.replica_id)
        .collect();
    failed_agents.sort();
    failed_agents.dedup();

    if !failed_agents.is_empty() {
        let prev_epoch = store.raft_meta().cluster_epoch.max(1);
        let audit = AuditInput {
            timestamp_ms: now_ms,
            actor: consensus.config().node_id.clone(),
            actor_role: PeerRole::Controller,
            action: "cluster_epoch_advance".into(),
            target: format!("epoch:{}->{}", prev_epoch, prev_epoch + 1),
            confirmation_digest: None,
            outcome: "ok".into(),
            detail: format!(
                "1-commit epoch advance E={}->{} min_term={} failed_agents={} affected_groups={}",
                prev_epoch,
                prev_epoch + 1,
                prev_epoch + 1,
                failed_agents.len(),
                groups.len()
            ),
        };
        let commit = consensus.propose(ControllerCommand::AdvanceClusterEpoch(Box::new(
            AdvanceClusterEpochCmd {
                failed_agents: failed_agents.clone(),
                reason: format!("heartbeat timeout > {grace_ms}ms"),
                now_ms,
                audit,
            },
        )));
        match commit {
            Ok(outcome) => {
                let (revision, _) = outcome.into_result()?;
                let new_epoch = store.raft_meta().cluster_epoch.max(1);
                consensus.ephemeral().emit_event(CloudEvent::new(
                    format!("epoch-{new_epoch}-{now_ms}"),
                    format!("gamja-controller/{}", consensus.config().node_id),
                    "cluster.epoch_advanced",
                    now_ms,
                    format!("epoch-{new_epoch}"),
                    EventSeverity::Warning,
                    serde_json::json!({
                        "prev_epoch": prev_epoch,
                        "new_epoch": new_epoch,
                        "min_term": new_epoch,
                        "revision": revision,
                        "failed_agents": failed_agents.len(),
                    }),
                ));
            }
            Err(ProposeError::NotLeader(_) | ProposeError::NoQuorum(_)) => return Ok(()),
            Err(ProposeError::Other(e)) => return Err(e),
        }
        return Ok(());
    }

    // Check if any previously sub-quorum fail-closed group now has >= quorum healthy members.
    let healthy_map: BTreeMap<ReplicaId, &AgentRecord> = agents
        .iter()
        .filter(|a| !matches!(a.node_state, NodeState::Fenced | NodeState::Maintenance))
        .map(|a| (a.replica_id, a))
        .collect();
    for group in groups {
        if !group.sub_quorum_fail_closed || group.members.len() <= 1 {
            continue;
        }
        let quorum = quorum_size(group.members.len());
        let healthy_count = group
            .members
            .iter()
            .filter(|id| healthy_map.contains_key(id))
            .count();
        let leader_healthy = healthy_map
            .get(&group.leader_replica)
            .is_some_and(|a| a.role == ReplicaRole::Primary);
        if healthy_count >= quorum && leader_healthy {
            let mut restored = (*group).clone();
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
                    "quorum restored ({healthy_count}/{}, quorum={quorum}) with active leader {}",
                    group.members.len(),
                    group.leader_replica
                ),
            };
            let _ = consensus.propose(ControllerCommand::CommitFailoverUpdate {
                group_update: Some(Box::new(restored)),
                agent_updates: Vec::new(),
                audit: Some(Box::new(audit)),
            });
        }
    }
    Ok(())
}

/// Serve `POST /v1/ctrl/promotion-audit` recording async batch quorum self-promotion results.
pub(crate) fn handle_promotion_audit(
    consensus: &ConsensusEngine,
    req: PromotionAuditRequest,
) -> ControllerHttpResponse {
    if let Err(err) = consensus.require_leader() {
        return propose_error_response(err);
    }
    if let Err(err) = req.validate() {
        return error_response(err);
    }
    let now_ms = unix_now_ms();
    let count = req.promotions.len();
    let audit = AuditInput {
        timestamp_ms: now_ms,
        actor: req.reporter_node_id.clone(),
        actor_role: PeerRole::Agent,
        action: "promotion_audit".into(),
        target: format!("epoch:{}", req.epoch),
        confirmation_digest: None,
        outcome: "ok".into(),
        detail: format!(
            "recorded {count} parallel quorum promotion(s) at epoch {}",
            req.epoch
        ),
    };
    let committed = match consensus.propose(ControllerCommand::RecordPromotionAudit(Box::new(
        RecordPromotionAuditCmd {
            epoch: req.epoch,
            reporter_node_id: req.reporter_node_id,
            promotions: req.promotions,
            reported_at_ms: if req.reported_at_ms > 0 {
                req.reported_at_ms
            } else {
                now_ms
            },
            audit,
        },
    ))) {
        Ok(o) => o,
        Err(err) => return propose_error_response(err),
    };
    let (revision, entry) = match committed.into_result() {
        Ok(v) => v,
        Err(err) => return error_response(err),
    };
    let meta = consensus.store().raft_meta();
    ok_json(&PromotionAuditReply {
        revision,
        epoch: meta.cluster_epoch.max(1),
        recorded_promotions: count,
        audit_seq: entry.map_or(meta.audit_head_seq, |e| e.seq),
    })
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
    let req_bytes = serde_json::to_vec(&req).map_err(|e| Error::Backend(Box::new(e)))?;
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
    agents: BTreeMap<ReplicaId, AgentRecord>,
    target_agent: AgentRecord,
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
            "force-recover target replica is not a member of the specified group",
        )
        .into());
    }
    let agents: BTreeMap<ReplicaId, AgentRecord> = consensus
        .store()
        .list_agents()?
        .into_iter()
        .map(|rec| (rec.replica_id, rec))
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
        Err(Error::Conflict(msg)) if msg.contains("current durable term is") => {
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
        heartbeat_ms: Some(unix_now_ms()),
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
    agents: &BTreeMap<ReplicaId, AgentRecord>,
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
