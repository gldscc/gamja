//! Manual emergency break-glass sub-quorum recovery (`POST /v1/ctrl/admin/force-recover`).

use crate::{
    admin_proxy::{
        build_agent_client_with_timeout, parse_agent_addr, record_after_effect_with,
        settle_after_effect,
    },
    audit::AuditInput,
    consensus::{ConsensusEngine, ProposeError},
    store::{AgentRoleUpdate, ApplyOutcome, ControllerCommand},
};
use contracts::{
    agent::{AgentAdmin, AgentStatus, NodeState, PromotePeer, PromoteTermRequest},
    controller::{AgentRecord, ForceRecoverReply, ForceRecoverRequest, ReplicaGroupRecord},
    replication::{AuthorityTerm, ReplicaId, ReplicaRole},
};
use model::{ChunkId, Error};
use pki::{PeerPrincipal, now_ms};
use std::{collections::BTreeMap, sync::Arc, time::Duration};
use transport::DirectPeerPool;

const LIVE_PROBE_TIMEOUT: Duration = Duration::from_millis(1_500);
const PROMOTE_RPC_TIMEOUT: Duration = Duration::from_secs(10);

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
    promote_and_commit_force_recover(
        ForceRecoverPlan {
            group: &group,
            target_agent: &target_agent,
            caller,
            req: &req,
            target_last_order: target_status.last_order,
            now_ms,
            max_term,
            surviving_members,
            unreachable_or_fenced: &unreachable_or_fenced,
            promote_peers,
        },
        &target_client,
        || consensus.store().raft_meta().cluster_epoch,
        pki::now_ms,
        |cmd| consensus.propose(cmd),
    )
}

struct ForceRecoverPlan<'a> {
    group: &'a ReplicaGroupRecord,
    target_agent: &'a AgentRecord,
    caller: &'a PeerPrincipal,
    req: &'a ForceRecoverRequest,
    target_last_order: u64,
    now_ms: u64,
    max_term: AuthorityTerm,
    surviving_members: Vec<ReplicaId>,
    unreachable_or_fenced: &'a [ReplicaId],
    promote_peers: Vec<PromotePeer>,
}

fn promote_and_commit_force_recover(
    plan: ForceRecoverPlan<'_>,
    target_client: &dyn AgentAdmin,
    read_cluster_epoch: impl FnOnce() -> u64,
    read_heartbeat_ms: impl FnOnce() -> u64,
    propose: impl FnOnce(ControllerCommand) -> std::result::Result<ApplyOutcome, ProposeError>,
) -> std::result::Result<ForceRecoverReply, ProposeError> {
    let reply = promote_target_with_term_retry(
        read_cluster_epoch,
        target_client,
        plan.req,
        plan.target_last_order,
        plan.max_term,
        plan.promote_peers,
    )?;

    // The target agent is already promoted at `reply.term`; every subsequent
    // bookkeeping or consensus failure must surface as `OutcomeUnknown` so
    // callers never treat a 421 redirect or quorum refusal as safely replayable.
    settle_after_effect(|| {
        let heartbeat_ms = read_heartbeat_ms();
        let recovered_group = ReplicaGroupRecord {
            group_id: plan.group.group_id,
            leader_replica: plan.req.target_replica,
            term: reply.term,
            members: plan.surviving_members.clone(),
            erasure: plan.group.erasure,
            last_promotion_ms: plan.now_ms,
            sub_quorum_fail_closed: false,
        };
        let agent_updates = build_force_recover_agent_updates(
            plan.group,
            plan.req.target_replica,
            &reply,
            &plan.surviving_members,
            plan.unreachable_or_fenced,
            heartbeat_ms,
        );

        let actor = plan.caller.node_id().to_owned();
        let req_bytes = serde_json::to_vec(plan.req).map_err(Error::backend)?;
        let confirmation_digest = model::hex::encode(&ChunkId::from_bytes(&req_bytes).0);
        let detail = format!(
            "manual sub-quorum force-recover promoted replica={} node={} term={} durable_order={} surviving={}/{}{}{}",
            plan.req.target_replica,
            plan.target_agent.node_id,
            reply.term,
            reply.durable_order,
            plan.surviving_members.len(),
            plan.group.members.len(),
            if plan.req.actor.trim().is_empty() {
                String::new()
            } else {
                format!(" on_behalf_of={}", plan.req.actor.trim())
            },
            if plan.req.reason.is_empty() {
                String::new()
            } else {
                format!(" reason={}", plan.req.reason)
            }
        );
        let audit = AuditInput {
            timestamp_ms: plan.now_ms,
            actor,
            actor_role: plan.caller.role,
            action: "force_recover_subquorum".into(),
            target: format!("{}:{}", plan.req.group_id, plan.target_agent.node_id),
            confirmation_digest: Some(confirmation_digest),
            outcome: "ok".into(),
            detail: detail.clone(),
        };
        let entry = record_after_effect_with(
            propose,
            ControllerCommand::CommitFailoverUpdate {
                group_update: Some(Box::new(recovered_group.clone())),
                agent_updates,
                audit: Some(Box::new(audit)),
            },
            "force-recover",
        )?;

        Ok(ForceRecoverReply {
            ok: true,
            group: recovered_group,
            durable_order: reply.durable_order,
            audit_seq: entry.seq,
            audit_hash: entry.entry_hash,
            detail,
        })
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
    read_cluster_epoch: impl FnOnce() -> u64,
    target_client: &dyn AgentAdmin,
    req: &ForceRecoverRequest,
    target_last_order: u64,
    max_term: AuthorityTerm,
    promote_peers: Vec<PromotePeer>,
) -> std::result::Result<contracts::agent::PromoteTermReply, ProposeError> {
    let new_term = max_term.next()?;
    match target_client.promote_term(PromoteTermRequest {
        group: req.group_id,
        new_term,
        min_required_order: target_last_order,
        peers: promote_peers.clone(),
        force_subquorum: true,
    }) {
        Ok(reply) => Ok(reply),
        Err(err) if PromoteTermRequest::is_stale_term_error(&err) => {
            let refreshed = target_client.status()?;
            let cluster_epoch_term = AuthorityTerm(read_cluster_epoch().max(1));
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
    heartbeat_ms: u64,
) -> Vec<AgentRoleUpdate> {
    let mut agent_updates = Vec::with_capacity(group.members.len());
    agent_updates.push(AgentRoleUpdate {
        replica_id: target_replica,
        role: ReplicaRole::Primary,
        node_state: Some(NodeState::Active),
        term: Some(reply.term),
        durable_order: Some(reply.durable_order),
        heartbeat_ms: Some(heartbeat_ms),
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

fn probe_single_recover_peer(
    member_id: ReplicaId,
    agent: Option<Arc<AgentRecord>>,
    peer_pool: &DirectPeerPool,
) -> Option<ProbedMember> {
    let agent = agent?;
    if matches!(agent.node_state, NodeState::Maintenance) {
        return None;
    }
    let addr = parse_agent_addr(&agent.rpc_addr).ok()?;
    let client = peer_pool.agent_client(addr, LIVE_PROBE_TIMEOUT).ok()?;
    match client.status() {
        Ok(status)
            if !matches!(
                status.node_state,
                NodeState::Fenced | NodeState::Maintenance
            ) && !status.replication.as_ref().is_some_and(|r| r.fenced) =>
        {
            Some(ProbedMember {
                replica_id: member_id,
                agent,
                status,
            })
        }
        _ => None,
    }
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
    let probe_targets: Vec<(ReplicaId, Option<Arc<AgentRecord>>, DirectPeerPool)> = peers
        .iter()
        .copied()
        .map(|member_id| {
            (
                member_id,
                agents.get(&member_id).cloned(),
                consensus.peer_pool().clone(),
            )
        })
        .collect();
    let run_probes = || {
        model::exec::global_fanout_pool()
            .map(probe_targets, |(member_id, agent, peer_pool)| {
                let probed = probe_single_recover_peer(member_id, agent, &peer_pool);
                (member_id, probed)
            })
            .unwrap_or_else(|_| peers.iter().copied().map(|id| (id, None)).collect())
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{api::propose_error_response, store::RejectedKind};
    use contracts::{
        agent::{
            AgentTelemetry, CapacityAnalysisDto, DeviceOpOutcome, DeviceOpRequest, DiskGcStats,
            ElasticMemoryStats, NodeStateRequest, OnlineGcReport, OnlineGcRequest,
            PromoteTermReply, SealSegmentReport, SealSegmentRequest, StepDownReply,
            StepDownRequest, StoreActivity,
        },
        controller::{AuditEntry, LeaderRedirect, PeerRole},
        replication::{ReconcileReport, ReplicaGroupId, ReplicationStatus},
    };
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use transport::http_json;

    struct StubAgentAdmin {
        promote_calls: AtomicUsize,
        durable_order: u64,
        stale_first_attempt: Option<(Arc<AtomicU64>, u64, AuthorityTerm, u64)>,
    }

    impl StubAgentAdmin {
        fn new(durable_order: u64) -> Self {
            Self {
                promote_calls: AtomicUsize::new(0),
                durable_order,
                stale_first_attempt: None,
            }
        }

        fn with_stale_first_attempt(
            durable_order: u64,
            epoch_cell: Arc<AtomicU64>,
            advanced_epoch: u64,
            refreshed_term: AuthorityTerm,
            refreshed_order: u64,
        ) -> Self {
            Self {
                promote_calls: AtomicUsize::new(0),
                durable_order,
                stale_first_attempt: Some((
                    epoch_cell,
                    advanced_epoch,
                    refreshed_term,
                    refreshed_order,
                )),
            }
        }

        fn calls(&self) -> usize {
            self.promote_calls.load(Ordering::SeqCst)
        }
    }

    impl AgentAdmin for StubAgentAdmin {
        fn status(&self) -> model::Result<AgentStatus> {
            let (_, _, last_term, last_order) = self
                .stale_first_attempt
                .as_ref()
                .expect("status only called during stale-term retry");
            Ok(AgentStatus {
                replica_id: ReplicaId([3; 16]),
                pool_id: "pool-0".into(),
                node_id: "agent-3".into(),
                rack: "rack-a".into(),
                node_state: NodeState::Active,
                role: ReplicaRole::Follower,
                group_id: Some(ReplicaGroupId([7; 16])),
                last_term: *last_term,
                last_order: *last_order,
                committed_order: *last_order,
                applied_order: *last_order,
                generation: 1,
                uptime_secs: 10,
                version: "test".into(),
                disk: DiskGcStats::default(),
                memory: ElasticMemoryStats::default(),
                replication: None,
                activity: StoreActivity::default(),
                rpc_addr: "127.0.0.1:7003".into(),
                metrics_addr: None,
                in_flight_maintenance: Vec::new(),
            })
        }
        fn telemetry(&self) -> model::Result<AgentTelemetry> {
            unreachable!("stub telemetry unused")
        }
        fn replication_status(&self) -> model::Result<Option<ReplicationStatus>> {
            unreachable!("stub replication_status unused")
        }
        fn trigger_online_gc(&self, _: OnlineGcRequest) -> model::Result<OnlineGcReport> {
            unreachable!("stub online_gc unused")
        }
        fn trigger_reconcile(&self) -> model::Result<ReconcileReport> {
            unreachable!("stub reconcile unused")
        }
        fn set_node_state(&self, _: NodeStateRequest) -> model::Result<NodeState> {
            unreachable!("stub set_node_state unused")
        }
        fn planned_step_down(&self, _: StepDownRequest) -> model::Result<StepDownReply> {
            unreachable!("stub step_down unused")
        }
        fn promote_term(&self, req: PromoteTermRequest) -> model::Result<PromoteTermReply> {
            assert!(req.force_subquorum);
            let call = self.promote_calls.fetch_add(1, Ordering::SeqCst);
            if call == 0
                && let Some((epoch_cell, advanced_epoch, _, _)) = &self.stale_first_attempt
            {
                epoch_cell.store(*advanced_epoch, Ordering::SeqCst);
                return Err(Error::conflict(format!(
                    "{}: term {} is stale",
                    PromoteTermRequest::STALE_TERM_MARKER,
                    req.new_term
                )));
            }
            Ok(PromoteTermReply {
                term: req.new_term,
                leader: ReplicaId([3; 16]),
                durable_order: self.durable_order,
            })
        }
        fn seal_segment(&self, _: SealSegmentRequest) -> model::Result<SealSegmentReport> {
            unreachable!("stub seal_segment unused")
        }
        fn analyze_capacity(&self) -> model::Result<CapacityAnalysisDto> {
            unreachable!("stub analyze_capacity unused")
        }
        fn device_op(&self, _: DeviceOpRequest) -> model::Result<DeviceOpOutcome> {
            unreachable!("stub device_op unused")
        }
    }

    struct TestFixture {
        group: ReplicaGroupRecord,
        target_agent: AgentRecord,
        caller: PeerPrincipal,
        req: ForceRecoverRequest,
        unreachable: Vec<ReplicaId>,
    }

    impl TestFixture {
        fn new() -> Self {
            let gid = ReplicaGroupId([7; 16]);
            let r1 = ReplicaId([1; 16]);
            let r2 = ReplicaId([2; 16]);
            let r3 = ReplicaId([3; 16]);
            Self {
                group: ReplicaGroupRecord {
                    group_id: gid,
                    leader_replica: r1,
                    term: AuthorityTerm(5),
                    members: vec![r1, r2, r3],
                    erasure: None,
                    last_promotion_ms: 1_000,
                    sub_quorum_fail_closed: true,
                },
                target_agent: AgentRecord {
                    replica_id: r3,
                    pool_id: "pool-0".into(),
                    node_id: "agent-3".into(),
                    rack: "rack-a".into(),
                    rpc_addr: "127.0.0.1:7003".into(),
                    metrics_addr: None,
                    role: ReplicaRole::Follower,
                    node_state: NodeState::Active,
                    last_heartbeat_ms: 9_000,
                    last_status: None,
                    zone: None,
                    media_class: None,
                    tier_role: None,
                    labels: BTreeMap::new(),
                    primary_affinity: None,
                },
                caller: PeerPrincipal {
                    fingerprint: [9; 16],
                    role: PeerRole::Console,
                    node_id: "ops-cli".into(),
                },
                req: ForceRecoverRequest {
                    group_id: gid,
                    target_replica: r3,
                    confirm_subquorum_recovery: true,
                    actor: "ops@gamja".into(),
                    reason: "double-node outage".into(),
                },
                unreachable: vec![r1, r2],
            }
        }

        fn plan(&self) -> ForceRecoverPlan<'_> {
            ForceRecoverPlan {
                group: &self.group,
                target_agent: &self.target_agent,
                caller: &self.caller,
                req: &self.req,
                target_last_order: 42,
                now_ms: 10_000,
                max_term: AuthorityTerm(5),
                surviving_members: vec![self.req.target_replica],
                unreachable_or_fenced: &self.unreachable,
                promote_peers: Vec::new(),
            }
        }
    }

    fn test_audit_entry(group_id: ReplicaGroupId, entry_hash: [u8; 32]) -> AuditEntry {
        AuditEntry {
            seq: 77,
            timestamp_ms: 10_000,
            actor: "ops-cli".into(),
            actor_role: PeerRole::Console,
            action: "force_recover_subquorum".into(),
            target: format!("{group_id}:agent-3"),
            confirmation_digest: Some("digest".into()),
            outcome: "ok".into(),
            detail: "recovered".into(),
            prev_hash: [0; 32],
            entry_hash,
        }
    }

    fn assert_outcome_unknown_503(err: ProposeError) {
        let resp = propose_error_response(err);
        assert_eq!(resp.status, 503, "never a replayable 421 redirect");
        assert!(
            resp.leader_hint.is_none(),
            "post-promotion OutcomeUnknown must never carry a leader hint"
        );
        let decoded = http_json::decode_domain_error(resp.status, &resp.body);
        assert!(matches!(decoded, Error::OutcomeUnknown(_)), "{decoded:?}");
    }

    #[test]
    fn post_promotion_leadership_loss_returns_503_outcome_unknown_without_leader_hint() {
        let fixture = TestFixture::new();
        for leader_addr in [Some("https://10.0.0.2:7443".to_owned()), None] {
            let agent = StubAgentAdmin::new(42);
            let err = promote_and_commit_force_recover(
                fixture.plan(),
                &agent,
                || 5,
                || 10_500,
                |_| {
                    Err(ProposeError::NotLeader(LeaderRedirect {
                        term: AuthorityTerm(9),
                        leader_id: Some(ReplicaId([99; 16])),
                        leader_addr,
                        message: "stepped down to follower".into(),
                    }))
                },
            )
            .unwrap_err();
            assert_eq!(agent.calls(), 1);
            assert_outcome_unknown_503(err);
        }
    }

    #[test]
    fn post_promotion_quorum_loss_returns_503_outcome_unknown() {
        let fixture = TestFixture::new();
        let agent = StubAgentAdmin::new(42);
        let err = promote_and_commit_force_recover(
            fixture.plan(),
            &agent,
            || 5,
            || 10_500,
            |_| {
                Err(ProposeError::NoQuorum(
                    "controller quorum unavailable".into(),
                ))
            },
        )
        .unwrap_err();
        assert_eq!(agent.calls(), 1);
        assert_outcome_unknown_503(err);
    }

    #[test]
    fn post_promotion_apply_and_missing_audit_failures_return_503_outcome_unknown() {
        let fixture = TestFixture::new();
        let failures: Vec<std::result::Result<ApplyOutcome, ProposeError>> = vec![
            Ok(ApplyOutcome::Rejected {
                kind: RejectedKind::Conflict,
                message: "stale failover update".into(),
            }),
            Ok(ApplyOutcome::Ok {
                revision: 12,
                audit: None,
            }),
            Err(ProposeError::Other(Error::conflict(
                "controller apply aborted",
            ))),
        ];
        for outcome in failures {
            let agent = StubAgentAdmin::new(42);
            let err = promote_and_commit_force_recover(
                fixture.plan(),
                &agent,
                || 5,
                || 10_500,
                |_| outcome,
            )
            .unwrap_err();
            assert_eq!(agent.calls(), 1);
            assert_outcome_unknown_503(err);
        }
    }

    #[test]
    fn successful_force_recover_returns_committed_group_and_audit_entry() {
        let fixture = TestFixture::new();
        let agent = StubAgentAdmin::new(88);
        let entry_hash = [0xAB; 32];
        let mut captured_cmd = None;
        let reply = promote_and_commit_force_recover(
            fixture.plan(),
            &agent,
            || 5,
            || 10_500,
            |cmd| {
                captured_cmd = Some(cmd);
                Ok(ApplyOutcome::Ok {
                    revision: 15,
                    audit: Some(Box::new(test_audit_entry(
                        fixture.group.group_id,
                        entry_hash,
                    ))),
                })
            },
        )
        .unwrap();

        assert_eq!(agent.calls(), 1);
        assert!(reply.ok);
        assert_eq!(reply.group.group_id, fixture.group.group_id);
        assert_eq!(reply.group.leader_replica, fixture.req.target_replica);
        assert_eq!(reply.group.term, AuthorityTerm(6));
        assert_eq!(reply.group.members, vec![fixture.req.target_replica]);
        assert!(!reply.group.sub_quorum_fail_closed);
        assert_eq!(reply.durable_order, 88);
        assert_eq!(reply.audit_seq, 77);
        assert_eq!(reply.audit_hash, entry_hash);
        assert!(reply.detail.contains("double-node outage"));
        assert!(reply.detail.contains("on_behalf_of=ops@gamja"));

        match captured_cmd.expect("proposal must be submitted") {
            ControllerCommand::CommitFailoverUpdate {
                group_update: Some(group),
                agent_updates,
                audit: Some(audit),
            } => {
                assert_eq!(*group, reply.group);
                assert_eq!(agent_updates.len(), 3);
                assert_eq!(audit.action, "force_recover_subquorum");
                assert!(audit.confirmation_digest.is_some());
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn post_promotion_heartbeat_uses_post_rpc_clock_timestamp() {
        let fixture = TestFixture::new();
        let agent = StubAgentAdmin::new(88);
        let post_promote_ms = 16_500;
        let mut captured_cmd = None;
        let reply = promote_and_commit_force_recover(
            fixture.plan(),
            &agent,
            || 5,
            || {
                assert_eq!(
                    agent.calls(),
                    1,
                    "heartbeat clock must be sampled after promote_term succeeds"
                );
                post_promote_ms
            },
            |cmd| {
                captured_cmd = Some(cmd);
                Ok(ApplyOutcome::Ok {
                    revision: 15,
                    audit: Some(Box::new(test_audit_entry(
                        fixture.group.group_id,
                        [0xCD; 32],
                    ))),
                })
            },
        )
        .unwrap();

        assert_eq!(reply.group.last_promotion_ms, 10_000);
        match captured_cmd.expect("proposal must be submitted") {
            ControllerCommand::CommitFailoverUpdate { agent_updates, .. } => {
                let target_update = agent_updates
                    .iter()
                    .find(|u| u.replica_id == fixture.req.target_replica)
                    .expect("target update present");
                assert_eq!(target_update.heartbeat_ms, Some(post_promote_ms));
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn stale_term_retry_reads_fresh_cluster_epoch_at_retry_boundary() {
        let fixture = TestFixture::new();
        let cluster_epoch = Arc::new(AtomicU64::new(5));
        let agent = StubAgentAdmin::with_stale_first_attempt(
            91,
            Arc::clone(&cluster_epoch),
            12,
            AuthorityTerm(5),
            55,
        );
        let reply = promote_and_commit_force_recover(
            fixture.plan(),
            &agent,
            || cluster_epoch.load(Ordering::SeqCst),
            || 12_000,
            |_| {
                Ok(ApplyOutcome::Ok {
                    revision: 16,
                    audit: Some(Box::new(test_audit_entry(
                        fixture.group.group_id,
                        [0xEF; 32],
                    ))),
                })
            },
        )
        .unwrap();

        assert_eq!(agent.calls(), 2);
        assert_eq!(
            reply.group.term,
            AuthorityTerm(13),
            "retry term must advance past the cluster_epoch observed at retry time"
        );
        assert_eq!(reply.durable_order, 91);
    }
}
