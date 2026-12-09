//! 1-Commit `ClusterMapEpoch` Failover (`E -> E+1`, `min_term = E+1`),
//! async promotion audit recording (`POST /v1/ctrl/promotion-audit`),
//! and manual emergency break-glass `force-recover` (`POST /v1/ctrl/admin/force-recover`).
//!
//! Runs exclusively on the active controller leader. Instead of probing every group one-by-one,
//! `reconcile_once` respects `leader_grace_window` (`2 * heartbeat_interval`), detects agents
//! unreachable beyond `failover_grace_ms`, and commits ONE `ControllerCommand::AdvanceClusterEpoch`
//! to Raft so all affected surviving agents perform parallel RPO=0 quorum self-promotion.

mod force_recover;

pub use force_recover::execute_force_recover;

use crate::{
    api::{error_response, ok_json, propose_error_response},
    audit::AuditInput,
    consensus::{ConsensusEngine, ProposeError},
    store::{AdvanceClusterEpochCmd, ApplyOutcome, ControllerCommand, RecordPromotionAuditCmd},
};
use contracts::{
    agent::NodeState,
    controller::{AgentRecord, PeerRole, ReplicaGroupRecord},
    replication::{ReplicaId, ReplicaRole, quorum_size},
};
use gateway_kit::SupervisedWorker;
use model::Result;
use pki::{PeerPrincipal, now_ms};
use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use transport::{
    ControllerHttpResponse,
    control::{PromotionAuditReply, PromotionAuditRequest},
};

static QUORUM_RESTORE_PROPOSE_ERRORS: AtomicU64 = AtomicU64::new(0);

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
                // Deadline-bounded jitter keeps detection latency `<= interval` while
                // desynchronizing controller replicas.
                let mut schedule = model::JitterSchedule::new_default(interval);
                let mut wait = schedule.initial_phase();
                while signal.wait_interval(wait) {
                    wait = schedule.next_bounded_interval();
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
    if !consensus.store().list_table_split_ops().is_empty() {
        let _ = crate::table_split::reconcile_all_table_splits(consensus);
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
    let agents = consensus.ephemeral().merge_agents(&store.agents_snapshot());
    if agents.is_empty() {
        return Ok(());
    }

    let now_ms = now_ms();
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
                let _ = outcome.into_result()?;
            }
            Err(ProposeError::NotLeader(_) | ProposeError::NoQuorum(_)) => return Ok(()),
            Err(ProposeError::Other(e)) => return Err(e),
        }
        return Ok(());
    }

    // Check if any previously sub-quorum fail-closed group now has >= quorum healthy members.
    restore_recovered_quorum_groups(
        &groups,
        &agents,
        &consensus.config().node_id,
        now_ms,
        &QUORUM_RESTORE_PROPOSE_ERRORS,
        |cmd| consensus.propose(cmd),
    )?;
    Ok(())
}

fn restore_recovered_quorum_groups(
    groups: &[Arc<ReplicaGroupRecord>],
    agents: &[Arc<AgentRecord>],
    node_id: &str,
    now_ms: u64,
    propose_errors: &AtomicU64,
    mut propose: impl FnMut(ControllerCommand) -> std::result::Result<ApplyOutcome, ProposeError>,
) -> Result<usize> {
    let healthy_map: BTreeMap<ReplicaId, &AgentRecord> = agents
        .iter()
        .filter(|a| !matches!(a.node_state, NodeState::Fenced | NodeState::Maintenance))
        .map(|a| (a.replica_id, a.as_ref()))
        .collect();
    let mut restored_count = 0usize;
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
        if healthy_count < quorum || !leader_healthy {
            continue;
        }
        let mut restored = (**group).clone();
        restored.sub_quorum_fail_closed = false;
        let audit = AuditInput {
            timestamp_ms: now_ms,
            actor: node_id.to_owned(),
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
        let cmd = ControllerCommand::CommitFailoverUpdate {
            group_update: Some(Box::new(restored)),
            agent_updates: Vec::new(),
            audit: Some(Box::new(audit)),
        };
        match propose(cmd) {
            Ok(outcome) => {
                outcome.into_result()?;
                restored_count += 1;
            }
            Err(ProposeError::NotLeader(redirect)) => {
                propose_errors.fetch_add(1, Ordering::Relaxed);
                model::log::warn(
                    "gamja-controller",
                    "quorum restore aborted: lost leadership",
                    &[
                        model::log::Field::display("group", &group.group_id),
                        model::log::Field::str("reason", &redirect.message),
                    ],
                );
                break;
            }
            Err(ProposeError::NoQuorum(reason)) => {
                propose_errors.fetch_add(1, Ordering::Relaxed);
                model::log::warn(
                    "gamja-controller",
                    "quorum restore aborted: controller quorum unavailable",
                    &[
                        model::log::Field::display("group", &group.group_id),
                        model::log::Field::str("reason", &reason),
                    ],
                );
                break;
            }
            Err(ProposeError::Other(err)) => {
                propose_errors.fetch_add(1, Ordering::Relaxed);
                model::log::warn(
                    "gamja-controller",
                    "quorum restore proposal failed",
                    &[
                        model::log::Field::display("group", &group.group_id),
                        model::log::Field::display("error", &err),
                    ],
                );
                return Err(err);
            }
        }
    }
    Ok(restored_count)
}

/// Serve `POST /v1/ctrl/promotion-audit` recording async batch quorum self-promotion results.
pub(crate) fn handle_promotion_audit(
    consensus: &ConsensusEngine,
    peer: &PeerPrincipal,
    req: PromotionAuditRequest,
) -> ControllerHttpResponse {
    if let Err(err) = consensus.require_leader() {
        return propose_error_response(err);
    }
    if let Err(err) = req.validate() {
        return error_response(err);
    }
    let now_ms = now_ms();
    let count = req.promotions.len();
    let audit = AuditInput {
        timestamp_ms: now_ms,
        actor: peer.node_id().to_owned(),
        actor_role: peer.role,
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::RejectedKind;
    use contracts::{
        controller::LeaderRedirect,
        replication::{AuthorityTerm, ReplicaGroupId},
    };
    use model::Error;

    fn rid(b: u8) -> ReplicaId {
        ReplicaId([b; 16])
    }

    fn gid(b: u8) -> ReplicaGroupId {
        ReplicaGroupId([b; 16])
    }

    fn mk_agent(id: u8, role: ReplicaRole, node_state: NodeState) -> Arc<AgentRecord> {
        Arc::new(AgentRecord {
            replica_id: rid(id),
            pool_id: "pool-0".into(),
            node_id: format!("agent-{id}"),
            rack: String::new(),
            rpc_addr: format!("127.0.0.1:{}", 7000 + u16::from(id)),
            metrics_addr: None,
            role,
            node_state,
            last_heartbeat_ms: 1_000,
            last_status: None,
            zone: None,
            media_class: None,
            tier_role: None,
            labels: BTreeMap::new(),
            primary_affinity: None,
        })
    }

    fn mk_group(id: u8, members: &[u8], leader: u8, sub_quorum: bool) -> Arc<ReplicaGroupRecord> {
        Arc::new(ReplicaGroupRecord {
            group_id: gid(id),
            leader_replica: rid(leader),
            term: AuthorityTerm(2),
            members: members.iter().copied().map(rid).collect(),
            erasure: None,
            last_promotion_ms: 0,
            sub_quorum_fail_closed: sub_quorum,
        })
    }

    fn three_restorable_groups() -> (Vec<Arc<ReplicaGroupRecord>>, Vec<Arc<AgentRecord>>) {
        let groups = vec![
            mk_group(1, &[1, 2, 3], 1, true),
            mk_group(2, &[4, 5, 6], 4, true),
            mk_group(3, &[7, 8, 9], 7, true),
        ];
        let agents = vec![
            mk_agent(1, ReplicaRole::Primary, NodeState::Active),
            mk_agent(2, ReplicaRole::Follower, NodeState::Active),
            mk_agent(4, ReplicaRole::Primary, NodeState::Active),
            mk_agent(5, ReplicaRole::Follower, NodeState::Active),
            mk_agent(7, ReplicaRole::Primary, NodeState::Active),
            mk_agent(8, ReplicaRole::Follower, NodeState::Active),
        ];
        (groups, agents)
    }

    #[test]
    fn quorum_restore_breaks_immediately_on_not_leader() {
        let (groups, agents) = three_restorable_groups();
        let propose_errors = AtomicU64::new(0);
        let mut calls = 0usize;
        let restored = restore_recovered_quorum_groups(
            &groups,
            &agents,
            "ctrl-1",
            5_000,
            &propose_errors,
            |_| {
                calls += 1;
                Err(ProposeError::NotLeader(LeaderRedirect {
                    term: AuthorityTerm(9),
                    leader_id: Some(rid(99)),
                    leader_addr: Some("127.0.0.1:7444".into()),
                    message: "deposed leader".into(),
                }))
            },
        )
        .unwrap();
        assert_eq!(restored, 0);
        assert_eq!(
            calls, 1,
            "must break immediately on NotLeader instead of hammering remaining groups"
        );
        assert_eq!(propose_errors.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn quorum_restore_breaks_immediately_on_no_quorum() {
        let (groups, agents) = three_restorable_groups();
        let propose_errors = AtomicU64::new(0);
        let mut calls = 0usize;
        let restored = restore_recovered_quorum_groups(
            &groups,
            &agents,
            "ctrl-1",
            5_000,
            &propose_errors,
            |_| {
                calls += 1;
                Err(ProposeError::NoQuorum("controller quorum lost".into()))
            },
        )
        .unwrap();
        assert_eq!(restored, 0);
        assert_eq!(
            calls, 1,
            "must break immediately on NoQuorum instead of hammering remaining groups"
        );
        assert_eq!(propose_errors.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn quorum_restore_propagates_other_and_apply_errors() {
        let (groups, agents) = three_restorable_groups();
        let propose_errors = AtomicU64::new(0);
        let mut calls = 0usize;
        let err = restore_recovered_quorum_groups(
            &groups,
            &agents,
            "ctrl-1",
            5_000,
            &propose_errors,
            |_| {
                calls += 1;
                Err(ProposeError::Other(Error::conflict("raft log stalled")))
            },
        )
        .unwrap_err();
        assert!(matches!(err, Error::Conflict(_)));
        assert_eq!(calls, 1);
        assert_eq!(propose_errors.load(Ordering::Relaxed), 1);

        let mut apply_calls = 0usize;
        let apply_err = restore_recovered_quorum_groups(
            &groups,
            &agents,
            "ctrl-1",
            5_000,
            &propose_errors,
            |_| {
                apply_calls += 1;
                Ok(ApplyOutcome::Rejected {
                    kind: RejectedKind::Conflict,
                    message: "stale failover update".into(),
                })
            },
        )
        .unwrap_err();
        assert!(matches!(apply_err, Error::Conflict(_)));
        assert_eq!(apply_calls, 1);
        assert_eq!(propose_errors.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn quorum_restore_commits_only_eligible_groups() {
        let groups = vec![
            mk_group(1, &[1, 2, 3], 1, true), // eligible: 2/3 healthy + Primary healthy
            mk_group(2, &[4, 5, 6], 4, false), // already healthy (not fail-closed)
            mk_group(3, &[7], 7, true),       // single-member group skipped
            mk_group(4, &[8, 9, 10], 8, true), // leader fenced -> ineligible
            mk_group(5, &[11, 12, 13], 11, true), // eligible: 2/3 healthy + Primary healthy
        ];
        let agents = vec![
            mk_agent(1, ReplicaRole::Primary, NodeState::Active),
            mk_agent(2, ReplicaRole::Follower, NodeState::Active),
            mk_agent(4, ReplicaRole::Primary, NodeState::Active),
            mk_agent(5, ReplicaRole::Follower, NodeState::Active),
            mk_agent(7, ReplicaRole::Primary, NodeState::Active),
            mk_agent(8, ReplicaRole::Primary, NodeState::Fenced),
            mk_agent(9, ReplicaRole::Follower, NodeState::Active),
            mk_agent(10, ReplicaRole::Follower, NodeState::Active),
            mk_agent(11, ReplicaRole::Primary, NodeState::Active),
            mk_agent(12, ReplicaRole::Follower, NodeState::Active),
        ];
        let propose_errors = AtomicU64::new(0);
        let mut proposed_groups = Vec::new();
        let restored = restore_recovered_quorum_groups(
            &groups,
            &agents,
            "ctrl-1",
            5_000,
            &propose_errors,
            |cmd| {
                match cmd {
                    ControllerCommand::CommitFailoverUpdate {
                        group_update: Some(g),
                        ..
                    } => {
                        assert!(!g.sub_quorum_fail_closed);
                        proposed_groups.push(g.group_id);
                    }
                    other => panic!("unexpected command: {other:?}"),
                }
                Ok(ApplyOutcome::Ok {
                    revision: proposed_groups.len() as u64,
                    audit: None,
                })
            },
        )
        .unwrap();
        assert_eq!(restored, 2);
        assert_eq!(propose_errors.load(Ordering::Relaxed), 0);
        assert_eq!(proposed_groups, vec![gid(1), gid(5)]);
    }
}
