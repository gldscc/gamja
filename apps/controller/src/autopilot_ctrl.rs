//! Day-2 Auto-Pilot controller endpoints and safety guards:
//! - `/v1/ctrl/drain` (`DrainNodeRequest`/`DrainNodeReply` setting `NodeState::Maintenance` + evacuations)
//! - `/v1/ctrl/placement-policy` (`PlacementPolicyRecord` / `ClusterPlacementPolicyRecord`)
//! - `/v1/ctrl/erasure-status` (Zero-Knob `ErasurePolicy::Auto` resolution + `next_upgrade_hint`)
//! - Gray-Failure Detector (`Degraded`) with Hard Cascading Isolation Brake + `CloudEvent` emission.

use crate::{
    admin_proxy::{build_agent_client_with_timeout, parse_agent_addr},
    api::{error_response, ok_json, propose_error_response},
    audit::AuditInput,
    consensus::ConsensusEngine,
    store::ControllerCommand,
};
use contracts::{
    agent::{AgentAdmin, NodeState, NodeStateRequest},
    controller::{
        AgentRecord, DrainNodeReply, DrainNodeRequest, PeerRole, PlacementPolicyRecord,
        ReplicaGroupRecord,
    },
    events::{CloudEvent, EventSeverity},
    replication::{
        ErasurePolicy, ErasureScheme, ReplicaId, quorum_size, resolve_auto_erasure_scheme,
    },
};
use model::{Error, Result};
use std::{
    collections::{BTreeSet, VecDeque},
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use transport::{
    ControllerHttpResponse,
    control::{ErasureStatusReply, PlacementPolicyGetRequest},
    pki::{PeerPrincipal, unix_now_ms},
};

const MAX_EVENT_RING: usize = 1024;

/// Canonical placement policy alias matching Day-2 Auto-Pilot control-plane schema.
pub type ClusterPlacementPolicyRecord = PlacementPolicyRecord;

/// Thread-safe bounded ring buffer of canonical `CloudEvent`s emitted by controller subsystems.
pub struct EventRing {
    seq: AtomicU64,
    events: Mutex<VecDeque<CloudEvent>>,
}

impl Default for EventRing {
    fn default() -> Self {
        Self::new()
    }
}

impl EventRing {
    pub fn new() -> Self {
        Self {
            seq: AtomicU64::new(1),
            events: Mutex::new(VecDeque::with_capacity(64)),
        }
    }

    pub fn next_event_id(&self, prefix: &str) -> String {
        let id = self.seq.fetch_add(1, Ordering::Relaxed);
        format!("{prefix}-{id}")
    }

    pub fn emit(&self, event: CloudEvent) {
        if event.validate().is_err() {
            return;
        }
        let mut guard = self.events.lock().unwrap_or_else(|e| e.into_inner());
        guard.push_back(event);
        while guard.len() > MAX_EVENT_RING {
            guard.pop_front();
        }
    }

    pub fn list(&self) -> Vec<CloudEvent> {
        self.events
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .cloned()
            .collect()
    }
}

/// Result of running the Gray-Failure Detector + Hard Cascading Isolation Brake.
#[derive(Clone, Debug)]
pub struct GrayFailureDecision {
    pub allowed: Vec<ReplicaId>,
    pub blocked: Vec<ReplicaId>,
    pub brake_triggered: bool,
    pub events: Vec<CloudEvent>,
}

/// Evaluate candidate `Degraded` transitions against the **Hard Cascading Isolation Brake**:
/// 1. Never isolate `> max(1, healthy_nodes / 10)` concurrent nodes.
/// 2. Never isolate if doing so breaks minimum quorum (`quorum_size`) on ANY tracked `ReplicaGroupRecord`.
///
/// When blocked, refuses state changes and emits canonical `CloudEvent`
/// `node.gray_failure_brake_triggered`.
pub fn evaluate_gray_failure_brake(
    consensus: &ConsensusEngine,
    agents: &[AgentRecord],
    groups: &[ReplicaGroupRecord],
    candidates: &[ReplicaId],
    reason: &str,
) -> GrayFailureDecision {
    let now_ms = unix_now_ms();
    let source = format!("gamja-controller/{}", consensus.config().node_id);

    let healthy_set: BTreeSet<ReplicaId> = agents
        .iter()
        .filter(|a| matches!(a.node_state, NodeState::Active | NodeState::Cordoned))
        .map(|a| a.replica_id)
        .collect();
    let already_isolated_count = agents
        .iter()
        .filter(|a| matches!(a.node_state, NodeState::Degraded | NodeState::Fenced))
        .count();

    let mut unique_candidates = Vec::new();
    let mut seen = BTreeSet::new();
    for &id in candidates {
        if healthy_set.contains(&id) && seen.insert(id) {
            unique_candidates.push(id);
        }
    }
    if unique_candidates.is_empty() {
        return GrayFailureDecision {
            allowed: Vec::new(),
            blocked: Vec::new(),
            brake_triggered: false,
            events: Vec::new(),
        };
    }

    let healthy_nodes = healthy_set.len();
    let max_concurrent = (healthy_nodes / 10).max(1);
    if already_isolated_count.saturating_add(unique_candidates.len()) > max_concurrent {
        let evt = CloudEvent::new(
            consensus.events().next_event_id("brake"),
            source,
            "node.gray_failure_brake_triggered",
            now_ms,
            "cluster",
            EventSeverity::Warning,
            serde_json::json!({
                "reason": "max_concurrent_isolation_exceeded",
                "detail": reason,
                "healthy_nodes": healthy_nodes,
                "already_isolated": already_isolated_count,
                "requested_isolations": unique_candidates.len(),
                "max_concurrent_limit": max_concurrent,
            }),
        );
        consensus.events().emit(evt.clone());
        return GrayFailureDecision {
            allowed: Vec::new(),
            blocked: unique_candidates,
            brake_triggered: true,
            events: vec![evt],
        };
    }

    // Check per-group quorum invariant incrementally for each candidate.
    let mut allowed = Vec::new();
    let mut blocked = Vec::new();
    let mut events = Vec::new();
    let mut projected_isolated: BTreeSet<ReplicaId> = agents
        .iter()
        .filter(|a| !matches!(a.node_state, NodeState::Active | NodeState::Cordoned))
        .map(|a| a.replica_id)
        .collect();

    for cand in unique_candidates {
        let mut breaks_group: Option<(String, usize, usize)> = None;
        for grp in groups {
            if !grp.members.contains(&cand) {
                continue;
            }
            let quorum = quorum_size(grp.members.len());
            let remaining = grp
                .members
                .iter()
                .filter(|id| **id != cand && !projected_isolated.contains(id))
                .count();
            if remaining < quorum {
                breaks_group = Some((grp.group_id.to_hex(), remaining, quorum));
                break;
            }
        }
        if let Some((gid, remaining, quorum)) = breaks_group {
            blocked.push(cand);
            let evt = CloudEvent::new(
                consensus.events().next_event_id("brake"),
                source.clone(),
                "node.gray_failure_brake_triggered",
                now_ms,
                cand.to_hex(),
                EventSeverity::Warning,
                serde_json::json!({
                    "reason": "replica_group_quorum_brake",
                    "detail": reason,
                    "group_id": gid,
                    "remaining_after_isolation": remaining,
                    "quorum_size": quorum,
                }),
            );
            consensus.events().emit(evt.clone());
            events.push(evt);
        } else {
            projected_isolated.insert(cand);
            allowed.push(cand);
        }
    }

    GrayFailureDecision {
        allowed,
        blocked: blocked.clone(),
        brake_triggered: !blocked.is_empty(),
        events,
    }
}

/// Evaluate gray-failure candidates and commit ONLY safe `Active -> Degraded` transitions to Raft.
pub fn isolate_gray_failure_candidates(
    consensus: &ConsensusEngine,
    candidates: &[ReplicaId],
    reason: &str,
) -> Result<GrayFailureDecision> {
    let store = consensus.store();
    let agents = consensus.liveness().merge_agents(store.list_agents()?);
    let groups = store.list_replica_groups()?;
    let decision = evaluate_gray_failure_brake(consensus, &agents, &groups, candidates, reason);

    if !decision.allowed.is_empty() {
        let now_ms = unix_now_ms();
        let updates: Vec<(ReplicaId, NodeState)> = decision
            .allowed
            .iter()
            .map(|&id| (id, NodeState::Degraded))
            .collect();
        let audit = AuditInput {
            timestamp_ms: now_ms,
            actor: consensus.config().node_id.clone(),
            actor_role: PeerRole::Controller,
            action: "gray_failure_degrade".into(),
            target: format!("count={}", updates.len()),
            confirmation_digest: None,
            outcome: "ok".into(),
            detail: reason.to_owned(),
        };
        let committed = consensus
            .propose(ControllerCommand::SetAgentsState {
                updates,
                audit: Some(audit),
            })
            .map_err(|e| match e {
                crate::consensus::ProposeError::Other(err) => err,
                crate::consensus::ProposeError::NoQuorum(m)
                | crate::consensus::ProposeError::NotLeader(
                    contracts::controller::LeaderRedirect { message: m, .. },
                ) => Error::ResourceExhausted(m),
            })?;
        let _ = committed.into_result()?;
    }
    if decision.brake_triggered {
        for evt in &decision.events {
            let _ = consensus.propose(ControllerCommand::RecordOutboxEvent {
                event: evt.clone(),
                created_at_ms: evt.time_ms,
            });
        }
    }

    Ok(decision)
}

/// Serve `POST /v1/ctrl/drain`: validate quorum safety, transition node to `NodeState::Maintenance`,
/// and plan/commit leadership evacuations for affected replica groups.
pub(crate) fn handle_drain(
    consensus: &ConsensusEngine,
    peer: &PeerPrincipal,
    req: DrainNodeRequest,
) -> ControllerHttpResponse {
    if let Err(err) = consensus.require_leader() {
        return propose_error_response(err);
    }
    if let Err(err) = req.validate() {
        return error_response(err);
    }
    let store = consensus.store();
    let agents = match store.list_agents() {
        Ok(a) => consensus.liveness().merge_agents(a),
        Err(err) => return error_response(err),
    };
    let Some(target_agent) = agents
        .iter()
        .find(|a| a.node_id == req.target_node_id)
        .cloned()
    else {
        return error_response(Error::NotFound);
    };
    let groups = match store.list_replica_groups() {
        Ok(g) => g,
        Err(err) => return error_response(err),
    };

    let healthy_ids: BTreeSet<ReplicaId> = agents
        .iter()
        .filter(|a| matches!(a.node_state, NodeState::Active | NodeState::Cordoned))
        .map(|a| a.replica_id)
        .collect();

    let affected_groups: Vec<&ReplicaGroupRecord> = groups
        .iter()
        .filter(|g| g.members.contains(&target_agent.replica_id))
        .collect();

    if !req.force {
        for grp in &affected_groups {
            let quorum = quorum_size(grp.members.len());
            let remaining = grp
                .members
                .iter()
                .filter(|id| **id != target_agent.replica_id && healthy_ids.contains(id))
                .count();
            if remaining < quorum {
                return ok_json(&DrainNodeReply {
                    target_node_id: req.target_node_id,
                    accepted: false,
                    node_state: target_agent.node_state,
                    evacuated_groups: 0,
                    remaining_groups: affected_groups.len() as u64,
                    detail: format!(
                        "drain blocked: draining {} would leave group {} with {remaining}/{quorum} quorum",
                        target_agent.node_id, grp.group_id
                    ),
                });
            }
        }
    }

    // Plan leadership evacuation for multi-replica groups led by target_agent.
    let now_ms = unix_now_ms();
    let mut cmds = Vec::new();
    let mut evacuated = 0u64;
    for grp in &affected_groups {
        if grp.leader_replica != target_agent.replica_id || grp.members.len() <= 1 {
            continue;
        }
        if let Some(&successor) = grp
            .members
            .iter()
            .find(|id| **id != target_agent.replica_id && healthy_ids.contains(id))
        {
            let mut next_grp = (*grp).clone();
            next_grp.leader_replica = successor;
            next_grp.term = next_grp.term.next().unwrap_or(next_grp.term);
            next_grp.last_promotion_ms = now_ms;
            next_grp.sub_quorum_fail_closed = false;
            cmds.push(ControllerCommand::UpsertReplicaGroup { record: next_grp });
            evacuated += 1;
        }
    }

    let audit = AuditInput {
        timestamp_ms: now_ms,
        actor: peer.node_id.clone(),
        actor_role: peer.role,
        action: "node_drain".into(),
        target: req.target_node_id.clone(),
        confirmation_digest: None,
        outcome: "ok".into(),
        detail: format!(
            "state=maintenance evacuated_groups={evacuated} reason={}",
            req.reason
        ),
    };
    cmds.push(ControllerCommand::SetAgentsState {
        updates: vec![(target_agent.replica_id, NodeState::Maintenance)],
        audit: Some(audit),
    });

    // Best-effort notify live agent over mTLS :7000 if reachable.
    if let Ok(addr) = parse_agent_addr(&target_agent.rpc_addr)
        && let Ok(client) = build_agent_client_with_timeout(
            consensus,
            addr,
            Duration::from_millis(req.timeout_ms.min(2_000)),
        )
    {
        let _ = client.set_node_state(NodeStateRequest {
            state: NodeState::Maintenance,
            reason: req.reason.clone(),
        });
    }

    let proposal = if cmds.len() == 1 {
        cmds.into_iter().next().unwrap()
    } else {
        ControllerCommand::Batch { commands: cmds }
    };
    match consensus.propose(proposal) {
        Ok(outcome) => {
            if let Err(err) = outcome.into_result() {
                return error_response(err);
            }
        }
        Err(err) => return propose_error_response(err),
    }

    ok_json(&DrainNodeReply {
        target_node_id: req.target_node_id,
        accepted: true,
        node_state: NodeState::Maintenance,
        evacuated_groups: evacuated,
        remaining_groups: 0,
        detail: format!("node transitioned to maintenance; evacuated {evacuated} leader group(s)"),
    })
}

/// Serve `POST /v1/ctrl/placement-policy` persisting a `PlacementPolicyRecord`.
pub(crate) fn handle_upsert_placement_policy(
    consensus: &ConsensusEngine,
    peer: &PeerPrincipal,
    mut policy: PlacementPolicyRecord,
) -> ControllerHttpResponse {
    if let Err(err) = consensus.require_leader() {
        return propose_error_response(err);
    }
    if let Err(err) = policy.validate() {
        return error_response(err);
    }
    let now_ms = unix_now_ms();
    if policy.updated_at_ms == 0 {
        policy.updated_at_ms = now_ms;
    }
    let audit = AuditInput {
        timestamp_ms: now_ms,
        actor: peer.node_id.clone(),
        actor_role: peer.role,
        action: "placement_policy_upsert".into(),
        target: policy.policy_id.clone(),
        confirmation_digest: None,
        outcome: "ok".into(),
        detail: format!("erasure_policy={:?}", policy.erasure_policy),
    };
    let committed = match consensus.propose(ControllerCommand::UpsertPlacementPolicy {
        policy: policy.clone(),
        audit,
    }) {
        Ok(o) => o,
        Err(err) => return propose_error_response(err),
    };
    if let Err(err) = committed.into_result() {
        return error_response(err);
    }
    ok_json(&policy)
}

/// Serve `POST /v1/ctrl/placement-policy/get` from wait-free snapshot (Leader & healthy Followers).
pub(crate) fn handle_get_placement_policy(
    consensus: &ConsensusEngine,
    req: PlacementPolicyGetRequest,
) -> ControllerHttpResponse {
    if let Err(err) = consensus.require_readable_quorum() {
        return propose_error_response(err);
    }
    let id = req.policy_id.as_deref().unwrap_or("default");
    match consensus.store().get_placement_policy(id) {
        Ok(Some(policy)) => ok_json(&policy),
        Ok(None) if id == "default" => ok_json(&PlacementPolicyRecord {
            policy_id: "default".into(),
            erasure_policy: ErasurePolicy::Auto,
            ..PlacementPolicyRecord::default()
        }),
        Ok(None) => error_response(Error::NotFound),
        Err(err) => error_response(err),
    }
}

/// Serve `POST /v1/ctrl/erasure-status` from wait-free snapshot (Leader & healthy Followers).
pub(crate) fn handle_erasure_status(consensus: &ConsensusEngine) -> ControllerHttpResponse {
    if let Err(err) = consensus.require_readable_quorum() {
        return propose_error_response(err);
    }
    let store = consensus.store();
    let agents = match store.list_agents() {
        Ok(a) => consensus.liveness().merge_agents(a),
        Err(err) => return error_response(err),
    };
    let groups = match store.list_replica_groups() {
        Ok(g) => g,
        Err(err) => return error_response(err),
    };
    let policies = match store.list_placement_policies() {
        Ok(p) => p,
        Err(err) => return error_response(err),
    };
    let active_policy = policies
        .iter()
        .find(|p| p.policy_id == "default")
        .or_else(|| policies.first())
        .cloned()
        .unwrap_or_else(|| PlacementPolicyRecord {
            policy_id: "default".into(),
            erasure_policy: ErasurePolicy::Auto,
            ..PlacementPolicyRecord::default()
        });

    let healthy_nodes = agents
        .iter()
        .filter(|a| matches!(a.node_state, NodeState::Active | NodeState::Cordoned))
        .count();

    let current_tier2_floor = groups
        .iter()
        .filter_map(|g| g.erasure)
        .max_by_key(|s| (s.guaranteed_tolerable_losses(), s.parity_shards()));

    let single_node_backing_devices = if healthy_nodes == 1 { 1usize } else { 0usize };

    let resolution = resolve_auto_erasure_scheme(
        active_policy.erasure_policy,
        healthy_nodes,
        single_node_backing_devices,
        active_policy.single_node_disk_ec,
        current_tier2_floor,
    );

    ok_json(&ErasureStatusReply {
        healthy_nodes,
        policy: active_policy.erasure_policy,
        resolution,
        active_policy_id: active_policy.policy_id,
    })
}

/// Serve `POST /v1/ctrl/events` returning recent canonical `CloudEvent`s.
pub(crate) fn handle_list_events(consensus: &ConsensusEngine) -> ControllerHttpResponse {
    if let Err(err) = consensus.require_readable_quorum() {
        return propose_error_response(err);
    }
    ok_json(&consensus.events().list())
}

/// Helper to check whether an `ErasureScheme` is currently active in any group.
#[allow(dead_code)]
fn _scheme_is_present(groups: &[ReplicaGroupRecord], scheme: ErasureScheme) -> bool {
    groups.iter().any(|g| g.erasure == Some(scheme))
}
