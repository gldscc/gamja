//! Guarded administrative operation executor (`POST /v1/ctrl/admin/execute`).
//!
//! Executes controller-local or `gamja-agent:7000/v1/agent/admin` mutations and guarantees
//! every executed operation is recorded in the quorum-committed BLAKE3 hash-chained audit log.

use crate::{
    audit::AuditInput,
    ca::JoinTokenRecord,
    consensus::{ConsensusEngine, ProposeError},
    store::{AgentRoleUpdate, ControllerCommand},
};
use contracts::{
    agent::{AgentAdmin, NodeState, PromotePeer},
    controller::{
        AdminOpKind, AdminOpReply, AdminOpRequest, IssuedJoinToken, PeerRole, ReplicaGroupRecord,
    },
    replication::{ReplicaId, ReplicaRole},
};
use model::{Error, Result};
use std::{
    collections::HashMap,
    net::{SocketAddr, ToSocketAddrs},
    time::Duration,
};
use transport::{
    AgentClient, ClientConfig,
    pki::{JoinToken, PeerPrincipal, unix_now_ms},
};

/// Execute a guarded administrative operation on the active controller leader.
pub fn execute_admin_op(
    consensus: &ConsensusEngine,
    caller: &PeerPrincipal,
    req: AdminOpRequest,
) -> std::result::Result<AdminOpReply, ProposeError> {
    req.validate()?;
    let _ = consensus.require_leader()?;
    let now_ms = unix_now_ms();
    let action = req.op.action_name().to_owned();
    let target = req.op.target_label();
    let actor = req.actor.clone();
    let actor_role = caller.role;
    let confirmation_digest = Some(req.confirmation_digest.clone());

    match req.op {
        AdminOpKind::IssueJoinToken(spec) => {
            spec.validate()?;
            let ca = consensus.store().get_ca_root()?.ok_or_else(|| {
                ProposeError::NoQuorum("controller Root CA is not initialized".into())
            })?;
            let token = JoinToken::generate(ca.ca_sha256_pin)?;
            let expires_at_ms = now_ms.saturating_add(spec.ttl_secs.saturating_mul(1_000));
            let record = JoinTokenRecord {
                token_id: token.token_id,
                secret_hash: token.secret_hash(),
                role: spec.role,
                node_hint: spec.node_hint.clone(),
                created_by: actor.clone(),
                created_at_ms: now_ms,
                expires_at_ms,
                max_uses: spec.max_uses,
                used_count: 0,
                revoked: false,
            };
            let summary = record.summary();
            let audit = AuditInput {
                timestamp_ms: now_ms,
                actor,
                actor_role,
                action,
                target,
                confirmation_digest,
                outcome: "ok".into(),
                detail: format!("issued join token for role={}", spec.role.as_str()),
            };
            let outcome = consensus.propose(ControllerCommand::IssueJoinToken { record, audit })?;
            let (_, entry) = outcome.into_result()?;
            let entry = entry.ok_or_else(|| {
                Error::Corruption("missing audit entry after IssueJoinToken commit".into())
            })?;
            let issued = IssuedJoinToken {
                token: token.encode().to_string(),
                summary,
            };
            let payload_json =
                serde_json::to_string(&issued).map_err(|e| Error::Backend(Box::new(e)))?;
            Ok(AdminOpReply {
                ok: true,
                audit_seq: entry.seq,
                audit_hash: entry.entry_hash,
                outcome: "ok".into(),
                detail: entry.detail,
                payload_json: Some(payload_json),
            })
        }
        AdminOpKind::RevokeJoinToken { token_id } => {
            let audit = AuditInput {
                timestamp_ms: now_ms,
                actor,
                actor_role,
                action,
                target,
                confirmation_digest,
                outcome: "ok".into(),
                detail: "join token revoked".into(),
            };
            let outcome =
                consensus.propose(ControllerCommand::RevokeJoinToken { token_id, audit })?;
            let (_, entry) = outcome.into_result()?;
            let entry = entry.ok_or_else(|| {
                Error::Corruption("missing audit entry after RevokeJoinToken commit".into())
            })?;
            Ok(AdminOpReply {
                ok: true,
                audit_seq: entry.seq,
                audit_hash: entry.entry_hash,
                outcome: "ok".into(),
                detail: entry.detail,
                payload_json: None,
            })
        }
        AdminOpKind::SetNodeState {
            target_node_id,
            request,
        } => {
            let (replica_id, rpc_addr) = resolve_agent(consensus, &target_node_id)?;
            let client = build_agent_client(consensus, rpc_addr)?;
            let call = client.set_node_state(request.clone());
            let (ok, outcome_label, detail, payload_json, state_update) = match call {
                Ok(state) => (
                    true,
                    "ok".to_owned(),
                    format!("node state transitioned to {}", state.as_str()),
                    serde_json::to_string(&state).ok(),
                    Some((replica_id, state)),
                ),
                Err(err) => (false, "failed".to_owned(), err.to_string(), None, None),
            };
            record_agent_admin_audit(
                consensus,
                now_ms,
                actor,
                actor_role,
                action,
                target,
                confirmation_digest,
                ok,
                outcome_label,
                detail,
                payload_json,
                state_update,
                None,
            )
        }
        AdminOpKind::TriggerOnlineGc {
            target_node_id,
            request,
        } => {
            let (_, rpc_addr) = resolve_agent(consensus, &target_node_id)?;
            let client = build_agent_client(consensus, rpc_addr)?;
            let (ok, outcome_label, detail, payload_json) = match client.trigger_online_gc(request)
            {
                Ok(report) => (
                    true,
                    "ok".to_owned(),
                    format!(
                        "online gc ran={} reclaimed_bytes={}",
                        report.ran, report.reclaimed_bytes
                    ),
                    serde_json::to_string(&report).ok(),
                ),
                Err(err) => (false, "failed".to_owned(), err.to_string(), None),
            };
            record_agent_admin_audit(
                consensus,
                now_ms,
                actor,
                actor_role,
                action,
                target,
                confirmation_digest,
                ok,
                outcome_label,
                detail,
                payload_json,
                None,
                None,
            )
        }
        AdminOpKind::TriggerReconcile { target_node_id } => {
            let (_, rpc_addr) = resolve_agent(consensus, &target_node_id)?;
            let client = build_agent_client(consensus, rpc_addr)?;
            let (ok, outcome_label, detail, payload_json) = match client.trigger_reconcile() {
                Ok(report) => (
                    true,
                    "ok".to_owned(),
                    format!(
                        "reconcile scanned={} repaired={}",
                        report.stripes_scanned, report.stripes_repaired
                    ),
                    serde_json::to_string(&report).ok(),
                ),
                Err(err) => (false, "failed".to_owned(), err.to_string(), None),
            };
            record_agent_admin_audit(
                consensus,
                now_ms,
                actor,
                actor_role,
                action,
                target,
                confirmation_digest,
                ok,
                outcome_label,
                detail,
                payload_json,
                None,
                None,
            )
        }
        AdminOpKind::PlannedStepDown {
            target_node_id,
            request,
        } => {
            let (replica_id, rpc_addr) = resolve_agent(consensus, &target_node_id)?;
            let client = build_agent_client(consensus, rpc_addr)?;
            let (ok, outcome_label, detail, payload_json, state_update) =
                match client.planned_step_down(request) {
                    Ok(reply) => (
                        true,
                        "ok".to_owned(),
                        format!(
                            "fenced_term={} final_order={}",
                            reply.fenced_term, reply.final_order
                        ),
                        serde_json::to_string(&reply).ok(),
                        Some((replica_id, NodeState::Fenced)),
                    ),
                    Err(err) => (false, "failed".to_owned(), err.to_string(), None, None),
                };
            record_agent_admin_audit(
                consensus,
                now_ms,
                actor,
                actor_role,
                action,
                target,
                confirmation_digest,
                ok,
                outcome_label,
                detail,
                payload_json,
                state_update,
                None,
            )
        }
        AdminOpKind::PromoteTerm {
            target_node_id,
            mut request,
        } => {
            let (target_replica, rpc_addr) = resolve_agent(consensus, &target_node_id)?;
            let existing_group = consensus.store().find_replica_group(request.group)?;
            if !request.force_subquorum
                && request.peers.is_empty()
                && let Some(ref grp) = existing_group
            {
                let agents_by_id: HashMap<ReplicaId, contracts::controller::AgentRecord> =
                    consensus
                        .store()
                        .list_agents()?
                        .into_iter()
                        .map(|a| (a.replica_id, a))
                        .collect();
                for &member_id in &grp.members {
                    if member_id == target_replica {
                        continue;
                    }
                    if let Some(rec) = agents_by_id.get(&member_id) {
                        request.peers.push(PromotePeer {
                            replica: member_id,
                            node: rec.node_id.clone(),
                            rpc_addr: rec.rpc_addr.clone(),
                        });
                    }
                }
            }
            let client = build_agent_client(consensus, rpc_addr)?;
            let (ok, outcome_label, detail, payload_json, group_update, agent_updates) =
                match client.promote_term(request.clone()) {
                    Ok(reply) => {
                        let mut members = existing_group
                            .as_ref()
                            .map(|g| g.members.clone())
                            .unwrap_or_default();
                        if !members.contains(&reply.leader) {
                            members.push(reply.leader);
                        }
                        for peer in &request.peers {
                            if !members.contains(&peer.replica) {
                                members.push(peer.replica);
                            }
                        }
                        members.sort();
                        let group = ReplicaGroupRecord {
                            group_id: request.group,
                            leader_replica: reply.leader,
                            term: reply.term,
                            members: members.clone(),
                            erasure: existing_group.as_ref().and_then(|g| g.erasure),
                            last_promotion_ms: now_ms,
                            sub_quorum_fail_closed: false,
                        };
                        let mut updates = Vec::with_capacity(members.len());
                        updates.push(AgentRoleUpdate {
                            replica_id: reply.leader,
                            role: ReplicaRole::Primary,
                            node_state: Some(NodeState::Active),
                            term: Some(reply.term),
                            durable_order: Some(reply.durable_order),
                            heartbeat_ms: Some(now_ms),
                        });
                        for member_id in members {
                            if member_id != reply.leader {
                                updates.push(AgentRoleUpdate {
                                    replica_id: member_id,
                                    role: ReplicaRole::Follower,
                                    node_state: None,
                                    term: None,
                                    durable_order: None,
                                    heartbeat_ms: None,
                                });
                            }
                        }
                        (
                            true,
                            "ok".to_owned(),
                            format!(
                                "promoted leader={} term={} durable_order={}",
                                reply.leader, reply.term, reply.durable_order
                            ),
                            serde_json::to_string(&reply).ok(),
                            Some(group),
                            updates,
                        )
                    }
                    Err(err) => (
                        false,
                        "failed".to_owned(),
                        err.to_string(),
                        None,
                        None,
                        Vec::new(),
                    ),
                };
            let audit = AuditInput {
                timestamp_ms: now_ms,
                actor,
                actor_role,
                action,
                target,
                confirmation_digest,
                outcome: outcome_label.clone(),
                detail: detail.clone(),
            };
            let committed = consensus.propose(ControllerCommand::CommitFailoverUpdate {
                group_update,
                agent_updates,
                audit: Some(audit),
            })?;
            let (_, entry) = committed.into_result()?;
            let entry = entry.ok_or_else(|| {
                Error::Corruption("missing audit entry after PromoteTerm commit".into())
            })?;
            Ok(AdminOpReply {
                ok,
                audit_seq: entry.seq,
                audit_hash: entry.entry_hash,
                outcome: outcome_label,
                detail,
                payload_json,
            })
        }
        AdminOpKind::SealSegment {
            target_node_id,
            request,
        } => {
            let (_, rpc_addr) = resolve_agent(consensus, &target_node_id)?;
            let client = build_agent_client(consensus, rpc_addr)?;
            let (ok, outcome_label, detail, payload_json) = match client.seal_segment(request) {
                Ok(report) => (
                    true,
                    "ok".to_owned(),
                    format!("sealed segments={}", report.segments_sealed),
                    serde_json::to_string(&report).ok(),
                ),
                Err(err) => (false, "failed".to_owned(), err.to_string(), None),
            };
            record_agent_admin_audit(
                consensus,
                now_ms,
                actor,
                actor_role,
                action,
                target,
                confirmation_digest,
                ok,
                outcome_label,
                detail,
                payload_json,
                None,
                None,
            )
        }
        AdminOpKind::DeviceOp {
            target_node_id,
            request,
        } => {
            let (_, rpc_addr) = resolve_agent(consensus, &target_node_id)?;
            let client = build_agent_client(consensus, rpc_addr)?;
            let (ok, outcome_label, detail, payload_json) = match client.device_op(request) {
                Ok(res) => (
                    true,
                    "ok".to_owned(),
                    res.detail.clone(),
                    serde_json::to_string(&res).ok(),
                ),
                Err(err) => (false, "failed".to_owned(), err.to_string(), None),
            };
            record_agent_admin_audit(
                consensus,
                now_ms,
                actor,
                actor_role,
                action,
                target,
                confirmation_digest,
                ok,
                outcome_label,
                detail,
                payload_json,
                None,
                None,
            )
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn record_agent_admin_audit(
    consensus: &ConsensusEngine,
    now_ms: u64,
    actor: String,
    actor_role: PeerRole,
    action: String,
    target: String,
    confirmation_digest: Option<String>,
    ok: bool,
    outcome_label: String,
    detail: String,
    payload_json: Option<String>,
    agent_state_update: Option<(ReplicaId, contracts::agent::NodeState)>,
    group_update: Option<ReplicaGroupRecord>,
) -> std::result::Result<AdminOpReply, ProposeError> {
    let audit = AuditInput {
        timestamp_ms: now_ms,
        actor,
        actor_role,
        action,
        target,
        confirmation_digest,
        outcome: outcome_label.clone(),
        detail: detail.clone(),
    };
    let committed = consensus.propose(ControllerCommand::AdminAuditAndState {
        audit,
        agent_state_update,
        group_update,
    })?;
    let (_, entry) = committed.into_result()?;
    let entry = entry.ok_or_else(|| {
        Error::Corruption("missing audit entry after AdminAuditAndState commit".into())
    })?;
    Ok(AdminOpReply {
        ok,
        audit_seq: entry.seq,
        audit_hash: entry.entry_hash,
        outcome: outcome_label,
        detail,
        payload_json,
    })
}

pub(crate) fn parse_agent_addr(rpc_addr: &str) -> Result<SocketAddr> {
    rpc_addr
        .parse::<SocketAddr>()
        .ok()
        .or_else(|| rpc_addr.to_socket_addrs().ok().and_then(|mut it| it.next()))
        .ok_or(Error::InvalidArgument("invalid target agent rpc_addr"))
}

fn resolve_agent(consensus: &ConsensusEngine, node_id: &str) -> Result<(ReplicaId, SocketAddr)> {
    let agent = consensus
        .store()
        .find_agent_by_node_id(node_id)?
        .ok_or(Error::NotFound)?;
    let addr = parse_agent_addr(&agent.rpc_addr)?;
    Ok((agent.replica_id, addr))
}

fn build_agent_client(consensus: &ConsensusEngine, rpc_addr: SocketAddr) -> Result<AgentClient> {
    build_agent_client_with_timeout(consensus, rpc_addr, Duration::from_secs(15))
}

pub(crate) fn build_agent_client_with_timeout(
    consensus: &ConsensusEngine,
    rpc_addr: SocketAddr,
    timeout: Duration,
) -> Result<AgentClient> {
    let tls = consensus.tls();
    let mut cfg = ClientConfig::mtls(rpc_addr);
    cfg.timeout = timeout;
    AgentClient::with_tls(cfg, &tls.ca_pem, &tls.cert_pem, &tls.key_pem)
}
