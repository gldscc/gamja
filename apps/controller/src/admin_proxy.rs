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
    control::{RebalanceThrottleRecord, ScrubIopsLimitRecord},
    pki::{JoinToken, PeerPrincipal, unix_now_ms},
};

struct AdminOpMeta {
    now_ms: u64,
    actor: String,
    actor_role: PeerRole,
    action: String,
    target: String,
    confirmation_digest: Option<String>,
}

impl AdminOpMeta {
    fn audit(&self, outcome: impl Into<String>, detail: impl Into<String>) -> AuditInput {
        AuditInput {
            timestamp_ms: self.now_ms,
            actor: self.actor.clone(),
            actor_role: self.actor_role,
            action: self.action.clone(),
            target: self.target.clone(),
            confirmation_digest: self.confirmation_digest.clone(),
            outcome: outcome.into(),
            detail: detail.into(),
        }
    }
}

struct AgentRpcOutcome {
    ok: bool,
    outcome_label: String,
    detail: String,
    payload_json: Option<String>,
    agent_state_update: Option<(ReplicaId, contracts::agent::NodeState)>,
}

impl AgentRpcOutcome {
    fn from_result<T: serde::Serialize>(
        res: Result<T>,
        detail_fn: impl FnOnce(&T) -> String,
        state_fn: impl FnOnce(&T) -> Option<(ReplicaId, contracts::agent::NodeState)>,
    ) -> Self {
        match res {
            Ok(val) => Self {
                ok: true,
                outcome_label: "ok".to_owned(),
                detail: detail_fn(&val),
                payload_json: serde_json::to_string(&val).ok(),
                agent_state_update: state_fn(&val),
            },
            Err(err) => Self {
                ok: false,
                outcome_label: "failed".to_owned(),
                detail: err.to_string(),
                payload_json: None,
                agent_state_update: None,
            },
        }
    }
}

/// Execute a guarded administrative operation on the active controller leader
/// (`Validate -> Authorize -> Execute -> Audit/Event`).
pub fn execute_admin_op(
    consensus: &ConsensusEngine,
    caller: &PeerPrincipal,
    req: AdminOpRequest,
) -> std::result::Result<AdminOpReply, ProposeError> {
    // 1. Validate
    req.validate()?;
    // 2. Authorize
    let _ = consensus.require_leader()?;
    let meta = AdminOpMeta {
        now_ms: unix_now_ms(),
        actor: req.actor.clone(),
        actor_role: caller.role,
        action: req.op.action_name().to_owned(),
        target: req.op.target_label(),
        confirmation_digest: Some(req.confirmation_digest.clone()),
    };

    // 3. Execute -> 4. Audit
    match req.op {
        AdminOpKind::IssueJoinToken(spec) => {
            spec.validate()?;
            let ca = consensus.store().get_ca_root()?.ok_or_else(|| {
                ProposeError::NoQuorum("controller Root CA is not initialized".into())
            })?;
            let token = JoinToken::generate(ca.ca_sha256_pin)?;
            let expires_at_ms = meta
                .now_ms
                .saturating_add(spec.ttl_secs.saturating_mul(1_000));
            let record = JoinTokenRecord {
                token_id: token.token_id,
                secret_hash: token.secret_hash(),
                role: spec.role,
                node_hint: spec.node_hint.clone(),
                created_by: meta.actor.clone(),
                created_at_ms: meta.now_ms,
                expires_at_ms,
                max_uses: spec.max_uses,
                used_count: 0,
                revoked: false,
            };
            let summary = record.summary();
            let audit = meta.audit(
                "ok",
                format!("issued join token for role={}", spec.role.as_str()),
            );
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
            let audit = meta.audit("ok", "join token revoked");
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
        } => dispatch_agent_admin_rpc(consensus, &meta, &target_node_id, |replica_id, client| {
            AgentRpcOutcome::from_result(
                client.set_node_state(request),
                |state| format!("node state transitioned to {}", state.as_str()),
                |state| Some((replica_id, *state)),
            )
        }),
        AdminOpKind::TriggerOnlineGc {
            target_node_id,
            request,
        } => dispatch_agent_admin_rpc(consensus, &meta, &target_node_id, |_, client| {
            AgentRpcOutcome::from_result(
                client.trigger_online_gc(request),
                |report| {
                    format!(
                        "online gc ran={} reclaimed_bytes={}",
                        report.ran, report.reclaimed_bytes
                    )
                },
                |_| None,
            )
        }),
        AdminOpKind::TriggerReconcile { target_node_id } => {
            dispatch_agent_admin_rpc(consensus, &meta, &target_node_id, |_, client| {
                AgentRpcOutcome::from_result(
                    client.trigger_reconcile(),
                    |report| {
                        format!(
                            "reconcile scanned={} repaired={}",
                            report.stripes_scanned, report.stripes_repaired
                        )
                    },
                    |_| None,
                )
            })
        }
        AdminOpKind::PlannedStepDown {
            target_node_id,
            request,
        } => dispatch_agent_admin_rpc(consensus, &meta, &target_node_id, |replica_id, client| {
            AgentRpcOutcome::from_result(
                client.planned_step_down(request),
                |reply| {
                    format!(
                        "fenced_term={} final_order={}",
                        reply.fenced_term, reply.final_order
                    )
                },
                |_| Some((replica_id, NodeState::Fenced)),
            )
        }),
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
                            last_promotion_ms: meta.now_ms,
                            sub_quorum_fail_closed: false,
                        };
                        let mut updates = Vec::with_capacity(members.len());
                        updates.push(AgentRoleUpdate {
                            replica_id: reply.leader,
                            role: ReplicaRole::Primary,
                            node_state: Some(NodeState::Active),
                            term: Some(reply.term),
                            durable_order: Some(reply.durable_order),
                            heartbeat_ms: Some(meta.now_ms),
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
            let audit = meta.audit(outcome_label.clone(), detail.clone());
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
        } => dispatch_agent_admin_rpc(consensus, &meta, &target_node_id, |_, client| {
            AgentRpcOutcome::from_result(
                client.seal_segment(request),
                |report| format!("sealed segments={}", report.segments_sealed),
                |_| None,
            )
        }),
        AdminOpKind::DeviceOp {
            target_node_id,
            request,
        } => dispatch_agent_admin_rpc(consensus, &meta, &target_node_id, |_, client| {
            AgentRpcOutcome::from_result(
                client.device_op(request),
                |res| res.detail.clone(),
                |_| None,
            )
        }),
        AdminOpKind::AdjustScrubIops {
            target_node_id,
            iops_limit,
        } => {
            let config = ScrubIopsLimitRecord {
                target_node_id: target_node_id.clone(),
                iops_limit,
                updated_at_ms: meta.now_ms,
            };
            let audit = meta.audit(
                "ok",
                format!("scrub iops limit set to {iops_limit} for {target_node_id}"),
            );
            let outcome = consensus.propose(ControllerCommand::SetScrubIops {
                config: config.clone(),
                audit,
            })?;
            let (_, entry) = outcome.into_result()?;
            let entry = entry.ok_or_else(|| {
                Error::Corruption("missing audit entry after AdjustScrubIops commit".into())
            })?;
            let payload_json =
                serde_json::to_string(&config).map_err(|e| Error::Backend(Box::new(e)))?;
            Ok(AdminOpReply {
                ok: true,
                audit_seq: entry.seq,
                audit_hash: entry.entry_hash,
                outcome: "ok".into(),
                detail: entry.detail,
                payload_json: Some(payload_json),
            })
        }
        AdminOpKind::SetRebalanceThrottle { target, mbps } => {
            let config = RebalanceThrottleRecord {
                target: target.clone(),
                mbps,
                updated_at_ms: meta.now_ms,
            };
            let audit = meta.audit(
                "ok",
                format!("rebalance throttle set to {mbps} MB/s for {target}"),
            );
            let outcome = consensus.propose(ControllerCommand::SetRebalanceThrottle {
                config: config.clone(),
                audit,
            })?;
            let (_, entry) = outcome.into_result()?;
            let entry = entry.ok_or_else(|| {
                Error::Corruption("missing audit entry after SetRebalanceThrottle commit".into())
            })?;
            let payload_json =
                serde_json::to_string(&config).map_err(|e| Error::Backend(Box::new(e)))?;
            Ok(AdminOpReply {
                ok: true,
                audit_seq: entry.seq,
                audit_hash: entry.entry_hash,
                outcome: "ok".into(),
                detail: entry.detail,
                payload_json: Some(payload_json),
            })
        }
        AdminOpKind::DrainRack { rack_id, reason } => {
            let agents = consensus.store().list_agents_arc();
            let matching: Vec<_> = agents.iter().filter(|a| a.rack == rack_id).collect();
            if matching.is_empty() {
                return Err(ProposeError::Other(Error::NotFound));
            }
            let updates: Vec<(ReplicaId, NodeState)> = matching
                .iter()
                .map(|a| (a.replica_id, NodeState::Draining))
                .collect();
            let drained_nodes: Vec<String> =
                matching.into_iter().map(|a| a.node_id.clone()).collect();
            let trimmed_reason = reason.trim();
            let detail = if trimmed_reason.is_empty() {
                format!("drained {} node(s) in rack {rack_id}", drained_nodes.len())
            } else {
                format!(
                    "drained {} node(s) in rack {rack_id}: {trimmed_reason}",
                    drained_nodes.len()
                )
            };
            let audit = meta.audit("ok", detail);
            let outcome = consensus.propose(ControllerCommand::SetAgentsState {
                updates,
                audit: Some(audit),
            })?;
            let (_, entry) = outcome.into_result()?;
            let entry = entry.ok_or_else(|| {
                Error::Corruption("missing audit entry after DrainRack commit".into())
            })?;
            let payload_json = serde_json::to_string(&serde_json::json!({
                "rack_id": rack_id,
                "drained_nodes": drained_nodes,
                "count": drained_nodes.len(),
                "reason": trimmed_reason,
            }))
            .map_err(|e| Error::Backend(Box::new(e)))?;
            Ok(AdminOpReply {
                ok: true,
                audit_seq: entry.seq,
                audit_hash: entry.entry_hash,
                outcome: "ok".into(),
                detail: entry.detail,
                payload_json: Some(payload_json),
            })
        }
    }
}

fn dispatch_agent_admin_rpc(
    consensus: &ConsensusEngine,
    meta: &AdminOpMeta,
    target_node_id: &str,
    call: impl FnOnce(ReplicaId, &AgentClient) -> AgentRpcOutcome,
) -> std::result::Result<AdminOpReply, ProposeError> {
    let (replica_id, rpc_addr) = resolve_agent(consensus, target_node_id)?;
    let client = build_agent_client(consensus, rpc_addr)?;
    let outcome = call(replica_id, &client);
    let audit = meta.audit(outcome.outcome_label.clone(), outcome.detail.clone());
    let committed = consensus.propose(ControllerCommand::AdminAuditAndState {
        audit,
        agent_state_update: outcome.agent_state_update,
        group_update: None,
    })?;
    let (_, entry) = committed.into_result()?;
    let entry = entry.ok_or_else(|| {
        Error::Corruption("missing audit entry after AdminAuditAndState commit".into())
    })?;
    Ok(AdminOpReply {
        ok: outcome.ok,
        audit_seq: entry.seq,
        audit_hash: entry.entry_hash,
        outcome: outcome.outcome_label,
        detail: outcome.detail,
        payload_json: outcome.payload_json,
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
