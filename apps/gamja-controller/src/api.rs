//! HTTP/1.1 JSON-over-mTLS `:7443` router for `gamja-controller`.
//!
//! Routes:
//! - `/v1/ctrl/enroll` (public TLS + join token + PoP -> quorum commit)
//! - `/v1/ctrl/renew` (mTLS -> PoP -> quorum commit)
//! - `/v1/ctrl/discover` (mTLS -> bounded long-poll up to 15s)
//! - `/v1/ctrl/heartbeat` (mTLS `Agent|Controller` -> quorum commit)
//! - `/v1/ctrl/cluster/snapshot` (mTLS -> `ClusterSnapshot`)
//! - `/v1/ctrl/tokens/{issue,list,revoke}` (mTLS `Controller|Console|CliAdmin`)
//! - `/v1/ctrl/audit` (mTLS `Controller|Console|CliAdmin`, read-only immutable)
//! - `/v1/ctrl/admin/execute` (mTLS `Controller|Console|CliAdmin` -> audited admin proxy)
//! - `/v1/ctrl/consensus/{vote,heartbeat}` (mTLS `Controller` ONLY)
//! - `/v1/{owners,placements,authorize}` (mTLS placement authority)

use crate::{
    admin_proxy,
    audit::AuditInput,
    ca::{self, JoinTokenRecord},
    consensus::{ConsensusEngine, ProposeError},
    failover,
    store::ControllerCommand,
};
use contracts::{
    agent::NodeState,
    controller::{
        AdminOpRequest, AgentRecord, AuditListReply, AuditListRequest, ClusterSnapshot,
        ConsensusHeartbeat, DiscoverReply, DiscoverRequest, EnrollReply, EnrollRequest,
        ForceRecoverRequest, HeartbeatReply, HeartbeatRequest, IssuedJoinToken, JoinTokenSpec,
        LeaderRedirect, PeerRole, RenewReply, RenewRequest, RevokeJoinTokenRequest, VoteRequest,
    },
    replication::ReplicaRole,
};
use model::Error;
use serde::{Serialize, de::DeserializeOwned};
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use transport::{
    ControllerHandler, ControllerHttpRequest, ControllerHttpResponse,
    control::{Owner, Placement},
    pki::{JoinToken, PeerPrincipal, unix_now_ms, unix_now_secs},
};

struct ApiState {
    consensus: Arc<ConsensusEngine>,
    /// Serializes CA serial allocation + leaf signing + quorum commit so concurrent enrollments
    /// never collide on `next_serial`.
    ca_sign_lock: Mutex<()>,
}

/// Build the async [`ControllerHandler`] mounted on `:7443`.
pub fn build_handler(consensus: Arc<ConsensusEngine>) -> Arc<ControllerHandler> {
    let state = Arc::new(ApiState {
        consensus,
        ca_sign_lock: Mutex::new(()),
    });
    Arc::new(move |req: ControllerHttpRequest| {
        let state = state.clone();
        Box::pin(async move { handle_request(state, req).await })
    })
}

async fn handle_request(
    state: Arc<ApiState>,
    req: ControllerHttpRequest,
) -> ControllerHttpResponse {
    match req.path.as_str() {
        "/v1/ctrl/consensus/vote" => {
            if let Err(resp) = require_roles(req.peer.as_ref(), &[PeerRole::Controller]) {
                return resp;
            }
            let body: VoteRequest = match parse_json(&req.body) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            let consensus = state.consensus.clone();
            match tokio::task::spawn_blocking(move || consensus.handle_vote(body)).await {
                Ok(Ok(reply)) => ok_json(&reply),
                Ok(Err(err)) => error_response(err),
                Err(_) => error_json(500, "consensus vote worker failed"),
            }
        }
        "/v1/ctrl/consensus/heartbeat" => {
            if let Err(resp) = require_roles(req.peer.as_ref(), &[PeerRole::Controller]) {
                return resp;
            }
            let body: ConsensusHeartbeat = match parse_json(&req.body) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            let consensus = state.consensus.clone();
            match tokio::task::spawn_blocking(move || consensus.handle_heartbeat(body)).await {
                Ok(Ok(reply)) => ok_json(&reply),
                Ok(Err(err)) => error_response(err),
                Err(_) => error_json(500, "consensus heartbeat worker failed"),
            }
        }
        "/v1/ctrl/enroll" => {
            let body: EnrollRequest = match parse_json(&req.body) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            tokio::task::spawn_blocking(move || handle_enroll(&state, body))
                .await
                .unwrap_or_else(|_| error_json(500, "enroll worker failed"))
        }
        "/v1/ctrl/renew" => {
            let peer = match req.peer {
                Some(p) => p,
                None => return error_json(401, "mTLS SPIFFE peer certificate required"),
            };
            let body: RenewRequest = match parse_json(&req.body) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            tokio::task::spawn_blocking(move || handle_renew(&state, peer, body))
                .await
                .unwrap_or_else(|_| error_json(500, "renew worker failed"))
        }
        "/v1/ctrl/discover" => {
            if req.peer.is_none() {
                return error_json(401, "mTLS SPIFFE peer certificate required");
            }
            let body: DiscoverRequest = match parse_json(&req.body) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            handle_discover(state, body).await
        }
        "/v1/ctrl/heartbeat" => {
            let peer =
                match require_roles(req.peer.as_ref(), &[PeerRole::Agent, PeerRole::Controller]) {
                    Ok(p) => p.clone(),
                    Err(resp) => return resp,
                };
            let body: HeartbeatRequest = match parse_json(&req.body) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            tokio::task::spawn_blocking(move || handle_agent_heartbeat(&state, peer, body))
                .await
                .unwrap_or_else(|_| error_json(500, "heartbeat worker failed"))
        }
        "/v1/ctrl/cluster/snapshot" => {
            if let Err(resp) = require_roles(
                req.peer.as_ref(),
                &[
                    PeerRole::Controller,
                    PeerRole::Console,
                    PeerRole::CliAdmin,
                    PeerRole::Agent,
                    PeerRole::CsiController,
                ],
            ) {
                return resp;
            }
            tokio::task::spawn_blocking(move || handle_cluster_snapshot(&state))
                .await
                .unwrap_or_else(|_| error_json(500, "snapshot worker failed"))
        }
        "/v1/ctrl/tokens/issue" => {
            let peer = match require_roles(
                req.peer.as_ref(),
                &[PeerRole::Controller, PeerRole::Console, PeerRole::CliAdmin],
            ) {
                Ok(p) => p.clone(),
                Err(resp) => return resp,
            };
            let body: JoinTokenSpec = match parse_json(&req.body) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            tokio::task::spawn_blocking(move || handle_issue_token(&state, peer, body))
                .await
                .unwrap_or_else(|_| error_json(500, "token issue worker failed"))
        }
        "/v1/ctrl/tokens/list" => {
            if let Err(resp) = require_roles(
                req.peer.as_ref(),
                &[PeerRole::Controller, PeerRole::Console, PeerRole::CliAdmin],
            ) {
                return resp;
            }
            tokio::task::spawn_blocking(move || handle_list_tokens(&state))
                .await
                .unwrap_or_else(|_| error_json(500, "token list worker failed"))
        }
        "/v1/ctrl/tokens/revoke" => {
            let peer = match require_roles(
                req.peer.as_ref(),
                &[PeerRole::Controller, PeerRole::Console, PeerRole::CliAdmin],
            ) {
                Ok(p) => p.clone(),
                Err(resp) => return resp,
            };
            let body: RevokeJoinTokenRequest = match parse_json(&req.body) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            tokio::task::spawn_blocking(move || handle_revoke_token(&state, peer, body))
                .await
                .unwrap_or_else(|_| error_json(500, "token revoke worker failed"))
        }
        "/v1/ctrl/audit" => {
            if let Err(resp) = require_roles(
                req.peer.as_ref(),
                &[PeerRole::Controller, PeerRole::Console, PeerRole::CliAdmin],
            ) {
                return resp;
            }
            let body: AuditListRequest = if req.body.is_empty() {
                AuditListRequest::default()
            } else {
                match parse_json(&req.body) {
                    Ok(v) => v,
                    Err(resp) => return resp,
                }
            };
            tokio::task::spawn_blocking(move || handle_list_audit(&state, body))
                .await
                .unwrap_or_else(|_| error_json(500, "audit list worker failed"))
        }
        "/v1/ctrl/admin/execute" => {
            let peer = match require_roles(
                req.peer.as_ref(),
                &[PeerRole::Controller, PeerRole::Console, PeerRole::CliAdmin],
            ) {
                Ok(p) => p.clone(),
                Err(resp) => return resp,
            };
            let body: AdminOpRequest = match parse_json(&req.body) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            tokio::task::spawn_blocking(move || {
                match admin_proxy::execute_admin_op(&state.consensus, &peer, body) {
                    Ok(reply) => ok_json(&reply),
                    Err(err) => propose_error_response(err),
                }
            })
            .await
            .unwrap_or_else(|_| error_json(500, "admin execute worker failed"))
        }
        "/v1/ctrl/admin/force-recover" => {
            let peer = match require_roles(
                req.peer.as_ref(),
                &[PeerRole::Controller, PeerRole::Console, PeerRole::CliAdmin],
            ) {
                Ok(p) => p.clone(),
                Err(resp) => return resp,
            };
            let body: ForceRecoverRequest = match parse_json(&req.body) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            tokio::task::spawn_blocking(move || {
                match failover::execute_force_recover(&state.consensus, &peer, body) {
                    Ok(reply) => ok_json(&reply),
                    Err(err) => propose_error_response(err),
                }
            })
            .await
            .unwrap_or_else(|_| error_json(500, "force-recover worker failed"))
        }
        "/v1/owners" => {
            let peer = match require_roles(
                req.peer.as_ref(),
                &[PeerRole::Controller, PeerRole::Console, PeerRole::CliAdmin],
            ) {
                Ok(p) => p.clone(),
                Err(resp) => return resp,
            };
            let owner: Owner = match parse_json(&req.body) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            tokio::task::spawn_blocking(move || handle_register_owner(&state, peer, owner))
                .await
                .unwrap_or_else(|_| error_json(500, "register owner worker failed"))
        }
        "/v1/placements" => {
            let peer = match require_roles(
                req.peer.as_ref(),
                &[PeerRole::Controller, PeerRole::Console, PeerRole::CliAdmin],
            ) {
                Ok(p) => p.clone(),
                Err(resp) => return resp,
            };
            let placement: Placement = match parse_json(&req.body) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            tokio::task::spawn_blocking(move || handle_create_placement(&state, peer, placement))
                .await
                .unwrap_or_else(|_| error_json(500, "create placement worker failed"))
        }
        "/v1/authorize" => {
            if let Err(resp) = require_roles(
                req.peer.as_ref(),
                &[
                    PeerRole::Controller,
                    PeerRole::Console,
                    PeerRole::CliAdmin,
                    PeerRole::Agent,
                    PeerRole::GatewayS3,
                    PeerRole::CsiController,
                ],
            ) {
                return resp;
            }
            let placement: Placement = match parse_json(&req.body) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            tokio::task::spawn_blocking(move || handle_authorize_placement(&state, placement))
                .await
                .unwrap_or_else(|_| error_json(500, "authorize placement worker failed"))
        }
        path if path.starts_with("/v1/ctrl/tables/") => {
            crate::table_api::handle_request(&state.consensus, req).await
        }
        _ => error_json(404, "unknown controller API path"),
    }
}

fn handle_enroll(state: &ApiState, req: EnrollRequest) -> ControllerHttpResponse {
    if let Err(err) = state.consensus.require_leader() {
        return propose_error_response(err);
    }
    if let Err(err) = req.validate() {
        return error_response(err);
    }
    let _sign_guard = state.ca_sign_lock.lock().unwrap_or_else(|e| e.into_inner());
    let now_secs = unix_now_secs();
    let now_ms = now_secs.saturating_mul(1_000);

    let token_rec = match state.consensus.store().get_join_token(&req.token_id) {
        Ok(Some(rec)) => rec,
        Ok(None) => return error_json(401, "unknown join token"),
        Err(err) => return error_response(err),
    };
    if let Err(err) = ca::verify_enrollment_request(&token_rec, &req, now_ms) {
        return error_response(err);
    }
    let ca_root = match state.consensus.store().get_ca_root() {
        Ok(Some(root)) => root,
        Ok(None) => return error_json(503, "controller Root CA is not initialized"),
        Err(err) => return error_response(err),
    };
    let (signed, cert_record) = match ca::sign_workload_leaf(
        &ca_root,
        ca_root.next_serial,
        token_rec.role,
        &req.node_id,
        &req.dns_names,
        &req.ip_addrs,
        &req.pubkey_sec1,
        now_secs,
    ) {
        Ok(pair) => pair,
        Err(err) => return error_response(err),
    };

    let audit = AuditInput {
        timestamp_ms: now_ms,
        actor: req.node_id.clone(),
        actor_role: token_rec.role,
        action: "cert_enroll".into(),
        target: format!("{}:{}", token_rec.role.as_str(), req.node_id),
        confirmation_digest: None,
        outcome: "ok".into(),
        detail: format!("serial={}", signed.serial),
    };

    let committed = match state.consensus.propose(ControllerCommand::EnrollCert {
        token_id: req.token_id,
        now_ms,
        cert_record,
        audit,
    }) {
        Ok(outcome) => outcome,
        Err(err) => return propose_error_response(err),
    };
    if let Err(err) = committed.into_result() {
        return error_response(err);
    }

    ok_json(&EnrollReply {
        cluster_id: ca_root.cluster_id,
        role: token_rec.role,
        node_id: req.node_id,
        serial: signed.serial,
        ca_cert_pem: ca_root.root_cert_pem,
        cert_pem: signed.cert_pem,
        issued_at_ms: signed.issued_at_ms,
        expires_at_ms: signed.expires_at_ms,
    })
}

fn handle_renew(
    state: &ApiState,
    peer: PeerPrincipal,
    req: RenewRequest,
) -> ControllerHttpResponse {
    if let Err(err) = state.consensus.require_leader() {
        return propose_error_response(err);
    }
    if let Err(err) = ca::verify_renewal_request(peer.role, &peer.node_id, &req) {
        return error_response(err);
    }
    let _sign_guard = state.ca_sign_lock.lock().unwrap_or_else(|e| e.into_inner());
    let now_secs = unix_now_secs();
    let now_ms = now_secs.saturating_mul(1_000);

    let ca_root = match state.consensus.store().get_ca_root() {
        Ok(Some(root)) => root,
        Ok(None) => return error_json(503, "controller Root CA is not initialized"),
        Err(err) => return error_response(err),
    };
    let (signed, cert_record) = match ca::sign_workload_leaf(
        &ca_root,
        ca_root.next_serial,
        peer.role,
        &peer.node_id,
        &req.dns_names,
        &req.ip_addrs,
        &req.pubkey_sec1,
        now_secs,
    ) {
        Ok(pair) => pair,
        Err(err) => return error_response(err),
    };

    let audit = AuditInput {
        timestamp_ms: now_ms,
        actor: peer.node_id.clone(),
        actor_role: peer.role,
        action: "cert_renew".into(),
        target: format!("{}:{}", peer.role.as_str(), peer.node_id),
        confirmation_digest: None,
        outcome: "ok".into(),
        detail: format!("serial={}", signed.serial),
    };

    let committed = match state
        .consensus
        .propose(ControllerCommand::RenewCert { cert_record, audit })
    {
        Ok(outcome) => outcome,
        Err(err) => return propose_error_response(err),
    };
    if let Err(err) = committed.into_result() {
        return error_response(err);
    }

    ok_json(&RenewReply {
        cluster_id: ca_root.cluster_id,
        role: peer.role,
        node_id: peer.node_id,
        serial: signed.serial,
        ca_cert_pem: ca_root.root_cert_pem,
        cert_pem: signed.cert_pem,
        issued_at_ms: signed.issued_at_ms,
        expires_at_ms: signed.expires_at_ms,
    })
}

async fn handle_discover(state: Arc<ApiState>, req: DiscoverRequest) -> ControllerHttpResponse {
    if let Err(err) = req.validate() {
        return error_response(err);
    }
    if let Err(err) = state.consensus.require_leader() {
        return propose_error_response(err);
    }
    let mut rx = state.consensus.subscribe_revision();
    let current = *rx.borrow();
    if req.wait_timeout_ms > 0 && current <= req.since_revision {
        let deadline = tokio::time::Instant::now() + Duration::from_millis(req.wait_timeout_ms);
        loop {
            let now = tokio::time::Instant::now();
            if now >= deadline {
                break;
            }
            let wait_slice = (deadline - now).min(Duration::from_millis(250));
            match tokio::time::timeout(wait_slice, rx.changed()).await {
                Ok(Ok(())) => {
                    if *rx.borrow() > req.since_revision {
                        break;
                    }
                }
                Ok(Err(_)) => break,
                Err(_) => {
                    if !state.consensus.is_leader() || !state.consensus.has_active_quorum() {
                        break;
                    }
                }
            }
        }
    }
    if let Err(err) = state.consensus.require_leader() {
        return propose_error_response(err);
    }
    let consensus = state.consensus.clone();
    tokio::task::spawn_blocking(move || {
        let meta = consensus.store().raft_meta();
        let agents = match consensus.store().list_agents() {
            Ok(a) => a,
            Err(err) => return error_response(err),
        };
        let replica_groups = match consensus.store().list_replica_groups() {
            Ok(g) => g,
            Err(err) => return error_response(err),
        };
        ok_json(&DiscoverReply {
            revision: meta.revision,
            leader_id: consensus.config().replica_id,
            leader_addr: consensus.config().advertise_addr.clone(),
            controller_seeds: consensus.config().all_seeds(),
            agents,
            replica_groups,
        })
    })
    .await
    .unwrap_or_else(|_| error_json(500, "discover worker failed"))
}

fn handle_agent_heartbeat(
    state: &ApiState,
    peer: PeerPrincipal,
    req: HeartbeatRequest,
) -> ControllerHttpResponse {
    if let Err(err) = state.consensus.require_leader() {
        return propose_error_response(err);
    }
    if let Err(err) = req.validate() {
        return error_response(err);
    }
    if peer.role == PeerRole::Agent && peer.node_id != req.status.node_id {
        return error_json(
            403,
            "agent heartbeat node_id does not match SPIFFE principal",
        );
    }
    let now_ms = unix_now_ms();
    let existing = state
        .consensus
        .store()
        .find_agent_by_node_id(&req.status.node_id)
        .ok()
        .flatten();
    let existing_group = req.status.group_id.and_then(|gid| {
        state
            .consensus
            .store()
            .find_replica_group(gid)
            .ok()
            .flatten()
    });
    let desired_state = existing.as_ref().map(|a| a.node_state);
    let effective_state = match (desired_state, req.status.node_state) {
        (_, NodeState::Fenced) => NodeState::Fenced,
        (Some(NodeState::Fenced), NodeState::Active) => {
            // Allow a restarted/recovered Follower (or current leader) at >= group.term
            // to clear a stale Fenced state once healthy again.
            let valid_term = existing_group.as_ref().is_none_or(|g| {
                req.status.last_term >= g.term
                    && (req.status.role == ReplicaRole::Follower
                        || req.status.replica_id == g.leader_replica)
            });
            if valid_term {
                NodeState::Active
            } else {
                NodeState::Fenced
            }
        }
        (Some(prev), _) => prev,
        (None, reported) => reported,
    };
    let record = AgentRecord {
        replica_id: req.status.replica_id,
        pool_id: req.status.pool_id.clone(),
        node_id: req.status.node_id.clone(),
        rack: req.status.rack.clone(),
        rpc_addr: req.status.rpc_addr.clone(),
        metrics_addr: req.status.metrics_addr.clone(),
        role: req.status.role,
        node_state: effective_state,
        last_heartbeat_ms: now_ms,
        last_status: Some(req.status),
    };
    if let Err(err) = record.validate() {
        return error_response(err);
    }
    let committed = match state.consensus.propose(ControllerCommand::UpsertAgent {
        record: Box::new(record),
    }) {
        Ok(o) => o,
        Err(err) => return propose_error_response(err),
    };
    let (revision, _) = match committed.into_result() {
        Ok(v) => v,
        Err(err) => return error_response(err),
    };
    ok_json(&HeartbeatReply {
        revision,
        server_time_ms: now_ms,
        desired_state: desired_state.map(|_| effective_state),
    })
}

fn handle_cluster_snapshot(state: &ApiState) -> ControllerHttpResponse {
    if let Err(err) = state.consensus.require_leader() {
        return propose_error_response(err);
    }
    let now_ms = unix_now_ms();
    let store = state.consensus.store();
    let meta = store.raft_meta();
    let ca_pin = match store.get_ca_root() {
        Ok(Some(ca)) => ca.ca_sha256_pin,
        Ok(None) => [0u8; 32],
        Err(err) => return error_response(err),
    };
    let agents = match store.list_agents() {
        Ok(a) => a,
        Err(err) => return error_response(err),
    };
    let replica_groups = match store.list_replica_groups() {
        Ok(g) => g,
        Err(err) => return error_response(err),
    };
    let (active_join_tokens, issued_certs_count) = match store.token_and_cert_counts(now_ms) {
        Ok(c) => c,
        Err(err) => return error_response(err),
    };
    ok_json(&ClusterSnapshot {
        cluster_id: state.consensus.config().cluster_id.clone(),
        revision: meta.revision,
        term: contracts::replication::AuthorityTerm(meta.current_term),
        committed_order: meta.committed_order,
        applied_order: meta.applied_order,
        leader_id: state.consensus.config().replica_id,
        leader_addr: state.consensus.config().advertise_addr.clone(),
        quorum_size: state.consensus.config().quorum(),
        controllers: state.consensus.controller_statuses(),
        agents,
        replica_groups,
        ca_sha256_pin: ca_pin,
        active_join_tokens,
        issued_certs_count,
        audit_head_seq: meta.audit_head_seq,
        audit_head_hash: meta.audit_head_hash,
        captured_at_ms: now_ms,
    })
}

fn handle_issue_token(
    state: &ApiState,
    peer: PeerPrincipal,
    spec: JoinTokenSpec,
) -> ControllerHttpResponse {
    if let Err(err) = state.consensus.require_leader() {
        return propose_error_response(err);
    }
    if let Err(err) = spec.validate() {
        return error_response(err);
    }
    let ca = match state.consensus.store().get_ca_root() {
        Ok(Some(root)) => root,
        Ok(None) => return error_json(503, "controller Root CA is not initialized"),
        Err(err) => return error_response(err),
    };
    let token = match JoinToken::generate(ca.ca_sha256_pin) {
        Ok(t) => t,
        Err(err) => return error_response(err),
    };
    let now_ms = unix_now_ms();
    let record = JoinTokenRecord {
        token_id: token.token_id,
        secret_hash: token.secret_hash(),
        role: spec.role,
        node_hint: spec.node_hint.clone(),
        created_by: peer.node_id.clone(),
        created_at_ms: now_ms,
        expires_at_ms: now_ms.saturating_add(spec.ttl_secs.saturating_mul(1_000)),
        max_uses: spec.max_uses,
        used_count: 0,
        revoked: false,
    };
    let summary = record.summary();
    let audit = AuditInput {
        timestamp_ms: now_ms,
        actor: peer.node_id,
        actor_role: peer.role,
        action: "join_token_issue".into(),
        target: spec
            .node_hint
            .unwrap_or_else(|| format!("role:{}", spec.role.as_str())),
        confirmation_digest: None,
        outcome: "ok".into(),
        detail: format!("max_uses={} ttl_secs={}", spec.max_uses, spec.ttl_secs),
    };
    let committed = match state
        .consensus
        .propose(ControllerCommand::IssueJoinToken { record, audit })
    {
        Ok(o) => o,
        Err(err) => return propose_error_response(err),
    };
    if let Err(err) = committed.into_result() {
        return error_response(err);
    }
    ok_json(&IssuedJoinToken {
        token: token.encode().to_string(),
        summary,
    })
}

fn handle_list_tokens(state: &ApiState) -> ControllerHttpResponse {
    if let Err(err) = state.consensus.require_leader() {
        return propose_error_response(err);
    }
    match state.consensus.store().list_join_tokens() {
        Ok(tokens) => ok_json(&tokens),
        Err(err) => error_response(err),
    }
}

fn handle_revoke_token(
    state: &ApiState,
    peer: PeerPrincipal,
    req: RevokeJoinTokenRequest,
) -> ControllerHttpResponse {
    if let Err(err) = state.consensus.require_leader() {
        return propose_error_response(err);
    }
    if let Err(err) = req.validate() {
        return error_response(err);
    }
    let audit = AuditInput {
        timestamp_ms: unix_now_ms(),
        actor: peer.node_id,
        actor_role: peer.role,
        action: "join_token_revoke".into(),
        target: format!("{:02x?}", req.token_id),
        confirmation_digest: None,
        outcome: "ok".into(),
        detail: "join token revoked".into(),
    };
    let committed = match state.consensus.propose(ControllerCommand::RevokeJoinToken {
        token_id: req.token_id,
        audit,
    }) {
        Ok(o) => o,
        Err(err) => return propose_error_response(err),
    };
    if let Err(err) = committed.into_result() {
        return error_response(err);
    }
    ok_json(&serde_json::json!({ "revoked": true }))
}

fn handle_list_audit(state: &ApiState, req: AuditListRequest) -> ControllerHttpResponse {
    if let Err(err) = state.consensus.require_leader() {
        return propose_error_response(err);
    }
    if let Err(err) = req.validate() {
        return error_response(err);
    }
    match state.consensus.store().list_audit(req.after_seq, req.limit) {
        Ok((entries, head_seq, head_hash, has_more)) => ok_json(&AuditListReply {
            entries,
            head_seq,
            head_hash,
            has_more,
        }),
        Err(err) => error_response(err),
    }
}

fn handle_register_owner(
    state: &ApiState,
    peer: PeerPrincipal,
    owner: Owner,
) -> ControllerHttpResponse {
    if let Err(err) = state.consensus.require_leader() {
        return propose_error_response(err);
    }
    if let Err(err) = owner.validate() {
        return error_response(err);
    }
    let audit = AuditInput {
        timestamp_ms: unix_now_ms(),
        actor: peer.node_id,
        actor_role: peer.role,
        action: "owner_register".into(),
        target: owner.address.to_string(),
        confirmation_digest: None,
        outcome: "ok".into(),
        detail: format!("dataset={} epoch={}", owner.dataset, owner.epoch),
    };
    let committed = match state
        .consensus
        .propose(ControllerCommand::RegisterOwner { owner, audit })
    {
        Ok(o) => o,
        Err(err) => return propose_error_response(err),
    };
    if let Err(err) = committed.into_result() {
        return error_response(err);
    }
    ok_json(&serde_json::json!({ "ok": true }))
}

fn handle_create_placement(
    state: &ApiState,
    peer: PeerPrincipal,
    placement: Placement,
) -> ControllerHttpResponse {
    if let Err(err) = state.consensus.require_leader() {
        return propose_error_response(err);
    }
    if let Err(err) = placement.validate() {
        return error_response(err);
    }
    let audit = AuditInput {
        timestamp_ms: unix_now_ms(),
        actor: peer.node_id,
        actor_role: peer.role,
        action: "placement_create".into(),
        target: format!(
            "dataset={}/shard={}",
            placement.owner.dataset, placement.shard
        ),
        confirmation_digest: None,
        outcome: "ok".into(),
        detail: placement.owner.address.to_string(),
    };
    let committed = match state
        .consensus
        .propose(ControllerCommand::CreatePlacement { placement, audit })
    {
        Ok(o) => o,
        Err(err) => return propose_error_response(err),
    };
    if let Err(err) = committed.into_result() {
        return error_response(err);
    }
    ok_json(&serde_json::json!({ "ok": true }))
}

fn handle_authorize_placement(state: &ApiState, placement: Placement) -> ControllerHttpResponse {
    if let Err(err) = state.consensus.require_leader() {
        return propose_error_response(err);
    }
    match state.consensus.store().authorize_placement(&placement) {
        Ok(()) => ok_json(&serde_json::json!({ "authorized": true })),
        Err(err) => error_response(err),
    }
}

pub(crate) fn require_roles<'a>(
    peer: Option<&'a PeerPrincipal>,
    allowed: &[PeerRole],
) -> std::result::Result<&'a PeerPrincipal, ControllerHttpResponse> {
    let Some(principal) = peer else {
        return Err(error_json(401, "mTLS SPIFFE peer certificate required"));
    };
    if !allowed.contains(&principal.role) {
        return Err(error_json(403, "SPIFFE peer role not permitted for route"));
    }
    Ok(principal)
}

pub(crate) fn parse_json<T: DeserializeOwned>(
    body: &[u8],
) -> std::result::Result<T, ControllerHttpResponse> {
    serde_json::from_slice(body).map_err(|_| error_json(400, "invalid controller request JSON"))
}

pub(crate) fn ok_json<T: Serialize>(value: &T) -> ControllerHttpResponse {
    match serde_json::to_vec(value) {
        Ok(bytes) => ControllerHttpResponse::json(200, bytes),
        Err(err) => error_json(500, &format!("failed to serialize reply: {err}")),
    }
}

pub(crate) fn error_json(status: u16, msg: &str) -> ControllerHttpResponse {
    let bytes = serde_json::to_vec(&serde_json::json!({ "error": msg })).unwrap_or_default();
    ControllerHttpResponse::json(status, bytes)
}

pub(crate) fn error_response(error: Error) -> ControllerHttpResponse {
    let status = match &error {
        Error::Unauthorized => 401,
        Error::InvalidArgument(_) => 400,
        Error::NotFound => 404,
        Error::Conflict(_) => 409,
        Error::ResourceExhausted(_) | Error::OutcomeUnknown(_) => 503,
        Error::Corruption(_) | Error::Io(_) | Error::Backend(_) => 500,
    };
    error_json(status, &error.to_string())
}

pub(crate) fn propose_error_response(err: ProposeError) -> ControllerHttpResponse {
    match err {
        ProposeError::NotLeader(redirect) => {
            let status = if redirect.leader_addr.is_some() {
                421
            } else {
                503
            };
            let hint = redirect.leader_addr.clone();
            let bytes = serde_json::to_vec(&redirect).unwrap_or_default();
            ControllerHttpResponse::json(status, bytes).with_leader_hint(hint)
        }
        ProposeError::NoQuorum(message) => {
            let redirect = LeaderRedirect {
                leader_id: None,
                leader_addr: None,
                term: contracts::replication::AuthorityTerm::ZERO,
                message,
            };
            let bytes = serde_json::to_vec(&redirect).unwrap_or_default();
            ControllerHttpResponse::json(503, bytes)
        }
        ProposeError::Other(e) => error_response(e),
    }
}
