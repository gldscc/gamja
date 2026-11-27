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
    api_pki::{
        handle_authorize_placement, handle_create_placement, handle_enroll, handle_issue_token,
        handle_list_audit, handle_list_tokens, handle_register_owner, handle_renew,
        handle_revoke_token,
    },
    autopilot_ctrl,
    consensus::{ConsensusEngine, ProposeError},
    failover,
    store::ControllerCommand,
    tree,
};
use contracts::{
    agent::NodeState,
    controller::{
        AdminOpRequest, AgentRecord, AggregatedLivenessReport, AuditListRequest, ClusterSnapshot,
        ConsensusHeartbeat, DiscoverReply, DiscoverRequest, DrainNodeRequest, EnrollRequest,
        ForceRecoverRequest, HeartbeatReply, HeartbeatRequest, JoinTokenSpec, LeaderRedirect,
        PeerRole, PlacementPolicyRecord, RenewRequest, RevokeJoinTokenRequest, VoteRequest,
        WatchTopologyDeltaReply, WatchTopologyDeltaRequest,
    },
    replication::{QuorumReplica, ReplicaRole, ReplicatedBatch},
};
use model::Error;
use serde::{Serialize, de::DeserializeOwned};
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use transport::{
    ControllerHandler, ControllerHttpRequest, ControllerHttpResponse,
    control::{
        Owner, Placement, PlacementPolicyGetRequest, PromotionAuditRequest, TreePositionRequest,
    },
    pki::{PeerPrincipal, unix_now_ms},
};

pub(crate) struct ApiState {
    pub(crate) consensus: Arc<ConsensusEngine>,
    /// Serializes CA serial allocation + leaf signing + quorum commit so concurrent enrollments
    /// never collide on `next_serial`.
    pub(crate) ca_sign_lock: Mutex<()>,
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
        "/v1/ctrl/consensus/replicate" => {
            if let Err(resp) = require_roles(req.peer.as_ref(), &[PeerRole::Controller]) {
                return resp;
            }
            let body: ReplicatedBatch = match parse_json(&req.body) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            let consensus = state.consensus.clone();
            match tokio::task::spawn_blocking(move || consensus.replicate_batch(&body)).await {
                Ok(Ok(reply)) => ok_json(&reply),
                Ok(Err(err)) => error_response(err),
                Err(_) => error_json(500, "consensus replicate worker failed"),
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
        "/v1/ctrl/watch-delta" => {
            if req.peer.is_none() {
                return error_json(401, "mTLS SPIFFE peer certificate required");
            }
            let body: WatchTopologyDeltaRequest = match parse_json(&req.body) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            handle_watch_delta(state, body).await
        }
        "/v1/ctrl/tree-position" => {
            let peer = match require_roles(
                req.peer.as_ref(),
                &[
                    PeerRole::Agent,
                    PeerRole::Controller,
                    PeerRole::Console,
                    PeerRole::CliAdmin,
                    PeerRole::GatewayS3,
                    PeerRole::CsiController,
                ],
            ) {
                Ok(p) => p.clone(),
                Err(resp) => return resp,
            };
            let body: TreePositionRequest = if req.body.is_empty() {
                TreePositionRequest::default()
            } else {
                match parse_json(&req.body) {
                    Ok(v) => v,
                    Err(resp) => return resp,
                }
            };
            tokio::task::spawn_blocking(move || {
                tree::handle_tree_position(&state.consensus, &peer, body)
            })
            .await
            .unwrap_or_else(|_| error_json(500, "tree-position worker failed"))
        }
        "/v1/ctrl/liveness-delta" => {
            if let Err(resp) =
                require_roles(req.peer.as_ref(), &[PeerRole::Agent, PeerRole::Controller])
            {
                return resp;
            }
            let body: AggregatedLivenessReport = match parse_json(&req.body) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            tokio::task::spawn_blocking(move || tree::handle_liveness_delta(&state.consensus, body))
                .await
                .unwrap_or_else(|_| error_json(500, "liveness-delta worker failed"))
        }
        "/v1/ctrl/promotion-audit" => {
            if let Err(resp) =
                require_roles(req.peer.as_ref(), &[PeerRole::Agent, PeerRole::Controller])
            {
                return resp;
            }
            let body: PromotionAuditRequest = match parse_json(&req.body) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            tokio::task::spawn_blocking(move || {
                failover::handle_promotion_audit(&state.consensus, body)
            })
            .await
            .unwrap_or_else(|_| error_json(500, "promotion-audit worker failed"))
        }
        "/v1/ctrl/drain" => {
            let peer = match require_roles(
                req.peer.as_ref(),
                &[PeerRole::Controller, PeerRole::Console, PeerRole::CliAdmin],
            ) {
                Ok(p) => p.clone(),
                Err(resp) => return resp,
            };
            let body: DrainNodeRequest = match parse_json(&req.body) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            tokio::task::spawn_blocking(move || {
                autopilot_ctrl::handle_drain(&state.consensus, &peer, body)
            })
            .await
            .unwrap_or_else(|_| error_json(500, "drain worker failed"))
        }
        "/v1/ctrl/placement-policy" => {
            let peer = match require_roles(
                req.peer.as_ref(),
                &[PeerRole::Controller, PeerRole::Console, PeerRole::CliAdmin],
            ) {
                Ok(p) => p.clone(),
                Err(resp) => return resp,
            };
            let body: PlacementPolicyRecord = match parse_json(&req.body) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            tokio::task::spawn_blocking(move || {
                autopilot_ctrl::handle_upsert_placement_policy(&state.consensus, &peer, body)
            })
            .await
            .unwrap_or_else(|_| error_json(500, "placement-policy worker failed"))
        }
        "/v1/ctrl/placement-policy/get" => {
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
            let body: PlacementPolicyGetRequest = if req.body.is_empty() {
                PlacementPolicyGetRequest::default()
            } else {
                match parse_json(&req.body) {
                    Ok(v) => v,
                    Err(resp) => return resp,
                }
            };
            tokio::task::spawn_blocking(move || {
                autopilot_ctrl::handle_get_placement_policy(&state.consensus, body)
            })
            .await
            .unwrap_or_else(|_| error_json(500, "placement-policy get worker failed"))
        }
        "/v1/ctrl/erasure-status" => {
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
            tokio::task::spawn_blocking(move || {
                autopilot_ctrl::handle_erasure_status(&state.consensus)
            })
            .await
            .unwrap_or_else(|_| error_json(500, "erasure-status worker failed"))
        }
        "/v1/ctrl/events" => {
            if let Err(resp) = require_roles(
                req.peer.as_ref(),
                &[PeerRole::Controller, PeerRole::Console, PeerRole::CliAdmin],
            ) {
                return resp;
            }
            tokio::task::spawn_blocking(move || {
                autopilot_ctrl::handle_list_events(&state.consensus)
            })
            .await
            .unwrap_or_else(|_| error_json(500, "events worker failed"))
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
        "/v1/ctrl/admin/force-recover" | "/v1/ctrl/force-recover" => {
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
        path if path == "/v1/events/stream"
            || path.starts_with("/v1/events/stream?")
            || path.starts_with("/v1/ctrl/events/")
            || path.starts_with("/v1/ctrl/hooks/")
            || path.starts_with("/v1/ctrl/ops/") =>
        {
            crate::ops_api::handle_request(&state.consensus, req).await
        }
        _ => error_json(404, "unknown controller API path"),
    }
}

async fn handle_discover(state: Arc<ApiState>, req: DiscoverRequest) -> ControllerHttpResponse {
    if let Err(err) = req.validate() {
        return error_response(err);
    }
    if let Err(err) = state.consensus.require_readable_quorum() {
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
                    if !state.consensus.has_active_quorum() {
                        break;
                    }
                }
            }
        }
    }
    let (_, leader_id, leader_addr) = match state.consensus.require_readable_quorum() {
        Ok(v) => v,
        Err(err) => return propose_error_response(err),
    };
    let consensus = state.consensus.clone();
    tokio::task::spawn_blocking(move || {
        let meta = consensus.store().raft_meta();
        let agents = match consensus.store().list_agents() {
            Ok(a) => consensus.liveness().merge_agents(a),
            Err(err) => return error_response(err),
        };
        let replica_groups = match consensus.store().list_replica_groups() {
            Ok(g) => g,
            Err(err) => return error_response(err),
        };
        ok_json(&DiscoverReply {
            revision: meta.revision,
            leader_id,
            leader_addr,
            controller_seeds: consensus.config().all_seeds(),
            agents,
            replica_groups,
        })
    })
    .await
    .unwrap_or_else(|_| error_json(500, "discover worker failed"))
}

async fn handle_watch_delta(
    state: Arc<ApiState>,
    req: WatchTopologyDeltaRequest,
) -> ControllerHttpResponse {
    if let Err(err) = req.validate() {
        return error_response(err);
    }
    if let Err(err) = state.consensus.require_readable_quorum() {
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
                    if !state.consensus.has_active_quorum() {
                        break;
                    }
                }
            }
        }
    }
    let (_, leader_id, leader_addr) = match state.consensus.require_readable_quorum() {
        Ok(v) => v,
        Err(err) => return propose_error_response(err),
    };
    let consensus = state.consensus.clone();
    tokio::task::spawn_blocking(move || {
        let agents = match consensus.store().list_agents() {
            Ok(a) => consensus.liveness().merge_agents(a),
            Err(err) => return error_response(err),
        };
        let (revision, epoch, delta, full_snapshot) = consensus.store().watch_topology_delta(
            req.since_revision,
            req.max_delta_entries,
            &agents,
        );
        ok_json(&WatchTopologyDeltaReply {
            revision,
            epoch,
            leader_id,
            leader_addr,
            delta,
            full_snapshot,
        })
    })
    .await
    .unwrap_or_else(|_| error_json(500, "watch-delta worker failed"))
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
    let store = state.consensus.store();
    let existing = store
        .find_agent_by_node_id(&req.status.node_id)
        .ok()
        .flatten();
    let existing_group = req
        .status
        .group_id
        .and_then(|gid| store.find_replica_group(gid).ok().flatten());
    let desired_state = existing.as_ref().map(|a| a.node_state);
    let mut effective_state = match (desired_state, req.status.node_state) {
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
        (Some(NodeState::Active), NodeState::Degraded) => NodeState::Degraded,
        (Some(NodeState::Degraded), NodeState::Active) => NodeState::Active,
        (Some(prev), _) => prev,
        (None, reported) => reported,
    };

    // Enforce Hard Cascading Isolation Brake if agent transitions Active -> Degraded.
    if desired_state == Some(NodeState::Active) && effective_state == NodeState::Degraded {
        let all_agents = state
            .consensus
            .liveness()
            .merge_agents(store.list_agents().unwrap_or_default());
        let all_groups = store.list_replica_groups().unwrap_or_default();
        let decision = autopilot_ctrl::evaluate_gray_failure_brake(
            &state.consensus,
            &all_agents,
            &all_groups,
            &[req.status.replica_id],
            "agent heartbeat degraded signal",
        );
        if decision.allowed.is_empty() {
            effective_state = NodeState::Active;
            for evt in decision.events {
                let _ = state
                    .consensus
                    .propose(ControllerCommand::RecordOutboxEvent {
                        created_at_ms: evt.time_ms,
                        event: evt,
                    });
            }
        }
    }

    let maintenance = if !req.in_flight_maintenance.is_empty() {
        req.in_flight_maintenance.clone()
    } else {
        req.status.in_flight_maintenance.clone()
    };

    // Record volatile liveness/telemetry in Leader RAM (0 Raft WAL fsyncs, 0 revision bumps).
    state.consensus.liveness().record_heartbeat(
        req.status.replica_id,
        &req.status.node_id,
        now_ms,
        maintenance,
        Some(req.status.clone()),
        req.status.node_state == NodeState::Degraded,
    );

    let expected_role = match (&existing_group, req.status.role) {
        (Some(grp), ReplicaRole::Primary)
            if req.status.replica_id != grp.leader_replica
                && (req.status.last_term < grp.term
                    || (req.status.last_term == grp.term && grp.last_promotion_ms > 0)) =>
        {
            ReplicaRole::Follower
        }
        (_, r) => r,
    };

    let group_needs_upsert = match (req.status.group_id, &existing_group) {
        (Some(_), None) => {
            req.status.role != ReplicaRole::Standalone && req.status.role == ReplicaRole::Primary
        }
        (Some(_), Some(grp)) if req.status.role != ReplicaRole::Standalone => {
            !grp.members.contains(&req.status.replica_id)
                || (req.status.last_term > grp.term && req.status.role == ReplicaRole::Primary)
                || (req.status.last_term < grp.term
                    && req.status.role == ReplicaRole::Primary
                    && existing
                        .as_ref()
                        .is_none_or(|e| e.node_state != NodeState::Fenced))
                || (req.status.last_term == grp.term
                    && req.status.role == ReplicaRole::Primary
                    && req.status.replica_id != grp.leader_replica
                    && grp.last_promotion_ms == 0)
        }
        _ => false,
    };

    let durable_changed = existing.as_ref().is_none_or(|ex| {
        ex.replica_id != req.status.replica_id
            || ex.pool_id != req.status.pool_id
            || ex.node_id != req.status.node_id
            || ex.rack != req.status.rack
            || ex.rpc_addr != req.status.rpc_addr
            || ex.metrics_addr != req.status.metrics_addr
            || ex.role != expected_role
            || ex.node_state != effective_state
            || ex.zone != req.zone
            || ex.media_class != req.media_class
            || ex.tier_role != req.tier_role
            || ex.labels != req.labels
            || ex.primary_affinity != req.primary_affinity
    });

    if !durable_changed && !group_needs_upsert {
        let revision = store.raft_meta().revision;
        return ok_json(&HeartbeatReply {
            revision,
            server_time_ms: now_ms,
            desired_state: desired_state.map(|_| effective_state),
        });
    }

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
        zone: req.zone,
        media_class: req.media_class,
        tier_role: req.tier_role,
        labels: req.labels,
        primary_affinity: req.primary_affinity,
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
    let (_, leader_id, leader_addr) = match state.consensus.require_readable_quorum() {
        Ok(v) => v,
        Err(err) => return propose_error_response(err),
    };
    let now_ms = unix_now_ms();
    let store = state.consensus.store();
    let meta = store.raft_meta();
    let ca_pin = match store.get_ca_root() {
        Ok(Some(ca)) => ca.ca_sha256_pin,
        Ok(None) => [0u8; 32],
        Err(err) => return error_response(err),
    };
    let agents = match store.list_agents() {
        Ok(a) => state.consensus.liveness().merge_agents(a),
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
        leader_id,
        leader_addr,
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
