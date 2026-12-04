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

mod discovery;
pub(crate) mod guarded_op;
mod heartbeat;
mod response;

pub(crate) use guarded_op::{GuardedMutation, run_guarded_op};
pub(crate) use response::{
    dispatch_optional_with_roles, dispatch_with_roles, error_json, error_response, ok_json,
    ok_json_arcs, propose_error_response, require_roles, run_blocking,
};

use crate::{
    admin_proxy,
    api_pki::{
        handle_authorize_placement, handle_create_placement, handle_enroll, handle_issue_token,
        handle_list_audit, handle_list_tokens, handle_register_owner, handle_renew,
        handle_revoke_token,
    },
    consensus::ConsensusEngine,
    failover,
    planes::EphemeralControlPlane,
    svc::autopilot,
    tree,
};
use contracts::{
    controller::{
        AdminOpRequest, AggregatedLivenessReport, AuditListRequest, ConsensusHeartbeat,
        DiscoverRequest, DrainNodeRequest, EnrollRequest, ForceRecoverRequest, HeartbeatRequest,
        JoinTokenSpec, PeerRole, PlacementPolicyRecord, RenewRequest, RevokeJoinTokenRequest,
        VoteRequest, WatchTopologyDeltaRequest,
    },
    replication::{QuorumReplica, ReplicatedBatch},
};
use parking_lot::Mutex;
use serde::de::DeserializeOwned;
use std::sync::Arc;
use transport::{
    ControllerHandler, ControllerHttpRequest, ControllerHttpResponse,
    control::{
        Owner, Placement, PlacementPolicyGetRequest, PromotionAuditRequest, TreePositionRequest,
    },
};

const ADMIN_ROLES: &[PeerRole] = &[PeerRole::Controller, PeerRole::Console, PeerRole::CliAdmin];
const READ_AND_AGENT_ROLES: &[PeerRole] = &[
    PeerRole::Agent,
    PeerRole::Controller,
    PeerRole::Console,
    PeerRole::CliAdmin,
    PeerRole::GatewayS3,
    PeerRole::CsiController,
];
const SNAPSHOT_ROLES: &[PeerRole] = &[
    PeerRole::Controller,
    PeerRole::Console,
    PeerRole::CliAdmin,
    PeerRole::Agent,
    PeerRole::CsiController,
];

pub(crate) struct ApiState {
    pub(crate) consensus: Arc<ConsensusEngine>,
    pub(crate) ephemeral: Arc<dyn EphemeralControlPlane>,
    /// Serializes CA serial allocation + leaf signing + quorum commit so concurrent enrollments
    /// never collide on `next_serial`.
    pub(crate) ca_sign_lock: Mutex<()>,
}

/// Build the async [`ControllerHandler`] mounted on `:7443`.
pub fn build_handler(consensus: Arc<ConsensusEngine>) -> Arc<ControllerHandler> {
    let ephemeral = Arc::clone(consensus.ephemeral());
    let state = Arc::new(ApiState {
        consensus,
        ephemeral,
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
        "/v1/ctrl/consensus/vote"
        | "/v1/ctrl/consensus/heartbeat"
        | "/v1/ctrl/consensus/replicate" => handle_consensus_route(state, req).await,

        "/v1/ctrl/enroll"
        | "/v1/ctrl/renew"
        | "/v1/ctrl/tokens/issue"
        | "/v1/ctrl/tokens/list"
        | "/v1/ctrl/tokens/revoke"
        | "/v1/ctrl/audit" => handle_pki_and_audit_route(state, req).await,

        "/v1/ctrl/discover" | "/v1/ctrl/watch-delta" | "/v1/ctrl/cluster/snapshot" => {
            handle_discovery_route(state, req).await
        }

        "/v1/ctrl/tree-position"
        | "/v1/ctrl/liveness-delta"
        | "/v1/ctrl/promotion-audit"
        | "/v1/ctrl/drain"
        | "/v1/ctrl/placement-policy"
        | "/v1/ctrl/placement-policy/get"
        | "/v1/ctrl/erasure-status"
        | "/v1/ctrl/events"
        | "/v1/ctrl/heartbeat"
        | "/v1/ctrl/admin/force-recover"
        | "/v1/ctrl/force-recover" => handle_topology_and_autopilot_route(state, req).await,

        "/v1/ctrl/admin/execute" | "/v1/owners" | "/v1/placements" | "/v1/authorize" => {
            handle_admin_and_placement_route(state, req).await
        }

        path if path.starts_with("/v1/ctrl/tables/") => {
            crate::table_api::handle_request(&state.consensus, req).await
        }
        path if is_ops_route(path) => crate::ops_api::handle_request(&state.consensus, req).await,
        _ => error_json(404, "unknown controller API path"),
    }
}

fn is_ops_route(path: &str) -> bool {
    path == "/v1/events/stream"
        || path.starts_with("/v1/events/stream?")
        || path.starts_with("/v1/ctrl/events/")
        || path.starts_with("/v1/ctrl/hooks/")
        || path.starts_with("/v1/ctrl/ops/")
}

async fn dispatch_roles_only<F>(
    req: ControllerHttpRequest,
    allowed_roles: &[PeerRole],
    worker_label: &'static str,
    handler: F,
) -> ControllerHttpResponse
where
    F: FnOnce() -> ControllerHttpResponse + Send + 'static,
{
    if let Err(resp) = require_roles(req.peer.as_ref(), allowed_roles) {
        return resp;
    }
    run_blocking(worker_label, handler).await
}

fn parse_authenticated_json<Req: DeserializeOwned>(
    req: &ControllerHttpRequest,
) -> std::result::Result<Req, ControllerHttpResponse> {
    if req.peer.is_none() {
        return Err(error_json(401, "mTLS SPIFFE peer certificate required"));
    }
    transport::http_json::parse_json_body(&req.body).map_err(error_response)
}

async fn handle_consensus_route(
    state: Arc<ApiState>,
    req: ControllerHttpRequest,
) -> ControllerHttpResponse {
    match req.path.as_str() {
        "/v1/ctrl/consensus/vote" => {
            dispatch_with_roles(
                req,
                &[PeerRole::Controller],
                "consensus vote worker failed",
                move |_, body: VoteRequest| match state.consensus.handle_vote(body) {
                    Ok(reply) => ok_json(&reply),
                    Err(err) => error_response(err),
                },
            )
            .await
        }
        "/v1/ctrl/consensus/heartbeat" => {
            dispatch_with_roles(
                req,
                &[PeerRole::Controller],
                "consensus heartbeat worker failed",
                move |_, body: ConsensusHeartbeat| match state.consensus.handle_heartbeat(body) {
                    Ok(reply) => ok_json(&reply),
                    Err(err) => error_response(err),
                },
            )
            .await
        }
        "/v1/ctrl/consensus/replicate" => {
            dispatch_with_roles(
                req,
                &[PeerRole::Controller],
                "consensus replicate worker failed",
                move |_, body: ReplicatedBatch| match state.consensus.replicate_batch(&body) {
                    Ok(reply) => ok_json(&reply),
                    Err(err) => error_response(err),
                },
            )
            .await
        }
        _ => error_json(404, "unknown controller API path"),
    }
}

async fn handle_pki_and_audit_route(
    state: Arc<ApiState>,
    req: ControllerHttpRequest,
) -> ControllerHttpResponse {
    match req.path.as_str() {
        "/v1/ctrl/enroll" => {
            let body: EnrollRequest = match transport::http_json::parse_json_body(&req.body) {
                Ok(v) => v,
                Err(err) => return error_response(err),
            };
            run_blocking("enroll worker failed", move || handle_enroll(&state, body)).await
        }
        "/v1/ctrl/renew" => {
            let Some(peer) = req.peer else {
                return error_json(401, "mTLS SPIFFE peer certificate required");
            };
            let body: RenewRequest = match transport::http_json::parse_json_body(&req.body) {
                Ok(v) => v,
                Err(err) => return error_response(err),
            };
            run_blocking("renew worker failed", move || {
                handle_renew(&state, peer, body)
            })
            .await
        }
        "/v1/ctrl/tokens/issue" => {
            dispatch_with_roles(
                req,
                ADMIN_ROLES,
                "token issue worker failed",
                move |peer, body: JoinTokenSpec| handle_issue_token(&state, peer, body),
            )
            .await
        }
        "/v1/ctrl/tokens/list" => {
            dispatch_roles_only(req, ADMIN_ROLES, "token list worker failed", move || {
                handle_list_tokens(&state)
            })
            .await
        }
        "/v1/ctrl/tokens/revoke" => {
            dispatch_with_roles(
                req,
                ADMIN_ROLES,
                "token revoke worker failed",
                move |peer, body: RevokeJoinTokenRequest| handle_revoke_token(&state, peer, body),
            )
            .await
        }
        "/v1/ctrl/audit" => {
            dispatch_optional_with_roles(
                req,
                ADMIN_ROLES,
                "audit list worker failed",
                move |_, body: AuditListRequest| handle_list_audit(&state, body),
            )
            .await
        }
        _ => error_json(404, "unknown controller API path"),
    }
}

async fn handle_discovery_route(
    state: Arc<ApiState>,
    req: ControllerHttpRequest,
) -> ControllerHttpResponse {
    match req.path.as_str() {
        "/v1/ctrl/discover" => match parse_authenticated_json::<DiscoverRequest>(&req) {
            Ok(body) => discovery::handle_discover(state, body).await,
            Err(resp) => resp,
        },
        "/v1/ctrl/watch-delta" => {
            match parse_authenticated_json::<WatchTopologyDeltaRequest>(&req) {
                Ok(body) => discovery::handle_watch_delta(state, body).await,
                Err(resp) => resp,
            }
        }
        "/v1/ctrl/cluster/snapshot" => {
            dispatch_roles_only(req, SNAPSHOT_ROLES, "snapshot worker failed", move || {
                discovery::handle_cluster_snapshot(&state)
            })
            .await
        }
        _ => error_json(404, "unknown controller API path"),
    }
}

async fn handle_topology_and_autopilot_route(
    state: Arc<ApiState>,
    req: ControllerHttpRequest,
) -> ControllerHttpResponse {
    match req.path.as_str() {
        "/v1/ctrl/tree-position" => {
            dispatch_optional_with_roles(
                req,
                READ_AND_AGENT_ROLES,
                "tree-position worker failed",
                move |peer, body: TreePositionRequest| {
                    tree::handle_tree_position(&state.consensus, &peer, body)
                },
            )
            .await
        }
        "/v1/ctrl/liveness-delta" => {
            dispatch_with_roles(
                req,
                &[PeerRole::Agent, PeerRole::Controller],
                "liveness-delta worker failed",
                move |_, body: AggregatedLivenessReport| {
                    tree::handle_liveness_delta(&state.consensus, body)
                },
            )
            .await
        }
        "/v1/ctrl/promotion-audit" => {
            dispatch_with_roles(
                req,
                &[PeerRole::Agent, PeerRole::Controller],
                "promotion-audit worker failed",
                move |_, body: PromotionAuditRequest| {
                    failover::handle_promotion_audit(&state.consensus, body)
                },
            )
            .await
        }
        "/v1/ctrl/drain" => {
            dispatch_with_roles(
                req,
                ADMIN_ROLES,
                "drain worker failed",
                move |peer, body: DrainNodeRequest| {
                    autopilot::handle_drain(&state.consensus, &peer, body)
                },
            )
            .await
        }
        "/v1/ctrl/placement-policy" => {
            dispatch_with_roles(
                req,
                ADMIN_ROLES,
                "placement-policy worker failed",
                move |peer, body: PlacementPolicyRecord| {
                    autopilot::handle_upsert_placement_policy(&state.consensus, &peer, body)
                },
            )
            .await
        }
        "/v1/ctrl/placement-policy/get" => {
            dispatch_optional_with_roles(
                req,
                READ_AND_AGENT_ROLES,
                "placement-policy get worker failed",
                move |_, body: PlacementPolicyGetRequest| {
                    autopilot::handle_get_placement_policy(&state.consensus, body)
                },
            )
            .await
        }
        "/v1/ctrl/erasure-status" => {
            dispatch_roles_only(
                req,
                READ_AND_AGENT_ROLES,
                "erasure-status worker failed",
                move || autopilot::handle_erasure_status(&state.consensus),
            )
            .await
        }
        "/v1/ctrl/events" => {
            dispatch_roles_only(req, ADMIN_ROLES, "events worker failed", move || {
                autopilot::handle_list_events(&state.consensus)
            })
            .await
        }
        "/v1/ctrl/heartbeat" => {
            dispatch_with_roles(
                req,
                &[PeerRole::Agent, PeerRole::Controller],
                "heartbeat worker failed",
                move |peer, body: HeartbeatRequest| {
                    heartbeat::handle_agent_heartbeat(&state, peer, body)
                },
            )
            .await
        }
        "/v1/ctrl/admin/force-recover" | "/v1/ctrl/force-recover" => {
            dispatch_with_roles(
                req,
                ADMIN_ROLES,
                "force-recover worker failed",
                move |peer, body: ForceRecoverRequest| match failover::execute_force_recover(
                    &state.consensus,
                    &peer,
                    body,
                ) {
                    Ok(reply) => ok_json(&reply),
                    Err(err) => propose_error_response(err),
                },
            )
            .await
        }
        _ => error_json(404, "unknown controller API path"),
    }
}

async fn handle_admin_and_placement_route(
    state: Arc<ApiState>,
    req: ControllerHttpRequest,
) -> ControllerHttpResponse {
    match req.path.as_str() {
        "/v1/ctrl/admin/execute" => {
            dispatch_with_roles(
                req,
                ADMIN_ROLES,
                "admin execute worker failed",
                move |peer, body: AdminOpRequest| match admin_proxy::execute_admin_op(
                    &state.consensus,
                    &peer,
                    body,
                ) {
                    Ok(reply) => ok_json(&reply),
                    Err(err) => propose_error_response(err),
                },
            )
            .await
        }
        "/v1/owners" => {
            dispatch_with_roles(
                req,
                ADMIN_ROLES,
                "register owner worker failed",
                move |peer, owner: Owner| handle_register_owner(&state, peer, owner),
            )
            .await
        }
        "/v1/placements" => {
            dispatch_with_roles(
                req,
                ADMIN_ROLES,
                "create placement worker failed",
                move |peer, placement: Placement| handle_create_placement(&state, peer, placement),
            )
            .await
        }
        "/v1/authorize" => {
            dispatch_with_roles(
                req,
                READ_AND_AGENT_ROLES,
                "authorize placement worker failed",
                move |_, placement: Placement| handle_authorize_placement(&state, placement),
            )
            .await
        }
        _ => error_json(404, "unknown controller API path"),
    }
}
