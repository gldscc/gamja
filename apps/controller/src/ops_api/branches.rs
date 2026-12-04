use super::{OPS_ADMIN_ROLES, OPS_READ_ROLES};
use crate::{
    api::{
        error_response, ok_json, ok_json_arcs, propose_error_response, require_roles, run_blocking,
    },
    consensus::ConsensusEngine,
    svc::branch::BranchService,
};
use contracts::{
    branch::{
        AsOfPoint, BranchId, BranchPort, BranchScope, CreateBranchReq, DeleteBranchReq,
        DiffBranchReq, MergeBranchReq,
    },
    controller::PeerRole,
};
use pki::PeerPrincipal;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::sync::Arc;
use transport::{
    ControllerHttpRequest, ControllerHttpResponse,
    http_json::{parse_json_body, parse_optional_json_body},
};

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct BranchListRequest {
    #[serde(default)]
    scope: Option<BranchScope>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BranchGetRequest {
    branch_id: BranchId,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ResolveAsOfRequest {
    as_of: AsOfPoint,
}

pub(super) async fn handle_branch_request(
    consensus: &Arc<ConsensusEngine>,
    route_path: &str,
    req: ControllerHttpRequest,
) -> ControllerHttpResponse {
    match route_path {
        "/v1/ctrl/ops/branches/list" => handle_list_branches(consensus, req).await,
        "/v1/ctrl/ops/branches/get" => handle_get_branch(consensus, req).await,
        "/v1/ctrl/ops/branches/create" => handle_create_branch(consensus, req).await,
        "/v1/ctrl/ops/branches/diff" => handle_diff_branches(consensus, req).await,
        "/v1/ctrl/ops/branches/merge" => handle_merge_branch(consensus, req).await,
        "/v1/ctrl/ops/branches/delete" => handle_delete_branch(consensus, req).await,
        "/v1/ctrl/ops/branches/resolve-as-of" => handle_resolve_as_of(consensus, req).await,
        _ => super::error_json(404, "unknown controller branch ops API path"),
    }
}

async fn handle_list_branches(
    consensus: &Arc<ConsensusEngine>,
    req: ControllerHttpRequest,
) -> ControllerHttpResponse {
    dispatch_read(
        consensus,
        req,
        parse_optional_json_body::<BranchListRequest>,
        "branch list worker failed",
        |svc, body| match svc.list_branches_arc(body.scope.as_ref()) {
            Ok(branches) => ok_json_arcs(&branches),
            Err(err) => error_response(err),
        },
    )
    .await
}

async fn handle_get_branch(
    consensus: &Arc<ConsensusEngine>,
    req: ControllerHttpRequest,
) -> ControllerHttpResponse {
    dispatch_read(
        consensus,
        req,
        parse_json_body::<BranchGetRequest>,
        "branch get worker failed",
        |svc, body| match svc.get_branch_arc(&body.branch_id) {
            Ok(branch) => ok_json(&*branch),
            Err(err) => error_response(err),
        },
    )
    .await
}

async fn handle_create_branch(
    consensus: &Arc<ConsensusEngine>,
    req: ControllerHttpRequest,
) -> ControllerHttpResponse {
    dispatch_admin_write(
        consensus,
        req,
        "branch create worker failed",
        |svc, body: CreateBranchReq| map_branch_result(svc.create_branch(&body)),
    )
    .await
}

async fn handle_diff_branches(
    consensus: &Arc<ConsensusEngine>,
    req: ControllerHttpRequest,
) -> ControllerHttpResponse {
    dispatch_read(
        consensus,
        req,
        parse_json_body::<DiffBranchReq>,
        "branch diff worker failed",
        |svc, body| map_branch_result(svc.diff_branches(&body)),
    )
    .await
}

async fn handle_merge_branch(
    consensus: &Arc<ConsensusEngine>,
    req: ControllerHttpRequest,
) -> ControllerHttpResponse {
    dispatch_admin_write(
        consensus,
        req,
        "branch merge worker failed",
        |svc, body: MergeBranchReq| map_branch_result(svc.merge_branch(&body)),
    )
    .await
}

async fn handle_delete_branch(
    consensus: &Arc<ConsensusEngine>,
    req: ControllerHttpRequest,
) -> ControllerHttpResponse {
    dispatch_admin_write(
        consensus,
        req,
        "branch delete worker failed",
        |svc, body: DeleteBranchReq| match svc.delete_branch(&body) {
            Ok(()) => ok_json(&serde_json::json!({
                "deleted": true,
                "branch_id": body.branch_id,
            })),
            Err(err) => error_response(err),
        },
    )
    .await
}

async fn handle_resolve_as_of(
    consensus: &Arc<ConsensusEngine>,
    req: ControllerHttpRequest,
) -> ControllerHttpResponse {
    dispatch_read(
        consensus,
        req,
        parse_json_body::<ResolveAsOfRequest>,
        "branch resolve-as-of worker failed",
        |svc, body| match svc.resolve_as_of(body.as_of) {
            Ok(generation) => ok_json(&serde_json::json!({ "generation": generation })),
            Err(err) => error_response(err),
        },
    )
    .await
}

fn authenticate_peer(
    req: &ControllerHttpRequest,
    allowed_roles: &[PeerRole],
) -> Result<PeerPrincipal, ControllerHttpResponse> {
    let Some(peer) = req.peer.as_ref() else {
        return Err(error_response(model::Error::Unauthorized));
    };
    require_roles(Some(peer), allowed_roles)?;
    Ok(peer.clone())
}

async fn dispatch_read<Req, P, F>(
    consensus: &Arc<ConsensusEngine>,
    req: ControllerHttpRequest,
    parse: P,
    worker_label: &'static str,
    op: F,
) -> ControllerHttpResponse
where
    Req: Send + 'static,
    P: FnOnce(&[u8]) -> model::Result<Req>,
    F: FnOnce(&BranchService<'_>, Req) -> ControllerHttpResponse + Send + 'static,
{
    let peer = match authenticate_peer(&req, OPS_READ_ROLES) {
        Ok(peer) => peer,
        Err(resp) => return resp,
    };
    let body = match parse(&req.body) {
        Ok(v) => v,
        Err(err) => return error_response(err),
    };
    run_branch_service(consensus, peer, worker_label, move |svc| op(svc, body)).await
}

async fn dispatch_admin_write<Req, F>(
    consensus: &Arc<ConsensusEngine>,
    req: ControllerHttpRequest,
    worker_label: &'static str,
    op: F,
) -> ControllerHttpResponse
where
    Req: DeserializeOwned + Send + 'static,
    F: FnOnce(&BranchService<'_>, Req) -> ControllerHttpResponse + Send + 'static,
{
    let peer = match authenticate_peer(&req, OPS_ADMIN_ROLES) {
        Ok(peer) => peer,
        Err(resp) => return resp,
    };
    let body: Req = match parse_json_body(&req.body) {
        Ok(v) => v,
        Err(err) => return error_response(err),
    };
    if let Err(err) = consensus.require_leader() {
        return propose_error_response(err);
    }
    run_branch_service(consensus, peer, worker_label, move |svc| op(svc, body)).await
}

async fn run_branch_service<F>(
    consensus: &Arc<ConsensusEngine>,
    peer: PeerPrincipal,
    worker_label: &'static str,
    op: F,
) -> ControllerHttpResponse
where
    F: FnOnce(&BranchService<'_>) -> ControllerHttpResponse + Send + 'static,
{
    let consensus = Arc::clone(consensus);
    run_blocking(worker_label, move || {
        let svc = BranchService::new(&consensus, peer.node_id, peer.role);
        op(&svc)
    })
    .await
}

fn map_branch_result<T: Serialize>(result: model::Result<T>) -> ControllerHttpResponse {
    match result {
        Ok(value) => ok_json(&value),
        Err(err) => error_response(err),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req_with_peer(peer: Option<PeerPrincipal>) -> ControllerHttpRequest {
        ControllerHttpRequest {
            path: "/v1/ctrl/ops/branches/list".into(),
            body: Vec::new(),
            fingerprint: peer.as_ref().map(|p| p.fingerprint),
            peer,
        }
    }

    fn peer(role: PeerRole) -> PeerPrincipal {
        PeerPrincipal {
            role,
            node_id: "node-1".into(),
            fingerprint: [2; 16],
        }
    }

    #[test]
    fn authenticate_peer_and_request_dtos_enforce_guards() {
        assert_eq!(
            authenticate_peer(&req_with_peer(None), OPS_READ_ROLES)
                .unwrap_err()
                .status,
            401
        );
        assert_eq!(
            authenticate_peer(&req_with_peer(Some(peer(PeerRole::Agent))), OPS_ADMIN_ROLES)
                .unwrap_err()
                .status,
            403
        );
        assert_eq!(
            authenticate_peer(&req_with_peer(Some(peer(PeerRole::Agent))), OPS_READ_ROLES)
                .unwrap()
                .role,
            PeerRole::Agent
        );

        let empty_list: BranchListRequest = parse_optional_json_body(b"").unwrap();
        assert!(empty_list.scope.is_none());
        assert_eq!(
            error_response(
                parse_json_body::<BranchGetRequest>(br#"{"branch_id":"exp/a","extra":1}"#)
                    .unwrap_err()
            )
            .status,
            400
        );
    }
}
