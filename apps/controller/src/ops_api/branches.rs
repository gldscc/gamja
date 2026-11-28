use super::{OPS_ADMIN_ROLES, OPS_READ_ROLES};
use crate::{
    api::{
        error_response, ok_json, ok_json_arcs, parse_json, parse_optional_json,
        propose_error_response, require_roles, run_blocking,
    },
    branch_ctrl::ControllerBranchService,
    consensus::ConsensusEngine,
};
use contracts::branch::{
    AsOfPoint, BranchId, BranchPort, BranchScope, CreateBranchReq, DeleteBranchReq, DiffBranchReq,
    MergeBranchReq,
};
use serde::Deserialize;
use std::sync::Arc;
use transport::{ControllerHttpRequest, ControllerHttpResponse};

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
        "/v1/ctrl/ops/branches/list" => {
            let Some(peer) = req.peer.clone() else {
                return error_response(model::Error::Unauthorized);
            };
            if let Err(resp) = require_roles(Some(&peer), OPS_READ_ROLES) {
                return resp;
            }
            let body: BranchListRequest = match parse_optional_json(&req.body) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            let consensus = Arc::clone(consensus);
            run_blocking("branch list worker failed", move || {
                let svc = ControllerBranchService::new(&consensus, peer.node_id, peer.role);
                match svc.list_branches_arc(body.scope.as_ref()) {
                    Ok(branches) => ok_json_arcs(&branches),
                    Err(err) => error_response(err),
                }
            })
            .await
        }
        "/v1/ctrl/ops/branches/get" => {
            let Some(peer) = req.peer.clone() else {
                return error_response(model::Error::Unauthorized);
            };
            if let Err(resp) = require_roles(Some(&peer), OPS_READ_ROLES) {
                return resp;
            }
            let body: BranchGetRequest = match parse_json(&req.body) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            let consensus = Arc::clone(consensus);
            run_blocking("branch get worker failed", move || {
                let svc = ControllerBranchService::new(&consensus, peer.node_id, peer.role);
                match svc.get_branch_arc(&body.branch_id) {
                    Ok(branch) => ok_json(&*branch),
                    Err(err) => error_response(err),
                }
            })
            .await
        }
        "/v1/ctrl/ops/branches/create" => {
            let Some(peer) = req.peer.clone() else {
                return error_response(model::Error::Unauthorized);
            };
            if let Err(resp) = require_roles(Some(&peer), OPS_ADMIN_ROLES) {
                return resp;
            }
            let body: CreateBranchReq = match parse_json(&req.body) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            if let Err(err) = consensus.require_leader() {
                return propose_error_response(err);
            }
            let consensus = Arc::clone(consensus);
            run_blocking("branch create worker failed", move || {
                let svc = ControllerBranchService::new(&consensus, peer.node_id, peer.role);
                match svc.create_branch(&body) {
                    Ok(created) => ok_json(&created),
                    Err(err) => error_response(err),
                }
            })
            .await
        }
        "/v1/ctrl/ops/branches/diff" => {
            let Some(peer) = req.peer.clone() else {
                return error_response(model::Error::Unauthorized);
            };
            if let Err(resp) = require_roles(Some(&peer), OPS_READ_ROLES) {
                return resp;
            }
            let body: DiffBranchReq = match parse_json(&req.body) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            let consensus = Arc::clone(consensus);
            run_blocking("branch diff worker failed", move || {
                let svc = ControllerBranchService::new(&consensus, peer.node_id, peer.role);
                match svc.diff_branches(&body) {
                    Ok(entries) => ok_json(&entries),
                    Err(err) => error_response(err),
                }
            })
            .await
        }
        "/v1/ctrl/ops/branches/merge" => {
            let Some(peer) = req.peer.clone() else {
                return error_response(model::Error::Unauthorized);
            };
            if let Err(resp) = require_roles(Some(&peer), OPS_ADMIN_ROLES) {
                return resp;
            }
            let body: MergeBranchReq = match parse_json(&req.body) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            if let Err(err) = consensus.require_leader() {
                return propose_error_response(err);
            }
            let consensus = Arc::clone(consensus);
            run_blocking("branch merge worker failed", move || {
                let svc = ControllerBranchService::new(&consensus, peer.node_id, peer.role);
                match svc.merge_branch(&body) {
                    Ok(report) => ok_json(&report),
                    Err(err) => error_response(err),
                }
            })
            .await
        }
        "/v1/ctrl/ops/branches/delete" => {
            let Some(peer) = req.peer.clone() else {
                return error_response(model::Error::Unauthorized);
            };
            if let Err(resp) = require_roles(Some(&peer), OPS_ADMIN_ROLES) {
                return resp;
            }
            let body: DeleteBranchReq = match parse_json(&req.body) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            if let Err(err) = consensus.require_leader() {
                return propose_error_response(err);
            }
            let consensus = Arc::clone(consensus);
            run_blocking("branch delete worker failed", move || {
                let svc = ControllerBranchService::new(&consensus, peer.node_id, peer.role);
                match svc.delete_branch(&body) {
                    Ok(()) => ok_json(&serde_json::json!({
                        "deleted": true,
                        "branch_id": body.branch_id,
                    })),
                    Err(err) => error_response(err),
                }
            })
            .await
        }
        "/v1/ctrl/ops/branches/resolve-as-of" => {
            let Some(peer) = req.peer.clone() else {
                return error_response(model::Error::Unauthorized);
            };
            if let Err(resp) = require_roles(Some(&peer), OPS_READ_ROLES) {
                return resp;
            }
            let body: ResolveAsOfRequest = match parse_json(&req.body) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            let consensus = Arc::clone(consensus);
            run_blocking("branch resolve-as-of worker failed", move || {
                let svc = ControllerBranchService::new(&consensus, peer.node_id, peer.role);
                match svc.resolve_as_of(body.as_of) {
                    Ok(generation) => ok_json(&serde_json::json!({ "generation": generation })),
                    Err(err) => error_response(err),
                }
            })
            .await
        }
        _ => super::error_json(404, "unknown controller branch ops API path"),
    }
}
