use super::{OPS_ADMIN_ROLES, OPS_READ_ROLES};
use crate::{
    api::{
        error_response, ok_json, ok_json_arcs, propose_error_response, require_roles, run_blocking,
    },
    consensus::ConsensusEngine,
    svc::projection::ProjectionService,
};
use contracts::unified_view::{CreateProjectionReq, DeleteProjectionReq, ProjectionId};
use serde::Deserialize;
use std::sync::Arc;
use transport::{
    ControllerHttpRequest, ControllerHttpResponse,
    http_json::{parse_json_body, parse_optional_json_body},
};

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProjectionListRequest {
    #[serde(default)]
    source_kind: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProjectionGetRequest {
    projection_id: ProjectionId,
}

pub(super) async fn handle_projection_request(
    consensus: &Arc<ConsensusEngine>,
    route_path: &str,
    req: ControllerHttpRequest,
) -> ControllerHttpResponse {
    match route_path {
        "/v1/ctrl/ops/projections/list" => {
            let Some(peer) = req.peer.clone() else {
                return error_response(model::Error::Unauthorized);
            };
            if let Err(resp) = require_roles(Some(&peer), OPS_READ_ROLES) {
                return resp;
            }
            let body: ProjectionListRequest = match parse_optional_json_body(&req.body) {
                Ok(v) => v,
                Err(err) => return error_response(err),
            };
            let consensus = Arc::clone(consensus);
            run_blocking("projection list worker failed", move || {
                let svc = ProjectionService::new(&consensus, peer.node_id, peer.role);
                match svc.list_projections_arc() {
                    Ok(mut projections) => {
                        if let Some(kind) = body.source_kind.as_deref() {
                            projections.retain(|p| p.source.kind_str() == kind);
                        }
                        ok_json_arcs(&projections)
                    }
                    Err(err) => error_response(err),
                }
            })
            .await
        }
        "/v1/ctrl/ops/projections/get" => {
            let Some(peer) = req.peer.clone() else {
                return error_response(model::Error::Unauthorized);
            };
            if let Err(resp) = require_roles(Some(&peer), OPS_READ_ROLES) {
                return resp;
            }
            let body: ProjectionGetRequest = match parse_json_body(&req.body) {
                Ok(v) => v,
                Err(err) => return error_response(err),
            };
            let consensus = Arc::clone(consensus);
            run_blocking("projection get worker failed", move || {
                let svc = ProjectionService::new(&consensus, peer.node_id, peer.role);
                match svc.get_projection_arc(&body.projection_id) {
                    Ok(projection) => ok_json(&*projection),
                    Err(err) => error_response(err),
                }
            })
            .await
        }
        "/v1/ctrl/ops/projections/create" => {
            let Some(peer) = req.peer.clone() else {
                return error_response(model::Error::Unauthorized);
            };
            if let Err(resp) = require_roles(Some(&peer), OPS_ADMIN_ROLES) {
                return resp;
            }
            let body: CreateProjectionReq = match parse_json_body(&req.body) {
                Ok(v) => v,
                Err(err) => return error_response(err),
            };
            if let Err(err) = consensus.require_leader() {
                return propose_error_response(err);
            }
            let consensus = Arc::clone(consensus);
            run_blocking("projection create worker failed", move || {
                let svc = ProjectionService::new(&consensus, peer.node_id, peer.role);
                match svc.create_projection(&body) {
                    Ok(created) => ok_json(&created),
                    Err(err) => error_response(err),
                }
            })
            .await
        }
        "/v1/ctrl/ops/projections/delete" => {
            let Some(peer) = req.peer.clone() else {
                return error_response(model::Error::Unauthorized);
            };
            if let Err(resp) = require_roles(Some(&peer), OPS_ADMIN_ROLES) {
                return resp;
            }
            let body: DeleteProjectionReq = match parse_json_body(&req.body) {
                Ok(v) => v,
                Err(err) => return error_response(err),
            };
            if let Err(err) = consensus.require_leader() {
                return propose_error_response(err);
            }
            let consensus = Arc::clone(consensus);
            run_blocking("projection delete worker failed", move || {
                let svc = ProjectionService::new(&consensus, peer.node_id, peer.role);
                match svc.delete_projection(&body) {
                    Ok(()) => ok_json(&serde_json::json!({
                        "deleted": true,
                        "projection_id": body.projection_id,
                    })),
                    Err(err) => error_response(err),
                }
            })
            .await
        }
        _ => super::error_json(404, "unknown controller projection ops API path"),
    }
}
