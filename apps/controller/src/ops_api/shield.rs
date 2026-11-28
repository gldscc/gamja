use super::{OPS_ADMIN_ROLES, OPS_READ_ROLES};
use crate::{
    api::{
        error_json, error_response, ok_json, parse_json, propose_error_response, require_roles,
        run_blocking,
    },
    consensus::ConsensusEngine,
    shield_ctrl::ControllerShieldService,
};
use contracts::security_shield::ShieldPolicy;
use model::Error;
use std::sync::Arc;
use transport::{
    ControllerHttpRequest, ControllerHttpResponse, DeleteWormRequest, QuarantineRequest,
    RestoreWormRequest, SealWormRequest, UnquarantineRequest,
};

pub(super) async fn handle_shield_request(
    consensus: &Arc<ConsensusEngine>,
    route_path: &str,
    req: ControllerHttpRequest,
) -> ControllerHttpResponse {
    match route_path {
        "/v1/ctrl/ops/shield/status" => {
            let Some(peer) = req.peer.clone() else {
                return error_response(Error::Unauthorized);
            };
            if let Err(resp) = require_roles(Some(&peer), OPS_READ_ROLES) {
                return resp;
            }
            let consensus = Arc::clone(consensus);
            run_blocking("shield status worker failed", move || {
                let svc = ControllerShieldService::new(&consensus, peer.node_id, peer.role);
                match svc.status() {
                    Ok(status) => ok_json(&status),
                    Err(err) => error_response(err),
                }
            })
            .await
        }
        "/v1/ctrl/ops/shield/policy" => {
            let Some(peer) = req.peer.clone() else {
                return error_response(Error::Unauthorized);
            };
            if let Err(resp) = require_roles(Some(&peer), OPS_ADMIN_ROLES) {
                return resp;
            }
            let body: ShieldPolicy = match parse_json(&req.body) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            if let Err(err) = consensus.require_leader() {
                return propose_error_response(err);
            }
            let consensus = Arc::clone(consensus);
            run_blocking("shield policy worker failed", move || {
                let svc = ControllerShieldService::new(&consensus, peer.node_id, peer.role);
                match svc.update_policy(&body) {
                    Ok(saved) => ok_json(&saved),
                    Err(err) => error_response(err),
                }
            })
            .await
        }
        "/v1/ctrl/ops/shield/worm/seal" => {
            let Some(peer) = req.peer.clone() else {
                return error_response(Error::Unauthorized);
            };
            if let Err(resp) = require_roles(Some(&peer), OPS_ADMIN_ROLES) {
                return resp;
            }
            let body: SealWormRequest = match parse_json(&req.body) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            if let Err(err) = consensus.require_leader() {
                return propose_error_response(err);
            }
            let consensus = Arc::clone(consensus);
            run_blocking("shield worm seal worker failed", move || {
                let svc = ControllerShieldService::new(&consensus, peer.node_id, peer.role);
                match svc.seal_worm_snapshot(&body) {
                    Ok(lock) => ok_json(&lock),
                    Err(err) => error_response(err),
                }
            })
            .await
        }
        "/v1/ctrl/ops/shield/worm/restore" => {
            let Some(peer) = req.peer.clone() else {
                return error_response(Error::Unauthorized);
            };
            if let Err(resp) = require_roles(Some(&peer), OPS_ADMIN_ROLES) {
                return resp;
            }
            let body: RestoreWormRequest = match parse_json(&req.body) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            if let Err(err) = consensus.require_leader() {
                return propose_error_response(err);
            }
            let consensus = Arc::clone(consensus);
            run_blocking("shield worm restore worker failed", move || {
                let svc = ControllerShieldService::new(&consensus, peer.node_id, peer.role);
                match svc.restore_worm_snapshot(&body) {
                    Ok(reply) => ok_json(&reply),
                    Err(err) => error_response(err),
                }
            })
            .await
        }
        "/v1/ctrl/ops/shield/worm/delete" => {
            let Some(peer) = req.peer.clone() else {
                return error_response(Error::Unauthorized);
            };
            if let Err(resp) = require_roles(Some(&peer), OPS_ADMIN_ROLES) {
                return resp;
            }
            let body: DeleteWormRequest = match parse_json(&req.body) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            if let Err(err) = body.validate() {
                return error_response(err);
            }
            if let Err(err) = consensus.require_leader() {
                return propose_error_response(err);
            }
            let consensus = Arc::clone(consensus);
            run_blocking("shield worm delete worker failed", move || {
                let svc = ControllerShieldService::new(&consensus, peer.node_id, peer.role);
                match svc.delete_worm_lock(&body.lock_id) {
                    Ok(lock) => ok_json(&lock),
                    Err(Error::Unauthorized) => {
                        error_json(403, "WORM lock is immutable before retain_until_ms")
                    }
                    Err(err) => error_response(err),
                }
            })
            .await
        }
        "/v1/ctrl/ops/shield/quarantine" => {
            let Some(peer) = req.peer.clone() else {
                return error_response(Error::Unauthorized);
            };
            if let Err(resp) = require_roles(Some(&peer), OPS_ADMIN_ROLES) {
                return resp;
            }
            let body: QuarantineRequest = match parse_json(&req.body) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            if let Err(err) = consensus.require_leader() {
                return propose_error_response(err);
            }
            let consensus = Arc::clone(consensus);
            run_blocking("shield quarantine worker failed", move || {
                let svc = ControllerShieldService::new(&consensus, peer.node_id, peer.role);
                match svc.quarantine_principal(&body) {
                    Ok(record) => ok_json(&record),
                    Err(err) => error_response(err),
                }
            })
            .await
        }
        "/v1/ctrl/ops/shield/unquarantine" => {
            let Some(peer) = req.peer.clone() else {
                return error_response(Error::Unauthorized);
            };
            if let Err(resp) = require_roles(Some(&peer), OPS_ADMIN_ROLES) {
                return resp;
            }
            let body: UnquarantineRequest = match parse_json(&req.body) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            if let Err(err) = body.validate() {
                return error_response(err);
            }
            if let Err(err) = consensus.require_leader() {
                return propose_error_response(err);
            }
            let consensus = Arc::clone(consensus);
            run_blocking("shield unquarantine worker failed", move || {
                let svc = ControllerShieldService::new(&consensus, peer.node_id, peer.role);
                match svc.unquarantine_principal(&body.principal_id) {
                    Ok(reply) => ok_json(&reply),
                    Err(err) => error_response(err),
                }
            })
            .await
        }
        _ => error_json(404, "unknown controller shield ops API path"),
    }
}
