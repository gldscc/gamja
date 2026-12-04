use super::{OPS_ADMIN_ROLES, OPS_READ_ROLES};
use crate::{
    api::{error_response, ok_json, propose_error_response, require_roles, run_blocking},
    consensus::ConsensusEngine,
    svc::autorag::AutoRagService,
};
use contracts::auto_rag::{AutoRagPolicy, CreateAutoRagPolicyReq};
use serde::Deserialize;
use std::sync::Arc;
use transport::{
    ControllerHttpRequest, ControllerHttpResponse,
    http_json::{parse_json_body, parse_optional_json_body},
};

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct AutoRagListRequest {
    #[serde(default)]
    source_bucket: Option<String>,
    #[serde(default)]
    policy_id: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AutoRagDeleteRequest {
    policy_id: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct AutoRagDlqListRequest {
    #[serde(default)]
    policy_id: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct AutoRagDlqReplayRequest {
    #[serde(default)]
    policy_id: Option<String>,
    #[serde(default)]
    entry_id: Option<String>,
    #[serde(default = "default_replay_limit")]
    limit: usize,
}

const fn default_replay_limit() -> usize {
    64
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum UpsertAutoRagPayload {
    Create(CreateAutoRagPolicyReq),
    Policy(AutoRagPolicy),
}

impl UpsertAutoRagPayload {
    fn into_create_req(self) -> CreateAutoRagPolicyReq {
        match self {
            Self::Create(req) => req,
            Self::Policy(p) => CreateAutoRagPolicyReq {
                policy_id: p.policy_id,
                source_bucket: p.source_bucket,
                prefix_filter: p.prefix_filter,
                target_table: p.target_table,
                vector_index_name: p.vector_index_name,
                sparse_index_name: p.sparse_index_name,
                chunk_tokens: p.chunk_tokens,
                chunk_overlap: p.chunk_overlap,
                sparse_bm25: p.sparse_bm25,
                dense_embed: p.dense_embed,
                max_object_bytes: p.max_object_bytes,
                enabled: p.enabled,
            },
        }
    }
}

pub(super) async fn handle_autorag_request(
    consensus: &Arc<ConsensusEngine>,
    route_path: &str,
    req: ControllerHttpRequest,
) -> ControllerHttpResponse {
    match route_path {
        "/v1/ctrl/ops/autorag/list" => {
            let Some(peer) = req.peer.clone() else {
                return error_response(model::Error::Unauthorized);
            };
            if let Err(resp) = require_roles(Some(&peer), OPS_READ_ROLES) {
                return resp;
            }
            let body: AutoRagListRequest = match parse_optional_json_body(&req.body) {
                Ok(v) => v,
                Err(err) => return error_response(err),
            };
            let consensus = Arc::clone(consensus);
            run_blocking("autorag list worker failed", move || {
                let svc = AutoRagService::new(&consensus, peer.node_id, peer.role);
                match svc.list_statuses(body.source_bucket.as_deref(), body.policy_id.as_deref()) {
                    Ok(items) => ok_json(&items),
                    Err(err) => error_response(err),
                }
            })
            .await
        }
        "/v1/ctrl/ops/autorag/upsert" => {
            let Some(peer) = req.peer.clone() else {
                return error_response(model::Error::Unauthorized);
            };
            if let Err(resp) = require_roles(Some(&peer), OPS_ADMIN_ROLES) {
                return resp;
            }
            let payload: UpsertAutoRagPayload = match parse_json_body(&req.body) {
                Ok(v) => v,
                Err(err) => return error_response(err),
            };
            let body = payload.into_create_req();
            if let Err(err) = consensus.require_leader() {
                return propose_error_response(err);
            }
            let consensus = Arc::clone(consensus);
            run_blocking("autorag upsert worker failed", move || {
                let svc = AutoRagService::new(&consensus, peer.node_id, peer.role);
                match svc.upsert_policy(&body) {
                    Ok(status) => ok_json(&status),
                    Err(err) => error_response(err),
                }
            })
            .await
        }
        "/v1/ctrl/ops/autorag/delete" => {
            let Some(peer) = req.peer.clone() else {
                return error_response(model::Error::Unauthorized);
            };
            if let Err(resp) = require_roles(Some(&peer), OPS_ADMIN_ROLES) {
                return resp;
            }
            let body: AutoRagDeleteRequest = match parse_json_body(&req.body) {
                Ok(v) => v,
                Err(err) => return error_response(err),
            };
            if let Err(err) = consensus.require_leader() {
                return propose_error_response(err);
            }
            let consensus = Arc::clone(consensus);
            run_blocking("autorag delete worker failed", move || {
                let svc = AutoRagService::new(&consensus, peer.node_id, peer.role);
                match svc.delete_policy(&body.policy_id) {
                    Ok(()) => ok_json(&serde_json::json!({
                        "deleted": true,
                        "policy_id": body.policy_id,
                    })),
                    Err(err) => error_response(err),
                }
            })
            .await
        }
        "/v1/ctrl/ops/autorag/dlq" => {
            let Some(peer) = req.peer.clone() else {
                return error_response(model::Error::Unauthorized);
            };
            if let Err(resp) = require_roles(Some(&peer), OPS_READ_ROLES) {
                return resp;
            }
            let body: AutoRagDlqListRequest = match parse_optional_json_body(&req.body) {
                Ok(v) => v,
                Err(err) => return error_response(err),
            };
            let consensus = Arc::clone(consensus);
            run_blocking("autorag dlq list worker failed", move || {
                let svc = AutoRagService::new(&consensus, peer.node_id, peer.role);
                match svc.list_dlq(body.policy_id.as_deref()) {
                    Ok(entries) => ok_json(&entries),
                    Err(err) => error_response(err),
                }
            })
            .await
        }
        "/v1/ctrl/ops/autorag/replay" => {
            let Some(peer) = req.peer.clone() else {
                return error_response(model::Error::Unauthorized);
            };
            if let Err(resp) = require_roles(Some(&peer), OPS_ADMIN_ROLES) {
                return resp;
            }
            let body: AutoRagDlqReplayRequest = match parse_optional_json_body(&req.body) {
                Ok(v) => v,
                Err(err) => return error_response(err),
            };
            if let Err(err) = consensus.require_leader() {
                return propose_error_response(err);
            }
            let consensus = Arc::clone(consensus);
            run_blocking("autorag dlq replay worker failed", move || {
                let svc = AutoRagService::new(&consensus, peer.node_id, peer.role);
                match svc.replay_dlq(
                    body.policy_id.as_deref(),
                    body.entry_id.as_deref(),
                    body.limit,
                ) {
                    Ok(report) => ok_json(&report),
                    Err(err) => error_response(err),
                }
            })
            .await
        }
        _ => super::error_json(404, "unknown controller autorag ops API path"),
    }
}
