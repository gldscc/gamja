use super::{OPS_ADMIN_ROLES, OPS_READ_ROLES};
use crate::{
    api::{error_response, ok_json, propose_error_response, require_roles, run_blocking},
    consensus::ConsensusEngine,
    svc::autorag::AutoRagService,
};
use contracts::{auto_rag::CreateAutoRagPolicyReq, controller::PeerRole};
use pki::PeerPrincipal;
use serde::{Deserialize, Serialize};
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

pub(super) async fn handle_autorag_request(
    consensus: &Arc<ConsensusEngine>,
    route_path: &str,
    req: ControllerHttpRequest,
) -> ControllerHttpResponse {
    match route_path {
        "/v1/ctrl/ops/autorag/list" => handle_list(consensus, req).await,
        "/v1/ctrl/ops/autorag/upsert" => handle_upsert(consensus, req).await,
        "/v1/ctrl/ops/autorag/delete" => handle_delete(consensus, req).await,
        "/v1/ctrl/ops/autorag/dlq" => handle_dlq_list(consensus, req).await,
        "/v1/ctrl/ops/autorag/replay" => handle_dlq_replay(consensus, req).await,
        _ => super::error_json(404, "unknown controller autorag ops API path"),
    }
}

async fn handle_list(
    consensus: &Arc<ConsensusEngine>,
    req: ControllerHttpRequest,
) -> ControllerHttpResponse {
    dispatch_read(
        consensus,
        req,
        parse_optional_json_body::<AutoRagListRequest>,
        "autorag list worker failed",
        |svc, body| {
            map_json_result(
                svc.list_statuses(body.source_bucket.as_deref(), body.policy_id.as_deref()),
            )
        },
    )
    .await
}

async fn handle_upsert(
    consensus: &Arc<ConsensusEngine>,
    req: ControllerHttpRequest,
) -> ControllerHttpResponse {
    dispatch_admin_write(
        consensus,
        req,
        parse_json_body::<CreateAutoRagPolicyReq>,
        "autorag upsert worker failed",
        |svc, body| map_json_result(svc.upsert_policy(&body)),
    )
    .await
}

async fn handle_delete(
    consensus: &Arc<ConsensusEngine>,
    req: ControllerHttpRequest,
) -> ControllerHttpResponse {
    dispatch_admin_write(
        consensus,
        req,
        parse_json_body::<AutoRagDeleteRequest>,
        "autorag delete worker failed",
        |svc, body| match svc.delete_policy(&body.policy_id) {
            Ok(()) => ok_json(&serde_json::json!({
                "deleted": true,
                "policy_id": body.policy_id,
            })),
            Err(err) => error_response(err),
        },
    )
    .await
}

async fn handle_dlq_list(
    consensus: &Arc<ConsensusEngine>,
    req: ControllerHttpRequest,
) -> ControllerHttpResponse {
    dispatch_read(
        consensus,
        req,
        parse_optional_json_body::<AutoRagDlqListRequest>,
        "autorag dlq list worker failed",
        |svc, body| map_json_result(svc.list_dlq(body.policy_id.as_deref())),
    )
    .await
}

async fn handle_dlq_replay(
    consensus: &Arc<ConsensusEngine>,
    req: ControllerHttpRequest,
) -> ControllerHttpResponse {
    dispatch_admin_write(
        consensus,
        req,
        parse_optional_json_body::<AutoRagDlqReplayRequest>,
        "autorag dlq replay worker failed",
        |svc, body| {
            map_json_result(svc.replay_dlq(
                body.policy_id.as_deref(),
                body.entry_id.as_deref(),
                body.limit,
            ))
        },
    )
    .await
}

fn authorize_peer(
    req: &ControllerHttpRequest,
    roles: &[PeerRole],
) -> Result<PeerPrincipal, ControllerHttpResponse> {
    let Some(peer) = req.peer.clone() else {
        return Err(error_response(model::Error::Unauthorized));
    };
    require_roles(Some(&peer), roles)?;
    Ok(peer)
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
    F: FnOnce(&AutoRagService<'_>, Req) -> ControllerHttpResponse + Send + 'static,
{
    let peer = match authorize_peer(&req, OPS_READ_ROLES) {
        Ok(peer) => peer,
        Err(resp) => return resp,
    };
    let body = match parse(&req.body) {
        Ok(v) => v,
        Err(err) => return error_response(err),
    };
    run_autorag_service(consensus, peer, worker_label, move |svc| op(svc, body)).await
}

async fn dispatch_admin_write<Req, P, F>(
    consensus: &Arc<ConsensusEngine>,
    req: ControllerHttpRequest,
    parse: P,
    worker_label: &'static str,
    op: F,
) -> ControllerHttpResponse
where
    Req: Send + 'static,
    P: FnOnce(&[u8]) -> model::Result<Req>,
    F: FnOnce(&AutoRagService<'_>, Req) -> ControllerHttpResponse + Send + 'static,
{
    let peer = match authorize_peer(&req, OPS_ADMIN_ROLES) {
        Ok(peer) => peer,
        Err(resp) => return resp,
    };
    let body = match parse(&req.body) {
        Ok(v) => v,
        Err(err) => return error_response(err),
    };
    if let Err(err) = consensus.require_leader() {
        return propose_error_response(err);
    }
    run_autorag_service(consensus, peer, worker_label, move |svc| op(svc, body)).await
}

async fn run_autorag_service<F>(
    consensus: &Arc<ConsensusEngine>,
    peer: PeerPrincipal,
    worker_label: &'static str,
    op: F,
) -> ControllerHttpResponse
where
    F: FnOnce(&AutoRagService<'_>) -> ControllerHttpResponse + Send + 'static,
{
    let consensus = Arc::clone(consensus);
    run_blocking(worker_label, move || {
        let svc = AutoRagService::new(&consensus, peer.node_id, peer.role);
        op(&svc)
    })
    .await
}

fn map_json_result<T: Serialize>(result: model::Result<T>) -> ControllerHttpResponse {
    match result {
        Ok(value) => ok_json(&value),
        Err(err) => error_response(err),
    }
}
