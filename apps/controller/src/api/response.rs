use crate::consensus::ProposeError;
use contracts::controller::{LeaderRedirect, PeerRole};
use model::Error;
use serde::{Serialize, de::DeserializeOwned};
use std::sync::Arc;
use transport::{ControllerHttpRequest, ControllerHttpResponse, pki::PeerPrincipal};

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
    transport::parse_json_body(body).map_err(|_| error_json(400, "invalid controller request JSON"))
}

pub(crate) fn parse_optional_json<T: DeserializeOwned + Default>(
    body: &[u8],
) -> std::result::Result<T, ControllerHttpResponse> {
    transport::parse_optional_json_body(body)
        .map_err(|_| error_json(400, "invalid controller request JSON"))
}

pub(crate) async fn run_blocking(
    worker_label: &'static str,
    task: impl FnOnce() -> ControllerHttpResponse + Send + 'static,
) -> ControllerHttpResponse {
    tokio::task::spawn_blocking(task)
        .await
        .unwrap_or_else(|_| error_json(500, worker_label))
}

pub(crate) async fn dispatch_with_roles<Req, F>(
    req: ControllerHttpRequest,
    allowed_roles: &[PeerRole],
    worker_label: &'static str,
    handler: F,
) -> ControllerHttpResponse
where
    Req: DeserializeOwned + Send + 'static,
    F: FnOnce(PeerPrincipal, Req) -> ControllerHttpResponse + Send + 'static,
{
    let peer = match require_roles(req.peer.as_ref(), allowed_roles) {
        Ok(p) => p.clone(),
        Err(resp) => return resp,
    };
    let body: Req = match parse_json(&req.body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    run_blocking(worker_label, move || handler(peer, body)).await
}

pub(crate) async fn dispatch_optional_with_roles<Req, F>(
    req: ControllerHttpRequest,
    allowed_roles: &[PeerRole],
    worker_label: &'static str,
    handler: F,
) -> ControllerHttpResponse
where
    Req: DeserializeOwned + Default + Send + 'static,
    F: FnOnce(PeerPrincipal, Req) -> ControllerHttpResponse + Send + 'static,
{
    let peer = match require_roles(req.peer.as_ref(), allowed_roles) {
        Ok(p) => p.clone(),
        Err(resp) => return resp,
    };
    let body: Req = match parse_optional_json(&req.body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    run_blocking(worker_label, move || handler(peer, body)).await
}

pub(crate) fn ok_json<T: Serialize>(value: &T) -> ControllerHttpResponse {
    match transport::encode_json_bytes(value) {
        Ok(bytes) => ControllerHttpResponse::json(200, bytes),
        Err(err) => error_json(500, &format!("failed to serialize reply: {err}")),
    }
}

pub(crate) fn ok_json_arcs<T: Serialize>(items: &[Arc<T>]) -> ControllerHttpResponse {
    struct ArcSlice<'a, T>(&'a [Arc<T>]);
    impl<T: Serialize> Serialize for ArcSlice<'_, T> {
        fn serialize<S: serde::Serializer>(
            &self,
            serializer: S,
        ) -> std::result::Result<S::Ok, S::Error> {
            serializer.collect_seq(self.0.iter().map(Arc::as_ref))
        }
    }
    ok_json(&ArcSlice(items))
}

pub(crate) fn error_json(status: u16, msg: &str) -> ControllerHttpResponse {
    let bytes =
        transport::encode_json_bytes(&serde_json::json!({ "error": msg })).unwrap_or_default();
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
            let bytes = transport::encode_json_bytes(&redirect).unwrap_or_default();
            ControllerHttpResponse::json(status, bytes).with_leader_hint(hint)
        }
        ProposeError::NoQuorum(message) => {
            let redirect = LeaderRedirect {
                leader_id: None,
                leader_addr: None,
                term: contracts::replication::AuthorityTerm::ZERO,
                message,
            };
            let bytes = transport::encode_json_bytes(&redirect).unwrap_or_default();
            ControllerHttpResponse::json(503, bytes)
        }
        ProposeError::Other(e) => error_response(e),
    }
}
