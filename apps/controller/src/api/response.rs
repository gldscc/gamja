use crate::consensus::ProposeError;
use contracts::controller::{LeaderRedirect, PeerRole};
use model::Error;
use pki::PeerPrincipal;
use serde::{Serialize, de::DeserializeOwned};
use std::sync::Arc;
use transport::{ControllerHttpRequest, ControllerHttpResponse, http_json};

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
    http_json::parse_json_body(body).map_err(|_| error_json(400, "invalid controller request JSON"))
}

pub(crate) fn parse_optional_json<T: DeserializeOwned + Default>(
    body: &[u8],
) -> std::result::Result<T, ControllerHttpResponse> {
    http_json::parse_optional_json_body(body)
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

fn json_status_response<T: Serialize>(status: u16, value: &T) -> ControllerHttpResponse {
    let bytes = http_json::encode_json_bytes(value).unwrap_or_default();
    ControllerHttpResponse::json(status, bytes)
}

pub(crate) fn ok_json<T: Serialize>(value: &T) -> ControllerHttpResponse {
    match http_json::encode_json_bytes(value) {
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
    ControllerHttpResponse::json(status, http_json::encode_json_error_bytes(msg))
}

pub(crate) fn error_response(error: Error) -> ControllerHttpResponse {
    error_json(http_json::rpc_error_status(&error), &error.to_string())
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
            json_status_response(status, &redirect).with_leader_hint(hint)
        }
        ProposeError::NoQuorum(message) => {
            let redirect = LeaderRedirect {
                leader_id: None,
                leader_addr: None,
                term: contracts::replication::AuthorityTerm::ZERO,
                message,
            };
            json_status_response(503, &redirect)
        }
        ProposeError::Other(e) => error_response(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    #[derive(Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
    struct Sample {
        value: u32,
    }

    #[test]
    fn json_helpers_delegate_to_http_json_and_map_errors() {
        let parsed: Sample = parse_json(br#"{"value":7}"#).unwrap();
        assert_eq!(parsed, Sample { value: 7 });
        assert_eq!(parse_json::<Sample>(b"{bad").unwrap_err().status, 400);

        let opt_empty: Sample = parse_optional_json(b"").unwrap();
        assert_eq!(opt_empty, Sample::default());
        let opt_val: Sample = parse_optional_json(br#"{"value":9}"#).unwrap();
        assert_eq!(opt_val, Sample { value: 9 });

        let ok = ok_json(&Sample { value: 11 });
        assert_eq!(ok.status, 200);
        assert_eq!(
            http_json::parse_json_body::<Sample>(&ok.body).unwrap(),
            Sample { value: 11 }
        );

        let err = error_response(Error::Conflict("dup".into()));
        assert_eq!(err.status, 409);
        let err_val: serde_json::Value = http_json::parse_json_body(&err.body).unwrap();
        assert!(err_val["error"].as_str().unwrap().contains("dup"));

        let bad = error_response(Error::invalid_input("invalid request", "line 2: bad field"));
        assert_eq!(bad.status, 400);
        let bad_val: serde_json::Value = http_json::parse_json_body(&bad.body).unwrap();
        assert!(
            bad_val["error"]
                .as_str()
                .unwrap()
                .contains("line 2: bad field")
        );
    }
}
