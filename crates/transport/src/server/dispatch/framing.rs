use super::super::{
    ControllerHandler, ControllerHttpRequest, PeerConnection, ResponseBody, ServerState,
    limits::{self, InboundBody},
};
use crate::{
    http_server::{hardened_http1_builder, wait_for_shutdown_signal},
    wire,
};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{HeaderMap, Method, Request, Response, body::Incoming, service::service_fn};
use hyper_util::rt::TokioIo;
use model::Error;
use parking_lot::Mutex;
use std::{convert::Infallible, sync::Arc};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::watch,
};

/// Maximum JSON request body accepted by `/v1/ctrl/*` controller API routes (256 KiB).
const MAX_CONTROLLER_JSON_BODY: usize = 256 * 1024;

pub(crate) struct RpcRequest {
    pub(crate) path: String,
    pub(crate) headers: HeaderMap,
    pub(crate) peer: Option<Arc<PeerConnection>>,
    pub(crate) body: InboundBody,
}

impl RpcRequest {
    pub(crate) fn path(&self) -> &str {
        &self.path
    }

    pub(crate) fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    pub(crate) fn peer(&self) -> Option<&PeerConnection> {
        self.peer.as_deref()
    }

    pub(crate) fn body(&self) -> &InboundBody {
        &self.body
    }

    pub(crate) fn into_body(self) -> InboundBody {
        self.body
    }
}

pub(super) fn extract_peer_identity(
    peer: Option<Arc<PeerConnection>>,
) -> (Option<pki::PeerPrincipal>, Option<[u8; 16]>) {
    match peer {
        Some(p) => {
            let fp = p.fingerprint;
            let principal = Arc::try_unwrap(p)
                .map_or_else(|arc| arc.principal.clone(), |owned| owned.principal);
            (Some(principal), Some(fp))
        }
        None => (None, None),
    }
}

/// Serve `:7443` `gamja-controller` HTTP/1.1 JSON-over-mTLS connections with graceful drain.
pub(in crate::server) async fn serve_http_connection(
    stream: impl AsyncRead + AsyncWrite + Unpin,
    state: Arc<ServerState>,
    peer: Option<PeerConnection>,
    mut stopping: watch::Receiver<bool>,
) {
    if *stopping.borrow() {
        return;
    }
    let timeout = state.config.request_timeout;
    let keep_alive = state.keep_alive;
    let peer = peer.map(Arc::new);
    let deadline = Mutex::new(tokio::time::Instant::now() + timeout);
    let service = service_fn(|request: Request<Incoming>| {
        *deadline.lock() = tokio::time::Instant::now() + timeout;
        let peer = peer.clone();
        let state = state.clone();
        async move {
            if request.method() != Method::POST {
                return Ok::<_, Infallible>(response(
                    405,
                    wire::error_response(&Error::InvalidArgument("RPC requires POST")),
                ));
            }
            let (parts, body) = request.into_parts();
            let rpc_req = RpcRequest {
                path: parts.uri.path().to_owned(),
                headers: parts.headers,
                peer,
                body: InboundBody::Hyper(body),
            };
            Ok::<_, Infallible>(super::handle_rpc(rpc_req, state).await)
        }
    });
    let mut builder = hardened_http1_builder();
    builder
        .keep_alive(keep_alive)
        .max_headers(limits::HEADER_COUNT)
        .max_buf_size(limits::HEADER_BYTES)
        .max_header_size(limits::HEADER_BYTES)
        .header_read_timeout(timeout);
    let connection = builder.serve_connection(TokioIo::new(stream), service);
    tokio::pin!(connection);
    let mut shutting_down = false;
    loop {
        let expires = *deadline.lock();
        if shutting_down {
            let _ = tokio::time::timeout_at(expires, connection.as_mut()).await;
            return;
        }
        tokio::select! {
            res = tokio::time::timeout_at(expires, connection.as_mut()) => {
                if res.is_ok() || *deadline.lock() <= expires {
                    return;
                }
            }
            _ = wait_for_shutdown_signal(&mut stopping) => {
                connection.as_mut().graceful_shutdown();
                shutting_down = true;
            }
        }
    }
}

pub(super) fn validate_rpc_envelope(
    request: &RpcRequest,
    state: &ServerState,
) -> Result<(), Error> {
    if let Some(auth) = &state.authorization {
        auth.authorize(request.headers())?;
    }
    if request.path().len() > 64 || request.path().contains('?') {
        return Err(Error::InvalidArgument("invalid RPC path"));
    }
    if request
        .headers()
        .contains_key(hyper::header::CONTENT_ENCODING)
    {
        return Err(Error::InvalidArgument(
            "RPC content encoding is unsupported",
        ));
    }
    Ok(())
}

pub(crate) fn is_controller_json_path(path: &str) -> bool {
    path.starts_with("/v1/ctrl/")
        || matches!(path, "/v1/owners" | "/v1/placements" | "/v1/authorize")
}

fn json_error_response(status: u16, message: &str) -> Response<ResponseBody> {
    let body = crate::http_json::encode_json_error_bytes(message);
    let mut response = Response::new(Full::new(Bytes::from(body)).boxed_unsync());
    *response.status_mut() = crate::http_json::status_from_u16(status);
    response.headers_mut().insert(
        hyper::header::CONTENT_TYPE,
        hyper::header::HeaderValue::from_static("application/json"),
    );
    response
}

pub(super) async fn dispatch_controller_json(
    request: RpcRequest,
    state: &ServerState,
    handler: &ControllerHandler,
) -> Response<ResponseBody> {
    let RpcRequest {
        path,
        headers,
        peer,
        body,
    } = request;

    let content_type_ok = headers
        .get(hyper::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| {
            let media = ct.split(';').next().unwrap_or("").trim();
            media.eq_ignore_ascii_case("application/json")
        });
    if !content_type_ok {
        return json_error_response(400, "controller API requires application/json content type");
    }

    let (peer, fingerprint) = extract_peer_identity(peer);
    if state.config.enforces_role_rbac() && path != "/v1/ctrl/enroll" {
        let Some(ref principal) = peer else {
            return json_error_response(401, "mTLS SPIFFE peer certificate required");
        };
        if path.starts_with("/v1/ctrl/consensus/") && principal.role != pki::PeerRole::Controller {
            return json_error_response(403, "controller consensus requires PeerRole::Controller");
        }
    }

    let body =
        match limits::body(body, MAX_CONTROLLER_JSON_BODY, state.config.request_timeout).await {
            Ok(bytes) => bytes,
            Err(error) => {
                let status = match error {
                    Error::ResourceExhausted(_) => 413,
                    Error::OutcomeUnknown(_) => 408,
                    _ => 400,
                };
                return json_error_response(status, &error.to_string());
            }
        };

    let reply = handler(ControllerHttpRequest {
        path,
        body,
        peer,
        fingerprint,
    })
    .await;

    let mut resp = Response::new(Full::new(Bytes::from(reply.body)).boxed_unsync());
    *resp.status_mut() = crate::http_json::status_from_u16(reply.status);
    resp.headers_mut().insert(
        hyper::header::CONTENT_TYPE,
        hyper::header::HeaderValue::from_static(reply.content_type),
    );
    if let Some(leader) = reply.leader_hint
        && let Ok(val) = hyper::header::HeaderValue::from_str(&leader)
    {
        resp.headers_mut().insert(contracts::headers::LEADER, val);
    }
    resp
}

pub(crate) fn response(status: u16, bytes: impl Into<Bytes>) -> Response<ResponseBody> {
    let mut response = Response::new(Full::new(bytes.into()).boxed_unsync());
    *response.status_mut() = crate::http_json::status_from_u16(status);
    response.headers_mut().insert(
        hyper::header::CONTENT_TYPE,
        hyper::header::HeaderValue::from_static("application/x-gamja-rpc"),
    );
    response
}

pub(crate) fn reply_error(error: Error) -> Response<ResponseBody> {
    response(
        crate::http_json::rpc_error_status(&error),
        wire::error_response(&error),
    )
}
