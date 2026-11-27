use super::{
    ControllerHandler, ControllerHttpRequest, PeerConnection, ResponseBody, ServerState, agent,
    blob, block, catalog, files,
    limits::{self, InboundBody},
    metadata, objects, rbac, state as state_handler, table, work,
};
use crate::{metrics::RpcRoute, wire};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{
    HeaderMap, Method, Request, Response, body::Incoming, server::conn::http1, service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use model::{Error, io::Class};
use std::{
    convert::Infallible,
    sync::{Arc, Mutex},
};
use tokio::io::{AsyncRead, AsyncWrite};

/// Maximum JSON request body accepted by `/v1/ctrl/*` controller API routes (256 KiB).
const MAX_CONTROLLER_JSON_BODY: usize = 256 * 1024;

pub(crate) struct RpcRequest {
    pub(crate) path: String,
    pub(crate) headers: HeaderMap,
    pub(crate) peer: Option<PeerConnection>,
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
        self.peer.as_ref()
    }

    pub(crate) fn body(&self) -> &InboundBody {
        &self.body
    }

    pub(crate) fn into_body(self) -> InboundBody {
        self.body
    }
}

/// Serve `:7443` `gamja-controller` HTTP/1.1 JSON-over-mTLS connections.
pub(super) async fn serve_http_connection(
    stream: impl AsyncRead + AsyncWrite + Unpin,
    state: Arc<ServerState>,
    peer: Option<PeerConnection>,
) {
    let timeout = state.config.request_timeout;
    let keep_alive = state.keep_alive;
    let deadline = Mutex::new(tokio::time::Instant::now() + timeout);
    let service = service_fn(|request: Request<Incoming>| {
        *deadline.lock().unwrap_or_else(|e| e.into_inner()) = tokio::time::Instant::now() + timeout;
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
            Ok::<_, Infallible>(handle_rpc(rpc_req, state).await)
        }
    });
    let mut builder = http1::Builder::new();
    builder
        .keep_alive(keep_alive)
        .max_headers(limits::HEADER_COUNT)
        .max_buf_size(limits::HEADER_BYTES)
        .timer(TokioTimer::new())
        .header_read_timeout(timeout);
    let connection = builder.serve_connection(TokioIo::new(stream), service);
    tokio::pin!(connection);
    loop {
        let expires = *deadline.lock().unwrap_or_else(|e| e.into_inner());
        if tokio::time::timeout_at(expires, &mut connection)
            .await
            .is_ok()
            || *deadline.lock().unwrap_or_else(|e| e.into_inner()) <= expires
        {
            return;
        }
    }
}

pub(crate) async fn handle_rpc(
    request: RpcRequest,
    state: Arc<ServerState>,
) -> Response<ResponseBody> {
    let route = RpcRoute::from_path(request.path());
    let guard = state.rpc_metrics.enter(route);
    let resp = dispatch_request(request, state).await;
    guard.finish_status(resp.status().as_u16());
    resp
}

async fn dispatch_request(request: RpcRequest, state: Arc<ServerState>) -> Response<ResponseBody> {
    if let Some(auth) = &state.authorization
        && let Err(error) = auth.authorize(request.headers())
    {
        return reply_error(error);
    }
    if request.path().len() > 64 || request.path().contains('?') {
        return reply_error(Error::InvalidArgument("invalid RPC path"));
    }
    if request
        .headers()
        .contains_key(hyper::header::CONTENT_ENCODING)
    {
        return reply_error(Error::InvalidArgument(
            "RPC content encoding is unsupported",
        ));
    }

    let peer_conn = request.peer().cloned();
    let principal = peer_conn.as_ref().map(|p| &p.principal);

    if let Some(controller_api) = state.services.controller_api.clone()
        && is_controller_json_path(request.path())
    {
        return dispatch_controller_json(request, state, controller_api, peer_conn).await;
    }

    if let Some(ct) = request.headers().get(hyper::header::CONTENT_TYPE)
        && ct.as_bytes() != b"application/x-gamja-rpc"
    {
        return reply_error(Error::InvalidArgument("invalid RPC content type"));
    }

    let authorized = match rbac::authorize_route(
        request.path(),
        request.headers(),
        state.config.enforces_role_rbac(),
        principal,
        state.config.allow_console_admin,
    ) {
        Ok(scope) => scope,
        Err(error) => return reply_error(error),
    };

    let path = request.path().to_owned();
    match path.as_str() {
        crate::control::PATH => {
            let Some(handler) = state.services.control.clone() else {
                return reply_error(Error::InvalidArgument("unknown RPC service path"));
            };
            work::message_class(request.into_body(), &state, Class::Other, move |bytes| {
                crate::control::dispatch(bytes, handler.as_ref())
            })
            .await
        }
        "/v1/metadata" => {
            let Some(service) = state.services.metadata.clone() else {
                return reply_error(Error::InvalidArgument("unknown RPC service path"));
            };
            work::message_class(request.into_body(), &state, Class::Other, move |bytes| {
                metadata::dispatch(service.as_ref(), bytes)
            })
            .await
        }
        "/v1/blob/prepare" => {
            let Some(service) = state.services.blob.clone() else {
                return reply_error(Error::InvalidArgument("unknown RPC service path"));
            };
            blob::prepare(request, service, state.clone()).await
        }
        "/v1/blob/read" => {
            let Some(service) = state.services.blob.clone() else {
                return reply_error(Error::InvalidArgument("unknown RPC service path"));
            };
            blob::read(request, service, state.clone()).await
        }
        "/v1/blob/apply" => {
            let Some(service) = state.services.blob.clone() else {
                return reply_error(Error::InvalidArgument("unknown RPC service path"));
            };
            blob::apply(request, service, state.clone()).await
        }
        "/v1/objects"
        | "/v1/objects/read"
        | "/v1/objects/write"
        | wire::OBJECT_ACTIVATION_PATH
        | wire::OBJECT_CLONE_PATH => {
            let Some(objects_cfg) = &state.services.objects else {
                return reply_error(Error::InvalidArgument("unknown RPC service path"));
            };
            if let Some(expected_epoch) = objects_cfg.epoch
                && let Err(error) = objects::check_epoch(request.headers(), expected_epoch)
            {
                return reply_error(error);
            }
            let rbac::AuthorizedScope::Object { scope } = authorized else {
                return reply_error(Error::Unauthorized);
            };
            if path == wire::OBJECT_ACTIVATION_PATH {
                return objects::activation(request.body(), state.config.object_activation_digest);
            }
            let service = match objects_cfg.resolve(&scope) {
                Ok(service) => service,
                Err(error) => return reply_error(error),
            };
            match path.as_str() {
                "/v1/objects" => objects::call(request, service, state.clone()).await,
                "/v1/objects/read" => objects::read(request, service, state.clone()).await,
                "/v1/objects/write" => objects::write(request, service, state.clone()).await,
                wire::OBJECT_CLONE_PATH => objects::clone_op(request, service, state.clone()).await,
                _ => unreachable!(),
            }
        }
        wire::state::PATH => {
            let Some(state_cfg) = &state.services.state else {
                return reply_error(Error::InvalidArgument("unknown RPC service path"));
            };
            let rbac::AuthorizedScope::State {
                namespace,
                read_only,
            } = authorized
            else {
                return reply_error(Error::Unauthorized);
            };
            let store = match state_cfg.resolve(&namespace) {
                Ok(store) => store,
                Err(error) => return reply_error(error),
            };
            state_handler::handle(request, store, read_only, state.clone()).await
        }
        wire::files::PATH | wire::files::PATH_READ | wire::files::PATH_WRITE => {
            let Some(files_cfg) = &state.services.files else {
                return reply_error(Error::InvalidArgument("unknown RPC service path"));
            };
            let rbac::AuthorizedScope::Files { dataset } = authorized else {
                return reply_error(Error::Unauthorized);
            };
            let (port, lease) = match files_cfg.resolve(dataset) {
                Ok(resolved) => resolved,
                Err(error) => return reply_error(error),
            };
            match path.as_str() {
                wire::files::PATH => files::call(request, port, lease, state.clone()).await,
                wire::files::PATH_READ => files::read(request, port, lease, state.clone()).await,
                wire::files::PATH_WRITE => files::write(request, port, lease, state.clone()).await,
                _ => unreachable!(),
            }
        }
        wire::catalog::PATH => {
            let Some(cat_cfg) = &state.services.catalog else {
                return reply_error(Error::InvalidArgument("unknown RPC service path"));
            };
            let rbac::AuthorizedScope::Catalog { role } = authorized else {
                return reply_error(Error::Unauthorized);
            };
            catalog::handle(
                request,
                cat_cfg.directory.clone(),
                cat_cfg.upload_activity.clone(),
                state.catalog_leases.clone(),
                role,
                state.clone(),
            )
            .await
        }
        "/v1/block" => {
            let Some(block_cfg) = &state.services.block else {
                return reply_error(Error::InvalidArgument("unknown RPC service path"));
            };
            block::call(
                request,
                block_cfg.owner.clone(),
                block_cfg.local_writer,
                &state,
            )
            .await
        }
        "/v1/block/read" => {
            let Some(block_cfg) = &state.services.block else {
                return reply_error(Error::InvalidArgument("unknown RPC service path"));
            };
            block::read(
                request,
                block_cfg.owner.clone(),
                block_cfg.local_writer,
                &state,
            )
            .await
        }
        "/v1/block/admin" => {
            if state.block_admin().is_none() {
                return reply_error(Error::InvalidArgument("unknown RPC service path"));
            }
            let rbac::AuthorizedScope::BlockAdmin { role } = authorized else {
                return reply_error(Error::Unauthorized);
            };
            block::admin(request, role, &state).await
        }
        p if p.starts_with("/v1/repl/") => {
            if state.services.quorum.is_none() && state.services.shards.is_none() {
                return reply_error(Error::InvalidArgument("unknown RPC service path"));
            }
            if state.services.controller_api.is_some()
                && state.config.enforces_role_rbac()
                && principal.is_none_or(|p| p.role != crate::pki::PeerRole::Controller)
            {
                return reply_error(Error::Unauthorized);
            }
            crate::replication::server::handle(
                request,
                state.services.quorum.clone(),
                state.services.shards.clone(),
                state.clone(),
            )
            .await
        }
        wire::agent::PATH_STATUS | wire::agent::PATH_TELEMETRY => {
            let Some(agent) = state.services.agent_admin.clone() else {
                return reply_error(Error::InvalidArgument("unknown RPC service path"));
            };
            agent::read_only(request, agent, state.clone()).await
        }
        wire::agent::PATH_ADMIN => {
            let Some(agent) = state.services.agent_admin.clone() else {
                return reply_error(Error::InvalidArgument("unknown RPC service path"));
            };
            agent::admin(request, agent, state.clone()).await
        }
        wire::table::PATH_OP => {
            let Some(services) = state.services.table.clone() else {
                return reply_error(Error::InvalidArgument("unknown RPC service path"));
            };
            let rbac::AuthorizedScope::Table { role } = authorized else {
                return reply_error(Error::Unauthorized);
            };
            table::op(request, services, role, state.clone()).await
        }
        wire::table::PATH_ADMIN => {
            let Some(services) = state.services.table.clone() else {
                return reply_error(Error::InvalidArgument("unknown RPC service path"));
            };
            table::admin(request, services, state.clone()).await
        }
        wire::table::PATH_SPLIT => {
            let Some(services) = state.services.table.clone() else {
                return reply_error(Error::InvalidArgument("unknown RPC service path"));
            };
            table::split(request, services, state.clone()).await
        }
        _ => reply_error(Error::InvalidArgument("unknown RPC service path")),
    }
}

fn is_controller_json_path(path: &str) -> bool {
    path.starts_with("/v1/ctrl/")
        || matches!(path, "/v1/owners" | "/v1/placements" | "/v1/authorize")
}

fn json_error_response(status: u16, message: &str) -> Response<ResponseBody> {
    let body = serde_json::json!({ "error": message }).to_string();
    let mut response = Response::new(Full::new(Bytes::from(body)).boxed_unsync());
    *response.status_mut() =
        hyper::StatusCode::from_u16(status).unwrap_or(hyper::StatusCode::INTERNAL_SERVER_ERROR);
    response.headers_mut().insert(
        hyper::header::CONTENT_TYPE,
        hyper::header::HeaderValue::from_static("application/json"),
    );
    response
}

async fn dispatch_controller_json(
    request: RpcRequest,
    state: Arc<ServerState>,
    handler: Arc<ControllerHandler>,
    peer_conn: Option<PeerConnection>,
) -> Response<ResponseBody> {
    let path = request.path().to_owned();
    let content_type_ok = request
        .headers()
        .get(hyper::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| {
            let media = ct.split(';').next().unwrap_or("").trim();
            media.eq_ignore_ascii_case("application/json")
        });
    if !content_type_ok {
        return json_error_response(400, "controller API requires application/json content type");
    }

    let peer = peer_conn.as_ref().map(|p| p.principal.clone());
    let fingerprint = peer_conn.as_ref().map(|p| p.fingerprint);

    if state.config.enforces_role_rbac() && path != "/v1/ctrl/enroll" {
        let Some(ref principal) = peer else {
            return json_error_response(401, "mTLS SPIFFE peer certificate required");
        };
        if path.starts_with("/v1/ctrl/consensus/")
            && principal.role != crate::pki::PeerRole::Controller
        {
            return json_error_response(403, "controller consensus requires PeerRole::Controller");
        }
    }

    let body = match limits::body(
        request.into_body(),
        MAX_CONTROLLER_JSON_BODY,
        state.config.request_timeout,
    )
    .await
    {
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
    *resp.status_mut() = hyper::StatusCode::from_u16(reply.status)
        .unwrap_or(hyper::StatusCode::INTERNAL_SERVER_ERROR);
    resp.headers_mut().insert(
        hyper::header::CONTENT_TYPE,
        hyper::header::HeaderValue::from_static(reply.content_type),
    );
    if let Some(leader) = reply.leader_hint
        && let Ok(val) = hyper::header::HeaderValue::from_str(&leader)
    {
        resp.headers_mut().insert("x-gamja-leader", val);
    }
    resp
}

pub(crate) fn response(status: u16, bytes: impl Into<Bytes>) -> Response<ResponseBody> {
    let mut response = Response::new(Full::new(bytes.into()).boxed_unsync());
    *response.status_mut() =
        hyper::StatusCode::from_u16(status).unwrap_or(hyper::StatusCode::INTERNAL_SERVER_ERROR);
    response.headers_mut().insert(
        hyper::header::CONTENT_TYPE,
        hyper::header::HeaderValue::from_static("application/x-gamja-rpc"),
    );
    response
}

pub(crate) fn reply_error(error: Error) -> Response<ResponseBody> {
    let status = match &error {
        Error::Unauthorized => 401,
        Error::InvalidArgument(_) => 400,
        Error::NotFound => 404,
        Error::Conflict(_) => 409,
        Error::ResourceExhausted(_) | Error::OutcomeUnknown(_) => 503,
        Error::Corruption(_) | Error::Io(_) | Error::Backend(_) => 500,
    };
    response(status, wire::error_response(&error))
}
