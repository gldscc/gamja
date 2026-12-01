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
use model::{Error, MutexExt, io::Class};
use std::{
    convert::Infallible,
    sync::{Arc, Mutex},
};
use tokio::io::{AsyncRead, AsyncWrite};

/// Maximum JSON request body accepted by `/v1/ctrl/*` controller API routes (256 KiB).
const MAX_CONTROLLER_JSON_BODY: usize = 256 * 1024;

#[derive(Clone, Copy)]
enum ObjectRoute {
    Call,
    Read,
    Write,
    Activation,
    Clone,
}

#[derive(Clone, Copy)]
enum FilesRoute {
    Call,
    Read,
    Write,
}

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

/// Serve `:7443` `gamja-controller` HTTP/1.1 JSON-over-mTLS connections.
pub(super) async fn serve_http_connection(
    stream: impl AsyncRead + AsyncWrite + Unpin,
    state: Arc<ServerState>,
    peer: Option<PeerConnection>,
) {
    let timeout = state.config.request_timeout;
    let keep_alive = state.keep_alive;
    let peer = peer.map(Arc::new);
    let deadline = Mutex::new(tokio::time::Instant::now() + timeout);
    let service = service_fn(|request: Request<Incoming>| {
        *deadline.lock_or_recover() = tokio::time::Instant::now() + timeout;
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
        let expires = *deadline.lock_or_recover();
        if tokio::time::timeout_at(expires, &mut connection)
            .await
            .is_ok()
            || *deadline.lock_or_recover() <= expires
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
    let resp = dispatch_request(request, &state).await;
    guard.finish_status(resp.status().as_u16());
    resp
}

fn validate_rpc_envelope(request: &RpcRequest, state: &ServerState) -> Result<(), Error> {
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

async fn dispatch_request(request: RpcRequest, state: &Arc<ServerState>) -> Response<ResponseBody> {
    if let Err(error) = validate_rpc_envelope(&request, state) {
        return reply_error(error);
    }
    if is_controller_json_path(request.path())
        && let Some(controller_api) = &state.services.controller_api
    {
        return dispatch_controller_json(request, state, controller_api.as_ref()).await;
    }
    if let Some(ct) = request.headers().get(hyper::header::CONTENT_TYPE)
        && ct.as_bytes() != b"application/x-gamja-rpc"
    {
        return reply_error(Error::InvalidArgument("invalid RPC content type"));
    }

    let principal = request.peer().map(|p| &p.principal);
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

    dispatch_authorized_route(request, authorized, state).await
}

async fn dispatch_authorized_route(
    request: RpcRequest,
    authorized: rbac::AuthorizedScope,
    state: &Arc<ServerState>,
) -> Response<ResponseBody> {
    match request.path() {
        crate::control::PATH => dispatch_control(request, state).await,
        "/v1/metadata" => dispatch_metadata(request, state).await,
        "/v1/blob/prepare" | "/v1/blob/read" | "/v1/blob/apply" => {
            dispatch_blob(request, state).await
        }
        "/v1/objects"
        | "/v1/objects/read"
        | "/v1/objects/write"
        | wire::OBJECT_ACTIVATION_PATH
        | wire::OBJECT_CLONE_PATH => dispatch_objects(request, authorized, state).await,
        wire::state::PATH => dispatch_state(request, authorized, state).await,
        wire::files::PATH | wire::files::PATH_READ | wire::files::PATH_WRITE => {
            dispatch_files(request, authorized, state).await
        }
        wire::catalog::PATH => dispatch_catalog(request, authorized, state).await,
        "/v1/block" | "/v1/block/read" | "/v1/block/admin" => {
            dispatch_block(request, authorized, state).await
        }
        p if p.starts_with("/v1/repl/") => dispatch_replication(request, state).await,
        wire::agent::PATH_STATUS | wire::agent::PATH_TELEMETRY | wire::agent::PATH_ADMIN => {
            dispatch_agent(request, state).await
        }
        wire::table::PATH_OP | wire::table::PATH_ADMIN | wire::table::PATH_SPLIT => {
            dispatch_table(request, authorized, state).await
        }
        _ => reply_error(Error::InvalidArgument("unknown RPC service path")),
    }
}

async fn dispatch_control(request: RpcRequest, state: &ServerState) -> Response<ResponseBody> {
    let Some(handler) = state.services.control.clone() else {
        return reply_error(Error::InvalidArgument("unknown RPC service path"));
    };
    work::message_class(request.into_body(), state, Class::Other, move |bytes| {
        crate::control::dispatch(bytes, handler.as_ref())
    })
    .await
}

async fn dispatch_metadata(request: RpcRequest, state: &ServerState) -> Response<ResponseBody> {
    let Some(service) = state.services.metadata.clone() else {
        return reply_error(Error::InvalidArgument("unknown RPC service path"));
    };
    work::message_class(request.into_body(), state, Class::Other, move |bytes| {
        metadata::dispatch(service.as_ref(), bytes)
    })
    .await
}

async fn dispatch_blob(request: RpcRequest, state: &ServerState) -> Response<ResponseBody> {
    let Some(service) = state.services.blob.clone() else {
        return reply_error(Error::InvalidArgument("unknown RPC service path"));
    };
    match request.path() {
        "/v1/blob/prepare" => blob::prepare(request, service, state).await,
        "/v1/blob/read" => blob::read(request, service, state).await,
        "/v1/blob/apply" => blob::apply(request, service, state).await,
        _ => unreachable!(),
    }
}

async fn dispatch_state(
    request: RpcRequest,
    authorized: rbac::AuthorizedScope,
    state: &ServerState,
) -> Response<ResponseBody> {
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
    state_handler::handle(request, store, read_only, state).await
}

async fn dispatch_catalog(
    request: RpcRequest,
    authorized: rbac::AuthorizedScope,
    state: &Arc<ServerState>,
) -> Response<ResponseBody> {
    if state.services.catalog.is_none() {
        return reply_error(Error::InvalidArgument("unknown RPC service path"));
    }
    let rbac::AuthorizedScope::Catalog { role } = authorized else {
        return reply_error(Error::Unauthorized);
    };
    catalog::handle(request, role, state).await
}

async fn dispatch_block(
    request: RpcRequest,
    authorized: rbac::AuthorizedScope,
    state: &ServerState,
) -> Response<ResponseBody> {
    if request.path() == "/v1/block/admin" {
        if state.block_admin().is_none() {
            return reply_error(Error::InvalidArgument("unknown RPC service path"));
        }
        let rbac::AuthorizedScope::BlockAdmin { role } = authorized else {
            return reply_error(Error::Unauthorized);
        };
        return block::admin(request, role, state).await;
    }
    let Some(block_cfg) = &state.services.block else {
        return reply_error(Error::InvalidArgument("unknown RPC service path"));
    };
    let owner = block_cfg.owner.clone();
    match request.path() {
        "/v1/block" => block::call(request, owner, block_cfg.local_writer, state).await,
        "/v1/block/read" => block::read(request, owner, block_cfg.local_writer, state).await,
        _ => unreachable!(),
    }
}

async fn dispatch_replication(
    request: RpcRequest,
    state: &Arc<ServerState>,
) -> Response<ResponseBody> {
    if state.services.quorum.is_none() && state.services.shards.is_none() {
        return reply_error(Error::InvalidArgument("unknown RPC service path"));
    }
    let principal = request.peer().map(|p| &p.principal);
    if state.services.controller_api.is_some()
        && state.config.enforces_role_rbac()
        && principal.is_none_or(|p| p.role != crate::pki::PeerRole::Controller)
    {
        return reply_error(Error::Unauthorized);
    }
    crate::replication::server::handle(request, state).await
}

async fn dispatch_agent(request: RpcRequest, state: &ServerState) -> Response<ResponseBody> {
    let Some(agent) = state.services.agent_admin.clone() else {
        return reply_error(Error::InvalidArgument("unknown RPC service path"));
    };
    if request.path() == wire::agent::PATH_ADMIN {
        agent::admin(request, agent, state).await
    } else {
        agent::read_only(request, agent, state).await
    }
}

async fn dispatch_table(
    request: RpcRequest,
    authorized: rbac::AuthorizedScope,
    state: &Arc<ServerState>,
) -> Response<ResponseBody> {
    if state.services.table.is_none() {
        return reply_error(Error::InvalidArgument("unknown RPC service path"));
    }
    match request.path() {
        wire::table::PATH_OP => {
            let rbac::AuthorizedScope::Table { role } = authorized else {
                return reply_error(Error::Unauthorized);
            };
            table::op(request, role, state).await
        }
        wire::table::PATH_ADMIN => table::admin(request, state).await,
        wire::table::PATH_SPLIT => table::split(request, state).await,
        _ => unreachable!(),
    }
}

async fn dispatch_objects(
    request: RpcRequest,
    authorized: rbac::AuthorizedScope,
    state: &ServerState,
) -> Response<ResponseBody> {
    let route = match request.path() {
        "/v1/objects" => ObjectRoute::Call,
        "/v1/objects/read" => ObjectRoute::Read,
        "/v1/objects/write" => ObjectRoute::Write,
        wire::OBJECT_ACTIVATION_PATH => ObjectRoute::Activation,
        wire::OBJECT_CLONE_PATH => ObjectRoute::Clone,
        _ => unreachable!(),
    };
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
    if matches!(route, ObjectRoute::Activation) {
        return objects::activation(request.body(), state.config.object_activation_digest);
    }
    let service = match objects_cfg.resolve(&scope) {
        Ok(service) => service,
        Err(error) => return reply_error(error),
    };
    match route {
        ObjectRoute::Call => objects::call(request, service, state).await,
        ObjectRoute::Read => objects::read(request, service, state).await,
        ObjectRoute::Write => objects::write(request, service, state).await,
        ObjectRoute::Clone => objects::clone_op(request, service, state).await,
        ObjectRoute::Activation => unreachable!(),
    }
}

async fn dispatch_files(
    request: RpcRequest,
    authorized: rbac::AuthorizedScope,
    state: &ServerState,
) -> Response<ResponseBody> {
    let route = match request.path() {
        wire::files::PATH => FilesRoute::Call,
        wire::files::PATH_READ => FilesRoute::Read,
        wire::files::PATH_WRITE => FilesRoute::Write,
        _ => unreachable!(),
    };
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
    match route {
        FilesRoute::Call => files::call(request, port, lease, state).await,
        FilesRoute::Read => files::read(request, port, lease, state).await,
        FilesRoute::Write => files::write(request, port, lease, state).await,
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

    let (peer, fingerprint) = match peer {
        Some(p) => {
            let fp = p.fingerprint;
            let principal = Arc::try_unwrap(p)
                .map_or_else(|arc| arc.principal.clone(), |owned| owned.principal);
            (Some(principal), Some(fp))
        }
        None => (None, None),
    };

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
