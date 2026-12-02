use super::{
    ControllerHandler, ControllerHttpRequest, PeerConnection, ResponseBody, ServerState, agent,
    blob, block, catalog, files,
    limits::{self, InboundBody},
    metadata, objects, rbac,
    registry::{ExtensionContext, ExtensionRoute},
    routes::{
        self, AgentRoute, BlobRoute, BlockRoute, DispatchTarget, FilesRoute, ObjectRoute,
        TableRoute,
    },
    state as state_handler, table, work,
};
use crate::{
    http_server::{hardened_http1_builder, wait_for_shutdown_signal},
    metrics::RpcRoute as MetricsRpcRoute,
    wire,
};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{HeaderMap, Method, Request, Response, body::Incoming, service::service_fn};
use hyper_util::rt::TokioIo;
use model::{Error, MutexExt, io::Class};
use std::{
    convert::Infallible,
    sync::{Arc, Mutex},
};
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

/// Serve `:7443` `gamja-controller` HTTP/1.1 JSON-over-mTLS connections with graceful drain.
pub(super) async fn serve_http_connection(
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
        let expires = *deadline.lock_or_recover();
        if shutting_down {
            let _ = tokio::time::timeout_at(expires, connection.as_mut()).await;
            return;
        }
        tokio::select! {
            res = tokio::time::timeout_at(expires, connection.as_mut()) => {
                if res.is_ok() || *deadline.lock_or_recover() <= expires {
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

pub(crate) async fn handle_rpc(
    request: RpcRequest,
    state: Arc<ServerState>,
) -> Response<ResponseBody> {
    let route = MetricsRpcRoute::from_path(request.path());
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
        && let Some(controller_api) = &state.services.control.controller_api
    {
        return dispatch_controller_json(request, state, controller_api.as_ref()).await;
    }
    if let Some(ct) = request.headers().get(hyper::header::CONTENT_TYPE)
        && ct.as_bytes() != b"application/x-gamja-rpc"
    {
        return reply_error(Error::InvalidArgument("invalid RPC content type"));
    }

    let principal = request.peer().map(|p| &p.principal);
    if let Some(route) = routes::lookup_by_path(request.path()) {
        let authorized = match rbac::authorize_resolved_route(
            route,
            request.headers(),
            state.config.enforces_role_rbac(),
            principal,
            state.config.allow_console_admin,
        ) {
            Ok(scope) => scope,
            Err(error) => return reply_error(error),
        };
        return dispatch_authorized_route(route.target, request, authorized, state).await;
    }

    if let Some(extension_route) = state.services.extensions.get(request.path()) {
        if let Err(error) = rbac::authorize_extension_route(
            extension_route.rbac(),
            state.config.enforces_role_rbac(),
            principal,
        ) {
            return reply_error(error);
        }
        return dispatch_extension_route(extension_route, request, state).await;
    }

    reply_error(Error::InvalidArgument("unknown RPC service path"))
}

async fn dispatch_extension_route(
    route: &ExtensionRoute,
    request: RpcRequest,
    state: &ServerState,
) -> Response<ResponseBody> {
    let RpcRequest {
        path,
        headers,
        peer,
        body,
    } = request;
    let (mut prepared, payload) =
        match work::prepare_message_bytes(body, state, route.io_class(), route.max_body_bytes())
            .await
        {
            Ok(prepared) => prepared,
            Err(error) => return reply_error(error),
        };
    let (peer, fingerprint) = match peer {
        Some(p) => {
            let fp = p.fingerprint;
            let principal = Arc::try_unwrap(p)
                .map_or_else(|arc| arc.principal.clone(), |owned| owned.principal);
            (Some(principal), Some(fp))
        }
        None => (None, None),
    };
    let trace = prepared.trace().cloned();
    prepared.observe_worker_start();
    let ctx = ExtensionContext {
        path,
        headers,
        peer,
        fingerprint,
        body: payload,
    };
    let outcome =
        tokio::time::timeout(state.config.request_timeout, route.handler().handle(ctx)).await;
    prepared.observe_worker_done();
    drop(prepared);

    let resp = match outcome {
        Ok(Ok(bytes)) => response(200, bytes),
        Ok(Err(error)) => reply_error(error),
        Err(_) => reply_error(Error::OutcomeUnknown(
            "RPC extension handler timed out".into(),
        )),
    };
    work::observed_reply(resp, trace.as_ref())
}

async fn dispatch_authorized_route(
    target: DispatchTarget,
    request: RpcRequest,
    authorized: rbac::AuthorizedScope,
    state: &Arc<ServerState>,
) -> Response<ResponseBody> {
    match target {
        DispatchTarget::Control => dispatch_control(request, state).await,
        DispatchTarget::Metadata => dispatch_metadata(request, state).await,
        DispatchTarget::Blob(route) => dispatch_blob(route, request, state).await,
        DispatchTarget::Objects(route) => dispatch_objects(route, request, authorized, state).await,
        DispatchTarget::State => dispatch_state(request, authorized, state).await,
        DispatchTarget::Files(route) => dispatch_files(route, request, authorized, state).await,
        DispatchTarget::Catalog => dispatch_catalog(request, authorized, state).await,
        DispatchTarget::Block(route) => dispatch_block(route, request, authorized, state).await,
        DispatchTarget::Replication => dispatch_replication(request, state).await,
        DispatchTarget::Agent(route) => dispatch_agent(route, request, state).await,
        DispatchTarget::Table(route) => dispatch_table(route, request, authorized, state).await,
    }
}

async fn dispatch_control(request: RpcRequest, state: &ServerState) -> Response<ResponseBody> {
    let Some(handler) = state.services.control.control.clone() else {
        return reply_error(Error::InvalidArgument("unknown RPC service path"));
    };
    work::message_class(request.into_body(), state, Class::Other, move |bytes| {
        crate::control::dispatch(bytes, handler.as_ref())
    })
    .await
}

async fn dispatch_metadata(request: RpcRequest, state: &ServerState) -> Response<ResponseBody> {
    let Some(service) = state.services.data.metadata.clone() else {
        return reply_error(Error::InvalidArgument("unknown RPC service path"));
    };
    work::message_class(request.into_body(), state, Class::Other, move |bytes| {
        metadata::dispatch(service.as_ref(), bytes)
    })
    .await
}

async fn dispatch_blob(
    route: BlobRoute,
    request: RpcRequest,
    state: &ServerState,
) -> Response<ResponseBody> {
    let Some(service) = state.services.data.blob.clone() else {
        return reply_error(Error::InvalidArgument("unknown RPC service path"));
    };
    match route {
        BlobRoute::Prepare => blob::prepare(request, service, state).await,
        BlobRoute::Read => blob::read(request, service, state).await,
        BlobRoute::Apply => blob::apply(request, service, state).await,
    }
}

async fn dispatch_state(
    request: RpcRequest,
    authorized: rbac::AuthorizedScope,
    state: &ServerState,
) -> Response<ResponseBody> {
    let Some(state_cfg) = &state.services.data.state else {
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
    if state.services.data.catalog.is_none() {
        return reply_error(Error::InvalidArgument("unknown RPC service path"));
    }
    let rbac::AuthorizedScope::Catalog { role } = authorized else {
        return reply_error(Error::Unauthorized);
    };
    catalog::handle(request, role, state).await
}

async fn dispatch_block(
    route: BlockRoute,
    request: RpcRequest,
    authorized: rbac::AuthorizedScope,
    state: &ServerState,
) -> Response<ResponseBody> {
    if matches!(route, BlockRoute::Admin) {
        if state.block_admin().is_none() {
            return reply_error(Error::InvalidArgument("unknown RPC service path"));
        }
        let rbac::AuthorizedScope::BlockAdmin { role } = authorized else {
            return reply_error(Error::Unauthorized);
        };
        return block::admin(request, role, state).await;
    }
    let Some(block_cfg) = &state.services.data.block else {
        return reply_error(Error::InvalidArgument("unknown RPC service path"));
    };
    let owner = block_cfg.owner.clone();
    match route {
        BlockRoute::Call => block::call(request, owner, block_cfg.local_writer, state).await,
        BlockRoute::Read => block::read(request, owner, block_cfg.local_writer, state).await,
        BlockRoute::Admin => unreachable!(),
    }
}

async fn dispatch_replication(
    request: RpcRequest,
    state: &Arc<ServerState>,
) -> Response<ResponseBody> {
    if state.services.replication.is_empty() {
        return reply_error(Error::InvalidArgument("unknown RPC service path"));
    }
    let principal = request.peer().map(|p| &p.principal);
    if state.services.control.controller_api.is_some()
        && state.config.enforces_role_rbac()
        && principal.is_none_or(|p| p.role != pki::PeerRole::Controller)
    {
        return reply_error(Error::Unauthorized);
    }
    crate::replication::server::handle(request, state).await
}

async fn dispatch_agent(
    route: AgentRoute,
    request: RpcRequest,
    state: &ServerState,
) -> Response<ResponseBody> {
    let Some(agent) = state.services.control.agent_admin.clone() else {
        return reply_error(Error::InvalidArgument("unknown RPC service path"));
    };
    match route {
        AgentRoute::Admin => agent::admin(request, agent, state).await,
        AgentRoute::ReadOnly => agent::read_only(request, agent, state).await,
    }
}

async fn dispatch_table(
    route: TableRoute,
    request: RpcRequest,
    authorized: rbac::AuthorizedScope,
    state: &Arc<ServerState>,
) -> Response<ResponseBody> {
    if state.services.data.table.is_none() {
        return reply_error(Error::InvalidArgument("unknown RPC service path"));
    }
    match route {
        TableRoute::Op => {
            let rbac::AuthorizedScope::Table { role } = authorized else {
                return reply_error(Error::Unauthorized);
            };
            table::op(request, role, state).await
        }
        TableRoute::Admin => table::admin(request, state).await,
        TableRoute::Split => table::split(request, state).await,
    }
}

async fn dispatch_objects(
    route: ObjectRoute,
    request: RpcRequest,
    authorized: rbac::AuthorizedScope,
    state: &ServerState,
) -> Response<ResponseBody> {
    let Some(objects_cfg) = &state.services.data.objects else {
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
    route: FilesRoute,
    request: RpcRequest,
    authorized: rbac::AuthorizedScope,
    state: &ServerState,
) -> Response<ResponseBody> {
    let Some(files_cfg) = &state.services.data.files else {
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

pub(super) fn is_controller_json_path(path: &str) -> bool {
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
        resp.headers_mut().insert("x-gamja-leader", val);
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
