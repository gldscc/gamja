pub(crate) mod auth;
mod blob;
mod block;
pub(crate) mod limits;
mod metadata;
mod objects;
pub(crate) mod work;

use crate::wire;
use bytes::Bytes;
use contracts::{BlobPort, NamespacePort, ObjectService};
use http_body_util::{BodyExt, Full, combinators::UnsyncBoxBody};
use hyper::{Method, Request, Response, body::Incoming, server::conn::http1, service::service_fn};
use hyper_util::rt::{TokioIo, TokioTimer};
use model::{Error, Result};
use std::{
    convert::Infallible,
    io,
    net::{Ipv4Addr, SocketAddr, TcpListener},
    num::NonZeroU64,
    sync::{Arc, Mutex},
    thread,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::{Notify, Semaphore, oneshot},
};

pub struct ServerConfig {
    pub bind: SocketAddr,
    pub token: String,
    pub max_connections: usize,
    pub max_workers: usize,
    pub max_stream_bytes: u64,
    pub request_timeout: Duration,
    pub node_credits: Option<Arc<contracts::admission::Credits>>,
    pub memory_reserve: Option<Arc<MemoryReserve>>,
    /// Durable ownership proof exposed by the Objects listener's authenticated probe.
    pub object_activation_digest: Option<[u8; 32]>,
    pub block_admin: Option<BlockAdminPeer>,
}
pub struct BlockAdminPeer {
    pub identity: [u8; 16],
    pub owner: Arc<dyn contracts::block::BlockAdmin>,
    /// The server memory callback charges inbound bodies to this admin owner's Store.
    pub input_reserved: bool,
}
pub type MemoryReserve = dyn Fn(usize) -> Result<Box<dyn Send + Sync>> + Send + Sync;
impl ServerConfig {
    pub fn loopback(port: u16, token: impl Into<String>) -> Self {
        Self {
            bind: SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
            token: token.into(),
            max_connections: 16,
            max_workers: 4,
            max_stream_bytes: 64 * 1024 * 1024 * 1024,
            request_timeout: Duration::from_secs(30),
            node_credits: None,
            memory_reserve: None,
            object_activation_digest: None,
            block_admin: None,
        }
    }
    fn validate(&self) -> Result<()> {
        auth::validate_token(&self.token)?;
        if self.memory_reserve.is_none()
            && self
                .block_admin
                .as_ref()
                .is_some_and(|admin| admin.input_reserved)
        {
            return Err(Error::InvalidArgument(
                "Block import input reservation is missing",
            ));
        }
        if self.max_connections == 0
            || self.max_connections > 1024
            || self.max_workers == 0
            || self.max_workers > 64
            || self.request_timeout.is_zero()
            || self.max_stream_bytes == 0
            || self.max_stream_bytes > u64::MAX - wire::MAX_MESSAGE as u64
        {
            return Err(Error::InvalidArgument(
                "invalid RPC connection, worker, timeout or stream limit",
            ));
        }
        Ok(())
    }
}
#[derive(Clone)]
enum Backend {
    Control(Arc<crate::control::Handler>),
    Metadata(Arc<dyn NamespacePort + Send + Sync>),
    Blob(Arc<dyn BlobPort + Send + Sync>),
    Objects(Arc<dyn ObjectService>, NonZeroU64),
    Block(Arc<dyn contracts::block::BlockOwner>, Option<[u8; 16]>),
    Replication {
        quorum: Option<Arc<dyn contracts::replication::QuorumReplica>>,
        shards: Option<Arc<dyn contracts::replication::ShardStore>>,
    },
}
pub(crate) struct ServerState {
    pub(crate) config: ServerConfig,
    authorization: auth::Authorization,
    workers: Arc<Semaphore>,
    backend: Backend,
    block_checkpoint: Option<Arc<Notify>>,
    attachment_recovery: Option<Arc<Notify>>,
    block_ready: Option<Arc<block::ReadyLane>>,
}
pub(crate) type ResponseBody = UnsyncBoxBody<Bytes, Infallible>;

pub struct ServerHandle {
    address: SocketAddr,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<thread::JoinHandle<Result<()>>>,
}
impl ServerHandle {
    pub fn address(&self) -> SocketAddr {
        self.address
    }
    pub fn is_finished(&self) -> bool {
        self.thread
            .as_ref()
            .is_none_or(|thread| thread.is_finished())
    }
    pub fn shutdown(mut self) -> Result<()> {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(thread) = self.thread.take() {
            thread.join().map_err(|_| {
                Error::Backend(Box::new(io::Error::other("RPC server thread failed")))
            })??;
        }
        Ok(())
    }
}
impl Drop for ServerHandle {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

pub(crate) fn start_control(
    config: ServerConfig,
    tls: Option<tokio_rustls::TlsAcceptor>,
    handler: Arc<crate::control::Handler>,
) -> Result<ServerHandle> {
    start(config, Backend::Control(handler), tls)
}

pub fn start_metadata(
    config: ServerConfig,
    service: Arc<dyn NamespacePort + Send + Sync>,
) -> Result<ServerHandle> {
    start(config, Backend::Metadata(service), None)
}
pub fn start_blob(
    config: ServerConfig,
    service: Arc<dyn BlobPort + Send + Sync>,
) -> Result<ServerHandle> {
    start(config, Backend::Blob(service), None)
}

pub fn start_objects(
    config: ServerConfig,
    service: Arc<dyn ObjectService>,
    epoch: u64,
) -> Result<ServerHandle> {
    if !config.bind.ip().is_loopback() {
        return Err(Error::InvalidArgument(
            "non-loopback owner RPC requires TLS",
        ));
    }
    start(
        config,
        Backend::Objects(service, wire::object_owner_epoch(epoch)?),
        None,
    )
}

pub fn start_objects_tls(
    config: ServerConfig,
    service: Arc<dyn ObjectService>,
    epoch: u64,
    certificate_pem: &[u8],
    key_pem: &[u8],
    client_ca_pem: &[u8],
) -> Result<ServerHandle> {
    let epoch = wire::object_owner_epoch(epoch)?;
    let tls = crate::tls::server(certificate_pem, key_pem, client_ca_pem)?;
    start(config, Backend::Objects(service, epoch), Some(tls))
}

pub fn start_block(
    config: ServerConfig,
    service: Arc<dyn contracts::block::BlockOwner>,
    writer: [u8; 16],
) -> Result<ServerHandle> {
    if !config.bind.ip().is_loopback() || writer == [0; 16] {
        return Err(Error::InvalidArgument(
            "plain block RPC needs a loopback and a configured writer",
        ));
    }
    start(config, Backend::Block(service, Some(writer)), None)
}

pub fn start_block_tls(
    config: ServerConfig,
    service: Arc<dyn contracts::block::BlockOwner>,
    certificate_pem: &[u8],
    key_pem: &[u8],
    client_ca_pem: &[u8],
) -> Result<ServerHandle> {
    let tls = crate::tls::server(certificate_pem, key_pem, client_ca_pem)?;
    start(config, Backend::Block(service, None), Some(tls))
}

pub(crate) fn start_replication_server(
    config: ServerConfig,
    quorum: Option<Arc<dyn contracts::replication::QuorumReplica>>,
    shards: Option<Arc<dyn contracts::replication::ShardStore>>,
    tls: Option<tokio_rustls::TlsAcceptor>,
) -> Result<ServerHandle> {
    if quorum.is_none() && shards.is_none() {
        return Err(Error::InvalidArgument(
            "replication server requires at least a quorum or shard service",
        ));
    }
    if tls.is_none() && !config.bind.ip().is_loopback() {
        return Err(Error::InvalidArgument(
            "non-loopback replication RPC requires TLS",
        ));
    }
    start(config, Backend::Replication { quorum, shards }, tls)
}

fn start(
    config: ServerConfig,
    backend: Backend,
    tls: Option<tokio_rustls::TlsAcceptor>,
) -> Result<ServerHandle> {
    config.validate()?;
    if let Some(admin) = &config.block_admin
        && (admin.identity == [0; 16] || tls.is_none() || !matches!(backend, Backend::Block(..)))
    {
        return Err(Error::InvalidArgument(
            "Block administration requires an explicitly authorized mTLS peer",
        ));
    }
    use contracts::block::ReadySectorPairing;
    let pairing = match &backend {
        Backend::Block(owner, _) => owner.ready_sector_pairing(),
        _ => ReadySectorPairing::Disabled,
    };
    let authorization = auth::Authorization::new(&config.token)?;
    let listener = TcpListener::bind(config.bind)?;
    listener.set_nonblocking(true)?;
    let address = listener.local_addr()?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .max_blocking_threads(config.max_workers)
        .thread_keep_alive(Duration::from_secs(5))
        .thread_name("gamja-rpc")
        .enable_all()
        .build()?;
    let shutdown_timeout = config.request_timeout;
    let checkpoint_interval = match &backend {
        Backend::Block(owner, _) => owner.background_checkpoint_interval(),
        _ => None,
    };
    let block_checkpoint =
        matches!(&backend, Backend::Block(owner, _) if owner.has_background_checkpoint())
            .then(|| Arc::new(Notify::new()));
    let attachment_recovery = config
        .block_admin
        .as_ref()
        .is_some_and(|admin| admin.owner.supports_attachment_capacity_recovery())
        .then(|| Arc::new(Notify::new()));
    let block_ready =
        (pairing != ReadySectorPairing::Disabled).then(|| Arc::new(block::ReadyLane::default()));
    let state = Arc::new(ServerState {
        workers: Arc::new(Semaphore::new(config.max_workers)),
        config,
        authorization,
        backend,
        block_checkpoint,
        attachment_recovery,
        block_ready,
    });
    let (stop, mut stopped) = oneshot::channel();
    let thread = thread::Builder::new()
        .name("gamja-rpc-owner".into())
        .spawn(move || {
            let result = runtime.block_on(async move {
            let listener = tokio::net::TcpListener::from_std(listener)?;
            let connections = Arc::new(Semaphore::new(state.config.max_connections));
            let mut tasks = tokio::task::JoinSet::new();
            let mut background = None;
            let mut checkpoint_timer = checkpoint_interval.map(|period| {
                let mut timer = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
                timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                timer
            });
            let result = loop {
                tokio::select! {
                    _ = &mut stopped => break Ok(()),
                    _ = async { state.block_checkpoint.as_ref().unwrap().notified().await },
                        if state.block_checkpoint.is_some() && background.is_none() => {
                            background = block::start_checkpoint(&state);
                        }
                    _ = async { checkpoint_timer.as_mut().unwrap().tick().await },
                        if checkpoint_timer.is_some() && background.is_none() => {
                            background = block::start_checkpoint(&state);
                        }
                    _ = async { state.attachment_recovery.as_ref().unwrap().notified().await },
                        if state.attachment_recovery.is_some() && background.is_none() => {
                            background = block::start_attachment_recovery(&state);
                        }
                    done = async { background.as_mut().unwrap().await }, if background.is_some() => {
                        background = None;
                        if let Err(error) = block::background_result(done) {
                            break Err(error);
                        }
                    }
                    accepted = listener.accept() => {
                        while tasks.try_join_next().is_some() {}
                        let (stream, _) = match accepted {
                            Ok(stream) => stream,
                            Err(error) => break Err(error.into()),
                        };
                        let Ok(permit) = connections.clone().try_acquire_owned() else { continue; };
                        if stream.set_nodelay(true).is_err() { continue; }
                        let state = state.clone();
                        let tls = tls.clone();
                        tasks.spawn(async move {
                            let _permit = permit;
                            if let Some(tls) = tls {
                                let timeout = state.config.request_timeout;
                                let Ok(Ok(stream)) = tokio::time::timeout(timeout, tls.accept(stream)).await else {
                                    return;
                                };
                                let identity = stream.get_ref().1.peer_certificates()
                                    .and_then(|chain| chain.first())
                                    .map(|cert| crate::tls::writer_id(cert.as_ref()));
                                serve_connection(stream, state, identity).await;
                            } else {
                                serve_connection(stream, state, None).await;
                            }
                        });
                    },
                    Some(_) = tasks.join_next(), if !tasks.is_empty() => {},
                }
            };
            tasks.abort_all();
            while tasks.join_next().await.is_some() {}
            if let Some(job) = background {
                let completed = block::background_result(job.await);
                result.and(completed)
            } else {
                result
            }
        });
            runtime.shutdown_timeout(shutdown_timeout);
            result
        })?;
    Ok(ServerHandle {
        address,
        stop: Some(stop),
        thread: Some(thread),
    })
}

#[derive(Clone, Copy)]
struct PeerIdentity([u8; 16]);

async fn serve_connection(
    stream: impl AsyncRead + AsyncWrite + Unpin,
    state: Arc<ServerState>,
    identity: Option<[u8; 16]>,
) {
    let timeout = state.config.request_timeout;
    let keep_alive = matches!(
        &state.backend,
        Backend::Objects(..) | Backend::Block(..) | Backend::Replication { .. }
    );
    let deadline = Mutex::new(tokio::time::Instant::now() + timeout);
    let service = service_fn(|mut request: Request<Incoming>| {
        *deadline.lock().unwrap() = tokio::time::Instant::now() + timeout;
        if let Some(identity) = identity {
            request.extensions_mut().insert(PeerIdentity(identity));
        }
        let state = state.clone();
        async move { Ok::<_, Infallible>(handle(request, state).await) }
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
        // Hyper may stop polling the body when a peer stops reading. Bound the
        // connection wait by the current request, with idle reads bounded as well.
        let expires = *deadline.lock().unwrap();
        if tokio::time::timeout_at(expires, &mut connection)
            .await
            .is_ok()
            || *deadline.lock().unwrap() <= expires
        {
            return;
        }
    }
}

async fn handle(request: Request<Incoming>, state: Arc<ServerState>) -> Response<ResponseBody> {
    if let Err(error) = state.authorization.authorize(request.headers()) {
        return reply_error(error);
    }
    if request.method() != Method::POST {
        return response(
            405,
            wire::error_response(&Error::InvalidArgument("RPC requires POST")),
        );
    }
    if request.uri().path().len() > 64 || request.uri().query().is_some() {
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
    if request
        .headers()
        .get(hyper::header::CONTENT_TYPE)
        .is_none_or(|value| value.as_bytes() != b"application/x-gamja-rpc")
    {
        return reply_error(Error::InvalidArgument("invalid RPC content type"));
    }
    if let (
        Backend::Objects(_, epoch),
        "/v1/objects" | "/v1/objects/read" | "/v1/objects/write" | wire::OBJECT_ACTIVATION_PATH,
    ) = (&state.backend, request.uri().path())
        && let Err(error) = objects::check_epoch(request.headers(), *epoch)
    {
        return reply_error(error);
    }
    match (&state.backend, request.uri().path()) {
        (Backend::Control(handler), crate::control::PATH) => {
            let handler = handler.clone();
            work::message(request.into_body(), &state, move |bytes| {
                crate::control::dispatch(bytes, handler.as_ref())
            })
            .await
        }
        (Backend::Metadata(service), "/v1/metadata") => {
            let service = service.clone();
            work::message(request.into_body(), &state, move |bytes| {
                metadata::dispatch(service.as_ref(), bytes)
            })
            .await
        }
        (Backend::Blob(service), "/v1/blob/prepare") => {
            blob::prepare(request, service.clone(), state.clone()).await
        }
        (Backend::Blob(service), "/v1/blob/read") => {
            blob::read(request, service.clone(), state.clone()).await
        }
        (Backend::Blob(service), "/v1/blob/apply") => {
            blob::apply(request, service.clone(), state.clone()).await
        }
        (Backend::Objects(service, _), "/v1/objects") => {
            objects::call(request, service.clone(), state.clone()).await
        }
        (Backend::Objects(service, _), "/v1/objects/read") => {
            objects::read(request, service.clone(), state.clone()).await
        }
        (Backend::Objects(service, _), "/v1/objects/write") => {
            objects::write(request, service.clone(), state.clone()).await
        }
        (Backend::Objects(..), wire::OBJECT_ACTIVATION_PATH) => {
            objects::activation(request.body(), state.config.object_activation_digest)
        }
        (Backend::Block(owner, local), "/v1/block") => {
            block::call(request, owner.clone(), *local, &state).await
        }
        (Backend::Block(owner, local), "/v1/block/read") => {
            block::read(request, owner.clone(), *local, &state).await
        }
        (Backend::Block(..), "/v1/block/admin") => block::admin(request, &state).await,
        (Backend::Replication { quorum, shards }, path) if path.starts_with("/v1/repl/") => {
            crate::replication::server::handle(
                request,
                quorum.clone(),
                shards.clone(),
                state.clone(),
            )
            .await
        }
        _ => reply_error(Error::InvalidArgument("unknown RPC service path")),
    }
}
fn response(status: u16, bytes: impl Into<Bytes>) -> Response<ResponseBody> {
    let mut response = Response::new(Full::new(bytes.into()).boxed_unsync());
    *response.status_mut() = hyper::StatusCode::from_u16(status).unwrap();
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
