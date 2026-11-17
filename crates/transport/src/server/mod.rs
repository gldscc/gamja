pub(crate) mod auth;
mod blob;
mod limits;
mod metadata;

use crate::wire;
use bytes::Bytes;
use contracts::{BlobPort, NamespacePort};
use http_body_util::{BodyExt, Full, combinators::UnsyncBoxBody};
use hyper::{Method, Request, Response, body::Incoming, server::conn::http1, service::service_fn};
use hyper_util::rt::{TokioIo, TokioTimer};
use model::{Error, Result};
use std::{
    convert::Infallible,
    io,
    net::{Ipv4Addr, SocketAddr, TcpListener},
    sync::Arc,
    thread,
    time::Duration,
};
use tokio::sync::{Semaphore, oneshot};

pub struct ServerConfig {
    pub bind: SocketAddr,
    pub token: String,
    pub max_connections: usize,
    pub max_workers: usize,
    pub max_stream_bytes: u64,
    pub request_timeout: Duration,
}
impl ServerConfig {
    pub fn loopback(port: u16, token: impl Into<String>) -> Self {
        Self {
            bind: SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
            token: token.into(),
            max_connections: 16,
            max_workers: 4,
            max_stream_bytes: 64 * 1024 * 1024 * 1024,
            request_timeout: Duration::from_secs(30),
        }
    }
    fn validate(&self) -> Result<()> {
        auth::validate_token(&self.token)?;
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
    Metadata(Arc<dyn NamespacePort + Send + Sync>),
    Blob(Arc<dyn BlobPort + Send + Sync>),
}
struct ServerState {
    config: ServerConfig,
    authorization: auth::Authorization,
    workers: Arc<Semaphore>,
    backend: Backend,
}
type ResponseBody = UnsyncBoxBody<Bytes, Infallible>;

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

pub fn start_metadata(
    config: ServerConfig,
    service: Arc<dyn NamespacePort + Send + Sync>,
) -> Result<ServerHandle> {
    start(config, Backend::Metadata(service))
}
pub fn start_blob(
    config: ServerConfig,
    service: Arc<dyn BlobPort + Send + Sync>,
) -> Result<ServerHandle> {
    start(config, Backend::Blob(service))
}

fn start(config: ServerConfig, backend: Backend) -> Result<ServerHandle> {
    config.validate()?;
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
    let state = Arc::new(ServerState {
        workers: Arc::new(Semaphore::new(config.max_workers)),
        config,
        authorization,
        backend,
    });
    let (stop, mut stopped) = oneshot::channel();
    let thread=thread::Builder::new().name("gamja-rpc-owner".into()).spawn(move||{
        let result=runtime.block_on(async move {
            let listener=tokio::net::TcpListener::from_std(listener)?;let connections=Arc::new(Semaphore::new(state.config.max_connections));let mut tasks=tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    _=&mut stopped=>break,
                    accepted=listener.accept()=>{
                        while tasks.try_join_next().is_some() {}
                        let(stream,_)=accepted?;let permit=match connections.clone().try_acquire_owned(){Ok(p)=>p,Err(_)=>{drop(stream);continue}};
                        if stream.set_nodelay(true).is_err(){continue}let state=state.clone();
                        tasks.spawn(async move {
                            let _permit=permit;let timeout=state.config.request_timeout;let service=service_fn(move|request|{let state=state.clone();async move {Ok::<_,Infallible>(handle(request,state).await)}});
                            let mut builder=http1::Builder::new();builder.keep_alive(false).max_headers(limits::HEADER_COUNT).max_buf_size(limits::HEADER_BYTES)
                                .timer(TokioTimer::new()).header_read_timeout(timeout);
                            let _=tokio::time::timeout(timeout,builder.serve_connection(TokioIo::new(stream),service)).await;
                        });
                    },
                    Some(_)=tasks.join_next(),if !tasks.is_empty()=>{},
                }
            }
            tasks.abort_all();while tasks.join_next().await.is_some(){}Ok(())
        });
        runtime.shutdown_timeout(shutdown_timeout);result
    })?;
    Ok(ServerHandle {
        address,
        stop: Some(stop),
        thread: Some(thread),
    })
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
    match (&state.backend, request.uri().path()) {
        (Backend::Metadata(service), "/v1/metadata") => {
            let service = service.clone();
            let permit = match state.workers.clone().try_acquire_owned() {
                Ok(p) => p,
                Err(_) => {
                    return reply_error(Error::ResourceExhausted("RPC workers are busy".into()));
                }
            };
            let bytes = match limits::body(
                request.into_body(),
                wire::MAX_MESSAGE,
                state.config.request_timeout,
            )
            .await
            {
                Ok(b) => b,
                Err(e) => return reply_error(e),
            };
            let result = tokio::task::spawn_blocking(move || {
                let _permit = permit;
                metadata::dispatch(service.as_ref(), &bytes)
            })
            .await;
            match result {
                Ok(Ok(bytes)) => response(200, bytes),
                Ok(Err(error)) => reply_error(error),
                Err(_) => reply_error(Error::Backend(Box::new(io::Error::other(
                    "RPC worker failed",
                )))),
            }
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
        _ => reply_error(Error::InvalidArgument("unknown RPC service path")),
    }
}
fn response(status: u16, bytes: Vec<u8>) -> Response<ResponseBody> {
    let mut response = Response::new(Full::new(Bytes::from(bytes)).boxed_unsync());
    *response.status_mut() = hyper::StatusCode::from_u16(status).unwrap();
    response.headers_mut().insert(
        hyper::header::CONTENT_TYPE,
        hyper::header::HeaderValue::from_static("application/x-gamja-rpc"),
    );
    response
}
fn reply_error(error: Error) -> Response<ResponseBody> {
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
