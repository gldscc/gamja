mod deadline;
mod lifecycle;
mod md5_batch;
mod middleware;
mod request;
mod router;
pub(crate) mod spool;

pub use middleware::{
    HttpMiddleware, MiddlewareDecision, MiddlewareError, RequestMeta, RequestScope,
    current_request_scope, with_request_scope_async, with_request_scope_sync,
};

use std::{collections::BTreeMap, future::Future, path::PathBuf, sync::Arc, time::Duration};

use contracts::{ObjectService, StateStore};
use model::{
    CachePadded, DatasetId, Error, Result,
    io::{
        Class,
        trace::{Operation, Stage, Trace, with_trace},
    },
};
use s3s::{Body, S3Result, service::S3ServiceBuilder};
use tokio::{
    net::TcpListener,
    sync::{Mutex, Semaphore},
};

pub(crate) use request::{hold as hold_request, trace as request_trace};
pub(crate) use spool::{Quota, Spool};

/// Shared owner charge retained until the final stream frame is dropped.
pub type MemoryReserve = dyn Fn(usize) -> Result<Box<dyn Send>> + Send + Sync;
pub type PutMemoryReserve = dyn Fn(usize) -> Result<Box<dyn std::any::Any + Send>> + Send + Sync;

pub(crate) fn storage_task<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> tokio::task::JoinHandle<T> {
    let request = hold_request();
    let trace = request.as_ref().and_then(|io| io.trace.clone());
    let scope = middleware::capture_request_scope();
    let queue = trace.as_ref().map(|trace| trace.span(Stage::StorageQueue));
    tokio::task::spawn_blocking(move || {
        drop(queue);
        let _request = request;
        if let Some(trace) = &trace {
            trace.mark(Stage::WorkerStart);
        }
        let storage = trace.as_ref().map(|trace| trace.span(Stage::Storage));
        let result = middleware::with_request_scope_sync(scope, || {
            with_trace(trace.clone(), || model::io::with_class(Class::S3, work))
        });
        drop(storage);
        if let Some(trace) = &trace {
            trace.mark(Stage::WorkerDone);
        }
        result
    })
}

/// A grant is explicitly scoped to named configured buckets. Empty grants allow nothing.
#[derive(Clone)]
pub struct Credential {
    pub access_key: String,
    pub secret_key: String,
    pub buckets: Vec<String>,
    pub read: bool,
    pub write: bool,
}

#[derive(Clone)]
pub struct PersistentState {
    pub records: Arc<dyn StateStore>,
    pub parts: Arc<dyn ObjectService>,
}

#[derive(Clone)]
pub struct Config {
    pub buckets: BTreeMap<String, DatasetId>,
    pub bucket_directory: Option<Arc<dyn contracts::containers::Directory>>,
    pub credentials: Vec<Credential>,
    pub credential_provider: Option<Arc<dyn crate::CredentialProvider>>,
    pub policies: BTreeMap<String, crate::Policy>,
    pub multipart_dir: PathBuf,
    pub persistent_state: Option<PersistentState>,
    pub max_connections: usize,
    pub max_active_requests: usize,
    /// Bounded blocking publication/metadata work; standalone runtime capacity is caller-owned.
    pub storage_workers: usize,
    /// Bounded streaming GET worker pool.
    pub read_workers: usize,
    /// Reusable payload buffers including queued and in-flight frames.
    pub stream_buffer_bytes: usize,
    pub stream_buffer_count: usize,
    pub memory_reserve: Option<Arc<MemoryReserve>>,
    /// Preserve the native reservation's identity when publishing a verified buffered PUT.
    pub put_memory_reserve: Option<Arc<PutMemoryReserve>>,
    pub node_credits: Option<Arc<contracts::admission::Credits>>,
    /// Reserve bytes on ingress and acquire a node request slot for storage work.
    pub staged_credits: bool,
    pub max_object_bytes: u64,
    pub max_spool_bytes: u64,
    pub max_multipart_uploads: usize,
    pub request_timeout: Duration,
    pub multipart_ttl: Duration,
}

impl Config {
    pub fn new(multipart_dir: PathBuf) -> Self {
        Self {
            buckets: BTreeMap::new(),
            bucket_directory: None,
            credentials: Vec::new(),
            credential_provider: None,
            policies: BTreeMap::new(),
            multipart_dir,
            persistent_state: None,
            max_connections: 64,
            max_active_requests: 4,
            storage_workers: 2,
            read_workers: 2,
            stream_buffer_bytes: 64 * 1024,
            stream_buffer_count: 2,
            memory_reserve: None,
            put_memory_reserve: None,
            node_credits: None,
            staged_credits: false,
            max_object_bytes: 5 * 1024 * 1024 * 1024,
            max_spool_bytes: 16 * 1024 * 1024 * 1024,
            max_multipart_uploads: 1024,
            request_timeout: Duration::from_secs(300),
            multipart_ttl: Duration::from_secs(86400),
        }
    }
}

pub(crate) struct State {
    pub internal: bool,
    pub web_workers: Arc<Semaphore>,
    pub web_jobs: Arc<crate::multipart::web::Jobs>,
    pub storage: Arc<dyn ObjectService>,
    pub config: Config,
    pub quota: Arc<Quota>,
    pub workers: Arc<Semaphore>,
    pub read_workers: Arc<Semaphore>,
    md5_queue: md5_batch::Queue,
    pub closing: std::sync::atomic::AtomicBool,
    pub upload_locks: Vec<Arc<Mutex<CachePadded<()>>>>,
    pub create_lock: Arc<Mutex<()>>,
    pub native_cursors: std::sync::Mutex<(Option<String>, Option<String>, Option<String>)>,
    pub _workspace_lock: std::fs::File,
}

#[derive(Clone)]
pub struct Gateway {
    pub(crate) background: bool,
    pub(crate) state: Arc<State>,
}

impl contracts::puts::PutWorker for Gateway {
    fn run(&self, work: contracts::puts::PutWork) -> contracts::puts::PutFuture<'_, ()> {
        Box::pin(async move {
            let queued = crate::object::put_trace().then(std::time::Instant::now);
            self.blocking(move || {
                let started = queued.map(|_| std::time::Instant::now());
                work();
                if let Some((queued, started)) = queued.zip(started) {
                    eprintln!(
                        "s3_put_worker delay_us={} work_us={}",
                        (started - queued).as_micros(),
                        started.elapsed().as_micros(),
                    );
                }
                Ok(())
            })
            .await
            .map_err(|error| model::Error::OutcomeUnknown(error.to_string()))
        })
    }
}

impl Gateway {
    pub fn new(storage: Arc<dyn ObjectService>, config: Config) -> Result<Self> {
        Self::build(storage, config, false)
    }
    pub(crate) fn build(
        storage: Arc<dyn ObjectService>,
        config: Config,
        internal: bool,
    ) -> Result<Self> {
        if (!internal && config.buckets.is_empty() && config.bucket_directory.is_none())
            || config.buckets.len() > 128
            || !internal && config.credentials.is_empty() && config.credential_provider.is_none()
            || config.credentials.len() > 128
            || config.max_connections == 0
            || config.max_active_requests == 0
            || config.storage_workers == 0
            || config.storage_workers > 64
            || config.read_workers == 0
            || config.read_workers > 64
            || !(4096..=256 * 1024).contains(&config.stream_buffer_bytes)
            || !(1..=8).contains(&config.stream_buffer_count)
            || config.max_object_bytes == 0
            || config.max_object_bytes > i64::MAX as u64
            || config.max_spool_bytes < config.max_object_bytes
            || config.max_multipart_uploads == 0
            || config.request_timeout.is_zero()
            || config.multipart_ttl.is_zero()
        {
            return Err(Error::InvalidArgument(
                "invalid S3 limits, bucket map, or credential configuration",
            ));
        }
        for bucket in config.buckets.keys() {
            if !s3s::path::check_bucket_name(bucket) {
                return Err(Error::InvalidArgument("invalid S3 bucket name"));
            }
        }
        let mut access_keys = std::collections::BTreeSet::new();
        for credential in &config.credentials {
            if credential.access_key.is_empty()
                || credential.secret_key.is_empty()
                || credential.access_key.len() > 128
                || credential.secret_key.len() > 1024
                || !access_keys.insert(credential.access_key.clone())
                || credential.buckets.len() > 128
                || credential
                    .buckets
                    .iter()
                    .any(|bucket| !config.buckets.contains_key(bucket))
            {
                return Err(Error::InvalidArgument("invalid S3 credential grant"));
            }
        }
        if config.policies.len() > 128
            || config.policies.keys().any(|key| {
                key.len() > 128
                    || config.credential_provider.is_none() && !access_keys.contains(key)
            })
        {
            return Err(Error::InvalidArgument(
                "S3 policy refers to unknown credential",
            ));
        }
        std::fs::create_dir_all(config.multipart_dir.join("temporary"))?;
        if config.persistent_state.is_none() {
            std::fs::create_dir_all(config.multipart_dir.join("uploads"))?;
        }
        let lock = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(config.multipart_dir.join(".gateway.lock"))?;
        lock.try_lock()
            .map_err(|_| Error::Conflict("S3 workspace is already in use".to_owned()))?;
        if config.persistent_state.is_some()
            && config.multipart_dir.join("uploads").exists()
            && std::fs::read_dir(config.multipart_dir.join("uploads"))?
                .next()
                .is_some()
        {
            return Err(Error::Conflict(
                "reference multipart uploads require explicit migration before native mode"
                    .to_owned(),
            ));
        }
        // The workspace belongs to this gateway. Incomplete transient spools are never objects.
        for entry in std::fs::read_dir(config.multipart_dir.join("temporary"))? {
            let entry = entry?;
            if entry.file_type()?.is_file() {
                std::fs::remove_file(entry.path())?;
            }
        }
        let quota = Arc::new(Quota::open(&config.multipart_dir, config.max_spool_bytes)?);
        if let Some(persistent) = &config.persistent_state {
            let used = crate::multipart::native::initialize(persistent)?;
            quota
                .reserve(used)
                .map_err(|error| model::Error::Backend(Box::new(error)))?;
        }
        let workers = Arc::new(Semaphore::new(config.storage_workers));
        let read_workers = Arc::new(Semaphore::new(config.read_workers));
        Ok(Self {
            background: false,
            state: Arc::new(State {
                storage,
                internal,
                web_workers: Arc::new(Semaphore::new(1)),
                web_jobs: Arc::new(crate::multipart::web::Jobs::default()),
                config,
                quota,
                workers,
                read_workers,
                md5_queue: md5_batch::Queue::default(),
                closing: std::sync::atomic::AtomicBool::new(false),
                upload_locks: (0..64)
                    .map(|_| Arc::new(Mutex::new(CachePadded::new(()))))
                    .collect(),
                create_lock: Arc::new(Mutex::new(())),
                native_cursors: std::sync::Mutex::new((None, None, None)),
                _workspace_lock: lock,
            }),
        })
    }

    pub fn config(&self) -> &Config {
        &self.state.config
    }

    pub(crate) async fn blocking<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> S3Result<T> + Send + 'static,
    ) -> S3Result<T> {
        let trace = request_trace();
        let queue = trace.as_ref().map(|trace| trace.span(Stage::StorageQueue));
        let permit = self.acquire_worker(false).await?;
        drop(queue);
        let slot = request::storage_slot().await?;
        storage_task(move || {
            let _permit = permit;
            let _slot = slot;
            work()
        })
        .await
        .map_err(|_| s3s::s3_error!(InternalError))?
    }

    pub async fn serve(
        &self,
        listener: TcpListener,
        shutdown: impl Future<Output = ()> + Send,
    ) -> Result<()> {
        self.serve_with_middleware(listener, shutdown, None).await
    }

    pub async fn serve_with_middleware(
        &self,
        listener: TcpListener,
        shutdown: impl Future<Output = ()> + Send,
        middleware: Option<Arc<dyn HttpMiddleware>>,
    ) -> Result<()> {
        if self.state.internal {
            return Err(Error::InvalidArgument(
                "internal upload engine has no HTTP listener",
            ));
        }
        if self
            .state
            .closing
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return Err(Error::Conflict("S3 gateway is quiescing".into()));
        }
        let mut builder = S3ServiceBuilder::new(self.clone());
        if let Some(provider) = &self.state.config.credential_provider {
            builder.set_auth(crate::authentication::provider::Signer(provider.clone()));
        } else {
            let mut auth = s3s::auth::SimpleAuth::new();
            for grant in &self.state.config.credentials {
                auth.register(grant.access_key.clone(), grant.secret_key.clone().into());
            }
            builder.set_auth(auth);
        }
        builder.set_access(crate::authentication::Access(self.state.clone()));
        let mut config = s3s::config::S3Config::default();
        config.xml_max_body_size = 2 * 1024 * 1024;
        config.put_object_max_size = Some(self.state.config.max_object_bytes);
        config.aws_chunked_stream_max_chunk_size = 1024 * 1024;
        config.enable_sig_v2 = false;
        config.sig_v4_allowed_services = vec!["s3".to_owned()];
        config.allow_post_signature = false;
        builder.set_config(Arc::new(s3s::config::StaticConfigProvider::new(Arc::new(
            config,
        ))));
        let service = builder.build();
        let connections = Arc::new(Semaphore::new(self.state.config.max_connections));
        let requests = Arc::new(Semaphore::new(self.state.config.max_active_requests));
        let ingress = self
            .state
            .config
            .node_credits
            .as_ref()
            .filter(|_| self.state.config.staged_credits)
            .map(|credits| {
                Arc::new(Semaphore::new(
                    credits
                        .class_launch_capacity(Class::S3)
                        .min(self.state.config.max_active_requests),
                ))
            });
        let mut tasks = tokio::task::JoinSet::new();
        // Idle peers may reuse this many sockets; the existing active-request capacity remains
        // available for fresh clients. Never evict an idle socket after its response was sent.
        let reusable = Arc::new(Semaphore::new(
            self.state.config.max_connections.saturating_sub(
                self.state
                    .config
                    .max_active_requests
                    .min(self.state.config.max_connections),
            ),
        ));
        let (stopping, _) = tokio::sync::watch::channel(false);
        tokio::pin!(shutdown);
        let mut cleanup = tokio::time::interval(Duration::from_secs(60));
        let mut maintenance: Option<tokio::task::JoinHandle<S3Result<usize>>> = None;
        loop {
            tokio::select! {
                _ = &mut shutdown => break,
                _ = cleanup.tick() => {
                    if maintenance.as_ref().is_some_and(|task| task.is_finished())
                        && let Some(task) = maintenance.take()
                    {
                        report_cleanup(task.await);
                    }
                    // Background expiry must not stall accept or queue ahead of foreground work.
                    if maintenance.is_none()
                        && !self.state.closing.load(std::sync::atomic::Ordering::Acquire)
                        && self.state.workers.available_permits() == self.state.config.storage_workers
                        && let Ok(permit) = self.state.workers.clone().try_acquire_owned()
                    {
                        let state = self.state.clone();
                        maintenance = Some(tokio::task::spawn_blocking(move || {
                            let _permit = permit;
                            model::io::with_class(Class::Background, || crate::multipart::cleanup_state(&state))
                        }));
                    }
                }
                _ = tasks.join_next(), if !tasks.is_empty() => {},
                (socket, _) = streaming::net::accept_resilient(&listener), if tasks.len() < self.state.config.max_connections => {
                    let Ok(connection) = connections.clone().try_acquire_owned() else { drop(socket); continue; };
                    let service = service.clone();
                    let requests = requests.clone();
                    let timeout = self.state.config.request_timeout;
                    let reuse=reusable.clone().try_acquire_owned().ok();
                    let mut stopping = stopping.subscribe();
                    let credits = self.state.config.node_credits.clone();
                    let ingress = ingress.clone();
                    let middleware = middleware.clone();
                    let window = self.state.config.stream_buffer_bytes * self.state.config.stream_buffer_count;
                    tasks.spawn(async move {
                        let _connection = connection;
                        let rotating=reuse.is_none();
                        let _reuse=reuse;
                        let deadlines=deadline::Deadlines::new(timeout);
                        if rotating{deadlines.retire();}
                        let _lifetime=deadlines.connection_guard();
                        let request_deadlines=deadlines.clone();
                        let handler = hyper::service::service_fn(move |request: http::Request<hyper::body::Incoming>| {
                            let service = service.clone();
                            let requests = requests.clone();
                            let operation = match *request.method() {
                                http::Method::PUT => Operation::Put,
                                http::Method::GET | http::Method::HEAD => Operation::Get,
                                _ => Operation::Other,
                            };
                            let trace = Trace::begin(Class::S3, operation);
                            let token=request_deadlines.begin(trace.clone());
                            let request_deadlines=request_deadlines.clone();
                            let credits = credits.clone();
                            let ingress = ingress.clone();
                            let middleware = middleware.clone();
                            async move {
                                let decision = if let Some(mw) = &middleware {
                                    match mw.on_request(&RequestMeta::new(&request)) {
                                        Ok(decision) => decision,
                                        Err(err) => {
                                            return Ok::<_, s3s::HttpError>(
                                                deadline::ResponseBody::wrap(
                                                    err.into_http_response(),
                                                    token,
                                                    None,
                                                    None,
                                                ),
                                            );
                                        }
                                    }
                                } else {
                                    MiddlewareDecision::passthrough()
                                };
                                let single_put = request.method() == http::Method::PUT && request.uri().query().is_none();
                                let queued = (single_put && crate::object::put_trace()).then(tokio::time::Instant::now);
                                let permit=match tokio::time::timeout_at(token.at,requests.acquire_owned()).await {
                                    Ok(Ok(permit)) if tokio::time::Instant::now()<token.at=>permit,
                                    Ok(Err(_))=>return Ok::<_,s3s::HttpError>(deadline::ResponseBody::wrap(overload(),token,None,None)),
                                    _=>return Ok::<_,s3s::HttpError>(deadline::ResponseBody::wrap(timeout_response(),token,None,None)),
                                };
                                if let Some(trace) = &trace {
                                    trace.mark(Stage::HttpAdmitted);
                                }
                                let body = credits.as_ref().filter(|_| single_put)
                                    .and_then(|_| request.headers().get(http::header::CONTENT_LENGTH))
                                    .and_then(|value| value.to_str().ok()).and_then(|size| size.parse::<usize>().ok())
                                    .filter(|&size| size <= contracts::MAX_BUFFERED_PUT_BYTES);
                                let request_io = match request::admit(credits, ingress, body, window, token.at, trace).await {
                                    Ok(io) => io,
                                    Err(_) => return Ok::<_,s3s::HttpError>(deadline::ResponseBody::wrap(overload(),token,None,None)),
                                };
                                if let Some(io) = &request_io {
                                    token.hold_io(io.clone());
                                }
                                let timing = queued.map(|queued| {
                                    let admitted = tokio::time::Instant::now();
                                    (admitted, admitted - queued)
                                });
                                let call = service.call(request.map(Body::from));
                                let scope = decision.scope;
                                let response_headers = decision.response_headers;
                                let work = middleware::with_request_scope_async(scope, async {
                                    if single_put {
                                        crate::authentication::provider::PUT_SIGNING
                                            .scope(std::cell::RefCell::new(None), call).await
                                    } else {
                                        call.await
                                    }
                                });
                                let response=match tokio::time::timeout_at(token.at, async {
                                    if let Some(io) = request_io { request::IO.scope(io, work).await } else { work.await }
                                }).await {
                                    Ok(response) => response,
                                    Err(_) => Ok(timeout_response()),
                                };
                                response.map(|mut response|{
                                    let timing = timing.map(|(admitted, queued)| deadline::SlotTiming {
                                        admitted, queued, handler: admitted.elapsed(), status: response.status().as_u16(),
                                    });
                                    if !response_headers.is_empty()
                                        && (response.status().is_success() || response.status().is_redirection())
                                    {
                                        for (name, value) in response_headers {
                                            if let (Ok(hn), Ok(hv)) = (
                                                http::header::HeaderName::from_bytes(name.as_bytes()),
                                                http::HeaderValue::from_str(&value),
                                            ) {
                                                response.headers_mut().insert(hn, hv);
                                            }
                                        }
                                    }
                                    if request_deadlines.is_retiring(){response.headers_mut().insert(http::header::CONNECTION,http::HeaderValue::from_static("close"));}
                                    deadline::ResponseBody::wrap(response,token,Some(permit),timing)
                                })
                            }
                        });
                        let io = hyper_util::rt::TokioIo::new(deadline::Io::new(socket,deadlines.clone()));
                        let mut http = hyper::server::conn::http1::Builder::new();
                        http.max_buf_size(64 * 1024).max_headers(64)
                            .timer(hyper_util::rt::TokioTimer::new()).header_read_timeout(timeout);
                        let connection = http.serve_connection(io, handler);
                        tokio::pin!(connection);
                        tokio::select! {
                            result=&mut connection=>{let _=result;},
                            _=deadlines.expired()=>{},
                            _=deadlines.retired()=>{
                                connection.as_mut().graceful_shutdown();
                                tokio::select!{result=&mut connection=>{let _=result;},_=deadlines.expired()=>{}}
                            },
                            _=stopping.changed()=>{
                                connection.as_mut().graceful_shutdown();
                                tokio::select!{result=&mut connection=>{let _=result;},_=deadlines.expired()=>{}}
                            },
                        }
                    });
                }
            }
        }
        drop(listener);
        // Idle keep-alive connections close immediately; accepted requests finish their responses.
        let _ = stopping.send(true);
        if tokio::time::timeout(self.state.config.request_timeout, async {
            while tasks.join_next().await.is_some() {}
        })
        .await
        .is_err()
        {
            tasks.abort_all();
            while tasks.join_next().await.is_some() {}
        }
        if let Some(mut task) = maintenance {
            match tokio::time::timeout(self.state.config.request_timeout, &mut task).await {
                Ok(result) => report_cleanup(result),
                Err(_) => {
                    // A started scan keeps its permit; quiesce waits for actual completion.
                    task.abort();
                    eprintln!(
                        "S3 multipart cleanup exceeded shutdown wait; awaiting worker quiescence"
                    );
                }
            }
        }
        Ok(())
    }
}

fn report_cleanup(result: std::result::Result<S3Result<usize>, tokio::task::JoinError>) {
    match result {
        Ok(Ok(_)) => {}
        Ok(Err(error)) => eprintln!("S3 multipart cleanup failed: {error}"),
        Err(_) => eprintln!("S3 multipart cleanup worker failed"),
    }
}

fn static_xml_error(status: http::StatusCode, body: &'static str) -> http::Response<Body> {
    let mut response = http::Response::new(Body::from(bytes::Bytes::from_static(body.as_bytes())));
    *response.status_mut() = status;
    response.headers_mut().insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("application/xml"),
    );
    response.headers_mut().insert(
        http::header::CONNECTION,
        http::HeaderValue::from_static("close"),
    );
    response
}

fn overload() -> http::Response<Body> {
    static_xml_error(
        http::StatusCode::SERVICE_UNAVAILABLE,
        "<Error><Code>SlowDown</Code><Message>Request capacity exceeded</Message></Error>",
    )
}
fn timeout_response() -> http::Response<Body> {
    static_xml_error(
        http::StatusCode::REQUEST_TIMEOUT,
        "<Error><Code>RequestTimeout</Code></Error>",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upload_locks_are_cache_line_padded() {
        assert!(std::mem::align_of::<Mutex<CachePadded<()>>>() >= model::CACHE_LINE_ALIGN);
        assert!(std::mem::size_of::<Mutex<CachePadded<()>>>() >= model::CACHE_LINE_ALIGN);
    }
}
