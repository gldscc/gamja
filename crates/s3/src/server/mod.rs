mod config;
mod deadline;
mod http;
mod lifecycle;
mod md5_batch;
mod middleware;
mod request;
mod router;
pub(crate) mod staging;
pub(crate) mod util;

pub use config::{Config, Credential, MemoryReserve, PersistentState, PutMemoryReserve};
pub use middleware::{
    HttpMiddleware, MiddlewareDecision, MiddlewareError, RequestMeta, RequestScope,
    current_request_scope, with_request_scope_async, with_request_scope_sync,
};

use std::sync::Arc;

use contracts::ObjectService;
use model::{
    CachePadded, Result,
    io::{
        Class,
        trace::{Stage, with_trace},
    },
};
use s3s::S3Result;
use tokio::sync::{Mutex, Semaphore};

pub(crate) use request::{hold as hold_request, trace as request_trace};
pub(crate) use staging::{Quota, StagedBody};
pub(crate) use util::{internal, random_id, safe_id};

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
    pub cleanup_cursors: std::sync::Mutex<(Option<String>, Option<String>, Option<String>)>,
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
        config::validate(&config, internal)?;
        let (lock, quota) = config::prepare_workspace(&config)?;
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
                cleanup_cursors: std::sync::Mutex::new((None, None, None)),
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
