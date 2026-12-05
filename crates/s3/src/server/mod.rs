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

pub use config::{
    Config, Credential, MemoryReserve, PersistentState, PutMemoryReserve, S3AdmissionConfig,
    S3LimitsConfig, S3MultipartConfig, S3SecurityConfig,
};
pub use middleware::{
    HttpMiddleware, MiddlewareDecision, MiddlewareError, RequestMeta, RequestScope,
    current_request_scope, with_request_scope_async, with_request_scope_sync,
};

use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use contracts::ObjectService;
use model::{
    CachePadded, Result,
    io::{
        Class,
        trace::{Stage, with_trace},
    },
};
use s3s::S3Result;
use tokio::sync::{Mutex, MutexGuard, OwnedMutexGuard, Semaphore};

pub(crate) use middleware::capture_request_scope;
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

#[derive(Clone, Default, Debug, PartialEq, Eq)]
pub(crate) struct CleanupCursors {
    pub(crate) pending_intents: Option<String>,
    pub(crate) gc_jobs: Option<String>,
    pub(crate) ttl_uploads: Option<String>,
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
    closing: AtomicBool,
    upload_locks: Vec<Arc<Mutex<CachePadded<()>>>>,
    create_lock: Arc<Mutex<()>>,
    cleanup_cursors: parking_lot::Mutex<CleanupCursors>,
    _workspace_lock: std::fs::File,
}

impl State {
    fn upload_stripe(upload_id: &str) -> usize {
        upload_id.bytes().fold(0usize, |value, byte| {
            value.wrapping_mul(31).wrapping_add(byte as usize)
        }) % 64
    }

    pub(crate) fn is_closing(&self) -> bool {
        self.closing.load(Ordering::Acquire)
    }

    pub(crate) fn begin_closing(&self) {
        self.closing.store(true, Ordering::Release);
    }

    pub(crate) async fn lock_upload(&self, upload_id: &str) -> OwnedMutexGuard<CachePadded<()>> {
        self.upload_locks[Self::upload_stripe(upload_id)]
            .clone()
            .lock_owned()
            .await
    }

    pub(crate) fn try_lock_upload(
        &self,
        upload_id: &str,
    ) -> Option<MutexGuard<'_, CachePadded<()>>> {
        self.upload_locks[Self::upload_stripe(upload_id)]
            .try_lock()
            .ok()
    }

    pub(crate) async fn lock_upload_creation(&self) -> MutexGuard<'_, ()> {
        self.create_lock.lock().await
    }

    pub(crate) fn cleanup_cursors(&self) -> CleanupCursors {
        self.cleanup_cursors.lock().clone()
    }

    pub(crate) fn set_pending_intent_cursor(&self, cursor: Option<String>) {
        self.cleanup_cursors.lock().pending_intents = cursor;
    }

    pub(crate) fn set_gc_job_cursor(&self, cursor: Option<String>) {
        self.cleanup_cursors.lock().gc_jobs = cursor;
    }

    pub(crate) fn set_ttl_upload_cursor(&self, cursor: Option<String>) {
        self.cleanup_cursors.lock().ttl_uploads = cursor;
    }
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
                    model::log::info(
                        "s3_put_worker",
                        "completed",
                        &[
                            model::log::Field::u128("delay_us", (started - queued).as_micros()),
                            model::log::Field::u128("work_us", started.elapsed().as_micros()),
                        ],
                    );
                }
                Ok(())
            })
            .await
            .map_err(|error| model::Error::OutcomeUnknown(error.to_string().into()))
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
        let workers = Arc::new(Semaphore::new(config.limits.storage_workers));
        let read_workers = Arc::new(Semaphore::new(config.limits.read_workers));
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
                closing: AtomicBool::new(false),
                upload_locks: (0..64)
                    .map(|_| Arc::new(Mutex::new(CachePadded::new(()))))
                    .collect(),
                create_lock: Arc::new(Mutex::new(())),
                cleanup_cursors: parking_lot::Mutex::new(CleanupCursors::default()),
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

    #[tokio::test]
    async fn state_encapsulates_closing_locks_and_cleanup_cursors() {
        let dir = tempfile::tempdir().unwrap();
        let persistent = crate::test_support::in_memory_persistent_state();
        let storage = persistent.parts.clone();
        let cfg = Config::new(dir.path().to_owned(), persistent);
        let gw = Gateway::build(storage, cfg, true).unwrap();

        assert!(!gw.state.is_closing());
        gw.state.begin_closing();
        assert!(gw.state.is_closing());

        let guard = gw.state.lock_upload("upload-1").await;
        assert!(gw.state.try_lock_upload("upload-1").is_none());
        drop(guard);
        assert!(gw.state.try_lock_upload("upload-1").is_some());

        gw.state.set_pending_intent_cursor(Some("q/1".into()));
        gw.state.set_gc_job_cursor(Some("g/2".into()));
        gw.state.set_ttl_upload_cursor(Some("t/3".into()));
        assert_eq!(
            gw.state.cleanup_cursors(),
            CleanupCursors {
                pending_intents: Some("q/1".into()),
                gc_jobs: Some("g/2".into()),
                ttl_uploads: Some("t/3".into()),
            }
        );
    }
}
