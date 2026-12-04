#![forbid(unsafe_code)]
//! WebDAV protocol over the native file-share port. No host paths or independent file copies.
mod filesystem;
mod locking;
mod request;
use auth::{
    user::storage::Storage,
    webdav::{Context, Service, Work},
};
use bytes::Bytes;
use contracts::StateStore;
use http_body_util::BodyExt;
use model::{Error, Result};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::sync::Semaphore;
#[derive(Clone)]
pub struct Config {
    pub max_file_bytes: u64,
    pub memory_reserve: Option<Arc<auth::MemoryReserve>>,
}
impl Default for Config {
    fn default() -> Self {
        Self {
            max_file_bytes: 1 << 40,
            memory_reserve: None,
        }
    }
}
struct State {
    files: Arc<dyn Storage>,
    records: Arc<dyn StateStore>,
    config: Config,
    requests: Arc<Semaphore>,
    workers: Arc<Semaphore>,
    transfers: Arc<Semaphore>,
    closing: AtomicBool,
    lock_mutation: Arc<tokio::sync::Mutex<()>>,
    operations: Arc<tokio::sync::RwLock<()>>,
    paths: Vec<Arc<tokio::sync::Mutex<()>>>,
}
#[derive(Clone)]
pub struct Gateway(Arc<State>);
impl Gateway {
    pub fn new(
        files: Arc<dyn Storage>,
        records: Arc<dyn StateStore>,
        config: Config,
    ) -> Result<Self> {
        if config.max_file_bytes == 0 || config.max_file_bytes > i64::MAX as u64 {
            return Err(Error::InvalidArgument("invalid DAV file limit".into()));
        }
        Ok(Self(Arc::new(State {
            files,
            records,
            config,
            requests: Arc::new(Semaphore::new(4)),
            workers: Arc::new(Semaphore::new(2)),
            transfers: Arc::new(Semaphore::new(2)),
            closing: AtomicBool::new(false),
            lock_mutation: Arc::new(tokio::sync::Mutex::new(())),
            operations: Arc::new(tokio::sync::RwLock::new(())),
            paths: (0..64)
                .map(|_| Arc::new(tokio::sync::Mutex::new(())))
                .collect(),
        })))
    }
}
impl State {
    async fn work<T: Send + 'static>(
        self: &Arc<Self>,
        job: impl FnOnce() -> Result<T> + Send + 'static,
    ) -> Result<T> {
        if self.closing.load(Ordering::Acquire) {
            return Err(Error::ResourceExhausted("DAV is draining".into()));
        }
        let permit = self
            .workers
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| Error::ResourceExhausted("DAV workers closed".into()))?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            job()
        })
        .await
        .map_err(|_| Error::ResourceExhausted("DAV worker failed".into()))?
    }
}
impl Service for Gateway {
    fn handle(&self, request: hyper::Request<hyper::body::Incoming>, context: Context) -> Work {
        let state = self.0.clone();
        Box::pin(async move { request::handle(state, request, context).await })
    }
    fn quiesce(
        &self,
        timeout: Duration,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send + '_>> {
        self.0.closing.store(true, Ordering::Release);
        Box::pin(async move {
            tokio::time::timeout(timeout, async {
                let _requests = self
                    .0
                    .requests
                    .clone()
                    .acquire_many_owned(4)
                    .await
                    .map_err(|_| Error::ResourceExhausted("DAV request lane closed".into()))?;
                let _transfers = self
                    .0
                    .transfers
                    .clone()
                    .acquire_many_owned(2)
                    .await
                    .map_err(|_| Error::ResourceExhausted("DAV transfer lane closed".into()))?;
                let _workers = self
                    .0
                    .workers
                    .clone()
                    .acquire_many_owned(2)
                    .await
                    .map_err(|_| Error::ResourceExhausted("DAV metadata lane closed".into()))?;
                Ok(())
            })
            .await
            .map_err(|_| Error::ResourceExhausted("DAV work did not drain".into()))?
        })
    }
}
fn response(status: u16, text: impl Into<Bytes>) -> auth::webdav::Reply {
    let mut r = hyper::Response::new(
        http_body_util::Full::new(text.into())
            .map_err(|e| match e {})
            .boxed_unsync(),
    );
    *r.status_mut() =
        http::StatusCode::from_u16(status).unwrap_or(http::StatusCode::INTERNAL_SERVER_ERROR);
    r.headers_mut().insert(
        "content-security-policy",
        http::HeaderValue::from_static(
            "sandbox; default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
        ),
    );
    r.headers_mut()
        .insert("cache-control", http::HeaderValue::from_static("no-store"));
    r
}
