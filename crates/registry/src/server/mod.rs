mod router;
mod runtime;
pub(crate) mod spool;
use crate::{
    Authorizer,
    storage::{self, Counters},
    wire::{self, Error, Reply, Result},
};
use contracts::{ObjectService, StateCondition, StateMutation, StateStore};
use http_body_util::BodyExt;
use hyper::{Request, body::Incoming, service::service_fn};
use hyper_util::rt::{TokioIo, TokioTimer};
use model::{CachePadded, DatasetId, Result as DomainResult};
use std::{
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{net::TcpListener, sync::Semaphore};
mod config;
pub use config::{Config, MemoryReserve, PersistentState};
pub(crate) struct State {
    pub objects: Arc<dyn ObjectService>,
    pub records: Arc<dyn StateStore>,
    pub config: Config,
    pub auth: Arc<dyn Authorizer>,
    pub workers: Arc<Semaphore>,
    pub requests: Arc<Semaphore>,
    pub memory: Arc<Semaphore>,
    /// Local in-flight bytes currently being received on this replica before durable commit.
    /// Authoritative cluster-wide staged quota lives in `StateStore` (`"control"`).
    pub inflight_bytes: AtomicU64,
    pub closed: AtomicBool,
    pub uploads: [CachePadded<Mutex<()>>; 64],
    pub repositories: [CachePadded<Mutex<()>>; 64],
    pub cdc_chunks: [CachePadded<Mutex<()>>; 64],
    pub counter: Mutex<()>,
}
#[derive(Clone)]
pub struct Gateway {
    pub(crate) state: Arc<State>,
}
pub(crate) struct Memory {
    pub _local: tokio::sync::OwnedSemaphorePermit,
    pub _external: Option<Box<dyn Send>>,
}
impl Gateway {
    /// Construct a stateless OCI Distribution gateway backed by [`PersistentState`].
    /// Multiple gateway replicas may concurrently share the same [`PersistentState`] without
    /// local disk directories or lock files.
    pub fn with_persistent_state(
        persistent_state: PersistentState,
        config: Config,
        auth: Arc<dyn Authorizer>,
    ) -> DomainResult<Self> {
        let PersistentState { objects, records } = persistent_state;
        config.validate()?;
        if records.load("control")?.is_none() {
            let bytes = serde_json::to_vec(&Counters::default())
                .map_err(|e| model::Error::Backend(Box::new(e)))?;
            match records.apply(&[StateMutation {
                key: "control".into(),
                condition: StateCondition::Missing,
                value: Some(bytes),
            }]) {
                Ok(()) | Err(model::Error::Conflict(_)) => {}
                Err(error) => return Err(error),
            }
        }
        let raw = records
            .load("control")?
            .ok_or_else(|| model::Error::Corruption("registry control missing".into()))?;
        if raw.len() > 1024 {
            return Err(model::Error::Corruption(
                "oversized registry control".into(),
            ));
        }
        let counters: Counters = serde_json::from_slice(&raw)
            .map_err(|_| model::Error::Corruption("registry control invalid".into()))?;
        if counters.version != 1 {
            return Err(model::Error::Corruption(
                "unsupported registry control schema".into(),
            ));
        }
        if counters.uploads > config.max_uploads || counters.bytes > config.max_spool_bytes {
            return Err(model::Error::ResourceExhausted(
                "registry persisted quota exceeds configured limits".into(),
            ));
        }
        Ok(Self {
            state: Arc::new(State {
                workers: Arc::new(Semaphore::new(config.storage_workers)),
                requests: Arc::new(Semaphore::new(config.max_active_requests)),
                memory: Arc::new(Semaphore::new(config.manifest_memory_bytes)),
                objects,
                records,
                config,
                auth,
                inflight_bytes: AtomicU64::new(0),
                closed: AtomicBool::new(false),
                uploads: std::array::from_fn(|_| CachePadded::new(Mutex::new(()))),
                repositories: std::array::from_fn(|_| CachePadded::new(Mutex::new(()))),
                cdc_chunks: std::array::from_fn(|_| CachePadded::new(Mutex::new(()))),
                counter: Mutex::new(()),
            }),
        })
    }

    pub fn new(
        objects: Arc<dyn ObjectService>,
        records: Arc<dyn StateStore>,
        config: Config,
        auth: Arc<dyn Authorizer>,
    ) -> DomainResult<Self> {
        Self::with_persistent_state(PersistentState::new(objects, records), config, auth)
    }

    /// Bytes currently in flight on this gateway replica prior to durable commit.
    pub fn inflight_upload_bytes(&self) -> u64 {
        self.state.inflight_bytes.load(Ordering::Acquire)
    }
    pub(crate) async fn work<T: Send + 'static>(
        &self,
        work: impl FnOnce(Arc<State>) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        if self.state.closed.load(Ordering::Acquire) {
            return Err(Error::busy());
        }
        let permit = self
            .state
            .workers
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| Error::busy())?;
        if self.state.closed.load(Ordering::Acquire) {
            return Err(Error::busy());
        }
        let state = self.state.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            work(state)
        })
        .await
        .map_err(|_| Error::new(500, "UNKNOWN", "registry worker failed"))?
    }
    pub(crate) async fn json_memory(&self) -> Result<Memory> {
        self.json_memory_size(self.state.config.max_manifest_bytes * 4)
            .await
    }
    pub(crate) async fn json_memory_size(&self, size: usize) -> Result<Memory> {
        if size > self.state.config.manifest_memory_bytes {
            return Err(Error::busy());
        }
        let local = self
            .state
            .memory
            .clone()
            .acquire_many_owned(size as u32)
            .await
            .map_err(|_| Error::busy())?;
        let external = self
            .state
            .config
            .memory_reserve
            .as_ref()
            .map(|reserve| reserve(size))
            .transpose()?;
        Ok(Memory {
            _local: local,
            _external: external,
        })
    }
    pub(crate) fn location(&self, path: &str) -> String {
        self.state.config.public_origin.as_ref().map_or_else(
            || path.into(),
            |origin| format!("{}{path}", origin.trim_end_matches('/')),
        )
    }
}

pub(crate) fn shard(value: &str) -> usize {
    use sha2::Digest;
    usize::from(sha2::Sha256::digest(value.as_bytes())[0]) % 64
}
pub(crate) async fn manifest_bytes(body: Incoming, limit: usize) -> Result<Vec<u8>> {
    streaming::http::collect_limited_body(body, limit)
        .await
        .map(|bytes| bytes.to_vec())
        .map_err(|err| match err {
            streaming::http::BodyReadError::TooLarge => {
                Error::new(413, "SIZE_INVALID", "manifest too large")
            }
            streaming::http::BodyReadError::StreamFailed => {
                Error::new(400, "SIZE_INVALID", "incomplete manifest body")
            }
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_shard_locks_are_cache_line_padded() {
        assert_eq!(
            std::mem::align_of::<CachePadded<Mutex<()>>>(),
            model::CACHE_LINE_ALIGN
        );
        assert!(std::mem::size_of::<CachePadded<Mutex<()>>>() >= model::CACHE_LINE_ALIGN);
    }
}
