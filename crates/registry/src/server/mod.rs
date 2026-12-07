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
use parking_lot::{Mutex, MutexGuard};
use std::{
    sync::{
        Arc,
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
    pub auth: Option<Arc<dyn Authorizer>>,
    pub workers: Arc<Semaphore>,
    pub requests: Arc<Semaphore>,
    pub memory: Arc<Semaphore>,
    /// Local in-flight bytes currently being received on this replica before durable commit.
    /// Authoritative cluster-wide staged quota lives in `StateStore` (`"control"`).
    inflight_bytes: AtomicU64,
    /// Bounded local spool-quota lease pre-reserved from `"control"` to avoid per-PATCH CAS contention.
    leased_spool_bytes: AtomicU64,
    spool_lease_lock: Mutex<()>,
    closed: AtomicBool,
    uploads: [CachePadded<Mutex<()>>; 64],
    repositories: [CachePadded<Mutex<()>>; 64],
    counter: Mutex<()>,
}

const DEFAULT_SPOOL_LEASE_BATCH_BYTES: u64 = 4 * 1024 * 1024;
const DEFAULT_SPOOL_LEASE_HIGH_WATER: u64 = 16 * 1024 * 1024;

impl State {
    fn shard(value: &str) -> usize {
        use sha2::Digest;
        usize::from(sha2::Sha256::digest(value.as_bytes())[0]) % 64
    }

    pub(crate) fn inflight_bytes(&self) -> u64 {
        self.inflight_bytes.load(Ordering::Acquire)
    }

    pub(crate) fn leased_spool_bytes(&self) -> u64 {
        self.leased_spool_bytes.load(Ordering::Acquire)
    }

    pub(crate) fn durable_spool_bytes(&self, control_bytes: u64) -> u64 {
        control_bytes.saturating_sub(self.leased_spool_bytes())
    }

    fn spool_lease_batch_bytes(&self) -> u64 {
        DEFAULT_SPOOL_LEASE_BATCH_BYTES.min((self.config.max_spool_bytes / 8).max(1))
    }

    fn spool_lease_high_water(&self) -> u64 {
        DEFAULT_SPOOL_LEASE_HIGH_WATER.min((self.config.max_spool_bytes / 2).max(1))
    }

    fn try_take_leased_spool(&self, bytes: u64) -> bool {
        self.leased_spool_bytes
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                cur.checked_sub(bytes)
            })
            .is_ok()
    }

    pub(crate) fn reserve_spool_quota(&self, bytes: u64) -> Result<()> {
        if bytes == 0 || self.try_take_leased_spool(bytes) {
            return Ok(());
        }
        let _refill = self.spool_lease_lock.lock();
        if self.try_take_leased_spool(bytes) {
            return Ok(());
        }
        let desired_batch = self.spool_lease_batch_bytes().max(bytes);
        let _counter = self.lock_counter();
        for _ in 0..8 {
            let (mut counters, raw) = storage::counters(self)?;
            let avail = self.config.max_spool_bytes.saturating_sub(counters.bytes);
            if avail < bytes {
                return Err(Error::busy());
            }
            let grant = desired_batch.min(avail).max(bytes);
            counters.bytes = counters.bytes.checked_add(grant).ok_or_else(Error::busy)?;
            let changes = [storage::change(
                "control".into(),
                Some(&raw),
                Some(storage::encoded(&counters)?),
            )];
            match self.records.apply(&changes) {
                Ok(()) => {
                    let remainder = grant - bytes;
                    if remainder > 0 {
                        self.leased_spool_bytes
                            .fetch_add(remainder, Ordering::AcqRel);
                    }
                    return Ok(());
                }
                Err(model::Error::Conflict(_)) => continue,
                Err(error) => return Err(error.into()),
            }
        }
        Err(Error::busy())
    }

    pub(crate) fn release_spool_quota(&self, bytes: u64) -> Result<()> {
        if bytes == 0 {
            return Ok(());
        }
        let prev = self.leased_spool_bytes.fetch_add(bytes, Ordering::AcqRel);
        let total = prev.saturating_add(bytes);
        let high_water = self.spool_lease_high_water();
        if total > high_water {
            let target = self.spool_lease_batch_bytes().min(high_water);
            self.flush_spool_lease_to(target)?;
        }
        Ok(())
    }

    pub(crate) fn flush_spool_lease(&self) -> Result<()> {
        self.flush_spool_lease_to(0)
    }

    fn flush_spool_lease_to(&self, target_keep: u64) -> Result<()> {
        let _refill = self.spool_lease_lock.lock();
        let mut returned = 0u64;
        let _ = self
            .leased_spool_bytes
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                let excess = cur.saturating_sub(target_keep);
                returned = excess;
                (excess > 0).then_some(cur - excess)
            });
        if returned == 0 {
            return Ok(());
        }
        let _counter = self.lock_counter();
        for _ in 0..8 {
            let (mut counters, raw) = match storage::counters(self) {
                Ok(loaded) => loaded,
                Err(err) => {
                    self.leased_spool_bytes
                        .fetch_add(returned, Ordering::AcqRel);
                    return Err(err);
                }
            };
            let Some(next_bytes) = counters.bytes.checked_sub(returned) else {
                self.leased_spool_bytes
                    .fetch_add(returned, Ordering::AcqRel);
                return Err(Error::new(500, "UNKNOWN", "spool lease quota underflow"));
            };
            counters.bytes = next_bytes;
            let encoded = match storage::encoded(&counters) {
                Ok(bytes) => bytes,
                Err(err) => {
                    self.leased_spool_bytes
                        .fetch_add(returned, Ordering::AcqRel);
                    return Err(err);
                }
            };
            let changes = [storage::change("control".into(), Some(&raw), Some(encoded))];
            match self.records.apply(&changes) {
                Ok(()) => return Ok(()),
                Err(model::Error::Conflict(_)) => continue,
                Err(error @ model::Error::OutcomeUnknown(_)) => return Err(error.into()),
                Err(error) => {
                    self.leased_spool_bytes
                        .fetch_add(returned, Ordering::AcqRel);
                    return Err(error.into());
                }
            }
        }
        self.leased_spool_bytes
            .fetch_add(returned, Ordering::AcqRel);
        Err(Error::busy())
    }

    pub(crate) fn try_reserve_inflight(&self, size: u64, limit: u64) -> Result<()> {
        self.inflight_bytes
            .try_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                used.checked_add(size).filter(|next| *next <= limit)
            })
            .map_err(|_| Error::busy())?;
        Ok(())
    }

    pub(crate) fn release_inflight(&self, size: u64) {
        if size > 0 {
            self.inflight_bytes.fetch_sub(size, Ordering::AcqRel);
        }
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub(crate) fn mark_closed(&self) {
        self.closed.store(true, Ordering::Release);
    }

    pub(crate) fn lock_upload(&self, upload_id: &str) -> MutexGuard<'_, ()> {
        self.uploads[Self::shard(upload_id)].lock()
    }

    pub(crate) fn lock_repository(&self, repo: &str) -> MutexGuard<'_, ()> {
        self.repositories[Self::shard(repo)].lock()
    }

    pub(crate) fn lock_counter(&self) -> MutexGuard<'_, ()> {
        self.counter.lock()
    }

    pub(crate) fn authorizer(&self) -> Result<&dyn Authorizer> {
        self.auth
            .as_deref()
            .ok_or_else(|| Error::new(403, "DENIED", "registry authorization unavailable"))
    }
}
#[derive(Clone)]
pub struct Gateway {
    pub(crate) state: Arc<State>,
}
pub(crate) struct Memory {
    pub _local: tokio::sync::OwnedSemaphorePermit,
    pub _external: Option<Box<dyn Send>>,
}

pub(crate) fn init_state(
    persistent_state: PersistentState,
    config: Config,
    auth: Option<Arc<dyn Authorizer>>,
) -> DomainResult<Arc<State>> {
    let PersistentState { objects, records } = persistent_state;
    config.validate()?;
    if records.load("control")?.is_none() {
        let bytes = serde_json::to_vec(&Counters::default()).map_err(model::Error::backend)?;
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
    Ok(Arc::new(State {
        workers: Arc::new(Semaphore::new(config.storage_workers)),
        requests: Arc::new(Semaphore::new(config.max_active_requests)),
        memory: Arc::new(Semaphore::new(config.manifest_memory_bytes)),
        objects,
        records,
        config,
        auth,
        inflight_bytes: AtomicU64::new(0),
        leased_spool_bytes: AtomicU64::new(0),
        spool_lease_lock: Mutex::new(()),
        closed: AtomicBool::new(false),
        uploads: std::array::from_fn(|_| CachePadded::new(Mutex::new(()))),
        repositories: std::array::from_fn(|_| CachePadded::new(Mutex::new(()))),
        counter: Mutex::new(()),
    }))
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
        Ok(Self {
            state: init_state(persistent_state, config, Some(auth))?,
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

    pub(crate) async fn work<T: Send + 'static>(
        &self,
        work: impl FnOnce(Arc<State>) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        if self.state.is_closed() {
            return Err(Error::busy());
        }
        let permit = self
            .state
            .workers
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| Error::busy())?;
        if self.state.is_closed() {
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

    #[doc(hidden)]
    pub fn leased_spool_bytes(&self) -> u64 {
        self.state.leased_spool_bytes()
    }
}

pub(crate) async fn manifest_bytes(body: Incoming, limit: usize) -> Result<Vec<u8>> {
    streaming::http::collect_limited_body(body, limit)
        .await
        .map(|bytes| bytes.to_vec())
        .map_err(|err| Error::new(err.request_status(), "SIZE_INVALID", err.message()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::{ObjectCondition, ObjectInfo, ObjectPage};
    use std::io::{Read, Write};

    struct NoopObjects;
    impl ObjectService for NoopObjects {
        fn head_object(&self, _: DatasetId, _: &str) -> DomainResult<ObjectInfo> {
            Err(model::Error::NotFound)
        }
        fn put_object(
            &self,
            _: DatasetId,
            _: &str,
            _: &mut dyn Read,
            _: ObjectCondition,
            _: &[u8],
        ) -> DomainResult<ObjectInfo> {
            Err(model::Error::NotFound)
        }
        fn get_range(&self, _: &ObjectInfo, _: u64, _: u64, _: &mut dyn Write) -> DomainResult<()> {
            Err(model::Error::NotFound)
        }
        fn delete_object(&self, _: DatasetId, _: &str, _: ObjectCondition) -> DomainResult<()> {
            Err(model::Error::NotFound)
        }
        fn list_objects(
            &self,
            _: DatasetId,
            _: &str,
            _: Option<&str>,
            _: usize,
        ) -> DomainResult<ObjectPage> {
            Err(model::Error::NotFound)
        }
        fn rename_object(&self, _: DatasetId, _: &str, _: &str) -> DomainResult<()> {
            Err(model::Error::NotFound)
        }
    }

    struct NoopRecords;
    impl StateStore for NoopRecords {
        fn load(&self, _: &str) -> DomainResult<Option<contracts::StateValue>> {
            Ok(None)
        }
        fn save(&self, _: &str, _: &[u8]) -> DomainResult<()> {
            Ok(())
        }
        fn remove(&self, _: &str) -> DomainResult<()> {
            Ok(())
        }
        fn list(&self, _: &str, _: Option<&str>, _: usize) -> DomainResult<contracts::StatePage> {
            Ok(contracts::StatePage {
                keys: Vec::new(),
                next_cursor: None,
            })
        }
        fn apply(&self, _: &[StateMutation]) -> DomainResult<()> {
            Ok(())
        }
    }

    fn test_state() -> State {
        let config = Config::stateless(DatasetId(1));
        State {
            workers: Arc::new(Semaphore::new(config.storage_workers)),
            requests: Arc::new(Semaphore::new(config.max_active_requests)),
            memory: Arc::new(Semaphore::new(config.manifest_memory_bytes)),
            objects: Arc::new(NoopObjects),
            records: Arc::new(NoopRecords),
            config,
            auth: None,
            inflight_bytes: AtomicU64::new(0),
            leased_spool_bytes: AtomicU64::new(0),
            spool_lease_lock: Mutex::new(()),
            closed: AtomicBool::new(false),
            uploads: std::array::from_fn(|_| CachePadded::new(Mutex::new(()))),
            repositories: std::array::from_fn(|_| CachePadded::new(Mutex::new(()))),
            counter: Mutex::new(()),
        }
    }

    #[test]
    fn registry_shard_locks_are_cache_line_padded() {
        assert_eq!(
            std::mem::align_of::<CachePadded<Mutex<()>>>(),
            model::CACHE_LINE_ALIGN
        );
        assert!(std::mem::size_of::<CachePadded<Mutex<()>>>() >= model::CACHE_LINE_ALIGN);
    }

    #[test]
    fn state_encapsulates_inflight_closed_and_sharded_locks() {
        let state = test_state();

        assert_eq!(state.inflight_bytes(), 0);
        state.try_reserve_inflight(64, 100).unwrap();
        assert_eq!(state.inflight_bytes(), 64);
        assert!(state.try_reserve_inflight(37, 100).is_err());
        assert_eq!(state.inflight_bytes(), 64);
        state.try_reserve_inflight(36, 100).unwrap();
        assert_eq!(state.inflight_bytes(), 100);
        state.release_inflight(0);
        assert_eq!(state.inflight_bytes(), 100);
        state.release_inflight(100);
        assert_eq!(state.inflight_bytes(), 0);

        assert!(!state.is_closed());
        state.mark_closed();
        assert!(state.is_closed());

        let _u = state.lock_upload("upload-1");
        let _r = state.lock_repository("org/app");
        let _c = state.lock_counter();
    }
}
