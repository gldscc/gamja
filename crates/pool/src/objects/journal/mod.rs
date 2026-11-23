//! Native S3 publication and bounded recovery projection.
pub mod approval;
mod checkpoint;
pub(crate) use checkpoint::JointFiles;
pub use checkpoint::{CheckpointReadiness, ObjectCheckpointSelection};
mod entry;
mod publish;
mod ready;
mod service;

use crate::{Objects, blob::NativeBlob};
use contracts::ObjectService;
use entry::{Entry, MAX_DESCRIPTOR_BYTES, corrupt};
use metadata::MetadataStore;
use model::*;
use std::{
    collections::VecDeque,
    fs::{self, File},
    path::Path,
    sync::{
        Arc, Condvar, Mutex, MutexGuard, OnceLock, RwLock,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};
use volume::{
    Store,
    budget::MemoryLease,
    journal::{SLOTS, Shard},
};

const SHARDS: usize = 2;
const DIRECT_SHARDS: [u16; SHARDS] = [2, 3];
const RUN_BYTES: u64 = 512 << 20;
const RECYCLE_BYTES: u64 = 256 << 20;
const RECORD_BOUND: u64 = (contracts::MAX_BUFFERED_PUT_BYTES + MAX_DESCRIPTOR_BYTES) as u64;
const WAIT: Duration = Duration::from_secs(2);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct S3JournalLaneProgress {
    pub durable_proof_sequence: u64,
    pub checkpointed_proof_sequence: u64,
    pub pending_objects: usize,
}

fn check_condition(condition: ObjectCondition, current: Option<&ObjectInfo>) -> Result<()> {
    match condition {
        ObjectCondition::Missing if current.is_some() => {
            return Err(Error::Conflict("object exists".into()));
        }
        ObjectCondition::Version(version)
            if current.is_none_or(|current| current.version != version) =>
        {
            return Err(Error::Conflict("object version changed".into()));
        }
        _ => {}
    }
    Ok(())
}

struct Log {
    shard: Shard,
    publisher: Mutex<()>,
    pending: Mutex<VecDeque<Entry>>,
    changed: Condvar,
    readers: AtomicUsize,
    ready: ready::Ready,
}
impl Log {
    fn empty(shard: Shard) -> Self {
        Self {
            shard,
            publisher: Mutex::new(()),
            pending: Mutex::new(VecDeque::with_capacity(SLOTS as usize)),
            changed: Condvar::new(),
            readers: AtomicUsize::new(0),
            ready: ready::Ready::default(),
        }
    }

    fn open(shard: Shard, index: usize, direct: bool) -> Result<Self> {
        if shard.is_segmented() != direct {
            return Err(corrupt("Native S3 shard payload format differs from Pool"));
        }
        let mut log = Self::empty(shard);
        let pending = log.pending.get_mut().unwrap();
        log.shard.visit_pending(|record| {
            for entry in Entry::decode(record)?.into_iter().flatten() {
                if Journal::index(entry.key_hash) != index || pending.len() == SLOTS as usize {
                    return Err(corrupt("Native S3 journal index bounds differ"));
                }
                pending.push_back(entry);
            }
            Ok(())
        })?;
        Ok(log)
    }

    fn publish(&self) -> Result<MutexGuard<'_, ()>> {
        self.publisher
            .lock()
            .map_err(|_| corrupt("Native S3 publisher lock poisoned"))
    }

    fn entries(&self) -> Result<MutexGuard<'_, VecDeque<Entry>>> {
        let pending = self
            .pending
            .lock()
            .map_err(|_| corrupt("Native S3 journal index poisoned"))?;
        self.shard.healthy()?;
        Ok(pending)
    }
}

pub(crate) struct Journal {
    store: Arc<Store>,
    metadata: Arc<MetadataStore>,
    blob: Arc<NativeBlob>,
    objects: Arc<Objects>,
    logs: [Log; SHARDS],
    exclusive: RwLock<()>,
    projector: Mutex<()>,
    wake: OnceLock<Box<dyn Fn() + Send + Sync>>,
    trace: bool,
    inline_reuse: AtomicBool,
    inline_reuse_objects: AtomicU64,
    inline_reuse_proofs: AtomicU64,
    _memory: MemoryLease,
}

impl Journal {
    /// Register retained payload addresses without opening an old publisher.
    pub(crate) fn attach_checkpointed_payload(directory: &Path, store: &Arc<Store>) -> Result<()> {
        for (index, id) in DIRECT_SHARDS.into_iter().enumerate() {
            let shard = Shard::open_checkpointed(
                &directory.join(index.to_string()),
                store.clone(),
                id,
                Entry::verify_payload,
            )?;
            if !shard.is_segmented() {
                return Err(corrupt("retained S3 payload is not segmented"));
            }
        }
        Ok(())
    }

    pub(crate) fn create_direct(
        anchor: &Path,
        store: Arc<Store>,
        metadata: Arc<MetadataStore>,
        blob: Arc<NativeBlob>,
        objects: Arc<Objects>,
        bind: impl FnOnce(&mut volume::Transaction<'_>, &Path) -> Result<()>,
    ) -> Result<Self> {
        let memory = Self::reserve_logs(&store)?;
        let [first, second] = Shard::create_segmented_pair_with_binding(
            anchor,
            store.clone(),
            DIRECT_SHARDS,
            Entry::verify_payload,
            bind,
        )?;
        let logs = [Log::empty(first), Log::empty(second)];
        Ok(Self::with_logs(
            store, metadata, blob, objects, logs, memory,
        ))
    }

    pub(crate) fn open(
        directory: &Path,
        create: bool,
        direct: bool,
        store: Arc<Store>,
        metadata: Arc<MetadataStore>,
        blob: Arc<NativeBlob>,
        objects: Arc<Objects>,
    ) -> Result<Self> {
        Self::open_mode(
            directory, create, direct, store, metadata, blob, objects, false,
        )
    }

    pub(crate) fn open_checkpointed(
        directory: &Path,
        store: Arc<Store>,
        metadata: Arc<MetadataStore>,
        blob: Arc<NativeBlob>,
        objects: Arc<Objects>,
    ) -> Result<Self> {
        Self::open_mode(directory, false, true, store, metadata, blob, objects, true)
    }

    fn open_mode(
        directory: &Path,
        create: bool,
        direct: bool,
        store: Arc<Store>,
        metadata: Arc<MetadataStore>,
        blob: Arc<NativeBlob>,
        objects: Arc<Objects>,
        checkpointed: bool,
    ) -> Result<Self> {
        if create {
            match fs::create_dir(directory) {
                Ok(()) => {
                    File::open(
                        directory
                            .parent()
                            .filter(|p| !p.as_os_str().is_empty())
                            .unwrap_or(Path::new(".")),
                    )?
                    .sync_all()?;
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e.into()),
            }
        }
        let memory = Self::reserve_logs(&store)?;
        let open = |index: usize| {
            let path = directory.join(index.to_string());
            let id = if direct {
                DIRECT_SHARDS[index]
            } else {
                index as u16
            };
            let shard = if checkpointed {
                Shard::open_checkpointed(&path, store.clone(), id, Entry::verify_payload)?
            } else if create && !Shard::has_binding(&store, id)? {
                Shard::create_segmented_with_frame_verifier(
                    &path,
                    store.clone(),
                    id,
                    Entry::verify_payload,
                )?
            } else {
                Shard::open_with_frame_verifier(&path, store.clone(), id, Entry::verify_payload)?
            };
            Log::open(shard, index, direct)
        };
        let logs = [open(0)?, open(1)?];
        Ok(Self::with_logs(
            store, metadata, blob, objects, logs, memory,
        ))
    }

    fn reserve_logs(store: &Store) -> Result<MemoryLease> {
        store.reserve_memory((size_of::<Entry>() * SLOTS as usize + 1024) * SHARDS)
    }

    fn with_logs(
        store: Arc<Store>,
        metadata: Arc<MetadataStore>,
        blob: Arc<NativeBlob>,
        objects: Arc<Objects>,
        logs: [Log; SHARDS],
        memory: MemoryLease,
    ) -> Self {
        Self {
            store,
            metadata,
            blob,
            objects,
            logs,
            exclusive: RwLock::new(()),
            projector: Mutex::new(()),
            wake: OnceLock::new(),
            trace: std::env::var_os("GAMJA_S3_PUT_TRACE").is_some(),
            inline_reuse: AtomicBool::new(false),
            inline_reuse_objects: AtomicU64::new(0),
            inline_reuse_proofs: AtomicU64::new(0),
            _memory: memory,
        }
    }

    pub(crate) fn is_direct(&self) -> bool {
        self.logs[0].shard.is_segmented()
    }

    pub(crate) fn enable_inline_reuse(&self) -> Result<()> {
        if !self.is_direct() {
            return Err(Error::InvalidArgument(
                "inline S3 reuse requires a direct journal",
            ));
        }
        self.inline_reuse.store(true, Ordering::Relaxed);
        Ok(())
    }

    pub(crate) fn inline_reuse_metrics(&self) -> (u64, u64) {
        (
            self.inline_reuse_objects.load(Ordering::Relaxed),
            self.inline_reuse_proofs.load(Ordering::Relaxed),
        )
    }

    pub(crate) fn lane_progress(&self) -> [Option<S3JournalLaneProgress>; SHARDS] {
        self.logs.each_ref().map(|log| {
            let pending = log.pending.try_lock().ok()?;
            let (durable, checkpointed) = log.shard.try_publication_sequences()?;
            let pending_objects = pending
                .iter()
                .filter(|entry| {
                    let sequence = entry.approved.sequence();
                    sequence > checkpointed && sequence <= durable
                })
                .count();
            Some(S3JournalLaneProgress {
                durable_proof_sequence: durable,
                checkpointed_proof_sequence: checkpointed,
                pending_objects,
            })
        })
    }

    pub(crate) fn fence(&self) {
        for log in &self.logs {
            let _pending = log
                .pending
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            log.shard.fence();
            log.changed.notify_all();
        }
    }

    pub(crate) fn reclaim_segments(
        &self,
        maintenance: &volume::Maintenance<'_>,
        keep: &mut dyn FnMut(volume::Address) -> Result<bool>,
    ) -> Result<u64> {
        let mut removed = 0;
        for log in &self.logs {
            removed += log.shard.reclaim_segments(maintenance, keep)?;
        }
        Ok(removed)
    }

    pub(crate) fn set_waker(&self, wake: impl Fn() + Send + Sync + 'static) -> Result<()> {
        self.wake
            .set(Box::new(wake))
            .map_err(|_| Error::Conflict("Native S3 journal projector already attached".into()))
    }

    fn wake(&self) {
        if let Some(wake) = self.wake.get() {
            wake();
        }
    }

    fn index(hash: [u8; 32]) -> usize {
        (hash[0] as usize) % SHARDS
    }

    pub(crate) fn service(
        self: Arc<Self>,
        base: Arc<dyn ObjectService>,
        threshold: usize,
    ) -> Arc<dyn ObjectService> {
        let threshold = threshold.min(self.store.limits().max_transfer_bytes);
        Arc::new(service::Service {
            journal: self,
            base,
            threshold,
        })
    }

    fn access(&self) -> Result<std::sync::RwLockReadGuard<'_, ()>> {
        self.exclusive
            .read()
            .map_err(|_| corrupt("Native S3 maintenance lock poisoned"))
    }

    // Cross-key ordered operations and existing storage entry points see all accepted PUTs.
    pub(crate) fn barrier<T>(&self, operation: impl FnOnce() -> Result<T>) -> Result<T> {
        let _exclusive = self
            .exclusive
            .write()
            .map_err(|_| corrupt("Native S3 maintenance lock poisoned"))?;
        while self.checkpoint_step()? != 0 {}
        operation()
    }

    pub(crate) fn inspect_checkpointed<T>(&self, inspect: impl FnOnce() -> Result<T>) -> Result<T> {
        let _exclusive = self
            .exclusive
            .write()
            .map_err(|_| corrupt("Native S3 maintenance lock poisoned"))?;
        let _projector = self
            .projector
            .lock()
            .map_err(|_| corrupt("Native S3 projector lock poisoned"))?;
        for log in &self.logs {
            if !log.entries()?.is_empty() || log.shard.has_pending()? {
                return Err(Error::Conflict(
                    "object owner copy requires a checkpointed journal".into(),
                ));
            }
        }
        inspect()
    }

    fn current(
        &self,
        log: &Log,
        entries: &VecDeque<Entry>,
        hash: [u8; 32],
        dataset: DatasetId,
        key: &str,
    ) -> Result<Option<ObjectInfo>> {
        if let Some(entry) = entries.iter().rev().find(|entry| entry.key_hash == hash) {
            let entry::Descriptor { object, .. } = entry.describe(&log.shard, &self.store)?;
            if object.dataset_id != dataset || object.key != key {
                return Err(corrupt("Native S3 journal key identity collision"));
            }
            return Ok(Some(object));
        }
        match self.objects.head_object(dataset, key) {
            Ok(object) => Ok(Some(object)),
            Err(Error::NotFound) => Ok(None),
            Err(e) => Err(e),
        }
    }
}
