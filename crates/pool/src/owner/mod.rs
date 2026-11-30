use crate::blob::NativeBlob;
use metadata::MetadataStore;
use model::{CachePadded, DatasetId, Error, Result, RwLockExt};
use std::{
    borrow::Borrow,
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, RwLock, Weak,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use volume::{Limits, Store, device::Group};

pub mod files_approval;
mod files_move;
pub(crate) mod format;
mod object_copy;
mod offline;
mod shared_approval;
mod sparse_copy;
use format::{FORMAT, FORMAT_KEY};
pub use offline::OfflinePool;
pub use shared_approval::SharedPool;

pub type Files = filesystem::FileSystem<MetadataStore, NativeBlob>;
pub type Objects = storage::Storage<Arc<MetadataStore>, Arc<NativeBlob>>;
pub(crate) type FilesApprovalFactory =
    Arc<dyn Fn(DatasetId) -> Arc<dyn filesystem::FilesApproval> + Send + Sync>;

pub(crate) fn checkpoint_batch_limit(store: &Store) -> usize {
    16usize
        .min(store.limits().max_write_operations.saturating_sub(3))
        .max(1)
}

const REGISTRY_SHARDS: usize = 16;
const REGISTRY_SHARD_MASK: usize = REGISTRY_SHARDS - 1;
const MAX_REGISTERED_ENTRIES: usize = 128;

#[inline]
fn dataset_shard(dataset: DatasetId) -> usize {
    ((dataset.0 as usize) ^ ((dataset.0 >> 16) as usize)) & REGISTRY_SHARD_MASK
}

#[inline]
fn scope_shard(scope: &str) -> usize {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in scope.as_bytes() {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    (hash as usize) & REGISTRY_SHARD_MASK
}

struct SlotReservation<'a> {
    count: &'a AtomicUsize,
    committed: bool,
}

impl SlotReservation<'_> {
    fn commit(&mut self) {
        self.committed = true;
    }
}

impl Drop for SlotReservation<'_> {
    fn drop(&mut self) {
        if !self.committed {
            self.count.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

type RegistryShard<K, V> = CachePadded<RwLock<BTreeMap<K, Weak<V>>>>;

struct ShardedWeakRegistry<K, V> {
    shards: [RegistryShard<K, V>; REGISTRY_SHARDS],
    count: AtomicUsize,
    limit: usize,
}

impl<K: Ord, V> ShardedWeakRegistry<K, V> {
    fn new(limit: usize) -> Self {
        Self {
            shards: std::array::from_fn(|_| CachePadded::new(RwLock::new(BTreeMap::new()))),
            count: AtomicUsize::new(0),
            limit,
        }
    }

    fn get_cached<Q>(&self, shard_idx: usize, key: &Q) -> Option<Arc<V>>
    where
        K: Borrow<Q> + Ord,
        Q: Ord + ?Sized,
    {
        self.shards[shard_idx]
            .read_or_recover()
            .get(key)
            .and_then(Weak::upgrade)
    }

    fn prune_shard(&self, shard: &mut BTreeMap<K, Weak<V>>) -> usize {
        let before = shard.len();
        shard.retain(|_, entry| entry.strong_count() != 0);
        let pruned = before - shard.len();
        if pruned > 0 {
            self.count.fetch_sub(pruned, Ordering::AcqRel);
        }
        pruned
    }

    fn try_reserve_slot(&self) -> Option<SlotReservation<'_>> {
        let mut current = self.count.load(Ordering::Acquire);
        loop {
            if current >= self.limit {
                return None;
            }
            match self.count.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(SlotReservation {
                        count: &self.count,
                        committed: false,
                    });
                }
                Err(actual) => current = actual,
            }
        }
    }

    fn sweep_dead_entries(&self) -> bool {
        let mut pruned = 0usize;
        for shard in &self.shards {
            let mut guard = shard.write_or_recover();
            pruned += self.prune_shard(&mut guard);
        }
        pruned > 0 || self.count.load(Ordering::Acquire) < self.limit
    }

    fn get_or_insert_with<Q>(
        &self,
        shard_idx: usize,
        key: &Q,
        to_owned: impl FnOnce(&Q) -> K,
        limit_err: &'static str,
        build: impl FnOnce() -> Result<Arc<V>>,
    ) -> Result<Arc<V>>
    where
        K: Borrow<Q> + Ord,
        Q: Ord + ?Sized,
    {
        let (mut shard, mut slot) = loop {
            let mut shard = self.shards[shard_idx].write_or_recover();
            if let Some(existing) = shard.get(key).and_then(Weak::upgrade) {
                return Ok(existing);
            }
            self.prune_shard(&mut shard);
            if let Some(slot) = self.try_reserve_slot() {
                break (shard, slot);
            }
            drop(shard);
            if !self.sweep_dead_entries() {
                return Err(Error::ResourceExhausted(limit_err.into()));
            }
        };
        let value = build()?;
        shard.insert(to_owned(key), Arc::downgrade(&value));
        slot.commit();
        Ok(value)
    }
}

/// One embedded owner. Every service role uses namespaces in this exact same raw COW root.
pub struct Pool {
    pub(crate) store: Arc<Store>,
    pub(crate) metadata: Arc<MetadataStore>,
    pub(crate) blob: Arc<NativeBlob>,
    pub(crate) objects: Arc<Objects>,
    system_objects: Arc<Objects>,
    default_user_objects: Arc<dyn contracts::ObjectService>,
    zero_threshold_user_objects: Arc<dyn contracts::ObjectService>,
    protocol_service: Arc<dyn contracts::ObjectService>,
    files: ShardedWeakRegistry<DatasetId, Files>,
    files_approval: Mutex<Option<FilesApprovalFactory>>,
    records: ShardedWeakRegistry<String, crate::protocol::Records>,
    explicit_approval_dir: Option<PathBuf>,
}

impl Pool {
    pub fn create_image(path: impl AsRef<Path>, capacity: u64, limits: Limits) -> Result<Self> {
        Self::create_image_with_approval(path, capacity, None, limits)
    }

    pub fn create_image_with_approval(
        path: impl AsRef<Path>,
        capacity: u64,
        approval_dir: Option<&Path>,
        limits: Limits,
    ) -> Result<Self> {
        let explicit_approval_dir = approval_dir
            .map(|dir| shared_approval::validate_explicit_approval_dir(dir, false))
            .transpose()?;
        Self::initialize(
            Group::create_image(path, capacity)?,
            explicit_approval_dir,
            limits,
        )
    }

    /// Destructive raw-device formatting is explicit; callers must obtain operator authorization.
    pub fn format_device(
        path: impl AsRef<Path>,
        approval_dir: &Path,
        limits: Limits,
    ) -> Result<Self> {
        let explicit_approval_dir = Some(shared_approval::validate_explicit_approval_dir(
            approval_dir,
            false,
        )?);
        Self::initialize(Group::format_raw(path)?, explicit_approval_dir, limits)
    }

    pub fn format_device_if_blank(
        path: impl AsRef<Path>,
        approval_dir: &Path,
        limits: Limits,
    ) -> Result<Self> {
        let explicit_approval_dir = Some(shared_approval::validate_explicit_approval_dir(
            approval_dir,
            false,
        )?);
        Self::initialize(
            Group::format_raw_if_blank(path)?,
            explicit_approval_dir,
            limits,
        )
    }

    fn initialize(
        group: Group,
        explicit_approval_dir: Option<PathBuf>,
        limits: Limits,
    ) -> Result<Self> {
        let pool = Self::initialize_store(group, explicit_approval_dir, limits)?;
        let lanes = pool.bind_to_shared()?;
        drop(lanes);
        Ok(pool)
    }

    pub(crate) fn initialize_store(
        group: Group,
        explicit_approval_dir: Option<PathBuf>,
        limits: Limits,
    ) -> Result<Self> {
        if group.root().is_some() {
            return Err(Error::Conflict(
                "volume already contains application data".into(),
            ));
        }
        let store = Arc::new(Store::new(group, limits)?);
        let blob = Arc::new(NativeBlob::initialize(Arc::clone(&store))?);
        let allocator = Arc::clone(&blob) as Arc<dyn contracts::OperationAllocator>;
        let metadata = Arc::new(
            MetadataStore::initialize(kv::Database::raw(Arc::clone(&store), b"metadata")?)?
                .with_operation_allocator(Arc::clone(&allocator)),
        );
        let system_metadata = Arc::new(
            MetadataStore::initialize(kv::Database::raw(Arc::clone(&store), b"system_metadata")?)?
                .with_operation_allocator(allocator),
        );
        store.transaction(|tx| tx.put(FORMAT_KEY, FORMAT))?;
        Ok(Self::from_components(
            store,
            blob,
            metadata,
            system_metadata,
            explicit_approval_dir,
        ))
    }

    /// Open a settled regular-image Pool for direct COW tests and benchmarks.
    /// Fails closed if `BINDING` is missing or any uncheckpointed approval remains.
    pub fn open(paths: &[PathBuf], limits: Limits) -> Result<Self> {
        Self::open_with_approval(paths, None, limits)
    }

    /// Open a settled Pool with an optional explicit approval directory.
    /// Fails closed if `BINDING` is missing, approval lanes are missing, or approvals are unsettled.
    pub fn open_with_approval(
        paths: &[PathBuf],
        approval_dir: Option<&Path>,
        limits: Limits,
    ) -> Result<Self> {
        let store = Self::open_store(Group::open(paths)?, limits)?;
        if !Self::has_shared_binding_in(&store)? {
            return Err(Error::Conflict(
                "Pool has no shared approval binding".into(),
            ));
        }
        let pool = Self::from_open_store(store, approval_dir)?;
        let instance = pool.shared_binding()?;
        let lanes = pool.open_settled_lanes(instance)?;
        drop(lanes);
        pool.reconcile_publication_outbox()?;
        Ok(pool)
    }

    pub(crate) fn open_store(group: Group, limits: Limits) -> Result<Arc<Store>> {
        let store = Arc::new(Store::new(group, limits)?);
        format::check(store.get(FORMAT_KEY)?.as_deref())?;
        Ok(store)
    }

    pub(crate) fn from_open_store(store: Arc<Store>, approval_dir: Option<&Path>) -> Result<Self> {
        let explicit_approval_dir = approval_dir
            .map(|dir| shared_approval::validate_explicit_approval_dir(dir, true))
            .transpose()?;
        let blob = Arc::new(NativeBlob::open(Arc::clone(&store))?);
        let allocator = Arc::clone(&blob) as Arc<dyn contracts::OperationAllocator>;
        let metadata = Arc::new(
            MetadataStore::open_database(kv::Database::raw(Arc::clone(&store), b"metadata")?)?
                .with_operation_allocator(Arc::clone(&allocator)),
        );
        let system_metadata = Arc::new(
            MetadataStore::open_database(kv::Database::raw(
                Arc::clone(&store),
                b"system_metadata",
            )?)?
            .with_operation_allocator(allocator),
        );
        Ok(Self::from_components(
            store,
            blob,
            metadata,
            system_metadata,
            explicit_approval_dir,
        ))
    }

    fn from_components(
        store: Arc<Store>,
        blob: Arc<NativeBlob>,
        metadata: Arc<MetadataStore>,
        system_metadata: Arc<MetadataStore>,
        explicit_approval_dir: Option<PathBuf>,
    ) -> Self {
        let objects = Arc::new(storage::Storage::new(
            Arc::clone(&metadata),
            Arc::clone(&blob),
        ));
        let system_objects = Arc::new(storage::Storage::new(
            Arc::clone(&system_metadata),
            Arc::clone(&blob),
        ));
        let default_user_objects = Self::build_user_service(
            &objects,
            &metadata,
            &blob,
            crate::DEFAULT_SMALL_OBJECT_THRESHOLD_BYTES,
        );
        let zero_threshold_user_objects = Self::build_user_service(&objects, &metadata, &blob, 0);
        let protocol_service: Arc<dyn contracts::ObjectService> =
            Arc::new(crate::objects::SmallObjects::new(
                Arc::clone(&system_objects),
                system_metadata,
                Arc::clone(&blob),
                64 * 1024,
                false,
            ));
        Self {
            store,
            metadata,
            blob,
            objects,
            system_objects,
            default_user_objects,
            zero_threshold_user_objects,
            protocol_service,
            files: ShardedWeakRegistry::new(MAX_REGISTERED_ENTRIES),
            files_approval: Mutex::new(None),
            records: ShardedWeakRegistry::new(MAX_REGISTERED_ENTRIES),
            explicit_approval_dir,
        }
    }

    pub(crate) fn reconcile_publication_outbox(&self) -> Result<()> {
        for role in [self.objects.as_ref(), self.system_objects.as_ref()] {
            let mut recovered = 0usize;
            loop {
                let batch = role.reconcile_outbox(contracts::MAX_DECISION_BATCH)?;
                if batch.scanned == 0 {
                    break;
                }
                recovered = recovered.checked_add(batch.scanned).ok_or_else(|| {
                    Error::Corruption("decision outbox recovery count overflow".into())
                })?;
                if recovered > contracts::MAX_DECISION_OUTBOX {
                    return Err(Error::Corruption(
                        "decision outbox recovery exceeded capacity".into(),
                    ));
                }
            }
        }
        Ok(())
    }

    fn control_image_sidecar_path(
        &self,
        suffix: &str,
        raw_device_error: &'static str,
    ) -> Result<PathBuf> {
        let control = self
            .stats()?
            .devices
            .into_iter()
            .find(|device| device.id == 0)
            .ok_or_else(|| Error::Corruption("missing native Pool control member".into()))?;
        if !control.image {
            return Err(Error::InvalidArgument(raw_device_error));
        }
        let mut directory = control.path.canonicalize()?.into_os_string();
        directory.push(suffix);
        Ok(PathBuf::from(directory))
    }

    pub fn id(&self) -> [u8; 16] {
        self.store.id()
    }

    pub fn raw_store(&self) -> Arc<Store> {
        Arc::clone(&self.store)
    }

    pub fn objects(&self) -> Arc<Objects> {
        Arc::clone(&self.objects)
    }

    /// Open the block view on the same storage engine used by Objects and Files.
    pub fn block_owner(
        &self,
        shard: contracts::routing::ShardId,
    ) -> crate::block::NativeBlockShard {
        crate::block::NativeBlockShard::new(Arc::clone(&self.store), shard)
    }

    /// Ordinary user PUTs up to 1 MiB are eligible for atomic publication by default.
    pub fn user_objects(&self) -> Arc<dyn contracts::ObjectService> {
        Arc::clone(&self.default_user_objects)
    }

    /// Embedded-only threshold: 0 keeps the generic durable streaming path; at most 1 MiB.
    pub fn user_objects_with_threshold(
        &self,
        threshold: usize,
    ) -> Result<Arc<dyn contracts::ObjectService>> {
        match threshold {
            0 => Ok(Arc::clone(&self.zero_threshold_user_objects)),
            crate::DEFAULT_SMALL_OBJECT_THRESHOLD_BYTES => {
                Ok(Arc::clone(&self.default_user_objects))
            }
            _ if threshold > crate::blob::MAX_SMALL_BYTES => Err(Error::InvalidArgument(
                "small-object threshold exceeds native 1 MiB encoding bound",
            )),
            _ => Ok(Self::build_user_service(
                &self.objects,
                &self.metadata,
                &self.blob,
                threshold,
            )),
        }
    }

    fn build_user_service(
        objects: &Arc<Objects>,
        metadata: &Arc<MetadataStore>,
        blob: &Arc<NativeBlob>,
        threshold: usize,
    ) -> Arc<dyn contracts::ObjectService> {
        let service: Arc<dyn contracts::ObjectService> = if threshold == 0 {
            Arc::clone(objects) as Arc<dyn contracts::ObjectService>
        } else {
            Arc::new(crate::objects::SmallObjects::new(
                Arc::clone(objects),
                Arc::clone(metadata),
                Arc::clone(blob),
                threshold,
                true,
            ))
        };
        Arc::new(crate::protocol::UserObjects(service))
    }

    pub fn protocol_objects(&self, scope: &str) -> Result<Arc<dyn contracts::ObjectService>> {
        Ok(Arc::new(crate::protocol::ScopedObjects::new(
            Arc::clone(&self.protocol_service),
            scope,
        )?))
    }

    pub fn tenant_protocol_objects(
        &self,
        scope: &str,
    ) -> Result<Arc<dyn contracts::ObjectService>> {
        Ok(Arc::new(crate::protocol::ScopedObjects::tenant(
            Arc::clone(&self.protocol_service),
            scope,
        )?))
    }

    pub fn protocol_records(&self, scope: &str) -> Result<Arc<dyn contracts::StateStore>> {
        let shard = scope_shard(scope);
        if let Some(records) = self.records.get_cached(shard, scope) {
            return Ok(records);
        }
        let records = self.records.get_or_insert_with(
            shard,
            scope,
            str::to_owned,
            "protocol scope limit reached",
            || {
                Ok(Arc::new(crate::protocol::Records::new(
                    Arc::clone(&self.store),
                    self.protocol_objects(&format!("records-{scope}"))?,
                    scope,
                )?))
            },
        )?;
        Ok(records)
    }

    pub fn metadata(&self) -> Arc<MetadataStore> {
        Arc::clone(&self.metadata)
    }

    pub fn blob(&self) -> Arc<NativeBlob> {
        Arc::clone(&self.blob)
    }

    pub fn projection_store(&self) -> crate::projection::ProjectionStore {
        crate::projection::ProjectionStore::new(Arc::clone(&self.store), Arc::clone(&self.blob))
    }

    pub fn worm_lock_store(&self) -> crate::backup::WormLockStore {
        crate::backup::WormLockStore::new(Arc::clone(&self.store))
    }

    pub fn checkpoint(&self) -> Result<u64> {
        self.store.checkpoint()
    }

    pub fn drain(&self, timeout: Duration) -> Result<u64> {
        self.store.drain(timeout)
    }

    pub fn join_image(&self, path: impl AsRef<Path>, capacity: u64) -> Result<u32> {
        self.store.join_image(path, capacity)
    }

    pub fn join_device(&self, path: impl AsRef<Path>) -> Result<u32> {
        self.store.join_device(path)
    }

    pub fn grow_image(&self, device: u32, capacity: u64) -> Result<u64> {
        self.store.grow_image(device, capacity)
    }

    pub fn grow_device(&self, device: u32) -> Result<u64> {
        self.store.grow_device(device)
    }

    pub fn stats(&self) -> Result<volume::device::Stats> {
        self.store.stats()
    }

    pub fn validate_device_replacement(&self, device: u32) -> Result<()> {
        if device == 0 && self.explicit_approval_dir.is_none() {
            return Err(Error::Conflict(
                "control member replacement requires an explicit approval_directory".into(),
            ));
        }
        Ok(())
    }

    /// Replace a member after the Pool has drained. Path-bound roles still own their devices.
    pub fn replace_device(
        &self,
        device: u32,
        target: impl AsRef<Path>,
        image_capacity: Option<u64>,
        progress: impl FnMut(u64, u64) -> Result<()>,
    ) -> Result<volume::device::ReplacementStats> {
        self.validate_device_replacement(device)?;
        self.store.maintenance(|maintenance| {
            let _memory = maintenance.reserve_memory(3 * 1024 * 1024)?;
            maintenance
                .group()
                .replace_device(device, target, image_capacity, progress)
        })
    }

    /// Read the registration without opening or initializing a Files dataset.
    pub fn contains_filesystem(&self, dataset: DatasetId) -> Result<bool> {
        if dataset == crate::SYSTEM_DATASET {
            return Err(Error::InvalidArgument(
                "dataset is reserved for protocol state",
            ));
        }
        let key = crate::filesystem::catalogue_key(dataset);
        crate::filesystem::read_registration(self.store.get(&key)?.as_deref())
    }

    pub fn files_port(
        &self,
        dataset: DatasetId,
        create: bool,
    ) -> Result<Arc<dyn contracts::files::FilesPort>> {
        Ok(self.filesystem(dataset, create)?)
    }

    pub fn filesystem(&self, dataset: DatasetId, create: bool) -> Result<Arc<Files>> {
        if dataset == crate::SYSTEM_DATASET {
            return Err(Error::InvalidArgument(
                "dataset is reserved for protocol state",
            ));
        }
        self.check_files_move(dataset)?;
        let shard = dataset_shard(dataset);
        if let Some(existing) = self.files.get_cached(shard, &dataset) {
            return Ok(existing);
        }
        let approval_factory = self
            .files_approval
            .lock()
            .map_err(|_| {
                Error::ResourceExhausted("filesystem approval registry is poisoned".into())
            })?
            .as_ref()
            .map(Arc::clone);
        self.files.get_or_insert_with(
            shard,
            &dataset,
            |&id| id,
            "configured filesystem limit reached",
            || {
                let namespace = crate::filesystem::namespace(dataset);
                let key = crate::filesystem::catalogue_key(dataset);
                let exists = self.contains_filesystem(dataset)?;
                if !exists && !create {
                    return Err(Error::NotFound);
                }
                let database = kv::Database::raw(Arc::clone(&self.store), &namespace)?;
                let filesystem = if exists {
                    Files::open_database(
                        database,
                        dataset,
                        Arc::clone(&self.metadata),
                        Arc::clone(&self.blob),
                    )
                } else {
                    Files::initialize_with_commit(
                        database,
                        dataset,
                        Arc::clone(&self.metadata),
                        Arc::clone(&self.blob),
                        |tx| {
                            tx.with_native(|raw| raw.put(&key, crate::filesystem::REGISTRATION))
                                .map_err(filesystem::model::Error::from)
                        },
                    )
                }
                .map_err(|e| Error::Backend(Box::new(e)))?;
                let filesystem = filesystem
                    .with_atomic_writer(Arc::new(crate::filesystem::Blocks(Arc::clone(&self.blob))))
                    .map_err(|e| Error::Backend(Box::new(e)))?
                    .with_native_reads(
                        NativeBlob::read_range_at,
                        |blob, snapshot, receipt| {
                            let head = blob
                                .store()
                                .reserve_memory(size_of::<filesystem::model::Attributes>())?;
                            blob.pinned_body(snapshot, receipt, head, false)
                        },
                        NativeBlob::read_frames_at,
                    );
                let filesystem = if let Some(factory) = approval_factory {
                    filesystem.with_approval(factory(dataset))
                } else {
                    filesystem
                };
                Ok(Arc::new(filesystem))
            },
        )
    }

    /// Install a `Weak<Runtime>`-backed factory so `Pool::filesystem` attaches `FilesApproval`
    /// without forming any `Arc<Runtime>` reference cycle.
    pub(crate) fn set_files_approval_factory(&self, factory: FilesApprovalFactory) -> Result<()> {
        let mut slot = self.files_approval.lock().map_err(|_| {
            Error::ResourceExhausted("filesystem approval registry is poisoned".into())
        })?;
        *slot = Some(factory);
        Ok(())
    }

    /// A live checkpoint checks the move fence inside its admitted writer.
    pub(crate) fn filesystem_for_checkpoint(&self, dataset: DatasetId) -> Result<Arc<Files>> {
        match self.files.get_cached(dataset_shard(dataset), &dataset) {
            Some(files) => Ok(files),
            None => self.filesystem(dataset, false),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    #[test]
    fn concurrent_filesystem_and_protocol_records_reads_share_cached_instances() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let pool = Arc::new(Pool::create_image(
            dir.path().join("owner.img"),
            64 << 20,
            Limits::default(),
        )?);
        let ds = DatasetId(11);
        let initial_files = pool.filesystem(ds, true)?;
        let initial_records = pool.protocol_records("nfs")?;

        let barrier = std::sync::Barrier::new(8);
        thread::scope(|scope| -> Result<()> {
            let mut handles = Vec::with_capacity(8);
            for _ in 0..8 {
                let pool = Arc::clone(&pool);
                let initial_files = Arc::clone(&initial_files);
                let initial_records = Arc::clone(&initial_records);
                let barrier = &barrier;
                handles.push(scope.spawn(move || -> Result<()> {
                    barrier.wait();
                    for _ in 0..16 {
                        let fs = pool.filesystem(ds, false)?;
                        assert!(Arc::ptr_eq(&fs, &initial_files));
                        let cp = pool.filesystem_for_checkpoint(ds)?;
                        assert!(Arc::ptr_eq(&cp, &initial_files));
                        let rec = pool.protocol_records("nfs")?;
                        assert!(Arc::ptr_eq(&rec, &initial_records));
                    }
                    Ok(())
                }));
            }
            for h in handles {
                h.join().expect("owner concurrent read worker panicked")?;
            }
            Ok(())
        })?;
        Ok(())
    }

    #[test]
    fn sharded_weak_registry_aligns_shards_enforces_cap_and_sweeps_dropped_entries() -> Result<()> {
        assert_eq!(
            std::mem::align_of::<RegistryShard<DatasetId, Files>>(),
            model::CACHE_LINE_ALIGN
        );
        assert_eq!(
            std::mem::align_of::<RegistryShard<String, crate::protocol::Records>>(),
            model::CACHE_LINE_ALIGN
        );

        let registry: ShardedWeakRegistry<u64, u64> =
            ShardedWeakRegistry::new(MAX_REGISTERED_ENTRIES);
        let mut pinned = Vec::with_capacity(MAX_REGISTERED_ENTRIES);
        let mut shards_hit = std::collections::BTreeSet::new();
        for key in 0..MAX_REGISTERED_ENTRIES as u64 {
            let shard = dataset_shard(DatasetId(key));
            shards_hit.insert(shard);
            let val = registry.get_or_insert_with(
                shard,
                &key,
                |&k| k,
                "registry limit reached",
                || Ok(Arc::new(key)),
            )?;
            pinned.push(val);
        }
        assert_eq!(shards_hit.len(), REGISTRY_SHARDS);

        // 129th simultaneous live entry must fail with ResourceExhausted.
        let overflow_key = MAX_REGISTERED_ENTRIES as u64;
        let err = registry
            .get_or_insert_with(
                dataset_shard(DatasetId(overflow_key)),
                &overflow_key,
                |&k| k,
                "registry limit reached",
                || Ok(Arc::new(overflow_key)),
            )
            .unwrap_err();
        assert!(matches!(err, Error::ResourceExhausted(_)));

        // Drop a few entries from different shards; sweep must reclaim capacity for new keys.
        pinned.drain(0..4);
        for extra in overflow_key..overflow_key + 4 {
            let val = registry.get_or_insert_with(
                dataset_shard(DatasetId(extra)),
                &extra,
                |&k| k,
                "registry limit reached",
                || Ok(Arc::new(extra)),
            )?;
            pinned.push(val);
        }
        assert_eq!(
            registry.count.load(Ordering::Acquire),
            MAX_REGISTERED_ENTRIES
        );
        Ok(())
    }
}
