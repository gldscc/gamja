use crate::blob::NativeBlob;
use metadata::MetadataStore;
use model::{DatasetId, Error, Result};
use std::{
    collections::BTreeMap,
    ffi::OsStr,
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, OnceLock, Weak},
    time::Duration,
};
use volume::{Limits, Store, device::Group};

pub mod files_approval;
mod files_journal;
mod files_move;
mod files_write;
pub(crate) mod format;
mod object_copy;
mod shared_approval;
use format::{FORMAT_KEY, PoolFormat};
pub use shared_approval::SharedPool;

pub type Files = filesystem::FileSystem<MetadataStore, NativeBlob>;
pub type Objects = storage::Storage<Arc<MetadataStore>, Arc<NativeBlob>>;
const JOURNAL_PATH: &[u8] = b"\x80pool/s3-journal-path";

#[derive(Clone, Copy, PartialEq, Eq)]
enum OpenMode {
    Serve,
    LogicalMaintenance,
    PhysicalMaintenance,
}

/// One embedded owner. Every service role uses namespaces in this exact same raw COW root.
pub struct Pool {
    pub(crate) store: Arc<Store>,
    pub(crate) metadata: Arc<MetadataStore>,
    pub(crate) system_metadata: Arc<MetadataStore>,
    pub(crate) blob: Arc<NativeBlob>,
    pub(crate) objects: Arc<Objects>,
    journal: OnceLock<Arc<crate::objects::journal::Journal>>,
    files_journal: Option<Arc<files_journal::FilesJournal>>,
    files: Mutex<BTreeMap<DatasetId, Weak<Files>>>,
    records: Mutex<BTreeMap<String, Weak<crate::protocol::Records>>>,
}

impl Pool {
    pub fn create_image(path: impl AsRef<Path>, capacity: u64, limits: Limits) -> Result<Self> {
        Self::initialize(Group::create_image(path, capacity)?, limits)
    }
    pub fn create_image_with_banked_witnesses(
        path: impl AsRef<Path>,
        capacity: u64,
        limits: Limits,
    ) -> Result<Self> {
        Self::initialize(
            Group::create_image_with_banked_witnesses(path, capacity)?,
            limits,
        )
    }
    pub fn create_image_with_packed_tree_pages(
        path: impl AsRef<Path>,
        capacity: u64,
        limits: Limits,
    ) -> Result<Self> {
        Self::initialize(
            Group::create_image_with_packed_tree_pages(path, capacity)?,
            limits,
        )
    }
    /// Destructive raw-device formatting is explicit; callers must obtain operator authorization.
    pub fn format_device(path: impl AsRef<Path>, limits: Limits) -> Result<Self> {
        Self::initialize(Group::format_raw(path)?, limits)
    }
    pub fn format_device_if_blank(path: impl AsRef<Path>, limits: Limits) -> Result<Self> {
        Self::initialize(Group::format_raw_if_blank(path)?, limits)
    }
    fn initialize(group: Group, limits: Limits) -> Result<Self> {
        if group.root().is_some() {
            return Err(Error::Conflict(
                "volume already contains application data".into(),
            ));
        }
        let store = Arc::new(Store::new(group, limits)?);
        let blob = Arc::new(NativeBlob::initialize(store.clone())?);
        let metadata = Arc::new(
            MetadataStore::initialize(kv::Database::raw(store.clone(), b"metadata")?)?
                .with_operation_allocator(blob.clone()),
        );
        let system_metadata = Arc::new(
            MetadataStore::initialize(kv::Database::raw(store.clone(), b"system_metadata")?)?
                .with_operation_allocator(blob.clone()),
        );
        store.transaction(|tx| tx.put(FORMAT_KEY, PoolFormat::Base.encoded()))?;
        let objects = Arc::new(storage::Storage::new(metadata.clone(), blob.clone()));
        Ok(Self {
            store,
            metadata,
            system_metadata,
            blob,
            objects,
            journal: OnceLock::new(),
            files_journal: None,
            files: Mutex::new(BTreeMap::new()),
            records: Mutex::new(BTreeMap::new()),
        })
    }
    pub fn open(paths: &[PathBuf], limits: Limits) -> Result<Self> {
        Self::open_roles(paths, limits, OpenMode::Serve, None)
    }

    /// Check Group and journal backings before replaying an offline move participant.
    pub fn open_for_store_move(
        paths: &[PathBuf],
        limits: Limits,
        approved: Option<&std::collections::BTreeSet<String>>,
    ) -> Result<Self> {
        Self::open_roles(paths, limits, OpenMode::Serve, approved)
    }

    /// Read committed Pool metadata before an offline operation without applying recovery.
    pub fn open_for_inspection(paths: &[PathBuf], limits: Limits) -> Result<Self> {
        let (store, format) = Self::open_store(Group::open_without_repair(paths)?, limits)?;
        Self::require_legacy_open(format)?;
        Self::from_open_store(store)
    }

    /// Logical GC requires the sealed objects and their deduplication roots to be projected.
    pub fn open_for_maintenance(paths: &[PathBuf], limits: Limits) -> Result<Self> {
        let pool = Self::open_roles(paths, limits, OpenMode::LogicalMaintenance, None)?;
        pool.drain(Duration::from_secs(60))?;
        Ok(pool)
    }

    /// A full pool may need growth or an index-preserving sweep before journal replay can run.
    /// This owner is permanently drained and logical GC rejects outstanding publication records.
    pub fn open_for_physical_maintenance(paths: &[PathBuf], limits: Limits) -> Result<Self> {
        let pool = Self::open_roles(paths, limits, OpenMode::PhysicalMaintenance, None)?;
        pool.store.drain(Duration::from_secs(60))?;
        Ok(pool)
    }

    fn open_store(group: Group, limits: Limits) -> Result<(Arc<Store>, PoolFormat)> {
        let store = Arc::new(Store::new(group, limits)?);
        let format = PoolFormat::read(store.get(FORMAT_KEY)?.as_deref())?;
        Ok((store, format))
    }

    fn from_open_store(store: Arc<Store>) -> Result<Self> {
        Self::from_store_with_metadata(store, MetadataStore::open_database)
    }

    fn from_store_with_metadata(
        store: Arc<Store>,
        open_metadata: impl Fn(kv::Database) -> Result<MetadataStore>,
    ) -> Result<Self> {
        let blob = Arc::new(NativeBlob::open(store.clone())?);
        let metadata = Arc::new(
            open_metadata(kv::Database::raw(store.clone(), b"metadata")?)?
                .with_operation_allocator(blob.clone()),
        );
        let system_metadata = Arc::new(
            open_metadata(kv::Database::raw(store.clone(), b"system_metadata")?)?
                .with_operation_allocator(blob.clone()),
        );
        let objects = Arc::new(storage::Storage::new(metadata.clone(), blob.clone()));
        Ok(Self {
            store,
            metadata,
            system_metadata,
            blob,
            objects,
            journal: OnceLock::new(),
            files_journal: None,
            files: Mutex::new(BTreeMap::new()),
            records: Mutex::new(BTreeMap::new()),
        })
    }

    fn open_roles(
        paths: &[PathBuf],
        limits: Limits,
        mode: OpenMode,
        approved: Option<&std::collections::BTreeSet<String>>,
    ) -> Result<Self> {
        let (store, format) = Self::open_store(Group::open(paths)?, limits)?;
        Self::require_legacy_open(format)?;
        if let Some(approved) = approved {
            store.approve_backings(approved)?;
        }
        Self::open_legacy_roles(store, format, mode)
    }

    fn open_legacy_roles(store: Arc<Store>, format: PoolFormat, mode: OpenMode) -> Result<Self> {
        Self::require_legacy_open(format)?;
        let mut pool = Self::from_open_store(store)?;
        pool.restore_legacy_journals(format, mode != OpenMode::PhysicalMaintenance)?;
        if mode == OpenMode::Serve {
            pool.reconcile_publication_outbox()?;
        }
        Ok(pool)
    }

    fn restore_legacy_journals(&mut self, format: PoolFormat, replay: bool) -> Result<()> {
        self.files_journal = files_journal::open_bound(self, format)?;
        self.load_object_journal(format)?;
        if replay {
            self.replay_files_journal()?;
            if let Some(journal) = self.journal.get() {
                journal.barrier(|| Ok(()))?;
            }
        }
        Ok(())
    }

    fn reconcile_publication_outbox(&self) -> Result<()> {
        let system = storage::Storage::new(self.system_metadata.clone(), self.blob.clone());
        for role in [self.objects.as_ref(), &system] {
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

    fn load_object_journal(&self, format: PoolFormat) -> Result<()> {
        if let Some(direct) = format.s3_journal() {
            let path = self.saved_journal_path()?;
            self.install_journal(self.open_journal(&path, false, direct)?)?;
        }
        Ok(())
    }
    /// Must be called before publishing any object service handles.
    pub fn enable_object_journal(&mut self) -> Result<()> {
        let format = PoolFormat::direct_s3(
            self.files_journal
                .as_ref()
                .map(|files| files.replay_enabled),
        );
        let journal = if let Some(journal) = self.journal.get() {
            if journal.is_direct() {
                return Ok(());
            }
            // The old format remains authoritative until its backlog is projected and
            // both new shard bindings have reached disk.
            journal.barrier(|| journal.recycle())?;
            let path = self.saved_journal_path()?.join("direct");
            let journal = self.open_journal(&path, true, true)?;
            self.store
                .transaction(|tx| Self::bind_object_journal(tx, &path, format))?;
            journal
        } else {
            let previous = PoolFormat::read(self.store.get(FORMAT_KEY)?.as_deref())?;
            Self::require_legacy_open(previous)?;
            if previous.s3_journal().is_some() || self.store.get(JOURNAL_PATH)?.is_some() {
                return Err(Error::Conflict(
                    "Pool already has a saved S3 journal".into(),
                ));
            }
            let anchor = self.control_image_sidecar_path(
                ".s3-journal",
                "Native S3 journal requires a regular control image",
            )?;
            Arc::new(crate::objects::journal::Journal::create_direct(
                &anchor,
                self.store.clone(),
                self.metadata.clone(),
                self.blob.clone(),
                self.objects.clone(),
                |tx, path| {
                    if PoolFormat::read(tx.get(FORMAT_KEY)?.as_deref())? != previous
                        || tx.get(JOURNAL_PATH)?.is_some()
                    {
                        return Err(Error::Conflict("Pool S3 journal binding changed".into()));
                    }
                    Self::bind_object_journal(tx, path, format)
                },
            )?)
        };
        self.journal.take();
        self.install_journal(journal)
    }

    fn bind_object_journal(
        tx: &mut volume::Transaction<'_>,
        path: &Path,
        format: PoolFormat,
    ) -> Result<()> {
        tx.put(JOURNAL_PATH, path.as_os_str().as_bytes())?;
        tx.put(FORMAT_KEY, format.encoded())
    }

    pub fn enable_object_inline_reuse(&self) -> Result<()> {
        self.journal
            .get()
            .ok_or(Error::InvalidArgument(
                "Native S3 journal is not provisioned",
            ))?
            .enable_inline_reuse()
    }

    pub fn s3_inline_reuse_metrics(&self) -> Option<(u64, u64)> {
        self.journal
            .get()
            .map(|journal| journal.inline_reuse_metrics())
    }

    /// Sample primary S3 journal lanes independently without waiting for their publishers.
    pub fn s3_journal_progress(&self) -> Option<[Option<crate::S3JournalLaneProgress>; 2]> {
        self.journal.get().map(|journal| journal.lane_progress())
    }

    pub(crate) fn saved_journal_path(&self) -> Result<PathBuf> {
        let value = self
            .store
            .get(JOURNAL_PATH)?
            .ok_or_else(|| Error::Corruption("missing durable Native S3 journal path".into()))?;
        let path = Path::new(OsStr::from_bytes(&value));
        if !path.is_absolute() {
            return Err(Error::Corruption(
                "Native S3 journal path is not absolute".into(),
            ));
        }
        Ok(path.to_owned())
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

    fn open_journal(
        &self,
        directory: &Path,
        create: bool,
        direct: bool,
    ) -> Result<Arc<crate::objects::journal::Journal>> {
        let journal = crate::objects::journal::Journal::open(
            directory,
            create,
            direct,
            self.store.clone(),
            self.metadata.clone(),
            self.blob.clone(),
            self.objects.clone(),
        )?;
        Ok(Arc::new(journal))
    }

    fn install_journal(&self, journal: Arc<crate::objects::journal::Journal>) -> Result<()> {
        self.journal
            .set(journal)
            .map_err(|_| Error::Conflict("Native S3 journal already open".into()))
    }

    pub fn has_object_journal(&self) -> bool {
        self.journal.get().is_some()
    }

    /// Prevent further object approvals on this Pool until recovery reopens it.
    pub fn fence_object_journal(&self) {
        if let Some(journal) = self.journal.get() {
            journal.fence();
        }
    }

    pub(crate) fn reclaim_journal_segments(
        &self,
        maintenance: &volume::Maintenance<'_>,
        keep: &mut dyn FnMut(volume::Address) -> Result<bool>,
    ) -> Result<u64> {
        let object = self
            .journal
            .get()
            .map_or(Ok(0), |journal| journal.reclaim_segments(maintenance, keep))?;
        let files = self.files_journal.as_ref().map_or(Ok(0), |journal| {
            journal.shard.reclaim_segments(maintenance, keep)
        })?;
        Ok(object + files)
    }

    pub(crate) fn has_pending_object_journal(&self) -> Result<bool> {
        self.journal
            .get()
            .map_or(Ok(false), |journal| journal.has_pending())
    }

    pub(crate) fn has_pending_files_journal(&self) -> Result<bool> {
        self.files_journal
            .as_ref()
            .map_or(Ok(false), |journal| journal.shard.has_pending())
    }

    fn replay_files_journal(&self) -> Result<()> {
        self.files_journal
            .as_ref()
            .map_or(Ok(()), |journal| journal.replay(self))
    }

    pub fn set_files_journal_waker(&self, wake: impl Fn() + Send + Sync + 'static) -> Result<()> {
        self.files_journal
            .as_ref()
            .ok_or(Error::InvalidArgument("Files journal is not provisioned"))?
            .set_waker(wake)
    }

    pub fn files_checkpoint_ready(&self) -> Result<bool> {
        self.files_journal
            .as_ref()
            .map_or(Ok(false), |journal| journal.checkpoint_ready())
    }

    pub fn files_checkpoint_due(&self) -> Result<bool> {
        self.files_journal
            .as_ref()
            .map_or(Ok(false), |journal| journal.checkpoint_due())
    }

    pub fn checkpoint_files_journal(&self) -> Result<()> {
        self.replay_files_journal()
    }

    /// Returns whether the committed Files cut included any object approvals.
    pub fn checkpoint_files_journal_with_objects(
        &self,
        selection: crate::ObjectCheckpointSelection,
    ) -> Result<bool> {
        self.files_journal.as_ref().map_or(Ok(false), |journal| {
            journal.replay_with_objects(self, selection)
        })
    }

    pub fn set_object_journal_waker(&self, wake: impl Fn() + Send + Sync + 'static) -> Result<()> {
        self.journal
            .get()
            .ok_or(Error::InvalidArgument("Native S3 journal is disabled"))?
            .set_waker(wake)
    }

    pub fn checkpoint_object_journal(&self) -> Result<usize> {
        self.journal
            .get()
            .map_or(Ok(0), |journal| journal.checkpoint_step())
    }

    pub fn checkpoint_object_journal_observed(&self, dispatch_ns: Option<u64>) -> Result<usize> {
        self.journal.get().map_or(Ok(0), |journal| {
            journal.checkpoint_step_observed(dispatch_ns)
        })
    }

    pub fn object_journal_checkpoint_readiness(&self) -> Result<crate::CheckpointReadiness> {
        self.journal
            .get()
            .map_or(Ok(crate::CheckpointReadiness::Empty), |journal| {
                journal.checkpoint_readiness()
            })
    }

    pub fn id(&self) -> [u8; 16] {
        self.store.id()
    }
    pub fn raw_store(&self) -> Arc<Store> {
        self.store.clone()
    }
    pub fn objects(&self) -> Arc<Objects> {
        self.objects.clone()
    }
    /// Open the block view on the same storage engine used by Objects and Files.
    pub fn block_owner(
        &self,
        shard: contracts::routing::ShardId,
        journal: crate::block::JournalChoice<'_>,
    ) -> Result<crate::block::NativeBlockShard> {
        crate::block::NativeBlockShard::open(self.store.clone(), shard, journal)
    }

    /// Ordinary user PUTs up to 1 MiB are eligible for atomic publication by default.
    pub fn user_objects(&self) -> Arc<dyn contracts::ObjectService> {
        self.user_service(crate::DEFAULT_SMALL_OBJECT_THRESHOLD_BYTES)
    }
    /// Embedded-only threshold: 0 keeps the generic durable streaming path; at most 1 MiB.
    pub fn user_objects_with_threshold(
        &self,
        threshold: usize,
    ) -> Result<Arc<dyn contracts::ObjectService>> {
        if threshold > crate::blob::MAX_SMALL_BYTES {
            return Err(Error::InvalidArgument(
                "small-object threshold exceeds native 1 MiB encoding bound",
            ));
        }
        Ok(self.user_service(threshold))
    }
    fn user_service(&self, threshold: usize) -> Arc<dyn contracts::ObjectService> {
        let service: Arc<dyn contracts::ObjectService> = if threshold == 0 {
            self.objects.clone()
        } else {
            Arc::new(crate::objects::SmallObjects::new(
                self.objects.clone(),
                self.metadata.clone(),
                self.blob.clone(),
                threshold,
                true,
            ))
        };
        let service = match self.journal.get() {
            Some(journal) => journal.clone().service(service, threshold),
            None => service,
        };
        Arc::new(crate::protocol::UserObjects(service))
    }
    pub fn protocol_objects(&self, scope: &str) -> Result<Arc<dyn contracts::ObjectService>> {
        Ok(Arc::new(crate::protocol::ScopedObjects::new(
            self.protocol_service(),
            scope,
        )?))
    }
    pub fn tenant_protocol_objects(
        &self,
        scope: &str,
    ) -> Result<Arc<dyn contracts::ObjectService>> {
        Ok(Arc::new(crate::protocol::ScopedObjects::tenant(
            self.protocol_service(),
            scope,
        )?))
    }
    fn protocol_service(&self) -> Arc<dyn contracts::ObjectService> {
        let inner = Arc::new(storage::Storage::new(
            self.system_metadata.clone(),
            self.blob.clone(),
        ));
        Arc::new(crate::objects::SmallObjects::new(
            inner,
            self.system_metadata.clone(),
            self.blob.clone(),
            64 * 1024,
            false,
        ))
    }
    pub fn protocol_records(&self, scope: &str) -> Result<Arc<dyn contracts::StateStore>> {
        let mut registry = self
            .records
            .lock()
            .map_err(|_| Error::ResourceExhausted("protocol registry is poisoned".into()))?;
        if let Some(records) = registry.get(scope).and_then(Weak::upgrade) {
            return Ok(records);
        }
        registry.retain(|_, entry| entry.strong_count() != 0);
        if registry.len() >= 128 {
            return Err(Error::ResourceExhausted(
                "protocol scope limit reached".into(),
            ));
        }
        let records = Arc::new(crate::protocol::Records::new(
            self.store.clone(),
            self.protocol_objects(&format!("records-{scope}"))?,
            scope,
        )?);
        registry.insert(scope.to_owned(), Arc::downgrade(&records));
        Ok(records)
    }
    pub fn metadata(&self) -> Arc<MetadataStore> {
        self.metadata.clone()
    }
    pub fn blob(&self) -> Arc<NativeBlob> {
        self.blob.clone()
    }
    pub fn checkpoint(&self) -> Result<u64> {
        self.replay_files_journal()?;
        match self.journal.get() {
            Some(journal) => journal.barrier(|| self.store.checkpoint()),
            None => self.store.checkpoint(),
        }
    }
    pub fn drain(&self, timeout: Duration) -> Result<u64> {
        let started = std::time::Instant::now();
        if let Some(journal) = &self.files_journal {
            journal.close_admission(timeout)?;
        }
        loop {
            match self.replay_files_journal() {
                Ok(()) => break,
                Err(Error::ResourceExhausted(_)) if started.elapsed() < timeout => {
                    std::thread::sleep(
                        timeout
                            .saturating_sub(started.elapsed())
                            .min(Duration::from_millis(1)),
                    );
                }
                Err(error) => return Err(error),
            }
        }
        let timeout = timeout.saturating_sub(started.elapsed());
        match self.journal.get() {
            Some(journal) => journal.barrier(|| {
                journal.recycle()?;
                self.store.drain(timeout)
            }),
            None => self.store.drain(timeout),
        }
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
        if device == 0 && self.files_journal.is_some() {
            return Err(Error::Conflict(
                "Files journal sidecar must be relocated with the control member".into(),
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

    pub fn filesystem(&self, dataset: DatasetId, create: bool) -> Result<Arc<Files>> {
        if dataset == crate::SYSTEM_DATASET {
            return Err(Error::InvalidArgument(
                "dataset is reserved for protocol state",
            ));
        }
        self.check_files_move(dataset)?;
        let mut files = self
            .files
            .lock()
            .map_err(|_| Error::ResourceExhausted("filesystem registry is poisoned".into()))?;
        if let Some(existing) = files.get(&dataset).and_then(Weak::upgrade) {
            return Ok(existing);
        }
        files.retain(|_, entry| entry.strong_count() != 0);
        if files.len() >= 128 {
            return Err(Error::ResourceExhausted(
                "configured filesystem limit reached".into(),
            ));
        }
        let namespace = crate::filesystem::namespace(dataset);
        let key = crate::filesystem::catalogue_key(dataset);
        let exists = self.contains_filesystem(dataset)?;
        if !exists && !create {
            return Err(Error::NotFound);
        }
        let database = kv::Database::raw(self.store.clone(), &namespace)?;
        let filesystem = if exists {
            Files::open_database(database, dataset, self.metadata.clone(), self.blob.clone())
        } else {
            Files::initialize_with_commit(
                database,
                dataset,
                self.metadata.clone(),
                self.blob.clone(),
                |tx| {
                    tx.with_native(|raw| raw.put(&key, crate::filesystem::REGISTRATION))
                        .map_err(filesystem::model::Error::from)
                },
            )
        }
        .map_err(|e| Error::Backend(Box::new(e)))?;
        let filesystem = filesystem
            .with_atomic_writer(Arc::new(crate::filesystem::Blocks(self.blob.clone())))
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
        let filesystem = match &self.files_journal {
            Some(journal) if journal.replay_enabled && journal.dataset() == dataset => {
                filesystem.with_journal(journal.clone())
            }
            _ => filesystem,
        };
        let filesystem = Arc::new(filesystem);
        files.insert(dataset, Arc::downgrade(&filesystem));
        Ok(filesystem)
    }

    /// A live checkpoint checks the move fence inside its admitted writer.
    pub(crate) fn filesystem_for_checkpoint(&self, dataset: DatasetId) -> Result<Arc<Files>> {
        let cached = self
            .files
            .lock()
            .map_err(|_| Error::ResourceExhausted("filesystem registry is poisoned".into()))?
            .get(&dataset)
            .and_then(Weak::upgrade);
        match cached {
            Some(files) => Ok(files),
            None => self.filesystem(dataset, false),
        }
    }
}
