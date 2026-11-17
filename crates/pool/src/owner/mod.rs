use crate::blob::NativeBlob;
use metadata::MetadataStore;
use model::{DatasetId, Error, Result};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, Weak},
    time::Duration,
};
use volume::{Limits, Store, device::Group};

pub type Files = filesystem::FileSystem<MetadataStore, NativeBlob>;
pub type Objects = storage::Storage<Arc<MetadataStore>, Arc<NativeBlob>>;
const FORMAT_KEY: &[u8] = b"\x80pool/format";

/// One embedded owner. Every service role uses namespaces in this exact same raw COW root.
pub struct Pool {
    pub(crate) store: Arc<Store>,
    pub(crate) metadata: Arc<MetadataStore>,
    pub(crate) system_metadata: Arc<MetadataStore>,
    pub(crate) blob: Arc<NativeBlob>,
    pub(crate) objects: Arc<Objects>,
    files: Mutex<BTreeMap<DatasetId, Weak<Files>>>,
    records: Mutex<BTreeMap<String, Weak<crate::protocol::Records>>>,
}

impl Pool {
    pub fn create_image(path: impl AsRef<Path>, capacity: u64, limits: Limits) -> Result<Self> {
        Self::initialize(Group::create_image(path, capacity)?, limits)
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
        store.transaction(|tx| tx.put(FORMAT_KEY, b"gamja-native-pool/v1"))?;
        let objects = Arc::new(storage::Storage::new(metadata.clone(), blob.clone()));
        Ok(Self {
            store,
            metadata,
            system_metadata,
            blob,
            objects,
            files: Mutex::new(BTreeMap::new()),
            records: Mutex::new(BTreeMap::new()),
        })
    }
    pub fn open(paths: &[PathBuf], limits: Limits) -> Result<Self> {
        Self::open_roles(paths, limits, true)
    }
    /// Emergency offline path: replay may need COW space that a full device cannot supply.
    /// Returns a permanently drained owner; only GC/geometry maintenance may use it.
    pub fn open_for_maintenance(paths: &[PathBuf], limits: Limits) -> Result<Self> {
        let pool = Self::open_roles(paths, limits, false)?;
        pool.drain(Duration::from_secs(60))?;
        Ok(pool)
    }
    fn open_roles(paths: &[PathBuf], limits: Limits, replay: bool) -> Result<Self> {
        let store = Arc::new(Store::new(Group::open(paths)?, limits)?);
        if store.get(FORMAT_KEY)?.as_deref() != Some(b"gamja-native-pool/v1".as_slice()) {
            return Err(Error::Corruption(
                "unsupported or incomplete native pool".into(),
            ));
        }
        let blob = Arc::new(NativeBlob::open(store.clone())?);
        let metadata = Arc::new(
            MetadataStore::open_database(kv::Database::raw(store.clone(), b"metadata")?)?
                .with_operation_allocator(blob.clone()),
        );
        let system_metadata = Arc::new(
            MetadataStore::open_database(kv::Database::raw(store.clone(), b"system_metadata")?)?
                .with_operation_allocator(blob.clone()),
        );
        let objects = Arc::new(storage::Storage::new(metadata.clone(), blob.clone()));
        let pool = Self {
            store,
            metadata,
            system_metadata,
            blob,
            objects,
            files: Mutex::new(BTreeMap::new()),
            records: Mutex::new(BTreeMap::new()),
        };
        let system = storage::Storage::new(pool.system_metadata.clone(), pool.blob.clone());
        if replay {
            for role in [pool.objects.as_ref(), &system] {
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
        }
        Ok(pool)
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
    /// Ordinary user PUTs up to 64 KiB use one native root by default.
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
            ))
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
            crate::DEFAULT_SMALL_OBJECT_THRESHOLD_BYTES,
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

    pub fn filesystem(&self, dataset: DatasetId, create: bool) -> Result<Arc<Files>> {
        if dataset == crate::SYSTEM_DATASET {
            return Err(Error::InvalidArgument(
                "dataset is reserved for protocol state",
            ));
        }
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
        let mut namespace = b"filesystem/".to_vec();
        namespace.extend(dataset.0.to_be_bytes());
        let mut key = b"\x80pool/filesystem/".to_vec();
        key.extend(dataset.0.to_be_bytes());
        let exists = self.store.get(&key)?.is_some();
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
                    tx.with_native(|raw| raw.put(&key, b"v1"))
                        .map_err(filesystem::model::Error::from)
                },
            )
        }
        .map_err(|e| Error::Backend(Box::new(e)))?;
        let filesystem = filesystem
            .with_atomic_writer(Arc::new(crate::filesystem::Blocks(self.blob.clone())))
            .map_err(|e| Error::Backend(Box::new(e)))?;
        let filesystem = Arc::new(filesystem);
        files.insert(dataset, Arc::downgrade(&filesystem));
        Ok(filesystem)
    }
}
