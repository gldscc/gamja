//! Pool creation, opening, component wiring, outbox recovery, and device lifecycle operations.

use crate::blob::NativeBlob;
use arc_swap::ArcSwapOption;
use contracts::replication::ReplicaId;
use metadata::MetadataStore;
use model::{CachePadded, Error, Result};
use replication::slab::{BlockTransport, ShardTransport, SlabConfig, SlabFabric};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use volume::{Limits, Store, device::Group};

use super::{
    MAX_REGISTERED_ENTRIES, Pool, ShardedWeakRegistry,
    format::{self, FORMAT, FORMAT_KEY},
    shared_approval,
};

impl Pool {
    pub fn create_image(path: impl AsRef<Path>, capacity: u64, limits: Limits) -> Result<Self> {
        Self::initialize_with_fabric(Group::create_image(path, capacity)?, None, limits, None)
    }

    pub fn create_self_contained_image(
        path: impl AsRef<Path>,
        capacity: u64,
        limits: Limits,
    ) -> Result<Self> {
        Self::initialize_with_fabric(
            Group::create_self_contained_image(path, capacity)?,
            None,
            limits,
            None,
        )
    }

    /// Destructive self-contained raw-device formatting is explicit; callers must obtain operator authorization.
    pub fn format_device(path: impl AsRef<Path>, limits: Limits) -> Result<Self> {
        Self::initialize_with_fabric(Group::format_self_contained_raw(path)?, None, limits, None)
    }

    pub fn format_device_if_blank(path: impl AsRef<Path>, limits: Limits) -> Result<Self> {
        Self::initialize_with_fabric(
            Group::format_self_contained_raw_if_blank(path)?,
            None,
            limits,
            None,
        )
    }

    pub(crate) fn initialize_with_fabric(
        group: Group,
        explicit_approval_dir: Option<PathBuf>,
        limits: Limits,
        fabric: Option<Arc<replication::slab::SlabFabric>>,
    ) -> Result<Self> {
        let pool = Self::initialize_store_with_slab(group, explicit_approval_dir, limits, fabric)?;
        let lanes = pool.bind_to_shared()?;
        drop(lanes);
        Ok(pool)
    }

    #[cfg(test)]
    pub(crate) fn initialize_store(
        group: Group,
        explicit_approval_dir: Option<PathBuf>,
        limits: Limits,
    ) -> Result<Self> {
        Self::initialize_store_with_slab(group, explicit_approval_dir, limits, None)
    }

    pub fn initialize_store_with_slab(
        group: Group,
        explicit_approval_dir: Option<PathBuf>,
        limits: Limits,
        fabric: Option<Arc<replication::slab::SlabFabric>>,
    ) -> Result<Self> {
        if group.root().is_some() {
            return Err(Error::Conflict(
                "volume already contains application data".into(),
            ));
        }
        let store = Arc::new(Store::new(group, limits)?);
        approve_store_backings(&store)?;
        let fabric = match fabric {
            Some(f) => f,
            None => open_pool_slab_fabric(&store, explicit_approval_dir.as_deref())?,
        };
        let blob = Arc::new(NativeBlob::initialize_with_fabric(
            Arc::clone(&store),
            fabric,
        )?);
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
        Self::open_with_approval_and_fabric(paths, approval_dir, limits, None)
    }

    pub fn open_with_approval_and_fabric(
        paths: &[PathBuf],
        approval_dir: Option<&Path>,
        limits: Limits,
        fabric: Option<Arc<replication::slab::SlabFabric>>,
    ) -> Result<Self> {
        let store = Self::open_store(Group::open(paths)?, limits)?;
        if !Self::has_shared_binding_in(&store)? {
            return Err(Error::Conflict(
                "Pool has no shared approval binding".into(),
            ));
        }
        let pool = Self::from_open_store_with_slab(store, approval_dir, fabric)?;
        let instance = pool.shared_binding()?;
        let lanes = pool.open_settled_lanes(instance)?;
        drop(lanes);
        pool.reconcile_publication_outbox()?;
        Ok(pool)
    }

    pub fn open_store(group: Group, limits: Limits) -> Result<Arc<Store>> {
        let store = Arc::new(Store::new(group, limits)?);
        approve_store_backings(&store)?;
        format::check(store.get(FORMAT_KEY)?.as_deref())?;
        Ok(store)
    }

    pub fn open_store_with_profile(
        group: Group,
        limits: Limits,
        profile: &volume::StoreRuntimeProfile,
    ) -> Result<Arc<Store>> {
        let store = Arc::new(Store::new_with_profile(group, limits, profile)?);
        approve_store_backings(&store)?;
        format::check(store.get(FORMAT_KEY)?.as_deref())?;
        Ok(store)
    }

    #[cfg(test)]
    pub(crate) fn from_open_store(store: Arc<Store>, approval_dir: Option<&Path>) -> Result<Self> {
        Self::from_open_store_with_slab(store, approval_dir, None)
    }

    pub fn from_open_store_with_slab(
        store: Arc<Store>,
        approval_dir: Option<&Path>,
        fabric: Option<Arc<replication::slab::SlabFabric>>,
    ) -> Result<Self> {
        let explicit_approval_dir = approval_dir
            .map(|dir| shared_approval::validate_explicit_approval_dir(dir, true))
            .transpose()?;
        let fabric = match fabric {
            Some(f) => f,
            None => open_pool_slab_fabric(&store, explicit_approval_dir.as_deref())?,
        };
        let blob = Arc::new(NativeBlob::open_with_fabric(Arc::clone(&store), fabric)?);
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
        let objects = Arc::new(crate::storage::Storage::new(
            Arc::clone(&metadata),
            Arc::clone(&blob),
        ));
        let system_objects = Arc::new(crate::storage::Storage::new(
            Arc::clone(&system_metadata),
            Arc::clone(&blob),
        ));
        let default_user_objects =
            Self::build_user_service(&objects, &metadata, &blob, crate::blob::MAX_SMALL_BYTES);
        let protocol_service: Arc<dyn contracts::ObjectService> =
            Arc::new(crate::objects::SmallObjects::new(
                Arc::clone(&system_objects),
                system_metadata,
                Arc::clone(&blob),
                64 * 1024,
            ));
        Self {
            store,
            metadata,
            blob,
            objects,
            system_objects,
            default_user_objects,
            protocol_service,
            files: ShardedWeakRegistry::new(MAX_REGISTERED_ENTRIES),
            files_approval: CachePadded::new(ArcSwapOption::empty()),
            explicit_approval_dir,
        }
    }

    pub fn reconcile_publication_outbox(&self) -> Result<()> {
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

    pub fn id(&self) -> [u8; 16] {
        self.store.id()
    }

    #[cfg(any(test, feature = "test-raw-store"))]
    pub fn raw_store(&self) -> Arc<Store> {
        Arc::clone(&self.store)
    }

    #[cfg(not(any(test, feature = "test-raw-store")))]
    pub(crate) fn raw_store(&self) -> Arc<Store> {
        Arc::clone(&self.store)
    }

    /// Extract the underlying [`Store`] for storage integration tests holding a compile-time
    /// [`volume::RawStoreTestCapability`] token.
    #[doc(hidden)]
    pub fn raw_store_with_cap(&self, _cap: volume::RawStoreTestCapability) -> Arc<Store> {
        Arc::clone(&self.store)
    }

    pub fn metadata(&self) -> Arc<MetadataStore> {
        Arc::clone(&self.metadata)
    }

    pub fn blob(&self) -> Arc<NativeBlob> {
        Arc::clone(&self.blob)
    }

    pub fn checkpoint(&self) -> Result<u64> {
        self.store.checkpoint()
    }

    pub fn drain(&self, timeout: Duration) -> Result<u64> {
        self.store.drain(timeout)
    }

    pub fn join_image(&self, path: impl AsRef<Path>, capacity: u64) -> Result<u32> {
        let id = self.store.join_image(path, capacity)?;
        self.blob.refresh_slab_capacity();
        Ok(id)
    }

    pub fn join_device(&self, path: impl AsRef<Path>) -> Result<u32> {
        let id = self.store.join_device(path)?;
        self.blob.refresh_slab_capacity();
        Ok(id)
    }

    pub fn grow_image(&self, device: u32, capacity: u64) -> Result<u64> {
        let generation = self.store.grow_image(device, capacity)?;
        self.blob.refresh_slab_capacity();
        Ok(generation)
    }

    pub fn grow_device(&self, device: u32) -> Result<u64> {
        let generation = self.store.grow_device(device)?;
        self.blob.refresh_slab_capacity();
        Ok(generation)
    }

    pub fn stats(&self) -> Result<volume::device::Stats> {
        self.store.stats()
    }

    pub fn validate_device_replacement(&self, device: u32) -> Result<()> {
        if device == 0 && self.explicit_approval_dir.is_none() {
            return Err(Error::Conflict(
                "control member replacement requires an explicit metadata directory".into(),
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
        let target_path = target.as_ref().to_path_buf();
        let stats = self.store.maintenance(|maintenance| {
            let _memory = maintenance.reserve_memory(3 * 1024 * 1024)?;
            maintenance
                .group()
                .replace_device(device, &target_path, image_capacity, progress)
        })?;
        self.blob.refresh_slab_capacity();
        Ok(stats)
    }
}
fn open_pool_slab_fabric(
    store: &Arc<Store>,
    _approval_dir: Option<&Path>,
) -> Result<Arc<SlabFabric>> {
    let container = store.block_container();
    let replica = ReplicaId(container.replica_id());
    let transport = Arc::new(BlockTransport::new());
    transport.register_disk(
        replica,
        Arc::clone(container.slab_region()),
        container.disk_id(),
    );
    let capacity_bytes = container.superblock().capacity.max(1);
    let target = local_pool_replica_target(replica, &container.pool_id(), capacity_bytes);
    let mut cfg = SlabConfig::new(vec![target]);
    cfg.fault_tolerance = 0;
    cfg.primary_hint = Some(replica);
    cfg.cache_budget_bytes = store.limits().cache_bytes;
    cfg.volume_store = Some(Arc::clone(store));
    cfg.meta_ring = Some(Arc::clone(
        container.ring_wal(volume::block_container::RingLane::MetaWal),
    ));
    Ok(Arc::new(SlabFabric::new(
        cfg,
        transport as Arc<dyn ShardTransport>,
    )?))
}

fn approve_store_backings(store: &Store) -> Result<()> {
    let backings = store.stable_backing_ids()?.ok_or_else(|| {
        Error::Conflict("opened Store backing devices have unknown identities".into())
    })?;
    store.approve_backings(&backings)
}

fn local_pool_replica_target(
    replica: ReplicaId,
    pool_id: &[u8; 16],
    capacity_bytes: u64,
) -> placement::replication::ReplicaTarget {
    placement::replication::ReplicaTarget {
        replica,
        pool: model::hex::encode(pool_id),
        node: "local".into(),
        zone: None,
        rack: None,
        backing_devices: Vec::new(),
        capacity_bytes,
        unavailable_bytes: 0,
        weight: 1,
        media_class: placement::MediaClass::Nvme,
        tier_role: placement::TierRole::Hot,
        labels: Default::default(),
        primary_affinity: placement::default_primary_affinity(),
        draining: false,
        unhealthy: false,
    }
}
