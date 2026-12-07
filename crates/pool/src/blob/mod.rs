//! Native manifests in the Volume COW root backed by `SlabFabric` bulk chunk storage.
mod atomic;
mod batch;
mod clone;
mod encoded;
pub(crate) mod format;
pub(crate) mod gc;
mod identity;
pub(crate) mod journal;
pub(crate) mod keys;
mod oneshot;
mod read;
pub(crate) mod references;
mod stage;
#[cfg(test)]
mod stage_tests;
mod stats;

pub use atomic::EncodedBlob;
pub(crate) use atomic::MaterializedGuard;
use contracts::{replication::ReplicaId, slab::SlabPort};
pub use format::{ManifestId, SCHEMA, SharedManifest, StageKind};
pub use keys::PREFIX;
use model::{
    CachePadded, DatasetId, Error, OperationId, Result,
    cdc::{FastCdcParams, GearTable, slice_with_super_features},
};
use parking_lot::Mutex;
pub use read::{ManifestChunk, ManifestCursor, NativeFrameStats};
use replication::slab::{BlockTransport, LocalTransport, ShardTransport, SlabConfig, SlabFabric};
pub use stage::Cleanup;
pub use stats::{NativeBlobStats, StageInfo, StagePage, StagePageData};
use std::{
    io::Read,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};
use volume::Store;

pub const MAX_SMALL_BYTES: usize = contracts::MAX_BUFFERED_PUT_BYTES;
pub const MAX_ATOMIC_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_ATOMIC_BLOBS: usize = 32;
pub(crate) const MAX_ATOMIC_CHUNKS: usize = 128;
pub(crate) const READ_BYTES: usize = 2 * 1024 * 1024;
pub(crate) const WRITER_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

pub fn slice_bytes<'a>(
    input: &'a [u8],
    mut on_chunk: impl FnMut(&'a [u8]) -> Result<()>,
) -> Result<()> {
    slice_with_super_features(input, FastCdcParams::DEFAULT, |chunk, _| on_chunk(chunk))
}

pub fn slice_stream(input: &mut dyn Read, on_chunk: impl FnMut(&[u8]) -> Result<()>) -> Result<()> {
    GearTable::DEFAULT.stream_chunks(input, FastCdcParams::DEFAULT, on_chunk)
}

#[derive(Clone)]
pub struct NativeBlob {
    pub(crate) inner: Arc<Inner>,
}
pub(crate) struct Inner {
    frame_reads: Arc<read::FrameCounters>,
    pub store: Arc<Store>,
    pub slab: Arc<dyn SlabPort>,
    pub fabric: Option<Arc<SlabFabric>>,
    active: CachePadded<AtomicUsize>,
    stream_prepares: CachePadded<AtomicUsize>,
    backing_capacity: CachePadded<AtomicU64>,
    in_flight: Mutex<Vec<(DatasetId, OperationId)>>,
}

pub(crate) struct OperationStripeGuard {
    inner: Arc<Inner>,
    key: (DatasetId, OperationId),
}

impl Drop for OperationStripeGuard {
    fn drop(&mut self) {
        let mut guard = self.inner.in_flight.lock();
        if let Some(pos) = guard.iter().position(|&k| k == self.key) {
            guard.swap_remove(pos);
        }
    }
}

pub(crate) struct Active {
    inner: Arc<Inner>,
}
impl Drop for Active {
    fn drop(&mut self) {
        self.inner.active.fetch_sub(1, Ordering::AcqRel);
    }
}
pub(crate) struct PrepareGuard {
    inner: Arc<Inner>,
}
impl Drop for PrepareGuard {
    fn drop(&mut self) {
        self.inner.stream_prepares.fetch_sub(1, Ordering::AcqRel);
    }
}
fn default_slab_root(store: &Store, approval_dir: Option<&Path>) -> Result<PathBuf> {
    if let Some(control) = store.stats()?.devices.into_iter().find(|d| d.id == 0)
        && control.image
    {
        let mut directory = control.path.canonicalize()?.into_os_string();
        directory.push(".slab");
        return Ok(PathBuf::from(directory));
    }
    if let Some(dir) = approval_dir {
        return Ok(dir.join("slabs"));
    }
    #[cfg(test)]
    {
        Ok(std::env::temp_dir().join(format!("gamja-slab-{}", model::hex::encode(&store.id()))))
    }
    #[cfg(not(test))]
    {
        Err(Error::InvalidArgument(
            "local SlabFabric requires a file-backed Volume image or explicit approval directory"
                .into(),
        ))
    }
}

fn default_local_slab(store: &Arc<Store>, approval_dir: Option<&Path>) -> Result<Arc<SlabFabric>> {
    if approval_dir.is_none()
        && let Some(container) = store.block_container()
    {
        let replica = ReplicaId(container.replica_id());
        let transport = Arc::new(BlockTransport::new());
        transport.register_disk(
            replica,
            Arc::clone(container.slab_region()),
            container.disk_id(),
        );
        let capacity_bytes = container.superblock().capacity.max(1);
        let target = local_replica_target(replica, &container.pool_id(), capacity_bytes);
        let mut cfg = SlabConfig::new(vec![target]);
        cfg.fault_tolerance = 0;
        cfg.primary_hint = Some(replica);
        cfg.cache_budget_bytes = store.limits().cache_bytes;
        cfg.volume_store = Some(Arc::clone(store));
        cfg.meta_ring = Some(Arc::clone(
            container.ring_wal(volume::block_container::RingLane::MetaWal),
        ));
        return Ok(Arc::new(SlabFabric::new(
            cfg,
            transport as Arc<dyn ShardTransport>,
        )?));
    }

    let root = default_slab_root(store, approval_dir)?;
    let transport = Arc::new(LocalTransport::open(&root)?);
    let capacity_bytes = store
        .stats()?
        .devices
        .into_iter()
        .map(|d| d.capacity)
        .fold(0u64, u64::saturating_add)
        .max(1);
    let target = local_replica_target(ReplicaId(store.id()), &store.id(), capacity_bytes);
    let mut cfg = SlabConfig::new(vec![target]);
    cfg.fault_tolerance = 0;
    cfg.cache_budget_bytes = store.limits().cache_bytes;
    cfg.volume_store = Some(Arc::clone(store));
    cfg.meta_root = Some(root);
    Ok(Arc::new(SlabFabric::new(cfg, transport)?))
}

fn local_replica_target(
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

impl NativeBlob {
    pub fn initialize(store: Arc<Store>) -> Result<Self> {
        Self::initialize_with_approval_dir(store, None)
    }

    pub(crate) fn initialize_with_approval_dir(
        store: Arc<Store>,
        approval_dir: Option<&Path>,
    ) -> Result<Self> {
        let fabric = default_local_slab(&store, approval_dir)?;
        let slab = Arc::clone(&fabric) as Arc<dyn SlabPort>;
        Self::initialize_with_slab(store, slab, Some(fabric))
    }

    pub fn initialize_with_fabric(store: Arc<Store>, fabric: Arc<SlabFabric>) -> Result<Self> {
        let slab = Arc::clone(&fabric) as Arc<dyn SlabPort>;
        Self::initialize_with_slab(store, slab, Some(fabric))
    }

    pub fn initialize_with_slab(
        store: Arc<Store>,
        slab: Arc<dyn SlabPort>,
        fabric: Option<Arc<SlabFabric>>,
    ) -> Result<Self> {
        let mut tx = store.begin_write_wait(WRITER_WAIT)?;
        if let Some(value) = tx.get(&keys::schema())? {
            if value.as_ref() != format::SCHEMA {
                return Err(Error::corruption("unsupported native Blob schema"));
            }
        } else {
            let prefix = keys::PREFIX;
            let scan = tx.scan(Some(prefix), 1)?;
            if scan
                .entries
                .first()
                .is_some_and(|row| row.0.starts_with(prefix))
            {
                return Err(Error::corruption(
                    "native Blob records exist without schema",
                ));
            }
            drop(scan);
            tx.put(&keys::schema(), format::SCHEMA)?;
        }
        tx.commit()?;
        Self::open_with_slab(store, slab, fabric)
    }

    pub fn open(store: Arc<Store>) -> Result<Self> {
        Self::open_with_approval_dir(store, None)
    }

    pub(crate) fn open_with_approval_dir(
        store: Arc<Store>,
        approval_dir: Option<&Path>,
    ) -> Result<Self> {
        let fabric = default_local_slab(&store, approval_dir)?;
        let slab = Arc::clone(&fabric) as Arc<dyn SlabPort>;
        Self::open_with_slab(store, slab, Some(fabric))
    }

    pub fn open_with_fabric(store: Arc<Store>, fabric: Arc<SlabFabric>) -> Result<Self> {
        let slab = Arc::clone(&fabric) as Arc<dyn SlabPort>;
        Self::open_with_slab(store, slab, Some(fabric))
    }

    pub fn open_with_slab(
        store: Arc<Store>,
        slab: Arc<dyn SlabPort>,
        fabric: Option<Arc<SlabFabric>>,
    ) -> Result<Self> {
        let schema = store.get(&keys::schema())?.ok_or(Error::NotFound)?;
        if schema.as_ref() != format::SCHEMA {
            return Err(Error::corruption("unsupported native Blob schema"));
        }
        drop(schema);
        let backing_capacity = sum_backing_capacity(&store);
        let inner = Arc::new(Inner {
            frame_reads: Arc::new(read::FrameCounters::default()),
            store,
            slab,
            fabric,
            active: CachePadded::new(AtomicUsize::new(0)),
            stream_prepares: CachePadded::new(AtomicUsize::new(0)),
            backing_capacity: CachePadded::new(AtomicU64::new(backing_capacity)),
            in_flight: Mutex::new(Vec::new()),
        });
        Ok(Self { inner })
    }

    pub fn store(&self) -> &Arc<Store> {
        &self.inner.store
    }

    pub fn slab(&self) -> &Arc<dyn SlabPort> {
        &self.inner.slab
    }

    pub fn fabric(&self) -> Option<&Arc<SlabFabric>> {
        self.inner.fabric.as_ref()
    }
    pub fn backing_capacity(&self) -> u64 {
        self.inner.backing_capacity.load(Ordering::Acquire)
    }
    pub(crate) fn enter(&self) -> Result<Active> {
        const MAX_CONCURRENT_OPERATIONS: usize = 64;
        self.inner
            .active
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                if n < MAX_CONCURRENT_OPERATIONS {
                    Some(n + 1)
                } else {
                    None
                }
            })
            .map_err(|_| Error::ResourceExhausted("native Blob operation limit reached".into()))?;
        Ok(Active {
            inner: self.inner.clone(),
        })
    }

    pub(crate) fn enter_prepare(&self) -> Result<PrepareGuard> {
        const MAX_CONCURRENT_PREPARES: usize = 64;
        self.inner
            .stream_prepares
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                if n < MAX_CONCURRENT_PREPARES {
                    Some(n + 1)
                } else {
                    None
                }
            })
            .map_err(|_| {
                Error::ResourceExhausted("native Blob stream prepare limit reached".into())
            })?;
        Ok(PrepareGuard {
            inner: self.inner.clone(),
        })
    }
    pub(crate) fn stripe(
        &self,
        dataset: DatasetId,
        operation: OperationId,
    ) -> Result<OperationStripeGuard> {
        let key = (dataset, operation);
        let mut guard = self.inner.in_flight.lock();
        if guard.contains(&key) {
            return Err(Error::ResourceExhausted(
                "native Blob operation stripe is busy".into(),
            ));
        }
        guard.push(key);
        drop(guard);
        Ok(OperationStripeGuard {
            inner: self.inner.clone(),
            key,
        })
    }

    pub fn refresh_slab_capacity(&self) {
        self.inner
            .backing_capacity
            .store(sum_backing_capacity(&self.inner.store), Ordering::Release);
        if let Some(fabric) = &self.inner.fabric {
            fabric.refresh_volume_capacity();
        }
    }
}

fn sum_backing_capacity(store: &Store) -> u64 {
    store
        .stats()
        .map(|stats| {
            stats
                .devices
                .iter()
                .fold(0u64, |acc, d| acc.saturating_add(d.capacity))
        })
        .unwrap_or(0)
}

#[cfg(test)]
mod stripe_padding_tests {
    use super::*;

    #[test]
    fn native_blob_stripes_counters_and_stack_keys_preserve_layout_invariants() {
        assert_eq!(
            std::mem::align_of::<read::FrameCounters>(),
            model::CACHE_LINE_ALIGN
        );
        assert!(std::mem::size_of::<read::FrameCounters>() >= 5 * model::CACHE_LINE_ALIGN);

        let ds = DatasetId(42);
        let op = OperationId(99);
        let prefix = keys::manifest_prefix(ds, op);
        let full = keys::manifest_key(ds, op, 16384);
        let inclusive = keys::manifest_key_inclusive(ds, op, 16384);
        assert_eq!(&full[..prefix.len()], &prefix);
        assert_eq!(&inclusive[..full.len()], &full);
        assert_eq!(inclusive[full.len()], 0);
        assert_eq!(keys::offset(&full, &prefix).unwrap(), 16384);

        let dir = tempfile::tempdir().unwrap();
        let store = volume::Store::new(
            volume::device::Group::create_image(dir.path().join("blob.img"), 64 << 20).unwrap(),
            volume::Limits::default(),
        )
        .unwrap();
        let derived = default_slab_root(&store, Some(dir.path())).unwrap();
        assert!(derived.to_string_lossy().ends_with(".slab"));
    }
}
