//! Native manifests in the Volume COW root backed by `SlabFabric` bulk chunk storage.
mod atomic;
mod batch;
mod clone;
pub mod compression;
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
use contracts::{replication::ReplicaId, slab::SlabPort};
pub use format::{ManifestId, SCHEMA, SharedManifest, StageKind};
pub use keys::PREFIX;
use model::{CachePadded, DatasetId, Error, OperationId, Result, cdc::FastCdcParams};
use parking_lot::Mutex;
pub use read::{ManifestChunk, ManifestCursor, NativeFrameStats};
use replication::slab::{
    LocalSlabTransport, SlabFabric, SlabFabricConfig, slice_bytes_fastcdc, slice_stream_fastcdc,
};
pub use stage::Cleanup;
pub use stats::{NativeBlobStats, StageInfo, StagePage, StagePageData};
use std::{
    collections::HashMap,
    io::Read,
    path::PathBuf,
    sync::{
        Arc, OnceLock, Weak,
        atomic::{AtomicUsize, Ordering},
    },
};
use volume::Store;

pub const MAX_SMALL_BYTES: usize = contracts::MAX_BUFFERED_PUT_BYTES;
pub const MAX_ATOMIC_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_ATOMIC_BLOBS: usize = 32;
pub(crate) const MAX_ATOMIC_CHUNKS: usize = 128;
pub(crate) const BASE_WORK_BYTES: usize = 2 * 1024 * 1024;
pub(crate) const CODEC_BYTES: usize = 4 * 1024 * 1024;
pub(crate) const READ_BYTES: usize = 2 * 1024 * 1024;
pub(crate) const WRITER_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

pub fn slice_bytes<'a>(
    input: &'a [u8],
    mut on_chunk: impl FnMut(&'a [u8]) -> Result<()>,
) -> Result<()> {
    slice_bytes_fastcdc(input, FastCdcParams::DEFAULT, |chunk, _| on_chunk(chunk))
}

pub fn slice_stream(
    input: &mut dyn Read,
    mut on_chunk: impl FnMut(&[u8]) -> Result<()>,
) -> Result<()> {
    slice_stream_fastcdc(input, FastCdcParams::DEFAULT, |chunk, _| on_chunk(chunk))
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
    journal_reuses: CachePadded<AtomicUsize>,
    stripes: [CachePadded<Mutex<()>>; 64],
}

type StoreBlobRegistry = parking_lot::RwLock<HashMap<[u8; 16], Vec<Weak<Inner>>>>;

static STORE_BLOBS: OnceLock<StoreBlobRegistry> = OnceLock::new();

fn store_blobs() -> &'static StoreBlobRegistry {
    STORE_BLOBS.get_or_init(|| parking_lot::RwLock::new(HashMap::new()))
}

impl Drop for Inner {
    fn drop(&mut self) {
        let mut map = store_blobs().write();
        if let Some(entries) = map.get_mut(&self.store.id()) {
            entries.retain(|w| w.strong_count() > 0);
            if entries.is_empty() {
                map.remove(&self.store.id());
            }
        }
    }
}

pub(crate) fn lookup_fabric_for_store(store_id: [u8; 16]) -> Option<Arc<SlabFabric>> {
    let map = store_blobs().read();
    let entries = map.get(&store_id)?;
    entries
        .iter()
        .rev()
        .filter_map(Weak::upgrade)
        .find_map(|inner| inner.fabric.clone())
}
pub(crate) struct Active {
    inner: Arc<Inner>,
}
impl Drop for Active {
    fn drop(&mut self) {
        self.inner.active.fetch_sub(1, Ordering::AcqRel);
    }
}
pub(crate) struct JournalReuseGuard {
    inner: Arc<Inner>,
}
impl Drop for JournalReuseGuard {
    fn drop(&mut self) {
        self.inner.journal_reuses.fetch_sub(1, Ordering::AcqRel);
    }
}
fn default_slab_root(store: &Store) -> Result<PathBuf> {
    if let Some(control) = store.stats()?.devices.into_iter().find(|d| d.id == 0)
        && control.image
    {
        let mut directory = control.path.canonicalize()?.into_os_string();
        directory.push(".slab");
        return Ok(PathBuf::from(directory));
    }
    Ok(std::env::temp_dir().join(format!("gamja-slab-{}", model::hex::encode(&store.id()))))
}

fn default_local_slab(store: &Arc<Store>) -> Result<Arc<SlabFabric>> {
    let root = default_slab_root(store)?;
    let transport = Arc::new(LocalSlabTransport::open(&root)?);
    let target = placement::replication::ReplicaTarget {
        replica: ReplicaId(store.id()),
        pool: model::hex::encode(&store.id()),
        node: "local".into(),
        zone: None,
        rack: None,
        backing_devices: Vec::new(),
        capacity_bytes: 64 * 1024 * 1024 * 1024,
        unavailable_bytes: 0,
        weight: 1,
        media_class: placement::MediaClass::Nvme,
        tier_role: placement::TierRole::Hot,
        labels: Default::default(),
        primary_affinity: placement::default_primary_affinity(),
        draining: false,
        unhealthy: false,
    };
    let mut cfg = SlabFabricConfig::new(vec![target]);
    cfg.fault_tolerance = 0;
    cfg.cache_budget_bytes = store.limits().cache_bytes;
    cfg.volume_store = Some(Arc::clone(store));
    cfg.meta_root = Some(root);
    Ok(Arc::new(SlabFabric::new(cfg, transport)?))
}

impl NativeBlob {
    pub fn initialize(store: Arc<Store>) -> Result<Self> {
        let fabric = default_local_slab(&store)?;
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
        let fabric = default_local_slab(&store)?;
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
        let store_id = store.id();
        let inner = Arc::new(Inner {
            frame_reads: Arc::new(read::FrameCounters::default()),
            store,
            slab,
            fabric,
            active: CachePadded::new(AtomicUsize::new(0)),
            journal_reuses: CachePadded::new(AtomicUsize::new(0)),
            stripes: std::array::from_fn(|_| CachePadded::new(Mutex::new(()))),
        });
        store_blobs()
            .write()
            .entry(store_id)
            .or_default()
            .push(Arc::downgrade(&inner));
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
    pub(crate) fn active_journal_reuses(&self) -> usize {
        self.inner.journal_reuses.load(Ordering::Acquire)
    }
    pub(crate) fn enter_journal_reuse(&self) -> JournalReuseGuard {
        self.inner.journal_reuses.fetch_add(1, Ordering::AcqRel);
        JournalReuseGuard {
            inner: self.inner.clone(),
        }
    }
    pub(crate) fn enter(&self) -> Result<Active> {
        self.inner
            .active
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                if n < 4 { Some(n + 1) } else { None }
            })
            .map_err(|_| Error::ResourceExhausted("native Blob operation limit reached".into()))?;
        Ok(Active {
            inner: self.inner.clone(),
        })
    }
    pub(crate) fn stripe(
        &self,
        dataset: DatasetId,
        operation: OperationId,
    ) -> Result<parking_lot::MutexGuard<'_, ()>> {
        let index = ((dataset.0 as usize) ^ (operation.0 as usize)) % self.inner.stripes.len();
        self.inner.stripes[index]
            .try_lock()
            .ok_or_else(|| Error::ResourceExhausted("native Blob operation stripe is busy".into()))
    }

    pub fn refresh_slab_capacity(&self) {
        if let Some(fabric) = &self.inner.fabric {
            fabric.refresh_volume_capacity();
        }
    }
}

#[cfg(test)]
mod stripe_padding_tests {
    use super::*;

    #[test]
    fn native_blob_stripes_counters_and_stack_keys_preserve_layout_invariants() {
        assert_eq!(
            std::mem::align_of::<CachePadded<Mutex<()>>>(),
            model::CACHE_LINE_ALIGN
        );
        assert!(std::mem::size_of::<CachePadded<Mutex<()>>>() >= model::CACHE_LINE_ALIGN);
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
    }
}
