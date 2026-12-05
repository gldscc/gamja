//! Native compressed chunks and short-handle manifests in the Volume's authoritative COW root.
mod atomic;
mod batch;
pub mod chunking;
mod clone;
mod compressibility;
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
pub use format::{Locator, ManifestId, SCHEMA, SharedManifest, StageKind};
pub use keys::PREFIX;
use model::{CachePadded, DatasetId, Error, OperationId, Result};
use parking_lot::Mutex;
pub use read::{ManifestChunk, ManifestCursor, NativeFrameStats};
pub use stage::Cleanup;
pub use stats::{NativeBlobStats, StageInfo, StagePage, StagePageData};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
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

#[derive(Clone)]
pub struct NativeBlob {
    pub(crate) inner: Arc<Inner>,
}
pub(crate) struct Inner {
    frame_reads: Arc<read::FrameCounters>,
    pub store: Arc<Store>,
    active: CachePadded<AtomicUsize>,
    journal_reuses: CachePadded<AtomicUsize>,
    stripes: [CachePadded<Mutex<()>>; 64],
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
impl NativeBlob {
    pub fn initialize(store: Arc<Store>) -> Result<Self> {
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
        Self::open(store)
    }
    pub fn open(store: Arc<Store>) -> Result<Self> {
        let schema = store.get(&keys::schema())?.ok_or(Error::NotFound)?;
        if schema.as_ref() != format::SCHEMA {
            return Err(Error::corruption("unsupported native Blob schema"));
        }
        drop(schema);
        Ok(Self {
            inner: Arc::new(Inner {
                frame_reads: Arc::new(read::FrameCounters::default()),
                store,
                active: CachePadded::new(AtomicUsize::new(0)),
                journal_reuses: CachePadded::new(AtomicUsize::new(0)),
                stripes: std::array::from_fn(|_| CachePadded::new(Mutex::new(()))),
            }),
        })
    }
    pub fn store(&self) -> &Arc<Store> {
        &self.inner.store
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
