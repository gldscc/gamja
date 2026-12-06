//! Cold Tier 2 runtime subsystem: universal `SlabPort`, S3-FIFO posting/sparse caches, and vector perf counters.

use crate::engine::vector_tiering::{
    AtomicVectorPerfMetrics, ColdPostingCache, ColdSparseCache, DEFAULT_COLD_CACHE_BYTES,
};
use contracts::{slab::SlabPort, table::TableId};
use std::sync::Arc;
use volume::Store;

#[cfg(not(test))]
struct UnwiredSlabPort;

#[cfg(not(test))]
impl SlabPort for UnwiredSlabPort {
    fn put_chunk(&self, _raw: &[u8]) -> model::Result<contracts::slab::ExtentPtr> {
        Err(model::Error::backend_message("SlabPort not wired"))
    }

    fn put_chunks(
        &self,
        _chunks: &[(&[u8], model::cdc::SuperFeatureSketch)],
    ) -> model::Result<Vec<contracts::slab::ExtentPtr>> {
        Err(model::Error::backend_message("SlabPort not wired"))
    }

    fn put_stream_fastcdc(
        &self,
        _input: &mut dyn std::io::Read,
    ) -> model::Result<Vec<contracts::slab::ExtentPtr>> {
        Err(model::Error::backend_message("SlabPort not wired"))
    }

    fn put_aligned_frame(
        &self,
        _raw: &[u8],
        _frame_bytes: usize,
    ) -> model::Result<Vec<contracts::slab::ExtentPtr>> {
        Err(model::Error::backend_message("SlabPort not wired"))
    }

    fn pin_extent(
        &self,
        _ptr: &contracts::slab::ExtentPtr,
    ) -> model::Result<contracts::slab::ExtentPtr> {
        Err(model::Error::backend_message("SlabPort not wired"))
    }

    fn get_extent(&self, _ptr: &contracts::slab::ExtentPtr) -> model::Result<bytes::Bytes> {
        Err(model::Error::backend_message("SlabPort not wired"))
    }

    fn get_extents_parallel(
        &self,
        _ptrs: &[contracts::slab::ExtentPtr],
    ) -> model::Result<Vec<bytes::Bytes>> {
        Err(model::Error::backend_message("SlabPort not wired"))
    }

    fn release_extent(&self, _ptr: &contracts::slab::ExtentPtr) -> model::Result<()> {
        Err(model::Error::backend_message("SlabPort not wired"))
    }

    fn compact_eligible_slabs(&self) -> model::Result<contracts::slab::SlabCompactReport> {
        Err(model::Error::backend_message("SlabPort not wired"))
    }

    fn slab_location(
        &self,
        _slab_id: contracts::slab::SlabId,
    ) -> Option<contracts::slab::SlabLocation> {
        None
    }
}

#[cfg(test)]
pub(crate) fn test_slab_port_for_store(store: &Store) -> Arc<dyn SlabPort> {
    let root = store
        .stats()
        .ok()
        .and_then(|s| s.devices.into_iter().find(|d| d.id == 0 && d.image))
        .and_then(|d| d.path.canonicalize().ok())
        .map(|p| {
            let mut os = p.into_os_string();
            os.push(".tslab");
            std::path::PathBuf::from(os)
        })
        .unwrap_or_else(|| {
            std::env::temp_dir().join(format!("gamja-tslab-{}", model::hex::encode(&store.id())))
        });
    Arc::new(
        replication::slab::SlabFabric::open_local_dir(&root, None)
            .expect("test SlabFabric must open"),
    )
}

/// Cohesive Cold Tier 2 + `SlabPort` runtime owned by [`crate::engine::TableEngine`].
#[derive(Clone)]
pub(super) struct ColdTierRuntime {
    slab_port: Arc<dyn SlabPort>,
    cold_cache: Arc<ColdPostingCache>,
    cold_sparse_cache: Arc<ColdSparseCache>,
    vector_perf: Arc<AtomicVectorPerfMetrics>,
}

impl ColdTierRuntime {
    pub(super) fn with_store(store: &Store) -> Self {
        #[cfg(test)]
        let slab_port = test_slab_port_for_store(store);
        #[cfg(not(test))]
        let slab_port: Arc<dyn SlabPort> = {
            let _ = store;
            Arc::new(UnwiredSlabPort)
        };
        Self {
            slab_port,
            cold_cache: Arc::new(ColdPostingCache::new(DEFAULT_COLD_CACHE_BYTES)),
            cold_sparse_cache: Arc::new(ColdSparseCache::new(DEFAULT_COLD_CACHE_BYTES)),
            vector_perf: Arc::new(AtomicVectorPerfMetrics::default()),
        }
    }

    pub(super) fn set_slab_port(&mut self, slab_port: Arc<dyn SlabPort>) {
        self.slab_port = slab_port;
    }

    #[cfg(test)]
    pub(super) fn set_cold_cache_bytes(&mut self, max_bytes: usize) {
        self.cold_cache = Arc::new(ColdPostingCache::new(max_bytes));
        self.cold_sparse_cache = Arc::new(ColdSparseCache::new(max_bytes));
    }

    #[inline]
    pub(super) fn slab_port(&self) -> &Arc<dyn SlabPort> {
        &self.slab_port
    }

    #[inline]
    pub(super) fn slab_port_cloned(&self) -> Arc<dyn SlabPort> {
        Arc::clone(&self.slab_port)
    }

    #[inline]
    pub(super) fn cold_cache(&self) -> &Arc<ColdPostingCache> {
        &self.cold_cache
    }

    #[inline]
    pub(super) fn cold_sparse_cache(&self) -> &Arc<ColdSparseCache> {
        &self.cold_sparse_cache
    }

    #[inline]
    pub(super) fn perf(&self) -> &Arc<AtomicVectorPerfMetrics> {
        &self.vector_perf
    }

    pub(super) fn invalidate_spfresh_index(&self, table_id: TableId, vidx_id: u32) {
        self.cold_cache.invalidate_index(table_id, vidx_id);
    }

    pub(super) fn invalidate_sparse_index(&self, table_id: TableId, sidx_id: u32) {
        self.cold_sparse_cache.invalidate_index(table_id, sidx_id);
    }

    pub(super) fn invalidate_table(&self, table_id: TableId) {
        self.cold_cache.invalidate_table(table_id);
        self.cold_sparse_cache.invalidate_table(table_id);
    }
}
