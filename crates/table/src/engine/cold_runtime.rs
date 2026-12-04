//! Cold Tier 2 runtime subsystem: range-read port, S3-FIFO posting/sparse caches, and vector perf counters.

use crate::engine::vector_tiering::{
    AtomicVectorPerfMetrics, ColdPostingCache, ColdSparseCache, ColdVectorTierPort,
    DEFAULT_COLD_CACHE_BYTES,
};
use contracts::table::TableId;
use model::{Error, Result};
use std::sync::Arc;

/// Cohesive Cold Tier 2 runtime owned by [`crate::engine::TableEngine`].
#[derive(Clone)]
pub(super) struct ColdTierRuntime {
    cold_tier: Option<Arc<dyn ColdVectorTierPort>>,
    cold_cache: Arc<ColdPostingCache>,
    cold_sparse_cache: Arc<ColdSparseCache>,
    vector_perf: Arc<AtomicVectorPerfMetrics>,
}

impl ColdTierRuntime {
    pub(super) fn new() -> Self {
        Self {
            cold_tier: None,
            cold_cache: Arc::new(ColdPostingCache::new(DEFAULT_COLD_CACHE_BYTES)),
            cold_sparse_cache: Arc::new(ColdSparseCache::new(DEFAULT_COLD_CACHE_BYTES)),
            vector_perf: Arc::new(AtomicVectorPerfMetrics::default()),
        }
    }

    pub(super) fn set_cold_tier(&mut self, tier: Arc<dyn ColdVectorTierPort>) {
        self.cold_tier = Some(tier);
    }

    pub(super) fn set_cold_cache_bytes(&mut self, max_bytes: usize) {
        self.cold_cache = Arc::new(ColdPostingCache::new(max_bytes));
        self.cold_sparse_cache = Arc::new(ColdSparseCache::new(max_bytes));
    }

    #[inline]
    pub(super) fn cold_tier(&self) -> Option<&Arc<dyn ColdVectorTierPort>> {
        self.cold_tier.as_ref()
    }

    #[inline]
    pub(super) fn cold_tier_cloned(&self) -> Option<Arc<dyn ColdVectorTierPort>> {
        self.cold_tier.clone()
    }

    #[inline]
    pub(super) fn require_cold_tier(&self) -> Result<&dyn ColdVectorTierPort> {
        self.cold_tier.as_deref().ok_or(Error::InvalidArgument(
            "cold vector tier port not configured on TableEngine".into(),
        ))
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
