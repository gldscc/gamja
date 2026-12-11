//! Cold Tier 2 runtime subsystem: universal `SlabPort`, S3-FIFO posting/sparse caches, and vector perf counters.

use crate::{
    engine::{
        TableEngine,
        codec::decode_raw_or_slab,
        hybrid::codec::ColdSparseManifest,
        schema_cache::table_directory_prefix,
        store_io::scan_snapshot_prefix,
        vector_tiering::{
            AtomicVectorPerfMetrics, ColdPostingCache, ColdSparseCache, ColdVectorManifest,
            DEFAULT_COLD_CACHE_BYTES,
        },
    },
    keys::ColdManifestKind,
};
use contracts::{slab::SlabPort, table::TableId};
use model::{Result, binary::read_u64_be, log};
use std::sync::Arc;
use volume::Store;

#[cfg(test)]
pub(crate) fn test_slab_port_for_store(store: &Store) -> Arc<dyn SlabPort> {
    Arc::new(
        replication::slab::SlabFabric::open_embedded_container(store.block_container(), None)
            .expect("embedded test SlabFabric must open"),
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
    pub(super) fn new(store: &Store, slab_port: Arc<dyn SlabPort>) -> Self {
        let runtime = Self {
            slab_port,
            cold_cache: Arc::new(ColdPostingCache::new(DEFAULT_COLD_CACHE_BYTES)),
            cold_sparse_cache: Arc::new(ColdSparseCache::new(DEFAULT_COLD_CACHE_BYTES)),
            vector_perf: Arc::new(AtomicVectorPerfMetrics::default()),
        };
        runtime.reload_cold_index_bytes(store);
        runtime
    }

    fn reload_cold_index_bytes(&self, store: &Store) {
        if let Err(err) = seed_cold_index_bytes(store, self.slab_port.as_ref(), &self.vector_perf) {
            log::warn(
                "table",
                "could not finish loading cold index accounting",
                &[log::Field::display("error", &err)],
            );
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

impl TableEngine {
    /// Reconcile the initial inventory while replica projection is excluded by the caller.
    pub fn reload_cold_index_bytes(&self) {
        self.cold_runtime.reload_cold_index_bytes(&self.store);
    }

    /// Refresh the cold-byte gauge for manifest keys touched by committed replica projection.
    pub fn refresh_projected_cold_index_bytes<'a>(
        &self,
        keys: impl Iterator<Item = &'a [u8]>,
    ) -> Result<()> {
        let mut manifests = keys
            .filter_map(|key| ColdManifestKind::from_key(key).map(|kind| (key, kind)))
            .peekable();
        if manifests.peek().is_none() {
            return Ok(());
        }
        let snap = self.store.snapshot()?;
        let slab = self.cold_runtime.slab_port().as_ref();
        let mut changes = Vec::new();
        for (key, kind) in manifests {
            match snap.get_with(key, |raw| cold_manifest_bytes(kind, slab, raw)) {
                Ok(bytes) => changes.push((key.to_vec(), bytes.unwrap_or(0))),
                Err(err) => log::warn(
                    "table",
                    "could not refresh projected cold manifest for index accounting",
                    &[
                        log::Field::debug("key", &key),
                        log::Field::display("error", &err),
                    ],
                ),
            }
        }
        self.cold_runtime.perf().record_cold_index_bytes(changes);
        Ok(())
    }
}

pub(super) fn cold_manifest_bytes(
    kind: ColdManifestKind,
    slab: &dyn SlabPort,
    raw: &[u8],
) -> Result<u64> {
    let bytes = decode_raw_or_slab(slab, raw)?;
    match kind {
        ColdManifestKind::Dense => Ok(ColdVectorManifest::decode(&bytes)?.total_logical_bytes()),
        ColdManifestKind::Sparse => Ok(ColdSparseManifest::decode(&bytes)?.total_logical_bytes()),
    }
}

fn seed_cold_index_bytes(
    store: &Store,
    slab: &dyn SlabPort,
    perf: &AtomicVectorPerfMetrics,
) -> Result<()> {
    let snap = store.snapshot()?;
    let directory = table_directory_prefix()?;
    let mut entries = Vec::new();
    scan_snapshot_prefix(&snap, &directory, None, true, |key, _| {
        let table_id = TableId(read_u64_be(&key[directory.len()..])?);
        for kind in [ColdManifestKind::Dense, ColdManifestKind::Sparse] {
            let prefix = kind.prefix(table_id)?;
            scan_snapshot_prefix(&snap, &prefix, None, true, |key, raw| {
                match cold_manifest_bytes(kind, slab, raw) {
                    Ok(bytes) => entries.push((key.to_vec(), bytes)),
                    Err(err) => log::warn(
                        "table",
                        "could not load cold manifest for index accounting",
                        &[
                            log::Field::debug("key", &key),
                            log::Field::display("error", &err),
                        ],
                    ),
                }
                Ok(true)
            })?;
        }
        Ok(true)
    })?;
    perf.replace_cold_index_bytes(entries);
    Ok(())
}
