//! Cold Tier 2 `SlabPort` range-read tiering, bounded S3-FIFO posting cache,
//! and lock-free atomic vector performance metrics.

mod cache;
pub(crate) mod codec;

pub use cache::ColdPostingCache;
pub(crate) use cache::{
    ColdSparseCache, DEFAULT_COLD_CACHE_BYTES, approx_posting_list_mem_bytes,
    approx_sparse_bucket_mem_bytes,
};
pub use codec::{ColdListExtent, ColdVectorManifest};

use crate::{
    engine::{
        TableEngine, WriteContext, WriteOpKind,
        codec::{decode_raw_or_slab, encode_raw_or_slab_owned_tx},
        store_io,
    },
    keys,
};
use contracts::{
    slab::{ExtentPtr, SlabPort},
    table::TableId,
};
use model::{
    Error, Result, ShardedCounter,
    cdc::{GearTable, SuperFeatureSketch},
    io,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};
use vector::{
    RawEncoding,
    spfresh::{PostingList, PostingListId},
};
use volume::Snapshot;

/// Result summary returned by [`TableEngine::seal_cold_vector_lists`] and [`TableEngine::seal_cold_sparse_lists`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ColdSealReport {
    pub sealed_lists: usize,
    pub segment_bytes: u64,
    pub deleted_hot_bytes: u64,
}

macro_rules! define_vector_perf_metrics {
    (
        atomic_gauges: [ $( $gauge_vis:vis $gauge:ident ),* $(,)? ],
        sharded_counters: [ $( $counter_vis:vis $counter:ident ),* $(,)? ],
        mapped_counters: [ $( $atomic_vis:vis $atomic_name:ident => $snap_name:ident ),* $(,)? ],
        atomic_only: [ $( $only_vis:vis $only_name:ident : $only_ty:ty ),* $(,)? ],
    ) => {
        /// Lock-free atomic vector storage and Cold Tier 2 performance counters exposed on [`TableEngine`].
        #[derive(Debug, Default)]
        pub struct AtomicVectorPerfMetrics {
            $( $gauge_vis $gauge: AtomicU64, )*
            $( $counter_vis $counter: ShardedCounter, )*
            $( $atomic_vis $atomic_name: ShardedCounter, )*
            $( $only_vis $only_name: $only_ty, )*
        }

        /// Point-in-time snapshot of [`AtomicVectorPerfMetrics`].
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
        pub struct VectorPerfMetricsSnapshot {
            $( pub $gauge: u64, )*
            $( pub $counter: u64, )*
            $( pub $snap_name: u64, )*
        }

        impl AtomicVectorPerfMetrics {
            pub fn snapshot(&self) -> VectorPerfMetricsSnapshot {
                VectorPerfMetricsSnapshot {
                    $( $gauge: self.$gauge.load(Ordering::Relaxed), )*
                    $( $counter: self.$counter.get(), )*
                    $( $snap_name: self.$atomic_name.get(), )*
                }
            }
        }
    };
}

define_vector_perf_metrics! {
    atomic_gauges: [
        pub hot_extent_bytes,
        pub cold_lrc_segment_bytes,
    ],
    sharded_counters: [
        pub cold_lrc_range_bytes_total,
        pub cold_cache_hits_total,
        pub cold_cache_misses_total,
        pub spfresh_splits_total,
        pub spfresh_merges_total,
        pub rabitq4_fastscan_queries_total,
        pub cascade_stage1_screened_total,
        pub cascade_stage1_kept_total,
        pub cascade_stage2_scored_total,
        pub cascade_rerank_evaluated_total,
        pub cascade_rerank_early_stopped_total,
    ],
    mapped_counters: [
        pub(crate) retired_microbatch_fused_batches => microbatch_fused_batches_total,
        pub(crate) retired_microbatch_fused_queries => microbatch_fused_queries_total,
        pub(crate) retired_microbatch_bypassed => microbatch_bypassed_total,
    ],
    atomic_only: [
        pub(crate) item_hydration_reads_total: ShardedCounter,
    ],
}

impl AtomicVectorPerfMetrics {
    #[inline]
    pub(crate) fn record_cascade(&self, stats: &vector::spfresh::CascadeStats) {
        if stats.stage1_screened > 0 {
            self.cascade_stage1_screened_total
                .add(stats.stage1_screened as u64);
        }
        if stats.stage1_kept > 0 {
            self.cascade_stage1_kept_total.add(stats.stage1_kept as u64);
        }
        if stats.stage2_scored > 0 {
            self.cascade_stage2_scored_total
                .add(stats.stage2_scored as u64);
        }
        if stats.rerank_evaluated > 0 {
            self.cascade_rerank_evaluated_total
                .add(stats.rerank_evaluated as u64);
        }
        if stats.rerank_early_stopped > 0 {
            self.cascade_rerank_early_stopped_total
                .add(stats.rerank_early_stopped as u64);
        }
    }

    #[inline]
    pub(crate) fn retire_microbatch(&self, stats: vector::spfresh::MicroBatchStats) {
        if stats.fused_batches > 0 {
            self.retired_microbatch_fused_batches
                .add(stats.fused_batches);
        }
        if stats.fused_queries > 0 {
            self.retired_microbatch_fused_queries
                .add(stats.fused_queries);
        }
        if stats.bypassed_count > 0 {
            self.retired_microbatch_bypassed.add(stats.bypassed_count);
        }
    }

    pub(crate) fn adjust_hot_extent_bytes(&self, added: u64, removed: u64) {
        let _ = self
            .hot_extent_bytes
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
                Some(cur.saturating_sub(removed).saturating_add(added))
            });
    }

    #[inline]
    pub(crate) fn record_item_hydration_read(&self) {
        self.item_hydration_reads_total.inc();
    }

    #[cfg(test)]
    #[inline]
    pub(crate) fn item_hydration_reads(&self) -> u64 {
        self.item_hydration_reads_total.get()
    }
}

pub(crate) struct SlabCommitGuard<'a> {
    slab: &'a dyn SlabPort,
    pub(crate) committed_ptrs: Vec<ExtentPtr>,
    active: bool,
}

impl<'a> SlabCommitGuard<'a> {
    pub(crate) fn new(slab: &'a dyn SlabPort) -> Self {
        Self {
            slab,
            committed_ptrs: Vec::new(),
            active: true,
        }
    }

    pub(crate) fn put_chunk(&mut self, bytes: &[u8]) -> Result<ExtentPtr> {
        let ptr = self.slab.put_chunk(bytes)?;
        self.committed_ptrs.push(ptr);
        Ok(ptr)
    }

    pub(crate) fn put_chunks(&mut self, slices: &[&[u8]]) -> Result<Vec<ExtentPtr>> {
        if slices.is_empty() {
            return Ok(Vec::new());
        }
        let batch: Vec<(&[u8], SuperFeatureSketch)> = slices
            .iter()
            .map(|&slice| (slice, GearTable::DEFAULT.sketch(slice)))
            .collect();
        let ptrs = self.slab.put_chunks(&batch)?;
        self.committed_ptrs.extend_from_slice(&ptrs);
        Ok(ptrs)
    }

    pub(crate) fn disarm(mut self) {
        self.active = false;
    }
}

impl Drop for SlabCommitGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            for ptr in self.committed_ptrs.drain(..) {
                let _ = self.slab.release_extent(&ptr);
            }
        }
    }
}

pub(crate) fn load_cold_manifest_snap(
    snap: &Snapshot,
    slab: &dyn SlabPort,
    table_id: TableId,
    vidx_id: u32,
) -> Result<Option<ColdVectorManifest>> {
    let key = ColdVectorManifest::meta_key(table_id, vidx_id)?;
    let Some(raw) = snap.get(&key)? else {
        return Ok(None);
    };
    let bytes = decode_raw_or_slab(slab, &raw)?;
    ColdVectorManifest::decode(&bytes).map(Some)
}

pub(crate) fn load_full_cold_posting_list(
    slab: &dyn SlabPort,
    manifest: &ColdVectorManifest,
    list_id: PostingListId,
) -> Result<PostingList> {
    let entry = manifest.lists.get(&list_id).ok_or(Error::NotFound)?;
    let bytes = slab.get_extent(&entry.posting_ptr)?;
    let mut list = PostingList::decode(&bytes)?;
    if list.raw_vecs.is_empty() && !entry.raw_ptrs.is_empty() {
        let raw_chunks = slab.get_extents_parallel(&entry.raw_ptrs)?;
        for chunk in raw_chunks {
            list.raw_vecs.extend_from_slice(&chunk);
        }
    }
    Ok(list)
}

impl TableEngine {
    /// Seals selected (or all) hot SPFresh posting lists 1-pass directly into `SlabPort`,
    /// persists [`ColdVectorManifest`] carrying `ExtentPtr`s, and atomically deletes hot extents.
    pub fn seal_cold_vector_lists(
        &self,
        table_id: TableId,
        index_name: &str,
        list_ids: Option<&[PostingListId]>,
    ) -> Result<ColdSealReport> {
        io::with_class(io::Class::Background, || {
            self.seal_cold_vector_lists_inner(table_id, index_name, list_ids)
        })
    }

    fn seal_cold_vector_lists_inner(
        &self,
        table_id: TableId,
        index_name: &str,
        list_ids: Option<&[PostingListId]>,
    ) -> Result<ColdSealReport> {
        let schema = self.get_table_schema(table_id)?;
        schema
            .vector_indexes
            .iter()
            .find(|v| v.name == index_name)
            .ok_or(Error::InvalidArgument("vector index not found".into()))?;
        let vidx_id = keys::deterministic_index_id(index_name);
        let _maint_guard = self.vector_maint_lock.lock();

        let ctx = WriteContext {
            table_id,
            kind: WriteOpKind::VectorCompact,
        };
        self.bridge.before_write(&ctx)?;

        let snap = self.store.snapshot()?;
        let slab = self.slab_port().as_ref();
        let existing_cold = load_cold_manifest_snap(&snap, slab, table_id, vidx_id)?;
        let ext_prefix = keys::vec_list_extent_index_prefix(table_id, vidx_id)?;
        let mut hot_lists = BTreeSet::new();
        store_io::scan_snapshot_prefix(&snap, &ext_prefix, None, true, |k, _v| {
            let list_id = model::binary::read_u32_be(
                k.get(ext_prefix.len()..)
                    .ok_or_else(|| Error::corruption("truncated vec list extent key"))?,
            )?;
            hot_lists.insert(list_id);
            Ok(true)
        })?;

        let to_seal: Vec<PostingListId> = match list_ids {
            Some(ids) => {
                let mut selected = BTreeSet::new();
                for &lid in ids {
                    if hot_lists.contains(&lid) {
                        selected.insert(lid);
                    } else if !existing_cold
                        .as_ref()
                        .is_some_and(|c| c.lists.contains_key(&lid))
                    {
                        return Err(Error::NotFound);
                    }
                }
                selected.into_iter().collect()
            }
            None => hot_lists.into_iter().collect(),
        };
        if to_seal.is_empty() {
            return Ok(ColdSealReport {
                sealed_lists: 0,
                segment_bytes: 0,
                deleted_hot_bytes: 0,
            });
        }

        let mut lists = existing_cold
            .as_ref()
            .map_or_else(BTreeMap::new, |c| c.lists.clone());
        let mut slab_guard = SlabCommitGuard::new(slab);
        let mut sealed_bytes = 0u64;
        let mut replaced_ptrs = Vec::new();

        const TARGET_COLD_RAW_CHUNK_BYTES: usize = 16 * 1024;
        struct PendingSealList {
            lid: PostingListId,
            raw_chunk_vecs: u32,
            raw_count: usize,
        }
        let mut pending_payloads: Vec<Vec<u8>> =
            Vec::with_capacity(to_seal.len().saturating_mul(2));
        let mut pending_lists: Vec<PendingSealList> = Vec::with_capacity(to_seal.len());

        for &lid in &to_seal {
            let list = store_io::load_posting_list(&snap, slab, table_id, vidx_id, lid)?;
            let encoded_codes = list.encode()?;
            let mut raw_count = 0usize;
            let mut raw_chunk_vecs = 1u32;
            if !list.raw_vecs.is_empty() && !list.record_ids.is_empty() {
                let raw_stride = list.raw_vecs.len() / list.record_ids.len();
                raw_chunk_vecs = (TARGET_COLD_RAW_CHUNK_BYTES / raw_stride.max(1)).max(1) as u32;
                let chunk_bytes = (raw_chunk_vecs as usize) * raw_stride;
                for slice in list.raw_vecs.chunks(chunk_bytes) {
                    sealed_bytes = sealed_bytes.saturating_add(slice.len() as u64);
                    pending_payloads.push(slice.to_vec());
                    raw_count += 1;
                }
            }
            sealed_bytes = sealed_bytes.saturating_add(encoded_codes.len() as u64);
            pending_payloads.push(encoded_codes);
            pending_lists.push(PendingSealList {
                lid,
                raw_chunk_vecs,
                raw_count,
            });
        }

        let slice_refs: Vec<&[u8]> = pending_payloads.iter().map(Vec::as_slice).collect();
        let all_ptrs = slab_guard.put_chunks(&slice_refs)?;
        let mut ptr_iter = all_ptrs.into_iter();
        for pending in pending_lists {
            let mut raw_ptrs = Vec::with_capacity(pending.raw_count);
            for _ in 0..pending.raw_count {
                raw_ptrs.push(ptr_iter.next().ok_or_else(|| {
                    Error::backend_message("put_chunks returned fewer pointers than requested")
                })?);
            }
            let posting_ptr = ptr_iter
                .next()
                .ok_or_else(|| Error::backend_message("put_chunks missing posting list pointer"))?;
            if let Some(prev) = lists.insert(
                pending.lid,
                ColdListExtent {
                    posting_ptr,
                    raw_chunk_vecs: pending.raw_chunk_vecs,
                    raw_ptrs,
                },
            ) {
                replaced_ptrs.push(prev.posting_ptr);
                replaced_ptrs.extend(prev.raw_ptrs);
            }
        }
        drop(snap);

        let replaced_bytes: u64 = replaced_ptrs.iter().map(|p| u64::from(p.raw_len)).sum();

        let next_epoch = existing_cold.map_or(1, |c| c.manifest_epoch.saturating_add(1));
        let cold_key = ColdVectorManifest::meta_key(table_id, vidx_id)?;
        let encoded_manifest = ColdVectorManifest {
            manifest_epoch: next_epoch,
            lists,
        }
        .encode()?;
        let sealed_lists = to_seal.len();
        let mut deleted_hot_bytes = 0u64;

        self.execute_write_tx(table_id, &ctx, |tx| {
            let old_raw = tx.get(&cold_key)?;
            let stored = encode_raw_or_slab_owned_tx(tx, encoded_manifest, old_raw.as_deref())?;
            tx.put_owned(cold_key, stored)?;
            for &lid in &to_seal {
                deleted_hot_bytes = deleted_hot_bytes
                    .saturating_add(store_io::delete_posting_list(tx, table_id, vidx_id, lid)?);
            }
            for ptr in replaced_ptrs {
                tx.schedule_slab_release(ptr);
            }
            Ok(())
        })?;

        slab_guard.disarm();
        let post_gen = self.store.generation()?;
        self.invalidate_spfresh_index(table_id, vidx_id);
        let perf = self.cold_runtime.perf();
        if sealed_bytes >= replaced_bytes {
            perf.cold_lrc_segment_bytes
                .fetch_add(sealed_bytes - replaced_bytes, Ordering::Relaxed);
        } else {
            perf.cold_lrc_segment_bytes
                .fetch_sub(replaced_bytes - sealed_bytes, Ordering::Relaxed);
        }
        if deleted_hot_bytes > 0 {
            perf.adjust_hot_extent_bytes(0, deleted_hot_bytes);
        }
        self.bridge.after_commit(&ctx, post_gen)?;

        Ok(ColdSealReport {
            sealed_lists,
            segment_bytes: sealed_bytes,
            deleted_hot_bytes,
        })
    }

    pub(crate) fn load_cold_posting_list(
        &self,
        table_id: TableId,
        vidx_id: u32,
        manifest: &ColdVectorManifest,
        list_id: PostingListId,
    ) -> Result<Arc<PostingList>> {
        let entry = manifest.lists.get(&list_id).ok_or(Error::NotFound)?;
        let cache_key = (table_id, vidx_id, list_id, manifest.manifest_epoch);
        let perf = self.cold_runtime.perf();
        if let Some(hit) = self.cold_runtime.cold_cache().get(&cache_key) {
            perf.cold_cache_hits_total.inc();
            return Ok(hit);
        }

        perf.cold_cache_misses_total.inc();
        let bytes = self.slab_port().get_extent(&entry.posting_ptr)?;
        perf.cold_lrc_range_bytes_total.add(bytes.len() as u64);
        let mut list = PostingList::decode(&bytes)?;
        list.raw_vecs.clear();
        list.raw_vecs.shrink_to_fit();
        let approx = approx_posting_list_mem_bytes(&list);
        let arc = Arc::new(list);
        self.cold_runtime
            .cold_cache()
            .insert(cache_key, Arc::clone(&arc), approx);
        Ok(arc)
    }

    pub(crate) fn fetch_cold_raw_vectors(
        &self,
        manifest: &ColdVectorManifest,
        raw_encoding: RawEncoding,
        dim: usize,
        meta: &mut std::collections::HashMap<
            PostingListId,
            crate::engine::vector_search::LoadedSearchList,
        >,
        targets: &[(usize, PostingListId, usize)],
        out_f32: &mut [f32],
    ) -> Result<()> {
        if targets.is_empty() {
            return Ok(());
        }
        let raw_stride = raw_encoding.bytes_per_vec(dim);
        let mut missing_keys: Vec<(PostingListId, usize)> = Vec::new();
        let mut ptrs = Vec::new();
        for &(_, list_id, slot) in targets {
            let entry = manifest.lists.get(&list_id).ok_or(Error::NotFound)?;
            let chunk_vecs = usize::try_from(entry.raw_chunk_vecs.max(1)).unwrap_or(1);
            let sub_idx = slot / chunk_vecs;
            let already_loaded = meta
                .get(&list_id)
                .is_some_and(|e| e.cold_raw_chunks.contains_key(&sub_idx));
            if !already_loaded && !missing_keys.contains(&(list_id, sub_idx)) {
                let raw_ptr = entry.raw_ptrs.get(sub_idx).ok_or_else(|| {
                    Error::corruption("cold raw vector chunk missing for posting list")
                })?;
                missing_keys.push((list_id, sub_idx));
                ptrs.push(*raw_ptr);
            }
        }
        if !ptrs.is_empty() {
            let raw_chunks = self.slab_port().get_extents_parallel(&ptrs)?;
            let total_bytes: u64 = raw_chunks.iter().map(|b| b.len() as u64).sum();
            self.cold_runtime
                .perf()
                .cold_lrc_range_bytes_total
                .add(total_bytes);
            for ((list_id, sub_idx), chunk) in missing_keys.into_iter().zip(raw_chunks) {
                if let Some(entry) = meta.get_mut(&list_id) {
                    entry.cold_raw_chunks.insert(sub_idx, chunk);
                }
            }
        }

        for &(out_idx, list_id, slot) in targets {
            let entry = manifest.lists.get(&list_id).ok_or(Error::NotFound)?;
            let chunk_vecs = usize::try_from(entry.raw_chunk_vecs.max(1)).unwrap_or(1);
            let sub_idx = slot / chunk_vecs;
            let local_slot = slot % chunk_vecs;
            let raw_buf = meta
                .get(&list_id)
                .and_then(|e| e.cold_raw_chunks.get(&sub_idx).map(bytes::Bytes::as_ref))
                .ok_or(Error::NotFound)?;
            let start = local_slot
                .checked_mul(raw_stride)
                .ok_or_else(|| Error::corruption("cold raw vector slot overflow"))?;
            let end = start
                .checked_add(raw_stride)
                .filter(|&e| e <= raw_buf.len())
                .ok_or_else(|| Error::corruption("cold raw vector slot out of bounds"))?;
            decode_raw_slice_to_f32(
                raw_encoding,
                &raw_buf[start..end],
                &mut out_f32[out_idx * dim..(out_idx + 1) * dim],
            );
        }
        Ok(())
    }
}

pub(crate) fn decode_raw_slice_to_f32(encoding: RawEncoding, raw: &[u8], out: &mut [f32]) {
    match encoding {
        RawEncoding::Float32 => {
            let (chunks, _) = raw.as_chunks::<4>();
            for (src, dst) in chunks.iter().zip(out.iter_mut()) {
                *dst = f32::from_le_bytes(*src);
            }
        }
        RawEncoding::Float16 => vector::f16::decode_f16_le(raw, out),
    }
}

#[cfg(test)]
mod perf_metrics_tests {
    use super::*;
    use std::sync::Barrier;

    #[test]
    fn atomic_vector_perf_metrics_sharded_counters_concurrent_snapshot() {
        let metrics = Arc::new(AtomicVectorPerfMetrics::default());
        let threads = 8usize;
        let iters = 250u64;
        let barrier = Arc::new(Barrier::new(threads));

        std::thread::scope(|scope| {
            for _ in 0..threads {
                let m = Arc::clone(&metrics);
                let b = Arc::clone(&barrier);
                scope.spawn(move || {
                    b.wait();
                    for _ in 0..iters {
                        m.cold_lrc_range_bytes_total.add(64);
                        m.cold_cache_hits_total.inc();
                        m.cold_cache_misses_total.inc();
                        m.spfresh_splits_total.add(2);
                        m.spfresh_merges_total.inc();
                        m.rabitq4_fastscan_queries_total.inc();
                        m.record_cascade(&vector::spfresh::CascadeStats {
                            stage1_screened: 10,
                            stage1_kept: 5,
                            stage2_scored: 3,
                            rerank_evaluated: 2,
                            rerank_early_stopped: 1,
                        });
                        m.retire_microbatch(vector::spfresh::MicroBatchStats {
                            total_queries: 4,
                            bypassed_count: 1,
                            fused_batches: 1,
                            fused_queries: 3,
                        });
                        m.record_item_hydration_read();
                    }
                });
            }
        });

        let total = threads as u64 * iters;
        let snap = metrics.snapshot();
        assert_eq!(snap.cold_lrc_range_bytes_total, total * 64);
        assert_eq!(snap.cold_cache_hits_total, total);
        assert_eq!(snap.cold_cache_misses_total, total);
        assert_eq!(snap.spfresh_splits_total, total * 2);
        assert_eq!(snap.spfresh_merges_total, total);
        assert_eq!(snap.rabitq4_fastscan_queries_total, total);
        assert_eq!(snap.cascade_stage1_screened_total, total * 10);
        assert_eq!(snap.cascade_stage1_kept_total, total * 5);
        assert_eq!(snap.cascade_stage2_scored_total, total * 3);
        assert_eq!(snap.cascade_rerank_evaluated_total, total * 2);
        assert_eq!(snap.cascade_rerank_early_stopped_total, total);
        assert_eq!(snap.microbatch_fused_batches_total, total);
        assert_eq!(snap.microbatch_fused_queries_total, total * 3);
        assert_eq!(snap.microbatch_bypassed_total, total);
        assert_eq!(metrics.item_hydration_reads(), total);
    }
}
