//! Cold Tier 2 `LRC(12,2,2)` range-read tiering, bounded S3-FIFO posting cache,
//! and lock-free atomic vector performance metrics.

mod cache;

pub use cache::ColdPostingCache;
pub(crate) use cache::{
    ColdSparseCache, DEFAULT_COLD_CACHE_BYTES, approx_posting_list_mem_bytes,
    approx_sparse_bucket_mem_bytes,
};

use crate::{
    engine::{
        TableEngine, WriteContext, WriteOpKind,
        codec::{corrupt, decode_raw_or_chunked_snap, encode_raw_or_chunked_tx},
        store_io,
    },
    keys,
};
use contracts::{
    replication::{ErasureScheme, SegmentId, StripeManifest},
    table::TableId,
};
use model::{Error, Result, ShardedCounter};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Write,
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

const COLD_MANIFEST_MAGIC: &[u8; 6] = b"GJSCV1";

/// Hexagonal port bridging `TableEngine` Cold Tier 2 `LRC(12,2,2)` sealing and direct
/// sub-range reading without introducing a `pool` dependency into `crates/table`.
pub trait ColdVectorTierPort: Send + Sync {
    fn scheme(&self) -> ErasureScheme;
    fn seal_segment(&self, segment_id: SegmentId, bytes: &[u8]) -> Result<StripeManifest>;
    fn read_range_direct(
        &self,
        manifest: &StripeManifest,
        offset: u64,
        length: u64,
        expected_digest: Option<[u8; 32]>,
        output: &mut dyn Write,
    ) -> Result<u64>;
}

/// Byte span and BLAKE3 integrity descriptor of one sealed posting list and its companion
/// raw vector array inside a Cold Tier 2 erasure-coded segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColdListExtent {
    pub offset: u64,
    pub byte_len: u32,
    pub digest: [u8; 32],
    pub raw_offset: u64,
    pub raw_byte_len: u32,
    pub raw_digest: [u8; 32],
}

/// Persisted Cold Tier 2 segment manifest for one SPFresh vector index.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColdVectorManifest {
    pub segment_id: SegmentId,
    pub stripe_manifest: StripeManifest,
    pub lists: BTreeMap<PostingListId, ColdListExtent>,
}

impl ColdVectorManifest {
    pub fn meta_key(table_id: TableId, vidx_id: u32) -> Result<Vec<u8>> {
        keys::spfresh_cold_meta_key(table_id, vidx_id)
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        let json = serde_json::to_vec(self).map_err(|e| {
            Error::Corruption(format!("failed to serialize ColdVectorManifest: {e}"))
        })?;
        Ok(model::binary::seal_blake3_frame(COLD_MANIFEST_MAGIC, &json))
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let body = model::binary::verify_blake3_frame(bytes, COLD_MANIFEST_MAGIC, 0)?;
        serde_json::from_slice(body)
            .map_err(|e| Error::Corruption(format!("failed to decode ColdVectorManifest: {e}")))
    }
}

/// Result summary returned by [`TableEngine::seal_cold_vector_lists`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ColdSealReport {
    pub segment_id: Option<SegmentId>,
    pub sealed_lists: usize,
    pub segment_bytes: u64,
    pub deleted_hot_bytes: u64,
}

/// Lock-free atomic vector storage and Cold Tier 2 performance counters exposed on [`TableEngine`].
#[derive(Debug, Default)]
pub struct AtomicVectorPerfMetrics {
    pub hot_extent_bytes: AtomicU64,
    pub cold_lrc_range_bytes_total: ShardedCounter,
    pub cold_lrc_segment_bytes: AtomicU64,
    pub cold_cache_hits_total: ShardedCounter,
    pub cold_cache_misses_total: ShardedCounter,
    pub spfresh_splits_total: ShardedCounter,
    pub spfresh_merges_total: ShardedCounter,
    pub rabitq4_fastscan_queries_total: ShardedCounter,
    pub cascade_stage1_screened_total: ShardedCounter,
    pub cascade_stage1_kept_total: ShardedCounter,
    pub cascade_stage2_scored_total: ShardedCounter,
    pub cascade_rerank_evaluated_total: ShardedCounter,
    pub cascade_rerank_early_stopped_total: ShardedCounter,
    pub(crate) retired_microbatch_fused_batches: ShardedCounter,
    pub(crate) retired_microbatch_fused_queries: ShardedCounter,
    pub(crate) retired_microbatch_bypassed: ShardedCounter,
    pub(crate) item_hydration_reads_total: ShardedCounter,
}

/// Point-in-time snapshot of [`AtomicVectorPerfMetrics`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VectorPerfMetricsSnapshot {
    pub hot_extent_bytes: u64,
    pub cold_lrc_range_bytes_total: u64,
    pub cold_lrc_segment_bytes: u64,
    pub cold_cache_hits_total: u64,
    pub cold_cache_misses_total: u64,
    pub spfresh_splits_total: u64,
    pub spfresh_merges_total: u64,
    pub rabitq4_fastscan_queries_total: u64,
    pub cascade_stage1_screened_total: u64,
    pub cascade_stage1_kept_total: u64,
    pub cascade_stage2_scored_total: u64,
    pub cascade_rerank_evaluated_total: u64,
    pub cascade_rerank_early_stopped_total: u64,
    pub microbatch_fused_batches_total: u64,
    pub microbatch_fused_queries_total: u64,
    pub microbatch_bypassed_total: u64,
}

impl AtomicVectorPerfMetrics {
    pub fn snapshot(&self) -> VectorPerfMetricsSnapshot {
        VectorPerfMetricsSnapshot {
            hot_extent_bytes: self.hot_extent_bytes.load(Ordering::Relaxed),
            cold_lrc_range_bytes_total: self.cold_lrc_range_bytes_total.get(),
            cold_lrc_segment_bytes: self.cold_lrc_segment_bytes.load(Ordering::Relaxed),
            cold_cache_hits_total: self.cold_cache_hits_total.get(),
            cold_cache_misses_total: self.cold_cache_misses_total.get(),
            spfresh_splits_total: self.spfresh_splits_total.get(),
            spfresh_merges_total: self.spfresh_merges_total.get(),
            rabitq4_fastscan_queries_total: self.rabitq4_fastscan_queries_total.get(),
            cascade_stage1_screened_total: self.cascade_stage1_screened_total.get(),
            cascade_stage1_kept_total: self.cascade_stage1_kept_total.get(),
            cascade_stage2_scored_total: self.cascade_stage2_scored_total.get(),
            cascade_rerank_evaluated_total: self.cascade_rerank_evaluated_total.get(),
            cascade_rerank_early_stopped_total: self.cascade_rerank_early_stopped_total.get(),
            microbatch_fused_batches_total: self.retired_microbatch_fused_batches.get(),
            microbatch_fused_queries_total: self.retired_microbatch_fused_queries.get(),
            microbatch_bypassed_total: self.retired_microbatch_bypassed.get(),
        }
    }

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

pub(crate) fn load_cold_manifest_snap(
    snap: &Snapshot,
    table_id: TableId,
    vidx_id: u32,
) -> Result<Option<ColdVectorManifest>> {
    let key = ColdVectorManifest::meta_key(table_id, vidx_id)?;
    let Some(raw) = snap.get(&key)? else {
        return Ok(None);
    };
    let bytes = decode_raw_or_chunked_snap(snap, &raw)?;
    ColdVectorManifest::decode(&bytes).map(Some)
}

pub(crate) fn load_full_cold_posting_list(
    tier: &dyn ColdVectorTierPort,
    manifest: &ColdVectorManifest,
    list_id: PostingListId,
) -> Result<PostingList> {
    let entry = manifest.lists.get(&list_id).ok_or(Error::NotFound)?;
    let mut buf = Vec::with_capacity(entry.byte_len as usize);
    let _read = tier.read_range_direct(
        &manifest.stripe_manifest,
        entry.offset,
        u64::from(entry.byte_len),
        Some(entry.digest),
        &mut buf,
    )?;
    if buf.len() != entry.byte_len as usize {
        return Err(corrupt("Cold Tier 2 posting list range length mismatch"));
    }
    PostingList::decode(&buf)
}

impl TableEngine {
    /// Seals selected (or all) hot SPFresh posting lists + raw vectors into a Cold Tier 2
    /// erasure-coded segment via `tier`, persists [`ColdVectorManifest`], and atomically
    /// deletes the corresponding hot `b"\x82ext/vec/..."` & `b"\x82ext/vraw/..."` keys.
    pub fn seal_cold_vector_lists(
        &self,
        table_id: TableId,
        index_name: &str,
        list_ids: Option<&[PostingListId]>,
        tier: &dyn ColdVectorTierPort,
    ) -> Result<ColdSealReport> {
        let _maint_guard = self.vector_maint_lock.lock();
        let schema = self.get_table_schema(table_id)?;
        let _vidx = schema
            .vector_indexes
            .iter()
            .find(|v| v.name == index_name)
            .ok_or(Error::InvalidArgument("vector index not found"))?;
        let vidx_id = keys::deterministic_index_id(index_name);

        let ctx = WriteContext {
            table_id,
            kind: WriteOpKind::VectorCompact,
        };
        self.bridge.before_write(&ctx)?;

        let snap = self.store.snapshot()?;
        let Some(dir) = store_io::load_centroid_directory(&snap, table_id, vidx_id)? else {
            return Err(Error::NotFound);
        };
        let existing_cold = load_cold_manifest_snap(&snap, table_id, vidx_id)?;

        let target_ids: Vec<PostingListId> = match list_ids {
            Some(ids) => {
                let mut merged = BTreeSet::new();
                if let Some(old) = &existing_cold {
                    merged.extend(old.lists.keys().copied());
                }
                for &id in ids {
                    if dir.entry(id).is_none() {
                        return Err(Error::NotFound);
                    }
                    merged.insert(id);
                }
                merged.into_iter().collect()
            }
            None => dir.entries.iter().map(|e| e.list_id).collect(),
        };

        if target_ids.is_empty() {
            return Ok(ColdSealReport {
                segment_id: None,
                sealed_lists: 0,
                segment_bytes: 0,
                deleted_hot_bytes: 0,
            });
        }

        let mut segment_buf = Vec::new();
        let mut cold_lists = BTreeMap::new();
        let mut hot_to_delete = Vec::new();

        for list_id in target_ids {
            let list = match store_io::load_posting_list(&snap, table_id, vidx_id, list_id) {
                Ok(l) => {
                    hot_to_delete.push(list_id);
                    l
                }
                Err(Error::NotFound) => {
                    let old_cold = existing_cold.as_ref().ok_or(Error::NotFound)?;
                    load_full_cold_posting_list(tier, old_cold, list_id)?
                }
                Err(err) => return Err(err),
            };

            let encoded = list.encode()?;
            let offset = segment_buf.len() as u64;
            let byte_len = u32::try_from(encoded.len())
                .map_err(|_| Error::InvalidArgument("cold posting list exceeds u32 length"))?;
            let digest = *blake3::hash(&encoded).as_bytes();
            segment_buf.extend_from_slice(&encoded);

            let raw_offset = segment_buf.len() as u64;
            let raw_byte_len = u32::try_from(list.raw_vecs.len())
                .map_err(|_| Error::InvalidArgument("cold raw_vecs exceeds u32 length"))?;
            let raw_digest = *blake3::hash(&list.raw_vecs).as_bytes();
            segment_buf.extend_from_slice(&list.raw_vecs);

            cold_lists.insert(
                list_id,
                ColdListExtent {
                    offset,
                    byte_len,
                    digest,
                    raw_offset,
                    raw_byte_len,
                    raw_digest,
                },
            );
        }
        drop(snap);

        let seg_hash = blake3::hash(&segment_buf);
        let mut seg_bytes: [u8; 16] = model::binary::read_bytes(&seg_hash.as_bytes()[..16])?;
        if seg_bytes == [0; 16] {
            seg_bytes[0] = 1;
        }
        let segment_id = SegmentId(seg_bytes);
        let stripe_manifest = tier.seal_segment(segment_id, &segment_buf)?;
        let segment_bytes = segment_buf.len() as u64;

        let manifest = ColdVectorManifest {
            segment_id,
            stripe_manifest,
            lists: cold_lists,
        };
        let manifest_bytes = manifest.encode()?;
        let meta_key = ColdVectorManifest::meta_key(table_id, vidx_id)?;

        let mut deleted_hot_bytes = 0u64;
        self.execute_write_tx(table_id, &ctx, |tx| {
            let old_raw = tx.get(&meta_key)?;
            let stored = encode_raw_or_chunked_tx(
                tx,
                table_id,
                &meta_key,
                &manifest_bytes,
                old_raw.as_deref(),
            )?;
            tx.put(&meta_key, &stored)?;
            for list_id in &hot_to_delete {
                let removed = store_io::delete_posting_list(tx, table_id, vidx_id, *list_id)?;
                deleted_hot_bytes = deleted_hot_bytes.saturating_add(removed);
            }
            Ok(())
        })?;

        self.bridge.after_commit(&ctx, self.store.generation()?)?;
        self.invalidate_spfresh_index(table_id, vidx_id);
        self.vector_perf
            .adjust_hot_extent_bytes(0, deleted_hot_bytes);
        self.vector_perf
            .cold_lrc_segment_bytes
            .store(segment_bytes, Ordering::Relaxed);

        Ok(ColdSealReport {
            segment_id: Some(segment_id),
            sealed_lists: manifest.lists.len(),
            segment_bytes,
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
        let version = manifest.stripe_manifest.manifest_epoch;
        let cache_key = (table_id, vidx_id, list_id, version);
        if let Some(hit) = self.cold_cache.get(&cache_key) {
            self.vector_perf.cold_cache_hits_total.inc();
            return Ok(hit);
        }

        self.vector_perf.cold_cache_misses_total.inc();
        let tier = self.cold_tier.as_deref().ok_or(Error::InvalidArgument(
            "cold vector tier port not configured on TableEngine",
        ))?;
        let mut buf = Vec::with_capacity(entry.byte_len as usize);
        let fetched = tier.read_range_direct(
            &manifest.stripe_manifest,
            entry.offset,
            u64::from(entry.byte_len),
            Some(entry.digest),
            &mut buf,
        )?;
        self.vector_perf.cold_lrc_range_bytes_total.add(fetched);
        if buf.len() != entry.byte_len as usize {
            return Err(corrupt("Cold Tier 2 posting list range length mismatch"));
        }
        let mut list = PostingList::decode(&buf)?;
        list.raw_vecs.clear();
        list.raw_vecs.shrink_to_fit();
        let approx = approx_posting_list_mem_bytes(&list);
        let arc = Arc::new(list);
        self.cold_cache.insert(cache_key, Arc::clone(&arc), approx);
        Ok(arc)
    }

    pub(crate) fn fetch_cold_raw_vectors(
        &self,
        manifest: &ColdVectorManifest,
        raw_encoding: RawEncoding,
        dim: usize,
        targets: &[(usize, PostingListId, usize)], // (out_idx, list_id, slot)
        out_f32: &mut [f32],
    ) -> Result<()> {
        if targets.is_empty() {
            return Ok(());
        }
        let tier = self.cold_tier.as_deref().ok_or(Error::InvalidArgument(
            "cold vector tier port not configured on TableEngine",
        ))?;
        let raw_stride = raw_encoding.bytes_per_vec(dim);

        // Targets arrive sorted by (list_id, slot); coalesce contiguous spans per list.
        let mut i = 0usize;
        let mut span_buf = Vec::new();
        while i < targets.len() {
            let (first_out_idx, list_id, first_slot) = targets[i];
            let entry = manifest.lists.get(&list_id).ok_or(Error::NotFound)?;
            let mut end_slot = first_slot + 1;
            let mut j = i + 1;
            while j < targets.len() && targets[j].1 == list_id && targets[j].2 == end_slot {
                end_slot += 1;
                j += 1;
            }
            let end_byte = end_slot
                .checked_mul(raw_stride)
                .ok_or_else(|| corrupt("cold raw vector span overflow"))?;
            if end_byte > entry.raw_byte_len as usize {
                return Err(corrupt("cold raw vector slot out of bounds"));
            }
            let span_offset = entry.raw_offset + (first_slot * raw_stride) as u64;
            let span_len = (end_slot - first_slot) * raw_stride;
            span_buf.clear();
            span_buf.reserve(span_len);
            let fetched = tier.read_range_direct(
                &manifest.stripe_manifest,
                span_offset,
                span_len as u64,
                None,
                &mut span_buf,
            )?;
            self.vector_perf.cold_lrc_range_bytes_total.add(fetched);
            if span_buf.len() != span_len {
                return Err(corrupt("Cold Tier 2 raw vector range length mismatch"));
            }
            for k in 0..(j - i) {
                let out_idx = if k == 0 {
                    first_out_idx
                } else {
                    targets[i + k].0
                };
                let raw_slice = &span_buf[k * raw_stride..(k + 1) * raw_stride];
                decode_raw_slice_to_f32(
                    raw_encoding,
                    raw_slice,
                    &mut out_f32[out_idx * dim..(out_idx + 1) * dim],
                );
            }
            i = j;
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
