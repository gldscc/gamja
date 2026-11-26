//! Cold Tier 2 `LRC(12,2,2)` range-read tiering, bounded S3-FIFO posting cache,
//! and lock-free atomic vector performance metrics.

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
use model::{Error, Result};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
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
const BLAKE3_LEN: usize = 32;
pub(crate) const DEFAULT_COLD_CACHE_BYTES: usize = 16 * 1024 * 1024;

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
        let mut out = Vec::with_capacity(COLD_MANIFEST_MAGIC.len() + json.len() + BLAKE3_LEN);
        out.extend_from_slice(COLD_MANIFEST_MAGIC);
        out.extend_from_slice(&json);
        let digest = blake3::hash(&out);
        out.extend_from_slice(digest.as_bytes());
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < COLD_MANIFEST_MAGIC.len() + BLAKE3_LEN
            || &bytes[..COLD_MANIFEST_MAGIC.len()] != COLD_MANIFEST_MAGIC
        {
            return Err(corrupt("invalid ColdVectorManifest magic header"));
        }
        let split = bytes.len() - BLAKE3_LEN;
        let (payload, trailer) = bytes.split_at(split);
        if blake3::hash(payload).as_bytes() != trailer {
            return Err(corrupt("ColdVectorManifest BLAKE3 verification failed"));
        }
        serde_json::from_slice(&payload[COLD_MANIFEST_MAGIC.len()..])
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
    pub cold_lrc_range_bytes_total: AtomicU64,
    pub cold_lrc_segment_bytes: AtomicU64,
    pub cold_cache_hits_total: AtomicU64,
    pub cold_cache_misses_total: AtomicU64,
    pub spfresh_splits_total: AtomicU64,
    pub spfresh_merges_total: AtomicU64,
    pub rabitq4_fastscan_queries_total: AtomicU64,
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
}

impl AtomicVectorPerfMetrics {
    pub fn snapshot(&self) -> VectorPerfMetricsSnapshot {
        VectorPerfMetricsSnapshot {
            hot_extent_bytes: self.hot_extent_bytes.load(Ordering::Relaxed),
            cold_lrc_range_bytes_total: self.cold_lrc_range_bytes_total.load(Ordering::Relaxed),
            cold_lrc_segment_bytes: self.cold_lrc_segment_bytes.load(Ordering::Relaxed),
            cold_cache_hits_total: self.cold_cache_hits_total.load(Ordering::Relaxed),
            cold_cache_misses_total: self.cold_cache_misses_total.load(Ordering::Relaxed),
            spfresh_splits_total: self.spfresh_splits_total.load(Ordering::Relaxed),
            spfresh_merges_total: self.spfresh_merges_total.load(Ordering::Relaxed),
            rabitq4_fastscan_queries_total: self
                .rabitq4_fastscan_queries_total
                .load(Ordering::Relaxed),
        }
    }

    pub(crate) fn adjust_hot_extent_bytes(&self, added: u64, removed: u64) {
        let _ = self
            .hot_extent_bytes
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
                Some(cur.saturating_sub(removed).saturating_add(added))
            });
    }
}

pub(crate) type ColdCacheKey = (TableId, u32, PostingListId, u64);

#[derive(Clone)]
struct S3CacheEntry {
    list: Arc<PostingList>,
    bytes: usize,
    freq: u8,
    in_main: bool,
}

struct S3FifoState {
    max_bytes: usize,
    small_bytes: usize,
    main_bytes: usize,
    ghost_bytes: usize,
    entries: HashMap<ColdCacheKey, S3CacheEntry>,
    small_queue: VecDeque<ColdCacheKey>,
    main_queue: VecDeque<ColdCacheKey>,
    ghost_queue: VecDeque<(ColdCacheKey, usize)>,
    ghost_set: HashSet<ColdCacheKey>,
}

impl S3FifoState {
    fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            small_bytes: 0,
            main_bytes: 0,
            ghost_bytes: 0,
            entries: HashMap::new(),
            small_queue: VecDeque::new(),
            main_queue: VecDeque::new(),
            ghost_queue: VecDeque::new(),
            ghost_set: HashSet::new(),
        }
    }

    fn total_bytes(&self) -> usize {
        self.small_bytes + self.main_bytes
    }

    fn small_cap(&self) -> usize {
        (self.max_bytes / 10).max(1)
    }

    fn get(&mut self, key: &ColdCacheKey) -> Option<Arc<PostingList>> {
        let entry = self.entries.get_mut(key)?;
        entry.freq = entry.freq.saturating_add(1).min(3);
        Some(Arc::clone(&entry.list))
    }

    fn insert(&mut self, key: ColdCacheKey, list: Arc<PostingList>, bytes: usize) {
        if self.max_bytes == 0 || bytes > self.max_bytes {
            return;
        }
        if let Some(existing) = self.entries.get_mut(&key) {
            existing.freq = existing.freq.saturating_add(1).min(3);
            existing.list = list;
            return;
        }
        while self.total_bytes().saturating_add(bytes) > self.max_bytes {
            if !self.evict_one() {
                break;
            }
        }
        if self.ghost_set.remove(&key) {
            self.main_bytes = self.main_bytes.saturating_add(bytes);
            self.main_queue.push_back(key);
            self.entries.insert(
                key,
                S3CacheEntry {
                    list,
                    bytes,
                    freq: 0,
                    in_main: true,
                },
            );
        } else {
            self.small_bytes = self.small_bytes.saturating_add(bytes);
            self.small_queue.push_back(key);
            self.entries.insert(
                key,
                S3CacheEntry {
                    list,
                    bytes,
                    freq: 0,
                    in_main: false,
                },
            );
        }
    }

    fn evict_one(&mut self) -> bool {
        let main_cap = self.max_bytes.saturating_sub(self.small_cap());
        if self.small_bytes > self.small_cap() || self.main_queue.is_empty() {
            while let Some(k) = self.small_queue.pop_front() {
                let Some(entry) = self.entries.get_mut(&k) else {
                    continue;
                };
                if entry.in_main {
                    continue;
                }
                if entry.freq > 0 {
                    entry.freq = 0;
                    entry.in_main = true;
                    let b = entry.bytes;
                    self.small_bytes = self.small_bytes.saturating_sub(b);
                    self.main_bytes = self.main_bytes.saturating_add(b);
                    self.main_queue.push_back(k);
                    if self.main_bytes > main_cap {
                        return self.evict_from_main();
                    }
                    continue;
                }
                let removed = self.entries.remove(&k).expect("present");
                self.small_bytes = self.small_bytes.saturating_sub(removed.bytes);
                self.push_ghost(k, removed.bytes);
                return true;
            }
        }
        self.evict_from_main()
    }

    fn evict_from_main(&mut self) -> bool {
        while let Some(k) = self.main_queue.pop_front() {
            let Some(entry) = self.entries.get_mut(&k) else {
                continue;
            };
            if entry.freq > 0 {
                entry.freq -= 1;
                self.main_queue.push_back(k);
                continue;
            }
            let removed = self.entries.remove(&k).expect("present");
            self.main_bytes = self.main_bytes.saturating_sub(removed.bytes);
            return true;
        }
        false
    }

    fn push_ghost(&mut self, key: ColdCacheKey, bytes: usize) {
        if self.ghost_set.insert(key) {
            self.ghost_bytes = self.ghost_bytes.saturating_add(bytes);
            self.ghost_queue.push_back((key, bytes));
            while self.ghost_bytes > self.max_bytes {
                if let Some((old_k, old_b)) = self.ghost_queue.pop_front() {
                    self.ghost_set.remove(&old_k);
                    self.ghost_bytes = self.ghost_bytes.saturating_sub(old_b);
                } else {
                    break;
                }
            }
        }
    }

    fn invalidate_matching(&mut self, pred: impl Fn(TableId, u32) -> bool) {
        let Self {
            small_bytes,
            main_bytes,
            ghost_bytes,
            entries,
            small_queue,
            main_queue,
            ghost_queue,
            ghost_set,
            ..
        } = self;
        entries.retain(|&(tid, vid, _, _), e| {
            let keep = !pred(tid, vid);
            if !keep {
                if e.in_main {
                    *main_bytes = main_bytes.saturating_sub(e.bytes);
                } else {
                    *small_bytes = small_bytes.saturating_sub(e.bytes);
                }
            }
            keep
        });
        small_queue.retain(|&(tid, vid, _, _)| !pred(tid, vid));
        main_queue.retain(|&(tid, vid, _, _)| !pred(tid, vid));
        ghost_set.retain(|&(tid, vid, _, _)| !pred(tid, vid));
        ghost_queue.retain(|&((tid, vid, _, _), b)| {
            let keep = !pred(tid, vid);
            if !keep {
                *ghost_bytes = ghost_bytes.saturating_sub(b);
            }
            keep
        });
    }

    fn invalidate_index(&mut self, table_id: TableId, vidx_id: u32) {
        self.invalidate_matching(|tid, vid| tid == table_id && vid == vidx_id);
    }
}

/// Bounded S3-FIFO (Small FIFO + Main FIFO + Ghost queue) cache for Cold Tier 2 posting lists.
pub struct ColdPostingCache {
    state: Mutex<S3FifoState>,
}

impl ColdPostingCache {
    pub fn new(max_bytes: usize) -> Self {
        Self {
            state: Mutex::new(S3FifoState::new(max_bytes)),
        }
    }

    pub fn get(&self, key: &ColdCacheKey) -> Option<Arc<PostingList>> {
        self.state.lock().get(key)
    }

    pub fn insert(&self, key: ColdCacheKey, list: Arc<PostingList>, approx_bytes: usize) {
        self.state.lock().insert(key, list, approx_bytes);
    }

    pub fn invalidate_index(&self, table_id: TableId, vidx_id: u32) {
        self.state.lock().invalidate_index(table_id, vidx_id);
    }

    pub fn invalidate_table(&self, table_id: TableId) {
        self.state
            .lock()
            .invalidate_matching(|tid, _| tid == table_id);
    }

    pub fn cached_bytes(&self) -> usize {
        self.state.lock().total_bytes()
    }

    pub fn cached_count(&self) -> usize {
        self.state.lock().entries.len()
    }
}

pub(crate) fn approx_posting_list_mem_bytes(list: &PostingList) -> usize {
    std::mem::size_of::<PostingList>()
        + list.centroid.len() * 4
        + list.record_ids.len() * 24
        + list
            .packed_fastscan
            .iter()
            .map(|b| b.as_bytes().len())
            .sum::<usize>()
        + list.rabitq4_metas.len()
        + list.std_codes.len()
        + list.std_metas.len()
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
                let mut merged = std::collections::BTreeSet::new();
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
        let mut seg_bytes: [u8; 16] = seg_hash.as_bytes()[..16].try_into().unwrap();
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
            self.vector_perf
                .cold_cache_hits_total
                .fetch_add(1, Ordering::Relaxed);
            return Ok(hit);
        }

        self.vector_perf
            .cold_cache_misses_total
            .fetch_add(1, Ordering::Relaxed);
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
        self.vector_perf
            .cold_lrc_range_bytes_total
            .fetch_add(fetched, Ordering::Relaxed);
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
            self.vector_perf
                .cold_lrc_range_bytes_total
                .fetch_add(fetched, Ordering::Relaxed);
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
