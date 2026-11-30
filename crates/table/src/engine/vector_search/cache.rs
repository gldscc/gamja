use crate::{
    engine::{
        codec::SpfreshMapEntry,
        store_io::{self, scan_snapshot_prefix},
        vector_tiering::{AtomicVectorPerfMetrics, ColdVectorManifest, load_cold_manifest_snap},
    },
    keys,
};
use contracts::table::{TableId, TableKey};
use model::{CachePadded, Result};
use parking_lot::RwLock;
use std::{
    collections::{HashMap, HashSet},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};
use vector::{
    Error as VecError,
    spfresh::{CentroidDirectory, MicroBatchFusion, PostingList, PostingListId, VectorRecordId},
};
use volume::{Address, Snapshot, extent::ExtentRef};

const DENSE_RECORD_TO_DOC_LIMIT: usize = 4 * 1024 * 1024;
const DENSE_RECORD_TO_KEY_LIMIT: usize = 262_144;

/// Maximum number of hot SPFresh posting lists retained per [`CachedSpfreshIndex`].
/// Bounds resident quantized posting-list memory across large vector indexes via CLOCK (second-chance) eviction.
pub(crate) const MAX_CACHED_LISTS: usize = 1024;

/// Lock-free per-`(table_id, vidx_id)` generation counter for `CachedSpfreshIndex` validation.
#[derive(Debug)]
pub(crate) struct SpfreshIndexGeneration {
    pub(crate) epoch: AtomicU64,
    pub(crate) min_store_gen: AtomicU64,
}

impl Default for SpfreshIndexGeneration {
    fn default() -> Self {
        Self {
            epoch: AtomicU64::new(1),
            min_store_gen: AtomicU64::new(0),
        }
    }
}

impl SpfreshIndexGeneration {
    #[inline]
    pub(crate) fn bump(&self) {
        self.epoch.fetch_add(1, Ordering::AcqRel);
    }

    #[inline]
    pub(crate) fn bump_at(&self, store_gen: u64) {
        self.min_store_gen.fetch_max(store_gen, Ordering::AcqRel);
        self.epoch.fetch_add(1, Ordering::AcqRel);
    }
}

/// Dense slice-indexed `VectorRecordId -> doc_id (u32)` map with sparse overflow fallback.
pub(crate) struct RecordToDocMap {
    dense: Vec<u32>,
    overflow: HashMap<VectorRecordId, u32>,
}

impl RecordToDocMap {
    fn from_pairs(pairs: &[(VectorRecordId, u32)]) -> Self {
        let mut max_dense: Option<usize> = None;
        for &(id, doc_id) in pairs {
            if doc_id != u32::MAX
                && let Ok(idx) = usize::try_from(id)
                && idx < DENSE_RECORD_TO_DOC_LIMIT
            {
                max_dense = Some(max_dense.map_or(idx, |m| m.max(idx)));
            }
        }
        let mut dense = match max_dense {
            Some(max_idx) => vec![u32::MAX; max_idx + 1],
            None => Vec::new(),
        };
        let mut overflow = HashMap::new();
        for &(id, doc_id) in pairs {
            if doc_id != u32::MAX
                && let Ok(idx) = usize::try_from(id)
                && idx < dense.len()
            {
                dense[idx] = doc_id;
            } else {
                overflow.insert(id, doc_id);
            }
        }
        Self { dense, overflow }
    }

    #[inline]
    pub(crate) fn get(&self, id: VectorRecordId) -> Option<u32> {
        if id < self.dense.len() as u64 {
            let doc_id = self.dense[id as usize];
            return (doc_id != u32::MAX).then_some(doc_id);
        }
        if self.overflow.is_empty() {
            return None;
        }
        self.overflow.get(&id).copied()
    }
}

/// Dense slice-indexed `VectorRecordId -> TableKey` cache with sparse overflow fallback.
pub(crate) struct RecordToKeyMap {
    dense: Vec<Option<TableKey>>,
    overflow: HashMap<VectorRecordId, TableKey>,
}

impl RecordToKeyMap {
    fn from_pairs(pairs: Vec<(VectorRecordId, TableKey)>) -> Self {
        let mut max_dense: Option<usize> = None;
        for &(id, _) in &pairs {
            if let Ok(idx) = usize::try_from(id)
                && idx < DENSE_RECORD_TO_KEY_LIMIT
            {
                max_dense = Some(max_dense.map_or(idx, |m| m.max(idx)));
            }
        }
        let mut dense = match max_dense {
            Some(max_idx) => vec![None; max_idx + 1],
            None => Vec::new(),
        };
        let mut overflow = HashMap::new();
        for (id, key) in pairs {
            if let Ok(idx) = usize::try_from(id)
                && idx < dense.len()
            {
                dense[idx] = Some(key);
            } else {
                overflow.insert(id, key);
            }
        }
        Self { dense, overflow }
    }

    #[inline]
    pub(crate) fn get(&self, id: VectorRecordId) -> Option<&TableKey> {
        if id < self.dense.len() as u64 {
            return self.dense[id as usize].as_ref();
        }
        if self.overflow.is_empty() {
            return None;
        }
        self.overflow.get(&id)
    }
}

pub(crate) struct PkPostingIndex {
    pub(super) lists: Vec<PostingListId>,
    pub(super) vec_ids: Vec<VectorRecordId>,
    pub(super) vec_lists: Vec<PostingListId>,
}

#[derive(Clone)]
pub(super) struct CachedPostingEntry {
    pub(super) list: Arc<PostingList>,
    pub(super) raw_base_addr: Option<Address>,
    pub(super) raw_byte_len: u32,
}

struct ClockSlot {
    list_id: PostingListId,
    entry: CachedPostingEntry,
    referenced: AtomicBool,
}

/// Bounded hot posting-list cache with lock-free read-hit CLOCK (second-chance) eviction.
struct BoundedListMap {
    max_lists: usize,
    slots: Vec<ClockSlot>,
    index: HashMap<PostingListId, usize>,
    hand: usize,
}

impl BoundedListMap {
    fn with_capacity(max_lists: usize, initial_cap: usize) -> Self {
        let cap = initial_cap.min(max_lists);
        Self {
            max_lists,
            slots: Vec::with_capacity(cap),
            index: HashMap::with_capacity(cap),
            hand: 0,
        }
    }

    #[inline]
    fn get(&self, list_id: &PostingListId) -> Option<&CachedPostingEntry> {
        let &slot_idx = self.index.get(list_id)?;
        let slot = &self.slots[slot_idx];
        // Set the CLOCK reference bit under the shared read lock with zero write-lock upgrades.
        if !slot.referenced.load(Ordering::Relaxed) {
            slot.referenced.store(true, Ordering::Relaxed);
        }
        Some(&slot.entry)
    }

    fn evict_clock_slot(&mut self) -> usize {
        let len = self.slots.len();
        debug_assert!(len > 0);
        loop {
            if self.hand >= len {
                self.hand = 0;
            }
            let idx = self.hand;
            self.hand = (idx + 1) % len;
            if self.slots[idx].referenced.swap(false, Ordering::Relaxed) {
                continue;
            }
            return idx;
        }
    }

    fn insert_missing(&mut self, list_id: PostingListId, entry: CachedPostingEntry) {
        if self.max_lists == 0 || self.index.contains_key(&list_id) {
            return;
        }
        if self.slots.len() < self.max_lists {
            let slot_idx = self.slots.len();
            self.slots.push(ClockSlot {
                list_id,
                entry,
                referenced: AtomicBool::new(false),
            });
            self.index.insert(list_id, slot_idx);
            return;
        }
        let victim_idx = self.evict_clock_slot();
        let old_id = self.slots[victim_idx].list_id;
        self.index.remove(&old_id);
        self.slots[victim_idx] = ClockSlot {
            list_id,
            entry,
            referenced: AtomicBool::new(false),
        };
        self.index.insert(list_id, victim_idx);
    }

    fn get_or_insert(
        &mut self,
        list_id: PostingListId,
        entry: CachedPostingEntry,
    ) -> CachedPostingEntry {
        if let Some(&slot_idx) = self.index.get(&list_id) {
            let slot = &self.slots[slot_idx];
            slot.referenced.store(true, Ordering::Relaxed);
            return slot.entry.clone();
        }
        self.insert_missing(list_id, entry.clone());
        entry
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.slots.len()
    }

    #[cfg(test)]
    fn contains_key(&self, list_id: &PostingListId) -> bool {
        self.index.contains_key(list_id)
    }

    #[cfg(test)]
    fn values(&self) -> impl Iterator<Item = &CachedPostingEntry> {
        self.slots.iter().map(|slot| &slot.entry)
    }

    #[cfg(test)]
    fn clear(&mut self) {
        self.slots.clear();
        self.index.clear();
        self.hand = 0;
    }
}

const LIST_CACHE_SHARDS: usize = 16;

#[inline]
fn list_shard_index(list_id: PostingListId, mask: usize) -> usize {
    let mixed = list_id ^ (list_id >> 8) ^ (list_id >> 16);
    (mixed as usize) & mask
}

struct ShardedBoundedListMap {
    shards: [CachePadded<RwLock<BoundedListMap>>; LIST_CACHE_SHARDS],
    shard_mask: usize,
}

impl ShardedBoundedListMap {
    fn with_capacity(max_lists: usize, initial_cap: usize) -> Self {
        let use_multi = max_lists >= LIST_CACHE_SHARDS;
        let shard_mask = if use_multi { LIST_CACHE_SHARDS - 1 } else { 0 };
        let shards = if max_lists == 0 {
            std::array::from_fn(|_| {
                CachePadded::new(RwLock::new(BoundedListMap::with_capacity(0, 0)))
            })
        } else if use_multi {
            let base = max_lists / LIST_CACHE_SHARDS;
            let rem = max_lists % LIST_CACHE_SHARDS;
            let per_shard_init = initial_cap.div_ceil(LIST_CACHE_SHARDS);
            std::array::from_fn(|idx| {
                let cap = base + usize::from(idx < rem);
                CachePadded::new(RwLock::new(BoundedListMap::with_capacity(
                    cap,
                    per_shard_init.min(cap),
                )))
            })
        } else {
            std::array::from_fn(|idx| {
                let cap = if idx == 0 { max_lists } else { 0 };
                let init = if idx == 0 { initial_cap } else { 0 };
                CachePadded::new(RwLock::new(BoundedListMap::with_capacity(cap, init)))
            })
        };
        Self { shards, shard_mask }
    }

    #[inline]
    fn shard(&self, list_id: PostingListId) -> &RwLock<BoundedListMap> {
        &self.shards[list_shard_index(list_id, self.shard_mask)]
    }

    #[inline]
    fn get(&self, list_id: PostingListId) -> Option<CachedPostingEntry> {
        self.shard(list_id).read().get(&list_id).cloned()
    }

    fn get_or_insert(
        &self,
        list_id: PostingListId,
        entry: CachedPostingEntry,
    ) -> CachedPostingEntry {
        self.shard(list_id).write().get_or_insert(list_id, entry)
    }

    fn insert_missing_batch(&self, mut entries: Vec<(PostingListId, CachedPostingEntry)>) {
        let mask = self.shard_mask;
        entries.sort_unstable_by_key(|(list_id, _)| list_shard_index(*list_id, mask));
        let mut iter = entries.into_iter().peekable();
        while let Some((first_id, first_entry)) = iter.next() {
            let shard_idx = list_shard_index(first_id, mask);
            let mut map = self.shards[shard_idx].write();
            map.insert_missing(first_id, first_entry);
            while iter
                .peek()
                .is_some_and(|(next_id, _)| list_shard_index(*next_id, mask) == shard_idx)
            {
                if let Some((next_id, next_entry)) = iter.next() {
                    map.insert_missing(next_id, next_entry);
                }
            }
        }
    }

    #[cfg(test)]
    fn clear(&self) {
        for idx in 0..=self.shard_mask {
            self.shards[idx].write().clear();
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        (0..=self.shard_mask)
            .map(|idx| self.shards[idx].read().len())
            .sum()
    }

    #[cfg(test)]
    fn raw_vecs_bytes(&self) -> usize {
        (0..=self.shard_mask)
            .map(|idx| {
                self.shards[idx]
                    .read()
                    .values()
                    .map(|e| e.list.raw_vecs.capacity())
                    .sum::<usize>()
            })
            .sum()
    }
}

/// Forward lockstep cursor joining `\x82tbl/<tid>/meta/doc_map/<comp_key>` sequentially
/// with `\x82tbl/<tid>/meta/spfresh_map/<vidx>/<comp_key>` without per-vector `snap.get()`.
struct DocMapJoinCursor<'a> {
    snap: &'a Snapshot,
    prefix: Vec<u8>,
    entries: Vec<(Vec<u8>, u32)>,
    pos: usize,
    next_cursor: Option<Vec<u8>>,
    initialized: bool,
    exhausted: bool,
}

impl<'a> DocMapJoinCursor<'a> {
    fn new(snap: &'a Snapshot, prefix: Vec<u8>) -> Self {
        Self {
            snap,
            prefix,
            entries: Vec::new(),
            pos: 0,
            next_cursor: None,
            initialized: false,
            exhausted: false,
        }
    }

    fn refill(&mut self) -> Result<bool> {
        if self.exhausted {
            return Ok(false);
        }
        loop {
            let after = if self.initialized {
                match self.next_cursor.as_deref() {
                    Some(cursor) => Some(cursor),
                    None => {
                        self.exhausted = true;
                        return Ok(false);
                    }
                }
            } else {
                self.initialized = true;
                None
            };
            let page = self
                .snap
                .scan_prefix(&self.prefix, after, volume::tree::MAX_SCAN)?;
            self.entries.clear();
            self.pos = 0;
            for (k, v) in &page.entries {
                if v.len() == 4
                    && let Some(comp_key) = k.strip_prefix(self.prefix.as_slice())
                {
                    let doc_id = u32::from_be_bytes([v[0], v[1], v[2], v[3]]);
                    self.entries.push((comp_key.to_vec(), doc_id));
                }
            }
            self.next_cursor = page.next_cursor.clone();
            if !self.entries.is_empty() {
                return Ok(true);
            }
            if self.next_cursor.is_none() {
                self.exhausted = true;
                return Ok(false);
            }
        }
    }

    fn lookup_advance(&mut self, comp_key: &[u8]) -> Result<Option<u32>> {
        loop {
            while self.pos < self.entries.len() {
                match self.entries[self.pos].0.as_slice().cmp(comp_key) {
                    std::cmp::Ordering::Less => self.pos += 1,
                    std::cmp::Ordering::Equal => {
                        let doc_id = self.entries[self.pos].1;
                        self.pos += 1;
                        return Ok(Some(doc_id));
                    }
                    std::cmp::Ordering::Greater => return Ok(None),
                }
            }
            if !self.refill()? {
                return Ok(None);
            }
        }
    }
}

/// Cached SPFresh `CentroidDirectory`, lazy codes-only `PostingList` cache, optional
/// `ColdVectorManifest`, `pk_ord -> (lists, vec_ids)` index, dense `record_id` maps,
/// and per-index `MicroBatchFusion` GEMM coalescer.
pub(crate) struct CachedSpfreshIndex {
    pub(super) gen_state: Arc<SpfreshIndexGeneration>,
    pub(super) cached_gen: u64,
    pub(super) store_generation: u64,
    pub(crate) directory: Arc<CentroidDirectory>,
    pub(super) cold_manifest: Option<Arc<ColdVectorManifest>>,
    lists: ShardedBoundedListMap,
    pub(super) pk_index: HashMap<Vec<u8>, PkPostingIndex>,
    pub(super) record_to_doc: RecordToDocMap,
    pub(super) record_to_key: RecordToKeyMap,
    pub(crate) microbatch: Arc<MicroBatchFusion>,
    vector_perf: Arc<AtomicVectorPerfMetrics>,
}

impl Drop for CachedSpfreshIndex {
    fn drop(&mut self) {
        self.vector_perf.retire_microbatch(self.microbatch.stats());
    }
}

impl CachedSpfreshIndex {
    pub(super) fn open(
        snap: &Snapshot,
        table_id: TableId,
        vidx_id: u32,
        gen_state: Arc<SpfreshIndexGeneration>,
        cached_gen: u64,
        store_generation: u64,
        vector_perf: Arc<AtomicVectorPerfMetrics>,
    ) -> Result<Option<Self>> {
        let Some(directory) = store_io::load_centroid_directory(snap, table_id, vidx_id)? else {
            return Ok(None);
        };
        let cold_manifest = load_cold_manifest_snap(snap, table_id, vidx_id)?.map(Arc::new);
        let has_doc_map = snap.get(&keys::doc_seq_key(table_id)?)?.is_some();
        let mut doc_cursor = if has_doc_map {
            Some(DocMapJoinCursor::new(snap, keys::doc_map_prefix(table_id)?))
        } else {
            None
        };
        let mut grouped: HashMap<Vec<u8>, Vec<(VectorRecordId, PostingListId)>> = HashMap::new();
        let mut doc_pairs: Vec<(VectorRecordId, u32)> = Vec::new();
        let mut key_pairs: Vec<(VectorRecordId, TableKey)> = Vec::new();
        let map_prefix = keys::spfresh_map_prefix(table_id, vidx_id)?;
        scan_snapshot_prefix(snap, &map_prefix, None, true, |k, v| {
            let key = keys::decode_spfresh_map_key(table_id, vidx_id, k)?;
            let entry = SpfreshMapEntry::decode(v)?;
            let pk_ord = key.pk.encode_order_key()?;
            grouped
                .entry(pk_ord)
                .or_default()
                .push((entry.record_id, entry.list_id));
            if let Some(cursor) = doc_cursor.as_mut()
                && let Some(comp_key) = k.strip_prefix(map_prefix.as_slice())
                && let Some(doc_id) = cursor.lookup_advance(comp_key)?
            {
                doc_pairs.push((entry.record_id, doc_id));
            }
            key_pairs.push((entry.record_id, key));
            Ok(true)
        })?;

        let mut pk_index = HashMap::with_capacity(grouped.len());
        for (pk_ord, mut pairs) in grouped {
            pairs.sort_unstable_by_key(|&(id, _)| id);
            let vec_ids: Vec<VectorRecordId> = pairs.iter().map(|&(id, _)| id).collect();
            let vec_lists: Vec<PostingListId> = pairs.iter().map(|&(_, lid)| lid).collect();
            let mut lists = Vec::with_capacity(vec_lists.len());
            lists.extend_from_slice(&vec_lists);
            lists.sort_unstable();
            lists.dedup();
            pk_index.insert(
                pk_ord,
                PkPostingIndex {
                    lists,
                    vec_ids,
                    vec_lists,
                },
            );
        }

        let record_to_doc = RecordToDocMap::from_pairs(&doc_pairs);
        let record_to_key = RecordToKeyMap::from_pairs(key_pairs);

        Ok(Some(Self {
            gen_state,
            cached_gen,
            store_generation,
            directory: Arc::new(directory),
            cold_manifest,
            lists: ShardedBoundedListMap::with_capacity(MAX_CACHED_LISTS, nlist_hint(&pk_index)),
            pk_index,
            record_to_doc,
            record_to_key,
            microbatch: Arc::new(MicroBatchFusion::default()),
            vector_perf,
        }))
    }

    #[inline]
    pub(super) fn is_valid_for(&self, snap_gen: u64) -> bool {
        self.gen_state.epoch.load(Ordering::Acquire) == self.cached_gen
            && self.store_generation <= snap_gen
    }

    fn collect_missing_hot_lists(&self, list_ids: &[PostingListId]) -> Vec<PostingListId> {
        let mut missing: Vec<PostingListId> = Vec::new();
        let mut seen: HashSet<PostingListId> = HashSet::with_capacity(list_ids.len());
        for &list_id in list_ids {
            if !seen.insert(list_id) {
                continue;
            }
            if self.lists.shard(list_id).read().get(&list_id).is_some() {
                continue;
            }
            if self
                .cold_manifest
                .as_ref()
                .is_some_and(|m| m.lists.contains_key(&list_id))
            {
                continue;
            }
            missing.push(list_id);
        }
        missing
    }

    /// Prefetches all uncached hot `PostingList` extents in a single `read_physical_ranges_batch` call.
    pub(crate) fn prefetch_hot_entries(
        &self,
        snap: &Snapshot,
        table_id: TableId,
        vidx_id: u32,
        list_ids: &[PostingListId],
    ) -> Result<()> {
        if list_ids.is_empty() {
            return Ok(());
        }
        let missing = self.collect_missing_hot_lists(list_ids);
        if missing.is_empty() {
            return Ok(());
        }

        struct PendingListMeta {
            list_id: PostingListId,
            raw_base_addr: Option<Address>,
            raw_byte_len: u32,
        }
        let mut meta = Vec::with_capacity(missing.len());
        let mut ranges: Vec<(Address, u32)> = Vec::with_capacity(missing.len());
        for list_id in missing {
            let list_key = keys::vec_list_extent_key(table_id, vidx_id, list_id)?;
            let Some(raw_list_ref) = snap.get(&list_key)? else {
                continue;
            };
            let list_ext = ExtentRef::decode(&raw_list_ref)?;
            let raw_key = keys::vec_raw_extent_key(table_id, vidx_id, list_id)?;
            let (raw_base_addr, raw_byte_len) = match snap.get(&raw_key)? {
                Some(raw_ref) => {
                    let ext = ExtentRef::decode(&raw_ref)?;
                    (Some(ext.address), ext.byte_len)
                }
                None => (None, 0),
            };
            ranges.push((list_ext.address, list_ext.byte_len));
            meta.push(PendingListMeta {
                list_id,
                raw_base_addr,
                raw_byte_len,
            });
        }
        if ranges.is_empty() {
            return Ok(());
        }

        let payloads = snap.read_physical_ranges_batch(&ranges)?;
        let mut entries = Vec::with_capacity(meta.len());
        for (info, bytes) in meta.into_iter().zip(payloads) {
            let mut list = PostingList::decode(&bytes)?;
            list.raw_vecs.clear();
            list.raw_vecs.shrink_to_fit();
            entries.push((
                info.list_id,
                CachedPostingEntry {
                    list: Arc::new(list),
                    raw_base_addr: info.raw_base_addr,
                    raw_byte_len: info.raw_byte_len,
                },
            ));
        }

        self.lists.insert_missing_batch(entries);
        Ok(())
    }

    pub(super) fn get_or_load_hot_entry(
        &self,
        snap: &Snapshot,
        table_id: TableId,
        vidx_id: u32,
        list_id: PostingListId,
    ) -> Result<CachedPostingEntry> {
        if let Some(cached) = self.lists.get(list_id) {
            return Ok(cached);
        }
        let loaded = store_io::load_posting_list_codes_only(snap, table_id, vidx_id, list_id)?;
        let entry = CachedPostingEntry {
            list: Arc::new(loaded.list),
            raw_base_addr: loaded.raw_base_addr,
            raw_byte_len: loaded.raw_byte_len,
        };
        Ok(self.lists.get_or_insert(list_id, entry))
    }

    #[cfg(test)]
    pub(crate) fn cached_list_count(&self) -> usize {
        self.lists.len()
    }

    #[cfg(test)]
    pub(crate) fn cached_raw_vecs_bytes(&self) -> usize {
        self.lists.raw_vecs_bytes()
    }
}

pub(super) fn select_target_list_ids(
    dir: &CentroidDirectory,
    query: &[f32],
    nprobe: usize,
    candidate_lists: Option<&[PostingListId]>,
) -> Result<Vec<PostingListId>> {
    if nprobe == 0 || dir.entries.is_empty() || query.len() != dir.config.dim {
        return Ok(Vec::new());
    }
    let mut dists: Vec<(f32, PostingListId)> = Vec::with_capacity(nprobe.min(dir.entries.len()));
    match candidate_lists {
        None => dir.top_nprobe(query, nprobe, &mut dists),
        Some(lists) => {
            if lists.is_empty() {
                return Ok(Vec::new());
            }
            let mut seen = HashSet::with_capacity(lists.len());
            for &list_id in lists {
                if !seen.insert(list_id) {
                    continue;
                }
                let entry = dir.entry(list_id).ok_or(VecError::InvalidArgument(
                    "candidate posting list id not found in directory",
                ))?;
                let d = dir.config.metric.distance(query, &entry.centroid);
                dists.push((d, list_id));
            }
            let probe = nprobe.min(dists.len());
            if probe < dists.len() {
                dists.select_nth_unstable_by(probe - 1, |a, b| {
                    a.0.total_cmp(&b.0).then(a.1.cmp(&b.1))
                });
                dists.truncate(probe);
            }
        }
    }
    Ok(dists.into_iter().map(|(_, lid)| lid).collect())
}

fn nlist_hint(pk_index: &HashMap<Vec<u8>, PkPostingIndex>) -> usize {
    pk_index
        .values()
        .map(|entry| entry.lists.len())
        .max()
        .unwrap_or(0)
}

pub(crate) struct LoadedSearchList {
    pub(crate) list: Arc<PostingList>,
    pub(crate) raw_base_addr: Option<Address>,
    pub(crate) raw_byte_len: u32,
    pub(crate) is_cold: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::vector_tiering::ColdListExtent;
    use contracts::replication::{
        ErasureScheme, ReplicaGroupId, ReplicaId, SegmentId, ShardDigest, ShardPlacement,
        StripeManifest, StripeState,
    };
    use std::{collections::BTreeMap, time::Duration};
    use vector::{DistanceMetric, QuantizerKind, spfresh::SpfreshConfig};
    use volume::{Limits, Store, device::Group};

    fn test_spfresh_config() -> SpfreshConfig {
        SpfreshConfig::new(4, DistanceMetric::Cosine, QuantizerKind::RaBitQ4)
    }

    fn test_entry(cfg: &SpfreshConfig, list_id: PostingListId) -> CachedPostingEntry {
        CachedPostingEntry {
            list: Arc::new(PostingList::new(cfg, list_id, 1, vec![0.0; cfg.dim])),
            raw_base_addr: None,
            raw_byte_len: 0,
        }
    }

    fn test_cold_manifest(list_ids: &[PostingListId]) -> Arc<ColdVectorManifest> {
        let segment_id = SegmentId([3u8; 16]);
        let shards = (0..3u8)
            .map(|i| ShardPlacement {
                shard_index: i,
                replica: ReplicaId([i + 1; 16]),
                node: format!("node-{i:02}"),
                digest: ShardDigest::from_bytes(&[i + 1]),
            })
            .collect();
        let lists = list_ids
            .iter()
            .map(|&lid| {
                (
                    lid,
                    ColdListExtent {
                        offset: 0,
                        byte_len: 1,
                        digest: [0u8; 32],
                        raw_offset: 0,
                        raw_byte_len: 0,
                        raw_digest: [0u8; 32],
                    },
                )
            })
            .collect::<BTreeMap<_, _>>();
        Arc::new(ColdVectorManifest {
            segment_id,
            stripe_manifest: StripeManifest {
                version: StripeManifest::VERSION,
                segment: segment_id,
                group: ReplicaGroupId([7u8; 16]),
                manifest_epoch: 1,
                scheme: ErasureScheme::RS_2_1,
                segment_bytes: 1,
                shard_bytes: 1,
                segment_digest: ShardDigest::from_bytes(&[1u8]),
                shards,
                state: StripeState::Sealed,
                hot_local_released: true,
            },
            lists,
        })
    }

    fn test_cached_index(
        max_lists: usize,
        cold_lists: &[PostingListId],
    ) -> Result<CachedSpfreshIndex> {
        let cfg = test_spfresh_config();
        let dir = CentroidDirectory::new(cfg)?;
        let cold_manifest = (!cold_lists.is_empty()).then(|| test_cold_manifest(cold_lists));
        Ok(CachedSpfreshIndex {
            gen_state: Arc::new(SpfreshIndexGeneration::default()),
            cached_gen: 1,
            store_generation: 0,
            directory: Arc::new(dir),
            cold_manifest,
            lists: ShardedBoundedListMap::with_capacity(max_lists, 0),
            pk_index: HashMap::new(),
            record_to_doc: RecordToDocMap::from_pairs(&[]),
            record_to_key: RecordToKeyMap::from_pairs(Vec::new()),
            microbatch: Arc::new(MicroBatchFusion::default()),
            vector_perf: Arc::new(AtomicVectorPerfMetrics::default()),
        })
    }

    fn write_hot_list_extents(
        store: &Store,
        table_id: TableId,
        vidx_id: u32,
        cfg: &SpfreshConfig,
        list_ids: &[PostingListId],
    ) -> Result<()> {
        let mut encoded = Vec::with_capacity(list_ids.len());
        for &lid in list_ids {
            let list = PostingList::new(cfg, lid, 1, vec![1.0, 0.0, 0.0, 0.0]);
            encoded.push((lid, list.encode()?));
        }
        store.transaction_wait(Duration::from_secs(5), |tx| {
            for (lid, bytes) in &encoded {
                let addr = tx.append_bytes(bytes)?;
                let ext = ExtentRef {
                    address: addr,
                    byte_len: bytes.len() as u32,
                    flags: 0,
                };
                let key = keys::vec_list_extent_key(table_id, vidx_id, *lid)?;
                tx.put(&key, &ext.encode())?;
            }
            Ok(())
        })?;
        Ok(())
    }

    #[test]
    fn record_to_doc_dense_and_overflow_exact() {
        let sparse_id = (DENSE_RECORD_TO_DOC_LIMIT as u64) + 77;
        let map = RecordToDocMap::from_pairs(&[(0, 10), (5, 42), (sparse_id, 999)]);
        assert_eq!(map.get(0), Some(10));
        assert_eq!(map.get(1), None);
        assert_eq!(map.get(5), Some(42));
        assert_eq!(map.get(6), None);
        assert_eq!(map.get(sparse_id), Some(999));
        assert_eq!(map.get(sparse_id + 1), None);
    }

    #[test]
    fn prefetch_dedup_preserves_order_and_skips_cached_and_cold() -> Result<()> {
        let cfg = test_spfresh_config();
        let cached = test_cached_index(8, &[4])?;
        cached
            .lists
            .shard(2)
            .write()
            .insert_missing(2, test_entry(&cfg, 2));

        let missing = cached.collect_missing_hot_lists(&[5, 2, 5, 3, 4, 3, 1, 5]);
        assert_eq!(missing, vec![5, 3, 1]);

        let dir = tempfile::tempdir()?;
        let store = Store::new(
            Group::create_image(dir.path().join("prefetch-dedup.img"), 32 << 20)?,
            Limits::default(),
        )?;
        let table_id = TableId(31);
        let vidx_id = 7;
        write_hot_list_extents(&store, table_id, vidx_id, &cfg, &[1, 3])?;
        let snap = store.snapshot()?;
        cached.prefetch_hot_entries(&snap, table_id, vidx_id, &[1, 1, 3, 1, 2, 4])?;
        assert_eq!(cached.cached_list_count(), 3);
        assert!(cached.lists.get(1).is_some());
        assert!(cached.lists.get(2).is_some());
        assert!(cached.lists.get(3).is_some());
        assert!(cached.lists.get(4).is_none());
        Ok(())
    }

    #[test]
    fn bounded_lists_evicts_clock_at_capacity() -> Result<()> {
        let cfg = test_spfresh_config();
        let mut bounded = BoundedListMap::with_capacity(MAX_CACHED_LISTS, 0);
        let total = MAX_CACHED_LISTS + 8;
        for lid in 0..total as u32 {
            bounded.insert_missing(lid, test_entry(&cfg, lid));
        }
        assert_eq!(bounded.len(), MAX_CACHED_LISTS);
        for evicted in 0..8u32 {
            assert!(!bounded.contains_key(&evicted));
        }
        for retained in 8..total as u32 {
            assert!(bounded.contains_key(&retained));
        }

        let dir = tempfile::tempdir()?;
        let store = Store::new(
            Group::create_image(dir.path().join("bounded-lists.img"), 32 << 20)?,
            Limits::default(),
        )?;
        let table_id = TableId(32);
        let vidx_id = 9;
        write_hot_list_extents(&store, table_id, vidx_id, &cfg, &[0, 1, 2, 3])?;
        let snap = store.snapshot()?;

        let cached = test_cached_index(2, &[])?;
        cached.prefetch_hot_entries(&snap, table_id, vidx_id, &[0, 1, 0])?;
        assert_eq!(cached.cached_list_count(), 2);
        assert!(cached.lists.get(0).is_some());
        assert!(cached.lists.get(1).is_some());

        let loaded2 = cached.get_or_load_hot_entry(&snap, table_id, vidx_id, 2)?;
        assert_eq!(loaded2.list.list_id, 2);
        assert_eq!(cached.cached_list_count(), 2);
        assert!(cached.lists.get(0).is_none());
        assert!(cached.lists.get(1).is_some());
        assert!(cached.lists.get(2).is_some());

        cached.prefetch_hot_entries(&snap, table_id, vidx_id, &[3, 3])?;
        assert_eq!(cached.cached_list_count(), 2);
        assert!(cached.lists.get(1).is_none());
        assert!(cached.lists.get(2).is_some());
        assert!(cached.lists.get(3).is_some());
        Ok(())
    }

    #[test]
    fn clock_eviction_pins_hot_posting_lists_under_read_lock() -> Result<()> {
        let cfg = test_spfresh_config();
        let cached = test_cached_index(3, &[])?;
        {
            let mut map = cached.lists.shard(10).write();
            map.insert_missing(10, test_entry(&cfg, 10));
            map.insert_missing(20, test_entry(&cfg, 20));
            map.insert_missing(30, test_entry(&cfg, 30));
        }

        // Hit list 10 under a shared read lock (zero write-lock upgrade).
        assert!(cached.lists.get(10).is_some());

        // Insert cold lists 40 and 50: CLOCK must skip hot list 10 and evict cold lists 20, 30.
        {
            let mut map = cached.lists.shard(40).write();
            map.insert_missing(40, test_entry(&cfg, 40));
            assert!(map.contains_key(&10));
            assert!(!map.contains_key(&20));

            map.insert_missing(50, test_entry(&cfg, 50));
            assert!(map.contains_key(&10));
            assert!(!map.contains_key(&30));
            assert!(map.contains_key(&40));
            assert!(map.contains_key(&50));
        }

        // Keep 10 hot via another read hit while churning through more cold lists.
        assert!(cached.lists.get(10).is_some());
        {
            let mut map = cached.lists.shard(60).write();
            map.insert_missing(60, test_entry(&cfg, 60));
            assert!(map.contains_key(&10));
            assert!(!map.contains_key(&40));
        }
        Ok(())
    }

    #[test]
    fn sharded_lists_distribute_across_16_padded_shards_and_clear() -> Result<()> {
        assert_eq!(
            std::mem::align_of::<CachePadded<RwLock<BoundedListMap>>>(),
            model::CACHE_LINE_ALIGN
        );
        let cfg = test_spfresh_config();
        let cached = test_cached_index(MAX_CACHED_LISTS, &[])?;
        assert_eq!(cached.lists.shard_mask, LIST_CACHE_SHARDS - 1);

        let batch: Vec<_> = (0..(MAX_CACHED_LISTS + 128) as u32)
            .map(|lid| (lid, test_entry(&cfg, lid)))
            .collect();
        cached.lists.insert_missing_batch(batch);
        assert_eq!(cached.cached_list_count(), MAX_CACHED_LISTS);
        for shard in &cached.lists.shards {
            assert_eq!(shard.read().len(), MAX_CACHED_LISTS / LIST_CACHE_SHARDS);
        }

        std::thread::scope(|s| {
            for t in 0..8u32 {
                let c = &cached;
                let cfg_ref = &cfg;
                s.spawn(move || {
                    for i in 0..64u32 {
                        let lid = MAX_CACHED_LISTS as u32 + t * 64 + i;
                        let _ = c.lists.get_or_insert(lid, test_entry(cfg_ref, lid));
                        assert!(c.lists.get(lid).is_some());
                    }
                });
            }
        });
        assert_eq!(cached.cached_list_count(), MAX_CACHED_LISTS);
        cached.lists.clear();
        assert_eq!(cached.cached_list_count(), 0);
        Ok(())
    }

    #[test]
    fn open_joins_doc_map_sequentially_across_multiple_pages() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::new(
            Group::create_image(dir.path().join("spfresh-docmap-join.img"), 32 << 20)?,
            Limits::default(),
        )?;
        let table_id = TableId(77);
        let vidx_id = 3;
        let cfg = test_spfresh_config();
        let directory = CentroidDirectory::new(cfg)?;
        let dir_bytes = directory.encode()?;

        store.transaction_wait(Duration::from_secs(5), |tx| {
            tx.put(&keys::spfresh_dir_key(table_id, vidx_id)?, &dir_bytes)?;
            tx.put(&keys::doc_seq_key(table_id)?, &1000u32.to_be_bytes())?;
            Ok(())
        })?;

        // Write 320 rows (> 2 * MAX_SCAN=128) in bounded transactions with interleaved gaps:
        // - i % 7 == 0: doc_map only (no spfresh_map entry)
        // - i % 11 == 0: spfresh_map only (no doc_map entry)
        // - otherwise: both present
        for chunk_start in (0..320u32).step_by(40) {
            store.transaction_wait(Duration::from_secs(5), |tx| {
                for i in chunk_start..(chunk_start + 40).min(320) {
                    let key = TableKey {
                        pk: contracts::table::KeyScalar::String(format!("pk-{i:04}")),
                        sk: None,
                    };
                    let comp_key = key.encode_composite_key()?;
                    let has_doc = i % 11 != 0;
                    let has_vec = i % 7 != 0;
                    if has_doc {
                        let doc_id = i + 1;
                        tx.put(
                            &keys::doc_map_key(table_id, &comp_key)?,
                            &doc_id.to_be_bytes(),
                        )?;
                    }
                    if has_vec {
                        let entry = SpfreshMapEntry {
                            record_id: u64::from(i),
                            list_id: i % 4,
                            version: 1,
                            pk_hash: u64::from(i),
                        };
                        tx.put(
                            &keys::spfresh_map_key(table_id, vidx_id, &comp_key)?,
                            &entry.encode(),
                        )?;
                    }
                }
                Ok(())
            })?;
        }

        let snap = store.snapshot()?;
        let opened = CachedSpfreshIndex::open(
            &snap,
            table_id,
            vidx_id,
            Arc::new(SpfreshIndexGeneration::default()),
            1,
            snap.generation(),
            Arc::new(AtomicVectorPerfMetrics::default()),
        )?
        .expect("cached index should open");

        for i in 0..320u32 {
            let has_doc = i % 11 != 0;
            let has_vec = i % 7 != 0;
            let rec_id = u64::from(i);
            if has_vec {
                let expected_key = TableKey {
                    pk: contracts::table::KeyScalar::String(format!("pk-{i:04}")),
                    sk: None,
                };
                assert_eq!(opened.record_to_key.get(rec_id), Some(&expected_key));
            } else {
                assert_eq!(opened.record_to_key.get(rec_id), None);
            }
            if has_vec && has_doc {
                assert_eq!(opened.record_to_doc.get(rec_id), Some(i + 1));
            } else {
                assert_eq!(opened.record_to_doc.get(rec_id), None);
            }
        }
        Ok(())
    }
}
