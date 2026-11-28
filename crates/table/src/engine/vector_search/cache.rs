use crate::{
    engine::{
        codec::SpfreshMapEntry,
        store_io::{self, scan_snapshot_prefix},
        vector_tiering::{AtomicVectorPerfMetrics, ColdVectorManifest, load_cold_manifest_snap},
    },
    keys,
};
use contracts::table::{TableId, TableKey};
use model::Result;
use parking_lot::RwLock;
use std::{
    collections::{HashMap, HashSet},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};
use vector::{
    Error as VecError,
    spfresh::{CentroidDirectory, MicroBatchFusion, PostingList, PostingListId, VectorRecordId},
};
use volume::{Address, Snapshot, extent::ExtentRef};

const DENSE_RECORD_TO_DOC_LIMIT: usize = 4 * 1024 * 1024;
const DENSE_RECORD_TO_KEY_LIMIT: usize = 262_144;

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

/// Cached SPFresh `CentroidDirectory`, lazy codes-only `PostingList` cache, optional
/// `ColdVectorManifest`, `pk_ord -> (lists, vec_ids)` index, dense `record_id` maps,
/// and per-index `MicroBatchFusion` GEMM coalescer.
pub(crate) struct CachedSpfreshIndex {
    pub(super) gen_state: Arc<SpfreshIndexGeneration>,
    pub(super) cached_gen: u64,
    pub(super) store_generation: u64,
    pub(crate) directory: Arc<CentroidDirectory>,
    pub(super) cold_manifest: Option<Arc<ColdVectorManifest>>,
    lists: RwLock<HashMap<PostingListId, CachedPostingEntry>>,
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
            if has_doc_map
                && let Some(comp_key) = k.strip_prefix(map_prefix.as_slice())
                && let Some(raw_doc) = snap.get(&keys::doc_map_key(table_id, comp_key)?)?
                && raw_doc.len() == 4
            {
                let doc_id = u32::from_be_bytes([raw_doc[0], raw_doc[1], raw_doc[2], raw_doc[3]]);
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
            lists: RwLock::new(HashMap::with_capacity(nlist_hint(&pk_index))),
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
        let mut missing: Vec<PostingListId> = Vec::new();
        {
            let guard = self.lists.read();
            for &list_id in list_ids {
                if guard.contains_key(&list_id) {
                    continue;
                }
                if self
                    .cold_manifest
                    .as_ref()
                    .is_some_and(|m| m.lists.contains_key(&list_id))
                {
                    continue;
                }
                if !missing.contains(&list_id) {
                    missing.push(list_id);
                }
            }
        }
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

        let mut map = self.lists.write();
        for (list_id, entry) in entries {
            map.entry(list_id).or_insert(entry);
        }
        Ok(())
    }

    pub(super) fn get_or_load_hot_entry(
        &self,
        snap: &Snapshot,
        table_id: TableId,
        vidx_id: u32,
        list_id: PostingListId,
    ) -> Result<CachedPostingEntry> {
        if let Some(cached) = self.lists.read().get(&list_id) {
            return Ok(cached.clone());
        }
        let loaded = store_io::load_posting_list_codes_only(snap, table_id, vidx_id, list_id)?;
        let entry = CachedPostingEntry {
            list: Arc::new(loaded.list),
            raw_base_addr: loaded.raw_base_addr,
            raw_byte_len: loaded.raw_byte_len,
        };
        let mut map = self.lists.write();
        Ok(map.entry(list_id).or_insert(entry).clone())
    }

    #[cfg(test)]
    pub(crate) fn cached_list_count(&self) -> usize {
        self.lists.read().len()
    }

    #[cfg(test)]
    pub(crate) fn cached_raw_vecs_bytes(&self) -> usize {
        self.lists
            .read()
            .values()
            .map(|e| e.list.raw_vecs.capacity())
            .sum()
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
}
