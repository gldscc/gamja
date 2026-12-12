//! Flyweight posting-list loader and verified raw-vector rerank fetcher for SPFresh search.

#![forbid(unsafe_code)]

use std::{cell::RefCell, collections::VecDeque, sync::Arc};

use model::{IntHashMap, int_hash_map_with_capacity};

use super::{CentroidDirectory, PostingListId, VectorRecordId, list::PostingList};
use crate::{Error, Result};

/// Default upper bound on posting lists retained simultaneously by one [`PostingListLoader`].
pub const DEFAULT_MAX_CACHED_LISTS: usize = 256;
/// Default heap byte budget retained simultaneously by one [`PostingListLoader`] (64 MiB).
pub const DEFAULT_MAX_CACHED_BYTES: usize = 64 * 1024 * 1024;

struct BoundedPostingCache {
    entries: IntHashMap<PostingListId, (Arc<PostingList>, usize)>,
    order: VecDeque<PostingListId>,
    used_bytes: usize,
    max_entries: usize,
    max_bytes: usize,
}

impl BoundedPostingCache {
    fn new(max_entries: usize, max_bytes: usize, prealloc: usize) -> Self {
        let hint = prealloc.min(max_entries).min(DEFAULT_MAX_CACHED_LISTS);
        Self {
            entries: int_hash_map_with_capacity(hint),
            order: VecDeque::with_capacity(hint),
            used_bytes: 0,
            max_entries,
            max_bytes,
        }
    }

    fn get(&self, list_id: PostingListId) -> Option<Arc<PostingList>> {
        self.entries.get(&list_id).map(|(list, _)| Arc::clone(list))
    }

    fn insert(&mut self, list_id: PostingListId, list: Arc<PostingList>) {
        if self.max_entries == 0 || self.max_bytes == 0 {
            return;
        }
        let weight = list.estimated_heap_bytes();
        if let Some((_, prev_bytes)) = self.entries.remove(&list_id) {
            self.used_bytes = self.used_bytes.saturating_sub(prev_bytes);
            if let Some(pos) = self.order.iter().position(|&id| id == list_id) {
                self.order.remove(pos);
            }
        }
        if weight > self.max_bytes {
            return;
        }
        while self.entries.len() >= self.max_entries
            || self.used_bytes.saturating_add(weight) > self.max_bytes
        {
            let Some(evict_id) = self.order.pop_front() else {
                break;
            };
            if let Some((_, evict_bytes)) = self.entries.remove(&evict_id) {
                self.used_bytes = self.used_bytes.saturating_sub(evict_bytes);
            }
        }
        self.entries.insert(list_id, (list, weight));
        self.order.push_back(list_id);
        self.used_bytes = self.used_bytes.saturating_add(weight);
    }
}

/// Bounded flyweight cache for SPFresh [`PostingList`]s loaded during a single search or batch run.
///
/// Wraps an underlying `load_list` callback, memoizes loaded [`Arc<PostingList>`] entries within
/// strict entry-count and heap-byte budgets (`O(budget)` memory), and serves verified raw-vector
/// rerank extraction directly from cached (or reloaded-on-eviction) posting lists.
pub struct PostingListLoader<L> {
    dim: usize,
    load_list: RefCell<L>,
    cache: RefCell<BoundedPostingCache>,
}

impl<L> PostingListLoader<L>
where
    L: FnMut(PostingListId) -> Result<Arc<PostingList>>,
{
    /// Creates a [`PostingListLoader`] with default entry and byte budgets for vectors of length `dim`.
    pub fn new(dim: usize, load_list: L) -> Self {
        Self::with_budget(
            dim,
            DEFAULT_MAX_CACHED_LISTS,
            DEFAULT_MAX_CACHED_BYTES,
            load_list,
        )
    }

    /// Creates a [`PostingListLoader`] bounded to at most `capacity.clamp(1, DEFAULT_MAX_CACHED_LISTS)`
    /// cached posting lists and [`DEFAULT_MAX_CACHED_BYTES`].
    pub fn with_capacity(dim: usize, capacity: usize, load_list: L) -> Self {
        let max_entries = capacity.clamp(1, DEFAULT_MAX_CACHED_LISTS);
        Self {
            dim,
            load_list: RefCell::new(load_list),
            cache: RefCell::new(BoundedPostingCache::new(
                max_entries,
                DEFAULT_MAX_CACHED_BYTES,
                max_entries,
            )),
        }
    }

    /// Creates a [`PostingListLoader`] with explicit entry-count and heap-byte budgets.
    pub fn with_budget(dim: usize, max_entries: usize, max_bytes: usize, load_list: L) -> Self {
        Self {
            dim,
            load_list: RefCell::new(load_list),
            cache: RefCell::new(BoundedPostingCache::new(max_entries, max_bytes, 0)),
        }
    }

    /// Number of posting lists currently retained in the bounded cache.
    pub fn cached_len(&self) -> usize {
        self.cache.borrow().entries.len()
    }

    /// Approximate heap bytes currently retained in the bounded cache.
    pub fn cached_bytes(&self) -> usize {
        self.cache.borrow().used_bytes
    }

    /// Loads `list_id` on cache miss and returns a shared [`Arc<PostingList>`] handle.
    pub fn load(&self, list_id: PostingListId) -> Result<Arc<PostingList>> {
        if let Some(cached) = self.cache.borrow().get(list_id) {
            return Ok(cached);
        }
        let list = (self.load_list.borrow_mut())(list_id)?;
        self.cache.borrow_mut().insert(list_id, Arc::clone(&list));
        Ok(list)
    }

    /// Extracts raw `f32` vectors for `targets` (`(list_id, slot, record_id)`) from cached
    /// posting lists (reloading on cache eviction), verifying that each `(list_id, slot)` still
    /// holds `record_id`.
    pub fn fetch_rerank(
        &self,
        targets: &[(PostingListId, usize, VectorRecordId)],
        out_f32: &mut [f32],
    ) -> Result<()> {
        let required = targets
            .len()
            .checked_mul(self.dim)
            .ok_or(Error::InvalidArgument(
                "rerank output buffer size overflow".into(),
            ))?;
        if out_f32.len() < required {
            return Err(Error::InvalidArgument(
                "rerank output buffer too small".into(),
            ));
        }
        for (idx, &(list_id, slot, record_id)) in targets.iter().enumerate() {
            let list = self.load(list_id)?;
            if list.record_ids.get(slot) != Some(&record_id) {
                return Err(Error::Corruption(
                    format!("rerank slot mismatch for list {list_id} slot {slot}").into(),
                ));
            }
            list.extract_raw_f32(slot, &mut out_f32[idx * self.dim..(idx + 1) * self.dim])?;
        }
        Ok(())
    }
}

/// Validates that a loaded [`PostingList`] matches the coarse [`CentroidDirectory`] configuration.
pub(crate) fn validate_posting_list(
    dir: &CentroidDirectory,
    list_id: PostingListId,
    list: &PostingList,
) -> Result<()> {
    if list.spec.dim != dir.config.dim
        || list.spec.metric != dir.config.metric
        || list.spec.quantizer_kind != dir.config.quantizer_kind
    {
        return Err(Error::Corruption(
            format!("posting list {list_id} configuration mismatch with directory").into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        DistanceMetric, QuantizerKind,
        spfresh::{SpfreshConfig, list::PostingListAppendScratch},
    };
    use std::cell::Cell;

    fn sample_list(list_id: PostingListId) -> Arc<PostingList> {
        let cfg = SpfreshConfig::new(4, DistanceMetric::L2, QuantizerKind::RaBitQ4);
        let mut list = PostingList::new(&cfg, list_id, 1, vec![0.0; 4]);
        let mut scratch = PostingListAppendScratch::default();
        list.append_vector_with_scratch(10, 1, 100, &[1.0, 2.0, 3.0, 4.0], &mut scratch)
            .expect("append 10");
        list.append_vector_with_scratch(20, 1, 200, &[5.0, 6.0, 7.0, 8.0], &mut scratch)
            .expect("append 20");
        Arc::new(list)
    }

    #[test]
    fn loader_memoizes_and_verifies_rerank_slots() {
        let list = sample_list(7);
        let loads = Cell::new(0usize);
        let loader = PostingListLoader::with_capacity(4, 2, |id| {
            loads.set(loads.get() + 1);
            if id == 7 {
                Ok(Arc::clone(&list))
            } else {
                Err(Error::NotFound)
            }
        });

        let a = loader.load(7).expect("first load");
        let b = loader.load(7).expect("cached load");
        assert!(Arc::ptr_eq(&a, &b));
        assert_eq!(loads.get(), 1);

        let mut out = vec![0.0f32; 8];
        loader
            .fetch_rerank(&[(7, 1, 20), (7, 0, 10)], &mut out)
            .expect("rerank fetch");
        assert_eq!(out, vec![5.0, 6.0, 7.0, 8.0, 1.0, 2.0, 3.0, 4.0]);

        let mismatch = loader
            .fetch_rerank(&[(7, 0, 999)], &mut out[..4])
            .expect_err("slot mismatch");
        assert!(matches!(mismatch, Error::Corruption(_)));

        let missing = loader
            .fetch_rerank(&[(99, 0, 10)], &mut out[..4])
            .expect_err("uncached list");
        assert!(matches!(missing, Error::NotFound));
    }

    #[test]
    fn loader_enforces_entry_and_byte_budgets_and_reloads_evicted_rerank() {
        let l1 = sample_list(1);
        let l2 = sample_list(2);
        let l3 = sample_list(3);
        let single_bytes = l1.estimated_heap_bytes();
        assert!(single_bytes > 0);

        // 1. Entry budget strictly caps retained entries at 2 and reloads evicted list on rerank.
        let loads = Cell::new(0usize);
        let loader = PostingListLoader::with_budget(4, 2, single_bytes * 10, |id| {
            loads.set(loads.get() + 1);
            match id {
                1 => Ok(Arc::clone(&l1)),
                2 => Ok(Arc::clone(&l2)),
                3 => Ok(Arc::clone(&l3)),
                _ => Err(Error::NotFound),
            }
        });
        let _ = loader.load(1).unwrap();
        let _ = loader.load(2).unwrap();
        assert_eq!(loader.cached_len(), 2);
        let _ = loader.load(3).unwrap();
        assert_eq!(loader.cached_len(), 2);
        assert_eq!(loads.get(), 3);

        let mut out = vec![0.0f32; 4];
        loader.fetch_rerank(&[(1, 0, 10)], &mut out).unwrap();
        assert_eq!(out, vec![1.0, 2.0, 3.0, 4.0]);
        assert_eq!(loads.get(), 4);
        assert!(loader.cached_len() <= 2);

        // 2. Byte budget strictly caps retained bytes to at most one posting list.
        let byte_bounded =
            PostingListLoader::with_budget(4, 16, single_bytes, |id| Ok(sample_list(id)));
        for id in 0..8 {
            let _ = byte_bounded.load(id).unwrap();
            assert!(byte_bounded.cached_bytes() <= single_bytes);
            assert!(byte_bounded.cached_len() <= 1);
        }

        // 3. Oversized entry is never cached and does not violate budget.
        let tiny =
            PostingListLoader::with_budget(4, 16, single_bytes - 1, |id| Ok(sample_list(id)));
        let _ = tiny.load(1).unwrap();
        assert_eq!(tiny.cached_len(), 0);
        assert_eq!(tiny.cached_bytes(), 0);
    }

    #[test]
    fn loader_budget_accounts_for_nested_fastscan_and_rabitq1_allocations() {
        let dim = 256;
        let cfg = SpfreshConfig::new(dim, DistanceMetric::L2, QuantizerKind::RaBitQ4);
        let mut list = PostingList::new(&cfg, 42, 1, vec![0.0; dim]);
        let mut scratch = PostingListAppendScratch::default();
        for i in 0..64u64 {
            let v: Vec<f32> = (0..dim).map(|d| ((i as usize + d) % 13) as f32).collect();
            list.append_vector_with_scratch(i + 1, 1, i, &v, &mut scratch)
                .expect("append");
        }
        let nested_fastscan_bytes: usize = list
            .packed_fastscan
            .iter()
            .map(crate::fastscan::FastScanBlock32::heap_bytes)
            .sum();
        assert_eq!(nested_fastscan_bytes, 2 * 4096);
        assert!(list.rabitq1_codes.capacity() >= 64 * (dim / 8));

        let full_weight = list.estimated_heap_bytes();
        let without_nested = full_weight - nested_fastscan_bytes;
        let list = Arc::new(list);

        // Loader with exact canonical budget caches the list with the canonical weight.
        let loader = PostingListLoader::with_budget(dim, 8, full_weight, |_| Ok(Arc::clone(&list)));
        let _ = loader.load(42).expect("load");
        assert_eq!(loader.cached_len(), 1);
        assert_eq!(loader.cached_bytes(), full_weight);

        // Loader with a budget that only covers the outer header (pre-fix bug) refuses to cache it.
        let header_only_loader =
            PostingListLoader::with_budget(dim, 8, without_nested, |_| Ok(Arc::clone(&list)));
        let _ = header_only_loader.load(42).expect("load");
        assert_eq!(header_only_loader.cached_len(), 0);
        assert_eq!(header_only_loader.cached_bytes(), 0);
    }
}
