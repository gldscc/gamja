//! Flyweight posting-list loader and verified raw-vector rerank fetcher for SPFresh search.

#![forbid(unsafe_code)]

use std::{cell::RefCell, sync::Arc};

use model::{IntHashMap, int_hash_map_with_capacity};

use super::{CentroidDirectory, PostingListId, VectorRecordId, list::PostingList};
use crate::{Error, Result};

/// Flyweight cache for SPFresh [`PostingList`]s loaded during a single search or batch run.
///
/// Wraps an underlying `load_list` callback, memoizes each loaded [`Arc<PostingList>`] by
/// [`PostingListId`], and serves verified raw-vector rerank extraction directly from cached
/// posting lists without reloading from storage.
pub struct PostingListLoader<L> {
    dim: usize,
    load_list: RefCell<L>,
    cache: RefCell<IntHashMap<PostingListId, Arc<PostingList>>>,
}

impl<L> PostingListLoader<L>
where
    L: FnMut(PostingListId) -> Result<Arc<PostingList>>,
{
    /// Creates a [`PostingListLoader`] with default cache capacity for vectors of length `dim`.
    pub fn new(dim: usize, load_list: L) -> Self {
        Self {
            dim,
            load_list: RefCell::new(load_list),
            cache: RefCell::new(IntHashMap::default()),
        }
    }

    /// Creates a [`PostingListLoader`] pre-sized for `capacity` distinct posting lists.
    pub fn with_capacity(dim: usize, capacity: usize, load_list: L) -> Self {
        Self {
            dim,
            load_list: RefCell::new(load_list),
            cache: RefCell::new(int_hash_map_with_capacity(capacity)),
        }
    }

    /// Loads `list_id` on cache miss and returns a shared [`Arc<PostingList>`] handle.
    pub fn load(&self, list_id: PostingListId) -> Result<Arc<PostingList>> {
        if let Some(cached) = self.cache.borrow().get(&list_id) {
            return Ok(Arc::clone(cached));
        }
        let list = (self.load_list.borrow_mut())(list_id)?;
        self.cache.borrow_mut().insert(list_id, Arc::clone(&list));
        Ok(list)
    }

    /// Extracts raw `f32` vectors for `targets` (`(list_id, slot, record_id)`) from cached
    /// posting lists, verifying that each `(list_id, slot)` still holds `record_id`.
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
        let lists = self.cache.borrow();
        for (idx, &(list_id, slot, record_id)) in targets.iter().enumerate() {
            let list = lists.get(&list_id).ok_or(Error::NotFound)?;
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
}
