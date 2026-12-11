//! SPFresh LIRE underfilled posting-list merge pass.

#![forbid(unsafe_code)]

use super::{
    PostingStorage,
    rebalance::{LireState, load_list_mut},
};
use crate::{DistanceMetricExt, Error, spfresh::PostingListId};

impl LireState {
    pub(super) fn run_merges<S: PostingStorage, E: From<Error>>(
        &mut self,
        storage: &mut S,
        check: &mut impl FnMut() -> std::result::Result<(), E>,
    ) -> std::result::Result<bool, E> {
        let mut any_merged = false;
        let min_size = self.dir.config.min_list_size;

        loop {
            if self.dir.entries.len() <= 1 {
                break;
            }
            let candidate = self.find_touched_list(|len| len < min_size, check)?;
            let Some(small_id) = candidate else {
                break;
            };
            self.merge_single_list(storage, small_id, check)?;
            any_merged = true;
        }
        Ok(any_merged)
    }

    fn merge_single_list<S: PostingStorage, E: From<Error>>(
        &mut self,
        storage: &mut S,
        small_id: PostingListId,
        check: &mut impl FnMut() -> std::result::Result<(), E>,
    ) -> std::result::Result<(), E> {
        let small = self.lists.remove(&small_id).ok_or(Error::NotFound)?;
        self.touched.remove(&small_id);
        self.dirty.remove(&small_id);
        self.dir.entries.retain(|e| e.list_id != small_id);

        let metric = self.dir.config.metric;
        let mut sibling = None;
        for entry in &self.dir.entries {
            check()?;
            let distance = metric.distance(&small.centroid, &entry.centroid);
            if sibling.is_none_or(|(best, id)| {
                distance
                    .total_cmp(&best)
                    .then(entry.list_id.cmp(&id))
                    .is_lt()
            }) {
                sibling = Some((distance, entry.list_id));
            }
        }
        let (_, sibling_id) = sibling.ok_or(Error::InvalidArgument(
            "cannot merge when no sibling posting list exists".into(),
        ))?;

        let mut vec_buf = vec![0.0f32; small.spec.dim];
        let mut merged_records = Vec::with_capacity(small.len());
        let (new_count, new_ver) = {
            let sibling = load_list_mut(&mut self.lists, storage, sibling_id)?;
            for slot in 0..small.len() {
                check()?;
                let rec_id = small.record_ids[slot];
                let new_ver = small.slot_meta.record_versions[slot].saturating_add(1);
                let pk_hash = small.slot_meta.pk_hashes[slot];
                small.extract_raw_f32(slot, &mut vec_buf)?;
                sibling.append_vector_with_scratch(
                    rec_id,
                    new_ver,
                    pk_hash,
                    &vec_buf,
                    &mut self.append_scratch,
                )?;
                merged_records.push((rec_id, new_ver));
            }
            if small.is_empty() {
                sibling.version = sibling.version.saturating_add(1);
            }
            (
                model::binary::checked_u32_len(sibling.len(), "posting list count")?,
                sibling.version,
            )
        };
        for (rec_id, new_ver) in merged_records {
            check()?;
            self.moved.insert(rec_id, (sibling_id, new_ver));
            self.reassigned_vectors += 1;
        }

        self.sync_dir_entry(sibling_id, new_count, new_ver);
        self.touched.insert(sibling_id);
        self.dirty.insert(sibling_id);
        self.merges += 1;
        Ok(())
    }
}
