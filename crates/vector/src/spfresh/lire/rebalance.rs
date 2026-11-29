//! SPFresh LIRE split, merge, boundary reassignment, and invariant verification helpers.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, HashSet};

use super::{LireOutcome, PostingStorage, VectorUpsert};
use crate::{
    DistanceMetric, Error, KmeansConfig, Result,
    kmeans::train_kmeans,
    simd,
    spfresh::{
        CentroidDirectory, DirEntry, PostingListId, VectorRecordId,
        list::{PostingList, PostingListAppendScratch},
    },
};

pub(super) struct LireState {
    pub(super) dir: CentroidDirectory,
    pub(super) lists: BTreeMap<PostingListId, PostingList>,
    pub(super) touched: BTreeSet<PostingListId>,
    pub(super) dirty: BTreeSet<PostingListId>,
    pub(super) moved: BTreeMap<VectorRecordId, (PostingListId, u64)>,
    pub(super) append_scratch: PostingListAppendScratch,
    pub(super) splits: u64,
    pub(super) merges: u64,
    pub(super) reassigned_vectors: u64,
}

impl LireState {
    pub(super) fn new(dir: CentroidDirectory) -> Self {
        Self {
            dir,
            lists: BTreeMap::new(),
            touched: BTreeSet::new(),
            dirty: BTreeSet::new(),
            moved: BTreeMap::new(),
            append_scratch: PostingListAppendScratch::default(),
            splits: 0,
            merges: 0,
            reassigned_vectors: 0,
        }
    }

    fn allocate_list_id(&mut self) -> Result<PostingListId> {
        let id = self.dir.next_list_id;
        self.dir.next_list_id =
            self.dir.next_list_id.checked_add(1).ok_or_else(|| {
                Error::ResourceExhausted("SPFresh posting list id exhausted".into())
            })?;
        Ok(id)
    }

    fn load_mut<S: PostingStorage>(
        &mut self,
        storage: &mut S,
        list_id: PostingListId,
    ) -> Result<&mut PostingList> {
        load_list_mut(&mut self.lists, storage, list_id)
    }

    pub(super) fn remove_batch_from_list<S: PostingStorage>(
        &mut self,
        storage: &mut S,
        list_id: PostingListId,
        record_ids: &[VectorRecordId],
    ) -> Result<()> {
        if record_ids.is_empty() || self.dir.entry(list_id).is_none() {
            return Ok(());
        }
        let (removed, new_count, new_ver) = {
            let list = self.load_mut(storage, list_id)?;
            let removed = list.remove_records_batch(record_ids);
            (removed, list.len() as u32, list.version)
        };
        if removed > 0 {
            self.sync_dir_entry(list_id, new_count, new_ver);
            self.touched.insert(list_id);
            self.dirty.insert(list_id);
            for id in record_ids {
                self.moved.remove(id);
            }
        }
        Ok(())
    }

    pub(super) fn append_to_list<S: PostingStorage>(
        &mut self,
        storage: &mut S,
        list_id: PostingListId,
        id: VectorRecordId,
        version: u64,
        pk_hash: u64,
        vec: &[f32],
    ) -> Result<()> {
        let (new_count, new_ver) = {
            let list = load_list_mut(&mut self.lists, storage, list_id)?;
            list.append_vector_with_scratch(id, version, pk_hash, vec, &mut self.append_scratch)?;
            (list.len() as u32, list.version)
        };
        self.sync_dir_entry(list_id, new_count, new_ver);
        self.touched.insert(list_id);
        self.dirty.insert(list_id);
        self.moved.insert(id, (list_id, version));
        Ok(())
    }

    fn sync_dir_entry(&mut self, list_id: PostingListId, count: u32, version: u64) {
        if let Some(entry) = self.dir.entry_mut(list_id) {
            entry.count = count;
            entry.version = version;
        }
    }

    pub(super) fn seed_initial_lists(&mut self, upserts: &[&VectorUpsert<'_>]) -> Result<()> {
        let dim = self.dir.config.dim;
        let max_list_size = self.dir.config.max_list_size;
        let seed_nlist = (upserts.len() / max_list_size).max(1).min(upserts.len());

        let centroids = if seed_nlist == 1 {
            let mut mean = vec![0.0f64; dim];
            for u in upserts {
                for (acc, &val) in mean.iter_mut().zip(u.vector.iter()) {
                    *acc += val as f64;
                }
            }
            let inv = 1.0 / (upserts.len() as f64);
            let mut c: Vec<f32> = mean.into_iter().map(|s| (s * inv) as f32).collect();
            if self.dir.config.metric == DistanceMetric::Cosine {
                normalize_in_place(&mut c);
            }
            c
        } else {
            let mut flat = Vec::with_capacity(upserts.len() * dim);
            for u in upserts {
                flat.extend_from_slice(u.vector);
            }
            let km_cfg = KmeansConfig {
                nlist: seed_nlist,
                max_iters: 20,
                seed: self.dir.config.rotation_seed,
                max_train_samples: 65_536,
                tolerance: 1e-5,
                metric: self.dir.config.metric,
            };
            train_kmeans(&flat, dim, &km_cfg)?.centroids
        };

        for idx in 0..seed_nlist {
            let centroid = centroids[idx * dim..(idx + 1) * dim].to_vec();
            let list_id = self.allocate_list_id()?;
            let list = PostingList::new(&self.dir.config, list_id, 1, centroid.clone());
            self.dir.entries.push(DirEntry {
                list_id,
                version: 1,
                count: 0,
                centroid,
            });
            self.lists.insert(list_id, list);
            self.touched.insert(list_id);
            self.dirty.insert(list_id);
        }
        Ok(())
    }

    pub(super) fn run_splits<S: PostingStorage>(&mut self, storage: &mut S) -> Result<bool> {
        let mut any_split = false;
        let max_size = self.dir.config.max_list_size;
        let mut guard = 0usize;

        loop {
            let candidate = self.touched.iter().copied().find(|&id| {
                self.lists
                    .get(&id)
                    .is_some_and(|list| list.len() > max_size)
            });
            let Some(parent_id) = candidate else {
                break;
            };
            guard += 1;
            if guard > 4096 {
                break;
            }
            self.split_single_list(storage, parent_id)?;
            any_split = true;
        }
        Ok(any_split)
    }

    fn split_single_list<S: PostingStorage>(
        &mut self,
        storage: &mut S,
        parent_id: PostingListId,
    ) -> Result<()> {
        let parent = self.lists.remove(&parent_id).ok_or(Error::NotFound)?;
        self.touched.remove(&parent_id);
        self.dirty.remove(&parent_id);
        self.dir.entries.retain(|e| e.list_id != parent_id);

        let dim = self.dir.config.dim;
        let metric = self.dir.config.metric;
        let m = parent.len();
        let mut raw_flat = vec![0.0f32; m * dim];
        for slot in 0..m {
            parent.extract_raw_f32(slot, &mut raw_flat[slot * dim..(slot + 1) * dim])?;
        }

        let km_cfg = KmeansConfig {
            nlist: 2,
            max_iters: 20,
            seed: self.dir.config.rotation_seed ^ (parent_id as u64).wrapping_mul(0x9E37_79B9),
            max_train_samples: 65_536,
            tolerance: 1e-5,
            metric,
        };
        let model = train_kmeans(&raw_flat, dim, &km_cfg)?;
        let mut c1 = model.centroid(0).to_vec();
        let mut c2 = model.centroid(1).to_vec();

        let mut bucket1 = Vec::new();
        let mut bucket2 = Vec::new();
        for slot in 0..m {
            let v = &raw_flat[slot * dim..(slot + 1) * dim];
            let d1 = metric.distance(v, &c1);
            let d2 = metric.distance(v, &c2);
            if d1 <= d2 {
                bucket1.push(slot);
            } else {
                bucket2.push(slot);
            }
        }

        if bucket1.is_empty() || bucket2.is_empty() {
            let mid = m / 2;
            bucket1.clear();
            bucket2.clear();
            bucket1.extend(0..mid);
            bucket2.extend(mid..m);
            c1 = mean_centroid(&raw_flat, dim, &bucket1, metric);
            c2 = mean_centroid(&raw_flat, dim, &bucket2, metric);
        }

        let id1 = self.allocate_list_id()?;
        let id2 = self.allocate_list_id()?;
        let child_base_ver = parent.version.saturating_add(1);
        let mut list1 = PostingList::new(&self.dir.config, id1, child_base_ver, c1.clone());
        let mut list2 = PostingList::new(&self.dir.config, id2, child_base_ver, c2.clone());

        for &slot in &bucket1 {
            let rec_id = parent.record_ids[slot];
            let new_ver = parent.record_versions[slot].saturating_add(1);
            let pk_hash = parent.pk_hashes[slot];
            let vec = &raw_flat[slot * dim..(slot + 1) * dim];
            list1.append_vector_with_scratch(
                rec_id,
                new_ver,
                pk_hash,
                vec,
                &mut self.append_scratch,
            )?;
            self.moved.insert(rec_id, (id1, new_ver));
        }
        for &slot in &bucket2 {
            let rec_id = parent.record_ids[slot];
            let new_ver = parent.record_versions[slot].saturating_add(1);
            let pk_hash = parent.pk_hashes[slot];
            let vec = &raw_flat[slot * dim..(slot + 1) * dim];
            list2.append_vector_with_scratch(
                rec_id,
                new_ver,
                pk_hash,
                vec,
                &mut self.append_scratch,
            )?;
            self.moved.insert(rec_id, (id2, new_ver));
        }

        // Find up to k_neighbors nearest neighbor lists before adding c1/c2.
        let k_neighbors = self.dir.config.k_neighbors;
        let mut neighbor_dists: Vec<(f32, PostingListId)> = self
            .dir
            .entries
            .iter()
            .map(|e| {
                let d = metric
                    .distance(&e.centroid, &c1)
                    .min(metric.distance(&e.centroid, &c2));
                (d, e.list_id)
            })
            .collect();
        if neighbor_dists.len() > k_neighbors && k_neighbors > 0 {
            neighbor_dists.select_nth_unstable_by(k_neighbors - 1, |a, b| {
                a.0.total_cmp(&b.0).then(a.1.cmp(&b.1))
            });
            neighbor_dists.truncate(k_neighbors);
        } else if k_neighbors == 0 {
            neighbor_dists.clear();
        }
        neighbor_dists.sort_by(|a, b| a.0.total_cmp(&b.0).then(a.1.cmp(&b.1)));

        // Reassign boundary vectors from neighbor lists if closer to c1 or c2 than current centroid.
        let mut tmp_vec = vec![0.0f32; dim];
        for (_, neighbor_id) in neighbor_dists {
            let mut moves: Vec<(VectorRecordId, PostingListId)> = Vec::new();
            {
                let neighbor = self.load_mut(storage, neighbor_id)?;
                for slot in 0..neighbor.len() {
                    neighbor.extract_raw_f32(slot, &mut tmp_vec)?;
                    let d_curr = metric.distance(&tmp_vec, &neighbor.centroid);
                    let d1 = metric.distance(&tmp_vec, &c1);
                    let d2 = metric.distance(&tmp_vec, &c2);
                    if d1 < d_curr || d2 < d_curr {
                        let target = if d1 <= d2 { id1 } else { id2 };
                        moves.push((neighbor.record_ids[slot], target));
                    }
                }
            }
            if !moves.is_empty() {
                for (rec_id, target) in moves {
                    let removed = {
                        let neighbor = self.load_mut(storage, neighbor_id)?;
                        neighbor.remove_record(rec_id)
                    };
                    if let Some((old_ver, pk_hash, raw_vec)) = removed {
                        let new_ver = old_ver.saturating_add(1);
                        if target == id1 {
                            list1.append_vector_with_scratch(
                                rec_id,
                                new_ver,
                                pk_hash,
                                &raw_vec,
                                &mut self.append_scratch,
                            )?;
                        } else {
                            list2.append_vector_with_scratch(
                                rec_id,
                                new_ver,
                                pk_hash,
                                &raw_vec,
                                &mut self.append_scratch,
                            )?;
                        }
                        self.moved.insert(rec_id, (target, new_ver));
                        self.reassigned_vectors += 1;
                    }
                }
                let (nc, nv) = {
                    let neighbor = self.lists.get(&neighbor_id).ok_or(Error::NotFound)?;
                    (neighbor.len() as u32, neighbor.version)
                };
                self.sync_dir_entry(neighbor_id, nc, nv);
                self.touched.insert(neighbor_id);
                self.dirty.insert(neighbor_id);
            }
        }

        self.dir.entries.push(DirEntry {
            list_id: id1,
            version: list1.version,
            count: list1.len() as u32,
            centroid: c1,
        });
        self.dir.entries.push(DirEntry {
            list_id: id2,
            version: list2.version,
            count: list2.len() as u32,
            centroid: c2,
        });
        self.lists.insert(id1, list1);
        self.lists.insert(id2, list2);
        self.touched.insert(id1);
        self.touched.insert(id2);
        self.dirty.insert(id1);
        self.dirty.insert(id2);
        self.splits += 1;
        Ok(())
    }

    pub(super) fn run_merges<S: PostingStorage>(&mut self, storage: &mut S) -> Result<bool> {
        let mut any_merged = false;
        let min_size = self.dir.config.min_list_size;

        loop {
            if self.dir.entries.len() <= 1 {
                break;
            }
            let candidate = self.touched.iter().copied().find(|&id| {
                self.lists
                    .get(&id)
                    .is_some_and(|list| list.len() < min_size)
            });
            let Some(small_id) = candidate else {
                break;
            };
            self.merge_single_list(storage, small_id)?;
            any_merged = true;
        }
        Ok(any_merged)
    }

    fn merge_single_list<S: PostingStorage>(
        &mut self,
        storage: &mut S,
        small_id: PostingListId,
    ) -> Result<()> {
        let small = self.lists.remove(&small_id).ok_or(Error::NotFound)?;
        self.touched.remove(&small_id);
        self.dirty.remove(&small_id);
        self.dir.entries.retain(|e| e.list_id != small_id);

        let metric = self.dir.config.metric;
        let sibling_id = self
            .dir
            .entries
            .iter()
            .min_by(|a, b| {
                let da = metric.distance(&small.centroid, &a.centroid);
                let db = metric.distance(&small.centroid, &b.centroid);
                da.total_cmp(&db).then(a.list_id.cmp(&b.list_id))
            })
            .map(|e| e.list_id)
            .ok_or(Error::InvalidArgument(
                "cannot merge when no sibling posting list exists",
            ))?;

        let mut vec_buf = vec![0.0f32; small.dim];
        let mut merged_records = Vec::with_capacity(small.len());
        let (new_count, new_ver) = {
            let sibling = load_list_mut(&mut self.lists, storage, sibling_id)?;
            for slot in 0..small.len() {
                let rec_id = small.record_ids[slot];
                let new_ver = small.record_versions[slot].saturating_add(1);
                let pk_hash = small.pk_hashes[slot];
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
            (sibling.len() as u32, sibling.version)
        };
        for (rec_id, new_ver) in merged_records {
            self.moved.insert(rec_id, (sibling_id, new_ver));
            self.reassigned_vectors += 1;
        }

        self.sync_dir_entry(sibling_id, new_count, new_ver);
        self.touched.insert(sibling_id);
        self.dirty.insert(sibling_id);
        self.merges += 1;
        Ok(())
    }

    pub(super) fn finish(
        mut self,
        original_list_ids: &BTreeSet<PostingListId>,
    ) -> Result<LireOutcome> {
        self.dir.entries.sort_by_key(|e| e.list_id);
        if !self.dirty.is_empty()
            || self.splits > 0
            || self.merges > 0
            || self.dir.entries.len() != original_list_ids.len()
        {
            self.dir.global_version = self.dir.global_version.saturating_add(1);
        }

        verify_no_duplicate_live_ids(&self.lists)?;

        let live_dir_ids: BTreeSet<PostingListId> =
            self.dir.entries.iter().map(|e| e.list_id).collect();
        let deleted_list_ids: Vec<PostingListId> = original_list_ids
            .difference(&live_dir_ids)
            .copied()
            .collect();
        let updated_lists: Vec<PostingList> = self
            .dirty
            .iter()
            .filter_map(|id| self.lists.get(id).cloned())
            .collect();
        let moved_records: Vec<(VectorRecordId, PostingListId, u64)> = self
            .moved
            .into_iter()
            .map(|(id, (list_id, ver))| (id, list_id, ver))
            .collect();

        Ok(LireOutcome {
            directory: self.dir,
            updated_lists,
            deleted_list_ids,
            moved_records,
            splits: self.splits,
            merges: self.merges,
            reassigned_vectors: self.reassigned_vectors,
        })
    }
}

fn load_list_mut<'a, S: PostingStorage>(
    lists: &'a mut BTreeMap<PostingListId, PostingList>,
    storage: &mut S,
    list_id: PostingListId,
) -> Result<&'a mut PostingList> {
    match lists.entry(list_id) {
        std::collections::btree_map::Entry::Occupied(e) => Ok(e.into_mut()),
        std::collections::btree_map::Entry::Vacant(e) => {
            let loaded = storage.load_list(list_id)?;
            Ok(e.insert(loaded))
        }
    }
}

fn mean_centroid(
    raw_flat: &[f32],
    dim: usize,
    slots: &[usize],
    metric: DistanceMetric,
) -> Vec<f32> {
    let mut acc = vec![0.0f64; dim];
    for &slot in slots {
        let v = &raw_flat[slot * dim..(slot + 1) * dim];
        for (sum, &val) in acc.iter_mut().zip(v.iter()) {
            *sum += val as f64;
        }
    }
    let inv = if slots.is_empty() {
        1.0
    } else {
        1.0 / (slots.len() as f64)
    };
    let mut out: Vec<f32> = acc.into_iter().map(|s| (s * inv) as f32).collect();
    if metric == DistanceMetric::Cosine {
        normalize_in_place(&mut out);
    }
    out
}

fn normalize_in_place(v: &mut [f32]) {
    let norm = simd::dot_f32(v, v).sqrt();
    if norm > 0.0 && norm.is_finite() {
        let inv = 1.0 / norm;
        for x in v.iter_mut() {
            *x *= inv;
        }
    }
}

pub(super) fn verify_no_duplicate_live_ids(
    lists: &BTreeMap<PostingListId, PostingList>,
) -> Result<()> {
    let mut seen = HashSet::new();
    for list in lists.values() {
        for &id in &list.record_ids {
            if !seen.insert(id) {
                return Err(Error::Corruption(format!(
                    "duplicate live VectorRecordId {id} across SPFresh posting lists"
                )));
            }
        }
    }
    Ok(())
}
