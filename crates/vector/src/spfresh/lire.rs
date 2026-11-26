//! SPFresh LIRE (Lightweight Incremental RE-balancing) online split/merge/reassignment engine.

#![forbid(unsafe_code)]

use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet, HashSet},
};

use super::{CentroidDirectory, DirEntry, PostingListId, VectorRecordId, list::PostingList};
use crate::{DistanceMetric, Error, KmeansConfig, Result, kmeans::train_kmeans, simd};

const MAX_REBALANCE_ROUNDS: usize = 8;

/// Lazy storage abstraction used by [`apply_mutations`] to load only touched posting lists.
pub trait PostingStorage {
    fn load_list(&mut self, list_id: PostingListId) -> Result<PostingList>;
}

/// Simple in-memory [`PostingStorage`] implementation for tests and microbenchmarks.
#[derive(Debug, Default, Clone)]
pub struct InMemoryPostingStorage {
    lists: BTreeMap<PostingListId, PostingList>,
}

impl InMemoryPostingStorage {
    /// Creates an empty in-memory posting storage.
    pub fn new() -> Self {
        Self::default()
    }

    /// Applies a [`LireOutcome`] atomically to this in-memory store.
    pub fn apply(&mut self, outcome: &LireOutcome) {
        for id in &outcome.deleted_list_ids {
            self.lists.remove(id);
        }
        for list in &outcome.updated_lists {
            self.lists.insert(list.list_id, list.clone());
        }
    }

    /// Returns a reference to the stored posting list for `list_id`.
    pub fn get(&self, list_id: PostingListId) -> Option<&PostingList> {
        self.lists.get(&list_id)
    }

    /// Number of posting lists currently stored.
    pub fn len(&self) -> usize {
        self.lists.len()
    }

    /// Returns `true` if no posting lists are stored.
    pub fn is_empty(&self) -> bool {
        self.lists.is_empty()
    }
}

impl PostingStorage for InMemoryPostingStorage {
    fn load_list(&mut self, list_id: PostingListId) -> Result<PostingList> {
        self.lists.get(&list_id).cloned().ok_or(Error::NotFound)
    }
}

/// Vector insert or update mutation applied incrementally by LIRE.
#[derive(Debug, Clone, Copy)]
pub struct VectorUpsert<'a> {
    pub id: VectorRecordId,
    pub version: u64,
    pub pk_hash: u64,
    pub old_list_id: Option<PostingListId>,
    pub vector: &'a [f32],
}

/// Vector deletion mutation applied incrementally by LIRE.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VectorDelete {
    pub id: VectorRecordId,
    pub list_id: PostingListId,
}

/// Atomic delta output from [`apply_mutations`].
#[derive(Debug, Clone)]
pub struct LireOutcome {
    pub directory: CentroidDirectory,
    pub updated_lists: Vec<PostingList>,
    pub deleted_list_ids: Vec<PostingListId>,
    pub moved_records: Vec<(VectorRecordId, PostingListId, u64)>,
    pub splits: u64,
    pub merges: u64,
    pub reassigned_vectors: u64,
}

/// Incrementally applies `upserts` and `deletes` to `dir` + `storage`, running bounded
/// LIRE split (with `k_neighbors` boundary reassignment) and LIRE merge.
pub fn apply_mutations<S: PostingStorage>(
    dir: &CentroidDirectory,
    storage: &mut S,
    upserts: &[VectorUpsert<'_>],
    deletes: &[VectorDelete],
) -> Result<LireOutcome> {
    dir.config.validate()?;
    for u in upserts {
        if u.vector.len() != dir.config.dim {
            return Err(Error::InvalidArgument("upsert vector dimension mismatch"));
        }
    }

    if upserts.is_empty() && deletes.is_empty() {
        return Ok(LireOutcome {
            directory: dir.clone(),
            updated_lists: Vec::new(),
            deleted_list_ids: Vec::new(),
            moved_records: Vec::new(),
            splits: 0,
            merges: 0,
            reassigned_vectors: 0,
        });
    }

    let original_list_ids: BTreeSet<PostingListId> =
        dir.entries.iter().map(|e| e.list_id).collect();
    let mut state = LireState {
        dir: dir.clone(),
        lists: BTreeMap::new(),
        touched: BTreeSet::new(),
        dirty: BTreeSet::new(),
        moved: BTreeMap::new(),
        splits: 0,
        merges: 0,
        reassigned_vectors: 0,
    };

    // 1. Delete explicit tombstones and stale copies for updated records.
    for del in deletes {
        state.remove_from_list(storage, del.list_id, del.id)?;
    }

    // Deduplicate upserts by record_id (last write wins), while removing any stale old_list_id.
    let mut dedup_upserts: BTreeMap<VectorRecordId, usize> = BTreeMap::new();
    for (idx, u) in upserts.iter().enumerate() {
        if let Some(old_id) = u.old_list_id {
            state.remove_from_list(storage, old_id, u.id)?;
        }
        dedup_upserts.insert(u.id, idx);
    }
    let effective_upserts: Vec<&VectorUpsert<'_>> =
        dedup_upserts.values().map(|&idx| &upserts[idx]).collect();

    // 2. Seed initial list(s) if directory is currently empty.
    if state.dir.entries.is_empty() && !effective_upserts.is_empty() {
        state.seed_initial_lists(&effective_upserts)?;
    }

    // 3. Append upserts directly to nearest centroid's posting list (no full rebuild).
    for u in &effective_upserts {
        let target_id = state
            .dir
            .assign_nearest(u.vector)
            .ok_or(Error::InvalidArgument("no posting lists in directory"))?;
        state.append_to_list(storage, target_id, u.id, u.version, u.pk_hash, u.vector)?;
    }

    // 4. Bounded LIRE split + merge rebalancing loop.
    for _round in 0..MAX_REBALANCE_ROUNDS {
        let mut did_work = false;
        if state.run_splits(storage)? {
            did_work = true;
        }
        if state.run_merges(storage)? {
            did_work = true;
        }
        if !did_work {
            break;
        }
    }
    // Always conclude with a split pass so max_list_size is never left violated.
    let _ = state.run_splits(storage)?;

    state.dir.entries.sort_by_key(|e| e.list_id);
    if !state.dirty.is_empty()
        || state.splits > 0
        || state.merges > 0
        || state.dir.entries.len() != original_list_ids.len()
    {
        state.dir.global_version = state.dir.global_version.saturating_add(1);
    }

    verify_no_duplicate_live_ids(&state.lists)?;

    let live_dir_ids: BTreeSet<PostingListId> =
        state.dir.entries.iter().map(|e| e.list_id).collect();
    let deleted_list_ids: Vec<PostingListId> = original_list_ids
        .difference(&live_dir_ids)
        .copied()
        .collect();
    let updated_lists: Vec<PostingList> = state
        .dirty
        .iter()
        .filter_map(|id| state.lists.get(id).cloned())
        .collect();
    let moved_records: Vec<(VectorRecordId, PostingListId, u64)> = state
        .moved
        .into_iter()
        .map(|(id, (list_id, ver))| (id, list_id, ver))
        .collect();

    Ok(LireOutcome {
        directory: state.dir,
        updated_lists,
        deleted_list_ids,
        moved_records,
        splits: state.splits,
        merges: state.merges,
        reassigned_vectors: state.reassigned_vectors,
    })
}

struct LireState {
    dir: CentroidDirectory,
    lists: BTreeMap<PostingListId, PostingList>,
    touched: BTreeSet<PostingListId>,
    dirty: BTreeSet<PostingListId>,
    moved: BTreeMap<VectorRecordId, (PostingListId, u64)>,
    splits: u64,
    merges: u64,
    reassigned_vectors: u64,
}

impl LireState {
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
        if let std::collections::btree_map::Entry::Vacant(e) = self.lists.entry(list_id) {
            let loaded = storage.load_list(list_id)?;
            e.insert(loaded);
        }
        Ok(self.lists.get_mut(&list_id).expect("inserted above"))
    }

    fn remove_from_list<S: PostingStorage>(
        &mut self,
        storage: &mut S,
        list_id: PostingListId,
        record_id: VectorRecordId,
    ) -> Result<()> {
        if self.dir.entry(list_id).is_none() {
            return Ok(());
        }
        let (removed, new_count, new_ver) = {
            let list = self.load_mut(storage, list_id)?;
            let removed = list.remove_record(record_id).is_some();
            (removed, list.len() as u32, list.version)
        };
        if removed {
            self.sync_dir_entry(list_id, new_count, new_ver);
            self.touched.insert(list_id);
            self.dirty.insert(list_id);
            self.moved.remove(&record_id);
        }
        Ok(())
    }

    fn append_to_list<S: PostingStorage>(
        &mut self,
        storage: &mut S,
        list_id: PostingListId,
        id: VectorRecordId,
        version: u64,
        pk_hash: u64,
        vec: &[f32],
    ) -> Result<()> {
        let (new_count, new_ver) = {
            let list = self.load_mut(storage, list_id)?;
            list.append_vector(id, version, pk_hash, vec)?;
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

    fn seed_initial_lists(&mut self, upserts: &[&VectorUpsert<'_>]) -> Result<()> {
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

    fn run_splits<S: PostingStorage>(&mut self, storage: &mut S) -> Result<bool> {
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
            list1.append_vector(rec_id, new_ver, pk_hash, vec)?;
            self.moved.insert(rec_id, (id1, new_ver));
        }
        for &slot in &bucket2 {
            let rec_id = parent.record_ids[slot];
            let new_ver = parent.record_versions[slot].saturating_add(1);
            let pk_hash = parent.pk_hashes[slot];
            let vec = &raw_flat[slot * dim..(slot + 1) * dim];
            list2.append_vector(rec_id, new_ver, pk_hash, vec)?;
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
                            list1.append_vector(rec_id, new_ver, pk_hash, &raw_vec)?;
                        } else {
                            list2.append_vector(rec_id, new_ver, pk_hash, &raw_vec)?;
                        }
                        self.moved.insert(rec_id, (target, new_ver));
                        self.reassigned_vectors += 1;
                    }
                }
                let (nc, nv) = {
                    let neighbor = self.lists.get(&neighbor_id).expect("loaded");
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

    fn run_merges<S: PostingStorage>(&mut self, storage: &mut S) -> Result<bool> {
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
            let sibling = self.load_mut(storage, sibling_id)?;
            for slot in 0..small.len() {
                let rec_id = small.record_ids[slot];
                let new_ver = small.record_versions[slot].saturating_add(1);
                let pk_hash = small.pk_hashes[slot];
                small.extract_raw_f32(slot, &mut vec_buf)?;
                sibling.append_vector(rec_id, new_ver, pk_hash, &vec_buf)?;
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

fn verify_no_duplicate_live_ids(lists: &BTreeMap<PostingListId, PostingList>) -> Result<()> {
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

#[allow(dead_code)]
fn _cmp_dist_id(a: (f32, PostingListId), b: (f32, PostingListId)) -> Ordering {
    a.0.total_cmp(&b.0).then(a.1.cmp(&b.1))
}
