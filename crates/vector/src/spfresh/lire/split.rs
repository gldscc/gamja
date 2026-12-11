//! SPFresh LIRE split and `k_neighbors` boundary reassignment pass.

#![forbid(unsafe_code)]

use super::{
    PostingStorage,
    rebalance::{LireState, mean_centroid},
};
use crate::{
    DistanceMetricExt, Error, KmeansConfig,
    kmeans::train_kmeans_checked,
    spfresh::{DirEntry, PostingListId, VectorRecordId, list::PostingList},
};

struct TwoMeansPartition {
    c1: Vec<f32>,
    c2: Vec<f32>,
    bucket1: Vec<usize>,
    bucket2: Vec<usize>,
}

impl LireState {
    pub(super) fn run_splits<S: PostingStorage, E: From<Error>>(
        &mut self,
        storage: &mut S,
        check: &mut impl FnMut() -> std::result::Result<(), E>,
    ) -> std::result::Result<bool, E> {
        let mut any_split = false;
        let max_size = self.dir.config.max_list_size;
        let mut guard = 0usize;

        loop {
            let candidate = self.find_touched_list(|len| len > max_size, check)?;
            let Some(parent_id) = candidate else {
                break;
            };
            guard += 1;
            if guard > 4096 {
                break;
            }
            self.split_single_list(storage, parent_id, check)?;
            any_split = true;
        }
        Ok(any_split)
    }

    fn split_single_list<S: PostingStorage, E: From<Error>>(
        &mut self,
        storage: &mut S,
        parent_id: PostingListId,
        check: &mut impl FnMut() -> std::result::Result<(), E>,
    ) -> std::result::Result<(), E> {
        let parent = self.lists.remove(&parent_id).ok_or(Error::NotFound)?;
        self.touched.remove(&parent_id);
        self.dirty.remove(&parent_id);
        self.dir.entries.retain(|e| e.list_id != parent_id);

        let dim = self.dir.config.dim;
        let raw_flat = extract_raw_flat(&parent, dim, check)?;
        let TwoMeansPartition {
            c1,
            c2,
            bucket1,
            bucket2,
        } = self.partition_parent_two_means(parent_id, &raw_flat, check)?;

        let id1 = self.allocate_list_id()?;
        let id2 = self.allocate_list_id()?;
        let child_base_ver = parent.version.saturating_add(1);
        let mut list1 = PostingList::new(&self.dir.config, id1, child_base_ver, c1.clone());
        let mut list2 = PostingList::new(&self.dir.config, id2, child_base_ver, c2.clone());

        self.populate_child_list(&parent, &raw_flat, &bucket1, &mut list1, check)?;
        self.populate_child_list(&parent, &raw_flat, &bucket2, &mut list2, check)?;

        // Find up to k_neighbors nearest neighbor lists before adding c1/c2.
        let neighbor_dists = self.find_k_nearest_neighbors(&c1, &c2, check)?;
        self.reassign_neighbor_boundaries(
            storage,
            &neighbor_dists,
            (&c1, id1, &mut list1),
            (&c2, id2, &mut list2),
            check,
        )?;

        let list1_count = model::binary::checked_u32_len(list1.len(), "posting list count")?;
        let list2_count = model::binary::checked_u32_len(list2.len(), "posting list count")?;
        self.dir.entries.push(DirEntry {
            list_id: id1,
            version: list1.version,
            count: list1_count,
            centroid: c1,
        });
        self.dir.entries.push(DirEntry {
            list_id: id2,
            version: list2.version,
            count: list2_count,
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

    fn partition_parent_two_means<E: From<Error>>(
        &self,
        parent_id: PostingListId,
        raw_flat: &[f32],
        check: &mut impl FnMut() -> std::result::Result<(), E>,
    ) -> std::result::Result<TwoMeansPartition, E> {
        let dim = self.dir.config.dim;
        let metric = self.dir.config.metric;
        let m = raw_flat.len() / dim;

        let km_cfg = KmeansConfig {
            nlist: 2,
            max_iters: 20,
            seed: self.dir.config.rotation_seed ^ (parent_id as u64).wrapping_mul(0x9E37_79B9),
            max_train_samples: 65_536,
            tolerance: 1e-5,
            metric,
        };
        let model = train_kmeans_checked(raw_flat, dim, &km_cfg, check)?;
        let mut c1 = model.centroid(0).to_vec();
        let mut c2 = model.centroid(1).to_vec();

        let mut bucket1 = Vec::new();
        let mut bucket2 = Vec::new();
        for slot in 0..m {
            check()?;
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
            for slot in 0..mid {
                check()?;
                bucket1.push(slot);
            }
            for slot in mid..m {
                check()?;
                bucket2.push(slot);
            }
            c1 = mean_centroid(raw_flat, dim, &bucket1, metric, check)?;
            c2 = mean_centroid(raw_flat, dim, &bucket2, metric, check)?;
        }
        Ok(TwoMeansPartition {
            c1,
            c2,
            bucket1,
            bucket2,
        })
    }

    fn populate_child_list<E: From<Error>>(
        &mut self,
        parent: &PostingList,
        raw_flat: &[f32],
        slots: &[usize],
        child: &mut PostingList,
        check: &mut impl FnMut() -> std::result::Result<(), E>,
    ) -> std::result::Result<(), E> {
        let dim = self.dir.config.dim;
        for &slot in slots {
            check()?;
            let rec_id = parent.record_ids[slot];
            let new_ver = parent.slot_meta.record_versions[slot].saturating_add(1);
            let pk_hash = parent.slot_meta.pk_hashes[slot];
            let vec = &raw_flat[slot * dim..(slot + 1) * dim];
            child.append_vector_with_scratch(
                rec_id,
                new_ver,
                pk_hash,
                vec,
                &mut self.append_scratch,
            )?;
            self.moved.insert(rec_id, (child.list_id, new_ver));
        }
        Ok(())
    }

    fn find_k_nearest_neighbors<E>(
        &self,
        c1: &[f32],
        c2: &[f32],
        check: &mut impl FnMut() -> std::result::Result<(), E>,
    ) -> std::result::Result<Vec<(f32, PostingListId)>, E> {
        let k_neighbors = self.dir.config.k_neighbors;
        let metric = self.dir.config.metric;
        let mut neighbor_dists = Vec::with_capacity(self.dir.entries.len());
        for entry in &self.dir.entries {
            check()?;
            let distance = metric
                .distance(&entry.centroid, c1)
                .min(metric.distance(&entry.centroid, c2));
            neighbor_dists.push((distance, entry.list_id));
        }
        if neighbor_dists.len() > k_neighbors && k_neighbors > 0 {
            neighbor_dists.select_nth_unstable_by(k_neighbors - 1, |a, b| {
                a.0.total_cmp(&b.0).then(a.1.cmp(&b.1))
            });
            neighbor_dists.truncate(k_neighbors);
        } else if k_neighbors == 0 {
            neighbor_dists.clear();
        }
        neighbor_dists.sort_by(|a, b| a.0.total_cmp(&b.0).then(a.1.cmp(&b.1)));
        Ok(neighbor_dists)
    }

    fn reassign_neighbor_boundaries<S: PostingStorage, E: From<Error>>(
        &mut self,
        storage: &mut S,
        neighbor_dists: &[(f32, PostingListId)],
        child1: (&[f32], PostingListId, &mut PostingList),
        child2: (&[f32], PostingListId, &mut PostingList),
        check: &mut impl FnMut() -> std::result::Result<(), E>,
    ) -> std::result::Result<(), E> {
        let (c1, id1, list1) = child1;
        let (c2, id2, list2) = child2;
        let metric = self.dir.config.metric;
        let mut tmp_vec = vec![0.0f32; self.dir.config.dim];

        for &(_, neighbor_id) in neighbor_dists {
            check()?;
            let mut moves: Vec<(VectorRecordId, PostingListId)> = Vec::new();
            {
                let neighbor = self.load_mut(storage, neighbor_id)?;
                for slot in 0..neighbor.len() {
                    check()?;
                    neighbor.extract_raw_f32(slot, &mut tmp_vec)?;
                    let d_curr = metric.distance(&tmp_vec, &neighbor.centroid);
                    let d1 = metric.distance(&tmp_vec, c1);
                    let d2 = metric.distance(&tmp_vec, c2);
                    if d1 < d_curr || d2 < d_curr {
                        let target = if d1 <= d2 { id1 } else { id2 };
                        moves.push((neighbor.record_ids[slot], target));
                    }
                }
            }
            if moves.is_empty() {
                continue;
            }
            for (rec_id, target) in moves {
                check()?;
                let removed = {
                    let neighbor = self.load_mut(storage, neighbor_id)?;
                    neighbor.remove_record(rec_id)
                };
                if let Some((old_ver, pk_hash, raw_vec)) = removed {
                    let new_ver = old_ver.saturating_add(1);
                    let dst = if target == id1 {
                        &mut *list1
                    } else {
                        &mut *list2
                    };
                    dst.append_vector_with_scratch(
                        rec_id,
                        new_ver,
                        pk_hash,
                        &raw_vec,
                        &mut self.append_scratch,
                    )?;
                    self.moved.insert(rec_id, (target, new_ver));
                    self.reassigned_vectors += 1;
                }
            }
            let (nc, nv) = {
                let neighbor = self.lists.get(&neighbor_id).ok_or(Error::NotFound)?;
                (
                    model::binary::checked_u32_len(neighbor.len(), "posting list count")?,
                    neighbor.version,
                )
            };
            self.sync_dir_entry(neighbor_id, nc, nv);
            self.touched.insert(neighbor_id);
            self.dirty.insert(neighbor_id);
        }
        Ok(())
    }
}

fn extract_raw_flat<E: From<Error>>(
    parent: &PostingList,
    dim: usize,
    check: &mut impl FnMut() -> std::result::Result<(), E>,
) -> std::result::Result<Vec<f32>, E> {
    let m = parent.len();
    let mut raw_flat = vec![0.0f32; m * dim];
    for slot in 0..m {
        check()?;
        parent.extract_raw_f32(slot, &mut raw_flat[slot * dim..(slot + 1) * dim])?;
    }
    Ok(raw_flat)
}
