//! SPFresh LIRE split and `k_neighbors` boundary reassignment pass.

#![forbid(unsafe_code)]

use super::{
    PostingStorage,
    rebalance::{LireState, load_list_mut, mean_centroid},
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
        self.reassign_neighbor_boundaries(storage, &neighbor_dists, &mut list1, &mut list2, check)?;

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
        left: &mut PostingList,
        right: &mut PostingList,
        check: &mut impl FnMut() -> std::result::Result<(), E>,
    ) -> std::result::Result<(), E> {
        let metric = self.dir.config.metric;
        let mut raw = vec![0.0; self.dir.config.dim];
        let mut moved_ids = Vec::<VectorRecordId>::new();

        for &(_, neighbor_id) in neighbor_dists {
            check()?;
            moved_ids.clear();
            let neighbor = load_list_mut(&mut self.lists, storage, neighbor_id)?;

            // Append from the decode used for distance scoring. Keep only IDs for
            // compaction so scratch is bounded by one raw vector and one neighbor.
            for slot in 0..neighbor.len() {
                check()?;
                neighbor.extract_raw_f32(slot, &mut raw)?;
                let current_distance = metric.distance(&raw, &neighbor.centroid);
                let left_distance = metric.distance(&raw, &left.centroid);
                let right_distance = metric.distance(&raw, &right.centroid);
                if left_distance < current_distance || right_distance < current_distance {
                    let child = if left_distance <= right_distance {
                        &mut *left
                    } else {
                        &mut *right
                    };
                    let id = neighbor.record_ids[slot];
                    let version = neighbor.slot_meta.record_versions[slot].saturating_add(1);
                    child.append_vector_with_scratch(
                        id,
                        version,
                        neighbor.slot_meta.pk_hashes[slot],
                        &raw,
                        &mut self.append_scratch,
                    )?;
                    self.moved.insert(id, (child.list_id, version));
                    moved_ids.push(id);
                }
            }
            if moved_ids.is_empty() {
                continue;
            }

            check()?;
            let previous_version = neighbor.version;
            let removed = neighbor.remove_records_batch(&moved_ids);
            if removed != moved_ids.len() {
                return Err(Error::corruption("duplicate record IDs in SPFresh neighbor").into());
            }
            // Reassignment has historically advanced the list version once per move.
            let version = previous_version.saturating_add(removed as u64);
            neighbor.version = version;
            let count = model::binary::checked_u32_len(neighbor.len(), "posting list count")?;
            self.sync_dir_entry(neighbor_id, count, version);
            self.touched.insert(neighbor_id);
            self.dirty.insert(neighbor_id);
            self.reassigned_vectors += removed as u64;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        DistanceMetric, QuantizerKind, RawEncoding,
        fastscan::FASTSCAN_BLOCK_LANES,
        spfresh::{CentroidDirectory, InMemoryPostingStorage, SpfreshConfig},
    };

    const DIM: usize = 16;
    const NEIGHBOR: PostingListId = 0;
    const LEFT: PostingListId = 1;
    const RIGHT: PostingListId = 2;

    fn clustered_vector(slot: usize) -> [f32; DIM] {
        let mut raw = [0.0; DIM];
        raw[0] = match slot % 4 {
            0 => -8.0,
            1 => 8.0,
            _ => 0.0,
        };
        for (axis, value) in raw.iter_mut().enumerate().skip(1) {
            *value = ((slot * 7 + axis * 3) % 19) as f32 / 13.0;
        }
        raw
    }

    fn record_version(slot: usize) -> u64 {
        if slot == 0 {
            u64::MAX
        } else {
            10 + slot as u64
        }
    }

    fn fixture(
        quantizer: QuantizerKind,
        raw_encoding: RawEncoding,
        count: usize,
    ) -> (LireState, PostingList, PostingList) {
        let mut config = SpfreshConfig::new(DIM, DistanceMetric::L2, quantizer);
        config.raw_encoding = raw_encoding;
        let mut neighbor = PostingList::new(&config, NEIGHBOR, 11, vec![0.0; DIM]);
        for slot in 0..count {
            neighbor
                .append_vector(
                    slot as u64,
                    record_version(slot),
                    1_000 + slot as u64,
                    &clustered_vector(slot),
                )
                .unwrap();
        }
        let mut left_centroid = vec![0.0; DIM];
        left_centroid[0] = -8.0;
        let mut right_centroid = vec![0.0; DIM];
        right_centroid[0] = 8.0;

        let left = PostingList::new(&config, LEFT, 20, left_centroid);
        let right = PostingList::new(&config, RIGHT, 30, right_centroid);
        let mut dir = CentroidDirectory::new(config).unwrap();
        dir.entries.push(DirEntry {
            list_id: NEIGHBOR,
            version: neighbor.version,
            count: count.try_into().unwrap(),
            centroid: neighbor.centroid.clone(),
        });
        let mut state = LireState::new(dir);
        state.lists.insert(NEIGHBOR, neighbor);
        (state, left, right)
    }

    fn assert_payloads(actual: &PostingList, expected: &PostingList) {
        assert_eq!(actual.encode().unwrap(), expected.encode().unwrap());
        assert_eq!(actual.rabitq1_codes, expected.rabitq1_codes);
    }

    #[test]
    fn clustered_reassignment_keeps_versions_and_payloads_aligned() {
        let count = 2 * FASTSCAN_BLOCK_LANES + 3;
        for quantizer in [
            QuantizerKind::Float32,
            QuantizerKind::Float16,
            QuantizerKind::Int8Scalar,
            QuantizerKind::RaBitQ4,
        ] {
            for raw_encoding in [RawEncoding::Float32, RawEncoding::Float16] {
                let (mut state, mut left, mut right) = fixture(quantizer, raw_encoding, count);
                let mut expected_left = left.clone();
                let mut expected_right = right.clone();
                let original = state.lists[&NEIGHBOR].clone();
                let mut expected_remaining = Vec::new();
                let mut expected_moved = Vec::new();
                let mut raw = [0.0; DIM];
                for slot in 0..count {
                    let id = slot as u64;
                    let child = match slot % 4 {
                        0 => &mut expected_left,
                        1 => &mut expected_right,
                        _ => {
                            expected_remaining.push(id);
                            continue;
                        }
                    };
                    let version = record_version(slot).saturating_add(1);
                    original.extract_raw_f32(slot, &mut raw).unwrap();
                    child.append_vector(id, version, 1_000 + id, &raw).unwrap();
                    expected_moved.push((id, (child.list_id, version)));
                }

                let mut checkpoints = 0;
                state
                    .reassign_neighbor_boundaries(
                        &mut InMemoryPostingStorage::new(),
                        &[(0.0, NEIGHBOR)],
                        &mut left,
                        &mut right,
                        &mut || {
                            checkpoints += 1;
                            Ok::<(), Error>(())
                        },
                    )
                    .unwrap();

                // One visit per source slot, with a check before loading and before compaction.
                assert_eq!(checkpoints, count + 2);
                assert_eq!(state.reassigned_vectors, expected_moved.len() as u64);
                assert!(state.moved.into_iter().eq(expected_moved.iter().copied()));
                assert_payloads(&left, &expected_left);
                assert_payloads(&right, &expected_right);

                let neighbor = &state.lists[&NEIGHBOR];
                let mut remaining = neighbor.record_ids.clone();
                remaining.sort_unstable();
                assert_eq!(remaining, expected_remaining);
                let expected_version = original.version + expected_moved.len() as u64;
                let entry = state.dir.entry(NEIGHBOR).unwrap();
                assert_eq!(entry.count as usize, expected_remaining.len());
                assert_eq!(entry.version, expected_version);
                assert!(state.touched.contains(&NEIGHBOR));
                assert!(state.dirty.contains(&NEIGHBOR));
                let mut expected_neighbor = PostingList::new(
                    &state.dir.config,
                    NEIGHBOR,
                    expected_version - neighbor.len() as u64,
                    original.centroid,
                );
                for &id in &neighbor.record_ids {
                    let slot = id as usize;
                    expected_neighbor
                        .append_vector(
                            id,
                            record_version(slot),
                            1_000 + id,
                            &clustered_vector(slot),
                        )
                        .unwrap();
                }
                assert_payloads(neighbor, &expected_neighbor);
            }
        }
    }

    #[test]
    fn reassignment_reuses_scratch_across_unchanged_and_emptied_neighbors() {
        let (mut state, mut left, mut right) =
            fixture(QuantizerKind::RaBitQ4, RawEncoding::Float32, 2);
        let second = 3;
        let config = &state.dir.config;
        // A strict tie with the left child leaves this source record where it was.
        let vector = clustered_vector(0);
        let mut unchanged = PostingList::new(config, second, 50, vector.to_vec());
        unchanged.append_vector(100, 10, 1_100, &vector).unwrap();
        state.dir.entries.push(DirEntry {
            list_id: second,
            version: unchanged.version,
            count: 1,
            centroid: unchanged.centroid.clone(),
        });
        state.lists.insert(second, unchanged.clone());

        state
            .reassign_neighbor_boundaries(
                &mut InMemoryPostingStorage::new(),
                &[(0.0, NEIGHBOR), (0.0, second)],
                &mut left,
                &mut right,
                &mut || Ok::<(), Error>(()),
            )
            .unwrap();

        assert_eq!(left.record_ids, [0]);
        assert_eq!(right.record_ids, [1]);
        let emptied = &state.lists[&NEIGHBOR];
        assert!(emptied.is_empty());
        assert!(emptied.packed_fastscan.is_empty());
        assert!(emptied.raw_vecs.is_empty());
        assert_eq!(state.dir.entry(NEIGHBOR).unwrap().count, 0);
        assert_payloads(&state.lists[&second], &unchanged);
        assert_eq!(state.dir.entry(second).unwrap().version, unchanged.version);
        assert!(!state.dirty.contains(&second));
    }

    #[test]
    fn reassignment_rejects_a_duplicate_id_that_would_remove_an_unselected_slot() {
        let (mut state, mut left, mut right) =
            fixture(QuantizerKind::Float32, RawEncoding::Float32, 3);
        // Slots 0 and 1 move. Slot 2 would stay, but shares an ID with slot 0.
        state.lists.get_mut(&NEIGHBOR).unwrap().record_ids[2] = 0;

        let result = state.reassign_neighbor_boundaries(
            &mut InMemoryPostingStorage::new(),
            &[(0.0, NEIGHBOR)],
            &mut left,
            &mut right,
            &mut || Ok::<(), Error>(()),
        );

        assert!(matches!(result, Err(Error::Corruption(_))));
        assert_eq!(state.dir.entry(NEIGHBOR).unwrap().count, 3);
        assert!(!state.dirty.contains(&NEIGHBOR));
    }

    #[test]
    fn late_scan_error_leaves_the_source_uncompacted() {
        let (mut state, mut left, mut right) =
            fixture(QuantizerKind::Float32, RawEncoding::Float32, 3);
        let neighbor = state.lists.get_mut(&NEIGHBOR).unwrap();
        neighbor.raw_vecs.truncate(2 * DIM * size_of::<f32>());
        let source_version = neighbor.version;
        let source_ids = neighbor.record_ids.clone();

        let result = state.reassign_neighbor_boundaries(
            &mut InMemoryPostingStorage::new(),
            &[(0.0, NEIGHBOR)],
            &mut left,
            &mut right,
            &mut || Ok::<(), Error>(()),
        );
        assert!(matches!(result, Err(Error::Corruption(_))));
        // Earlier moves were staged before the bad slot. The caller discards staging on error.
        assert_eq!(left.record_ids, [0]);
        assert_eq!(right.record_ids, [1]);
        assert_eq!(state.lists[&NEIGHBOR].record_ids, source_ids);
        assert_eq!(state.lists[&NEIGHBOR].version, source_version);
        assert_eq!(state.dir.entry(NEIGHBOR).unwrap().count, 3);
        assert!(!state.dirty.contains(&NEIGHBOR));
    }
}
