//! Native `pgvector` index engine (`USING hnsw` & `USING spfresh`) backed directly by
//! `crates/vector` (`CentroidDirectory`, `SpfreshConfig`, `apply_mutations`, `search_spfresh`,
//! SIMD distance kernels) with `SlabPort` cold-tier snapshot persistence.

use crate::catalog::{IndexMeta, IndexMethod, VectorOpClass};
use contracts::{
    rdb::{RdbError, RdbResult},
    slab::{ExtentPtr, SlabPort},
};
use parking_lot::RwLock;
use std::{collections::BTreeMap, sync::Arc};
use vector::{
    DistanceMetric, QuantizerKind,
    spfresh::{
        CentroidDirectory, InMemoryPostingStorage, PostingListId, SearchParams, SearchScratch,
        SpfreshConfig, VectorDelete, VectorUpsert, apply_mutations, search_spfresh,
    },
};

/// Key uniquely identifying a vector index (`(db_id, index_oid)`).
pub type VectorIndexKey = (u32, u32);

/// `(primary_key_bytes, distance)` hit returned from a vector Top-K search.
pub type VectorSearchHit = (Vec<u8>, f32);

struct LiveVectorIndex {
    method: IndexMethod,
    metric: DistanceMetric,
    dim: usize,
    directory: CentroidDirectory,
    storage: InMemoryPostingStorage,
    /// Map stable `VectorRecordId` -> encoded primary row key bytes.
    id_to_pk: BTreeMap<u64, Vec<u8>>,
    /// Map encoded primary row key -> `(rec_id, current_list_id, version)`.
    pk_to_meta: BTreeMap<Vec<u8>, (u64, Option<PostingListId>, u64)>,
    next_id: u64,
    /// Optional cold-tiered serialized snapshot pointer in `SlabFabric`.
    cold_snapshot_ptr: Option<ExtentPtr>,
}

/// Manages active `USING hnsw` and `USING spfresh` `pgvector` indexes in `crates/rdb`.
#[derive(Default)]
pub struct VectorIndexRegistry {
    indexes: RwLock<BTreeMap<VectorIndexKey, LiveVectorIndex>>,
}

fn pk_hash64(pk: &[u8]) -> u64 {
    let h = blake3::hash(pk);
    let b = h.as_bytes();
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

impl VectorIndexRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Create or replace an index entry and optionally seed initial `(pk, vector)` entries.
    pub fn build_index(
        &self,
        meta: &IndexMeta,
        dim: usize,
        initial: &[(Vec<u8>, Vec<f32>)],
        slab: &dyn SlabPort,
    ) -> RdbResult<()> {
        let metric = meta
            .vector_op_class
            .unwrap_or(VectorOpClass::L2)
            .to_distance_metric();
        let effective_dim = dim.max(initial.first().map_or(0, |(_, v)| v.len())).max(1);
        let cfg = SpfreshConfig::new(effective_dim, metric, QuantizerKind::Float32);
        let dir = CentroidDirectory::new(cfg).map_err(RdbError::from_model_error)?;
        let mut live = LiveVectorIndex {
            method: meta.method,
            metric,
            dim: effective_dim,
            directory: dir,
            storage: InMemoryPostingStorage::default(),
            id_to_pk: BTreeMap::new(),
            pk_to_meta: BTreeMap::new(),
            next_id: 1,
            cold_snapshot_ptr: None,
        };
        if !initial.is_empty() {
            let mut upserts = Vec::with_capacity(initial.len());
            for (pk, vec) in initial {
                if vec.len() != live.dim {
                    return Err(RdbError::invalid_text_rep(format!(
                        "vector dimension {} does not match index dimension {}",
                        vec.len(),
                        live.dim
                    )));
                }
                let rec_id = live.next_id;
                live.next_id = live.next_id.saturating_add(1);
                live.id_to_pk.insert(rec_id, pk.clone());
                live.pk_to_meta.insert(pk.clone(), (rec_id, None, 1));
                upserts.push(VectorUpsert {
                    id: rec_id,
                    version: 1,
                    pk_hash: pk_hash64(pk),
                    old_list_id: None,
                    vector: vec.as_slice(),
                });
            }
            let outcome = apply_mutations(&live.directory, &mut live.storage, &upserts, &[])
                .map_err(RdbError::from_model_error)?;
            live.directory = outcome.directory.clone();
            live.storage.apply(&outcome);
            for (rec_id, list_id, ver) in outcome.moved_records {
                if let Some(pk) = live.id_to_pk.get(&rec_id) {
                    live.pk_to_meta
                        .insert(pk.clone(), (rec_id, Some(list_id), ver));
                }
            }
            let dir_bytes = live
                .directory
                .encode()
                .map_err(RdbError::from_model_error)?;
            if let Ok(ptr) = slab.put(&dir_bytes) {
                live.cold_snapshot_ptr = Some(ptr);
            }
        }
        let prev = self
            .indexes
            .write()
            .insert((meta.db_id, meta.index_oid), live);
        if let Some(old) = prev
            && let Some(ptr) = old.cold_snapshot_ptr
        {
            let _ = slab.release(&ptr);
        }
        Ok(())
    }

    /// Incrementally upsert a vector for `pk` into an existing index.
    pub fn upsert(&self, key: VectorIndexKey, pk: Vec<u8>, vec: Vec<f32>) -> RdbResult<()> {
        let mut guard = self.indexes.write();
        let Some(live) = guard.get_mut(&key) else {
            return Ok(());
        };
        if live.id_to_pk.is_empty() && live.dim != vec.len() {
            let cfg = SpfreshConfig::new(vec.len(), live.metric, QuantizerKind::Float32);
            live.directory = CentroidDirectory::new(cfg).map_err(RdbError::from_model_error)?;
            live.dim = vec.len();
        }
        if vec.len() != live.dim {
            return Err(RdbError::invalid_text_rep(format!(
                "vector dimension {} does not match index dimension {}",
                vec.len(),
                live.dim
            )));
        }
        let (rec_id, old_list_id, version) =
            if let Some(&(id, list_id, ver)) = live.pk_to_meta.get(&pk) {
                (id, list_id, ver.saturating_add(1))
            } else {
                let id = live.next_id;
                live.next_id = live.next_id.saturating_add(1);
                live.id_to_pk.insert(id, pk.clone());
                (id, None, 1)
            };
        let outcome = apply_mutations(
            &live.directory,
            &mut live.storage,
            &[VectorUpsert {
                id: rec_id,
                version,
                pk_hash: pk_hash64(&pk),
                old_list_id,
                vector: vec.as_slice(),
            }],
            &[],
        )
        .map_err(RdbError::from_model_error)?;
        live.directory = outcome.directory.clone();
        live.storage.apply(&outcome);
        let mut updated_list = old_list_id;
        for (moved_id, list_id, moved_ver) in outcome.moved_records {
            if moved_id == rec_id {
                updated_list = Some(list_id);
            }
            if let Some(mpk) = live.id_to_pk.get(&moved_id) {
                live.pk_to_meta
                    .insert(mpk.clone(), (moved_id, Some(list_id), moved_ver));
            }
        }
        live.pk_to_meta.insert(pk, (rec_id, updated_list, version));
        Ok(())
    }

    /// Incrementally delete a vector for `pk` from an existing index.
    pub fn delete(&self, key: VectorIndexKey, pk: &[u8]) -> RdbResult<()> {
        let mut guard = self.indexes.write();
        let Some(live) = guard.get_mut(&key) else {
            return Ok(());
        };
        let Some((rec_id, list_id, _)) = live.pk_to_meta.remove(pk) else {
            return Ok(());
        };
        live.id_to_pk.remove(&rec_id);
        if let Some(lid) = list_id
            && let Ok(outcome) = apply_mutations(
                &live.directory,
                &mut live.storage,
                &[],
                &[VectorDelete {
                    id: rec_id,
                    list_id: lid,
                }],
            )
        {
            live.directory = outcome.directory.clone();
            live.storage.apply(&outcome);
        }
        Ok(())
    }

    /// Drop an index and release any `SlabFabric` cold snapshot pointer.
    pub fn drop_index(&self, key: VectorIndexKey, slab: &dyn SlabPort) {
        if let Some(old) = self.indexes.write().remove(&key)
            && let Some(ptr) = old.cold_snapshot_ptr
        {
            let _ = slab.release(&ptr);
        }
    }

    /// Search Top-K candidate primary keys via `crates/vector::spfresh::search_spfresh`.
    pub fn search_top_k(
        &self,
        key: VectorIndexKey,
        query: &[f32],
        metric: DistanceMetric,
        top_k: usize,
    ) -> RdbResult<Option<Vec<VectorSearchHit>>> {
        let guard = self.indexes.read();
        let Some(live) = guard.get(&key) else {
            return Ok(None);
        };
        if live.metric != metric || live.id_to_pk.is_empty() {
            return Ok(None);
        }
        if query.len() != live.dim {
            return Err(RdbError::invalid_text_rep(format!(
                "query vector dimension {} does not match index dimension {}",
                query.len(),
                live.dim
            )));
        }
        let nprobe = live.directory.entries.len().clamp(1, 32);
        let params = SearchParams {
            k: top_k.max(1),
            nprobe,
            oversample: 2,
        };
        let _ = live.method;
        let mut scratch = SearchScratch::default();
        let (hits, _probed) = search_spfresh(
            &live.directory,
            query,
            params,
            None,
            |_| true,
            |list_id| {
                live.storage
                    .get(list_id)
                    .cloned()
                    .map(Arc::new)
                    .ok_or(model::Error::NotFound)
            },
            &mut scratch,
        )
        .map_err(RdbError::from_model_error)?;
        let mut out = Vec::with_capacity(hits.len());
        for hit in hits {
            if let Some(pk) = live.id_to_pk.get(&hit.id) {
                let score = match metric {
                    DistanceMetric::L2 => hit.distance.max(0.0).sqrt(),
                    DistanceMetric::Cosine | DistanceMetric::Dot => hit.distance,
                };
                out.push((pk.clone(), score));
            }
        }
        Ok(Some(out))
    }
}
