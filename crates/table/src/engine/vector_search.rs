//! Hybrid filtered vector search across hot `vec_delta` B+Tree entries and `GJVEC001` segments.

use crate::{
    engine::{
        TableEngine,
        codec::{
            SegmentKeyDir, VecIndexManifest, corrupt, decode_row_from_snapshot,
            decode_vec_delta_into, to_vector_metric,
        },
        projection::{enforce_split_range_snapshot, key_matches_partition},
        store_io::{
            StoreSegmentSource, load_segment_key_dir, scan_snapshot_prefix, with_active_snapshot,
        },
    },
    expr::CompiledFilter,
    keys,
};
use contracts::table::{
    KeyScalar, TableId, TableKey, VectorQueryReq, VectorQueryResp, VectorSearchHit,
};
use model::Result;
use std::{
    cell::RefCell,
    cmp::Ordering,
    collections::{BinaryHeap, HashMap, HashSet},
    sync::Arc,
};
use vector::{DistanceMetric, SearchHit, SearchParams, SearchScratch, Segment};
use volume::Snapshot;

thread_local! {
    static SEARCH_SCRATCH: RefCell<SearchScratch> = RefCell::new(SearchScratch::new());
}

fn with_search_scratch<R>(f: impl FnOnce(&mut SearchScratch) -> Result<R>) -> Result<R> {
    SEARCH_SCRATCH.with(|cell| match cell.try_borrow_mut() {
        Ok(mut scratch) => f(&mut scratch),
        Err(_) => {
            let mut fallback = SearchScratch::new();
            f(&mut fallback)
        }
    })
}

pub(crate) struct PkPostingIndex {
    lists: Vec<u32>,
    vec_ids: Vec<u32>,
}

/// Cached immutable `GJVEC001` segment + decoded key directory + `pk_ord -> (lists, vec_ids)` index.
pub(crate) struct CachedVectorSegment {
    seg_id: u64,
    segment: Segment,
    keydir: SegmentKeyDir,
    pk_index: HashMap<Vec<u8>, PkPostingIndex>,
}

impl CachedVectorSegment {
    fn open(
        engine: &TableEngine,
        snap: &mut Option<Snapshot>,
        table_id: TableId,
        vidx_id: u32,
        seg_id: u64,
        manifest: &VecIndexManifest,
    ) -> Result<Self> {
        let source = StoreSegmentSource::from_store(
            engine.store.clone(),
            table_id,
            vidx_id,
            seg_id,
            manifest.total_bytes,
            manifest.chunk_size,
        )?;
        let segment =
            with_active_snapshot(&engine.store, snap, || Segment::open(Arc::new(source)))?;
        let keydir = load_segment_key_dir(
            snap.as_ref().expect("active snapshot restored"),
            table_id,
            vidx_id,
            seg_id,
            manifest.key_dir_chunks,
        )?;
        let mut pk_index: HashMap<Vec<u8>, PkPostingIndex> = HashMap::new();
        for (id, entry) in keydir.entries.iter().enumerate() {
            let pk_ord = entry.key.pk.encode_order_key()?;
            let slot = pk_index.entry(pk_ord).or_insert_with(|| PkPostingIndex {
                lists: Vec::new(),
                vec_ids: Vec::new(),
            });
            slot.vec_ids.push(id as u32);
            slot.lists.push(entry.list_idx);
        }
        for slot in pk_index.values_mut() {
            slot.lists.sort_unstable();
            slot.lists.dedup();
        }
        Ok(Self {
            seg_id,
            segment,
            keydir,
            pk_index,
        })
    }
}

#[derive(Clone)]
struct DeltaCandidate {
    score: f32,
    key: TableKey,
}

impl PartialEq for DeltaCandidate {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for DeltaCandidate {}

impl Ord for DeltaCandidate {
    fn cmp(&self, other: &Self) -> Ordering {
        self.score
            .total_cmp(&other.score)
            .then_with(|| cmp_table_key(&self.key, &other.key))
    }
}

impl PartialOrd for DeltaCandidate {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn cmp_table_key(a: &TableKey, b: &TableKey) -> Ordering {
    let pk_ord = a.pk.cmp_canonical(&b.pk).unwrap_or(Ordering::Equal);
    if pk_ord != Ordering::Equal {
        return pk_ord;
    }
    match (&a.sk, &b.sk) {
        (Some(sa), Some(sb)) => sa.cmp_canonical(sb).unwrap_or(Ordering::Equal),
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Less,
        (Some(_), None) => Ordering::Greater,
    }
}

impl TableEngine {
    pub(crate) fn vector_query_impl(&self, req: &VectorQueryReq) -> Result<VectorQueryResp> {
        req.validate()?;
        let schema = self.get_table_schema(req.table_id)?;
        let vidx = schema
            .vector_indexes
            .iter()
            .find(|v| v.name == req.index_name)
            .ok_or(model::Error::InvalidArgument(
                "vector index not found in table",
            ))?;
        if req.vector.len() != vidx.dimension as usize {
            return Err(model::Error::InvalidArgument(
                "query vector dimension mismatches vector index",
            ));
        }

        let target_pk = match &req.partition_key {
            Some(pk_attr) => Some(pk_attr.as_key_scalar(schema.key_schema.partition_key.kind)?),
            None => None,
        };
        if req.consistent_read {
            let pk_bytes = target_pk
                .as_ref()
                .map(KeyScalar::encode_order_key)
                .transpose()?;
            self.bridge.read_fence(req.table_id, pk_bytes.as_deref())?;
        }

        let filter = req
            .filter
            .as_ref()
            .map(CompiledFilter::compile)
            .transpose()?;
        let mut snap = Some(self.store.snapshot()?);
        if let Some(pk) = target_pk.as_ref() {
            enforce_split_range_snapshot(snap.as_ref().unwrap(), req.table_id, pk)?;
        }
        let vidx_id = keys::deterministic_index_id(&vidx.name);
        let metric = to_vector_metric(vidx.metric);

        let mut delta_shadowed: HashSet<TableKey> = HashSet::new();
        let mut candidates: Vec<(f32, TableKey)> = Vec::new();

        scan_hot_vec_delta(
            snap.as_ref().unwrap(),
            req.table_id,
            vidx_id,
            vidx.dimension as usize,
            metric,
            req,
            target_pk.as_ref(),
            &mut delta_shadowed,
            &mut candidates,
        )?;

        let probed_lists = self.scan_sealed_segment(
            &mut snap,
            vidx_id,
            req,
            target_pk.as_ref(),
            &delta_shadowed,
            &mut candidates,
        )?;
        let snap = snap.expect("active snapshot restored");

        candidates.sort_by(|a, b| a.0.total_cmp(&b.0).then_with(|| cmp_table_key(&a.1, &b.1)));

        let mut hits = Vec::with_capacity(req.top_k);
        for (score, key) in candidates {
            if let Some(pk_filter) = &req.partition_key
                && !key_matches_partition(&key.pk, pk_filter, schema.key_schema.partition_key.kind)?
            {
                continue;
            }
            if !req.include_item && filter.is_none() {
                hits.push(VectorSearchHit {
                    key,
                    item: None,
                    score,
                });
                if hits.len() >= req.top_k {
                    break;
                }
                continue;
            }
            let r_key = keys::row_key(req.table_id, &key)?;
            let Some(raw_row) = snap.get(&r_key)? else {
                continue;
            };
            let mut item = decode_row_from_snapshot(&snap, &raw_row)?;
            if let Some(f) = &filter
                && !f.eval(&item)?
            {
                continue;
            }
            let out_item = if req.include_item {
                if !req.include_vector {
                    item.remove(&vidx.vector_attr);
                }
                Some(item)
            } else {
                None
            };
            hits.push(VectorSearchHit {
                key,
                item: out_item,
                score,
            });
            if hits.len() >= req.top_k {
                break;
            }
        }

        self.record_vector_query(req.table_id);
        Ok(VectorQueryResp { hits, probed_lists })
    }

    fn get_or_open_vector_segment(
        &self,
        snap: &mut Option<Snapshot>,
        table_id: TableId,
        vidx_id: u32,
        seg_id: u64,
        manifest: &VecIndexManifest,
    ) -> Result<Arc<CachedVectorSegment>> {
        if let Some(cached) = self.vector_segments.read().get(&(table_id, vidx_id))
            && cached.seg_id == seg_id
        {
            return Ok(Arc::clone(cached));
        }

        let opened = Arc::new(CachedVectorSegment::open(
            self, snap, table_id, vidx_id, seg_id, manifest,
        )?);
        let mut cache = self.vector_segments.write();
        if let Some(existing) = cache.get(&(table_id, vidx_id))
            && existing.seg_id == seg_id
        {
            return Ok(Arc::clone(existing));
        }
        cache.insert((table_id, vidx_id), Arc::clone(&opened));
        Ok(opened)
    }

    fn scan_sealed_segment(
        &self,
        snap: &mut Option<Snapshot>,
        vidx_id: u32,
        req: &VectorQueryReq,
        target_pk: Option<&KeyScalar>,
        shadowed: &HashSet<TableKey>,
        candidates: &mut Vec<(f32, TableKey)>,
    ) -> Result<usize> {
        let manifest_key = VecIndexManifest::meta_key(req.table_id, vidx_id)?;
        let Some(raw_manifest) = snap.as_ref().unwrap().get(&manifest_key)? else {
            return Ok(0);
        };
        let manifest = VecIndexManifest::decode(&raw_manifest)?;
        let Some(seg_id) = manifest.active_seg_id else {
            return Ok(0);
        };
        if manifest.vector_count == 0 {
            return Ok(0);
        }

        let cached =
            self.get_or_open_vector_segment(snap, req.table_id, vidx_id, seg_id, &manifest)?;
        let total_vecs = cached.segment.header().vector_count as usize;
        let nlist = cached.segment.header().nlist as usize;
        let default_nprobe = nlist.clamp(1, 8);
        let nprobe = req.nprobe.unwrap_or(default_nprobe).min(nlist).max(1);
        let oversample = req.oversample.unwrap_or(4).max(1);
        let filter_multiplier = if req.filter.is_some() { 16 } else { 1 };

        if let Some(pk) = target_pk {
            let pk_ord = pk.encode_order_key()?;
            let Some(pk_entry) = cached.pk_index.get(&pk_ord) else {
                return Ok(0);
            };
            if shadowed.is_empty() {
                let search_k = req
                    .top_k
                    .saturating_mul(filter_multiplier)
                    .min(pk_entry.vec_ids.len());
                let hits = with_active_snapshot(&self.store, snap, || {
                    with_search_scratch(|scratch| {
                        cached.segment.search_filtered_with_scratch(
                            &req.vector,
                            SearchParams {
                                k: search_k,
                                nprobe,
                                oversample,
                            },
                            Some(&pk_entry.lists),
                            |id| {
                                u32::try_from(id)
                                    .is_ok_and(|u| pk_entry.vec_ids.binary_search(&u).is_ok())
                            },
                            scratch,
                            |_| Ok(()),
                        )
                    })
                })?;
                collect_hits(&cached.keydir, &hits, shadowed, candidates)?;
                return Ok(pk_entry.lists.len().min(nprobe));
            }

            let mut active_ids = Vec::with_capacity(pk_entry.vec_ids.len());
            let mut active_lists = Vec::with_capacity(pk_entry.lists.len());
            for &vid in &pk_entry.vec_ids {
                let entry = &cached.keydir.entries[vid as usize];
                if !shadowed.contains(&entry.key) {
                    active_ids.push(vid);
                    active_lists.push(entry.list_idx);
                }
            }
            if active_ids.is_empty() {
                return Ok(0);
            }
            active_lists.sort_unstable();
            active_lists.dedup();
            let search_k = req
                .top_k
                .saturating_mul(filter_multiplier)
                .min(active_ids.len());
            let hits = with_active_snapshot(&self.store, snap, || {
                with_search_scratch(|scratch| {
                    cached.segment.search_filtered_with_scratch(
                        &req.vector,
                        SearchParams {
                            k: search_k,
                            nprobe,
                            oversample,
                        },
                        Some(&active_lists),
                        |id| u32::try_from(id).is_ok_and(|u| active_ids.binary_search(&u).is_ok()),
                        scratch,
                        |_| Ok(()),
                    )
                })
            })?;
            collect_hits(&cached.keydir, &hits, shadowed, candidates)?;
            return Ok(active_lists.len().min(nprobe));
        }

        let search_k = req
            .top_k
            .saturating_mul(filter_multiplier)
            .saturating_add(shadowed.len())
            .min(total_vecs)
            .max(req.top_k.min(total_vecs));
        let hits = with_active_snapshot(&self.store, snap, || {
            with_search_scratch(|scratch| {
                cached.segment.search_with_scratch(
                    &req.vector,
                    SearchParams {
                        k: search_k,
                        nprobe,
                        oversample,
                    },
                    scratch,
                    |_| Ok(()),
                )
            })
        })?;
        collect_hits(&cached.keydir, &hits, shadowed, candidates)?;
        Ok(nprobe)
    }
}

fn collect_hits(
    keydir: &SegmentKeyDir,
    hits: &[SearchHit],
    shadowed: &HashSet<TableKey>,
    out: &mut Vec<(f32, TableKey)>,
) -> Result<()> {
    for hit in hits {
        let entry = keydir
            .entries
            .get(hit.id as usize)
            .ok_or_else(|| corrupt("SegmentKeyDir missing vector id"))?;
        if !shadowed.contains(&entry.key) {
            out.push((hit.distance, entry.key.clone()));
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn scan_hot_vec_delta(
    snap: &Snapshot,
    table_id: TableId,
    vidx_id: u32,
    dim: usize,
    metric: DistanceMetric,
    req: &VectorQueryReq,
    target_pk: Option<&KeyScalar>,
    shadowed: &mut HashSet<TableKey>,
    candidates: &mut Vec<(f32, TableKey)>,
) -> Result<()> {
    let prefix = match target_pk {
        Some(pk) => keys::vec_delta_pk_prefix(table_id, vidx_id, pk)?,
        None => keys::vec_delta_index_prefix(table_id, vidx_id)?,
    };
    let cap = req
        .top_k
        .saturating_mul(if req.filter.is_some() { 16 } else { 1 })
        .max(1);
    let mut heap: BinaryHeap<DeltaCandidate> = BinaryHeap::with_capacity(cap.min(256));
    let mut vec_buf = Vec::with_capacity(dim);

    scan_snapshot_prefix(snap, &prefix, None, true, |k, v| {
        let key = keys::decode_vec_delta_key(table_id, vidx_id, k)?;
        shadowed.insert(key.clone());
        if decode_vec_delta_into(v, dim, &mut vec_buf)? {
            let score = metric.distance(&req.vector, &vec_buf);
            let cand = DeltaCandidate { score, key };
            if heap.len() < cap {
                heap.push(cand);
            } else if let Some(worst) = heap.peek()
                && cand < *worst
            {
                heap.pop();
                heap.push(cand);
            }
        }
        Ok(true)
    })?;

    candidates.extend(heap.into_iter().map(|c| (c.score, c.key)));
    Ok(())
}
