//! Hybrid filtered vector search across hot `vec_delta` B+Tree entries and `GJVEC001` segments.

use crate::{
    engine::{
        TableEngine,
        codec::{
            SegmentKeyDir, VecIndexManifest, corrupt, decode_row_from_snapshot, decode_vec_delta,
            to_vector_metric,
        },
        projection::{enforce_split_range_snapshot, key_matches_partition},
        store_io::{StoreSegmentSource, load_segment_key_dir, scan_snapshot_prefix},
    },
    expr::CompiledFilter,
    keys,
};
use contracts::table::{
    KeyScalar, TableId, TableKey, TableSchema, VectorIndexSpec, VectorQueryReq, VectorQueryResp,
    VectorSearchHit,
};
use model::{Error, Result};
use std::{
    collections::{BTreeMap, HashSet},
    sync::Arc,
};
use vector::{
    DistanceMetric, PreparedQuery, QuantizerKind, RawEncoding, SearchParams, SearchScratch,
    Segment, f16::decode_f16_le,
};
use volume::Snapshot;

const COALESCE_MAX_GAP_BYTES: usize = 4096;

impl TableEngine {
    pub(crate) fn vector_query_impl(&self, req: &VectorQueryReq) -> Result<VectorQueryResp> {
        req.validate()?;
        let schema = self.get_table_schema(req.table_id)?;
        let vidx = schema
            .vector_indexes
            .iter()
            .find(|v| v.name == req.index_name)
            .ok_or(Error::InvalidArgument("vector index not found in table"))?;
        if req.vector.len() != vidx.dimension as usize {
            return Err(Error::InvalidArgument(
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
        let snap = self.store.snapshot()?;
        if let Some(pk) = target_pk.as_ref() {
            enforce_split_range_snapshot(&snap, req.table_id, pk)?;
        }
        let vidx_id = keys::deterministic_index_id(&vidx.name);
        let metric = to_vector_metric(vidx.metric);

        let mut delta_shadowed: HashSet<TableKey> = HashSet::new();
        let mut candidates: Vec<(f32, TableKey)> = Vec::new();

        scan_hot_vec_delta(
            &snap,
            req.table_id,
            vidx_id,
            vidx.dimension as usize,
            metric,
            &req.vector,
            target_pk.as_ref(),
            &mut delta_shadowed,
            &mut candidates,
        )?;

        let probed_lists = scan_sealed_segment(
            &snap,
            &schema,
            vidx,
            vidx_id,
            req,
            target_pk.as_ref(),
            &delta_shadowed,
            &mut candidates,
        )?;

        candidates.sort_by(|a, b| {
            a.0.total_cmp(&b.0).then_with(|| {
                a.1.pk
                    .cmp_canonical(&b.1.pk)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
        });

        let mut hits = Vec::with_capacity(req.top_k);
        for (score, key) in candidates {
            let r_key = keys::row_key(req.table_id, &key)?;
            let Some(raw_row) = snap.get(&r_key)? else {
                continue;
            };
            let mut item = decode_row_from_snapshot(&snap, &raw_row)?;
            if let Some(pk_filter) = &req.partition_key
                && !key_matches_partition(&key.pk, pk_filter, schema.key_schema.partition_key.kind)?
            {
                continue;
            }
            if let Some(f) = &filter
                && !f.eval(&item)?
            {
                continue;
            }
            if !req.include_vector {
                item.remove(&vidx.vector_attr);
            }
            hits.push(VectorSearchHit {
                key,
                item: Some(item),
                score,
            });
            if hits.len() >= req.top_k {
                break;
            }
        }

        self.record_vector_query(req.table_id);
        Ok(VectorQueryResp { hits, probed_lists })
    }
}

#[allow(clippy::too_many_arguments)]
fn scan_hot_vec_delta(
    snap: &Snapshot,
    table_id: TableId,
    vidx_id: u32,
    dim: usize,
    metric: DistanceMetric,
    query: &[f32],
    target_pk: Option<&KeyScalar>,
    shadowed: &mut HashSet<TableKey>,
    candidates: &mut Vec<(f32, TableKey)>,
) -> Result<()> {
    let prefix = match target_pk {
        Some(pk) => keys::vec_delta_pk_prefix(table_id, vidx_id, pk)?,
        None => keys::vec_delta_index_prefix(table_id, vidx_id)?,
    };
    scan_snapshot_prefix(snap, &prefix, None, true, |k, v| {
        let key = keys::decode_vec_delta_key(table_id, vidx_id, k)?;
        shadowed.insert(key.clone());
        if let Some(vec) = decode_vec_delta(v, dim)? {
            let dist = metric.distance(query, &vec);
            candidates.push((dist, key));
        }
        Ok(true)
    })
}

#[allow(clippy::too_many_arguments)]
fn scan_sealed_segment(
    snap: &Snapshot,
    _schema: &TableSchema,
    vidx: &VectorIndexSpec,
    vidx_id: u32,
    req: &VectorQueryReq,
    target_pk: Option<&KeyScalar>,
    shadowed: &HashSet<TableKey>,
    candidates: &mut Vec<(f32, TableKey)>,
) -> Result<usize> {
    let manifest_key = VecIndexManifest::meta_key(req.table_id, vidx_id)?;
    let Some(raw_manifest) = snap.get(&manifest_key)? else {
        return Ok(0);
    };
    let manifest = VecIndexManifest::decode(&raw_manifest)?;
    let Some(seg_id) = manifest.active_seg_id else {
        return Ok(0);
    };
    if manifest.vector_count == 0 {
        return Ok(0);
    }

    let source = StoreSegmentSource::new(
        snap.try_clone()?,
        req.table_id,
        vidx_id,
        seg_id,
        manifest.total_bytes,
        manifest.chunk_size,
    )?;
    let seg = Segment::open(Arc::new(source))?;
    let keydir =
        load_segment_key_dir(snap, req.table_id, vidx_id, seg_id, manifest.key_dir_chunks)?;

    let total_vecs = seg.header().vector_count as usize;
    let nlist = seg.header().nlist as usize;
    let default_nprobe = nlist.clamp(1, 8);
    let nprobe = req.nprobe.unwrap_or(default_nprobe).min(nlist).max(1);
    let oversample = req.oversample.unwrap_or(4).max(1);

    if let Some(pk) = target_pk {
        return search_pk_pruned_segment(
            &seg,
            &keydir,
            &req.vector,
            pk,
            req.top_k,
            nprobe,
            oversample,
            shadowed,
            candidates,
        );
    }

    let filter_multiplier = if req.filter.is_some() { 16 } else { 1 };
    let search_k = req
        .top_k
        .saturating_mul(filter_multiplier)
        .saturating_add(shadowed.len())
        .min(total_vecs)
        .max(req.top_k.min(total_vecs));

    let mut scratch = SearchScratch::new();
    let hits = seg.search_with_scratch(
        &req.vector,
        SearchParams {
            k: search_k,
            nprobe,
            oversample,
        },
        &mut scratch,
        |_| Ok(()),
    )?;

    for hit in hits {
        let entry = keydir
            .entries
            .get(hit.id as usize)
            .ok_or_else(|| corrupt("SegmentKeyDir missing vector id"))?;
        if !shadowed.contains(&entry.key) {
            candidates.push((hit.distance, entry.key.clone()));
        }
    }
    let _ = vidx;
    Ok(nprobe)
}

#[allow(clippy::too_many_arguments)]
fn search_pk_pruned_segment(
    seg: &Segment,
    keydir: &SegmentKeyDir,
    query: &[f32],
    target_pk: &KeyScalar,
    top_k: usize,
    nprobe: usize,
    oversample: usize,
    shadowed: &HashSet<TableKey>,
    candidates: &mut Vec<(f32, TableKey)>,
) -> Result<usize> {
    let mut by_list: BTreeMap<usize, HashSet<u64>> = BTreeMap::new();
    for (id, entry) in keydir.entries.iter().enumerate() {
        if &entry.key.pk == target_pk && !shadowed.contains(&entry.key) {
            by_list
                .entry(entry.list_idx as usize)
                .or_default()
                .insert(id as u64);
        }
    }
    if by_list.is_empty() {
        return Ok(0);
    }

    let metric = seg.header().metric;
    let mut lists: Vec<(f32, usize)> = by_list
        .keys()
        .map(|&list_idx| (metric.distance(query, seg.centroid(list_idx)), list_idx))
        .collect();
    lists.sort_by(|a, b| a.0.total_cmp(&b.0).then(a.1.cmp(&b.1)));
    let probe_lists = lists.len().min(nprobe);

    let code_stride = seg.header().code_bytes_per_vec as usize;
    let meta_stride = 8 + seg.header().meta_bytes_per_vec as usize;
    let mut posting_codes = Vec::new();
    let mut posting_meta = Vec::new();
    let mut decode_scratch = Vec::new();
    let mut prepared = PreparedQuery::default();
    let is_binary = seg.header().quantizer_kind == QuantizerKind::BinaryRaBitQ;
    if !is_binary {
        seg.quantizer().prepare_query_into(query, &mut prepared)?;
    }

    let mut approx: Vec<(f32, u64, u64)> = Vec::new();
    for &(_, list_idx) in &lists[..probe_lists] {
        let entry = seg.posting_dir()[list_idx];
        if entry.count == 0 {
            continue;
        }
        let count = entry.count as usize;
        posting_codes.resize(count * code_stride, 0);
        posting_meta.resize(count * meta_stride, 0);
        seg.read_posting(list_idx, &mut posting_codes, &mut posting_meta)?;

        let want_ids = &by_list[&list_idx];
        if is_binary {
            seg.quantizer().prepare_query_into(query, &mut prepared)?;
        }
        for i in 0..count {
            let m_slice = &posting_meta[i * meta_stride..(i + 1) * meta_stride];
            let id = u64::from_le_bytes(m_slice[0..8].try_into().unwrap());
            if !want_ids.contains(&id) {
                continue;
            }
            let c_slice = &posting_codes[i * code_stride..(i + 1) * code_stride];
            let est = seg.quantizer().score_prepared(
                &prepared,
                metric,
                c_slice,
                &m_slice[8..],
                &mut decode_scratch,
            );
            approx.push((est, entry.start_ordinal + i as u64, id));
        }
    }

    let cap = top_k.saturating_mul(oversample).max(top_k);
    if approx.len() > cap {
        approx.sort_by(|a, b| a.0.total_cmp(&b.0).then(a.2.cmp(&b.2)));
        approx.truncate(cap);
    }
    approx.sort_unstable_by_key(|c| c.1);

    rerank_pk_candidates(seg, keydir, query, &approx, candidates)?;
    Ok(probe_lists)
}

fn rerank_pk_candidates(
    seg: &Segment,
    keydir: &SegmentKeyDir,
    query: &[f32],
    ordered: &[(f32, u64, u64)],
    out: &mut Vec<(f32, TableKey)>,
) -> Result<()> {
    let raw_stride = seg.header().raw_bytes_per_vec as usize;
    let dim = seg.header().dim as usize;
    let max_gap = (COALESCE_MAX_GAP_BYTES / raw_stride.max(1)) as u64;
    let mut raw_buf = Vec::new();
    let mut vec_buf = vec![0.0f32; dim];

    let mut i = 0usize;
    while i < ordered.len() {
        let start_ord = ordered[i].1;
        let mut end_idx = i + 1;
        while end_idx < ordered.len() {
            if ordered[end_idx].1 - ordered[end_idx - 1].1 <= max_gap + 1 {
                end_idx += 1;
            } else {
                break;
            }
        }
        let last_ord = ordered[end_idx - 1].1;
        let fetch_count = (last_ord - start_ord + 1) as usize;
        raw_buf.resize(fetch_count * raw_stride, 0);
        seg.read_raw_range(start_ord, fetch_count, &mut raw_buf)?;

        for &(_, ord, id) in &ordered[i..end_idx] {
            let rel = (ord - start_ord) as usize;
            let raw_slice = &raw_buf[rel * raw_stride..(rel + 1) * raw_stride];
            decode_raw_vec(seg.header().raw_encoding, raw_slice, &mut vec_buf);
            let exact_dist = seg.header().metric.distance(query, &vec_buf);
            let key = keydir
                .entries
                .get(id as usize)
                .ok_or_else(|| corrupt("SegmentKeyDir missing id during rerank"))?
                .key
                .clone();
            out.push((exact_dist, key));
        }
        i = end_idx;
    }
    Ok(())
}

fn decode_raw_vec(encoding: RawEncoding, raw: &[u8], out: &mut [f32]) {
    match encoding {
        RawEncoding::Float32 => {
            let (chunks, _) = raw.as_chunks::<4>();
            for (src, dst) in chunks.iter().zip(out.iter_mut()) {
                *dst = f32::from_le_bytes(*src);
            }
        }
        RawEncoding::Float16 => decode_f16_le(raw, out),
    }
}
