//! Composable `SearchBranch` execution stages for payload pre-filtering,
//! dense SPFresh + `vec_delta`, sparse Block-Max WAND, and ColBERT `MaxSim`.

use super::{
    HybridSearchScratch,
    fusion::{DenseBranchHits, FilterConstraint, FilterStage, PayloadFilterState},
};
use crate::{
    engine::{
        TableEngine,
        codec::{SpfreshMapEntry, decode_vec_delta_into, to_vector_metric},
        hybrid_cache::{CachedPayloadIndex, resolve_doc_key_from_snap},
        hybrid_codec::convert_payload_predicate,
        sparse_ops::{SparseScoreMode, merge_query_weights, wand_search_lists_with_scratch},
        vector_search::{DenseHybridQuery, LoadedSearchList},
    },
    keys,
};
use contracts::table::{
    MultiVectorIndexSpec, PayloadPredicate, SparseIndexSpec, TableId, TableSchema, VectorIndexSpec,
};
use model::Result;
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};
use vector::{
    FilterExecutionPlan, OptimizerConfig,
    sparse::PostingList,
    spfresh::{PostingListId, VectorRecordId},
};
use volume::Snapshot;

pub(crate) enum SearchBranch<'a> {
    PayloadPreFilter {
        predicate: &'a PayloadPredicate,
        schema: &'a TableSchema,
    },
    DenseSpfresh {
        spec: &'a VectorIndexSpec,
        query: &'a [f32],
        leg_k: usize,
        nprobe: Option<usize>,
        oversample: usize,
        needs_doc_ids: bool,
    },
    SparseBlockMaxWand {
        spec: &'a SparseIndexSpec,
        text_query: Option<&'a str>,
        sparse_vector: Option<&'a [(u32, f32)]>,
        leg_k: usize,
    },
    MultiVectorMaxSim {
        spec: &'a MultiVectorIndexSpec,
        query_vectors: &'a [Vec<f32>],
        top_k: usize,
    },
}

pub(crate) enum BranchOutput {
    PreFilter(FilterStage),
    Dense(DenseBranchHits),
    Sparse(Vec<(u64, f32)>),
    MultiVector {
        hits: Vec<(u64, f32)>,
        index_len: usize,
    },
}

impl BranchOutput {
    pub(crate) fn into_prefilter(self) -> FilterStage {
        match self {
            Self::PreFilter(stage) => stage,
            _ => FilterStage::Unfiltered,
        }
    }

    pub(crate) fn into_dense(self) -> DenseBranchHits {
        match self {
            Self::Dense(hits) => hits,
            _ => DenseBranchHits::Empty,
        }
    }

    pub(crate) fn into_sparse(self) -> Vec<(u64, f32)> {
        match self {
            Self::Sparse(hits) => hits,
            _ => Vec::new(),
        }
    }

    pub(crate) fn into_multivec(self) -> (Vec<(u64, f32)>, usize) {
        match self {
            Self::MultiVector { hits, index_len } => (hits, index_len),
            _ => (Vec::new(), 0),
        }
    }
}

pub(crate) fn execute_branch(
    engine: &TableEngine,
    snap: &Snapshot,
    table_id: TableId,
    branch: SearchBranch<'_>,
    filter: &FilterStage,
    scratch: &mut HybridSearchScratch,
) -> Result<BranchOutput> {
    match branch {
        SearchBranch::PayloadPreFilter { predicate, schema } => Ok(BranchOutput::PreFilter(
            plan_payload_filter(engine, snap, schema, predicate)?,
        )),
        SearchBranch::DenseSpfresh {
            spec,
            query,
            leg_k,
            nprobe,
            oversample,
            needs_doc_ids,
        } => {
            let ctx = BranchExecCtx {
                engine,
                snap,
                table_id,
            };
            let hits = match filter {
                FilterStage::Filtered(state) => match &state.constraint {
                    FilterConstraint::ExactIds(matched_ids) => {
                        DenseBranchHits::Mapped(score_dense_prefilter_exact(
                            &ctx,
                            DensePrefilterInput {
                                vidx: spec,
                                query,
                                matched_ids,
                                p_cache: &state.cache,
                                cap: leg_k,
                            },
                            &mut scratch.vec_buf,
                        )?)
                    }
                    FilterConstraint::Bitmap(bitset) => {
                        DenseBranchHits::Mapped(engine.search_dense_doc_ids_for_hybrid(
                            snap,
                            DenseHybridQuery {
                                table_id,
                                vidx: spec,
                                query,
                                top_k: leg_k,
                                nprobe,
                                oversample,
                                bitset: Some(Arc::clone(bitset)),
                            },
                            Some(&state.cache),
                        )?)
                    }
                },
                FilterStage::Unfiltered => {
                    let dense_req = DenseHybridQuery {
                        table_id,
                        vidx: spec,
                        query,
                        top_k: leg_k,
                        nprobe,
                        oversample,
                        bitset: None,
                    };
                    if needs_doc_ids {
                        DenseBranchHits::Mapped(
                            engine.search_dense_doc_ids_for_hybrid(snap, dense_req, None)?,
                        )
                    } else {
                        let raw = engine.search_dense_for_hybrid(snap, dense_req)?;
                        DenseBranchHits::Unmapped(raw)
                    }
                }
            };
            Ok(BranchOutput::Dense(hits))
        }
        SearchBranch::SparseBlockMaxWand {
            spec,
            text_query,
            sparse_vector,
            leg_k,
        } => {
            let ctx = BranchExecCtx {
                engine,
                snap,
                table_id,
            };
            Ok(BranchOutput::Sparse(run_sparse_branch(
                &ctx,
                SparseBranchInput {
                    spec,
                    text_query,
                    sparse_vector,
                    top_k: leg_k,
                },
                filter,
                scratch,
            )?))
        }
        SearchBranch::MultiVectorMaxSim {
            spec,
            query_vectors,
            top_k,
        } => {
            let ctx = BranchExecCtx {
                engine,
                snap,
                table_id,
            };
            let (hits, index_len) = run_multivec_branch(
                &ctx,
                MultivecBranchInput {
                    spec,
                    query_vectors,
                    top_k,
                },
                filter,
                scratch,
            )?;
            Ok(BranchOutput::MultiVector { hits, index_len })
        }
    }
}

fn plan_payload_filter(
    engine: &TableEngine,
    snap: &Snapshot,
    schema: &TableSchema,
    predicate: &PayloadPredicate,
) -> Result<FilterStage> {
    let vec_pred = convert_payload_predicate(predicate, schema)?;
    let p_cache = engine.get_or_open_payload_index(snap, schema)?;
    let planned = vector::plan_filter(&p_cache.index, &vec_pred, OptimizerConfig::default())?;
    let selectivity_bps = planned.selectivity_bps.min(10_000) as u16;
    let estimated_candidates = planned.matched_count as u64;
    let constraint = match planned.plan {
        FilterExecutionPlan::PreFilterExact => FilterConstraint::ExactIds(planned.to_sorted_ids()),
        FilterExecutionPlan::PostFilterIvfBitmap => {
            FilterConstraint::Bitmap(Arc::new(planned.into_bitset()))
        }
    };
    Ok(FilterStage::Filtered(PayloadFilterState {
        cache: p_cache,
        constraint,
        estimated_candidates,
        selectivity_bps,
    }))
}

struct BranchExecCtx<'a> {
    engine: &'a TableEngine,
    snap: &'a Snapshot,
    table_id: TableId,
}

struct DensePrefilterInput<'a> {
    vidx: &'a VectorIndexSpec,
    query: &'a [f32],
    matched_ids: &'a [u32],
    p_cache: &'a CachedPayloadIndex,
    cap: usize,
}

struct SparseBranchInput<'a> {
    spec: &'a SparseIndexSpec,
    text_query: Option<&'a str>,
    sparse_vector: Option<&'a [(u32, f32)]>,
    top_k: usize,
}

struct MultivecBranchInput<'a> {
    spec: &'a MultiVectorIndexSpec,
    query_vectors: &'a [Vec<f32>],
    top_k: usize,
}

/// Scores pre-filtered `matched_ids` directly from `vec_delta` and SPFresh raw extents,
/// guaranteeing zero primary row (`row_key`) reads.
fn score_dense_prefilter_exact(
    ctx: &BranchExecCtx<'_>,
    input: DensePrefilterInput<'_>,
    vec_buf: &mut Vec<f32>,
) -> Result<Vec<(u64, f32)>> {
    let vidx_id = keys::deterministic_index_id(&input.vidx.name);
    let dim = input.vidx.dimension as usize;
    let metric = to_vector_metric(input.vidx.metric);
    let spfresh_opt = ctx
        .engine
        .get_or_open_spfresh_index(ctx.snap, ctx.table_id, vidx_id)?;
    let check_vec_delta = !ctx
        .engine
        .vec_delta_tracker(ctx.table_id, vidx_id)
        .is_clean_empty_at(ctx.snap.generation());
    let mut scored: Vec<(u64, f32)> = Vec::with_capacity(input.matched_ids.len());
    let mut spfresh_pending: Vec<(u64, PostingListId, VectorRecordId)> = if spfresh_opt.is_some() {
        Vec::with_capacity(input.matched_ids.len())
    } else {
        Vec::new()
    };

    for &doc_id in input.matched_ids {
        let key = match input.p_cache.doc_to_key.get(&doc_id) {
            Some(k) => k.clone(),
            None => match resolve_doc_key_from_snap(ctx.snap, ctx.table_id, doc_id)? {
                Some(k) => k,
                None => continue,
            },
        };
        if check_vec_delta {
            let vd_key = keys::vec_delta_key(ctx.table_id, vidx_id, &key)?;
            if let Some(raw_vd) = ctx.snap.get(&vd_key)? {
                if decode_vec_delta_into(&raw_vd, dim, vec_buf)? {
                    scored.push((u64::from(doc_id), metric.distance(input.query, vec_buf)));
                }
                continue;
            }
        }
        if spfresh_opt.is_some() {
            let comp_key = key.encode_composite_key()?;
            let map_key = keys::spfresh_map_key(ctx.table_id, vidx_id, &comp_key)?;
            if let Some(raw_map) = ctx.snap.get(&map_key)? {
                let entry = SpfreshMapEntry::decode(&raw_map)?;
                spfresh_pending.push((u64::from(doc_id), entry.list_id, entry.record_id));
            }
        }
    }

    if !spfresh_pending.is_empty()
        && let Some(cached) = spfresh_opt.as_ref()
    {
        spfresh_pending.sort_unstable_by_key(|&(_, list_id, _)| list_id);
        let mut unique_lists: Vec<PostingListId> =
            Vec::with_capacity(spfresh_pending.len().min(cached.directory.entries.len()));
        for &(_, list_id, _) in &spfresh_pending {
            if unique_lists.last().copied() != Some(list_id) {
                unique_lists.push(list_id);
            }
        }
        cached.prefetch_hot_entries(ctx.snap, ctx.table_id, vidx_id, &unique_lists)?;

        let mut loaded_meta: HashMap<PostingListId, LoadedSearchList> =
            HashMap::with_capacity(unique_lists.len());
        let mut targets: Vec<(PostingListId, usize, VectorRecordId)> =
            Vec::with_capacity(spfresh_pending.len());
        let mut target_doc_ids: Vec<u64> = Vec::with_capacity(spfresh_pending.len());
        let mut match_scratch = GroupMatchScratch::default();

        let mut group_start = 0;
        while group_start < spfresh_pending.len() {
            let list_id = spfresh_pending[group_start].1;
            let mut group_end = group_start + 1;
            while group_end < spfresh_pending.len() && spfresh_pending[group_end].1 == list_id {
                group_end += 1;
            }
            let group = &spfresh_pending[group_start..group_end];
            let list = ctx.engine.load_search_list_meta(
                ctx.snap,
                cached,
                ctx.table_id,
                vidx_id,
                list_id,
                &mut loaded_meta,
            )?;
            match_list_group_candidates(
                group,
                &list.record_ids,
                &mut match_scratch,
                &mut targets,
                &mut target_doc_ids,
            );
            group_start = group_end;
        }

        if !targets.is_empty() {
            let mut raw_f32 = vec![0.0f32; targets.len() * dim];
            ctx.engine.fetch_raw_rerank_vectors(
                ctx.snap,
                cached,
                &loaded_meta,
                &targets,
                &mut raw_f32,
            )?;
            for (&doc_u64, vec_slice) in target_doc_ids.iter().zip(raw_f32.chunks_exact(dim)) {
                scored.push((doc_u64, metric.distance(input.query, vec_slice)));
            }
        }
    }

    scored.sort_by(|a, b| a.1.total_cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
    scored.truncate(input.cap);
    Ok(scored)
}

#[derive(Default)]
struct GroupMatchScratch {
    head: HashMap<VectorRecordId, usize>,
    next_same: Vec<usize>,
    slots: Vec<usize>,
}

const GROUP_LINEAR_MATCH_THRESHOLD: usize = 4;

fn match_list_group_candidates(
    group: &[(u64, PostingListId, VectorRecordId)],
    list_record_ids: &[VectorRecordId],
    scratch: &mut GroupMatchScratch,
    targets: &mut Vec<(PostingListId, usize, VectorRecordId)>,
    target_doc_ids: &mut Vec<u64>,
) {
    if group.len() < GROUP_LINEAR_MATCH_THRESHOLD {
        for &(doc_u64, list_id, record_id) in group {
            if let Some(slot) = list_record_ids.iter().position(|&id| id == record_id) {
                targets.push((list_id, slot, record_id));
                target_doc_ids.push(doc_u64);
            }
        }
        return;
    }

    scratch.head.clear();
    scratch.head.reserve(group.len());
    scratch.next_same.clear();
    scratch.next_same.resize(group.len(), usize::MAX);
    scratch.slots.clear();
    scratch.slots.resize(group.len(), usize::MAX);

    for (idx, &(_, _, record_id)) in group.iter().enumerate() {
        if let Some(prev_head) = scratch.head.insert(record_id, idx) {
            scratch.next_same[idx] = prev_head;
        }
    }

    let mut remaining = scratch.head.len();
    for (slot, &rid) in list_record_ids.iter().enumerate() {
        if let Some(mut idx) = scratch.head.remove(&rid) {
            while idx != usize::MAX {
                scratch.slots[idx] = slot;
                idx = scratch.next_same[idx];
            }
            remaining -= 1;
            if remaining == 0 {
                break;
            }
        }
    }

    for (&(doc_u64, list_id, record_id), &slot) in group.iter().zip(scratch.slots.iter()) {
        if slot != usize::MAX {
            targets.push((list_id, slot, record_id));
            target_doc_ids.push(doc_u64);
        }
    }
}

fn run_sparse_branch(
    ctx: &BranchExecCtx<'_>,
    input: SparseBranchInput<'_>,
    filter: &FilterStage,
    scratch: &mut HybridSearchScratch,
) -> Result<Vec<(u64, f32)>> {
    scratch.raw_q.clear();
    if let Some(text) = input.text_query {
        for (tid, qtf) in vector::tokenize_unicode_cjk(text) {
            scratch.raw_q.push((tid, qtf as f32));
        }
    }
    if let Some(sv) = input.sparse_vector {
        scratch.raw_q.extend_from_slice(sv);
    }
    let query_terms = merge_query_weights(scratch.raw_q.drain(..))?;
    if query_terms.is_empty() {
        return Ok(Vec::new());
    }

    let cached = ctx
        .engine
        .get_or_open_sparse_index(ctx.snap, ctx.table_id, input.spec)?;
    if cached.doc_count == 0 {
        return Ok(Vec::new());
    }

    let sidx_id = keys::deterministic_index_id(&input.spec.name);
    let mut loaded: Vec<(f32, Arc<PostingList>)> = Vec::with_capacity(query_terms.len());
    for (tid, qw) in query_terms {
        if let Some(list) =
            cached.get_or_load_posting_list(ctx.engine, ctx.snap, ctx.table_id, sidx_id, tid)?
        {
            loaded.push((qw, list));
        }
    }
    if loaded.is_empty() {
        return Ok(Vec::new());
    }

    let mut refs: Vec<(f32, &PostingList)> = Vec::with_capacity(loaded.len());
    refs.extend(loaded.iter().map(|(qw, arc)| (*qw, arc.as_ref())));
    let mode = match cached.metric {
        contracts::table::SparseMetric::Bm25 { .. } => SparseScoreMode::Bm25Table {
            doc_lens: &cached.doc_lens,
            avg_dl: cached.avg_doc_len(),
            params: cached.params,
            num_docs: cached.doc_count,
        },
        contracts::table::SparseMetric::DotProduct => SparseScoreMode::Dot,
    };
    Ok(wand_search_lists_with_scratch(
        &refs,
        mode,
        input.top_k,
        |id| filter.allows_doc_id(id),
        &mut scratch.wand,
    ))
}

fn run_multivec_branch(
    ctx: &BranchExecCtx<'_>,
    input: MultivecBranchInput<'_>,
    filter: &FilterStage,
    scratch: &mut HybridSearchScratch,
) -> Result<(Vec<(u64, f32)>, usize)> {
    let mv_cached = ctx
        .engine
        .get_or_open_multivec_index(ctx.snap, ctx.table_id, input.spec)?;
    let mut q_refs: Vec<&[f32]> = Vec::with_capacity(input.query_vectors.len());
    q_refs.extend(input.query_vectors.iter().map(Vec::as_slice));
    let hits = match filter {
        FilterStage::Filtered(state) => match &state.constraint {
            FilterConstraint::ExactIds(ids) => {
                let mut allowed: HashSet<u64> = HashSet::with_capacity(ids.len());
                allowed.extend(ids.iter().copied().map(u64::from));
                mv_cached.index.search_with_scratch(
                    &q_refs,
                    input.top_k,
                    Some(&allowed),
                    &mut scratch.multivec,
                )?
            }
            FilterConstraint::Bitmap(bitset) => mv_cached.index.search_filtered_with_scratch(
                &q_refs,
                input.top_k,
                |id| bitset.contains(id as u32),
                &mut scratch.multivec,
            )?,
        },
        FilterStage::Unfiltered => mv_cached.index.search_with_scratch(
            &q_refs,
            input.top_k,
            None,
            &mut scratch.multivec,
        )?,
    };
    Ok((hits, mv_cached.index.len()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reference_linear_match(
        pending: &[(u64, PostingListId, VectorRecordId)],
        lists: &HashMap<PostingListId, Vec<VectorRecordId>>,
    ) -> (Vec<(PostingListId, usize, VectorRecordId)>, Vec<u64>) {
        let mut targets = Vec::new();
        let mut doc_ids = Vec::new();
        for &(doc_u64, list_id, record_id) in pending {
            if let Some(record_ids) = lists.get(&list_id)
                && let Some(slot) = record_ids.iter().position(|&id| id == record_id)
            {
                targets.push((list_id, slot, record_id));
                doc_ids.push(doc_u64);
            }
        }
        (targets, doc_ids)
    }

    fn grouped_match(
        pending: &[(u64, PostingListId, VectorRecordId)],
        lists: &HashMap<PostingListId, Vec<VectorRecordId>>,
    ) -> (Vec<(PostingListId, usize, VectorRecordId)>, Vec<u64>) {
        let mut sorted = pending.to_vec();
        sorted.sort_unstable_by_key(|&(_, list_id, _)| list_id);

        let mut targets = Vec::new();
        let mut doc_ids = Vec::new();
        let mut scratch = GroupMatchScratch::default();
        let mut start = 0;
        while start < sorted.len() {
            let list_id = sorted[start].1;
            let mut end = start + 1;
            while end < sorted.len() && sorted[end].1 == list_id {
                end += 1;
            }
            if let Some(record_ids) = lists.get(&list_id) {
                match_list_group_candidates(
                    &sorted[start..end],
                    record_ids,
                    &mut scratch,
                    &mut targets,
                    &mut doc_ids,
                );
            }
            start = end;
        }
        (targets, doc_ids)
    }

    #[test]
    fn grouped_candidate_matching_matches_reference_linear() {
        let mut lists: HashMap<PostingListId, Vec<VectorRecordId>> = HashMap::new();
        // List 1: unsorted with a duplicate record_id (102) to verify first-slot tie-breaking.
        lists.insert(1, vec![109, 102, 105, 100, 107, 102, 101, 108, 103, 104]);
        // List 2: 3 candidates (< 4 threshold).
        lists.insert(2, vec![204, 201, 203, 202, 200]);
        // List 3: exactly 4 candidates (== 4 threshold) with missing IDs.
        lists.insert(3, vec![305, 302, 304, 301]);
        // List 4: empty list.
        lists.insert(4, Vec::new());
        // List 5: large list (100 entries) with 12 candidates including duplicates in group.
        let list5: Vec<VectorRecordId> = (0..100).rev().map(|i| 5000 + i * 3).collect();
        lists.insert(5, list5);

        let mut pending = vec![
            // List 1: 6 candidates (>= 4), includes duplicate 102 and missing 999.
            (10, 1, 102),
            (11, 1, 999),
            (12, 1, 104),
            (13, 1, 109),
            (14, 1, 102),
            (15, 1, 100),
            // List 2: 2 candidates (< 4).
            (20, 2, 203),
            (21, 2, 299),
            // List 3: 4 candidates (== 4).
            (30, 3, 301),
            (31, 3, 399),
            (32, 3, 305),
            (33, 3, 302),
            // List 4: 5 candidates on empty list.
            (40, 4, 400),
            (41, 4, 401),
            (42, 4, 402),
            (43, 4, 403),
            (44, 4, 404),
        ];
        for i in 0..12u64 {
            let rid = if i % 4 == 0 { 5000 + 30 } else { 5000 + i * 21 };
            pending.push((50 + i, 5, rid));
        }

        // Compare against reference linear scan on the exact same sorted order.
        let mut sorted = pending.clone();
        sorted.sort_unstable_by_key(|&(_, list_id, _)| list_id);

        let expected = reference_linear_match(&sorted, &lists);
        let actual = grouped_match(&pending, &lists);
        assert_eq!(actual, expected);
        assert!(!actual.0.is_empty());
        // Verify duplicate record_id 102 in list 1 always picked slot 1 (first occurrence).
        let list1_102_slots: Vec<usize> = actual
            .0
            .iter()
            .filter(|&&(lid, _, rid)| lid == 1 && rid == 102)
            .map(|&(_, slot, _)| slot)
            .collect();
        assert_eq!(list1_102_slots, vec![1, 1]);
    }

    #[test]
    fn sparse_branch_uses_doc_len_table_matching_block_max_wand() -> Result<()> {
        use contracts::table::{
            AttributeType, AttributeValue, KeyAttribute, KeySchema, ProvisionedThroughput,
            PutItemReq, ReturnValues, SparseMetric, SparseTokenizerMode, TablePort,
        };
        use std::collections::BTreeMap;
        use vector::sparse::{
            BlockMaxWandIndex, Bm25Params, WandSearchScratch, tokenize_for_bm25,
            tokenize_unicode_cjk,
        };
        use volume::{Limits, Store, device::Group};

        let dir = tempfile::tempdir()?;
        let store = Arc::new(Store::new(
            Group::create_image(dir.path().join("sparse-doclen-branch.img"), 32 << 20)?,
            Limits::default(),
        )?);
        let engine = TableEngine::new(store.clone());
        let table_id = TableId(31);
        let sparse_spec = SparseIndexSpec {
            name: "bm25_body".into(),
            attribute: "body".into(),
            metric: SparseMetric::Bm25 {
                k1_millis: 1200,
                b_millis: 750,
            },
            tokenizer: SparseTokenizerMode::UnicodeWordCjk2Gram,
        };
        let schema = TableSchema {
            id: table_id,
            name: "bm25_table_parity".into(),
            key_schema: KeySchema {
                partition_key: KeyAttribute {
                    name: "pk".into(),
                    kind: AttributeType::String,
                },
                sort_key: None,
            },
            lsis: Vec::new(),
            gsis: Vec::new(),
            vector_indexes: Vec::new(),
            sparse_indexes: vec![sparse_spec.clone()],
            payload_indexes: Vec::new(),
            multi_vector_indexes: Vec::new(),
            ttl: None,
            throughput: ProvisionedThroughput::default(),
            created_at_ms: 1_700_000_000_000,
        };
        engine.create_table(&schema)?;

        let docs = [
            ("d0", "rust storage engine"),
            ("d1", "rust engine fast storage durable raft replication"),
            ("d2", "storage engine consensus"),
        ];
        let mut wand = BlockMaxWandIndex::new(Bm25Params::from_millis(1200, 750)?)?;
        for (idx, (pk, body)) in docs.iter().enumerate() {
            let mut item = BTreeMap::new();
            item.insert("pk".into(), AttributeValue::S((*pk).into()));
            item.insert("body".into(), AttributeValue::S((*body).into()));
            engine.put_item(&PutItemReq {
                table_id,
                item,
                condition: None,
                return_values: ReturnValues::None,
            })?;
            let (tf_pairs, total_tokens) = tokenize_for_bm25(body);
            wand.upsert_bm25_doc((idx + 1) as u64, &tf_pairs, total_tokens.max(1))?;
        }

        let snap = store.snapshot()?;
        let cached = engine.get_or_open_sparse_index(&snap, table_id, &sparse_spec)?;
        assert_eq!(cached.doc_lens.len(), docs.len());

        let query = "rust storage";
        let ctx = BranchExecCtx {
            engine: &engine,
            snap: &snap,
            table_id,
        };
        let mut scratch = HybridSearchScratch::new();
        let branch_hits = run_sparse_branch(
            &ctx,
            SparseBranchInput {
                spec: &sparse_spec,
                text_query: Some(query),
                sparse_vector: None,
                top_k: 10,
            },
            &FilterStage::Unfiltered,
            &mut scratch,
        )?;

        let q_terms = tokenize_unicode_cjk(query);
        let wand_table = wand.doc_len_table();
        let mut wand_scratch = WandSearchScratch::new();
        let expected_hits = wand.search_bm25_with_table_and_scratch(
            &q_terms,
            &wand_table,
            10,
            |_| true,
            &mut wand_scratch,
        )?;

        assert_eq!(branch_hits.len(), expected_hits.len());
        for ((b_id, b_score), (e_id, e_score)) in branch_hits.iter().zip(expected_hits.iter()) {
            assert_eq!(b_id, e_id);
            assert!(
                (b_score - e_score).abs() < 1e-5,
                "BM25 score mismatch for doc {b_id}: branch={b_score} expected={e_score}"
            );
        }
        Ok(())
    }
}
