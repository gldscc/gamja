use super::LegExecCtx;
use crate::{
    engine::{
        hybrid_search::{
            HybridSearchScratch,
            fusion::{FilterConstraint, FilterStage},
        },
        sparse::ops::{SparseScoreMode, wand_search_lists_with_scratch},
    },
    keys,
};
use contracts::table::{MultiVectorIndexSpec, SparseIndexSpec};
use model::Result;
use std::{collections::HashSet, sync::Arc};
use vector::sparse::{PostingList, coalesce_sparse_terms_in_place};

pub(super) struct SparseLegInput<'a> {
    pub(super) spec: &'a SparseIndexSpec,
    pub(super) text_query: Option<&'a str>,
    pub(super) sparse_vector: Option<&'a [(u32, f32)]>,
    pub(super) top_k: usize,
}

pub(super) struct MultivecLegInput<'a> {
    pub(super) spec: &'a MultiVectorIndexSpec,
    pub(super) query_vectors: &'a [Vec<f32>],
    pub(super) top_k: usize,
}

pub(super) fn run_sparse_leg(
    ctx: &LegExecCtx<'_>,
    input: SparseLegInput<'_>,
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
    coalesce_sparse_terms_in_place(&mut scratch.raw_q)?;
    if scratch.raw_q.is_empty() {
        return Ok(Vec::new());
    }

    let cached = ctx
        .engine
        .get_or_open_sparse_index(ctx.snap, ctx.table_id, input.spec)?;
    if cached.doc_count == 0 {
        return Ok(Vec::new());
    }

    let sidx_id = keys::deterministic_index_id(&input.spec.name);
    let mut loaded: Vec<(f32, Arc<PostingList>)> = Vec::with_capacity(scratch.raw_q.len());
    for &(tid, qw) in &scratch.raw_q {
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

pub(super) fn run_multivec_leg(
    ctx: &LegExecCtx<'_>,
    input: MultivecLegInput<'_>,
    filter: &FilterStage,
    scratch: &mut HybridSearchScratch,
) -> Result<(Vec<(u64, f32)>, usize)> {
    let mv_cached = ctx
        .engine
        .get_or_open_multivec_index(ctx.snap, ctx.table_id, input.spec)?;
    let mut q_refs: Vec<&[f32]> = Vec::with_capacity(input.query_vectors.len());
    q_refs.extend(input.query_vectors.iter().map(Vec::as_slice));
    let guard = mv_cached.state.read();
    let hits = match filter {
        FilterStage::Filtered(state) => match &state.constraint {
            FilterConstraint::ExactIds(ids) => {
                let mut allowed: HashSet<u64> = HashSet::with_capacity(ids.len());
                allowed.extend(ids.iter().copied().map(u64::from));
                guard.index.search_with_scratch(
                    &q_refs,
                    input.top_k,
                    Some(&allowed),
                    &mut scratch.multivec,
                )?
            }
            FilterConstraint::Bitmap(bitset) => guard.index.search_filtered_with_scratch(
                &q_refs,
                input.top_k,
                |id| bitset.contains(id as u32),
                &mut scratch.multivec,
            )?,
        },
        FilterStage::Unfiltered => {
            guard
                .index
                .search_with_scratch(&q_refs, input.top_k, None, &mut scratch.multivec)?
        }
    };
    Ok((hits, guard.index.len()))
}
