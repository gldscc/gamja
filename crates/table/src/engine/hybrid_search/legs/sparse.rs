use super::LegExecCtx;
use crate::{
    engine::{
        hybrid_search::{
            HybridSearchScratch,
            fusion::{FilterConstraint, FilterStage},
            snapshot_rank_key, with_visible_doc_candidates,
        },
        sparse::ops::{SparseScoreMode, wand_search_lists_with_scratch},
    },
    keys,
};
use contracts::table::{MultiVectorIndexSpec, SparseIndexSpec, TableKey};
use model::Result;
use std::{collections::HashSet, sync::Arc};
use vector::sparse::{PostingList, coalesce_sparse_terms_in_place};

pub(in crate::engine::hybrid_search) struct SparseLegInput<'a> {
    pub(in crate::engine::hybrid_search) spec: &'a SparseIndexSpec,
    pub(in crate::engine::hybrid_search) text_query: Option<&'a str>,
    pub(in crate::engine::hybrid_search) sparse_vector: Option<&'a [(u32, f32)]>,
    pub(in crate::engine::hybrid_search) top_k: usize,
}

pub(in crate::engine) struct MultivecLegInput<'a> {
    pub(in crate::engine) spec: &'a MultiVectorIndexSpec,
    pub(in crate::engine) query_vectors: &'a [Vec<f32>],
    pub(in crate::engine) top_k: usize,
    pub(in crate::engine) shadowed: Option<&'a HashSet<u32>>,
}

pub(in crate::engine::hybrid_search) fn run_sparse_leg(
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
    with_visible_doc_candidates(ctx.engine, ctx.snap, ctx.table_id, |visible| {
        Ok(wand_search_lists_with_scratch(
            &refs,
            mode,
            input.top_k,
            |id| filter.allows_doc_id(id) && visible(id),
            &mut scratch.wand,
        ))
    })
}

pub(in crate::engine) fn run_multivec_leg(
    ctx: &LegExecCtx<'_>,
    input: MultivecLegInput<'_>,
    filter: &FilterStage,
    scratch: &mut HybridSearchScratch,
) -> Result<(Vec<(TableKey, f32)>, usize)> {
    let q_refs: Vec<&[f32]> = input.query_vectors.iter().map(Vec::as_slice).collect();
    let exact_ids = match filter {
        FilterStage::Filtered(state) => match &state.constraint {
            FilterConstraint::ExactIds(ids) => Some(ids.iter().copied().map(u64::from)),
            FilterConstraint::Bitmap(_) => None,
        },
        FilterStage::Unfiltered => None,
    };
    let (ranked, index_len) =
        with_visible_doc_candidates(ctx.engine, ctx.snap, ctx.table_id, |visible| {
            ctx.engine
                .with_multivec_index(ctx.snap, ctx.table_id, input.spec, |index| {
                    let hits = index.search_ranked_with_scratch(
                        &q_refs,
                        input.top_k,
                        exact_ids,
                        |doc_id| {
                            input
                                .shadowed
                                .is_none_or(|ids| !ids.contains(&(doc_id as u32)))
                                && filter.allows_doc_id(doc_id)
                                && visible(doc_id)
                        },
                        |doc_id| snapshot_rank_key(ctx.snap, ctx.table_id, doc_id),
                        &mut scratch.multivec,
                    )?;
                    Ok((hits, index.len()))
                })
        })?;
    let hits = ranked
        .into_iter()
        .map(|(key, score)| Ok((keys::decode_composite_table_key(&key)?, score)))
        .collect::<Result<_>>()?;
    Ok((hits, index_len))
}
