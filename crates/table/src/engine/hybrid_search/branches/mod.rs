//! Composable `SearchBranch` execution stages for payload pre-filtering,
//! dense SPFresh + `vec_delta`, sparse Block-Max WAND, and ColBERT `MaxSim`.

mod dense;
mod sparse;
#[cfg(test)]
mod tests;

use self::{
    dense::{DenseBranchInput, run_dense_branch},
    sparse::{MultivecBranchInput, SparseBranchInput, run_multivec_branch, run_sparse_branch},
};
use super::{
    HybridSearchScratch,
    fusion::{DenseBranchHits, FilterConstraint, FilterStage, PayloadFilterState},
};
use crate::engine::{TableEngine, hybrid::codec::convert_payload_predicate};
use contracts::table::{
    MultiVectorIndexSpec, PayloadPredicate, SparseIndexSpec, TableId, TableSchema, VectorIndexSpec,
};
use model::Result;
use std::sync::Arc;
use vector::{FilterExecutionPlan, OptimizerConfig};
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

pub(super) struct BranchExecCtx<'a> {
    pub(super) engine: &'a TableEngine,
    pub(super) snap: &'a Snapshot,
    pub(super) table_id: TableId,
}

pub(crate) fn execute_branch(
    engine: &TableEngine,
    snap: &Snapshot,
    table_id: TableId,
    branch: SearchBranch<'_>,
    filter: &FilterStage,
    scratch: &mut HybridSearchScratch,
) -> Result<BranchOutput> {
    let ctx = BranchExecCtx {
        engine,
        snap,
        table_id,
    };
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
        } => Ok(BranchOutput::Dense(run_dense_branch(
            &ctx,
            DenseBranchInput {
                spec,
                query,
                leg_k,
                nprobe,
                oversample,
                needs_doc_ids,
            },
            filter,
            &mut scratch.vec_buf,
        )?)),
        SearchBranch::SparseBlockMaxWand {
            spec,
            text_query,
            sparse_vector,
            leg_k,
        } => Ok(BranchOutput::Sparse(run_sparse_branch(
            &ctx,
            SparseBranchInput {
                spec,
                text_query,
                sparse_vector,
                top_k: leg_k,
            },
            filter,
            scratch,
        )?)),
        SearchBranch::MultiVectorMaxSim {
            spec,
            query_vectors,
            top_k,
        } => {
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
