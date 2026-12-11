//! Composable `SearchLeg` execution stages for payload pre-filtering,
//! dense SPFresh + `vec_delta`, sparse Block-Max WAND, and ColBERT `MaxSim`.

mod dense;
mod sparse;
#[cfg(test)]
mod tests;

pub(crate) use dense::{DensePrefilterRequest, score_dense_prefilter_exact_for_ids};

use self::{
    dense::{DenseLegInput, run_dense_leg},
    sparse::{MultivecLegInput, SparseLegInput, run_multivec_leg, run_sparse_leg},
};
use super::{
    HybridSearchScratch,
    fusion::{DenseLegHits, FilterConstraint, FilterStage, PayloadFilterState},
};
use crate::engine::{TableEngine, hybrid::codec::validate_payload_predicate};
use contracts::table::{
    MultiVectorIndexSpec, PayloadPredicate, SparseIndexSpec, TableId, TableKey, TableSchema,
    VectorIndexSpec,
};
use model::Result;
use std::{collections::HashSet, sync::Arc};
use vector::{FilterExecutionPlan, OptimizerConfig, PlannedFilter};
use volume::Snapshot;

pub(crate) enum SearchLeg<'a> {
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
        shadowed: Option<&'a HashSet<u32>>,
    },
}

pub(crate) enum LegOutput {
    PreFilter(FilterStage),
    Dense(DenseLegHits),
    Sparse(Vec<(u64, f32)>),
    MultiVector {
        hits: Vec<(TableKey, f32)>,
        index_len: usize,
    },
}

impl LegOutput {
    pub(crate) fn into_prefilter(self) -> FilterStage {
        match self {
            Self::PreFilter(stage) => stage,
            _ => FilterStage::Unfiltered,
        }
    }

    pub(crate) fn into_dense(self) -> DenseLegHits {
        match self {
            Self::Dense(hits) => hits,
            _ => DenseLegHits::Empty,
        }
    }

    pub(crate) fn into_sparse(self) -> Vec<(u64, f32)> {
        match self {
            Self::Sparse(hits) => hits,
            _ => Vec::new(),
        }
    }

    pub(crate) fn into_multivec(self) -> (Vec<(TableKey, f32)>, usize) {
        match self {
            Self::MultiVector { hits, index_len } => (hits, index_len),
            _ => (Vec::new(), 0),
        }
    }
}

pub(super) struct LegExecCtx<'a> {
    pub(super) engine: &'a TableEngine,
    pub(super) snap: &'a Snapshot,
    pub(super) table_id: TableId,
}

pub(crate) fn execute_leg(
    engine: &TableEngine,
    snap: &Snapshot,
    table_id: TableId,
    leg: SearchLeg<'_>,
    filter: &FilterStage,
    scratch: &mut HybridSearchScratch,
) -> Result<LegOutput> {
    let ctx = LegExecCtx {
        engine,
        snap,
        table_id,
    };
    match leg {
        SearchLeg::PayloadPreFilter { predicate, schema } => Ok(LegOutput::PreFilter(
            plan_payload_filter(engine, snap, schema, predicate)?,
        )),
        SearchLeg::DenseSpfresh {
            spec,
            query,
            leg_k,
            nprobe,
            oversample,
            needs_doc_ids,
        } => Ok(LegOutput::Dense(run_dense_leg(
            &ctx,
            DenseLegInput {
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
        SearchLeg::SparseBlockMaxWand {
            spec,
            text_query,
            sparse_vector,
            leg_k,
        } => Ok(LegOutput::Sparse(run_sparse_leg(
            &ctx,
            SparseLegInput {
                spec,
                text_query,
                sparse_vector,
                top_k: leg_k,
            },
            filter,
            scratch,
        )?)),
        SearchLeg::MultiVectorMaxSim {
            spec,
            query_vectors,
            top_k,
            shadowed,
        } => {
            let (hits, index_len) = run_multivec_leg(
                &ctx,
                MultivecLegInput {
                    spec,
                    query_vectors,
                    top_k,
                    shadowed,
                },
                filter,
                scratch,
            )?;
            Ok(LegOutput::MultiVector { hits, index_len })
        }
    }
}

pub(crate) fn plan_payload_filter(
    engine: &TableEngine,
    snap: &Snapshot,
    schema: &TableSchema,
    predicate: &PayloadPredicate,
) -> Result<FilterStage> {
    validate_payload_predicate(predicate, schema)?;
    let (p_cache, planned) = engine.with_payload_index(snap, schema, |index| {
        vector::plan_filter(index, predicate, OptimizerConfig::default())
    })?;
    let selectivity_bps = planned.selectivity_bps.min(10_000) as u16;
    let estimated_candidates = planned.matched_count as u64;
    let constraint = constraint_from_plan(planned);
    Ok(FilterStage::Filtered(PayloadFilterState {
        cache: p_cache,
        constraint,
        estimated_candidates,
        selectivity_bps,
    }))
}

fn constraint_from_plan(planned: PlannedFilter) -> FilterConstraint {
    match planned.plan {
        FilterExecutionPlan::PreFilterExact => {
            FilterConstraint::ExactIds(planned.into_sorted_ids())
        }
        FilterExecutionPlan::PostFilterIvfBitmap => {
            FilterConstraint::Bitmap(Arc::new(planned.into_bitset()))
        }
    }
}
