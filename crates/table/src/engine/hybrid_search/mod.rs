//! Composable hybrid search pipeline (`PayloadPreFilter` -> `DenseSpfresh` /
//! `SparseBlockMaxWand` / `MultiVectorMaxSim` -> `FusionStrategy` & conditional hydration)
//! with thread-local scratch buffer reuse.

mod branches;
mod fusion;

use self::{
    branches::{SearchBranch, execute_branch},
    fusion::{
        DenseBranchHits, FilterStage, HybridResponseContext, build_hybrid_plan_info,
        materialize_hybrid_response, materialize_multivec_items,
    },
};
use crate::engine::TableEngine;
use contracts::table::{
    ExecutionPath, HybridQueryReq, HybridQueryResp, MultiVectorQueryReq, MultiVectorQueryResp,
    QueryPlanInfo, SparseIndexSpec, TableSchema, VectorIndexSpec,
};
use model::{Error, Result};
use std::cell::RefCell;
use vector::{MultiVectorSearchScratch, WandSearchScratch};

pub(crate) struct HybridSearchScratch {
    pub(crate) wand: WandSearchScratch,
    pub(crate) multivec: MultiVectorSearchScratch,
    pub(crate) raw_q: Vec<(u32, f32)>,
    pub(crate) vec_buf: Vec<f32>,
}

impl HybridSearchScratch {
    fn new() -> Self {
        Self {
            wand: WandSearchScratch::new(),
            multivec: MultiVectorSearchScratch::new(),
            raw_q: Vec::new(),
            vec_buf: Vec::new(),
        }
    }
}

thread_local! {
    static HYBRID_SCRATCH: RefCell<HybridSearchScratch> = RefCell::new(HybridSearchScratch::new());
}

fn with_hybrid_scratch<R>(f: impl FnOnce(&mut HybridSearchScratch) -> Result<R>) -> Result<R> {
    HYBRID_SCRATCH.with(|cell| match cell.try_borrow_mut() {
        Ok(mut scratch) => f(&mut scratch),
        Err(_) => {
            let mut fallback = HybridSearchScratch::new();
            f(&mut fallback)
        }
    })
}

#[cfg(test)]
pub(crate) fn hybrid_scratch_reserved_bytes() -> (usize, usize) {
    HYBRID_SCRATCH.with(|cell| {
        cell.try_borrow().map_or((0, 0), |s| {
            (s.wand.reserved_bytes(), s.multivec.reserved_bytes())
        })
    })
}

impl TableEngine {
    pub(crate) fn hybrid_query_impl(&self, req: &HybridQueryReq) -> Result<HybridQueryResp> {
        req.validate()?;
        let (schema, snap) = if req.consistent_read {
            let schema = self.get_table_schema(req.table_id)?;
            self.bridge.read_fence(req.table_id, None)?;
            let snap = self.store.snapshot()?;
            (schema, snap)
        } else {
            let snap = self.store.snapshot()?;
            let schema = self.get_table_schema_from_snap(&snap, req.table_id)?;
            (schema, snap)
        };
        let dense_spec = req
            .dense_index
            .as_deref()
            .map(|name| find_vector_spec(&schema, name))
            .transpose()?;
        if let (Some(vidx), Some(vec)) = (dense_spec, &req.dense_vector)
            && vec.len() != vidx.dimension as usize
        {
            return Err(Error::InvalidArgument(
                "dense query vector dimension mismatches vector index",
            ));
        }
        let sparse_spec = req
            .sparse_index
            .as_deref()
            .map(|name| find_sparse_spec(&schema, name))
            .transpose()?;
        let dense_vec = req.dense_vector.as_deref();
        let dense_active = dense_spec.is_some() && dense_vec.is_some();
        let sparse_active =
            sparse_spec.is_some() && (req.text_query.is_some() || req.sparse_vector.is_some());
        let leg_k = req
            .top_k
            .saturating_mul(4)
            .clamp(64, contracts::table::MAX_VECTOR_TOP_K);
        let oversample = req
            .ef_search
            .map(|ef| (ef / req.top_k.max(1)).max(4))
            .unwrap_or(4);

        with_hybrid_scratch(|scratch| {
            let filter_stage = match &req.payload_filter {
                Some(predicate) => execute_branch(
                    self,
                    &snap,
                    req.table_id,
                    SearchBranch::PayloadPreFilter {
                        predicate,
                        schema: &schema,
                    },
                    &FilterStage::Unfiltered,
                    scratch,
                )?
                .into_prefilter(),
                None => FilterStage::Unfiltered,
            };

            if filter_stage.is_empty_exact() {
                let plan = build_hybrid_plan_info(
                    dense_active,
                    sparse_active,
                    req.fusion,
                    &filter_stage,
                    0,
                );
                self.record_vector_query(req.table_id);
                return Ok(HybridQueryResp {
                    items: Vec::new(),
                    plan: req.explain.then_some(plan),
                });
            }

            let dense_hits = match (dense_spec, dense_vec) {
                (Some(spec), Some(query)) => execute_branch(
                    self,
                    &snap,
                    req.table_id,
                    SearchBranch::DenseSpfresh {
                        spec,
                        query,
                        leg_k,
                        nprobe: req.nprobe,
                        oversample,
                        needs_doc_ids: sparse_active || filter_stage.is_filtered(),
                    },
                    &filter_stage,
                    scratch,
                )?
                .into_dense(),
                _ => DenseBranchHits::Empty,
            };

            let sparse_hits = match sparse_spec {
                Some(spec) if sparse_active => execute_branch(
                    self,
                    &snap,
                    req.table_id,
                    SearchBranch::SparseBlockMaxWand {
                        spec,
                        text_query: req.text_query.as_deref(),
                        sparse_vector: req.sparse_vector.as_deref(),
                        leg_k,
                    },
                    &filter_stage,
                    scratch,
                )?
                .into_sparse(),
                _ => Vec::new(),
            };

            let cand_count = dense_hits.len().max(sparse_hits.len());
            let plan = build_hybrid_plan_info(
                dense_active,
                sparse_active,
                req.fusion,
                &filter_stage,
                cand_count,
            );
            let items = materialize_hybrid_response(HybridResponseContext {
                engine: self,
                snap: &snap,
                req,
                dense_active,
                sparse_active,
                dense_hits,
                sparse_hits: &sparse_hits,
                p_cache: filter_stage.payload_cache(),
            })?;

            self.record_vector_query(req.table_id);
            Ok(HybridQueryResp {
                items,
                plan: req.explain.then_some(plan),
            })
        })
    }

    pub(crate) fn multi_vector_query_impl(
        &self,
        req: &MultiVectorQueryReq,
    ) -> Result<MultiVectorQueryResp> {
        req.validate()?;
        let (schema, snap) = if req.consistent_read {
            let schema = self.get_table_schema(req.table_id)?;
            self.bridge.read_fence(req.table_id, None)?;
            let snap = self.store.snapshot()?;
            (schema, snap)
        } else {
            let snap = self.store.snapshot()?;
            let schema = self.get_table_schema_from_snap(&snap, req.table_id)?;
            (schema, snap)
        };
        let mv_spec = schema
            .multi_vector_indexes
            .iter()
            .find(|m| m.name == req.index_name)
            .ok_or(Error::InvalidArgument(
                "multi-vector index not found in table",
            ))?;
        for tok in &req.query_vectors {
            if tok.len() != mv_spec.dimensions as usize {
                return Err(Error::InvalidArgument(
                    "multi-vector query token dimension mismatches index",
                ));
            }
        }
        with_hybrid_scratch(|scratch| {
            let filter_stage = match &req.payload_filter {
                Some(predicate) => execute_branch(
                    self,
                    &snap,
                    req.table_id,
                    SearchBranch::PayloadPreFilter {
                        predicate,
                        schema: &schema,
                    },
                    &FilterStage::Unfiltered,
                    scratch,
                )?
                .into_prefilter(),
                None => FilterStage::Unfiltered,
            };

            if filter_stage.is_empty_exact() {
                let plan = QueryPlanInfo {
                    execution_path: ExecutionPath::MultiVectorMaxSim,
                    estimated_candidates: 0,
                    selectivity_bps: filter_stage.selectivity_bps(),
                };
                self.record_vector_query(req.table_id);
                return Ok(MultiVectorQueryResp {
                    items: Vec::new(),
                    plan: req.explain.then_some(plan),
                });
            }

            let (ranked, index_len) = execute_branch(
                self,
                &snap,
                req.table_id,
                SearchBranch::MultiVectorMaxSim {
                    spec: mv_spec,
                    query_vectors: &req.query_vectors,
                    top_k: req.top_k,
                },
                &filter_stage,
                scratch,
            )?
            .into_multivec();

            let plan = QueryPlanInfo {
                execution_path: ExecutionPath::MultiVectorMaxSim,
                estimated_candidates: filter_stage
                    .estimated_candidates()
                    .unwrap_or(index_len as u64),
                selectivity_bps: filter_stage.selectivity_bps(),
            };
            let items = materialize_multivec_items(
                self,
                &snap,
                req.table_id,
                &ranked,
                req.include_item,
                filter_stage.payload_cache(),
            )?;

            self.record_vector_query(req.table_id);
            Ok(MultiVectorQueryResp {
                items,
                plan: req.explain.then_some(plan),
            })
        })
    }
}

fn find_vector_spec<'a>(schema: &'a TableSchema, name: &str) -> Result<&'a VectorIndexSpec> {
    schema
        .vector_indexes
        .iter()
        .find(|v| v.name == name)
        .ok_or(Error::InvalidArgument("vector index not found in table"))
}

fn find_sparse_spec<'a>(schema: &'a TableSchema, name: &str) -> Result<&'a SparseIndexSpec> {
    schema
        .sparse_indexes
        .iter()
        .find(|s| s.name == name)
        .ok_or(Error::InvalidArgument("sparse index not found in table"))
}
