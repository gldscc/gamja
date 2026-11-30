//! Composable hybrid search pipeline (`PayloadPreFilter` -> `DenseSpfresh` /
//! `SparseBlockMaxWand` / `MultiVectorMaxSim` -> `FusionStrategy` & conditional hydration)
//! with thread-local scratch buffer reuse.

mod branches;
mod fusion;

use self::{
    branches::{BranchOutput, SearchBranch, execute_branch},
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
        Self::with_vec_buf(Vec::new())
    }

    fn with_vec_buf(vec_buf: Vec<f32>) -> Self {
        Self {
            wand: WandSearchScratch::new(),
            multivec: MultiVectorSearchScratch::new(),
            raw_q: Vec::new(),
            vec_buf,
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
        self.hybrid_query_with_mode(req, true)
    }

    fn hybrid_query_with_mode(
        &self,
        req: &HybridQueryReq,
        parallel_legs: bool,
    ) -> Result<HybridQueryResp> {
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

            let (dense_hits, sparse_hits) = execute_dense_and_sparse(
                self,
                &snap,
                HybridLegsInput {
                    table_id: req.table_id,
                    dense_spec,
                    dense_vec,
                    sparse_spec,
                    text_query: req.text_query.as_deref(),
                    sparse_vector: req.sparse_vector.as_deref(),
                    leg_k,
                    nprobe: req.nprobe,
                    oversample,
                    needs_doc_ids: sparse_active || filter_stage.is_filtered(),
                },
                &filter_stage,
                scratch,
                parallel_legs && dense_active && sparse_active,
            )?;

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

struct HybridLegsInput<'a> {
    table_id: contracts::table::TableId,
    dense_spec: Option<&'a VectorIndexSpec>,
    dense_vec: Option<&'a [f32]>,
    sparse_spec: Option<&'a SparseIndexSpec>,
    text_query: Option<&'a str>,
    sparse_vector: Option<&'a [(u32, f32)]>,
    leg_k: usize,
    nprobe: Option<usize>,
    oversample: usize,
    needs_doc_ids: bool,
}

fn execute_dense_and_sparse(
    engine: &TableEngine,
    snap: &volume::Snapshot,
    input: HybridLegsInput<'_>,
    filter_stage: &FilterStage,
    scratch: &mut HybridSearchScratch,
    parallel: bool,
) -> Result<(DenseBranchHits, Vec<(u64, f32)>)> {
    let sparse_active = input.text_query.is_some() || input.sparse_vector.is_some();
    if parallel
        && let (Some(d_spec), Some(d_query), Some(s_spec)) =
            (input.dense_spec, input.dense_vec, input.sparse_spec)
        && sparse_active
    {
        let mut dense_scratch =
            HybridSearchScratch::with_vec_buf(std::mem::take(&mut scratch.vec_buf));
        let (dense_res, sparse_res) = std::thread::scope(|scope| {
            let dense_handle = scope.spawn(|| {
                execute_branch(
                    engine,
                    snap,
                    input.table_id,
                    SearchBranch::DenseSpfresh {
                        spec: d_spec,
                        query: d_query,
                        leg_k: input.leg_k,
                        nprobe: input.nprobe,
                        oversample: input.oversample,
                        needs_doc_ids: input.needs_doc_ids,
                    },
                    filter_stage,
                    &mut dense_scratch,
                )
                .map(BranchOutput::into_dense)
            });
            let sparse_res = execute_branch(
                engine,
                snap,
                input.table_id,
                SearchBranch::SparseBlockMaxWand {
                    spec: s_spec,
                    text_query: input.text_query,
                    sparse_vector: input.sparse_vector,
                    leg_k: input.leg_k,
                },
                filter_stage,
                scratch,
            )
            .map(BranchOutput::into_sparse);
            let dense_res = dense_handle.join().unwrap_or_else(|_| {
                Err(Error::Corruption(
                    "hybrid dense search worker thread panicked".into(),
                ))
            });
            (dense_res, sparse_res)
        });
        scratch.vec_buf = dense_scratch.vec_buf;
        return Ok((dense_res?, sparse_res?));
    }

    let dense_hits = match (input.dense_spec, input.dense_vec) {
        (Some(spec), Some(query)) => execute_branch(
            engine,
            snap,
            input.table_id,
            SearchBranch::DenseSpfresh {
                spec,
                query,
                leg_k: input.leg_k,
                nprobe: input.nprobe,
                oversample: input.oversample,
                needs_doc_ids: input.needs_doc_ids,
            },
            filter_stage,
            scratch,
        )?
        .into_dense(),
        _ => DenseBranchHits::Empty,
    };

    let sparse_hits = match input.sparse_spec {
        Some(spec) if sparse_active => execute_branch(
            engine,
            snap,
            input.table_id,
            SearchBranch::SparseBlockMaxWand {
                spec,
                text_query: input.text_query,
                sparse_vector: input.sparse_vector,
                leg_k: input.leg_k,
            },
            filter_stage,
            scratch,
        )?
        .into_sparse(),
        _ => Vec::new(),
    };

    Ok((dense_hits, sparse_hits))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workers::SpfreshMaintainer;
    use contracts::table::{
        AttributeType, AttributeValue, BatchWriteOp, BatchWriteReq, BatchWriteTableOps,
        DistanceMetric, FusionStrategy, KeyAttribute, KeySchema, PayloadFieldType,
        PayloadIndexSpec, PayloadPredicate, PayloadValue, ProvisionedThroughput, QuantizationKind,
        SparseMetric, SparseTokenizerMode, TableId, TablePort,
    };
    use std::{collections::BTreeMap, sync::Arc};
    use volume::{Limits, Store, device::Group};

    #[test]
    fn parallel_dense_and_sparse_matches_sequential_output_exactly() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let group = Group::create_image(dir.path().join("hybrid-parity.img"), 32 << 20)?;
        let store = Arc::new(Store::new(group, Limits::default())?);
        let engine = TableEngine::new(store);
        let tid = TableId(901);
        let schema = TableSchema {
            id: tid,
            name: "hybrid-parity".to_owned(),
            key_schema: KeySchema {
                partition_key: KeyAttribute {
                    name: "pk".to_owned(),
                    kind: AttributeType::String,
                },
                sort_key: Some(KeyAttribute {
                    name: "sk".to_owned(),
                    kind: AttributeType::Number,
                }),
            },
            lsis: Vec::new(),
            gsis: Vec::new(),
            vector_indexes: vec![VectorIndexSpec {
                name: "dense_idx".to_owned(),
                vector_attr: "emb".to_owned(),
                dimension: 4,
                metric: DistanceMetric::Cosine,
                quantization: QuantizationKind::RaBitQ4,
                nlist: 4,
            }],
            sparse_indexes: vec![
                SparseIndexSpec {
                    name: "bm25_idx".to_owned(),
                    attribute: "body".to_owned(),
                    metric: SparseMetric::Bm25 {
                        k1_millis: 1200,
                        b_millis: 750,
                    },
                    tokenizer: SparseTokenizerMode::UnicodeWordCjk2Gram,
                },
                SparseIndexSpec {
                    name: "splade_idx".to_owned(),
                    attribute: "sv".to_owned(),
                    metric: SparseMetric::DotProduct,
                    tokenizer: SparseTokenizerMode::PreTokenizedSparse,
                },
            ],
            payload_indexes: vec![PayloadIndexSpec {
                name: "p_cat".to_owned(),
                attribute: "category".to_owned(),
                field_type: PayloadFieldType::Keyword,
            }],
            multi_vector_indexes: Vec::new(),
            throughput: ProvisionedThroughput::default(),
            ttl: None,
            created_at_ms: 1_700_000_000_000,
        };
        engine.create_table(&schema)?;

        for batch_start in (0..220usize).step_by(20) {
            let ops = (batch_start..batch_start + 20)
                .map(|i| {
                    let is_needle = i < 3;
                    let angle = (i as f32) * 0.025;
                    let cat = if is_needle { "needle" } else { "haystack" };
                    let body = if is_needle {
                        "alpha rare needle signal"
                    } else if i % 2 == 0 {
                        "alpha common haystack document"
                    } else {
                        "beta common haystack archive"
                    };
                    let mut item = BTreeMap::new();
                    item.insert("pk".to_owned(), AttributeValue::S("p".to_owned()));
                    item.insert("sk".to_owned(), AttributeValue::N(i.to_string()));
                    item.insert(
                        "emb".to_owned(),
                        AttributeValue::V(vec![angle.cos(), angle.sin(), 0.1, 0.0]),
                    );
                    item.insert("body".to_owned(), AttributeValue::S(body.to_owned()));
                    item.insert(
                        "sv".to_owned(),
                        AttributeValue::SparseVector(vec![(1, 1.0 + (i as f32) * 0.01), (7, 0.5)]),
                    );
                    item.insert("category".to_owned(), AttributeValue::S(cat.to_owned()));
                    BatchWriteOp::Put(item)
                })
                .collect();
            engine.batch_write(&BatchWriteReq {
                tables: vec![BatchWriteTableOps { table_id: tid, ops }],
            })?;
        }

        // Compact first 220 docs into SPFresh, then add 2 uncompacted vec_delta docs.
        SpfreshMaintainer::new(&engine).maintain_once(tid, "dense_idx")?;
        let mut extra_ops = Vec::new();
        for i in 220..222usize {
            let mut item = BTreeMap::new();
            item.insert("pk".to_owned(), AttributeValue::S("p".to_owned()));
            item.insert("sk".to_owned(), AttributeValue::N(i.to_string()));
            item.insert(
                "emb".to_owned(),
                AttributeValue::V(vec![0.99, 0.01, 0.1, 0.0]),
            );
            item.insert(
                "body".to_owned(),
                AttributeValue::S("alpha delta needle signal".to_owned()),
            );
            item.insert(
                "sv".to_owned(),
                AttributeValue::SparseVector(vec![(1, 2.5), (7, 1.5)]),
            );
            item.insert(
                "category".to_owned(),
                AttributeValue::S("needle".to_owned()),
            );
            extra_ops.push(BatchWriteOp::Put(item));
        }
        engine.batch_write(&BatchWriteReq {
            tables: vec![BatchWriteTableOps {
                table_id: tid,
                ops: extra_ops,
            }],
        })?;

        let requests = [
            // Unfiltered RRF (SPFresh + vec_delta + BM25)
            HybridQueryReq {
                table_id: tid,
                dense_index: Some("dense_idx".into()),
                dense_vector: Some(vec![1.0, 0.0, 0.1, 0.0]),
                sparse_index: Some("bm25_idx".into()),
                sparse_vector: None,
                text_query: Some("alpha needle".into()),
                fusion: FusionStrategy::Rrf { k: 60 },
                payload_filter: None,
                top_k: 10,
                nprobe: Some(4),
                ef_search: None,
                consistent_read: false,
                include_item: true,
                explain: true,
            },
            // Unfiltered WeightedLinear (SPFresh + vec_delta + PreTokenizedSparse)
            HybridQueryReq {
                table_id: tid,
                dense_index: Some("dense_idx".into()),
                dense_vector: Some(vec![0.8, 0.6, 0.1, 0.0]),
                sparse_index: Some("splade_idx".into()),
                sparse_vector: Some(vec![(1, 1.0), (7, 0.5)]),
                text_query: None,
                fusion: FusionStrategy::WeightedLinear {
                    dense_weight: 0.6,
                    sparse_weight: 0.4,
                },
                payload_filter: None,
                top_k: 8,
                nprobe: Some(4),
                ef_search: None,
                consistent_read: false,
                include_item: false,
                explain: true,
            },
            // PreFilterExact (exercises scratch.vec_buf in dense leg alongside scratch.wand in sparse leg)
            HybridQueryReq {
                table_id: tid,
                dense_index: Some("dense_idx".into()),
                dense_vector: Some(vec![1.0, 0.0, 0.1, 0.0]),
                sparse_index: Some("bm25_idx".into()),
                sparse_vector: None,
                text_query: Some("needle".into()),
                fusion: FusionStrategy::Rrf { k: 60 },
                payload_filter: Some(PayloadPredicate::Eq {
                    attribute: "category".into(),
                    value: PayloadValue::Keyword("needle".into()),
                }),
                top_k: 5,
                nprobe: Some(4),
                ef_search: None,
                consistent_read: false,
                include_item: true,
                explain: true,
            },
            // PostFilterIvfBitmap
            HybridQueryReq {
                table_id: tid,
                dense_index: Some("dense_idx".into()),
                dense_vector: Some(vec![1.0, 0.0, 0.1, 0.0]),
                sparse_index: Some("bm25_idx".into()),
                sparse_vector: None,
                text_query: Some("alpha common".into()),
                fusion: FusionStrategy::Rrf { k: 60 },
                payload_filter: Some(PayloadPredicate::Eq {
                    attribute: "category".into(),
                    value: PayloadValue::Keyword("haystack".into()),
                }),
                top_k: 10,
                nprobe: Some(4),
                ef_search: None,
                consistent_read: false,
                include_item: true,
                explain: true,
            },
        ];

        for (idx, req) in requests.iter().enumerate() {
            let seq = engine.hybrid_query_with_mode(req, false)?;
            let par = engine.hybrid_query_with_mode(req, true)?;
            assert!(!seq.items.is_empty(), "case {idx} should return hits");
            assert_eq!(
                par, seq,
                "parallel hybrid execution diverged from sequential on case {idx}"
            );
        }

        // Confirm calling-thread scratch retained capacity for both WAND and dense prefilter.
        let (wand_bytes, _) = hybrid_scratch_reserved_bytes();
        assert!(wand_bytes > 0, "WandSearchScratch should retain capacity");
        Ok(())
    }
}
