//! Branch-isolated Sparse + Dense Hybrid query strategy implementing [`QueryPlan`].

use super::{PreparedBranchScan, QueryPlan, RowVisitCtx, matches_payload_pred};
use crate::{
    engine::{
        branch_view::TableBranchViewExt,
        codec::to_vector_metric,
        hybrid::codec::{convert_payload_predicate, extract_payload_attrs, to_bm25_params},
        sparse::ops::merge_query_weights,
    },
    keys,
};
use contracts::table::{
    AttributeValue, ExecutionPath, FusionStrategy, HybridQueryReq, HybridQueryResp,
    HybridScoredItem, Item, QueryPlanInfo, SparseIndexSpec, SparseMetric, SparseTokenizerMode,
    TableId, TableKey, TableSchema, VectorIndexSpec,
};
use model::{Error, Result};
use std::collections::HashMap;
use vector::{
    LinearNorm, PayloadPredicate as VPayloadPredicate,
    sparse::{HybridFuseHit, bm25_idf, bm25_tf},
};
use volume::Snapshot;

type ExtractedSparseTerms = (u32, Vec<(u32, f32)>);

pub(super) struct HybridPlan;

pub(super) struct HybridPrepared<'a> {
    req: &'a HybridQueryReq,
    dense_spec: Option<&'a VectorIndexSpec>,
    sparse_spec: Option<&'a SparseIndexSpec>,
    v_pred: Option<VPayloadPredicate>,
}

pub(super) struct HybridState {
    rows: Vec<(TableKey, Item)>,
    matched_indices: Vec<usize>,
}

impl QueryPlan for HybridPlan {
    type Request = HybridQueryReq;
    type Response = HybridQueryResp;
    type Prepared<'a> = HybridPrepared<'a>;
    type State = HybridState;

    fn validate_req(req: &HybridQueryReq) -> Result<()> {
        req.validate()
    }

    fn table_id(req: &HybridQueryReq) -> TableId {
        req.table_id
    }

    fn consistent_read(req: &HybridQueryReq) -> bool {
        req.consistent_read
    }

    fn prepare<'a>(
        &self,
        _snap: &Snapshot,
        schema: &'a TableSchema,
        req: &'a HybridQueryReq,
    ) -> Result<PreparedBranchScan<Self::Prepared<'a>, Self::State>> {
        let dense_spec =
            req.dense_index
                .as_deref()
                .map(|name| {
                    schema.vector_indexes.iter().find(|v| v.name == name).ok_or(
                        Error::InvalidArgument("vector index not found in table".into()),
                    )
                })
                .transpose()?;
        if let (Some(vidx), Some(vec)) = (dense_spec, &req.dense_vector)
            && vec.len() != vidx.dimension as usize
        {
            return Err(Error::InvalidArgument(
                "dense query vector dimension mismatches vector index".into(),
            ));
        }
        let sparse_spec =
            req.sparse_index
                .as_deref()
                .map(|name| {
                    schema.sparse_indexes.iter().find(|s| s.name == name).ok_or(
                        Error::InvalidArgument("sparse index not found in table".into()),
                    )
                })
                .transpose()?;
        let v_pred = req
            .payload_filter
            .as_ref()
            .map(|p| convert_payload_predicate(p, schema))
            .transpose()?;
        let row_pfx = keys::row_prefix(req.table_id)?;
        let row_end = keys::prefix_end(&row_pfx);
        Ok(PreparedBranchScan {
            scan_start: row_pfx,
            scan_end: row_end,
            prepared: HybridPrepared {
                req,
                dense_spec,
                sparse_spec,
                v_pred,
            },
            state: HybridState {
                rows: Vec::new(),
                matched_indices: Vec::new(),
            },
        })
    }

    fn visit_row(
        &self,
        row: RowVisitCtx<'_>,
        prepared: &Self::Prepared<'_>,
        state: &mut Self::State,
    ) -> Result<()> {
        let item = row.view.decode_row(row.snap, row.slab, row.raw_val)?;
        let idx = state.rows.len();
        let matched = match &prepared.v_pred {
            Some(pred) => {
                let attrs = extract_payload_attrs(&item, row.schema)?;
                matches_payload_pred(&attrs, pred)
            }
            None => true,
        };
        state.rows.push((row.key, item));
        if matched {
            state.matched_indices.push(idx);
        }
        Ok(())
    }

    fn finish(
        self,
        _schema: &TableSchema,
        prepared: Self::Prepared<'_>,
        state: Self::State,
    ) -> Result<HybridQueryResp> {
        let req = prepared.req;
        let dense_active = prepared.dense_spec.is_some() && req.dense_vector.is_some();
        let sparse_active = prepared.sparse_spec.is_some()
            && (req.text_query.is_some() || req.sparse_vector.is_some());
        let leg_k = req.top_k.saturating_mul(2).clamp(req.top_k, 1024);

        let mut dense_hits: Vec<(u64, f32)> = Vec::new();
        if let (Some(vidx), Some(qvec)) = (prepared.dense_spec, req.dense_vector.as_deref()) {
            let metric = to_vector_metric(vidx.metric);
            for &idx in &state.matched_indices {
                let (_, item) = &state.rows[idx];
                if let Some(AttributeValue::V(v)) = item.get(&vidx.vector_attr)
                    && v.len() == vidx.dimension as usize
                {
                    dense_hits.push((idx as u64, metric.distance(qvec, v)));
                }
            }
            dense_hits.sort_by(|a, b| a.1.total_cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
            dense_hits.truncate(leg_k);
        }

        let sparse_hits = match prepared.sparse_spec {
            Some(s_spec) if sparse_active => score_branch_sparse(
                s_spec,
                &state.rows,
                &state.matched_indices,
                req.text_query.as_deref(),
                req.sparse_vector.as_deref(),
                leg_k,
            )?,
            _ => Vec::new(),
        };

        let fused = fuse_branch_results(
            dense_active,
            sparse_active,
            &dense_hits,
            &sparse_hits,
            req.fusion,
            req.top_k,
        );
        let items = fused
            .into_iter()
            .filter_map(|hit| {
                let (key, item) = state.rows.get(hit.id as usize)?;
                Some(HybridScoredItem {
                    key: key.clone(),
                    item: req.include_item.then(|| item.clone()),
                    score: hit.score,
                    dense_rank: hit.dense_rank,
                    sparse_rank: hit.sparse_rank,
                })
            })
            .collect();

        let execution_path = match (dense_active, sparse_active, req.fusion) {
            (true, true, FusionStrategy::Rrf { .. }) => ExecutionPath::HybridRrf,
            (true, true, FusionStrategy::WeightedLinear { .. }) => ExecutionPath::HybridLinear,
            (true, false, _) => ExecutionPath::DenseOnly,
            (false, true, _) => ExecutionPath::SparseWand,
            (false, false, _) => ExecutionPath::DenseOnly,
        };
        let plan = req.explain.then_some(QueryPlanInfo {
            execution_path,
            estimated_candidates: state.matched_indices.len() as u64,
            selectivity_bps: if state.rows.is_empty() {
                10_000
            } else {
                ((state.matched_indices.len() * 10_000) / state.rows.len()).min(10_000) as u16
            },
        });
        Ok(HybridQueryResp { items, plan })
    }
}

fn score_branch_sparse(
    spec: &SparseIndexSpec,
    all_rows: &[(TableKey, Item)],
    matched_indices: &[usize],
    text_query: Option<&str>,
    sparse_vector: Option<&[(u32, f32)]>,
    leg_k: usize,
) -> Result<Vec<(u64, f32)>> {
    let mut raw_q = Vec::new();
    if let Some(text) = text_query {
        for (tid, qtf) in vector::tokenize_unicode_cjk(text) {
            raw_q.push((tid, qtf as f32));
        }
    }
    if let Some(sv) = sparse_vector {
        raw_q.extend_from_slice(sv);
    }
    let q_terms = merge_query_weights(raw_q)?;
    if q_terms.is_empty() {
        return Ok(Vec::new());
    }

    let mut total_dl = 0u64;
    let mut doc_count = 0u64;
    let mut df_map: HashMap<u32, u64> = HashMap::new();
    for (_, item) in all_rows {
        if let Some((dl, terms)) = extract_item_sparse(spec, item)? {
            doc_count += 1;
            total_dl = total_dl.saturating_add(u64::from(dl));
            for (tid, _) in terms {
                *df_map.entry(tid).or_insert(0) += 1;
            }
        }
    }
    if doc_count == 0 {
        return Ok(Vec::new());
    }
    let avg_dl = (total_dl as f64 / doc_count as f64).max(1.0) as f32;
    let params = to_bm25_params(spec.metric)?;

    let mut scored: Vec<(u64, f32)> = Vec::new();
    for &idx in matched_indices {
        let (_, item) = &all_rows[idx];
        let Some((dl, terms)) = extract_item_sparse(spec, item)? else {
            continue;
        };
        let mut score = 0.0f32;
        for &(q_tid, q_w) in &q_terms {
            if let Some(&(_, tf)) = terms.iter().find(|&&(tid, _)| tid == q_tid) {
                score += match spec.metric {
                    SparseMetric::Bm25 { .. } => {
                        let df = df_map.get(&q_tid).copied().unwrap_or(0);
                        q_w * bm25_idf(df, doc_count) * bm25_tf(tf, dl as f32, avg_dl, params)
                    }
                    SparseMetric::DotProduct => q_w * tf,
                };
            }
        }
        if score > 0.0 {
            scored.push((idx as u64, score));
        }
    }
    scored.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    scored.truncate(leg_k);
    Ok(scored)
}

fn extract_item_sparse(
    spec: &SparseIndexSpec,
    item: &Item,
) -> Result<Option<ExtractedSparseTerms>> {
    let Some(val) = item.get(&spec.attribute) else {
        return Ok(None);
    };
    match (spec.tokenizer, val) {
        (SparseTokenizerMode::UnicodeWordCjk2Gram, AttributeValue::S(text)) => {
            let (tf_pairs, total_tokens) = vector::tokenize_for_bm25(text);
            let terms = tf_pairs
                .into_iter()
                .map(|(tid, tf)| (tid, tf as f32))
                .collect();
            Ok(Some((total_tokens.max(1), terms)))
        }
        (SparseTokenizerMode::PreTokenizedSparse, AttributeValue::SparseVector(sv)) => {
            let terms = merge_query_weights(sv.iter().copied())?;
            let term_len = model::binary::checked_u32_len(terms.len(), "sparse terms")?.max(1);
            Ok(Some((term_len, terms)))
        }
        _ => Err(Error::InvalidArgument(
            "sparse attribute type does not match SparseIndexSpec tokenizer mode".into(),
        )),
    }
}

fn fuse_branch_results(
    dense_active: bool,
    sparse_active: bool,
    dense_hits: &[(u64, f32)],
    sparse_hits: &[(u64, f32)],
    fusion: FusionStrategy,
    top_k: usize,
) -> Vec<HybridFuseHit> {
    match (dense_active, sparse_active) {
        (true, true) => match fusion {
            FusionStrategy::Rrf { k } => {
                vector::rrf_fuse_detailed(dense_hits, sparse_hits, k, top_k)
            }
            FusionStrategy::WeightedLinear {
                dense_weight,
                sparse_weight,
            } => vector::weighted_linear_fuse_with_norm(
                dense_hits,
                sparse_hits,
                dense_weight,
                sparse_weight,
                true,
                LinearNorm::MinMax,
                top_k,
            ),
        },
        (true, false) => dense_hits
            .iter()
            .take(top_k)
            .enumerate()
            .map(|(i, &(id, score))| HybridFuseHit {
                id,
                score,
                dense_rank: Some((i as u32).saturating_add(1)),
                sparse_rank: None,
            })
            .collect(),
        (false, true) => sparse_hits
            .iter()
            .take(top_k)
            .enumerate()
            .map(|(i, &(id, score))| HybridFuseHit {
                id,
                score,
                dense_rank: None,
                sparse_rank: Some((i as u32).saturating_add(1)),
            })
            .collect(),
        (false, false) => Vec::new(),
    }
}
