//! Branch-isolated Dense Vector, Sparse/Hybrid, and ColBERT Multi-Vector queries.

use crate::{
    engine::{
        TableEngine,
        branch_view::{
            ResolvedBranchView, is_main_latest_context, is_main_latest_selector,
            selector_from_context,
        },
        codec::to_vector_metric,
        hybrid_codec::{convert_payload_predicate, extract_payload_attrs, to_bm25_params},
        projection::{enforce_split_range_snapshot, key_matches_partition},
        sparse_ops::merge_query_weights,
    },
    expr::CompiledFilter,
    keys,
};
use contracts::{
    branch::BranchSelector,
    table::{
        AttributeValue, ExecutionPath, FusionStrategy, HybridQueryReq, HybridQueryResp,
        HybridScoredItem, Item, MultiVectorQueryReq, MultiVectorQueryResp, QueryPlanInfo,
        SparseIndexSpec, SparseMetric, SparseTokenizerMode, TableBranchContext, TableKey,
        VectorQueryReq, VectorQueryResp, VectorSearchHit,
    },
};
use model::{Error, Result};
use std::collections::HashMap;
use vector::{
    LinearNorm, PayloadPredicate as VPayloadPredicate, PayloadQueryValue as VPayloadQueryValue,
    PayloadValue as VPayloadValue,
    sparse::{HybridFuseHit, bm25_idf, bm25_tf},
};
use volume::Snapshot;

impl TableEngine {
    pub fn vector_query_branch(
        &self,
        req: &VectorQueryReq,
        ctx: Option<&TableBranchContext>,
    ) -> Result<VectorQueryResp> {
        if is_main_latest_context(ctx) {
            return self.vector_query_impl(req);
        }
        let sel = ctx.map(selector_from_context).unwrap_or_default();
        self.vector_query_selector(req, Some(&sel))
    }

    pub fn vector_query_selector(
        &self,
        req: &VectorQueryReq,
        selector: Option<&BranchSelector>,
    ) -> Result<VectorQueryResp> {
        if is_main_latest_selector(selector) {
            return self.vector_query_impl(req);
        }
        let sel = selector.ok_or(Error::InvalidArgument("missing selector"))?;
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
        let target_pk = req
            .partition_key
            .as_ref()
            .map(|pk| pk.as_key_scalar(schema.key_schema.partition_key.kind))
            .transpose()?;
        if req.consistent_read {
            let pk_bytes = target_pk
                .as_ref()
                .map(|pk| pk.encode_order_key())
                .transpose()?;
            self.bridge.read_fence(req.table_id, pk_bytes.as_deref())?;
        }
        let filter = req
            .filter
            .as_ref()
            .map(CompiledFilter::compile)
            .transpose()?;
        let snap = self.store.snapshot()?;
        let view = ResolvedBranchView::open(&snap, sel)?;
        if let Some(pk) = target_pk.as_ref() {
            enforce_split_range_snapshot(&snap, req.table_id, pk)?;
        }

        let metric = to_vector_metric(vidx.metric);
        let (scan_start, scan_end) = match &target_pk {
            Some(pk) => {
                let p = keys::row_pk_prefix(req.table_id, pk)?;
                let e = keys::prefix_end(&p);
                (p, e)
            }
            None => {
                let p = keys::row_prefix(req.table_id)?;
                let e = keys::prefix_end(&p);
                (p, e)
            }
        };

        let mut scored: Vec<(f32, TableKey, Item)> = Vec::new();
        view.scan_merged_range(
            &snap,
            &scan_start,
            scan_end.as_deref(),
            None,
            true,
            |k, v| {
                let key = keys::decode_row_key(req.table_id, k)?;
                if let Some(pk_filter) = &req.partition_key
                    && !key_matches_partition(
                        &key.pk,
                        pk_filter,
                        schema.key_schema.partition_key.kind,
                    )?
                {
                    return Ok(true);
                }
                let item = view.decode_row(&snap, v)?;
                if let Some(f) = &filter
                    && !f.eval(&item)?
                {
                    return Ok(true);
                }
                let Some(AttributeValue::V(vec)) = item.get(&vidx.vector_attr) else {
                    return Ok(true);
                };
                if vec.len() != vidx.dimension as usize {
                    return Ok(true);
                }
                let score = metric.distance(&req.vector, vec);
                scored.push((score, key, item));
                Ok(true)
            },
        )?;

        scored.sort_by(|a, b| a.0.total_cmp(&b.0).then_with(|| cmp_table_key(&a.1, &b.1)));
        scored.truncate(req.top_k);
        let hits = scored
            .into_iter()
            .map(|(score, key, mut item)| {
                let out_item = if req.include_item {
                    if !req.include_vector {
                        item.remove(&vidx.vector_attr);
                    }
                    Some(item)
                } else {
                    None
                };
                VectorSearchHit {
                    key,
                    item: out_item,
                    score,
                }
            })
            .collect();

        self.record_vector_query(req.table_id);
        Ok(VectorQueryResp {
            hits,
            probed_lists: 0,
        })
    }

    pub fn hybrid_query_branch(
        &self,
        req: &HybridQueryReq,
        ctx: Option<&TableBranchContext>,
    ) -> Result<HybridQueryResp> {
        if is_main_latest_context(ctx) {
            return self.hybrid_query_impl(req);
        }
        let sel = ctx.map(selector_from_context).unwrap_or_default();
        self.hybrid_query_selector(req, Some(&sel))
    }

    pub fn hybrid_query_selector(
        &self,
        req: &HybridQueryReq,
        selector: Option<&BranchSelector>,
    ) -> Result<HybridQueryResp> {
        if is_main_latest_selector(selector) {
            return self.hybrid_query_impl(req);
        }
        let sel = selector.ok_or(Error::InvalidArgument("missing selector"))?;
        req.validate()?;
        let snap = self.store.snapshot()?;
        if req.consistent_read {
            self.bridge.read_fence(req.table_id, None)?;
        }
        let schema = self.get_table_schema_from_snap(&snap, req.table_id)?;
        let dense_spec = req
            .dense_index
            .as_deref()
            .map(|name| {
                schema
                    .vector_indexes
                    .iter()
                    .find(|v| v.name == name)
                    .ok_or(Error::InvalidArgument("vector index not found in table"))
            })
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
            .map(|name| {
                schema
                    .sparse_indexes
                    .iter()
                    .find(|s| s.name == name)
                    .ok_or(Error::InvalidArgument("sparse index not found in table"))
            })
            .transpose()?;
        let v_pred = req
            .payload_filter
            .as_ref()
            .map(|p| convert_payload_predicate(p, &schema))
            .transpose()?;

        let view = ResolvedBranchView::open(&snap, sel)?;
        let rows = collect_merged_rows(&snap, &view, req.table_id)?;

        let mut filtered_rows: Vec<(usize, &TableKey, &Item)> = Vec::new();
        for (idx, (key, item)) in rows.iter().enumerate() {
            if let Some(pred) = &v_pred {
                let attrs = extract_payload_attrs(item, &schema)?;
                if !matches_payload_pred(&attrs, pred) {
                    continue;
                }
            }
            filtered_rows.push((idx, key, item));
        }

        let dense_active = dense_spec.is_some() && req.dense_vector.is_some();
        let sparse_active =
            sparse_spec.is_some() && (req.text_query.is_some() || req.sparse_vector.is_some());
        let leg_k = req.top_k.saturating_mul(2).clamp(req.top_k, 1024);

        let mut dense_hits: Vec<(u64, f32)> = Vec::new();
        if let (Some(vidx), Some(qvec)) = (dense_spec, req.dense_vector.as_deref()) {
            let metric = to_vector_metric(vidx.metric);
            for &(idx, _, item) in &filtered_rows {
                if let Some(AttributeValue::V(v)) = item.get(&vidx.vector_attr)
                    && v.len() == vidx.dimension as usize
                {
                    dense_hits.push((idx as u64, metric.distance(qvec, v)));
                }
            }
            dense_hits.sort_by(|a, b| a.1.total_cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
            dense_hits.truncate(leg_k);
        }

        let mut sparse_hits: Vec<(u64, f32)> = Vec::new();
        if let Some(s_spec) = sparse_spec
            && sparse_active
        {
            sparse_hits = score_branch_sparse(
                s_spec,
                &rows,
                &filtered_rows,
                req.text_query.as_deref(),
                req.sparse_vector.as_deref(),
                leg_k,
            )?;
        }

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
                let (key, item) = rows.get(hit.id as usize)?;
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
            estimated_candidates: filtered_rows.len() as u64,
            selectivity_bps: if rows.is_empty() {
                10_000
            } else {
                ((filtered_rows.len() * 10_000) / rows.len()).min(10_000) as u16
            },
        });
        self.record_vector_query(req.table_id);
        Ok(HybridQueryResp { items, plan })
    }

    pub fn multi_vector_query_branch(
        &self,
        req: &MultiVectorQueryReq,
        ctx: Option<&TableBranchContext>,
    ) -> Result<MultiVectorQueryResp> {
        if is_main_latest_context(ctx) {
            return self.multi_vector_query_impl(req);
        }
        let sel = ctx.map(selector_from_context).unwrap_or_default();
        self.multi_vector_query_selector(req, Some(&sel))
    }

    pub fn multi_vector_query_selector(
        &self,
        req: &MultiVectorQueryReq,
        selector: Option<&BranchSelector>,
    ) -> Result<MultiVectorQueryResp> {
        if is_main_latest_selector(selector) {
            return self.multi_vector_query_impl(req);
        }
        let sel = selector.ok_or(Error::InvalidArgument("missing selector"))?;
        req.validate()?;
        let snap = self.store.snapshot()?;
        if req.consistent_read {
            self.bridge.read_fence(req.table_id, None)?;
        }
        let schema = self.get_table_schema_from_snap(&snap, req.table_id)?;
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
        let v_pred = req
            .payload_filter
            .as_ref()
            .map(|p| convert_payload_predicate(p, &schema))
            .transpose()?;
        let view = ResolvedBranchView::open(&snap, sel)?;
        let rows = collect_merged_rows(&snap, &view, req.table_id)?;
        let metric = to_vector_metric(mv_spec.metric);
        let q_refs: Vec<&[f32]> = req.query_vectors.iter().map(Vec::as_slice).collect();

        let mut scored: Vec<(f32, TableKey, Item)> = Vec::new();
        let mut candidates = 0u64;
        for (key, item) in &rows {
            if let Some(pred) = &v_pred {
                let attrs = extract_payload_attrs(item, &schema)?;
                if !matches_payload_pred(&attrs, pred) {
                    continue;
                }
            }
            candidates += 1;
            let Some(AttributeValue::MultiVector(doc_tokens)) = item.get(&mv_spec.attribute) else {
                continue;
            };
            let d_refs: Vec<&[f32]> = doc_tokens.iter().map(Vec::as_slice).collect();
            let sim = vector::max_sim_metric_exact(&q_refs, &d_refs, metric)?;
            scored.push((sim, key.clone(), item.clone()));
        }

        scored.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| cmp_table_key(&a.1, &b.1)));
        scored.truncate(req.top_k);
        let items = scored
            .into_iter()
            .map(|(score, key, item)| VectorSearchHit {
                key,
                item: req.include_item.then_some(item),
                score,
            })
            .collect();
        let plan = req.explain.then_some(QueryPlanInfo {
            execution_path: ExecutionPath::MultiVectorMaxSim,
            estimated_candidates: candidates,
            selectivity_bps: if rows.is_empty() {
                10_000
            } else {
                ((candidates as usize * 10_000) / rows.len()).min(10_000) as u16
            },
        });
        self.record_vector_query(req.table_id);
        Ok(MultiVectorQueryResp { items, plan })
    }
}

fn collect_merged_rows(
    snap: &Snapshot,
    view: &ResolvedBranchView,
    table_id: contracts::table::TableId,
) -> Result<Vec<(TableKey, Item)>> {
    let row_pfx = keys::row_prefix(table_id)?;
    let row_end = keys::prefix_end(&row_pfx);
    let mut rows = Vec::new();
    view.scan_merged_range(snap, &row_pfx, row_end.as_deref(), None, true, |k, v| {
        let key = keys::decode_row_key(table_id, k)?;
        let item = view.decode_row(snap, v)?;
        rows.push((key, item));
        Ok(true)
    })?;
    Ok(rows)
}

fn cmp_table_key(a: &TableKey, b: &TableKey) -> std::cmp::Ordering {
    match (a.pk.encode_order_key(), b.pk.encode_order_key()) {
        (Ok(ap), Ok(bp)) => ap.cmp(&bp).then_with(|| match (&a.sk, &b.sk) {
            (Some(sa), Some(sb)) => match (sa.encode_order_key(), sb.encode_order_key()) {
                (Ok(sa_b), Ok(sb_b)) => sa_b.cmp(&sb_b),
                _ => std::cmp::Ordering::Equal,
            },
            (None, Some(_)) => std::cmp::Ordering::Less,
            (Some(_), None) => std::cmp::Ordering::Greater,
            (None, None) => std::cmp::Ordering::Equal,
        }),
        _ => std::cmp::Ordering::Equal,
    }
}

fn score_branch_sparse(
    spec: &SparseIndexSpec,
    all_rows: &[(TableKey, Item)],
    filtered_rows: &[(usize, &TableKey, &Item)],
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
    for &(idx, _, item) in filtered_rows {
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

type ExtractedSparseTerms = (u32, Vec<(u32, f32)>);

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
            Ok(Some(((terms.len() as u32).max(1), terms)))
        }
        _ => Err(Error::InvalidArgument(
            "sparse attribute type does not match SparseIndexSpec tokenizer mode",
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

fn matches_payload_pred(attrs: &[(String, VPayloadValue)], pred: &VPayloadPredicate) -> bool {
    match pred {
        VPayloadPredicate::Eq { field, value } => attrs
            .iter()
            .find(|(f, _)| f == field)
            .is_some_and(|(_, v)| payload_eq(v, value)),
        VPayloadPredicate::In { field, values } => attrs
            .iter()
            .find(|(f, _)| f == field)
            .is_some_and(|(_, v)| values.iter().any(|q| payload_eq(v, q))),
        VPayloadPredicate::Range {
            field,
            min,
            min_inclusive,
            max,
            max_inclusive,
        } => attrs.iter().find(|(f, _)| f == field).is_some_and(|(_, v)| {
            let VPayloadValue::Numeric(n) = v else {
                return false;
            };
            let lo_ok = min.is_none_or(|lo| if *min_inclusive { *n >= lo } else { *n > lo });
            let hi_ok = max.is_none_or(|hi| if *max_inclusive { *n <= hi } else { *n < hi });
            lo_ok && hi_ok
        }),
        VPayloadPredicate::BoolEq { field, value } => attrs
            .iter()
            .find(|(f, _)| f == field)
            .is_some_and(|(_, v)| matches!(v, VPayloadValue::Bool(b) if b == value)),
        VPayloadPredicate::TagContainsAny { field, tags } => {
            attrs.iter().find(|(f, _)| f == field).is_some_and(|(_, v)| {
                matches!(v, VPayloadValue::TagSet(doc_tags) if doc_tags.iter().any(|t| tags.contains(t)))
            })
        }
        VPayloadPredicate::TagContainsAll { field, tags } => {
            attrs.iter().find(|(f, _)| f == field).is_some_and(|(_, v)| {
                matches!(v, VPayloadValue::TagSet(doc_tags) if tags.iter().all(|t| doc_tags.contains(t)))
            })
        }
        VPayloadPredicate::And(children) => {
            children.iter().all(|c| matches_payload_pred(attrs, c))
        }
        VPayloadPredicate::Or(children) => {
            children.iter().any(|c| matches_payload_pred(attrs, c))
        }
    }
}

fn payload_eq(val: &VPayloadValue, q: &VPayloadQueryValue) -> bool {
    match (val, q) {
        (VPayloadValue::Keyword(a), VPayloadQueryValue::Keyword(b)) => a == b,
        (VPayloadValue::Numeric(a), VPayloadQueryValue::Numeric(b)) => {
            (a - b).abs() <= f64::EPSILON
        }
        (VPayloadValue::Bool(a), VPayloadQueryValue::Bool(b)) => a == b,
        (VPayloadValue::TagSet(tags), VPayloadQueryValue::Keyword(b)) => tags.contains(b),
        _ => false,
    }
}
