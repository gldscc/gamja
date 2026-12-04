//! Branch-isolated ColBERT Multi-Vector MaxSim query strategy.

use super::{TopKEntry, check_branch_scan_row_cap, matches_payload_pred, push_top_k};
use crate::{
    engine::{
        TableEngine,
        branch_view::TableBranchViewExt,
        codec::to_vector_metric,
        hybrid::codec::{convert_payload_predicate, extract_payload_attrs},
    },
    keys,
};
use branch::View;
use contracts::{
    branch::BranchSelector,
    table::{
        AttributeValue, ExecutionPath, MultiVectorQueryReq, MultiVectorQueryResp, QueryPlanInfo,
        VectorSearchHit,
    },
};
use model::{Error, Result};
use std::collections::BinaryHeap;

pub(super) fn exec_multivec_query(
    engine: &TableEngine,
    req: &MultiVectorQueryReq,
    sel: &BranchSelector,
    max_scan_rows: usize,
) -> Result<MultiVectorQueryResp> {
    req.validate()?;
    let snap = engine.store.snapshot()?;
    if req.consistent_read {
        engine.bridge.read_fence(req.table_id, None)?;
    }
    let schema = engine.get_table_schema_from_snap(&snap, req.table_id)?;
    let mv_spec = schema
        .multi_vector_indexes
        .iter()
        .find(|m| m.name == req.index_name)
        .ok_or(Error::InvalidArgument(
            "multi-vector index not found in table".into(),
        ))?;
    for tok in &req.query_vectors {
        if tok.len() != mv_spec.dimensions as usize {
            return Err(Error::InvalidArgument(
                "multi-vector query token dimension mismatches index".into(),
            ));
        }
    }
    let v_pred = req
        .payload_filter
        .as_ref()
        .map(|p| convert_payload_predicate(p, &schema))
        .transpose()?;
    let view = View::open(&snap, sel)?;
    let metric = to_vector_metric(mv_spec.metric);
    let q_refs: Vec<&[f32]> = req.query_vectors.iter().map(Vec::as_slice).collect();
    let row_pfx = keys::row_prefix(req.table_id)?;
    let row_end = keys::prefix_end(&row_pfx);

    let mut heap: BinaryHeap<TopKEntry<true>> = BinaryHeap::with_capacity(req.top_k);
    let mut scanned_rows = 0usize;
    let mut total_rows = 0u64;
    let mut candidates = 0u64;
    view.scan_merged_range(&snap, &row_pfx, row_end.as_deref(), None, true, |k, v| {
        check_branch_scan_row_cap(&mut scanned_rows, max_scan_rows)?;
        let key = keys::decode_row_key(req.table_id, k)?;
        let item = view.decode_row(&snap, v)?;
        total_rows += 1;
        if let Some(pred) = &v_pred {
            let attrs = extract_payload_attrs(&item, &schema)?;
            if !matches_payload_pred(&attrs, pred) {
                return Ok(true);
            }
        }
        candidates += 1;
        let Some(AttributeValue::MultiVector(doc_tokens)) = item.get(&mv_spec.attribute) else {
            return Ok(true);
        };
        let d_refs: Vec<&[f32]> = doc_tokens.iter().map(Vec::as_slice).collect();
        let sim = vector::max_sim_metric_exact(&q_refs, &d_refs, metric)?;
        push_top_k(&mut heap, req.top_k, sim, key, || {
            req.include_item.then_some(item)
        });
        Ok(true)
    })?;

    let items = heap
        .into_sorted_vec()
        .into_iter()
        .map(|entry| VectorSearchHit {
            key: entry.key,
            item: entry.item,
            score: entry.score,
        })
        .collect();
    let plan = req.explain.then_some(QueryPlanInfo {
        execution_path: ExecutionPath::MultiVectorMaxSim,
        estimated_candidates: candidates,
        selectivity_bps: candidates
            .saturating_mul(10_000)
            .checked_div(total_rows)
            .map_or(10_000, |v| v.min(10_000)) as u16,
    });
    engine.record_vector_query(req.table_id);
    Ok(MultiVectorQueryResp { items, plan })
}
