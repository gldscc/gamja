//! Branch-isolated Dense Vector query strategy.

use super::{TopKEntry, check_branch_scan_row_cap, push_top_k};
use crate::{
    engine::{
        TableEngine,
        branch_view::TableBranchViewExt,
        codec::to_vector_metric,
        projection::{enforce_split_range_snapshot, key_matches_partition},
    },
    expr::CompiledFilter,
    keys,
};
use branch::View;
use contracts::{
    branch::BranchSelector,
    table::{AttributeValue, VectorQueryReq, VectorQueryResp, VectorSearchHit},
};
use model::{Error, Result};
use std::collections::BinaryHeap;

pub(super) fn execute_vector_query_selector(
    engine: &TableEngine,
    req: &VectorQueryReq,
    sel: &BranchSelector,
    max_scan_rows: usize,
) -> Result<VectorQueryResp> {
    req.validate()?;
    let schema = engine.get_table_schema(req.table_id)?;
    let vidx = schema
        .vector_indexes
        .iter()
        .find(|v| v.name == req.index_name)
        .ok_or(Error::InvalidArgument(
            "vector index not found in table".into(),
        ))?;
    if req.vector.len() != vidx.dimension as usize {
        return Err(Error::InvalidArgument(
            "query vector dimension mismatches vector index".into(),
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
        engine
            .bridge
            .read_fence(req.table_id, pk_bytes.as_deref())?;
    }
    let filter = req
        .filter
        .as_ref()
        .map(CompiledFilter::compile)
        .transpose()?;
    let snap = engine.store.snapshot()?;
    let view = View::open(&snap, sel)?;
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

    let mut heap: BinaryHeap<TopKEntry<false>> = BinaryHeap::with_capacity(req.top_k);
    let mut scanned_rows = 0usize;
    view.scan_merged_range(
        &snap,
        &scan_start,
        scan_end.as_deref(),
        None,
        true,
        |k, v| {
            check_branch_scan_row_cap(&mut scanned_rows, max_scan_rows)?;
            let key = keys::decode_row_key(req.table_id, k)?;
            if let Some(pk_filter) = &req.partition_key
                && !key_matches_partition(&key.pk, pk_filter, schema.key_schema.partition_key.kind)?
            {
                return Ok(true);
            }
            let mut item = view.decode_row(&snap, v)?;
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
            push_top_k(&mut heap, req.top_k, score, key, || {
                if req.include_item {
                    if !req.include_vector {
                        item.remove(&vidx.vector_attr);
                    }
                    Some(item)
                } else {
                    None
                }
            });
            Ok(true)
        },
    )?;

    let hits = heap
        .into_sorted_vec()
        .into_iter()
        .map(|entry| VectorSearchHit {
            key: entry.key,
            item: entry.item,
            score: entry.score,
        })
        .collect();

    engine.record_vector_query(req.table_id);
    Ok(VectorQueryResp {
        hits,
        probed_lists: 0,
    })
}
