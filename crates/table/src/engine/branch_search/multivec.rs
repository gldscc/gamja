//! Three-set branch-aware ColBERT Multi-Vector MaxSim search:
//! - Set 1: main `CachedMultiVectorIndex` excluding shadowed `doc_id`s (and applying main payload filter).
//! - Set 2 + Set 3: exact MaxSim scoring over changed rows (overlay + as-of-base main drift).
//! - Deterministic top-k merge by `(score DESC, key ASC)`.

use super::{
    BranchSearchBudget, TopKEntry, delta::DeltaScanPrefix, hydrate_main_row_optional,
    matches_payload_pred, push_top_k,
};
use crate::{
    engine::{
        TableEngine,
        hybrid::cache::{CachedPayloadIndex, resolve_doc_key_from_snap},
        hybrid_search::{fusion::FilterStage, legs::plan_payload_filter, with_hybrid_scratch},
    },
    keys,
};
use branch::View;
use contracts::{
    branch::BranchSelector,
    table::{
        ExecutionPath, MultiVectorQueryReq, MultiVectorQueryResp, QueryPlanInfo, TableId, TableKey,
        VectorSearchHit,
    },
};
use model::{Error, Result};
use std::collections::BinaryHeap;
use volume::Snapshot;

pub(super) fn execute_multivec_branch_query(
    engine: &TableEngine,
    req: &MultiVectorQueryReq,
    sel: &BranchSelector,
    budget: BranchSearchBudget,
) -> Result<MultiVectorQueryResp> {
    req.validate()?;
    let (schema, snap) = if req.consistent_read {
        let schema = engine.get_table_schema(req.table_id)?;
        engine.bridge.read_fence(req.table_id, None)?;
        let snap = engine.store.snapshot()?;
        (schema, snap)
    } else {
        let snap = engine.store.snapshot()?;
        let schema = engine.get_table_schema_from_snap(&snap, req.table_id)?;
        (schema, snap)
    };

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

    let row_pfx = keys::row_prefix(req.table_id)?;
    let row_end = keys::prefix_end(&row_pfx);
    let view = View::open(&snap, sel)?;
    let delta = engine.vector_registry.branch_deltas().get_or_collect(
        &snap,
        engine.slab_port().as_ref(),
        &view,
        req.table_id,
        DeltaScanPrefix {
            start: &row_pfx,
            end: row_end.as_deref(),
        },
        budget,
    )?;

    let q_refs: Vec<&[f32]> = req.query_vectors.iter().map(Vec::as_slice).collect();

    with_hybrid_scratch(|scratch| {
        let filter_stage = match &req.payload_filter {
            Some(predicate) => plan_payload_filter(engine, &snap, &schema, predicate)?,
            None => FilterStage::Unfiltered,
        };
        let shadowed_doc_ids =
            delta.shadowed_doc_ids(&snap, req.table_id, filter_stage.payload_cache())?;

        let mut heap: BinaryHeap<TopKEntry<true>> = BinaryHeap::with_capacity(req.top_k);
        let mut main_index_len = 0usize;

        // Set 1: Main multi-vector index excluding shadowed docs and respecting payload filter.
        if !filter_stage.is_empty_exact() {
            let mv_cached = engine.get_or_open_multivec_index(&snap, req.table_id, mv_spec)?;
            let main_hits = {
                let guard = mv_cached.state.read();
                main_index_len = guard.index.len();
                guard.index.search_filtered_with_scratch(
                    &q_refs,
                    req.top_k,
                    |doc_id| {
                        !shadowed_doc_ids.contains(&(doc_id as u32))
                            && filter_stage.allows_doc_id(doc_id)
                    },
                    &mut scratch.multivec,
                )?
            };
            let p_cache = filter_stage.payload_cache();
            for (doc_id, score) in main_hits {
                if let Some(key) = resolve_doc_key(&snap, req.table_id, doc_id as u32, p_cache)?
                    && !delta.shadowed.contains(&key)
                {
                    push_top_k(&mut heap, req.top_k, score, key, || None);
                }
            }
        }

        // Set 2 + Set 3: Exact MaxSim over live overlay and drift rows.
        let mut delta_matched = 0u64;
        if !delta.live_rows.is_empty() {
            let payload_attrs = match req.payload_filter.as_ref() {
                Some(_) => Some(delta.payload_attrs(&schema)?),
                None => None,
            };
            let mv_view = delta.multivec_view(mv_spec);
            for (live_idx, doc_tokens) in &mv_view.rows {
                if let (Some(pred), Some(attrs)) = (req.payload_filter.as_ref(), &payload_attrs)
                    && !matches_payload_pred(&attrs[*live_idx], pred)
                {
                    continue;
                }
                delta_matched += 1;
                let d_refs: Vec<&[f32]> = doc_tokens.iter().map(Vec::as_slice).collect();
                let sim = vector::max_sim_metric_exact(&q_refs, &d_refs, mv_spec.metric)?;
                let row = &delta.live_rows[*live_idx];
                push_top_k(&mut heap, req.top_k, sim, row.key.clone(), || {
                    req.include_item.then(|| row.item.clone())
                });
            }
        }

        let sorted = heap.into_sorted_vec();
        let mut items = Vec::with_capacity(sorted.len());
        for entry in sorted {
            let item = if !req.include_item {
                None
            } else if entry.item.is_some() {
                entry.item
            } else {
                hydrate_main_row_optional(engine, &snap, req.table_id, &entry.key)?
            };
            items.push(VectorSearchHit {
                key: entry.key,
                item,
                score: entry.score,
            });
        }

        let plan = req.explain.then_some(QueryPlanInfo {
            execution_path: ExecutionPath::MultiVectorMaxSim,
            estimated_candidates: filter_stage
                .estimated_candidates()
                .unwrap_or(main_index_len as u64)
                .saturating_add(delta_matched),
            selectivity_bps: filter_stage.selectivity_bps(),
        });
        engine.record_vector_query(req.table_id);
        Ok(MultiVectorQueryResp { items, plan })
    })
}

#[inline]
fn resolve_doc_key(
    snap: &Snapshot,
    table_id: TableId,
    doc_id: u32,
    p_cache: Option<&CachedPayloadIndex>,
) -> Result<Option<TableKey>> {
    if let Some(pc) = p_cache
        && let Some(k) = pc.state.read().doc_to_key.get(&doc_id)
    {
        return Ok(Some(k.clone()));
    }
    resolve_doc_key_from_snap(snap, table_id, doc_id)
}
