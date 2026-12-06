//! Branch-isolated ColBERT Multi-Vector MaxSim query strategy implementing [`QueryPlan`].

use super::{
    PreparedBranchScan, QueryPlan, RowVisitCtx, TopKEntry, matches_payload_pred, push_top_k,
};
use crate::{
    engine::{
        branch_view::TableBranchViewExt,
        codec::to_vector_metric,
        hybrid::codec::{convert_payload_predicate, extract_payload_attrs},
    },
    keys,
};
use contracts::table::{
    AttributeValue, ExecutionPath, MultiVectorIndexSpec, MultiVectorQueryReq, MultiVectorQueryResp,
    QueryPlanInfo, TableId, TableSchema, VectorSearchHit,
};
use model::{Error, Result};
use std::collections::BinaryHeap;
use vector::{DistanceMetric, PayloadPredicate as VPayloadPredicate};
use volume::Snapshot;

pub(super) struct MultiVecPlan;

pub(super) struct MultiVecPrepared<'a> {
    req: &'a MultiVectorQueryReq,
    mv_spec: &'a MultiVectorIndexSpec,
    metric: DistanceMetric,
    q_refs: Vec<&'a [f32]>,
    v_pred: Option<VPayloadPredicate>,
}

pub(super) struct MultiVecState {
    heap: BinaryHeap<TopKEntry<true>>,
    total_rows: u64,
    candidates: u64,
}

impl QueryPlan for MultiVecPlan {
    type Request = MultiVectorQueryReq;
    type Response = MultiVectorQueryResp;
    type Prepared<'a> = MultiVecPrepared<'a>;
    type State = MultiVecState;

    fn validate_req(req: &MultiVectorQueryReq) -> Result<()> {
        req.validate()
    }

    fn table_id(req: &MultiVectorQueryReq) -> TableId {
        req.table_id
    }

    fn consistent_read(req: &MultiVectorQueryReq) -> bool {
        req.consistent_read
    }

    fn prepare<'a>(
        &self,
        _snap: &Snapshot,
        schema: &'a TableSchema,
        req: &'a MultiVectorQueryReq,
    ) -> Result<PreparedBranchScan<Self::Prepared<'a>, Self::State>> {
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
            .map(|p| convert_payload_predicate(p, schema))
            .transpose()?;
        let row_pfx = keys::row_prefix(req.table_id)?;
        let row_end = keys::prefix_end(&row_pfx);
        let q_refs: Vec<&[f32]> = req.query_vectors.iter().map(Vec::as_slice).collect();
        Ok(PreparedBranchScan {
            scan_start: row_pfx,
            scan_end: row_end,
            prepared: MultiVecPrepared {
                req,
                mv_spec,
                metric: to_vector_metric(mv_spec.metric),
                q_refs,
                v_pred,
            },
            state: MultiVecState {
                heap: BinaryHeap::with_capacity(req.top_k),
                total_rows: 0,
                candidates: 0,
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
        state.total_rows += 1;
        if let Some(pred) = &prepared.v_pred {
            let attrs = extract_payload_attrs(&item, row.schema)?;
            if !matches_payload_pred(&attrs, pred) {
                return Ok(());
            }
        }
        state.candidates += 1;
        let Some(AttributeValue::MultiVector(doc_tokens)) = item.get(&prepared.mv_spec.attribute)
        else {
            return Ok(());
        };
        let d_refs: Vec<&[f32]> = doc_tokens.iter().map(Vec::as_slice).collect();
        let sim = vector::max_sim_metric_exact(&prepared.q_refs, &d_refs, prepared.metric)?;
        push_top_k(&mut state.heap, prepared.req.top_k, sim, row.key, || {
            prepared.req.include_item.then_some(item)
        });
        Ok(())
    }

    fn finish(
        self,
        _schema: &TableSchema,
        prepared: Self::Prepared<'_>,
        state: Self::State,
    ) -> Result<MultiVectorQueryResp> {
        let items = state
            .heap
            .into_sorted_vec()
            .into_iter()
            .map(|entry| VectorSearchHit {
                key: entry.key,
                item: entry.item,
                score: entry.score,
            })
            .collect();
        let plan = prepared.req.explain.then_some(QueryPlanInfo {
            execution_path: ExecutionPath::MultiVectorMaxSim,
            estimated_candidates: state.candidates,
            selectivity_bps: state
                .candidates
                .saturating_mul(10_000)
                .checked_div(state.total_rows)
                .map_or(10_000, |v| v.min(10_000)) as u16,
        });
        Ok(MultiVectorQueryResp { items, plan })
    }
}
