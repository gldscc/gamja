//! Branch-isolated Dense Vector query strategy implementing [`QueryPlan`].

use super::{PreparedBranchScan, QueryPlan, RowVisitCtx, TopKEntry, push_top_k};
use crate::{
    engine::{
        branch_view::TableBranchViewExt,
        codec::to_vector_metric,
        projection::{enforce_split_range_snapshot, key_matches_partition},
    },
    expr::CompiledFilter,
    keys,
};
use contracts::table::{
    AttributeValue, TableId, TableSchema, VectorIndexSpec, VectorQueryReq, VectorQueryResp,
    VectorSearchHit,
};
use model::{Error, Result};
use std::collections::BinaryHeap;
use vector::DistanceMetric;
use volume::Snapshot;

pub(super) struct DensePlan;

pub(super) struct DensePrepared<'a> {
    req: &'a VectorQueryReq,
    vidx: &'a VectorIndexSpec,
    metric: DistanceMetric,
    filter: Option<CompiledFilter<'a>>,
}

pub(super) struct DenseState {
    heap: BinaryHeap<TopKEntry<false>>,
}

impl QueryPlan for DensePlan {
    type Request = VectorQueryReq;
    type Response = VectorQueryResp;
    type Prepared<'a> = DensePrepared<'a>;
    type State = DenseState;

    fn validate_req(req: &VectorQueryReq) -> Result<()> {
        req.validate()
    }

    fn table_id(req: &VectorQueryReq) -> TableId {
        req.table_id
    }

    fn consistent_read(req: &VectorQueryReq) -> bool {
        req.consistent_read
    }

    fn fence_pk_bytes(
        &self,
        schema: &TableSchema,
        req: &VectorQueryReq,
    ) -> Result<Option<Vec<u8>>> {
        req.partition_key
            .as_ref()
            .map(|pk| {
                pk.as_key_scalar(schema.key_schema.partition_key.kind)?
                    .encode_order_key()
            })
            .transpose()
    }

    fn prepare<'a>(
        &self,
        snap: &Snapshot,
        schema: &'a TableSchema,
        req: &'a VectorQueryReq,
    ) -> Result<PreparedBranchScan<Self::Prepared<'a>, Self::State>> {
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
        if let Some(pk) = target_pk.as_ref() {
            enforce_split_range_snapshot(snap, req.table_id, pk)?;
        }
        let filter = req
            .filter
            .as_ref()
            .map(CompiledFilter::compile)
            .transpose()?;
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
        Ok(PreparedBranchScan {
            scan_start,
            scan_end,
            prepared: DensePrepared {
                req,
                vidx,
                metric: to_vector_metric(vidx.metric),
                filter,
            },
            state: DenseState {
                heap: BinaryHeap::with_capacity(req.top_k),
            },
        })
    }

    fn visit_row(
        &self,
        row: RowVisitCtx<'_>,
        prepared: &Self::Prepared<'_>,
        state: &mut Self::State,
    ) -> Result<()> {
        if let Some(pk_filter) = &prepared.req.partition_key
            && !key_matches_partition(
                &row.key.pk,
                pk_filter,
                row.schema.key_schema.partition_key.kind,
            )?
        {
            return Ok(());
        }
        let mut item = row.view.decode_row(row.snap, row.slab, row.raw_val)?;
        if let Some(f) = &prepared.filter
            && !f.eval(&item)?
        {
            return Ok(());
        }
        let Some(AttributeValue::V(vec)) = item.get(&prepared.vidx.vector_attr) else {
            return Ok(());
        };
        if vec.len() != prepared.vidx.dimension as usize {
            return Ok(());
        }
        let score = prepared.metric.distance(&prepared.req.vector, vec);
        push_top_k(&mut state.heap, prepared.req.top_k, score, row.key, || {
            if prepared.req.include_item {
                if !prepared.req.include_vector {
                    item.remove(&prepared.vidx.vector_attr);
                }
                Some(item)
            } else {
                None
            }
        });
        Ok(())
    }

    fn finish(
        self,
        _schema: &TableSchema,
        _prepared: Self::Prepared<'_>,
        state: Self::State,
    ) -> Result<VectorQueryResp> {
        let hits = state
            .heap
            .into_sorted_vec()
            .into_iter()
            .map(|entry| VectorSearchHit {
                key: entry.key,
                item: entry.item,
                score: entry.score,
            })
            .collect();
        Ok(VectorQueryResp {
            hits,
            probed_lists: 0,
        })
    }
}
