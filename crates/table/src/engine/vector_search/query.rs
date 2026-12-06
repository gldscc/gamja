use super::{
    SpfreshScanSpec,
    delta::{DeltaQuerySpec, DeltaScanOutput, cmp_table_key, scan_hot_vec_delta},
    rerank::{RerankCollectCtx, collect_hits},
};
use crate::{
    engine::{
        TableEngine,
        codec::{decode_row_from_snapshot, to_vector_metric},
        projection::{enforce_split_range_snapshot, key_matches_partition},
    },
    expr::CompiledFilter,
    keys,
};
use contracts::table::{
    KeyScalar, TableKey, TableSchema, VectorIndexSpec, VectorQueryReq, VectorQueryResp,
    VectorSearchHit,
};
use model::{Error, Result};
use std::{collections::HashSet, sync::Arc};
use volume::Snapshot;

struct ResolvedVectorQuery {
    schema: Arc<TableSchema>,
    snap: Snapshot,
    target_pk: Option<KeyScalar>,
}

impl TableEngine {
    pub(crate) fn vector_query_impl(&self, req: &VectorQueryReq) -> Result<VectorQueryResp> {
        req.validate()?;
        let resolved = self.resolve_vector_query_snapshot(req)?;
        let vidx = find_vidx(&resolved.schema, &req.index_name)?;
        let (candidates, probed_lists) =
            self.gather_vector_candidates(&resolved.snap, req, vidx, resolved.target_pk.as_ref())?;
        let hits =
            self.hydrate_vector_hits(&resolved.snap, req, &resolved.schema, vidx, candidates)?;
        self.record_vector_query(req.table_id);
        Ok(VectorQueryResp { hits, probed_lists })
    }

    fn resolve_vector_query_snapshot(&self, req: &VectorQueryReq) -> Result<ResolvedVectorQuery> {
        let (schema, snap) = if req.consistent_read {
            let schema = self.get_table_schema(req.table_id)?;
            let vidx = find_vidx(&schema, &req.index_name)?;
            validate_query_dim(&req.vector, vidx)?;
            let pk_bytes = match &req.partition_key {
                Some(pk_attr) => Some(
                    pk_attr
                        .as_key_scalar(schema.key_schema.partition_key.kind)?
                        .encode_order_key()?,
                ),
                None => None,
            };
            self.bridge.read_fence(req.table_id, pk_bytes.as_deref())?;
            let snap = self.store.snapshot()?;
            (schema, snap)
        } else {
            let snap = self.store.snapshot()?;
            let schema = self.get_table_schema_from_snap(&snap, req.table_id)?;
            let vidx = find_vidx(&schema, &req.index_name)?;
            validate_query_dim(&req.vector, vidx)?;
            (schema, snap)
        };
        let target_pk = match &req.partition_key {
            Some(pk_attr) => Some(pk_attr.as_key_scalar(schema.key_schema.partition_key.kind)?),
            None => None,
        };
        if let Some(pk) = target_pk.as_ref() {
            enforce_split_range_snapshot(&snap, req.table_id, pk)?;
        }
        Ok(ResolvedVectorQuery {
            schema,
            snap,
            target_pk,
        })
    }

    fn gather_vector_candidates(
        &self,
        snap: &Snapshot,
        req: &VectorQueryReq,
        vidx: &VectorIndexSpec,
        target_pk: Option<&KeyScalar>,
    ) -> Result<(Vec<(f32, TableKey)>, usize)> {
        let vidx_id = keys::deterministic_index_id(&vidx.name);
        let metric = to_vector_metric(vidx.metric);
        let delta_tracker = self.vec_delta_tracker(req.table_id, vidx_id);
        let observed_delta_state = delta_tracker.snapshot_state();

        let mut delta_shadowed: HashSet<TableKey> = HashSet::new();
        let filter_multiplier = if req.filter.is_some() { 16 } else { 1 };
        let delta_cap = req.top_k.saturating_mul(filter_multiplier).max(1);
        let mut candidates: Vec<(f32, TableKey)> = Vec::with_capacity(delta_cap);

        scan_hot_vec_delta(
            snap,
            &delta_tracker,
            observed_delta_state,
            &DeltaQuerySpec {
                table_id: req.table_id,
                vidx_id,
                dim: vidx.dimension as usize,
                metric,
                query: &req.vector,
                cap: delta_cap,
                target_pk,
                bitset: None,
            },
            DeltaScanOutput {
                shadowed: &mut delta_shadowed,
                candidates: &mut candidates,
            },
        )?;

        let mut probed_lists = 0usize;
        if let Some(scan) = self.scan_spfresh_index(
            snap,
            SpfreshScanSpec {
                table_id: req.table_id,
                vidx_id,
                query: &req.vector,
                top_k: req.top_k,
                req_nprobe: req.nprobe,
                oversample: req.oversample.unwrap_or(4).max(1),
                filter_multiplier,
                target_pk,
                bitset: None,
            },
            &delta_shadowed,
        )? {
            probed_lists = scan.probed;
            collect_hits(
                RerankCollectCtx {
                    snap,
                    cached: &scan.cached,
                    table_id: req.table_id,
                    vidx_id,
                    hits: &scan.hits,
                    shadowed: &delta_shadowed,
                },
                &mut candidates,
            )?;
        }

        candidates.sort_by(|a, b| a.0.total_cmp(&b.0).then_with(|| cmp_table_key(&a.1, &b.1)));
        Ok((candidates, probed_lists))
    }

    fn hydrate_vector_hits(
        &self,
        snap: &Snapshot,
        req: &VectorQueryReq,
        schema: &TableSchema,
        vidx: &VectorIndexSpec,
        candidates: Vec<(f32, TableKey)>,
    ) -> Result<Vec<VectorSearchHit>> {
        let filter = req
            .filter
            .as_ref()
            .map(CompiledFilter::compile)
            .transpose()?;
        let mut hits = Vec::with_capacity(req.top_k);
        for (score, key) in candidates {
            if let Some(pk_filter) = &req.partition_key
                && !key_matches_partition(&key.pk, pk_filter, schema.key_schema.partition_key.kind)?
            {
                continue;
            }
            if !req.include_item && filter.is_none() {
                hits.push(VectorSearchHit {
                    key,
                    item: None,
                    score,
                });
                if hits.len() >= req.top_k {
                    break;
                }
                continue;
            }
            let r_key = keys::row_key(req.table_id, &key)?;
            self.cold_runtime.perf().record_item_hydration_read();
            let Some(raw_row) = snap.get(&r_key)? else {
                continue;
            };
            let mut item = decode_row_from_snapshot(snap, self.slab_port().as_ref(), &raw_row)?;
            if let Some(f) = &filter
                && !f.eval(&item)?
            {
                continue;
            }
            let out_item = if req.include_item {
                if !req.include_vector {
                    item.remove(&vidx.vector_attr);
                }
                Some(item)
            } else {
                None
            };
            hits.push(VectorSearchHit {
                key,
                item: out_item,
                score,
            });
            if hits.len() >= req.top_k {
                break;
            }
        }
        Ok(hits)
    }
}

fn find_vidx<'a>(schema: &'a TableSchema, index_name: &str) -> Result<&'a VectorIndexSpec> {
    schema
        .vector_indexes
        .iter()
        .find(|v| v.name == index_name)
        .ok_or(Error::InvalidArgument(
            "vector index not found in table".into(),
        ))
}

fn validate_query_dim(query: &[f32], vidx: &VectorIndexSpec) -> Result<()> {
    if query.len() != vidx.dimension as usize {
        return Err(Error::InvalidArgument(
            "query vector dimension mismatches vector index".into(),
        ));
    }
    Ok(())
}
