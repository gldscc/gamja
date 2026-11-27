//! Hybrid dense+sparse (`Rrf`/`WeightedLinear`), cost-based payload pre/post-filter,
//! and ColBERT `MaxSim` multi-vector query pushdown implementation.

use crate::{
    engine::{
        TableEngine,
        codec::{decode_row_from_snapshot, to_vector_metric},
        hybrid_cache::{CachedPayloadIndex, resolve_doc_id_from_snap, resolve_doc_key_from_snap},
        hybrid_codec::convert_payload_predicate,
        sparse_ops::{SparseScoreMode, merge_query_weights, wand_search_lists},
    },
    keys,
};
use contracts::table::{
    AttributeValue, ExecutionPath, FusionStrategy, HybridQueryReq, HybridQueryResp,
    HybridScoredItem, Item, MultiVectorQueryReq, MultiVectorQueryResp, QueryPlanInfo,
    SparseIndexSpec, TableId, TableKey, TableSchema, VectorIndexSpec, VectorSearchHit,
};
use model::{Error, Result};
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};
use vector::{
    DocBitset, FilterExecutionPlan, LinearNorm, OptimizerConfig,
    sparse::{HybridFuseHit, PostingList},
};
use volume::Snapshot;

impl TableEngine {
    pub(crate) fn hybrid_query_impl(&self, req: &HybridQueryReq) -> Result<HybridQueryResp> {
        req.validate()?;
        let schema = self.get_table_schema(req.table_id)?;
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

        if req.consistent_read {
            self.bridge.read_fence(req.table_id, None)?;
        }

        let snap = self.store.snapshot()?;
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

        let mut hydrated_items: HashMap<u64, Item> = HashMap::new();
        let mut payload_cache_opt: Option<Arc<CachedPayloadIndex>> = None;
        let (dense_hits, sparse_hits, mut unmapped_dense, plan_info) = if let Some(pred) =
            &req.payload_filter
        {
            let vec_pred = convert_payload_predicate(pred, &schema)?;
            let p_cache = self.get_or_open_payload_index(&snap, &schema)?;
            let planned =
                vector::plan_filter(&p_cache.index, &vec_pred, OptimizerConfig::default())?;
            let selectivity_bps = planned.selectivity_bps.min(10_000) as u16;
            let estimated_candidates = planned.matched_count as u64;

            match planned.plan {
                FilterExecutionPlan::PreFilterExact => {
                    let matched_ids = planned.to_sorted_ids();
                    let plan = QueryPlanInfo {
                        execution_path: ExecutionPath::PayloadPreFilterExact,
                        estimated_candidates,
                        selectivity_bps,
                    };
                    if matched_ids.is_empty() {
                        self.record_vector_query(req.table_id);
                        return Ok(HybridQueryResp {
                            items: Vec::new(),
                            plan: req.explain.then_some(plan),
                        });
                    }
                    let d_hits = match (dense_spec, dense_vec) {
                        (Some(vidx), Some(qvec)) => score_dense_prefilter_exact(
                            &snap,
                            req.table_id,
                            vidx,
                            qvec,
                            &matched_ids,
                            &p_cache,
                            leg_k,
                            req.include_item,
                            &mut hydrated_items,
                        )?,
                        _ => Vec::new(),
                    };
                    let s_hits = match sparse_spec {
                        Some(sidx) if sparse_active => {
                            self.run_sparse_query(&snap, req.table_id, sidx, req, leg_k, |id| {
                                matched_ids.binary_search(&(id as u32)).is_ok()
                            })?
                        }
                        _ => Vec::new(),
                    };
                    payload_cache_opt = Some(p_cache);
                    (d_hits, s_hits, None, plan)
                }
                FilterExecutionPlan::PostFilterIvfBitmap => {
                    let bitset = planned.into_bitset();
                    let plan = QueryPlanInfo {
                        execution_path: ExecutionPath::PostFilterIvfBitmap,
                        estimated_candidates,
                        selectivity_bps,
                    };
                    let d_hits = match (dense_spec, dense_vec) {
                        (Some(vidx), Some(qvec)) => {
                            let raw = self.search_dense_for_hybrid(
                                &snap,
                                req.table_id,
                                vidx,
                                qvec,
                                leg_k,
                                req.nprobe,
                                oversample,
                                Some(&bitset),
                            )?;
                            map_dense_keys_to_doc_ids(&snap, req.table_id, raw, Some(&p_cache))?
                        }
                        _ => Vec::new(),
                    };
                    let s_hits = match sparse_spec {
                        Some(sidx) if sparse_active => {
                            self.run_sparse_query(&snap, req.table_id, sidx, req, leg_k, |id| {
                                bitset.contains(id as u32)
                            })?
                        }
                        _ => Vec::new(),
                    };
                    payload_cache_opt = Some(p_cache);
                    (d_hits, s_hits, None, plan)
                }
            }
        } else {
            let raw_dense = match (dense_spec, dense_vec) {
                (Some(vidx), Some(qvec)) => self.search_dense_for_hybrid(
                    &snap,
                    req.table_id,
                    vidx,
                    qvec,
                    leg_k,
                    req.nprobe,
                    oversample,
                    None,
                )?,
                _ => Vec::new(),
            };
            let s_hits = match sparse_spec {
                Some(sidx) if sparse_active => {
                    self.run_sparse_query(&snap, req.table_id, sidx, req, leg_k, |_| true)?
                }
                _ => Vec::new(),
            };
            let (d_hits, unmapped) = if dense_active && !sparse_active {
                (Vec::new(), Some(raw_dense))
            } else {
                (
                    map_dense_keys_to_doc_ids(&snap, req.table_id, raw_dense, None)?,
                    None,
                )
            };
            let exec_path = match (dense_active, sparse_active, req.fusion) {
                (true, true, FusionStrategy::Rrf { .. }) => ExecutionPath::HybridRrf,
                (true, true, FusionStrategy::WeightedLinear { .. }) => ExecutionPath::HybridLinear,
                (true, false, _) => ExecutionPath::DenseOnly,
                (false, true, _) => ExecutionPath::SparseWand,
                (false, false, _) => ExecutionPath::DenseOnly,
            };
            let est = d_hits
                .len()
                .max(s_hits.len())
                .max(unmapped.as_ref().map_or(0, Vec::len)) as u64;
            let plan = QueryPlanInfo {
                execution_path: exec_path,
                estimated_candidates: est,
                selectivity_bps: 10_000,
            };
            (d_hits, s_hits, unmapped, plan)
        };

        let items = if let Some(raw_dense) = unmapped_dense.take() {
            build_dense_only_items(&snap, req, raw_dense)?
        } else {
            let fused = fuse_results(
                dense_active,
                sparse_active,
                &dense_hits,
                &sparse_hits,
                req.fusion,
                req.top_k,
            );
            hydrate_hybrid_items(
                &snap,
                req.table_id,
                &fused,
                req.include_item,
                payload_cache_opt.as_deref(),
                &mut hydrated_items,
            )?
        };

        self.record_vector_query(req.table_id);
        Ok(HybridQueryResp {
            items,
            plan: req.explain.then_some(plan_info),
        })
    }

    pub(crate) fn multi_vector_query_impl(
        &self,
        req: &MultiVectorQueryReq,
    ) -> Result<MultiVectorQueryResp> {
        req.validate()?;
        let schema = self.get_table_schema(req.table_id)?;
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
        if req.consistent_read {
            self.bridge.read_fence(req.table_id, None)?;
        }

        let snap = self.store.snapshot()?;
        let mv_cached = self.get_or_open_multivec_index(&snap, req.table_id, mv_spec)?;
        let q_refs: Vec<&[f32]> = req.query_vectors.iter().map(Vec::as_slice).collect();

        let (ranked, plan_info) = if let Some(pred) = &req.payload_filter {
            let vec_pred = convert_payload_predicate(pred, &schema)?;
            let p_cache = self.get_or_open_payload_index(&snap, &schema)?;
            let planned =
                vector::plan_filter(&p_cache.index, &vec_pred, OptimizerConfig::default())?;
            let plan = QueryPlanInfo {
                execution_path: ExecutionPath::MultiVectorMaxSim,
                estimated_candidates: planned.matched_count as u64,
                selectivity_bps: planned.selectivity_bps.min(10_000) as u16,
            };
            let hits = match planned.plan {
                FilterExecutionPlan::PreFilterExact => {
                    let allowed: HashSet<u64> =
                        planned.to_sorted_ids().into_iter().map(u64::from).collect();
                    mv_cached.index.search(&q_refs, req.top_k, Some(&allowed))?
                }
                FilterExecutionPlan::PostFilterIvfBitmap => {
                    let bitset: DocBitset = planned.into_bitset();
                    mv_cached
                        .index
                        .search_filtered(&q_refs, req.top_k, |id| bitset.contains(id as u32))?
                }
            };
            (hits, plan)
        } else {
            let hits = mv_cached.index.search(&q_refs, req.top_k, None)?;
            let plan = QueryPlanInfo {
                execution_path: ExecutionPath::MultiVectorMaxSim,
                estimated_candidates: mv_cached.index.len() as u64,
                selectivity_bps: 10_000,
            };
            (hits, plan)
        };

        let mut items = Vec::with_capacity(ranked.len());
        for (doc_id_u64, score) in ranked {
            let Some(key) = resolve_doc_key_from_snap(&snap, req.table_id, doc_id_u64 as u32)?
            else {
                continue;
            };
            let item = if req.include_item {
                let r_key = keys::row_key(req.table_id, &key)?;
                match snap.get(&r_key)? {
                    Some(raw) => Some(decode_row_from_snapshot(&snap, &raw)?),
                    None => continue,
                }
            } else {
                None
            };
            items.push(VectorSearchHit { key, item, score });
        }

        self.record_vector_query(req.table_id);
        Ok(MultiVectorQueryResp {
            items,
            plan: req.explain.then_some(plan_info),
        })
    }

    fn run_sparse_query<F: FnMut(u64) -> bool>(
        &self,
        snap: &Snapshot,
        table_id: TableId,
        spec: &SparseIndexSpec,
        req: &HybridQueryReq,
        top_k: usize,
        filter: F,
    ) -> Result<Vec<(u64, f32)>> {
        let mut raw_q: Vec<(u32, f32)> = Vec::new();
        if let Some(text) = &req.text_query {
            for (tid, qtf) in vector::tokenize_unicode_cjk(text) {
                raw_q.push((tid, qtf as f32));
            }
        }
        if let Some(sv) = &req.sparse_vector {
            raw_q.extend_from_slice(sv);
        }
        let query_terms = merge_query_weights(raw_q)?;
        if query_terms.is_empty() {
            return Ok(Vec::new());
        }

        let cached = self.get_or_open_sparse_index(snap, table_id, spec)?;
        if cached.doc_count == 0 {
            return Ok(Vec::new());
        }

        let sidx_id = keys::deterministic_index_id(&spec.name);
        let mut loaded: Vec<(f32, Arc<PostingList>)> = Vec::with_capacity(query_terms.len());
        for (tid, qw) in query_terms {
            if let Some(list) =
                cached.get_or_load_posting_list(self, snap, table_id, sidx_id, tid)?
            {
                loaded.push((qw, list));
            }
        }
        if loaded.is_empty() {
            return Ok(Vec::new());
        }

        let refs: Vec<(f32, &PostingList)> =
            loaded.iter().map(|(qw, arc)| (*qw, arc.as_ref())).collect();
        let mode = match cached.metric {
            contracts::table::SparseMetric::Bm25 { .. } => SparseScoreMode::Bm25 {
                doc_lens: &cached.doc_lens,
                avg_dl: cached.avg_doc_len(),
                params: cached.params,
                num_docs: cached.doc_count,
            },
            contracts::table::SparseMetric::DotProduct => SparseScoreMode::Dot,
        };
        Ok(wand_search_lists(&refs, mode, top_k, filter))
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

#[allow(clippy::too_many_arguments)]
fn score_dense_prefilter_exact(
    snap: &Snapshot,
    table_id: TableId,
    vidx: &VectorIndexSpec,
    query: &[f32],
    matched_ids: &[u32],
    p_cache: &CachedPayloadIndex,
    cap: usize,
    keep_items: bool,
    hydrated: &mut HashMap<u64, Item>,
) -> Result<Vec<(u64, f32)>> {
    let metric = to_vector_metric(vidx.metric);
    let mut scored: Vec<(u64, f32)> = Vec::with_capacity(matched_ids.len());
    for &doc_id in matched_ids {
        let key = match p_cache.doc_to_key.get(&doc_id) {
            Some(k) => k.clone(),
            None => match resolve_doc_key_from_snap(snap, table_id, doc_id)? {
                Some(k) => k,
                None => continue,
            },
        };
        let r_key = keys::row_key(table_id, &key)?;
        let Some(raw) = snap.get(&r_key)? else {
            continue;
        };
        let item = decode_row_from_snapshot(snap, &raw)?;
        let Some(AttributeValue::V(vec)) = item.get(&vidx.vector_attr) else {
            continue;
        };
        if vec.len() != vidx.dimension as usize {
            continue;
        }
        let dist = metric.distance(query, vec);
        let doc_u64 = u64::from(doc_id);
        if keep_items {
            hydrated.insert(doc_u64, item);
        }
        scored.push((doc_u64, dist));
    }
    scored.sort_by(|a, b| a.1.total_cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
    scored.truncate(cap);
    Ok(scored)
}

fn map_dense_keys_to_doc_ids(
    snap: &Snapshot,
    table_id: TableId,
    raw_dense: Vec<(f32, TableKey)>,
    p_cache: Option<&CachedPayloadIndex>,
) -> Result<Vec<(u64, f32)>> {
    let mut out = Vec::with_capacity(raw_dense.len());
    for (dist, key) in raw_dense {
        let doc_id = if let Some(pc) = p_cache {
            let comp = key.encode_composite_key()?;
            pc.key_to_doc.get(&comp).copied()
        } else {
            resolve_doc_id_from_snap(snap, table_id, &key)?
        };
        if let Some(id) = doc_id {
            out.push((u64::from(id), dist));
        }
    }
    Ok(out)
}

fn fuse_results(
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
            .map(|(idx, &(id, dist))| HybridFuseHit {
                id,
                score: dist,
                dense_rank: Some((idx as u32).saturating_add(1)),
                sparse_rank: None,
            })
            .collect(),
        (false, true) => sparse_hits
            .iter()
            .take(top_k)
            .enumerate()
            .map(|(idx, &(id, score))| HybridFuseHit {
                id,
                score,
                dense_rank: None,
                sparse_rank: Some((idx as u32).saturating_add(1)),
            })
            .collect(),
        (false, false) => Vec::new(),
    }
}

fn hydrate_hybrid_items(
    snap: &Snapshot,
    table_id: TableId,
    fused: &[HybridFuseHit],
    include_item: bool,
    p_cache: Option<&CachedPayloadIndex>,
    hydrated: &mut HashMap<u64, Item>,
) -> Result<Vec<HybridScoredItem>> {
    let mut out = Vec::with_capacity(fused.len());
    for hit in fused {
        let doc_u32 = hit.id as u32;
        let key = if let Some(pc) = p_cache
            && let Some(k) = pc.doc_to_key.get(&doc_u32)
        {
            k.clone()
        } else {
            let Some(k) = resolve_doc_key_from_snap(snap, table_id, doc_u32)? else {
                continue;
            };
            k
        };
        let item = if include_item {
            if let Some(cached_item) = hydrated.remove(&hit.id) {
                Some(cached_item)
            } else {
                let r_key = keys::row_key(table_id, &key)?;
                match snap.get(&r_key)? {
                    Some(raw) => Some(decode_row_from_snapshot(snap, &raw)?),
                    None => continue,
                }
            }
        } else {
            None
        };
        out.push(HybridScoredItem {
            key,
            item,
            score: hit.score,
            dense_rank: hit.dense_rank,
            sparse_rank: hit.sparse_rank,
        });
    }
    Ok(out)
}

fn build_dense_only_items(
    snap: &Snapshot,
    req: &HybridQueryReq,
    raw_dense: Vec<(f32, TableKey)>,
) -> Result<Vec<HybridScoredItem>> {
    let mut out = Vec::with_capacity(req.top_k.min(raw_dense.len()));
    for (idx, (dist, key)) in raw_dense.into_iter().take(req.top_k).enumerate() {
        let item = if req.include_item {
            let r_key = keys::row_key(req.table_id, &key)?;
            match snap.get(&r_key)? {
                Some(raw) => Some(decode_row_from_snapshot(snap, &raw)?),
                None => continue,
            }
        } else {
            None
        };
        out.push(HybridScoredItem {
            key,
            item,
            score: dist,
            dense_rank: Some((idx as u32).saturating_add(1)),
            sparse_rank: None,
        });
    }
    Ok(out)
}
