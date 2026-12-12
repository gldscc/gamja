//! Pipeline stage descriptors, score fusion (`Rrf` / `WeightedLinear`),
//! and zero-hydration item materialization.

use crate::{
    engine::{
        TableEngine,
        codec::{decode_row_from_snapshot, row_is_expired},
        hybrid::cache::{CachedPayloadIndex, resolve_doc_key_from_snap},
    },
    keys,
};
use contracts::table::{
    ExecutionPath, FusionStrategy, HybridQueryReq, HybridScoredItem, Item, QueryPlanInfo, TableId,
    TableKey, VectorSearchHit,
};
use model::Result;
use std::sync::Arc;
use vector::{DocBitset, LinearNorm, sparse::HybridFuseHit};
use volume::Snapshot;

pub(crate) enum FilterConstraint {
    ExactIds(Vec<u32>),
    Bitmap(Arc<DocBitset>),
}

impl FilterConstraint {
    #[inline]
    pub(crate) fn allows_doc_id(&self, doc_id: u64) -> bool {
        match self {
            Self::ExactIds(ids) => ids.binary_search(&(doc_id as u32)).is_ok(),
            Self::Bitmap(bitset) => bitset.contains(doc_id as u32),
        }
    }
}

pub(crate) struct PayloadFilterState {
    pub(crate) cache: Arc<CachedPayloadIndex>,
    pub(crate) constraint: FilterConstraint,
    pub(crate) estimated_candidates: u64,
    pub(crate) selectivity_bps: u16,
}

pub(crate) enum FilterStage {
    Unfiltered,
    Filtered(PayloadFilterState),
}

impl FilterStage {
    #[inline]
    pub(crate) fn is_filtered(&self) -> bool {
        matches!(self, Self::Filtered(_))
    }

    #[inline]
    pub(crate) fn is_empty_exact(&self) -> bool {
        matches!(
            self,
            Self::Filtered(PayloadFilterState {
                constraint: FilterConstraint::ExactIds(ids),
                ..
            }) if ids.is_empty()
        )
    }

    #[inline]
    pub(crate) fn allows_doc_id(&self, doc_id: u64) -> bool {
        match self {
            Self::Unfiltered => true,
            Self::Filtered(state) => state.constraint.allows_doc_id(doc_id),
        }
    }

    #[inline]
    pub(crate) fn selectivity_bps(&self) -> u16 {
        match self {
            Self::Unfiltered => 10_000,
            Self::Filtered(state) => state.selectivity_bps,
        }
    }

    #[inline]
    pub(crate) fn estimated_candidates(&self) -> Option<u64> {
        match self {
            Self::Unfiltered => None,
            Self::Filtered(state) => Some(state.estimated_candidates),
        }
    }

    #[inline]
    pub(crate) fn payload_cache(&self) -> Option<&CachedPayloadIndex> {
        match self {
            Self::Unfiltered => None,
            Self::Filtered(state) => Some(&state.cache),
        }
    }
}

pub(crate) enum DenseLegHits {
    Empty,
    Unmapped(Vec<(f32, TableKey)>),
    Mapped(Vec<(u64, f32)>),
}

impl DenseLegHits {
    #[inline]
    pub(crate) fn len(&self) -> usize {
        match self {
            Self::Empty => 0,
            Self::Unmapped(v) => v.len(),
            Self::Mapped(v) => v.len(),
        }
    }

    #[inline]
    pub(crate) fn as_mapped(&self) -> &[(u64, f32)] {
        match self {
            Self::Mapped(v) => v,
            Self::Empty | Self::Unmapped(_) => &[],
        }
    }
}

enum HydratedRow {
    Present(Option<Item>),
    Missing,
}

pub(crate) fn build_hybrid_plan_info(
    dense_active: bool,
    sparse_active: bool,
    fusion: FusionStrategy,
    filter: &FilterStage,
    candidate_count: usize,
) -> QueryPlanInfo {
    match filter {
        FilterStage::Filtered(state) => {
            let execution_path = match state.constraint {
                FilterConstraint::ExactIds(_) => ExecutionPath::PayloadPreFilterExact,
                FilterConstraint::Bitmap(_) => ExecutionPath::PostFilterIvfBitmap,
            };
            QueryPlanInfo {
                execution_path,
                estimated_candidates: state.estimated_candidates,
                selectivity_bps: state.selectivity_bps,
            }
        }
        FilterStage::Unfiltered => {
            let execution_path = match (dense_active, sparse_active, fusion) {
                (true, true, FusionStrategy::Rrf { .. }) => ExecutionPath::HybridRrf,
                (true, true, FusionStrategy::WeightedLinear { .. }) => ExecutionPath::HybridLinear,
                (true, false, _) => ExecutionPath::DenseOnly,
                (false, true, _) => ExecutionPath::SparseWand,
                (false, false, _) => ExecutionPath::DenseOnly,
            };
            QueryPlanInfo {
                execution_path,
                estimated_candidates: candidate_count as u64,
                selectivity_bps: 10_000,
            }
        }
    }
}

pub(crate) struct HybridResponseContext<'a> {
    pub engine: &'a TableEngine,
    pub snap: &'a Snapshot,
    pub req: &'a HybridQueryReq,
    pub dense_active: bool,
    pub sparse_active: bool,
    pub dense_hits: DenseLegHits,
    pub sparse_hits: &'a [(u64, f32)],
    pub p_cache: Option<&'a CachedPayloadIndex>,
}

pub(crate) fn materialize_hybrid_response(
    ctx: HybridResponseContext<'_>,
) -> Result<Vec<HybridScoredItem>> {
    if let DenseLegHits::Unmapped(raw_dense) = ctx.dense_hits {
        return materialize_dense_only_items(ctx.engine, ctx.snap, ctx.req, raw_dense);
    }
    let fused = fuse_results(
        ctx.dense_active,
        ctx.sparse_active,
        ctx.dense_hits.as_mapped(),
        ctx.sparse_hits,
        ctx.req.fusion,
        ctx.req.top_k,
    );
    materialize_hybrid_items(
        ctx.engine,
        ctx.snap,
        ctx.req.table_id,
        &fused,
        ctx.req.include_item,
        ctx.p_cache,
    )
}

pub(crate) fn fuse_results(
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
        (true, false) => single_leg_hits(dense_hits, top_k, true),
        (false, true) => single_leg_hits(sparse_hits, top_k, false),
        (false, false) => Vec::new(),
    }
}

fn single_leg_hits(hits: &[(u64, f32)], top_k: usize, is_dense: bool) -> Vec<HybridFuseHit> {
    let cap = top_k.min(hits.len());
    let mut out = Vec::with_capacity(cap);
    for (idx, &(id, score)) in hits.iter().take(top_k).enumerate() {
        let rank = Some((idx as u32).saturating_add(1));
        out.push(HybridFuseHit {
            id,
            score,
            dense_rank: is_dense.then_some(rank).flatten(),
            sparse_rank: (!is_dense).then_some(rank).flatten(),
        });
    }
    out
}

fn materialize_hybrid_items(
    engine: &TableEngine,
    snap: &Snapshot,
    table_id: TableId,
    fused: &[HybridFuseHit],
    include_item: bool,
    p_cache: Option<&CachedPayloadIndex>,
) -> Result<Vec<HybridScoredItem>> {
    let mut out = Vec::with_capacity(fused.len());
    for hit in fused {
        let Some(key) = resolve_key(snap, table_id, hit.id as u32, p_cache)? else {
            continue;
        };
        let HydratedRow::Present(item) =
            hydrate_row_if_requested(engine, snap, table_id, &key, include_item)?
        else {
            continue;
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

fn materialize_dense_only_items(
    engine: &TableEngine,
    snap: &Snapshot,
    req: &HybridQueryReq,
    raw_dense: Vec<(f32, TableKey)>,
) -> Result<Vec<HybridScoredItem>> {
    let mut out = Vec::with_capacity(req.top_k.min(raw_dense.len()));
    for (dist, key) in raw_dense {
        let HydratedRow::Present(item) =
            hydrate_row_if_requested(engine, snap, req.table_id, &key, req.include_item)?
        else {
            continue;
        };
        let rank = (out.len() as u32).saturating_add(1);
        out.push(HybridScoredItem {
            key,
            item,
            score: dist,
            dense_rank: Some(rank),
            sparse_rank: None,
        });
        if out.len() == req.top_k {
            break;
        }
    }
    Ok(out)
}

pub(crate) fn materialize_multivec_items(
    engine: &TableEngine,
    snap: &Snapshot,
    table_id: TableId,
    ranked: Vec<(TableKey, f32)>,
    include_item: bool,
) -> Result<Vec<VectorSearchHit>> {
    let mut items = Vec::with_capacity(ranked.len());
    for (key, score) in ranked {
        let HydratedRow::Present(item) =
            hydrate_row_if_requested(engine, snap, table_id, &key, include_item)?
        else {
            continue;
        };
        items.push(VectorSearchHit { key, item, score });
    }
    Ok(items)
}

#[inline]
fn resolve_key(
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

#[inline]
fn hydrate_row_if_requested(
    engine: &TableEngine,
    snap: &Snapshot,
    table_id: TableId,
    key: &TableKey,
    include_item: bool,
) -> Result<HydratedRow> {
    let r_key = keys::row_key(table_id, key)?;
    if include_item {
        engine.cold_runtime.perf().record_item_hydration_read();
    }
    Ok(snap
        .get_with(&r_key, |raw| {
            if row_is_expired(raw) {
                return Ok(HydratedRow::Missing);
            }
            let item = include_item
                .then(|| decode_row_from_snapshot(snap, engine.slab_port().as_ref(), raw))
                .transpose()?;
            Ok(HydratedRow::Present(item))
        })?
        .unwrap_or(HydratedRow::Missing))
}
