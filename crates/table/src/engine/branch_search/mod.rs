//! Branch-aware three-set vector search (Dense, Hybrid, and ColBERT Multi-Vector):
//! - Set 1: main ANN / Block-Max WAND / MultiVector index excluding shadowed keys.
//! - Set 2: branch overlay rows (scored exactly; tombstones mask base/ancestors).
//! - Set 3: main drift since base via generation-ordered `\x82branch_hgen/` + `\x82branch_hist/` pre-images.
//! - Fails closed with [`BranchSearchTooLarge`] when `overlay + drift` exceeds [`BranchSearchBudget`].

mod delta;
mod delta_refresh;
mod dense;
mod hybrid;
mod multivec;
mod sparse;
#[cfg(test)]
mod tests;

pub(crate) use delta::BranchDeltaCache;
pub use sparse::BranchBm25Stats;

use crate::{
    engine::{
        TableEngine,
        branch_view::{is_main_latest_context, selector_from_context},
        codec::{decode_row_from_snapshot, row_is_expired},
    },
    keys,
};
use branch::is_main_latest_selector;
use contracts::{
    branch::BranchSelector,
    table::{
        HybridQueryReq, HybridQueryResp, Item, MultiVectorQueryReq, MultiVectorQueryResp,
        PayloadPredicate, PayloadValue, TableBranchContext, TableId, TableKey, VectorQueryReq,
        VectorQueryResp,
    },
};
use model::{Error, Result};
use std::{collections::BinaryHeap, fmt};
use volume::Snapshot;

/// Default maximum number of changed rows (`overlay + drift`) scored exactly in branch vector search.
pub const DEFAULT_MAX_EXACT_ROWS: usize = 100_000;

/// Maximum number of bounded candidate-expansion re-queries against main's dense ANN index.
pub const MAX_MAIN_REQUERIES: usize = 4;

/// Exact-scoring budget controlling the maximum `overlay + drift` size for branch vector search.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BranchSearchBudget {
    pub max_exact_rows: usize,
}

impl Default for BranchSearchBudget {
    fn default() -> Self {
        Self {
            max_exact_rows: DEFAULT_MAX_EXACT_ROWS,
        }
    }
}

/// Fail-closed error returned when a branch's exact-scoring set (`overlay + drift`)
/// exceeds [`BranchSearchBudget::max_exact_rows`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BranchSearchTooLarge {
    pub exact_rows: usize,
    pub max_exact_rows: usize,
}

impl fmt::Display for BranchSearchTooLarge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "BranchSearchTooLarge: branch exact set ({} changed rows) exceeds budget ({}); \
             run `gamja branch` merge or rebase to reduce branch divergence",
            self.exact_rows, self.max_exact_rows
        )
    }
}

impl std::error::Error for BranchSearchTooLarge {}

impl From<BranchSearchTooLarge> for Error {
    fn from(err: BranchSearchTooLarge) -> Self {
        Error::ResourceExhausted(err.to_string().into())
    }
}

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
        self.vector_query_selector_with_budget(req, selector, BranchSearchBudget::default())
    }

    pub fn vector_query_selector_with_budget(
        &self,
        req: &VectorQueryReq,
        selector: Option<&BranchSelector>,
        budget: BranchSearchBudget,
    ) -> Result<VectorQueryResp> {
        if is_main_latest_selector(selector) {
            return self.vector_query_impl(req);
        }
        let sel = selector.ok_or(Error::InvalidArgument("missing selector".into()))?;
        dense::execute_dense_branch_query(self, req, sel, budget)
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
        self.hybrid_query_selector_with_budget(req, selector, BranchSearchBudget::default())
    }

    pub fn hybrid_query_selector_with_budget(
        &self,
        req: &HybridQueryReq,
        selector: Option<&BranchSelector>,
        budget: BranchSearchBudget,
    ) -> Result<HybridQueryResp> {
        if is_main_latest_selector(selector) {
            return self.hybrid_query_impl(req);
        }
        let sel = selector.ok_or(Error::InvalidArgument("missing selector".into()))?;
        hybrid::execute_hybrid_branch_query(self, req, sel, budget)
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
        self.multi_vector_query_selector_with_budget(req, selector, BranchSearchBudget::default())
    }

    pub fn multi_vector_query_selector_with_budget(
        &self,
        req: &MultiVectorQueryReq,
        selector: Option<&BranchSelector>,
        budget: BranchSearchBudget,
    ) -> Result<MultiVectorQueryResp> {
        if is_main_latest_selector(selector) {
            return self.multi_vector_query_impl(req);
        }
        let sel = selector.ok_or(Error::InvalidArgument("missing selector".into()))?;
        multivec::execute_multivec_branch_query(self, req, sel, budget)
    }
}

pub(super) fn hydrate_main_row_optional(
    engine: &TableEngine,
    snap: &Snapshot,
    table_id: TableId,
    key: &TableKey,
) -> Result<Option<Item>> {
    let r_key = keys::row_key(table_id, key)?;
    engine.cold_runtime.perf().record_item_hydration_read();
    snap.get_with(&r_key, |raw| {
        (!row_is_expired(raw))
            .then(|| decode_row_from_snapshot(snap, engine.slab_port().as_ref(), raw))
            .transpose()
    })
    .map(Option::flatten)
}

pub(super) struct TopKEntry<const HIGHER_IS_BETTER: bool> {
    pub score: f32,
    pub key: TableKey,
    pub live_idx: Option<usize>,
}

impl<const HIGHER_IS_BETTER: bool> TopKEntry<HIGHER_IS_BETTER> {
    fn cmp_rank(&self, other: &Self) -> std::cmp::Ordering {
        let score_ord = if HIGHER_IS_BETTER {
            other.score.total_cmp(&self.score)
        } else {
            self.score.total_cmp(&other.score)
        };
        score_ord.then_with(|| cmp_table_key(&self.key, &other.key))
    }
}

impl<const HIGHER_IS_BETTER: bool> PartialEq for TopKEntry<HIGHER_IS_BETTER> {
    fn eq(&self, other: &Self) -> bool {
        self.cmp_rank(other) == std::cmp::Ordering::Equal
    }
}

impl<const HIGHER_IS_BETTER: bool> Eq for TopKEntry<HIGHER_IS_BETTER> {}

impl<const HIGHER_IS_BETTER: bool> PartialOrd for TopKEntry<HIGHER_IS_BETTER> {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl<const HIGHER_IS_BETTER: bool> Ord for TopKEntry<HIGHER_IS_BETTER> {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.cmp_rank(other)
    }
}

pub(super) fn push_top_k<const HIGHER_IS_BETTER: bool>(
    heap: &mut BinaryHeap<TopKEntry<HIGHER_IS_BETTER>>,
    top_k: usize,
    score: f32,
    key: TableKey,
    live_idx: impl FnOnce() -> Option<usize>,
) {
    if top_k == 0 {
        return;
    }
    if heap.len() < top_k {
        heap.push(TopKEntry {
            score,
            key,
            live_idx: live_idx(),
        });
        return;
    }
    let replace = heap.peek().is_some_and(|worst| {
        let score_ord = if HIGHER_IS_BETTER {
            worst.score.total_cmp(&score)
        } else {
            score.total_cmp(&worst.score)
        };
        score_ord
            .then_with(|| cmp_table_key(&key, &worst.key))
            .is_lt()
    });
    if replace {
        heap.pop();
        heap.push(TopKEntry {
            score,
            key,
            live_idx: live_idx(),
        });
    }
}

pub(super) fn cmp_table_key(a: &TableKey, b: &TableKey) -> std::cmp::Ordering {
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

pub(super) fn matches_payload_pred(
    attrs: &[(String, PayloadValue)],
    pred: &PayloadPredicate,
) -> bool {
    match pred {
        PayloadPredicate::Eq { attribute, value } => attrs
            .iter()
            .find(|(f, _)| f == attribute)
            .is_some_and(|(_, v)| payload_eq(v, value)),
        PayloadPredicate::In { attribute, values } => attrs
            .iter()
            .find(|(f, _)| f == attribute)
            .is_some_and(|(_, v)| values.iter().any(|q| payload_eq(v, q))),
        PayloadPredicate::Range {
            attribute,
            min,
            max,
        } => matches_range(attrs, attribute, *min, true, *max, true),
        PayloadPredicate::RangeBounds {
            attribute,
            min,
            min_inclusive,
            max,
            max_inclusive,
        } => matches_range(attrs, attribute, *min, *min_inclusive, *max, *max_inclusive),
        PayloadPredicate::BoolEq { attribute, value } => attrs
            .iter()
            .find(|(f, _)| f == attribute)
            .is_some_and(|(_, v)| matches!(v, PayloadValue::Bool(b) if b == value)),
        PayloadPredicate::TagContainsAny { attribute, tags } => attrs
            .iter()
            .find(|(f, _)| f == attribute)
            .is_some_and(|(_, v)| {
                matches!(v, PayloadValue::TagSet(doc_tags) if doc_tags.iter().any(|t| tags.contains(t)))
            }),
        PayloadPredicate::TagContainsAll { attribute, tags } => attrs
            .iter()
            .find(|(f, _)| f == attribute)
            .is_some_and(|(_, v)| {
                matches!(v, PayloadValue::TagSet(doc_tags) if tags.iter().all(|t| doc_tags.contains(t)))
            }),
        PayloadPredicate::And(children) => {
            children.iter().all(|c| matches_payload_pred(attrs, c))
        }
        PayloadPredicate::Or(children) => {
            children.iter().any(|c| matches_payload_pred(attrs, c))
        }
    }
}

fn matches_range(
    attrs: &[(String, PayloadValue)],
    attribute: &str,
    min: Option<f64>,
    min_inclusive: bool,
    max: Option<f64>,
    max_inclusive: bool,
) -> bool {
    attrs
        .iter()
        .find(|(f, _)| f == attribute)
        .is_some_and(|(_, v)| {
            let Some(n) = v.as_f64() else {
                return false;
            };
            let lo_ok = min.is_none_or(|lo| if min_inclusive { n >= lo } else { n > lo });
            let hi_ok = max.is_none_or(|hi| if max_inclusive { n <= hi } else { n < hi });
            lo_ok && hi_ok
        })
}

fn payload_eq(val: &PayloadValue, q: &PayloadValue) -> bool {
    match (val, q) {
        (PayloadValue::Keyword(a), PayloadValue::Keyword(b)) => a == b,
        (
            a @ (PayloadValue::Int(_) | PayloadValue::Float(_)),
            b @ (PayloadValue::Int(_) | PayloadValue::Float(_)),
        ) => match (a.as_f64(), b.as_f64()) {
            (Some(x), Some(y)) => (x - y).abs() <= f64::EPSILON,
            _ => false,
        },
        (PayloadValue::Bool(a), PayloadValue::Bool(b)) => a == b,
        (PayloadValue::TagSet(tags), PayloadValue::Keyword(b)) => tags.contains(b),
        _ => false,
    }
}
