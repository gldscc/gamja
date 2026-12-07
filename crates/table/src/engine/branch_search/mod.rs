//! Branch-isolated Dense Vector, Sparse/Hybrid, and ColBERT Multi-Vector queries
//! unified under the [`VectorSearchPipeline<Q: QueryPlan>`] Template Method.

mod dense;
mod hybrid;
mod multivec;

use self::{dense::DensePlan, hybrid::HybridPlan, multivec::MultiVecPlan};
use crate::{
    engine::{
        TableEngine,
        branch_view::{is_main_latest_context, selector_from_context},
    },
    keys,
};
use branch::{View, is_main_latest_selector};
use contracts::{
    branch::BranchSelector,
    slab::SlabPort,
    table::{
        HybridQueryReq, HybridQueryResp, Item, MultiVectorQueryReq, MultiVectorQueryResp,
        PayloadPredicate, PayloadValue, TableBranchContext, TableId, TableKey, TableSchema,
        VectorQueryReq, VectorQueryResp,
    },
};
use model::{Error, Result};
use std::collections::BinaryHeap;
use volume::Snapshot;

/// Maximum number of rows scanned by branch-isolated brute-force dense, hybrid, or
/// multi-vector queries before failing closed with [`Error::ResourceExhausted`].
pub const MAX_BRANCH_VECTOR_SCAN_ROWS: usize = 100_000;

pub(super) struct PreparedBranchScan<P, S> {
    pub scan_start: Vec<u8>,
    pub scan_end: Option<Vec<u8>>,
    pub prepared: P,
    pub state: S,
}

pub(super) struct RowVisitCtx<'a> {
    pub snap: &'a Snapshot,
    pub slab: &'a dyn SlabPort,
    pub view: &'a View,
    pub schema: &'a TableSchema,
    pub key: TableKey,
    pub raw_val: &'a [u8],
}

pub(super) trait QueryPlan: Sized {
    type Request;
    type Response;
    type Prepared<'a>
    where
        Self: 'a;
    type State;

    fn validate_req(req: &Self::Request) -> Result<()>;
    fn table_id(req: &Self::Request) -> TableId;
    fn consistent_read(req: &Self::Request) -> bool;

    fn fence_pk_bytes(
        &self,
        _schema: &TableSchema,
        _req: &Self::Request,
    ) -> Result<Option<Vec<u8>>> {
        Ok(None)
    }

    fn prepare<'a>(
        &self,
        snap: &Snapshot,
        schema: &'a TableSchema,
        req: &'a Self::Request,
    ) -> Result<PreparedBranchScan<Self::Prepared<'a>, Self::State>>;

    fn visit_row(
        &self,
        row: RowVisitCtx<'_>,
        prepared: &Self::Prepared<'_>,
        state: &mut Self::State,
    ) -> Result<()>;

    fn finish(
        self,
        schema: &TableSchema,
        prepared: Self::Prepared<'_>,
        state: Self::State,
    ) -> Result<Self::Response>;
}

/// Template Method pipeline executing branch-isolated vector, hybrid, and multi-vector queries.
pub(super) struct VectorSearchPipeline<Q: QueryPlan> {
    plan: Q,
}

impl<Q: QueryPlan> VectorSearchPipeline<Q> {
    pub(super) fn new(plan: Q) -> Self {
        Self { plan }
    }

    pub(super) fn execute(
        self,
        engine: &TableEngine,
        req: &Q::Request,
        sel: &BranchSelector,
        max_scan_rows: usize,
    ) -> Result<Q::Response> {
        Q::validate_req(req)?;
        let table_id = Q::table_id(req);
        let (schema, snap) = if Q::consistent_read(req) {
            let schema = engine.get_table_schema(table_id)?;
            let pk_bytes = self.plan.fence_pk_bytes(&schema, req)?;
            engine.bridge.read_fence(table_id, pk_bytes.as_deref())?;
            let snap = engine.store.snapshot()?;
            (schema, snap)
        } else {
            let snap = engine.store.snapshot()?;
            let schema = engine.get_table_schema_from_snap(&snap, table_id)?;
            (schema, snap)
        };
        let PreparedBranchScan {
            scan_start,
            scan_end,
            prepared,
            mut state,
        } = self.plan.prepare(&snap, &schema, req)?;
        let view = View::open(&snap, sel)?;
        let mut scanned_rows = 0usize;
        view.scan_merged_range(
            &snap,
            &scan_start,
            scan_end.as_deref(),
            None,
            true,
            |k, v| {
                check_branch_scan_row_cap(&mut scanned_rows, max_scan_rows)?;
                let key = keys::decode_row_key(table_id, k)?;
                self.plan.visit_row(
                    RowVisitCtx {
                        snap: &snap,
                        slab: engine.slab_port().as_ref(),
                        view: &view,
                        schema: &schema,
                        key,
                        raw_val: v,
                    },
                    &prepared,
                    &mut state,
                )?;
                Ok(true)
            },
        )?;
        let resp = self.plan.finish(&schema, prepared, state)?;
        engine.record_vector_query(table_id);
        Ok(resp)
    }
}

pub(super) fn check_branch_scan_row_cap(scanned_rows: &mut usize, max_rows: usize) -> Result<()> {
    *scanned_rows = scanned_rows.saturating_add(1);
    if *scanned_rows > max_rows {
        return Err(Error::ResourceExhausted(
            format!("branch vector query exceeded maximum scan limit of {max_rows} rows").into(),
        ));
    }
    Ok(())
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
        if is_main_latest_selector(selector) {
            return self.vector_query_impl(req);
        }
        let sel = selector.ok_or(Error::InvalidArgument("missing selector".into()))?;
        VectorSearchPipeline::new(DensePlan).execute(self, req, sel, MAX_BRANCH_VECTOR_SCAN_ROWS)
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
        let sel = selector.ok_or(Error::InvalidArgument("missing selector".into()))?;
        VectorSearchPipeline::new(HybridPlan).execute(self, req, sel, MAX_BRANCH_VECTOR_SCAN_ROWS)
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
        let sel = selector.ok_or(Error::InvalidArgument("missing selector".into()))?;
        VectorSearchPipeline::new(MultiVecPlan).execute(self, req, sel, MAX_BRANCH_VECTOR_SCAN_ROWS)
    }
}

pub(super) struct TopKEntry<const HIGHER_IS_BETTER: bool> {
    pub score: f32,
    pub key: TableKey,
    pub item: Option<Item>,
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
    make_item: impl FnOnce() -> Option<Item>,
) {
    if top_k == 0 {
        return;
    }
    if heap.len() < top_k {
        heap.push(TopKEntry {
            score,
            key,
            item: make_item(),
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
            item: make_item(),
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{
        branch_ctx, create_branch_meta, put, simple_schema, temp_engine, tkey, vec_req,
    };
    use contracts::table::{
        AttributeValue, DeleteItemReq, DistanceMetric, KeyScalar, MultiVectorIndexSpec, PutItemReq,
        QuantizationKind, ReturnValues, TableId, TableSchema, VectorIndexSpec,
    };
    use std::collections::BTreeMap;

    fn search_schema(id: TableId) -> TableSchema {
        let mut s = simple_schema(id, "docs", "pk", true);
        s.vector_indexes.push(VectorIndexSpec {
            name: "vec-idx".into(),
            vector_attr: "emb".into(),
            dimension: 4,
            metric: DistanceMetric::Cosine,
            quantization: QuantizationKind::Float32,
            nlist: 4,
        });
        s.multi_vector_indexes.push(MultiVectorIndexSpec {
            name: "mv-idx".into(),
            attribute: "mv".into(),
            dimensions: 4,
            metric: DistanceMetric::Dot,
            compression: QuantizationKind::Float32,
        });
        s
    }

    fn vitem(sk: i64, emb: Vec<f32>) -> Item {
        BTreeMap::from([
            ("pk".into(), AttributeValue::S("p".into())),
            ("sk".into(), AttributeValue::N(sk.to_string())),
            ("emb".into(), AttributeValue::V(emb.clone())),
            ("mv".into(), AttributeValue::MultiVector(vec![emb])),
        ])
    }

    fn tkey_num(sk: &str) -> TableKey {
        TableKey {
            pk: KeyScalar::String("p".into()),
            sk: Some(KeyScalar::Number(sk.into())),
        }
    }

    #[test]
    fn vector_and_multivec_selector_topk_tie_breaking_and_include_item_flag() {
        let (_dir, store, engine) = temp_engine("branch_search.img").unwrap();
        let tid = TableId(41);
        engine.create_table(&search_schema(tid)).unwrap();
        for (sk, v) in [
            (1, vec![1.0, 0.0, 0.0, 0.0]),
            (30, vec![0.9, 0.0, 0.0, 0.0]),
            (5, vec![0.0, 1.0, 0.0, 0.0]),
            (10, vec![0.9, 0.0, 0.0, 0.0]),
        ] {
            put(&engine, tid, vitem(sk, v)).unwrap();
        }
        create_branch_meta(&store, "topk", None, "docs", None, 1_000);
        let (sel, ctx) = (
            BranchSelector {
                branch_name: Some("topk".into()),
                as_of_ms: None,
            },
            branch_ctx("topk", None),
        );
        engine
            .delete_item_branch(
                &DeleteItemReq {
                    table_id: tid,
                    key: tkey("p", Some(1)),
                    condition: None,
                    return_values: ReturnValues::None,
                },
                Some(&ctx),
            )
            .unwrap();
        for (sk, v) in [
            (20, vec![0.9, 0.0, 0.0, 0.0]),
            (2, vec![0.5, 0.5, 0.0, 0.0]),
            (40, vec![1.5, 0.0, 0.0, 0.0]),
        ] {
            engine
                .put_item_branch(
                    &PutItemReq {
                        table_id: tid,
                        item: vitem(sk, v),
                        condition: None,
                        return_values: ReturnValues::None,
                    },
                    Some(&ctx),
                )
                .unwrap();
        }

        // Dense cosine: sk=10, 20, 30, 40 are collinear ties -> tie-broken ascending (10, 20, 30).
        let mut vq = vec_req(tid, "vec-idx", vec![1.0, 0.0, 0.0, 0.0], 3);
        let with_it = engine.vector_query_selector(&vq, Some(&sel)).unwrap();
        let keys_w: Vec<_> = with_it.hits.iter().map(|h| h.key.clone()).collect();
        assert_eq!(
            keys_w,
            vec![tkey_num("1e1"), tkey_num("2e1"), tkey_num("3e1")]
        );
        assert!(
            with_it
                .hits
                .iter()
                .all(|h| h.item.as_ref().is_some_and(|i| !i.contains_key("emb")))
        );
        vq.include_item = false;
        let without_it = engine.vector_query_selector(&vq, Some(&sel)).unwrap();
        assert_eq!(
            without_it
                .hits
                .iter()
                .map(|h| h.key.clone())
                .collect::<Vec<_>>(),
            keys_w
        );
        assert!(without_it.hits.iter().all(|h| h.item.is_none()));

        // MultiVector dot: sk=40 (1.5) wins, then ties 10 and 20 (0.9) ascending.
        let mut mvq = MultiVectorQueryReq {
            table_id: tid,
            index_name: "mv-idx".into(),
            query_vectors: vec![vec![1.0, 0.0, 0.0, 0.0]],
            payload_filter: None,
            top_k: 3,
            consistent_read: false,
            include_item: true,
            explain: true,
        };
        let mv_w = engine
            .multi_vector_query_selector(&mvq, Some(&sel))
            .unwrap();
        let mv_keys: Vec<_> = mv_w.items.iter().map(|h| h.key.clone()).collect();
        assert_eq!(
            mv_keys,
            vec![tkey_num("4e1"), tkey_num("1e1"), tkey_num("2e1")]
        );
        assert!(mv_w.items.iter().all(|h| h.item.is_some()));
        mvq.include_item = false;
        let mv_wo = engine
            .multi_vector_query_selector(&mvq, Some(&sel))
            .unwrap();
        assert_eq!(
            (
                mv_wo
                    .items
                    .iter()
                    .map(|h| h.key.clone())
                    .collect::<Vec<_>>(),
                mv_wo.plan
            ),
            (mv_keys, mv_w.plan)
        );
        assert!(mv_wo.items.iter().all(|h| h.item.is_none()));
    }

    #[test]
    fn branch_vector_hybrid_and_multivec_enforce_scan_row_cap() {
        assert_eq!(MAX_BRANCH_VECTOR_SCAN_ROWS, 100_000);
        let (_dir, store, engine) = temp_engine("branch_scan_cap.img").unwrap();
        let tid = TableId(42);
        engine.create_table(&search_schema(tid)).unwrap();
        for sk in 1..=4 {
            put(&engine, tid, vitem(sk, vec![1.0, 0.0, 0.0, 0.0])).unwrap();
        }
        create_branch_meta(&store, "cap-test", None, "docs", None, 1_000);
        let sel = BranchSelector {
            branch_name: Some("cap-test".into()),
            as_of_ms: None,
        };

        let vq = vec_req(tid, "vec-idx", vec![1.0, 0.0, 0.0, 0.0], 2);
        assert!(
            VectorSearchPipeline::new(DensePlan)
                .execute(&engine, &vq, &sel, 4)
                .is_ok()
        );
        assert!(matches!(
            VectorSearchPipeline::new(DensePlan).execute(&engine, &vq, &sel, 3),
            Err(Error::ResourceExhausted(_))
        ));

        let hq = HybridQueryReq {
            table_id: tid,
            dense_index: Some("vec-idx".into()),
            dense_vector: Some(vec![1.0, 0.0, 0.0, 0.0]),
            sparse_index: None,
            text_query: None,
            sparse_vector: None,
            payload_filter: None,
            fusion: contracts::table::FusionStrategy::Rrf { k: 60 },
            top_k: 2,
            nprobe: None,
            ef_search: None,
            consistent_read: false,
            include_item: false,
            explain: false,
        };
        assert!(
            VectorSearchPipeline::new(HybridPlan)
                .execute(&engine, &hq, &sel, 4)
                .is_ok()
        );
        assert!(matches!(
            VectorSearchPipeline::new(HybridPlan).execute(&engine, &hq, &sel, 3),
            Err(Error::ResourceExhausted(_))
        ));

        let mvq = MultiVectorQueryReq {
            table_id: tid,
            index_name: "mv-idx".into(),
            query_vectors: vec![vec![1.0, 0.0, 0.0, 0.0]],
            payload_filter: None,
            top_k: 2,
            consistent_read: false,
            include_item: false,
            explain: false,
        };
        assert!(
            VectorSearchPipeline::new(MultiVecPlan)
                .execute(&engine, &mvq, &sel, 4)
                .is_ok()
        );
        assert!(matches!(
            VectorSearchPipeline::new(MultiVecPlan).execute(&engine, &mvq, &sel, 3),
            Err(Error::ResourceExhausted(_))
        ));
    }
}
