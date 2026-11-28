//! Branch-isolated Dense Vector, Sparse/Hybrid, and ColBERT Multi-Vector queries.

mod dense;
mod hybrid;
mod multivec;

use crate::engine::{
    TableEngine,
    branch_view::{is_main_latest_context, is_main_latest_selector, selector_from_context},
};
use contracts::{
    branch::BranchSelector,
    table::{
        HybridQueryReq, HybridQueryResp, Item, MultiVectorQueryReq, MultiVectorQueryResp,
        TableBranchContext, TableKey, VectorQueryReq, VectorQueryResp,
    },
};
use model::{Error, Result};
use std::collections::BinaryHeap;
use vector::{
    PayloadPredicate as VPayloadPredicate, PayloadQueryValue as VPayloadQueryValue,
    PayloadValue as VPayloadValue,
};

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
        let sel = selector.ok_or(Error::InvalidArgument("missing selector"))?;
        dense::execute_vector_query_selector(self, req, sel)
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
        let sel = selector.ok_or(Error::InvalidArgument("missing selector"))?;
        hybrid::execute_hybrid_query_selector(self, req, sel)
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
        let sel = selector.ok_or(Error::InvalidArgument("missing selector"))?;
        multivec::execute_multi_vector_query_selector(self, req, sel)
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
    attrs: &[(String, VPayloadValue)],
    pred: &VPayloadPredicate,
) -> bool {
    match pred {
        VPayloadPredicate::Eq { field, value } => attrs
            .iter()
            .find(|(f, _)| f == field)
            .is_some_and(|(_, v)| payload_eq(v, value)),
        VPayloadPredicate::In { field, values } => attrs
            .iter()
            .find(|(f, _)| f == field)
            .is_some_and(|(_, v)| values.iter().any(|q| payload_eq(v, q))),
        VPayloadPredicate::Range {
            field,
            min,
            min_inclusive,
            max,
            max_inclusive,
        } => attrs.iter().find(|(f, _)| f == field).is_some_and(|(_, v)| {
            let VPayloadValue::Numeric(n) = v else {
                return false;
            };
            let lo_ok = min.is_none_or(|lo| if *min_inclusive { *n >= lo } else { *n > lo });
            let hi_ok = max.is_none_or(|hi| if *max_inclusive { *n <= hi } else { *n < hi });
            lo_ok && hi_ok
        }),
        VPayloadPredicate::BoolEq { field, value } => attrs
            .iter()
            .find(|(f, _)| f == field)
            .is_some_and(|(_, v)| matches!(v, VPayloadValue::Bool(b) if b == value)),
        VPayloadPredicate::TagContainsAny { field, tags } => {
            attrs.iter().find(|(f, _)| f == field).is_some_and(|(_, v)| {
                matches!(v, VPayloadValue::TagSet(doc_tags) if doc_tags.iter().any(|t| tags.contains(t)))
            })
        }
        VPayloadPredicate::TagContainsAll { field, tags } => {
            attrs.iter().find(|(f, _)| f == field).is_some_and(|(_, v)| {
                matches!(v, VPayloadValue::TagSet(doc_tags) if tags.iter().all(|t| doc_tags.contains(t)))
            })
        }
        VPayloadPredicate::And(children) => {
            children.iter().all(|c| matches_payload_pred(attrs, c))
        }
        VPayloadPredicate::Or(children) => {
            children.iter().any(|c| matches_payload_pred(attrs, c))
        }
    }
}

fn payload_eq(val: &VPayloadValue, q: &VPayloadQueryValue) -> bool {
    match (val, q) {
        (VPayloadValue::Keyword(a), VPayloadQueryValue::Keyword(b)) => a == b,
        (VPayloadValue::Numeric(a), VPayloadQueryValue::Numeric(b)) => {
            (a - b).abs() <= f64::EPSILON
        }
        (VPayloadValue::Bool(a), VPayloadQueryValue::Bool(b)) => a == b,
        (VPayloadValue::TagSet(tags), VPayloadQueryValue::Keyword(b)) => tags.contains(b),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::branch_view::{BRANCH_PIN_PREFIX, branch_meta_key};
    use contracts::{
        branch::{BranchId, BranchRef, BranchScope, BranchStatus},
        table::{
            AttributeType, AttributeValue, DeleteItemReq, DistanceMetric, KeyAttribute, KeyScalar,
            KeySchema, MultiVectorIndexSpec, ProvisionedThroughput, PutItemReq, QuantizationKind,
            ReturnValues, TableId, TablePort, TableSchema, VectorIndexSpec,
        },
    };
    use std::{collections::BTreeMap, sync::Arc, time::Duration};
    use volume::{Limits, Store, device::Group};

    fn open_test_engine() -> (tempfile::TempDir, Arc<Store>, TableEngine) {
        let dir = tempfile::tempdir().expect("tempdir");
        let group =
            Group::create_image(dir.path().join("branch_search.img"), 32 << 20).expect("image");
        let store = Arc::new(Store::new(group, Limits::default()).expect("store"));
        let engine = TableEngine::new(Arc::clone(&store));
        (dir, store, engine)
    }

    fn create_branch(store: &Store, name: &str, table_name: &str) {
        let bid = BranchId::parse(name).expect("valid branch");
        store
            .transaction_wait(Duration::from_secs(5), |tx| {
                let base_gen = tx.generation();
                let meta = BranchRef {
                    branch_id: bid.clone(),
                    parent_branch: None,
                    scope: BranchScope::Table(table_name.to_owned()),
                    base_generation: base_gen,
                    base_timestamp_ms: 1_000,
                    created_at_ms: 1_000,
                    overlay_key_count: 0,
                    status: BranchStatus::Active,
                };
                tx.put(
                    &branch_meta_key(&bid),
                    &serde_json::to_vec(&meta).expect("serialize BranchRef"),
                )?;
                let mut pin_key = Vec::from(BRANCH_PIN_PREFIX);
                pin_key.extend_from_slice(bid.as_bytes());
                tx.put(&pin_key, &base_gen.to_be_bytes())?;
                Ok(())
            })
            .expect("create branch");
    }

    fn search_schema(id: TableId) -> TableSchema {
        TableSchema {
            id,
            name: "docs".to_owned(),
            key_schema: KeySchema {
                partition_key: KeyAttribute {
                    name: "pk".to_owned(),
                    kind: AttributeType::String,
                },
                sort_key: Some(KeyAttribute {
                    name: "sk".to_owned(),
                    kind: AttributeType::Number,
                }),
            },
            lsis: Vec::new(),
            gsis: Vec::new(),
            vector_indexes: vec![VectorIndexSpec {
                name: "vec-idx".to_owned(),
                vector_attr: "emb".to_owned(),
                dimension: 4,
                metric: DistanceMetric::Cosine,
                quantization: QuantizationKind::Float32,
                nlist: 4,
            }],
            sparse_indexes: Vec::new(),
            payload_indexes: Vec::new(),
            multi_vector_indexes: vec![MultiVectorIndexSpec {
                name: "mv-idx".to_owned(),
                attribute: "mv".to_owned(),
                dimensions: 4,
                metric: DistanceMetric::Dot,
                compression: QuantizationKind::Float32,
            }],
            ttl: None,
            throughput: ProvisionedThroughput::default(),
            created_at_ms: 1_700_000_000_000,
        }
    }

    fn make_item(pk: &str, sk: i64, emb: Vec<f32>) -> Item {
        BTreeMap::from([
            ("pk".to_owned(), AttributeValue::S(pk.to_owned())),
            ("sk".to_owned(), AttributeValue::N(sk.to_string())),
            ("emb".to_owned(), AttributeValue::V(emb.clone())),
            ("mv".to_owned(), AttributeValue::MultiVector(vec![emb])),
        ])
    }

    fn tkey(pk: &str, sk: i64) -> TableKey {
        TableKey {
            pk: KeyScalar::String(pk.to_owned()),
            sk: Some(KeyScalar::Number(sk.to_string())),
        }
    }

    fn tkey_num(pk: &str, sk: &str) -> TableKey {
        TableKey {
            pk: KeyScalar::String(pk.to_owned()),
            sk: Some(KeyScalar::Number(sk.to_owned())),
        }
    }

    #[test]
    fn vector_query_selector_topk_tie_breaking_and_include_item_flag() {
        let (_dir, store, engine) = open_test_engine();
        let tid = TableId(41);
        engine.create_table(&search_schema(tid)).expect("create");

        // Seed main with 4 rows; sk=1 will be deleted on branch.
        for (sk, vec) in [
            (1, vec![1.0, 0.0, 0.0, 0.0]),
            (30, vec![1.0, 0.0, 0.0, 0.0]),
            (5, vec![0.0, 1.0, 0.0, 0.0]),
            (10, vec![1.0, 0.0, 0.0, 0.0]),
        ] {
            engine
                .put_item(&PutItemReq {
                    table_id: tid,
                    item: make_item("p", sk, vec),
                    condition: None,
                    return_values: ReturnValues::None,
                })
                .expect("put main");
        }

        create_branch(&store, "vec-topk", "docs");
        let sel = BranchSelector {
            branch_name: Some("vec-topk".to_owned()),
            as_of_ms: None,
        };
        let ctx = TableBranchContext {
            branch_name: Some("vec-topk".to_owned()),
            as_of_ms: None,
        };
        engine
            .delete_item_branch(
                &DeleteItemReq {
                    table_id: tid,
                    key: tkey("p", 1),
                    condition: None,
                    return_values: ReturnValues::None,
                },
                Some(&ctx),
            )
            .expect("delete sk=1 on branch");
        // Insert sk=20 (exact tie with 10 and 30) and sk=2 (worse score).
        for (sk, vec) in [
            (20, vec![1.0, 0.0, 0.0, 0.0]),
            (2, vec![0.8, 0.6, 0.0, 0.0]),
            (40, vec![0.5, 0.866, 0.0, 0.0]),
        ] {
            engine
                .put_item_branch(
                    &PutItemReq {
                        table_id: tid,
                        item: make_item("p", sk, vec),
                        condition: None,
                        return_values: ReturnValues::None,
                    },
                    Some(&ctx),
                )
                .expect("put branch");
        }

        // Top-3 must return exact tie-broken order: sk=10, sk=20, sk=30.
        let with_item = engine
            .vector_query_selector(
                &VectorQueryReq {
                    table_id: tid,
                    index_name: "vec-idx".to_owned(),
                    partition_key: None,
                    vector: vec![1.0, 0.0, 0.0, 0.0],
                    top_k: 3,
                    nprobe: None,
                    oversample: None,
                    filter: None,
                    consistent_read: false,
                    include_vector: false,
                    include_item: true,
                },
                Some(&sel),
            )
            .expect("vector_query_selector include_item=true");
        let keys_with: Vec<TableKey> = with_item.hits.iter().map(|h| h.key.clone()).collect();
        assert_eq!(
            keys_with,
            vec![
                tkey_num("p", "1e1"),
                tkey_num("p", "2e1"),
                tkey_num("p", "3e1")
            ]
        );
        assert!(
            with_item
                .hits
                .iter()
                .all(|h| h.item.as_ref().is_some_and(|it| !it.contains_key("emb")))
        );

        let without_item = engine
            .vector_query_selector(
                &VectorQueryReq {
                    table_id: tid,
                    index_name: "vec-idx".to_owned(),
                    partition_key: None,
                    vector: vec![1.0, 0.0, 0.0, 0.0],
                    top_k: 3,
                    nprobe: None,
                    oversample: None,
                    filter: None,
                    consistent_read: false,
                    include_vector: false,
                    include_item: false,
                },
                Some(&sel),
            )
            .expect("vector_query_selector include_item=false");
        let keys_without: Vec<TableKey> = without_item.hits.iter().map(|h| h.key.clone()).collect();
        assert_eq!(keys_without, keys_with);
        assert!(without_item.hits.iter().all(|h| h.item.is_none()));
    }

    #[test]
    fn multi_vector_query_selector_topk_tie_breaking_and_include_item_flag() {
        let (_dir, store, engine) = open_test_engine();
        let tid = TableId(42);
        engine.create_table(&search_schema(tid)).expect("create");

        for (sk, vec) in [
            (1, vec![1.0, 0.0, 0.0, 0.0]),
            (30, vec![0.9, 0.0, 0.0, 0.0]),
            (5, vec![0.1, 0.0, 0.0, 0.0]),
            (10, vec![0.9, 0.0, 0.0, 0.0]),
        ] {
            engine
                .put_item(&PutItemReq {
                    table_id: tid,
                    item: make_item("p", sk, vec),
                    condition: None,
                    return_values: ReturnValues::None,
                })
                .expect("put main");
        }

        create_branch(&store, "mv-topk", "docs");
        let sel = BranchSelector {
            branch_name: Some("mv-topk".to_owned()),
            as_of_ms: None,
        };
        let ctx = TableBranchContext {
            branch_name: Some("mv-topk".to_owned()),
            as_of_ms: None,
        };
        engine
            .delete_item_branch(
                &DeleteItemReq {
                    table_id: tid,
                    key: tkey("p", 1),
                    condition: None,
                    return_values: ReturnValues::None,
                },
                Some(&ctx),
            )
            .expect("delete sk=1 on branch");
        for (sk, vec) in [
            (20, vec![0.9, 0.0, 0.0, 0.0]),
            (2, vec![0.5, 0.0, 0.0, 0.0]),
            (40, vec![1.5, 0.0, 0.0, 0.0]),
        ] {
            engine
                .put_item_branch(
                    &PutItemReq {
                        table_id: tid,
                        item: make_item("p", sk, vec),
                        condition: None,
                        return_values: ReturnValues::None,
                    },
                    Some(&ctx),
                )
                .expect("put branch");
        }

        // Top-3 must return highest score first (sk=40), then ties in ascending TableKey (sk=10, sk=20).
        let with_item = engine
            .multi_vector_query_selector(
                &MultiVectorQueryReq {
                    table_id: tid,
                    index_name: "mv-idx".to_owned(),
                    query_vectors: vec![vec![1.0, 0.0, 0.0, 0.0]],
                    payload_filter: None,
                    top_k: 3,
                    consistent_read: false,
                    include_item: true,
                    explain: true,
                },
                Some(&sel),
            )
            .expect("multi_vector_query_selector include_item=true");
        let keys_with: Vec<TableKey> = with_item.items.iter().map(|h| h.key.clone()).collect();
        assert_eq!(
            keys_with,
            vec![
                tkey_num("p", "4e1"),
                tkey_num("p", "1e1"),
                tkey_num("p", "2e1")
            ]
        );
        assert!(with_item.items.iter().all(|h| h.item.is_some()));

        let without_item = engine
            .multi_vector_query_selector(
                &MultiVectorQueryReq {
                    table_id: tid,
                    index_name: "mv-idx".to_owned(),
                    query_vectors: vec![vec![1.0, 0.0, 0.0, 0.0]],
                    payload_filter: None,
                    top_k: 3,
                    consistent_read: false,
                    include_item: false,
                    explain: true,
                },
                Some(&sel),
            )
            .expect("multi_vector_query_selector include_item=false");
        let keys_without: Vec<TableKey> =
            without_item.items.iter().map(|h| h.key.clone()).collect();
        assert_eq!(keys_without, keys_with);
        assert!(without_item.items.iter().all(|h| h.item.is_none()));
        assert_eq!(without_item.plan, with_item.plan);
    }
}
