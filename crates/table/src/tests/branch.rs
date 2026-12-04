//! Branch isolation, LSI/Query/Scan overlay, Vector/Hybrid/MultiVector branch search,
//! `as_of_ms` time-travel, read-only guard, and reopen durability tests for `TableEngine`.

use crate::{
    engine::TableEngine,
    test_support::{
        branch_ctx, create_branch_meta, hybrid_req, open_store, put, scan_req, simple_schema, tkey,
        vec_req,
    },
};
use contracts::{
    branch::BranchSelector,
    table::{
        AttributeType, AttributeValue, DeleteItemReq, DistanceMetric, GetItemReq, Item,
        KeyAttribute, KeyCondition, LocalSecondaryIndex, MultiVectorIndexSpec, MultiVectorQueryReq,
        PayloadFieldType, PayloadIndexSpec, PayloadPredicate, PayloadValue, Projection, PutItemReq,
        QuantizationKind, QueryReq, ReturnValues, SparseIndexSpec, SparseMetric,
        SparseTokenizerMode, TableBranchContext, TableId, TableSchema, UpdateExpr, UpdateItemReq,
        VectorIndexSpec,
    },
};
use model::Error;
use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

fn branch_schema(id: TableId, name: &str) -> TableSchema {
    let mut s = simple_schema(id, name, "pk", true);
    s.lsis.push(LocalSecondaryIndex {
        name: "by-tag".into(),
        sort_key: KeyAttribute {
            name: "tag".into(),
            kind: AttributeType::String,
        },
        projection: Projection::All,
    });
    s.vector_indexes.push(VectorIndexSpec {
        name: "vec-idx".into(),
        vector_attr: "emb".into(),
        dimension: 4,
        metric: DistanceMetric::Cosine,
        quantization: QuantizationKind::Float32,
        nlist: 4,
    });
    s.sparse_indexes.push(SparseIndexSpec {
        name: "bm25-idx".into(),
        attribute: "body".into(),
        metric: SparseMetric::Bm25 {
            k1_millis: 1200,
            b_millis: 750,
        },
        tokenizer: SparseTokenizerMode::UnicodeWordCjk2Gram,
    });
    s.payload_indexes.push(PayloadIndexSpec {
        name: "cat-idx".into(),
        attribute: "category".into(),
        field_type: PayloadFieldType::Keyword,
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

fn bitem(pk: &str, sk: i64, tag: &str, body: &str, cat: &str, emb: [f32; 4]) -> Item {
    BTreeMap::from([
        ("pk".into(), AttributeValue::S(pk.into())),
        ("sk".into(), AttributeValue::N(sk.to_string())),
        ("tag".into(), AttributeValue::S(tag.into())),
        ("body".into(), AttributeValue::S(body.into())),
        ("category".into(), AttributeValue::S(cat.into())),
        ("emb".into(), AttributeValue::V(emb.to_vec())),
        ("mv".into(), AttributeValue::MultiVector(vec![emb.to_vec()])),
    ])
}

fn get_br(
    e: &TableEngine,
    tid: TableId,
    pk: &str,
    sk: i64,
    ctx: Option<&TableBranchContext>,
) -> Option<Item> {
    e.get_item_branch(
        &GetItemReq {
            table_id: tid,
            key: tkey(pk, Some(sk)),
            consistent_read: false,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        },
        ctx,
    )
    .unwrap()
    .item
}
fn put_br(e: &TableEngine, tid: TableId, item: Item, ctx: Option<&TableBranchContext>) {
    e.put_item_branch(
        &PutItemReq {
            table_id: tid,
            item,
            condition: None,
            return_values: ReturnValues::None,
        },
        ctx,
    )
    .unwrap();
}

#[test]
fn branch_crud_inheritance_time_travel_search_isolation_and_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("branch.img");
    let (tid, ltid) = (TableId(7), TableId(8));
    {
        let store = open_store(&img);
        let clock = Arc::new(AtomicU64::new(1_000));
        let ck = Arc::clone(&clock);
        let engine = TableEngine::new(Arc::clone(&store))
            .with_clock(Arc::new(move || ck.load(Ordering::Relaxed)));
        engine.create_table(&branch_schema(tid, "orders")).unwrap();

        let main_ctx = branch_ctx("main", None);
        put_br(
            &engine,
            tid,
            bitem(
                "a1",
                1,
                "t1",
                "rust storage engine",
                "sys",
                [1.0, 0.0, 0.0, 0.0],
            ),
            Some(&main_ctx),
        );
        put_br(
            &engine,
            tid,
            bitem(
                "a1",
                2,
                "t2",
                "cloud distributed kv",
                "db",
                [0.0, 1.0, 0.0, 0.0],
            ),
            None,
        );
        put_br(
            &engine,
            tid,
            bitem("a1", 3, "t3", "main three", "sys", [0.0, 0.0, 1.0, 0.0]),
            None,
        );

        create_branch_meta(&store, "feat-a", None, "orders", None, 1_000);
        let fa = branch_ctx("feat-a", None);
        put_br(
            &engine,
            tid,
            bitem(
                "a1",
                2,
                "beta",
                "branch zero copy rust consensus",
                "sys",
                [0.99, 0.01, 0.0, 0.0],
            ),
            Some(&fa),
        );
        let mut big = bitem(
            "a1",
            4,
            "gamma",
            "large payload",
            "db",
            [0.0, 0.0, 0.0, 1.0],
        );
        big.insert("blob".into(), AttributeValue::S("X".repeat(60 * 1024)));
        put_br(&engine, tid, big, Some(&fa));
        engine
            .update_item_branch(
                &UpdateItemReq {
                    table_id: tid,
                    key: tkey("a1", Some(1)),
                    update: UpdateExpr {
                        expression: "SET body = :b".into(),
                        expr_attr_names: BTreeMap::new(),
                        expr_attr_values: BTreeMap::from([(
                            ":b".into(),
                            AttributeValue::S("branch one updated".into()),
                        )]),
                    },
                    condition: None,
                    return_values: ReturnValues::AllNew,
                },
                Some(&fa),
            )
            .unwrap();
        engine
            .delete_item_branch(
                &DeleteItemReq {
                    table_id: tid,
                    key: tkey("a1", Some(3)),
                    condition: None,
                    return_values: ReturnValues::AllOld,
                },
                Some(&fa),
            )
            .unwrap();

        let mscan = engine.scan_branch(&scan_req(tid, 16), None).unwrap();
        assert_eq!(
            (mscan.items.len(), mscan.items[1].get("body")),
            (3, Some(&AttributeValue::S("cloud distributed kv".into())))
        );
        assert!(get_br(&engine, tid, "a1", 3, Some(&fa)).is_none());
        assert_eq!(
            get_br(&engine, tid, "a1", 4, Some(&fa))
                .unwrap()
                .get("blob"),
            Some(&AttributeValue::S("X".repeat(60 * 1024)))
        );

        // Nested child inheritance + LSI query overlay.
        create_branch_meta(&store, "feat-child", Some("feat-a"), "orders", None, 2_000);
        assert_eq!(
            get_br(&engine, tid, "a1", 2, Some(&branch_ctx("feat-child", None)))
                .unwrap()
                .get("body"),
            Some(&AttributeValue::S("branch zero copy rust consensus".into()))
        );
        let lsi = engine
            .query_branch(
                &QueryReq {
                    table_id: tid,
                    index_name: Some("by-tag".into()),
                    key_condition: KeyCondition {
                        expression: "pk = :pk".into(),
                        expr_attr_names: BTreeMap::new(),
                        expr_attr_values: BTreeMap::from([(
                            ":pk".into(),
                            AttributeValue::S("a1".into()),
                        )]),
                    },
                    filter: None,
                    projection_expr: None,
                    expr_attr_names: BTreeMap::new(),
                    consistent_read: false,
                    scan_index_forward: true,
                    limit: 16,
                    exclusive_start_key: None,
                },
                Some(&fa),
            )
            .unwrap();
        assert_eq!(lsi.items.len(), 3);

        // Vector + Hybrid + MultiVector branch isolation.
        engine
            .delete_item_branch(
                &DeleteItemReq {
                    table_id: tid,
                    key: tkey("a1", Some(1)),
                    condition: None,
                    return_values: ReturnValues::None,
                },
                Some(&fa),
            )
            .unwrap();
        let vq = vec_req(tid, "vec-idx", vec![1.0, 0.0, 0.0, 0.0], 2);
        assert_eq!(
            engine.vector_query_branch(&vq, Some(&fa)).unwrap().hits[0].key,
            tkey("a1", Some(2))
        );
        assert_eq!(
            engine.vector_query_branch(&vq, None).unwrap().hits[0].key,
            tkey("a1", Some(1))
        );
        let mut hq = hybrid_req(tid, 5);
        (
            hq.dense_index,
            hq.dense_vector,
            hq.sparse_index,
            hq.text_query,
            hq.payload_filter,
        ) = (
            Some("vec-idx".into()),
            Some(vec![1.0, 0.0, 0.0, 0.0]),
            Some("bm25-idx".into()),
            Some("rust consensus".into()),
            Some(PayloadPredicate::Eq {
                attribute: "category".into(),
                value: PayloadValue::Keyword("sys".into()),
            }),
        );
        let hr = engine.hybrid_query_branch(&hq, Some(&fa)).unwrap();
        assert_eq!(
            (hr.items.len(), &hr.items[0].key),
            (1, &tkey("a1", Some(2)))
        );
        let mv = engine
            .multi_vector_query_branch(
                &MultiVectorQueryReq {
                    table_id: tid,
                    index_name: "mv-idx".into(),
                    query_vectors: vec![vec![1.0, 0.0, 0.0, 0.0]],
                    payload_filter: None,
                    top_k: 2,
                    consistent_read: false,
                    include_item: true,
                    explain: true,
                },
                Some(&fa),
            )
            .unwrap();
        assert_eq!(mv.items[0].key, tkey("a1", Some(2)));

        // Time-travel `as_of_ms` + read-only write guard.
        engine.create_table(&branch_schema(ltid, "ledger")).unwrap();
        put(
            &engine,
            ltid,
            bitem("p1", 1, "v1", "initial", "fin", [1.0, 0.0, 0.0, 0.0]),
        )
        .unwrap();
        engine.record_branch_timestamp(1_000).unwrap();
        clock.store(2_000, Ordering::Relaxed);
        put(
            &engine,
            ltid,
            bitem("p1", 1, "v2", "second", "fin", [0.0, 1.0, 0.0, 0.0]),
        )
        .unwrap();
        assert_eq!(
            get_br(
                &engine,
                ltid,
                "p1",
                1,
                Some(&branch_ctx("main", Some(1_000)))
            )
            .unwrap()
            .get("body"),
            Some(&AttributeValue::S("initial".into()))
        );
        assert_eq!(
            get_br(&engine, ltid, "p1", 1, None).unwrap().get("body"),
            Some(&AttributeValue::S("second".into()))
        );
        create_branch_meta(&store, "ro-br", None, "ledger", None, 2_000);
        let err = engine
            .put_item_selector(
                &PutItemReq {
                    table_id: ltid,
                    item: bitem("p1", 2, "x", "bad", "fin", [1.0, 0.0, 0.0, 0.0]),
                    condition: None,
                    return_values: ReturnValues::None,
                },
                Some(&BranchSelector {
                    branch_name: Some("ro-br".into()),
                    as_of_ms: Some(1_000),
                }),
            )
            .unwrap_err();
        assert!(matches!(err, Error::InvalidArgument(_)));
    }

    // Reopen durability.
    let engine = TableEngine::new(open_store(&img));
    assert!(get_br(&engine, tid, "a1", 2, Some(&branch_ctx("feat-a", None))).is_some());
}
