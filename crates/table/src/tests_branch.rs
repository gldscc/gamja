//! Branch isolation, LSI/Query/Scan overlay, Vector/Hybrid/MultiVector branch search,
//! `as_of_ms` time-travel, read-only guard, and reopen durability tests for `TableEngine`.

use crate::engine::{
    TableEngine,
    branch_view::{BRANCH_PIN_PREFIX, branch_meta_key},
};
use contracts::{
    branch::{BranchId, BranchRef, BranchScope, BranchSelector, BranchStatus},
    table::{
        AttributeType, AttributeValue, DeleteItemReq, DistanceMetric, FusionStrategy, GetItemReq,
        HybridQueryReq, Item, KeyAttribute, KeyCondition, KeyScalar, KeySchema,
        LocalSecondaryIndex, MultiVectorIndexSpec, MultiVectorQueryReq, PayloadFieldType,
        PayloadIndexSpec, PayloadPredicate, PayloadValue, Projection, ProvisionedThroughput,
        PutItemReq, QuantizationKind, QueryReq, ReturnValues, ScanReq, SparseIndexSpec,
        SparseMetric, SparseTokenizerMode, TableBranchContext, TableId, TableKey, TablePort,
        TableSchema, UpdateExpr, UpdateItemReq, VectorIndexSpec, VectorQueryReq,
    },
};
use model::Error;
use std::{
    collections::BTreeMap,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use volume::{Limits, Store, device::Group};

fn open_test_store(path: &Path) -> Arc<Store> {
    let group = if path.exists() {
        Group::open(&[path.to_path_buf()]).expect("reopen image")
    } else {
        Group::create_image(path, 32 << 20).expect("create image")
    };
    Arc::new(Store::new(group, Limits::default()).expect("open store"))
}

fn create_branch_meta(
    store: &Store,
    name: &str,
    parent: Option<&str>,
    table_name: &str,
    now_ms: u64,
) -> BranchId {
    let bid = BranchId::parse(name).expect("valid branch id");
    let parent_id = parent.map(|p| BranchId::parse(p).expect("valid parent id"));
    store
        .transaction_wait(Duration::from_secs(5), |tx| {
            let base_gen = tx.generation();
            let meta = BranchRef {
                branch_id: bid.clone(),
                parent_branch: parent_id.clone(),
                scope: BranchScope::Table(table_name.to_owned()),
                base_generation: base_gen,
                base_timestamp_ms: now_ms,
                created_at_ms: now_ms,
                overlay_key_count: 0,
                status: BranchStatus::Active,
            };
            let json = serde_json::to_vec(&meta).expect("serialize BranchRef");
            tx.put(&branch_meta_key(&bid), &json)?;
            let mut pin_key = Vec::from(BRANCH_PIN_PREFIX);
            pin_key.extend_from_slice(bid.as_bytes());
            tx.put(&pin_key, &base_gen.to_be_bytes())?;
            Ok(())
        })
        .expect("create branch meta");
    bid
}

fn test_schema(id: TableId, name: &str) -> TableSchema {
    TableSchema {
        id,
        name: name.to_owned(),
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
        lsis: vec![LocalSecondaryIndex {
            name: "by-tag".to_owned(),
            sort_key: KeyAttribute {
                name: "tag".to_owned(),
                kind: AttributeType::String,
            },
            projection: Projection::All,
        }],
        gsis: Vec::new(),
        vector_indexes: vec![VectorIndexSpec {
            name: "vec-idx".to_owned(),
            vector_attr: "emb".to_owned(),
            dimension: 4,
            metric: DistanceMetric::Cosine,
            quantization: QuantizationKind::Float32,
            nlist: 4,
        }],
        sparse_indexes: vec![SparseIndexSpec {
            name: "bm25-idx".to_owned(),
            attribute: "body".to_owned(),
            metric: SparseMetric::Bm25 {
                k1_millis: 1200,
                b_millis: 750,
            },
            tokenizer: SparseTokenizerMode::UnicodeWordCjk2Gram,
        }],
        payload_indexes: vec![PayloadIndexSpec {
            name: "cat-idx".to_owned(),
            attribute: "category".to_owned(),
            field_type: PayloadFieldType::Keyword,
        }],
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

fn item(pk: &str, sk: i64, tag: &str, body: &str, category: &str, emb: Vec<f32>) -> Item {
    BTreeMap::from([
        ("pk".to_owned(), AttributeValue::S(pk.to_owned())),
        ("sk".to_owned(), AttributeValue::N(sk.to_string())),
        ("tag".to_owned(), AttributeValue::S(tag.to_owned())),
        ("body".to_owned(), AttributeValue::S(body.to_owned())),
        (
            "category".to_owned(),
            AttributeValue::S(category.to_owned()),
        ),
        ("emb".to_owned(), AttributeValue::V(emb.clone())),
        ("mv".to_owned(), AttributeValue::MultiVector(vec![emb])),
    ])
}

fn key(pk: &str, sk: i64) -> TableKey {
    TableKey {
        pk: KeyScalar::String(pk.to_owned()),
        sk: Some(KeyScalar::Number(sk.to_string())),
    }
}

fn ctx(branch: &str, as_of_ms: Option<u64>) -> TableBranchContext {
    TableBranchContext {
        branch_name: Some(branch.to_owned()),
        as_of_ms,
    }
}

#[test]
fn branch_crud_isolation_nested_inheritance_and_delete_masking() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = open_test_store(&dir.path().join("tbl.img"));
    let engine = TableEngine::new(Arc::clone(&store));
    let tid = TableId(7);
    engine
        .create_table(&test_schema(tid, "orders"))
        .expect("create table");

    // 1. Write initial items on main (`None` + explicit `"main"` fast path).
    for (sk, body) in [(1, "main one"), (2, "main two"), (3, "main three")] {
        engine
            .put_item_branch(
                &PutItemReq {
                    table_id: tid,
                    item: item(
                        "acct-1",
                        sk,
                        "alpha",
                        body,
                        "docs",
                        vec![1.0, 0.0, 0.0, 0.0],
                    ),
                    condition: None,
                    return_values: ReturnValues::None,
                },
                (sk == 1).then_some(&TableBranchContext {
                    branch_name: Some("main".to_owned()),
                    as_of_ms: None,
                }),
            )
            .expect("put main item");
    }

    create_branch_meta(&store, "feat-a", None, "orders", 1_000);
    let feat_a = ctx("feat-a", None);

    // Override sk=2, insert sk=4, update sk=1 attribute via UpdateItem, delete sk=3.
    engine
        .put_item_branch(
            &PutItemReq {
                table_id: tid,
                item: item(
                    "acct-1",
                    2,
                    "beta",
                    "branch two v2",
                    "docs",
                    vec![0.0, 1.0, 0.0, 0.0],
                ),
                condition: None,
                return_values: ReturnValues::AllOld,
            },
            Some(&feat_a),
        )
        .expect("override on branch");

    let mut large = item(
        "acct-1",
        4,
        "gamma",
        "large payload",
        "docs",
        vec![0.0, 0.0, 1.0, 0.0],
    );
    large.insert("blob".to_owned(), AttributeValue::S("X".repeat(60 * 1024)));
    engine
        .put_item_branch(
            &PutItemReq {
                table_id: tid,
                item: large,
                condition: None,
                return_values: ReturnValues::None,
            },
            Some(&feat_a),
        )
        .expect("chunked branch put");

    engine
        .update_item_branch(
            &UpdateItemReq {
                table_id: tid,
                key: key("acct-1", 1),
                update: UpdateExpr {
                    expression: "SET body = :b".to_owned(),
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: BTreeMap::from([(
                        ":b".to_owned(),
                        AttributeValue::S("branch one updated".to_owned()),
                    )]),
                },
                condition: None,
                return_values: ReturnValues::AllNew,
            },
            Some(&feat_a),
        )
        .expect("branch update");

    engine
        .delete_item_branch(
            &DeleteItemReq {
                table_id: tid,
                key: key("acct-1", 3),
                condition: None,
                return_values: ReturnValues::AllOld,
            },
            Some(&feat_a),
        )
        .expect("branch delete masks main row");

    // Verify main sees original 1, 2, 3 and NOT 4.
    let main_scan = engine
        .scan_branch(
            &ScanReq {
                table_id: tid,
                index_name: None,
                filter: None,
                projection_expr: None,
                consistent_read: false,
                segment: 0,
                total_segments: 1,
                limit: 16,
                exclusive_start_key: None,
            },
            None,
        )
        .expect("main scan");
    assert_eq!(main_scan.items.len(), 3);
    assert_eq!(
        main_scan.items[1].get("body"),
        Some(&AttributeValue::S("main two".to_owned()))
    );

    // Verify feat-a sees 1(updated), 2(v2), 4(chunked) and sk=3 is absent.
    let del_get = engine
        .get_item_branch(
            &GetItemReq {
                table_id: tid,
                key: key("acct-1", 3),
                consistent_read: false,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            },
            Some(&feat_a),
        )
        .expect("get deleted on branch");
    assert!(del_get.item.is_none());

    let chunk_get = engine
        .get_item_branch(
            &GetItemReq {
                table_id: tid,
                key: key("acct-1", 4),
                consistent_read: false,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            },
            Some(&feat_a),
        )
        .expect("get chunked branch row");
    assert_eq!(
        chunk_get.item.as_ref().and_then(|it| it.get("blob")),
        Some(&AttributeValue::S("X".repeat(60 * 1024)))
    );

    // Nested child branch inherits feat-a state while staying isolated from sibling writes.
    create_branch_meta(&store, "feat-child", Some("feat-a"), "orders", 2_000);
    let child = ctx("feat-child", None);
    let child_get = engine
        .get_item_branch(
            &GetItemReq {
                table_id: tid,
                key: key("acct-1", 2),
                consistent_read: false,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            },
            Some(&child),
        )
        .expect("child inherits parent");
    assert_eq!(
        child_get.item.as_ref().and_then(|it| it.get("body")),
        Some(&AttributeValue::S("branch two v2".to_owned()))
    );

    // LSI query on feat-a sees beta/gamma and skips deleted sk=3.
    let lsi_resp = engine
        .query_branch(
            &QueryReq {
                table_id: tid,
                index_name: Some("by-tag".to_owned()),
                key_condition: KeyCondition {
                    expression: "pk = :pk".to_owned(),
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: BTreeMap::from([(
                        ":pk".to_owned(),
                        AttributeValue::S("acct-1".to_owned()),
                    )]),
                },
                filter: None,
                projection_expr: None,
                consistent_read: false,
                scan_index_forward: true,
                limit: 16,
                exclusive_start_key: None,
            },
            Some(&feat_a),
        )
        .expect("branch lsi query");
    assert_eq!(lsi_resp.items.len(), 3);
}

#[test]
fn branch_as_of_time_travel_and_read_only_guard() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = open_test_store(&dir.path().join("ts.img"));
    let clock = Arc::new(AtomicU64::new(1_000));
    let clock_clone = Arc::clone(&clock);
    let engine = TableEngine::new(Arc::clone(&store))
        .with_clock(Arc::new(move || clock_clone.load(Ordering::Relaxed)));
    let tid = TableId(8);
    engine
        .create_table(&test_schema(tid, "ledger"))
        .expect("create");

    // t=1000: write initial value v1 on main and record timestamp.
    engine
        .put_item(&PutItemReq {
            table_id: tid,
            item: item(
                "p1",
                1,
                "v1",
                "initial ledger",
                "fin",
                vec![1.0, 0.0, 0.0, 0.0],
            ),
            condition: None,
            return_values: ReturnValues::None,
        })
        .expect("put v1");
    engine.record_branch_timestamp(1_000).expect("ts1");

    // t=2000: overwrite with v2 (automatically captures pre-image in `\x82branch_hist/`).
    clock.store(2_000, Ordering::Relaxed);
    engine
        .put_item(&PutItemReq {
            table_id: tid,
            item: item(
                "p1",
                1,
                "v2",
                "second ledger",
                "fin",
                vec![0.0, 1.0, 0.0, 0.0],
            ),
            condition: None,
            return_values: ReturnValues::None,
        })
        .expect("put v2");

    // Time-travel at t=1000 returns v1 even though live main has v2.
    let hist = engine
        .get_item_branch(
            &GetItemReq {
                table_id: tid,
                key: key("p1", 1),
                consistent_read: false,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            },
            Some(&ctx("main", Some(1_000))),
        )
        .expect("get as_of 1000");
    assert_eq!(
        hist.item.as_ref().and_then(|it| it.get("body")),
        Some(&AttributeValue::S("initial ledger".to_owned()))
    );

    // Live main returns v2.
    let live = engine
        .get_item_branch(
            &GetItemReq {
                table_id: tid,
                key: key("p1", 1),
                consistent_read: false,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            },
            None,
        )
        .expect("get live");
    assert_eq!(
        live.item.as_ref().and_then(|it| it.get("body")),
        Some(&AttributeValue::S("second ledger".to_owned()))
    );

    // Historical writes must be rejected.
    create_branch_meta(&store, "ro-branch", None, "ledger", 2_000);
    let err = engine
        .put_item_selector(
            &PutItemReq {
                table_id: tid,
                item: item("p1", 2, "x", "bad", "fin", vec![1.0, 0.0, 0.0, 0.0]),
                condition: None,
                return_values: ReturnValues::None,
            },
            Some(&BranchSelector {
                branch_name: Some("ro-branch".to_owned()),
                as_of_ms: Some(1_000),
            }),
        )
        .expect_err("reject historical write");
    assert!(matches!(err, Error::InvalidArgument(_)));
}

#[test]
fn branch_vector_hybrid_and_multivec_isolation_and_reopen() {
    let dir = tempfile::tempdir().expect("tempdir");
    let img = dir.path().join("vec.img");
    let tid = TableId(9);
    {
        let store = open_test_store(&img);
        let engine = TableEngine::new(Arc::clone(&store));
        engine
            .create_table(&test_schema(tid, "docs"))
            .expect("create");

        engine
            .put_item(&PutItemReq {
                table_id: tid,
                item: item(
                    "doc",
                    1,
                    "t1",
                    "rust storage engine",
                    "sys",
                    vec![1.0, 0.0, 0.0, 0.0],
                ),
                condition: None,
                return_values: ReturnValues::None,
            })
            .expect("put main 1");
        engine
            .put_item(&PutItemReq {
                table_id: tid,
                item: item(
                    "doc",
                    2,
                    "t2",
                    "cloud distributed kv",
                    "db",
                    vec![0.0, 1.0, 0.0, 0.0],
                ),
                condition: None,
                return_values: ReturnValues::None,
            })
            .expect("put main 2");

        create_branch_meta(&store, "search-exp", None, "docs", 1_000);
        let exp = ctx("search-exp", None);

        // On branch: delete sk=1, insert sk=3 strongly aligned with query [1,0,0,0].
        engine
            .delete_item_branch(
                &DeleteItemReq {
                    table_id: tid,
                    key: key("doc", 1),
                    condition: None,
                    return_values: ReturnValues::None,
                },
                Some(&exp),
            )
            .expect("delete 1 on branch");
        engine
            .put_item_branch(
                &PutItemReq {
                    table_id: tid,
                    item: item(
                        "doc",
                        3,
                        "t3",
                        "branch zero copy rust consensus",
                        "sys",
                        vec![0.99, 0.01, 0.0, 0.0],
                    ),
                    condition: None,
                    return_values: ReturnValues::None,
                },
                Some(&exp),
            )
            .expect("put 3 on branch");

        // Dense vector search on branch returns sk=3, NOT deleted sk=1.
        let v_exp = engine
            .vector_query_branch(
                &VectorQueryReq {
                    table_id: tid,
                    index_name: "vec-idx".to_owned(),
                    partition_key: None,
                    vector: vec![1.0, 0.0, 0.0, 0.0],
                    top_k: 2,
                    nprobe: None,
                    oversample: None,
                    filter: None,
                    consistent_read: false,
                    include_vector: false,
                    include_item: true,
                },
                Some(&exp),
            )
            .expect("branch vector search");
        assert_eq!(v_exp.hits.len(), 2);
        assert_eq!(v_exp.hits[0].key, key("doc", 3));

        // Main vector search still sees sk=1 as top hit.
        let v_main = engine
            .vector_query_branch(
                &VectorQueryReq {
                    table_id: tid,
                    index_name: "vec-idx".to_owned(),
                    partition_key: None,
                    vector: vec![1.0, 0.0, 0.0, 0.0],
                    top_k: 2,
                    nprobe: None,
                    oversample: None,
                    filter: None,
                    consistent_read: false,
                    include_vector: false,
                    include_item: true,
                },
                None,
            )
            .expect("main vector search");
        assert_eq!(v_main.hits[0].key, key("doc", 1));

        // Hybrid query with payload filter returns sk=3 on branch.
        let h_exp = engine
            .hybrid_query_branch(
                &HybridQueryReq {
                    table_id: tid,
                    dense_index: Some("vec-idx".to_owned()),
                    dense_vector: Some(vec![1.0, 0.0, 0.0, 0.0]),
                    sparse_index: Some("bm25-idx".to_owned()),
                    sparse_vector: None,
                    text_query: Some("rust consensus".to_owned()),
                    fusion: FusionStrategy::Rrf { k: 60 },
                    payload_filter: Some(PayloadPredicate::Eq {
                        attribute: "category".to_owned(),
                        value: PayloadValue::Keyword("sys".to_owned()),
                    }),
                    top_k: 5,
                    nprobe: None,
                    ef_search: None,
                    consistent_read: false,
                    include_item: true,
                    explain: true,
                },
                Some(&exp),
            )
            .expect("branch hybrid search");
        assert_eq!(h_exp.items.len(), 1);
        assert_eq!(h_exp.items[0].key, key("doc", 3));

        // Multi-vector query on branch ranks sk=3 first.
        let mv_exp = engine
            .multi_vector_query_branch(
                &MultiVectorQueryReq {
                    table_id: tid,
                    index_name: "mv-idx".to_owned(),
                    query_vectors: vec![vec![1.0, 0.0, 0.0, 0.0]],
                    payload_filter: None,
                    top_k: 2,
                    consistent_read: false,
                    include_item: true,
                    explain: true,
                },
                Some(&exp),
            )
            .expect("branch multivector search");
        assert_eq!(mv_exp.items[0].key, key("doc", 3));
    }

    // Reopen from disk and confirm branch state persisted cleanly.
    let store = open_test_store(&img);
    let engine = TableEngine::new(store);
    let persisted = engine
        .get_item_branch(
            &GetItemReq {
                table_id: tid,
                key: key("doc", 3),
                consistent_read: false,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            },
            Some(&ctx("search-exp", None)),
        )
        .expect("reopen branch get");
    assert!(persisted.item.is_some());
}
