use crate::{
    engine::{TableEngine, hybrid_codec::ColdSparseManifest},
    keys,
    workers::SpfreshMaintainer,
};
use contracts::table::{
    AttributeType, AttributeValue, BatchWriteOp, BatchWriteReq, BatchWriteTableOps, ConditionExpr,
    DeleteItemReq, DistanceMetric, ExecutionPath, FusionStrategy, HybridQueryReq, Item,
    KeyAttribute, KeyScalar, KeySchema, MultiVectorIndexSpec, MultiVectorQueryReq,
    PayloadFieldType, PayloadIndexSpec, PayloadPredicate, PayloadValue, ProvisionedThroughput,
    PutItemReq, QuantizationKind, ReturnValues, SparseIndexSpec, SparseMetric, SparseTokenizerMode,
    TableId, TableKey, TablePort, TableSchema, TransactWriteAction, TransactWriteReq, UpdateExpr,
    UpdateItemReq, VectorIndexSpec, VectorSearchPort,
};
use model::{Error, Result};
use std::{collections::BTreeMap, sync::Arc};
use volume::{Limits, Store, device::Group, extent::EXTENT_REF_PREFIX};

fn open_test_store(path: &std::path::Path, size_bytes: u64) -> Result<Arc<Store>> {
    let group = Group::create_image(path, size_bytes)?;
    Ok(Arc::new(Store::new(group, Limits::default())?))
}

fn hybrid_schema(id: TableId, name: &str) -> TableSchema {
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
        lsis: Vec::new(),
        gsis: Vec::new(),
        vector_indexes: vec![VectorIndexSpec {
            name: "dense_idx".to_owned(),
            vector_attr: "emb".to_owned(),
            dimension: 4,
            metric: DistanceMetric::Cosine,
            quantization: QuantizationKind::RaBitQ4,
            nlist: 4,
        }],
        sparse_indexes: vec![
            SparseIndexSpec {
                name: "bm25_idx".to_owned(),
                attribute: "body".to_owned(),
                metric: SparseMetric::Bm25 {
                    k1_millis: 1200,
                    b_millis: 750,
                },
                tokenizer: SparseTokenizerMode::UnicodeWordCjk2Gram,
            },
            SparseIndexSpec {
                name: "splade_idx".to_owned(),
                attribute: "sv".to_owned(),
                metric: SparseMetric::DotProduct,
                tokenizer: SparseTokenizerMode::PreTokenizedSparse,
            },
        ],
        payload_indexes: vec![
            PayloadIndexSpec {
                name: "p_cat".to_owned(),
                attribute: "category".to_owned(),
                field_type: PayloadFieldType::Keyword,
            },
            PayloadIndexSpec {
                name: "p_price".to_owned(),
                attribute: "price".to_owned(),
                field_type: PayloadFieldType::Numeric,
            },
            PayloadIndexSpec {
                name: "p_active".to_owned(),
                attribute: "active".to_owned(),
                field_type: PayloadFieldType::Bool,
            },
            PayloadIndexSpec {
                name: "p_tags".to_owned(),
                attribute: "tags".to_owned(),
                field_type: PayloadFieldType::TagSet,
            },
        ],
        multi_vector_indexes: vec![
            MultiVectorIndexSpec {
                name: "mv_f32".to_owned(),
                attribute: "mv_exact".to_owned(),
                dimensions: 4,
                metric: DistanceMetric::Dot,
                compression: QuantizationKind::Float32,
            },
            MultiVectorIndexSpec {
                name: "mv_rq4".to_owned(),
                attribute: "mv_quant".to_owned(),
                dimensions: 8,
                metric: DistanceMetric::Dot,
                compression: QuantizationKind::RaBitQ4,
            },
        ],
        ttl: None,
        throughput: ProvisionedThroughput::default(),
        created_at_ms: 1_700_000_000_000,
    }
}

#[allow(clippy::too_many_arguments)]
fn make_hybrid_item(
    pk: &str,
    sk: i64,
    emb: [f32; 4],
    body: &str,
    sv: Vec<(u32, f32)>,
    category: &str,
    price: i64,
    active: bool,
    tags: &[&str],
) -> Item {
    let mut item = BTreeMap::new();
    item.insert("pk".into(), AttributeValue::S(pk.into()));
    item.insert("sk".into(), AttributeValue::N(sk.to_string()));
    item.insert("emb".into(), AttributeValue::V(emb.to_vec()));
    item.insert("body".into(), AttributeValue::S(body.into()));
    item.insert("sv".into(), AttributeValue::SparseVector(sv));
    item.insert("category".into(), AttributeValue::S(category.into()));
    item.insert("price".into(), AttributeValue::N(price.to_string()));
    item.insert("active".into(), AttributeValue::Bool(active));
    item.insert(
        "tags".into(),
        AttributeValue::Ss(tags.iter().map(|s| (*s).to_owned()).collect()),
    );
    item.insert(
        "mv_exact".into(),
        AttributeValue::MultiVector(vec![emb.to_vec(), vec![0.0, 1.0, 0.0, 0.0]]),
    );
    item.insert(
        "mv_quant".into(),
        AttributeValue::MultiVector(vec![
            vec![emb[0], emb[1], emb[2], emb[3], 0.0, 0.0, 0.0, 0.0],
            vec![0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0],
        ]),
    );
    item
}

#[test]
fn hybrid_atomic_crud_cjk_sv_multivec_and_reopen_durability() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = open_test_store(&dir.path().join("hybrid-crud.img"), 32 << 20)?;
    let tid = TableId(701);
    let schema = hybrid_schema(tid, "hybrid-crud");

    {
        let engine = TableEngine::new(store.clone());
        engine.create_table(&schema)?;

        engine.put_item(&PutItemReq {
            table_id: tid,
            item: make_hybrid_item(
                "doc",
                1,
                [1.0, 0.0, 0.0, 0.0],
                "서울역 고속철도 rust storage engine",
                vec![(10, 2.5), (20, 0.8)],
                "tech",
                120,
                true,
                &["rust", "storage"],
            ),
            condition: None,
            return_values: ReturnValues::None,
        })?;

        engine.batch_write(&BatchWriteReq {
            tables: vec![BatchWriteTableOps {
                table_id: tid,
                ops: vec![
                    BatchWriteOp::Put(make_hybrid_item(
                        "doc",
                        2,
                        [0.0, 1.0, 0.0, 0.0],
                        "東京タワー 展望台 python web",
                        vec![(10, 0.2), (30, 3.0)],
                        "travel",
                        50,
                        false,
                        &["travel", "tokyo"],
                    )),
                    BatchWriteOp::Put(make_hybrid_item(
                        "doc",
                        3,
                        [0.7, 0.7, 0.0, 0.0],
                        "rust async nvme storage 東京タワー",
                        vec![(20, 1.9), (30, 1.1)],
                        "tech",
                        200,
                        true,
                        &["rust", "nvme"],
                    )),
                ],
            }],
        })?;

        // Failed conditional put must leave all indexes untouched.
        let cond_fail = engine.put_item(&PutItemReq {
            table_id: tid,
            item: make_hybrid_item(
                "doc",
                99,
                [0.0, 0.0, 1.0, 0.0],
                "forbidden",
                vec![(99, 9.0)],
                "bad",
                1,
                true,
                &["bad"],
            ),
            condition: Some(ConditionExpr {
                expression: "attribute_exists(pk)".into(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::new(),
            }),
            return_values: ReturnValues::None,
        });
        assert!(matches!(cond_fail, Err(Error::Conflict(_))));

        // Verify 1-hop `\x82ext/svec/` and `\x82ext/mv/` extents exist.
        let snap = store.snapshot()?;
        let sidx_id = keys::deterministic_index_id("bm25_idx");
        let svec_pfx = keys::sparse_extent_index_prefix(tid, sidx_id)?;
        let mut svec_count = 0usize;
        crate::engine::store_io::scan_snapshot_prefix(&snap, &svec_pfx, None, true, |k, _| {
            assert!(k.starts_with(EXTENT_REF_PREFIX));
            svec_count += 1;
            Ok(true)
        })?;
        assert!(svec_count > 0);
        drop(snap);

        // Update item 2 via UpdateItem and add item 4 via TransactWrite, then delete item 2.
        engine.update_item(&UpdateItemReq {
            table_id: tid,
            key: TableKey {
                pk: KeyScalar::String("doc".into()),
                sk: Some(KeyScalar::Number("2".into())),
            },
            update: UpdateExpr {
                expression: "SET body = :b, price = :p".into(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::from([
                    (
                        ":b".into(),
                        AttributeValue::S("東京タワー updated guide".into()),
                    ),
                    (":p".into(), AttributeValue::N("75".into())),
                ]),
            },
            condition: None,
            return_values: ReturnValues::None,
        })?;

        engine.transact_write(&TransactWriteReq {
            client_request_token: Some("hybrid-tx-1".into()),
            items: vec![TransactWriteAction::Put {
                table_id: tid,
                item: make_hybrid_item(
                    "doc",
                    4,
                    [0.0, 0.0, 0.0, 1.0],
                    "distributed storage consensus",
                    vec![(40, 2.0)],
                    "systems",
                    300,
                    true,
                    &["consensus"],
                ),
                condition: None,
            }],
        })?;

        engine.delete_item(&DeleteItemReq {
            table_id: tid,
            key: TableKey {
                pk: KeyScalar::String("doc".into()),
                sk: Some(KeyScalar::Number("2".into())),
            },
            condition: None,
            return_values: ReturnValues::None,
        })?;
    }

    // Reopen fresh TableEngine from persisted volume::Store and verify all query paths!
    let reopened = TableEngine::new(store.clone());

    // 1. Hybrid RRF with CJK text ("서울역") + dense vector.
    let cjk_res = reopened.hybrid_query(&HybridQueryReq {
        table_id: tid,
        dense_index: Some("dense_idx".into()),
        dense_vector: Some(vec![1.0, 0.0, 0.0, 0.0]),
        sparse_index: Some("bm25_idx".into()),
        sparse_vector: None,
        text_query: Some("서울역 rust".into()),
        fusion: FusionStrategy::Rrf { k: 60 },
        payload_filter: None,
        top_k: 3,
        nprobe: Some(4),
        ef_search: None,
        consistent_read: false,
        include_item: true,
        explain: true,
    })?;
    assert_eq!(cjk_res.items[0].key.sk, Some(KeyScalar::Number("1".into())));
    assert!(cjk_res.items[0].dense_rank.is_some());
    assert!(cjk_res.items[0].sparse_rank.is_some());
    assert_eq!(
        cjk_res.plan.expect("plan").execution_path,
        ExecutionPath::HybridRrf
    );

    // 2. Explicit SV DotProduct + WeightedLinear fusion + Payload TagContainsAny filter.
    let sv_res = reopened.hybrid_query(&HybridQueryReq {
        table_id: tid,
        dense_index: Some("dense_idx".into()),
        dense_vector: Some(vec![0.7, 0.7, 0.0, 0.0]),
        sparse_index: Some("splade_idx".into()),
        sparse_vector: Some(vec![(20, 1.0), (30, 1.0)]),
        text_query: None,
        fusion: FusionStrategy::WeightedLinear {
            dense_weight: 0.4,
            sparse_weight: 0.6,
        },
        payload_filter: Some(PayloadPredicate::And(vec![
            PayloadPredicate::BoolEq {
                attribute: "active".into(),
                value: true,
            },
            PayloadPredicate::Range {
                attribute: "price".into(),
                min: Some(150.0),
                max: Some(250.0),
            },
        ])),
        top_k: 5,
        nprobe: Some(4),
        ef_search: None,
        consistent_read: false,
        include_item: true,
        explain: true,
    })?;
    assert_eq!(sv_res.items.len(), 1);
    assert_eq!(sv_res.items[0].key.sk, Some(KeyScalar::Number("3".into())));
    assert_eq!(
        sv_res.plan.expect("plan").execution_path,
        ExecutionPath::PayloadPreFilterExact
    );

    // 3. MultiVector ExactF32 and RaBitQ4 MaxSim queries (deleted doc 2 must not appear).
    let mv_exact = reopened.multi_vector_query(&MultiVectorQueryReq {
        table_id: tid,
        index_name: "mv_f32".into(),
        query_vectors: vec![vec![1.0, 0.0, 0.0, 0.0], vec![0.0, 1.0, 0.0, 0.0]],
        payload_filter: Some(PayloadPredicate::TagContainsAny {
            attribute: "tags".into(),
            tags: vec!["rust".into()],
        }),
        top_k: 5,
        consistent_read: false,
        include_item: false,
        explain: true,
    })?;
    assert_eq!(mv_exact.items.len(), 2);
    assert_eq!(
        mv_exact.items[0].key.sk,
        Some(KeyScalar::Number("1".into()))
    );
    assert_eq!(
        mv_exact.plan.expect("plan").execution_path,
        ExecutionPath::MultiVectorMaxSim
    );

    let mv_rq4 = reopened.multi_vector_query(&MultiVectorQueryReq {
        table_id: tid,
        index_name: "mv_rq4".into(),
        query_vectors: vec![
            vec![0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0],
            vec![0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0],
        ],
        payload_filter: None,
        top_k: 5,
        consistent_read: false,
        include_item: false,
        explain: false,
    })?;
    assert_eq!(mv_rq4.items.len(), 3);
    assert_eq!(mv_rq4.items[0].key.sk, Some(KeyScalar::Number("4".into())));

    // 4. delete_table must remove all `\x82ext/svec/` and `\x82ext/mv/` keys cleanly.
    reopened.delete_table(tid)?;
    let snap = store.snapshot()?;
    let mut leftover = 0usize;
    crate::engine::store_io::scan_snapshot_prefix(
        &snap,
        &keys::sparse_extent_table_prefix(tid)?,
        None,
        true,
        |_, _| {
            leftover += 1;
            Ok(true)
        },
    )?;
    crate::engine::store_io::scan_snapshot_prefix(
        &snap,
        &keys::mv_extent_table_prefix(tid)?,
        None,
        true,
        |_, _| {
            leftover += 1;
            Ok(true)
        },
    )?;
    assert_eq!(leftover, 0);
    let _ = ColdSparseManifest::meta_key(tid, 1)?;
    Ok(())
}

#[test]
fn cost_based_payload_optimizer_switches_prefilter_vs_postfilter_ivf_bitmap() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = open_test_store(&dir.path().join("optimizer.img"), 64 << 20)?;
    let engine = TableEngine::new(store);
    let tid = TableId(702);
    let schema = hybrid_schema(tid, "optimizer-tbl");
    engine.create_table(&schema)?;

    // Insert 400 items: 3 with category="needle" (<1% = 0.75%), 397 with category="haystack" (~99%).
    for batch_start in (0..400usize).step_by(20) {
        let ops = (batch_start..batch_start + 20)
            .map(|i| {
                let is_needle = i < 3;
                let angle = (i as f32) * 0.015;
                let emb = [angle.cos(), angle.sin(), 0.1, 0.0];
                let cat = if is_needle { "needle" } else { "haystack" };
                let body = if is_needle {
                    "needle rare signal"
                } else {
                    "haystack bulk document"
                };
                BatchWriteOp::Put(make_hybrid_item(
                    "p",
                    i as i64,
                    emb,
                    body,
                    vec![(1, 1.0)],
                    cat,
                    i as i64,
                    true,
                    &[cat],
                ))
            })
            .collect();
        engine.batch_write(&BatchWriteReq {
            tables: vec![BatchWriteTableOps { table_id: tid, ops }],
        })?;
    }

    // Compact dense vectors into SPFresh IVF posting lists!
    SpfreshMaintainer::new(&engine).maintain_once(tid, "dense_idx")?;

    // <1% high-selectivity -> PreFilterExact
    let pre = engine.hybrid_query(&HybridQueryReq {
        table_id: tid,
        dense_index: Some("dense_idx".into()),
        dense_vector: Some(vec![1.0, 0.0, 0.1, 0.0]),
        sparse_index: Some("bm25_idx".into()),
        sparse_vector: None,
        text_query: Some("needle".into()),
        fusion: FusionStrategy::Rrf { k: 60 },
        payload_filter: Some(PayloadPredicate::Eq {
            attribute: "category".into(),
            value: PayloadValue::Keyword("needle".into()),
        }),
        top_k: 5,
        nprobe: Some(4),
        ef_search: None,
        consistent_read: false,
        include_item: true,
        explain: true,
    })?;
    let pre_plan = pre.plan.expect("explain plan");
    assert_eq!(
        pre_plan.execution_path,
        ExecutionPath::PayloadPreFilterExact
    );
    assert_eq!(pre_plan.estimated_candidates, 3);
    assert!(pre_plan.selectivity_bps < 100);
    assert_eq!(pre.items.len(), 3);

    // High match count (397/400 = 99.25%) -> PostFilterIvfBitmap
    let post = engine.hybrid_query(&HybridQueryReq {
        table_id: tid,
        dense_index: Some("dense_idx".into()),
        dense_vector: Some(vec![1.0, 0.0, 0.1, 0.0]),
        sparse_index: Some("bm25_idx".into()),
        sparse_vector: None,
        text_query: Some("haystack".into()),
        fusion: FusionStrategy::Rrf { k: 60 },
        payload_filter: Some(PayloadPredicate::Eq {
            attribute: "category".into(),
            value: PayloadValue::Keyword("haystack".into()),
        }),
        top_k: 5,
        nprobe: Some(4),
        ef_search: None,
        consistent_read: false,
        include_item: true,
        explain: true,
    })?;
    let post_plan = post.plan.expect("explain plan");
    assert_eq!(post_plan.execution_path, ExecutionPath::PostFilterIvfBitmap);
    assert_eq!(post_plan.estimated_candidates, 397);
    assert!(post_plan.selectivity_bps > 9000);
    assert_eq!(post.items.len(), 5);
    for hit in &post.items {
        let item = hit.item.as_ref().expect("item");
        assert_eq!(
            item.get("category"),
            Some(&AttributeValue::S("haystack".into()))
        );
    }
    Ok(())
}

#[test]
fn zero_item_hydration_reads_across_all_branches_and_scratch_reuse() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = open_test_store(&dir.path().join("zero-hydration.img"), 64 << 20)?;
    let engine = TableEngine::new(store.clone());
    let tid = TableId(703);
    let schema = hybrid_schema(tid, "zero-hydration");
    engine.create_table(&schema)?;

    for batch_start in (0..320usize).step_by(20) {
        let ops = (batch_start..batch_start + 20)
            .map(|i| {
                let is_needle = i < 3;
                let angle = (i as f32) * 0.02;
                let emb = [angle.cos(), angle.sin(), 0.1, 0.0];
                let cat = if is_needle { "needle" } else { "haystack" };
                let body = if is_needle {
                    "needle ultra rare signal"
                } else {
                    "haystack common bulk text"
                };
                BatchWriteOp::Put(make_hybrid_item(
                    "z",
                    i as i64,
                    emb,
                    body,
                    vec![(1, 1.0), (2, if is_needle { 3.0 } else { 0.5 })],
                    cat,
                    i as i64,
                    true,
                    &[cat],
                ))
            })
            .collect();
        engine.batch_write(&BatchWriteReq {
            tables: vec![BatchWriteTableOps { table_id: tid, ops }],
        })?;
    }

    let prefilter_req = |include_item: bool| HybridQueryReq {
        table_id: tid,
        dense_index: Some("dense_idx".into()),
        dense_vector: Some(vec![1.0, 0.0, 0.1, 0.0]),
        sparse_index: Some("bm25_idx".into()),
        sparse_vector: None,
        text_query: Some("needle".into()),
        fusion: FusionStrategy::Rrf { k: 60 },
        payload_filter: Some(PayloadPredicate::Eq {
            attribute: "category".into(),
            value: PayloadValue::Keyword("needle".into()),
        }),
        top_k: 5,
        nprobe: Some(4),
        ef_search: None,
        consistent_read: false,
        include_item,
        explain: true,
    };

    // PreFilterExact on hot vec_delta (before SpfreshMaintainer) must do 0 item hydration reads.
    let h0 = engine.atomic_vector_perf_metrics().item_hydration_reads();
    let hot_pre = engine.hybrid_query(&prefilter_req(false))?;
    assert_eq!(hot_pre.items.len(), 3);
    assert!(hot_pre.items.iter().all(|h| h.item.is_none()));
    assert_eq!(
        hot_pre.plan.expect("hot pre plan").execution_path,
        ExecutionPath::PayloadPreFilterExact
    );
    assert_eq!(
        engine.atomic_vector_perf_metrics().item_hydration_reads(),
        h0
    );

    // Compact dense vectors into SPFresh posting lists and warm caches.
    SpfreshMaintainer::new(&engine).maintain_once(tid, "dense_idx")?;

    let dense_req = |include_item: bool| HybridQueryReq {
        table_id: tid,
        dense_index: Some("dense_idx".into()),
        dense_vector: Some(vec![1.0, 0.0, 0.1, 0.0]),
        sparse_index: None,
        sparse_vector: None,
        text_query: None,
        fusion: FusionStrategy::Rrf { k: 60 },
        payload_filter: None,
        top_k: 4,
        nprobe: Some(4),
        ef_search: None,
        consistent_read: false,
        include_item,
        explain: true,
    };
    let sparse_req = |include_item: bool| HybridQueryReq {
        table_id: tid,
        dense_index: None,
        dense_vector: None,
        sparse_index: Some("bm25_idx".into()),
        sparse_vector: None,
        text_query: Some("needle rare".into()),
        fusion: FusionStrategy::Rrf { k: 60 },
        payload_filter: None,
        top_k: 4,
        nprobe: None,
        ef_search: None,
        consistent_read: false,
        include_item,
        explain: true,
    };
    let hybrid_req = |include_item: bool, fusion: FusionStrategy| HybridQueryReq {
        table_id: tid,
        dense_index: Some("dense_idx".into()),
        dense_vector: Some(vec![1.0, 0.0, 0.1, 0.0]),
        sparse_index: Some("bm25_idx".into()),
        sparse_vector: None,
        text_query: Some("haystack common".into()),
        fusion,
        payload_filter: None,
        top_k: 4,
        nprobe: Some(4),
        ef_search: None,
        consistent_read: false,
        include_item,
        explain: true,
    };
    let postfilter_req = |include_item: bool| HybridQueryReq {
        table_id: tid,
        dense_index: Some("dense_idx".into()),
        dense_vector: Some(vec![1.0, 0.0, 0.1, 0.0]),
        sparse_index: Some("bm25_idx".into()),
        sparse_vector: None,
        text_query: Some("haystack".into()),
        fusion: FusionStrategy::Rrf { k: 60 },
        payload_filter: Some(PayloadPredicate::Eq {
            attribute: "category".into(),
            value: PayloadValue::Keyword("haystack".into()),
        }),
        top_k: 4,
        nprobe: Some(4),
        ef_search: None,
        consistent_read: false,
        include_item,
        explain: true,
    };
    let mv_req = |include_item: bool, filtered: bool| MultiVectorQueryReq {
        table_id: tid,
        index_name: "mv_f32".into(),
        query_vectors: vec![vec![1.0, 0.0, 0.0, 0.0], vec![0.0, 1.0, 0.0, 0.0]],
        payload_filter: filtered.then(|| PayloadPredicate::Eq {
            attribute: "category".into(),
            value: PayloadValue::Keyword("needle".into()),
        }),
        top_k: 4,
        consistent_read: false,
        include_item,
        explain: true,
    };

    // Warm all caches before comparing store read counts.
    let _ = engine.hybrid_query(&dense_req(false))?;
    let _ = engine.hybrid_query(&sparse_req(false))?;
    let _ = engine.hybrid_query(&hybrid_req(false, FusionStrategy::Rrf { k: 60 }))?;
    let _ = engine.hybrid_query(&prefilter_req(false))?;
    let _ = engine.hybrid_query(&postfilter_req(false))?;
    let _ = engine.multi_vector_query(&mv_req(false, true))?;

    let hybrid_cases = [
        (
            "dense",
            dense_req(false),
            dense_req(true),
            ExecutionPath::DenseOnly,
        ),
        (
            "sparse",
            sparse_req(false),
            sparse_req(true),
            ExecutionPath::SparseWand,
        ),
        (
            "hybrid_rrf",
            hybrid_req(false, FusionStrategy::Rrf { k: 60 }),
            hybrid_req(true, FusionStrategy::Rrf { k: 60 }),
            ExecutionPath::HybridRrf,
        ),
        (
            "hybrid_linear",
            hybrid_req(
                false,
                FusionStrategy::WeightedLinear {
                    dense_weight: 0.5,
                    sparse_weight: 0.5,
                },
            ),
            hybrid_req(
                true,
                FusionStrategy::WeightedLinear {
                    dense_weight: 0.5,
                    sparse_weight: 0.5,
                },
            ),
            ExecutionPath::HybridLinear,
        ),
        (
            "prefilter_spfresh",
            prefilter_req(false),
            prefilter_req(true),
            ExecutionPath::PayloadPreFilterExact,
        ),
        (
            "postfilter_ivf",
            postfilter_req(false),
            postfilter_req(true),
            ExecutionPath::PostFilterIvfBitmap,
        ),
    ];

    for (label, no_item_req, with_item_req, expected_path) in hybrid_cases {
        let h_before = engine.atomic_vector_perf_metrics().item_hydration_reads();
        let s_before = store.telemetry().reads;
        let no_item = engine.hybrid_query(&no_item_req)?;
        let s_no_item = store.telemetry().reads - s_before;
        assert_eq!(
            engine.atomic_vector_perf_metrics().item_hydration_reads(),
            h_before,
            "{label}: expected 0 hydration reads when include_item=false"
        );
        assert!(
            !no_item.items.is_empty(),
            "{label}: expected non-empty hits"
        );
        assert!(no_item.items.iter().all(|h| h.item.is_none()));
        assert_eq!(no_item.plan.expect("plan").execution_path, expected_path);

        let h_before_yes = engine.atomic_vector_perf_metrics().item_hydration_reads();
        let s_before_yes = store.telemetry().reads;
        let with_item = engine.hybrid_query(&with_item_req)?;
        let s_with_item = store.telemetry().reads - s_before_yes;
        assert_eq!(with_item.items.len(), no_item.items.len());
        assert!(with_item.items.iter().all(|h| h.item.is_some()));
        assert_eq!(
            engine.atomic_vector_perf_metrics().item_hydration_reads() - h_before_yes,
            with_item.items.len() as u64,
            "{label}: expected exact top-k hydration reads when include_item=true"
        );
        assert!(
            s_with_item >= s_no_item + with_item.items.len() as u64,
            "{label}: store reads should reflect skipped row hydration ({s_with_item} vs {s_no_item})"
        );
    }

    for (label, filtered) in [("mv_unfiltered", false), ("mv_filtered", true)] {
        let h_before = engine.atomic_vector_perf_metrics().item_hydration_reads();
        let s_before = store.telemetry().reads;
        let no_item = engine.multi_vector_query(&mv_req(false, filtered))?;
        let s_no_item = store.telemetry().reads - s_before;
        assert_eq!(
            engine.atomic_vector_perf_metrics().item_hydration_reads(),
            h_before,
            "{label}: expected 0 hydration reads when include_item=false"
        );
        assert!(!no_item.items.is_empty());
        assert!(no_item.items.iter().all(|h| h.item.is_none()));

        let h_before_yes = engine.atomic_vector_perf_metrics().item_hydration_reads();
        let s_before_yes = store.telemetry().reads;
        let with_item = engine.multi_vector_query(&mv_req(true, filtered))?;
        let s_with_item = store.telemetry().reads - s_before_yes;
        assert_eq!(with_item.items.len(), no_item.items.len());
        assert!(with_item.items.iter().all(|h| h.item.is_some()));
        assert_eq!(
            engine.atomic_vector_perf_metrics().item_hydration_reads() - h_before_yes,
            with_item.items.len() as u64
        );
        assert!(s_with_item >= s_no_item + with_item.items.len() as u64);
    }

    let (wand_bytes, mv_bytes) = crate::engine::hybrid_search::hybrid_scratch_reserved_bytes();
    assert!(wand_bytes > 0, "WandSearchScratch should retain capacity");
    assert!(
        mv_bytes > 0,
        "MultiVectorSearchScratch should retain capacity"
    );
    Ok(())
}

#[test]
fn spfresh_cascade_telemetry_and_concurrent_microbatch_gemm() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = open_test_store(&dir.path().join("sota-cascade.img"), 64 << 20)?;
    let engine = Arc::new(TableEngine::new(store));
    let tid = TableId(777);
    let mut schema = hybrid_schema(tid, "sota-cascade");
    schema.vector_indexes[0].dimension = 64;
    schema.vector_indexes[0].metric = DistanceMetric::L2;
    schema.vector_indexes[0].nlist = 4;
    schema.multi_vector_indexes.clear();
    schema.sparse_indexes.clear();
    schema.payload_indexes.clear();
    engine.create_table(&schema)?;

    let dim = 64usize;
    let total_docs = 512usize;
    let mut vectors = Vec::with_capacity(total_docs * dim);
    let mut state: u64 = 0x507A_CA5C_A0DE_0001;
    let mut next_f32 = || {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        ((state >> 40) as f32) / ((1u32 << 24) as f32) - 0.5
    };
    for batch_start in (0..total_docs).step_by(25) {
        let end = (batch_start + 25).min(total_docs);
        let mut ops = Vec::with_capacity(end - batch_start);
        for doc_id in batch_start..end {
            let cluster = doc_id % 4;
            let mut v = Vec::with_capacity(dim);
            for d in 0..dim {
                let base = if d == cluster * 16 { 4.0 } else { 0.0 };
                v.push(base + next_f32() * 0.35);
            }
            vectors.push(v.clone());
            let mut item = BTreeMap::new();
            item.insert("pk".into(), AttributeValue::S("vec".into()));
            item.insert("sk".into(), AttributeValue::N(doc_id.to_string()));
            item.insert("emb".into(), AttributeValue::V(v));
            ops.push(BatchWriteOp::Put(item));
        }
        engine.batch_write(&BatchWriteReq {
            tables: vec![BatchWriteTableOps { table_id: tid, ops }],
        })?;
    }

    SpfreshMaintainer::new(&engine).maintain_once(tid, "dense_idx")?;

    // 1. Single-threaded queries use 0-wait bypass (fused_batches == 0) and trigger Cascade telemetry.
    let num_queries = 16usize;
    let queries: Vec<Vec<f32>> = (0..num_queries).map(|i| vectors[i * 17].clone()).collect();
    let mut expected = Vec::with_capacity(num_queries);
    for q in &queries {
        let resp = engine.vector_query(&contracts::table::VectorQueryReq {
            table_id: tid,
            index_name: "dense_idx".into(),
            partition_key: None,
            vector: q.clone(),
            top_k: 10,
            nprobe: Some(4),
            oversample: Some(4),
            filter: None,
            consistent_read: false,
            include_vector: false,
            include_item: false,
        })?;
        assert_eq!(resp.hits.len(), 10);
        expected.push(resp.hits);
    }
    let seq_perf = engine.vector_perf_metrics();
    assert!(
        seq_perf.cascade_stage1_screened_total > 0,
        "expected Stage 1 screening on >=64-item posting lists: {seq_perf:?}"
    );
    assert!(
        seq_perf.cascade_stage1_kept_total < seq_perf.cascade_stage1_screened_total,
        "expected Stage 1 to prune candidates: {seq_perf:?}"
    );
    assert!(
        seq_perf.cascade_rerank_early_stopped_total > 0,
        "expected rerank early-stopping: {seq_perf:?}"
    );
    assert_eq!(seq_perf.microbatch_bypassed_total, num_queries as u64);
    assert_eq!(seq_perf.microbatch_fused_batches_total, 0);

    // 2. Concurrent queries across 16 threads fuse via MicroBatchFusion with exact parity.
    let barrier = Arc::new(std::sync::Barrier::new(num_queries));
    let mut handles = Vec::with_capacity(num_queries);
    for (qi, exp) in expected.into_iter().enumerate() {
        let eng = Arc::clone(&engine);
        let bar = Arc::clone(&barrier);
        let q = queries[qi].clone();
        handles.push(std::thread::spawn(move || {
            bar.wait();
            for _ in 0..4 {
                let resp = eng
                    .vector_query(&contracts::table::VectorQueryReq {
                        table_id: tid,
                        index_name: "dense_idx".into(),
                        partition_key: None,
                        vector: q.clone(),
                        top_k: 10,
                        nprobe: Some(4),
                        oversample: Some(4),
                        filter: None,
                        consistent_read: false,
                        include_vector: false,
                        include_item: false,
                    })
                    .unwrap();
                assert_eq!(
                    resp.hits, exp,
                    "concurrent GEMM parity mismatch on query {qi}"
                );
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let mb = engine.microbatch_stats();
    assert!(
        mb.fused_batches > 0 && mb.fused_queries >= 2,
        "expected concurrent queries to fuse GEMM batches: {mb:?}"
    );
    Ok(())
}
