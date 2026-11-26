//! Comprehensive integration tests for `crates/table` engine, vector recall, splits, 2PC, and workers.

use crate::{
    engine::{DurabilityBridge, TableEngine, WriteContext},
    keys,
    workers::{GsiApplier, TtlReaper, VectorCompactor},
};
use contracts::table::{
    AbortTransactReq, AttributeType, AttributeValue, BatchGetReq, BatchGetTableKeys, BatchWriteOp,
    BatchWriteReq, BatchWriteTableOps, CdcEventKind, CommitTransactReq, ConditionExpr,
    DeleteItemReq, DistanceMetric, FilterExpr, GetItemReq, KeyAttribute, KeyCondition, KeyScalar,
    KeySchema, LocalSecondaryIndex, PartitionId, PollCdcReq, PrepareTransactReq, Projection,
    ProvisionedThroughput, PutItemReq, QuantizationKind, QueryReq, ReturnValues, ScanReq,
    StreamConsumerPort, TableId, TableKey, TablePort, TableSchema, TransactId, TransactWriteAction,
    TransactWriteReq, TtlSpec, UpdateExpr, UpdateItemReq, VectorIndexSpec, VectorQueryReq,
    VectorSearchPort,
};
use model::{Error, Result};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};
use volume::{Limits, Store, device::Group};

fn open_test_store(path: &Path) -> Store {
    let limits = Limits::default();
    let group = if path.exists() {
        Group::open(&[path.to_path_buf()]).expect("reopen image")
    } else {
        Group::create_image(path, 32 << 20).expect("create image")
    };
    Store::new(group, limits).expect("open store")
}

fn make_schema(
    id: TableId,
    name: &str,
    quant: QuantizationKind,
    dim: u16,
    nlist: u16,
) -> TableSchema {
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
        lsis: vec![
            LocalSecondaryIndex {
                name: "by-ts".to_owned(),
                sort_key: KeyAttribute {
                    name: "ts".to_owned(),
                    kind: AttributeType::Number,
                },
                projection: Projection::All,
            },
            LocalSecondaryIndex {
                name: "by-tag".to_owned(),
                sort_key: KeyAttribute {
                    name: "tag".to_owned(),
                    kind: AttributeType::String,
                },
                projection: Projection::Include(vec!["title".to_owned()]),
            },
        ],
        gsis: Vec::new(),
        vector_indexes: vec![VectorIndexSpec {
            name: "vec-idx".to_owned(),
            vector_attr: "emb".to_owned(),
            dimension: dim,
            metric: DistanceMetric::Cosine,
            quantization: quant,
            nlist,
        }],
        ttl: Some(TtlSpec {
            attr_name: "expires_at".to_owned(),
            enabled: true,
        }),
        throughput: ProvisionedThroughput::default(),
        created_at_ms: 1_700_000_000_000,
    }
}

fn make_item(
    pk: &str,
    sk: i64,
    ts: i64,
    tag: &str,
    title: &str,
    expires_at: Option<u64>,
    vec: Option<Vec<f32>>,
) -> BTreeMap<String, AttributeValue> {
    let mut item = BTreeMap::from([
        ("pk".to_owned(), AttributeValue::S(pk.to_owned())),
        ("sk".to_owned(), AttributeValue::N(sk.to_string())),
        ("ts".to_owned(), AttributeValue::N(ts.to_string())),
        ("tag".to_owned(), AttributeValue::S(tag.to_owned())),
        ("title".to_owned(), AttributeValue::S(title.to_owned())),
    ]);
    if let Some(ttl) = expires_at {
        item.insert("expires_at".to_owned(), AttributeValue::N(ttl.to_string()));
    }
    if let Some(v) = vec {
        item.insert("emb".to_owned(), AttributeValue::V(v));
    }
    item
}

fn unit_vec(seed: u64, dim: usize) -> Vec<f32> {
    let mut s = seed ^ 0x9e37_79b9_7f4a_7c15;
    let mut v = Vec::with_capacity(dim);
    let mut norm_sq = 0.0f32;
    for _ in 0..dim {
        s = s
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let f = (((s >> 32) as u32) as f32 / u32::MAX as f32) * 2.0 - 1.0;
        norm_sq += f * f;
        v.push(f);
    }
    let inv = 1.0 / norm_sq.sqrt().max(1e-6);
    for x in &mut v {
        *x *= inv;
    }
    v
}

#[test]
fn atomic_primary_lsi_ttl_vector_crash_reopen_durability() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("table-durable.img");
    let table_id = TableId(101);
    let schema = make_schema(
        table_id,
        "items-durable",
        QuantizationKind::Int8Scalar,
        4,
        4,
    );

    {
        let store = Arc::new(open_test_store(&img));
        let engine = TableEngine::new(store);
        engine.create_table(&schema)?;

        // Put two items (one > 64 KiB overflow payload!)
        let mut item1 = make_item(
            "t1",
            1,
            50,
            "alpha",
            "doc-one",
            Some(9999),
            Some(vec![1.0, 0.0, 0.0, 0.0]),
        );
        item1.insert(
            "blob".to_owned(),
            AttributeValue::B(vec![0x5Au8; 72 * 1024]),
        );
        engine.put_item(&PutItemReq {
            table_id,
            item: item1,
            condition: None,
            return_values: ReturnValues::None,
        })?;

        let item2 = make_item(
            "t1",
            2,
            20,
            "beta",
            "doc-two",
            Some(8888),
            Some(vec![0.0, 1.0, 0.0, 0.0]),
        );
        engine.put_item(&PutItemReq {
            table_id,
            item: item2,
            condition: None,
            return_values: ReturnValues::None,
        })?;

        // Update item2's LSI sort key (`ts`: 20 -> 10) and vector
        engine.update_item(&UpdateItemReq {
            table_id,
            key: TableKey {
                pk: KeyScalar::String("t1".into()),
                sk: Some(KeyScalar::Number("2".into())),
            },
            update: contracts::table::UpdateExpr {
                expression: "SET ts = :new_ts, emb = :new_vec".into(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::from([
                    (":new_ts".into(), AttributeValue::N("10".into())),
                    (
                        ":new_vec".into(),
                        AttributeValue::V(vec![0.9, 0.1, 0.0, 0.0]),
                    ),
                ]),
            },
            condition: None,
            return_values: ReturnValues::None,
        })?;
    }

    // Reopen Volume Store & TableEngine from disk
    let reopened_store = Arc::new(open_test_store(&img));
    let engine = TableEngine::new(reopened_store);

    let got = engine.get_item(&GetItemReq {
        table_id,
        key: TableKey {
            pk: KeyScalar::String("t1".into()),
            sk: Some(KeyScalar::Number("1".into())),
        },
        consistent_read: true,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
    })?;
    let item1_reopened = got.item.expect("overflow item must survive reopen");
    assert_eq!(
        item1_reopened.get("blob"),
        Some(&AttributeValue::B(vec![0x5Au8; 72 * 1024]))
    );

    // LSI query ordered by updated `ts`: item2 (ts=10) comes before item1 (ts=50)
    let lsi_res = engine.query(&QueryReq {
        table_id,
        index_name: Some("by-ts".into()),
        key_condition: KeyCondition {
            expression: "pk = :pk".into(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::from([(":pk".into(), AttributeValue::S("t1".into()))]),
        },
        filter: None,
        projection_expr: None,
        consistent_read: false,
        scan_index_forward: true,
        limit: 10,
        exclusive_start_key: None,
    })?;
    assert_eq!(lsi_res.items.len(), 2);
    assert_eq!(
        lsi_res.items[0].get("sk"),
        Some(&AttributeValue::N("2".into()))
    );
    assert_eq!(
        lsi_res.items[1].get("sk"),
        Some(&AttributeValue::N("1".into()))
    );

    // Vector query survives reopen
    let vec_res = engine.vector_query(&VectorQueryReq {
        table_id,
        index_name: "vec-idx".into(),
        partition_key: None,
        vector: vec![1.0, 0.0, 0.0, 0.0],
        top_k: 2,
        nprobe: None,
        oversample: None,
        filter: None,
        consistent_read: false,
        include_vector: false,
        include_item: true,
    })?;
    assert_eq!(vec_res.hits.len(), 2);
    assert_eq!(vec_res.hits[0].key.sk, Some(KeyScalar::Number("1".into())));
    assert!(!vec_res.hits[0].item.as_ref().unwrap().contains_key("emb"));

    // CDC outbox records survived reopen
    let cdc = engine.poll_cdc(&PollCdcReq {
        table_id,
        partition_id: PartitionId(1),
        after_sequence: 0,
        limit: 10,
    })?;
    assert_eq!(cdc.records.len(), 3);
    assert_eq!(cdc.records[2].kind, CdcEventKind::Modify);
    Ok(())
}

#[test]
fn recall_at_10_across_float32_int8_and_binary_rabitq() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let dim = 64usize;
    let total_vecs = 240usize;
    let n_queries = 10usize;

    // Clustered dataset + queries
    let mut dataset = Vec::with_capacity(total_vecs);
    for i in 0..total_vecs {
        let center = unit_vec((i % 8) as u64 + 100, dim);
        let noise = unit_vec(i as u64 + 10_000, dim);
        let mut mixed: Vec<f32> = center
            .iter()
            .zip(&noise)
            .map(|(&c, &n)| c * 0.8 + n * 0.2)
            .collect();
        let norm = mixed.iter().map(|x| x * x).sum::<f32>().sqrt();
        for x in &mut mixed {
            *x /= norm;
        }
        dataset.push(mixed);
    }
    let queries: Vec<Vec<f32>> = (0..n_queries)
        .map(|q| {
            let mut v = dataset[q * 17].clone();
            let noise = unit_vec(q as u64 + 50_000, dim);
            for (x, n) in v.iter_mut().zip(&noise) {
                *x += n * 0.08;
            }
            let norm = v.iter().map(|x| x * x).sum::<f32>().sqrt();
            for x in &mut v {
                *x /= norm;
            }
            v
        })
        .collect();

    // Ground truth Top-10 per query using exact cosine distance
    let ground_truth: Vec<BTreeSet<String>> = queries
        .iter()
        .map(|q| {
            let mut dists: Vec<(f32, String)> = dataset
                .iter()
                .enumerate()
                .map(|(idx, v)| {
                    (
                        vector::DistanceMetric::Cosine.distance(q, v),
                        format!("{idx}"),
                    )
                })
                .collect();
            dists.sort_by(|a, b| a.0.total_cmp(&b.0));
            dists.into_iter().take(10).map(|(_, id)| id).collect()
        })
        .collect();

    for (idx, (quant, min_recall)) in [
        (QuantizationKind::Float32, 0.90),
        (QuantizationKind::Int8Scalar, 0.90),
        (QuantizationKind::BinaryRaBitQ, 0.85),
    ]
    .into_iter()
    .enumerate()
    {
        let img = dir.path().join(format!("recall-{idx}.img"));
        let store = Arc::new(open_test_store(&img));
        let engine = TableEngine::new(store);
        let tid = TableId(200 + idx as u64);
        let schema = make_schema(tid, &format!("recall-{idx}"), quant, dim as u16, 8);
        engine.create_table(&schema)?;

        for (i, vec) in dataset.iter().enumerate() {
            engine.put_item(&PutItemReq {
                table_id: tid,
                item: make_item("p0", i as i64, i as i64, "t", "v", None, Some(vec.clone())),
                condition: None,
                return_values: ReturnValues::None,
            })?;
        }
        let compact = VectorCompactor::new(&engine).compact_once(tid, "vec-idx")?;
        assert_eq!(compact.compacted_vectors, total_vecs as u64);
        assert!(compact.segment_bytes >= 4096);

        let mut total_hits = 0usize;
        for (q_idx, q) in queries.iter().enumerate() {
            let res = engine.vector_query(&VectorQueryReq {
                table_id: tid,
                index_name: "vec-idx".into(),
                partition_key: None,
                vector: q.clone(),
                top_k: 10,
                nprobe: Some(4),
                oversample: Some(8),
                filter: None,
                consistent_read: false,
                include_vector: false,
                include_item: true,
            })?;
            assert_eq!(res.hits.len(), 10);
            for hit in &res.hits {
                if let Some(KeyScalar::Number(sk)) = &hit.key.sk
                    && ground_truth[q_idx].contains(sk)
                {
                    total_hits += 1;
                }
            }
        }
        let recall = total_hits as f64 / (n_queries * 10) as f64;
        eprintln!("Recall@10 ({quant:?}): {recall:.3}");
        assert!(
            recall >= min_recall,
            "Recall@10 for {quant:?} was {recall:.3}, expected >= {min_recall:.2}"
        );
    }
    Ok(())
}

#[test]
fn hybrid_pk_pruned_filtered_vector_search_across_delta_and_sealed() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = Arc::new(open_test_store(&dir.path().join("hybrid.img")));
    let engine = TableEngine::new(store.clone());
    let tid = TableId(301);
    let schema = make_schema(tid, "hybrid-vec", QuantizationKind::Int8Scalar, 4, 4);
    engine.create_table(&schema)?;

    // Seed sealed segment across tenant-a and tenant-b
    let seed = [
        ("tenant-a", 1, "keep", vec![1.0, 0.0, 0.0, 0.0]),
        ("tenant-a", 2, "drop", vec![0.99, 0.05, 0.0, 0.0]),
        ("tenant-a", 3, "keep", vec![0.7, 0.7, 0.0, 0.0]),
        ("tenant-b", 1, "keep", vec![1.0, 0.0, 0.0, 0.0]),
        ("tenant-b", 2, "keep", vec![0.95, 0.05, 0.0, 0.0]),
    ];
    for (pk, sk, tag, vec) in seed {
        engine.put_item(&PutItemReq {
            table_id: tid,
            item: make_item(pk, sk, sk, tag, tag, None, Some(vec)),
            condition: None,
            return_values: ReturnValues::None,
        })?;
    }
    VectorCompactor::new(&engine).compact_once(tid, "vec-idx")?;

    // Hot delta updates: delete (tenant-a, 1), update (tenant-a, 3) to best match, add hot (tenant-a, 4)
    engine.delete_item(&DeleteItemReq {
        table_id: tid,
        key: TableKey {
            pk: KeyScalar::String("tenant-a".into()),
            sk: Some(KeyScalar::Number("1".into())),
        },
        condition: None,
        return_values: ReturnValues::None,
    })?;
    engine.put_item(&PutItemReq {
        table_id: tid,
        item: make_item(
            "tenant-a",
            3,
            3,
            "keep",
            "updated",
            None,
            Some(vec![0.98, 0.02, 0.0, 0.0]),
        ),
        condition: None,
        return_values: ReturnValues::None,
    })?;
    engine.put_item(&PutItemReq {
        table_id: tid,
        item: make_item(
            "tenant-a",
            4,
            4,
            "keep",
            "hot",
            None,
            Some(vec![0.85, 0.5, 0.0, 0.0]),
        ),
        condition: None,
        return_values: ReturnValues::None,
    })?;
    engine.put_item(&PutItemReq {
        table_id: tid,
        item: make_item(
            "tenant-a",
            5,
            5,
            "keep",
            "sealed-fallback",
            None,
            Some(vec![0.2, 0.9, 0.0, 0.0]),
        ),
        condition: None,
        return_values: ReturnValues::None,
    })?;

    // Compact only tenant-a sk=5? No, sk=4 & 5 are hot delta, sk=2 is sealed ("drop").
    // Query with PK pruning ("tenant-a") AND FilterExpression (tag = :keep)
    let res = engine.vector_query(&VectorQueryReq {
        table_id: tid,
        index_name: "vec-idx".into(),
        partition_key: Some(AttributeValue::S("tenant-a".into())),
        vector: vec![1.0, 0.0, 0.0, 0.0],
        top_k: 3,
        nprobe: Some(4),
        oversample: Some(4),
        filter: Some(FilterExpr {
            expression: "tag = :t".into(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::from([(":t".into(), AttributeValue::S("keep".into()))]),
        }),
        consistent_read: false,
        include_vector: true,
        include_item: true,
    })?;

    assert_eq!(res.hits.len(), 3);
    assert!(
        res.hits
            .iter()
            .all(|h| h.key.pk == KeyScalar::String("tenant-a".into()))
    );
    // Deleted (tenant-a, 1) must not appear, filtered (tenant-a, 2) must not appear
    let sks: Vec<i64> = res
        .hits
        .iter()
        .map(|h| match &h.key.sk {
            Some(KeyScalar::Number(n)) => n.parse().unwrap(),
            _ => panic!("expected number sk"),
        })
        .collect();
    assert_eq!(sks, vec![3, 4, 5]);
    assert!(res.hits[0].item.as_ref().unwrap().contains_key("emb"));

    // Verify vec_delta was cleared on second compaction and old segment chunks removed
    let c2 = VectorCompactor::new(&engine).compact_once(tid, "vec-idx")?;
    assert_eq!(c2.compacted_vectors, 6);
    let snap = store.snapshot()?;
    let delta_pfx = keys::vec_delta_index_prefix(tid, keys::deterministic_index_id("vec-idx"))?;
    let remaining_deltas = snap.scan(Some(&delta_pfx), 10)?;
    assert!(
        remaining_deltas
            .entries
            .iter()
            .all(|(k, _)| !k.starts_with(&delta_pfx))
    );
    Ok(())
}

#[test]
fn ttl_reaper_micro_batch_expiration_deletes_all_projections() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = Arc::new(open_test_store(&dir.path().join("ttl.img")));
    let engine = TableEngine::new(store.clone());
    let tid = TableId(401);
    let schema = make_schema(tid, "ttl-table", QuantizationKind::Float32, 4, 2);
    engine.create_table(&schema)?;

    for sk in 1..=5 {
        engine.put_item(&PutItemReq {
            table_id: tid,
            item: make_item(
                "u1",
                sk,
                sk * 10,
                "exp",
                "expired",
                Some(100 + sk as u64),
                Some(vec![1.0, 0.0, 0.0, 0.0]),
            ),
            condition: None,
            return_values: ReturnValues::None,
        })?;
    }
    for sk in 6..=8 {
        engine.put_item(&PutItemReq {
            table_id: tid,
            item: make_item(
                "u1",
                sk,
                sk * 10,
                "live",
                "alive",
                Some(5000 + sk as u64),
                Some(vec![0.0, 1.0, 0.0, 0.0]),
            ),
            condition: None,
            return_values: ReturnValues::None,
        })?;
    }

    let reaper = TtlReaper::new(&engine);
    assert_eq!(reaper.reap_expired_once(tid, 1000, 2)?, 2);
    assert_eq!(reaper.reap_expired_once(tid, 1000, 2)?, 2);
    assert_eq!(reaper.reap_expired_once(tid, 1000, 2)?, 1);
    assert_eq!(reaper.reap_expired_once(tid, 1000, 2)?, 0);

    // Only 3 live items remain in Primary, LSI, and Vector index
    let scan = engine.scan(&ScanReq {
        table_id: tid,
        index_name: None,
        filter: None,
        projection_expr: None,
        consistent_read: false,
        segment: 0,
        total_segments: 1,
        limit: 20,
        exclusive_start_key: None,
    })?;
    assert_eq!(scan.items.len(), 3);

    let lsi = engine.query(&QueryReq {
        table_id: tid,
        index_name: Some("by-ts".into()),
        key_condition: KeyCondition {
            expression: "pk = :pk".into(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::from([(":pk".into(), AttributeValue::S("u1".into()))]),
        },
        filter: None,
        projection_expr: None,
        consistent_read: false,
        scan_index_forward: true,
        limit: 20,
        exclusive_start_key: None,
    })?;
    assert_eq!(lsi.items.len(), 3);

    let vec_hits = engine.vector_query(&VectorQueryReq {
        table_id: tid,
        index_name: "vec-idx".into(),
        partition_key: None,
        vector: vec![1.0, 0.0, 0.0, 0.0],
        top_k: 10,
        nprobe: None,
        oversample: None,
        filter: None,
        consistent_read: false,
        include_vector: false,
        include_item: true,
    })?;
    assert_eq!(vec_hits.hits.len(), 3);
    Ok(())
}

#[test]
fn partition_split_median_export_import_and_seal_epoch_fencing() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let src_store = Arc::new(open_test_store(&dir.path().join("split-src.img")));
    let src_engine = TableEngine::new(src_store);
    let tid = TableId(501);
    let schema = make_schema(tid, "split-table", QuantizationKind::Float32, 4, 2);
    src_engine.create_table(&schema)?;

    for idx in 1..=6 {
        let pk = format!("pk-{idx:02}");
        src_engine.put_item(&PutItemReq {
            table_id: tid,
            item: make_item(
                &pk,
                1,
                idx,
                "split",
                &pk,
                None,
                Some(vec![idx as f32, 0.0, 0.0, 0.0]),
            ),
            condition: None,
            return_values: ReturnValues::None,
        })?;
    }

    let median = src_engine
        .find_median_split_key(tid, &[], None)?
        .expect("median split key must exist for 6 distinct PKs");
    let upper_snapshot = src_engine.export_range_snapshot(tid, &median, None)?;

    // Import upper range into a brand new Volume Store
    let dst_store = Arc::new(open_test_store(&dir.path().join("split-dst.img")));
    let dst_engine = TableEngine::new(dst_store);
    let imported = dst_engine.import_range_snapshot(&upper_snapshot)?;
    assert_eq!(imported, 3);

    // Seal lower half on source [0..median) -> advances epoch and rejects upper-half writes
    let new_epoch = src_engine.seal_split_range(tid, &[], Some(&median))?;
    assert_eq!(new_epoch, 2);

    // Lower-half write succeeds
    src_engine.put_item(&PutItemReq {
        table_id: tid,
        item: make_item("pk-01", 2, 99, "ok", "lower", None, None),
        condition: None,
        return_values: ReturnValues::None,
    })?;

    // Upper-half write fails with Conflict
    let moved_err = src_engine
        .put_item(&PutItemReq {
            table_id: tid,
            item: make_item("pk-06", 2, 99, "moved", "upper", None, None),
            condition: None,
            return_values: ReturnValues::None,
        })
        .unwrap_err();
    assert!(matches!(moved_err, Error::Conflict(_)));

    // Destination engine can serve imported upper-half rows and vectors
    let dst_scan = dst_engine.scan(&ScanReq {
        table_id: tid,
        index_name: None,
        filter: None,
        projection_expr: None,
        consistent_read: false,
        segment: 0,
        total_segments: 1,
        limit: 10,
        exclusive_start_key: None,
    })?;
    assert_eq!(dst_scan.items.len(), 3);
    Ok(())
}

#[test]
fn transactions_2pc_and_condition_failure_atomicity() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = Arc::new(open_test_store(&dir.path().join("tx-2pc.img")));
    let engine = TableEngine::new(store);
    let tid = TableId(601);
    let schema = make_schema(tid, "tx-table", QuantizationKind::Float32, 4, 2);
    engine.create_table(&schema)?;

    engine.put_item(&PutItemReq {
        table_id: tid,
        item: make_item(
            "acc",
            1,
            10,
            "acct",
            "balance",
            Some(9999),
            Some(vec![1.0, 0.0, 0.0, 0.0]),
        ),
        condition: None,
        return_values: ReturnValues::None,
    })?;

    // Conditional put failure leaves table, LSI, and vector untouched
    let cond_fail = engine
        .put_item(&PutItemReq {
            table_id: tid,
            item: make_item(
                "acc",
                1,
                20,
                "bad",
                "overwrite",
                Some(123),
                Some(vec![0.0, 1.0, 0.0, 0.0]),
            ),
            condition: Some(ConditionExpr {
                expression: "attribute_not_exists(pk)".into(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::new(),
            }),
            return_values: ReturnValues::None,
        })
        .unwrap_err();
    assert!(matches!(cond_fail, Error::Conflict(_)));

    // Failed TransactWriteItems (ConditionCheck fails on acc/1) rolls back acc/2 Put atomically
    let tx_fail = engine
        .transact_write(&TransactWriteReq {
            client_request_token: None,
            items: vec![
                TransactWriteAction::Put {
                    table_id: tid,
                    item: make_item(
                        "acc",
                        2,
                        20,
                        "new",
                        "should-rollback",
                        None,
                        Some(vec![0.0, 1.0, 0.0, 0.0]),
                    ),
                    condition: None,
                },
                TransactWriteAction::ConditionCheck {
                    table_id: tid,
                    key: TableKey {
                        pk: KeyScalar::String("acc".into()),
                        sk: Some(KeyScalar::Number("1".into())),
                    },
                    condition: ConditionExpr {
                        expression: "title = :wrong".into(),
                        expr_attr_names: BTreeMap::new(),
                        expr_attr_values: BTreeMap::from([(
                            ":wrong".into(),
                            AttributeValue::S("nope".into()),
                        )]),
                    },
                },
            ],
        })
        .unwrap_err();
    assert!(matches!(tx_fail, Error::Conflict(_)));
    assert!(
        engine
            .get_item(&GetItemReq {
                table_id: tid,
                key: TableKey {
                    pk: KeyScalar::String("acc".into()),
                    sk: Some(KeyScalar::Number("2".into())),
                },
                consistent_read: false,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            })?
            .item
            .is_none()
    );

    // Idempotent TransactWriteItems with client_request_token
    let tx_req = TransactWriteReq {
        client_request_token: Some("tok-001".into()),
        items: vec![
            TransactWriteAction::Put {
                table_id: tid,
                item: make_item(
                    "acc",
                    2,
                    20,
                    "new",
                    "committed",
                    None,
                    Some(vec![0.0, 1.0, 0.0, 0.0]),
                ),
                condition: None,
            },
            TransactWriteAction::Update {
                table_id: tid,
                key: TableKey {
                    pk: KeyScalar::String("acc".into()),
                    sk: Some(KeyScalar::Number("1".into())),
                },
                update: UpdateExpr {
                    expression: "SET title = :ok".into(),
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: BTreeMap::from([(
                        ":ok".into(),
                        AttributeValue::S("updated".into()),
                    )]),
                },
                condition: None,
            },
        ],
    };
    let r1 = engine.transact_write(&tx_req)?;
    let r2 = engine.transact_write(&tx_req)?;
    assert_eq!(r1.committed_at_ms, r2.committed_at_ms);

    // 2PC Prepare -> conflicting Prepare rejected -> Abort -> Re-prepare -> Commit
    let tx1 = TransactId([1u8; 16]);
    let tx2 = TransactId([2u8; 16]);
    let pid = PartitionId(1);
    let key1 = TableKey {
        pk: KeyScalar::String("acc".into()),
        sk: Some(KeyScalar::Number("1".into())),
    };
    let prep = engine.prepare_transact_item(&PrepareTransactReq {
        tx_id: tx1,
        partition_id: pid,
        action: TransactWriteAction::Delete {
            table_id: tid,
            key: key1.clone(),
            condition: None,
        },
    })?;
    assert!(prep.prepared);

    let conflict_prep = engine
        .prepare_transact_item(&PrepareTransactReq {
            tx_id: tx2,
            partition_id: pid,
            action: TransactWriteAction::Delete {
                table_id: tid,
                key: key1.clone(),
                condition: None,
            },
        })
        .unwrap_err();
    assert!(matches!(conflict_prep, Error::Conflict(_)));

    engine.abort_transact(&AbortTransactReq {
        tx_id: tx1,
        partition_id: pid,
    })?;

    // Now tx2 can prepare and commit
    engine.prepare_transact_item(&PrepareTransactReq {
        tx_id: tx2,
        partition_id: pid,
        action: TransactWriteAction::Delete {
            table_id: tid,
            key: key1.clone(),
            condition: None,
        },
    })?;
    engine.commit_transact(&CommitTransactReq {
        tx_id: tx2,
        partition_id: pid,
    })?;
    // Idempotent re-commit
    engine.commit_transact(&CommitTransactReq {
        tx_id: tx2,
        partition_id: pid,
    })?;

    assert!(
        engine
            .get_item(&GetItemReq {
                table_id: tid,
                key: key1,
                consistent_read: false,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            })?
            .item
            .is_none()
    );
    Ok(())
}

struct CountingBridge {
    read_fences: AtomicU64,
    before_writes: AtomicU64,
    after_commits: AtomicU64,
}

impl DurabilityBridge for CountingBridge {
    fn read_fence(&self, _table_id: TableId, _pk_bytes: Option<&[u8]>) -> Result<()> {
        self.read_fences.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn before_write(&self, _ctx: &WriteContext) -> Result<()> {
        self.before_writes.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn after_commit(&self, _ctx: &WriteContext, _generation: u64) -> Result<()> {
        self.after_commits.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

#[test]
fn query_parallel_scan_batch_cdc_applier_and_durability_bridge() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = Arc::new(open_test_store(&dir.path().join("ops.img")));
    let bridge = Arc::new(CountingBridge {
        read_fences: AtomicU64::new(0),
        before_writes: AtomicU64::new(0),
        after_commits: AtomicU64::new(0),
    });
    let engine = TableEngine::with_bridge(store, bridge.clone());
    let tid = TableId(701);
    let schema = make_schema(tid, "ops-table", QuantizationKind::Float32, 4, 2);
    engine.create_table(&schema)?;

    // BatchWrite 12 items across multiple PKs
    let mut ops = Vec::new();
    for i in 0..12i64 {
        ops.push(BatchWriteOp::Put(make_item(
            &format!("tenant-{}", i % 4),
            i,
            100 - i,
            if i % 2 == 0 { "even" } else { "odd" },
            &format!("title-{i}"),
            None,
            None,
        )));
    }
    engine.batch_write(&BatchWriteReq {
        tables: vec![BatchWriteTableOps { table_id: tid, ops }],
    })?;

    // BatchGet
    let bget = engine.batch_get(&BatchGetReq {
        tables: vec![BatchGetTableKeys {
            table_id: tid,
            keys: vec![
                TableKey {
                    pk: KeyScalar::String("tenant-0".into()),
                    sk: Some(KeyScalar::Number("0".into())),
                },
                TableKey {
                    pk: KeyScalar::String("tenant-1".into()),
                    sk: Some(KeyScalar::Number("1".into())),
                },
            ],
            consistent_read: true,
            projection_expr: Some("title".into()),
            expr_attr_names: BTreeMap::new(),
        }],
    })?;
    assert_eq!(bget.tables[0].items.len(), 2);
    assert_eq!(bget.tables[0].items[0].len(), 1);

    // Parallel segmented scan across 4 segments must visit all 12 items with zero duplicates
    let mut all_sks = BTreeSet::new();
    for seg in 0..4 {
        let mut cursor = None;
        loop {
            let page = engine.scan(&ScanReq {
                table_id: tid,
                index_name: None,
                filter: None,
                projection_expr: None,
                consistent_read: false,
                segment: seg,
                total_segments: 4,
                limit: 2,
                exclusive_start_key: cursor,
            })?;
            for item in page.items {
                if let Some(AttributeValue::N(sk)) = item.get("sk") {
                    assert!(all_sks.insert(sk.clone()));
                }
            }
            if page.last_evaluated_key.is_none() {
                break;
            }
            cursor = page.last_evaluated_key;
        }
    }
    assert_eq!(all_sks.len(), 12);

    // Query with pagination + reverse order
    let q1 = engine.query(&QueryReq {
        table_id: tid,
        index_name: None,
        key_condition: KeyCondition {
            expression: "pk = :pk AND sk BETWEEN :lo AND :hi".into(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::from([
                (":pk".into(), AttributeValue::S("tenant-0".into())),
                (":lo".into(), AttributeValue::N("0".into())),
                (":hi".into(), AttributeValue::N("100".into())),
            ]),
        },
        filter: None,
        projection_expr: None,
        consistent_read: true,
        scan_index_forward: false,
        limit: 2,
        exclusive_start_key: None,
    })?;
    assert_eq!(q1.items.len(), 2);
    assert_eq!(q1.items[0].get("sk"), Some(&AttributeValue::N("8".into())));
    assert!(q1.last_evaluated_key.is_some());

    // GsiApplier consumes all 12 CDC records & acks watermark
    let applier = GsiApplier::new(&engine);
    let mut consumed = Vec::new();
    let n1 = applier.apply_cdc_batch(tid, 5, |rec| {
        consumed.push(rec.sequence);
        Ok(())
    })?;
    let n2 = applier.apply_cdc_batch(tid, 10, |rec| {
        consumed.push(rec.sequence);
        Ok(())
    })?;
    let n3 = applier.apply_cdc_batch(tid, 10, |rec| {
        consumed.push(rec.sequence);
        Ok(())
    })?;
    assert_eq!((n1, n2, n3), (5, 7, 0));
    assert_eq!(consumed, (1..=12).collect::<Vec<u64>>());

    let metrics = engine.table_metrics(tid)?;
    assert_eq!(metrics.item_count, 12);
    assert_eq!(metrics.cdc_events_pending, 0);
    assert!(bridge.read_fences.load(Ordering::Relaxed) >= 2);
    assert!(bridge.before_writes.load(Ordering::Relaxed) >= 3);
    assert!(bridge.after_commits.load(Ordering::Relaxed) >= 3);
    Ok(())
}

#[test]
fn pk_pruned_binary_rabitq_recall_matches_unfiltered_and_caches_segments() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = Arc::new(open_test_store(&dir.path().join("pk-rabitq.img")));
    let engine = TableEngine::new(store);
    let dim = 64usize;
    let total_per_pk = 160usize;
    let n_queries = 10usize;

    for (t_idx, metric) in [DistanceMetric::Cosine, DistanceMetric::L2]
        .into_iter()
        .enumerate()
    {
        let tid = TableId(800 + t_idx as u64);
        let mut schema = make_schema(
            tid,
            &format!("pk-rabitq-{t_idx}"),
            QuantizationKind::BinaryRaBitQ,
            dim as u16,
            8,
        );
        schema.vector_indexes[0].metric = metric;
        engine.create_table(&schema)?;

        let mut target_vecs = Vec::with_capacity(total_per_pk);
        for i in 0..total_per_pk {
            let center = unit_vec((i % 8) as u64 + 100, dim);
            let noise = unit_vec(i as u64 + 10_000, dim);
            let mut v: Vec<f32> = center
                .iter()
                .zip(&noise)
                .map(|(&c, &n)| c * 0.8 + n * 0.2)
                .collect();
            let norm = v.iter().map(|x| x * x).sum::<f32>().sqrt();
            for x in &mut v {
                *x /= norm;
            }
            target_vecs.push(v.clone());
            engine.put_item(&PutItemReq {
                table_id: tid,
                item: make_item("pk-target", i as i64, i as i64, "t", "v", None, Some(v)),
                condition: None,
                return_values: ReturnValues::None,
            })?;
            // Interleaved distractor partition sharing the same IVF centroids
            let mut other = unit_vec((i % 8) as u64 + 100, dim);
            for (x, n) in other.iter_mut().zip(&unit_vec(i as u64 + 90_000, dim)) {
                *x = *x * 0.8 + *n * 0.2;
            }
            let onorm = other.iter().map(|x| x * x).sum::<f32>().sqrt();
            for x in &mut other {
                *x /= onorm;
            }
            engine.put_item(&PutItemReq {
                table_id: tid,
                item: make_item("pk-other", i as i64, i as i64, "t", "v", None, Some(other)),
                condition: None,
                return_values: ReturnValues::None,
            })?;
        }

        VectorCompactor::new(&engine).compact_once(tid, "vec-idx")?;
        let vidx_id = keys::deterministic_index_id("vec-idx");
        assert!(engine.vector_segments.read().is_empty());

        let vec_metric = crate::engine::codec::to_vector_metric(metric);
        let mut total_hits = 0usize;
        for q in 0..n_queries {
            let mut query = target_vecs[q * 13].clone();
            let noise = unit_vec(q as u64 + 70_000, dim);
            for (x, n) in query.iter_mut().zip(&noise) {
                *x += *n * 0.08;
            }
            let norm = query.iter().map(|x| x * x).sum::<f32>().sqrt();
            for x in &mut query {
                *x /= norm;
            }

            let mut dists: Vec<(f32, String)> = target_vecs
                .iter()
                .enumerate()
                .map(|(i, v)| (vec_metric.distance(&query, v), format!("{i}")))
                .collect();
            dists.sort_by(|a, b| a.0.total_cmp(&b.0));
            let truth: BTreeSet<String> = dists.into_iter().take(10).map(|(_, s)| s).collect();

            let res = engine.vector_query(&VectorQueryReq {
                table_id: tid,
                index_name: "vec-idx".into(),
                partition_key: Some(AttributeValue::S("pk-target".into())),
                vector: query,
                top_k: 10,
                nprobe: Some(4),
                oversample: Some(8),
                filter: None,
                consistent_read: false,
                include_vector: false,
                include_item: true,
            })?;
            assert_eq!(res.hits.len(), 10);
            for hit in &res.hits {
                assert_eq!(hit.key.pk, KeyScalar::String("pk-target".into()));
                if let Some(KeyScalar::Number(sk)) = &hit.key.sk
                    && truth.contains(sk)
                {
                    total_hits += 1;
                }
            }
        }
        let recall = total_hits as f64 / (n_queries * 10) as f64;
        assert!(
            recall >= 0.85,
            "PK-pruned BinaryRaBitQ {metric:?} recall={recall:.3} expected >= 0.85"
        );
        assert!(engine.vector_segments.read().contains_key(&(tid, vidx_id)));

        // Compaction invalidates cached segment and advances seg_id cleanly
        engine.put_item(&PutItemReq {
            table_id: tid,
            item: make_item(
                "pk-target",
                9999,
                9999,
                "hot",
                "new",
                None,
                Some(target_vecs[0].clone()),
            ),
            condition: None,
            return_values: ReturnValues::None,
        })?;
        VectorCompactor::new(&engine).compact_once(tid, "vec-idx")?;
        assert!(!engine.vector_segments.read().contains_key(&(tid, vidx_id)));
    }
    Ok(())
}

#[test]
fn vector_query_respects_include_item_false_and_2pc_binary_codec() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = Arc::new(open_test_store(&dir.path().join("include-item.img")));
    let engine = TableEngine::new(store);
    let tid = TableId(810);
    let schema = make_schema(tid, "include-item", QuantizationKind::Float32, 4, 2);
    engine.create_table(&schema)?;

    for (sk, tag, vec) in [
        (1, "keep", vec![1.0, 0.0, 0.0, 0.0]),
        (2, "drop", vec![0.99, 0.05, 0.0, 0.0]),
        (3, "keep", vec![0.8, 0.6, 0.0, 0.0]),
    ] {
        engine.put_item(&PutItemReq {
            table_id: tid,
            item: make_item("p1", sk, sk, tag, "title", None, Some(vec)),
            condition: None,
            return_values: ReturnValues::None,
        })?;
    }
    VectorCompactor::new(&engine).compact_once(tid, "vec-idx")?;

    // include_item: false without filter skips row decode and returns item: None
    let no_item = engine.vector_query(&VectorQueryReq {
        table_id: tid,
        index_name: "vec-idx".into(),
        partition_key: Some(AttributeValue::S("p1".into())),
        vector: vec![1.0, 0.0, 0.0, 0.0],
        top_k: 2,
        nprobe: None,
        oversample: None,
        filter: None,
        consistent_read: false,
        include_vector: false,
        include_item: false,
    })?;
    assert_eq!(no_item.hits.len(), 2);
    assert!(no_item.hits.iter().all(|h| h.item.is_none()));
    assert_eq!(no_item.hits[0].key.sk, Some(KeyScalar::Number("1".into())));

    // include_item: false WITH filter evaluates filter then drops item: None
    let filtered_no_item = engine.vector_query(&VectorQueryReq {
        table_id: tid,
        index_name: "vec-idx".into(),
        partition_key: Some(AttributeValue::S("p1".into())),
        vector: vec![1.0, 0.0, 0.0, 0.0],
        top_k: 2,
        nprobe: None,
        oversample: None,
        filter: Some(FilterExpr {
            expression: "tag = :t".into(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::from([(":t".into(), AttributeValue::S("keep".into()))]),
        }),
        consistent_read: false,
        include_vector: false,
        include_item: false,
    })?;
    assert_eq!(filtered_no_item.hits.len(), 2);
    assert!(filtered_no_item.hits.iter().all(|h| h.item.is_none()));
    assert_eq!(
        filtered_no_item.hits[1].key.sk,
        Some(KeyScalar::Number("3".into()))
    );

    // 2PC binary lock codec GJTL01 roundtrip and corruption checks
    let rec = crate::engine::codec::PreparedTxRecord {
        tx_id: TransactId([7u8; 16]),
        partition_id: PartitionId(3),
        table_id: tid,
        row_key: b"\x82tbl/row".to_vec(),
        lock_key: b"\x82tbl/lock".to_vec(),
        action: TransactWriteAction::Delete {
            table_id: tid,
            key: TableKey {
                pk: KeyScalar::String("p1".into()),
                sk: Some(KeyScalar::Number("1".into())),
            },
            condition: None,
        },
        expected_old_hash: Some([0xAB; 32]),
    };
    let enc = rec.encode()?;
    assert_eq!(&enc[..6], b"GJTL01");
    assert_eq!(crate::engine::codec::PreparedTxRecord::decode(&enc)?, rec);
    let mut bad = enc.clone();
    bad[0] = b'X';
    assert!(matches!(
        crate::engine::codec::PreparedTxRecord::decode(&bad),
        Err(Error::Corruption(_))
    ));
    let mut trailing = enc;
    trailing.push(0);
    assert!(matches!(
        crate::engine::codec::PreparedTxRecord::decode(&trailing),
        Err(Error::Corruption(_))
    ));
    Ok(())
}

#[test]
fn store_segment_source_chunk_cache_and_lru_eviction() -> Result<()> {
    use vector::SegmentSource;

    let dir = tempfile::tempdir()?;
    let store = Arc::new(open_test_store(&dir.path().join("chunk-cache.img")));
    let engine = TableEngine::new(store.clone());
    let tid = TableId(811);
    let schema = make_schema(tid, "chunk-cache", QuantizationKind::Float32, 4, 1);
    engine.create_table(&schema)?;

    // Write 6 small 64-byte chunks under seg_id=1, vidx_id=7
    let chunk_size = 64u32;
    let total_chunks = 6u32;
    let total_bytes = (chunk_size * total_chunks) as u64;
    let ctx = WriteContext {
        table_id: tid,
        kind: crate::engine::WriteOpKind::VectorCompact,
    };
    engine.execute_write_tx(tid, &ctx, |tx| {
        for c in 0..total_chunks {
            let k = keys::vec_seg_chunk_key(tid, 7, 1, c)?;
            let val = vec![c as u8; chunk_size as usize];
            tx.put(&k, &val)?;
        }
        Ok(())
    })?;

    let src = crate::engine::store_io::StoreSegmentSource::from_store(
        store,
        tid,
        7,
        1,
        total_bytes,
        chunk_size,
    )?;

    // Read adjacent offsets inside chunk 0 (hit on second read) and across all 6 chunks (LRU eviction)
    let mut buf = [0u8; 16];
    src.read_at(0, &mut buf)?;
    assert_eq!(buf, [0u8; 16]);
    src.read_at(32, &mut buf)?;
    assert_eq!(buf, [0u8; 16]);
    for c in 1..total_chunks {
        src.read_at((c * chunk_size) as u64, &mut buf)?;
        assert_eq!(buf, [c as u8; 16]);
    }
    // Re-read chunk 0 after eviction
    src.read_at(16, &mut buf)?;
    assert_eq!(buf, [0u8; 16]);
    Ok(())
}
