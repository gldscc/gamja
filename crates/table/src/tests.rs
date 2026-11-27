//! Comprehensive integration tests for `crates/table` engine, vector recall, splits, 2PC, and workers.

use crate::{
    engine::{DurabilityBridge, TableEngine, WriteContext},
    keys,
    workers::{GsiApplier, SpfreshMaintainer, TtlReaper},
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
        sparse_indexes: Vec::new(),
        payload_indexes: Vec::new(),
        multi_vector_indexes: Vec::new(),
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
fn recall_at_10_across_float32_int8_and_rabitq4() -> Result<()> {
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
        (QuantizationKind::RaBitQ4, 0.90),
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
        let compact = SpfreshMaintainer::new(&engine).maintain_once(tid, "vec-idx")?;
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
    SpfreshMaintainer::new(&engine).maintain_once(tid, "vec-idx")?;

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

    // Verify vec_delta was cleared on second maintenance pass
    let c2 = SpfreshMaintainer::new(&engine).maintain_once(tid, "vec-idx")?;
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
fn pk_pruned_rabitq4_recall_matches_unfiltered_and_caches_segments() -> Result<()> {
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
            QuantizationKind::RaBitQ4,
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

        SpfreshMaintainer::new(&engine).maintain_once(tid, "vec-idx")?;
        let vidx_id = keys::deterministic_index_id("vec-idx");
        assert!(engine.spfresh_indexes.read().is_empty());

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
            recall >= 0.90,
            "PK-pruned RaBitQ4 {metric:?} recall={recall:.3} expected >= 0.90"
        );
        assert!(engine.spfresh_indexes.read().contains_key(&(tid, vidx_id)));

        // Compaction invalidates cached index and advances global_version cleanly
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
        SpfreshMaintainer::new(&engine).maintain_once(tid, "vec-idx")?;
        assert!(!engine.spfresh_indexes.read().contains_key(&(tid, vidx_id)));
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
    SpfreshMaintainer::new(&engine).maintain_once(tid, "vec-idx")?;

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
fn spfresh_lire_split_merge_lazy_load_and_ttl_propagation() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = Arc::new(open_test_store(&dir.path().join("spfresh-lire.img")));
    let engine = TableEngine::new(store.clone());
    let tid = TableId(811);
    let dim = 16usize;
    let schema = make_schema(
        tid,
        "spfresh-lire",
        QuantizationKind::RaBitQ4,
        dim as u16,
        4,
    );
    engine.create_table(&schema)?;
    let vidx_id = keys::deterministic_index_id("vec-idx");
    let maintainer = SpfreshMaintainer::new(&engine);

    // 1. Seed 180 vectors in two distinct spatial clusters so LIRE splits (> max_list_size=128)
    let mut ops = Vec::with_capacity(180);
    for i in 0..180i64 {
        let mut v = unit_vec(i as u64 + 1, dim);
        if i < 165 {
            // Cluster A around +e0
            v[0] = v[0].abs() + 4.0;
            let expires_at = if i >= 140 { Some(100) } else { Some(999_999) };
            let norm = v.iter().map(|x| x * x).sum::<f32>().sqrt();
            for x in &mut v {
                *x /= norm;
            }
            ops.push(BatchWriteOp::Put(make_item(
                "pk-a",
                i,
                i,
                "cluster-a",
                "title",
                expires_at,
                Some(v),
            )));
        } else {
            // Cluster B around -e0 (15 items, < min_list_size=16 after split or small cluster)
            v[0] = -(v[0].abs() + 4.0);
            let norm = v.iter().map(|x| x * x).sum::<f32>().sqrt();
            for x in &mut v {
                *x /= norm;
            }
            ops.push(BatchWriteOp::Put(make_item(
                "pk-b",
                i,
                i,
                "cluster-b",
                "title",
                Some(999_999),
                Some(v),
            )));
        }
    }
    for chunk in ops.chunks(25) {
        engine.batch_write(&BatchWriteReq {
            tables: vec![BatchWriteTableOps {
                table_id: tid,
                ops: chunk.to_vec(),
            }],
        })?;
    }

    let c1 = maintainer.maintain_once(tid, "vec-idx")?;
    assert_eq!(c1.compacted_vectors, 180);
    assert!(c1.segment_bytes > 0);

    let snap = store.snapshot()?;
    let manifest_key = crate::engine::codec::VecIndexManifest::meta_key(tid, vidx_id)?;
    let m1 = crate::engine::codec::VecIndexManifest::decode(
        &snap.get(&manifest_key)?.expect("manifest"),
    )?;
    assert_eq!(m1.vector_count, 180);
    assert!(m1.list_count >= 2, "expected LIRE split into >= 2 lists");

    // Incremental append of 2 vectors into one cluster without full rebuild.
    let dir_before = crate::engine::store_io::load_centroid_directory(&snap, tid, vidx_id)?
        .expect("spfresh_dir");
    drop(snap);
    for extra_sk in 1000..1002i64 {
        let mut v = vec![0.0; dim];
        v[0] = 1.0;
        engine.put_item(&PutItemReq {
            table_id: tid,
            item: make_item(
                "pk-a",
                extra_sk,
                extra_sk,
                "cluster-a",
                "inc",
                Some(999_999),
                Some(v),
            ),
            condition: None,
            return_values: ReturnValues::None,
        })?;
    }
    let c_inc = maintainer.maintain_once(tid, "vec-idx")?;
    assert_eq!(c_inc.compacted_vectors, 182);
    let snap = store.snapshot()?;
    let m1 = crate::engine::codec::VecIndexManifest::decode(
        &snap.get(&manifest_key)?.expect("manifest"),
    )?;
    assert_eq!(m1.vector_count, 182);
    let dir_after_inc = crate::engine::store_io::load_centroid_directory(&snap, tid, vidx_id)?
        .expect("spfresh_dir");
    let unchanged_lists = dir_before
        .entries
        .iter()
        .filter(|old_e| {
            dir_after_inc
                .entries
                .iter()
                .any(|new_e| new_e.list_id == old_e.list_id && new_e.version == old_e.version)
        })
        .count();
    assert!(
        unchanged_lists >= 1,
        "expected untouched lists to keep exact version on incremental append"
    );

    // Verify zero duplicate live VectorRecordIds across all persisted posting lists.
    let dir1 = crate::engine::store_io::load_centroid_directory(&snap, tid, vidx_id)?
        .expect("spfresh_dir");
    let mut live_ids = BTreeSet::new();
    for entry in &dir1.entries {
        assert!(entry.count as usize <= dir1.config.max_list_size);
        let list = crate::engine::store_io::load_posting_list(&snap, tid, vidx_id, entry.list_id)?;
        for &id in &list.record_ids {
            assert!(live_ids.insert(id), "duplicate live VectorRecordId {id}");
        }
    }
    assert_eq!(live_ids.len(), 182);
    drop(snap);

    // 2. Lazy posting list loading: nprobe=1 only loads 1 posting list, never untouched lists.
    let q_res = engine.vector_query(&VectorQueryReq {
        table_id: tid,
        index_name: "vec-idx".into(),
        partition_key: None,
        vector: {
            let mut q = vec![0.0; dim];
            q[0] = 1.0;
            q
        },
        top_k: 5,
        nprobe: Some(1),
        oversample: Some(2),
        filter: None,
        consistent_read: false,
        include_vector: false,
        include_item: true,
    })?;
    assert_eq!(q_res.hits.len(), 5);
    assert_eq!(q_res.probed_lists, 1);
    {
        let cache = engine.spfresh_indexes.read();
        let cached = cache.get(&(tid, vidx_id)).expect("cached spfresh index");
        assert_eq!(cached.cached_list_count(), 1);
    }

    // 3. TTL reaping writes vec_delta tombstones; SpfreshMaintainer removes them & triggers LIRE merge.
    let reaped = TtlReaper::new(&engine).reap_expired_once(tid, 500, 64)?;
    assert_eq!(reaped, 25);

    // Delete enough items from pk-b and pk-a so a list drops below min_list_size (16) and merges.
    for i in 0..135i64 {
        engine.delete_item(&DeleteItemReq {
            table_id: tid,
            key: TableKey {
                pk: KeyScalar::String("pk-a".into()),
                sk: Some(KeyScalar::Number(i.to_string())),
            },
            condition: None,
            return_values: ReturnValues::None,
        })?;
    }
    let c2 = maintainer.maintain_once(tid, "vec-idx")?;
    assert_eq!(c2.compacted_vectors, 22);

    let snap2 = store.snapshot()?;
    let m2 = crate::engine::codec::VecIndexManifest::decode(
        &snap2.get(&manifest_key)?.expect("manifest"),
    )?;
    assert_eq!(m2.vector_count, 22);
    assert!(
        m2.list_count < m1.list_count || m2.list_count == 1,
        "expected LIRE merge to reduce list_count from {} (got {})",
        m1.list_count,
        m2.list_count
    );

    let dir2 = crate::engine::store_io::load_centroid_directory(&snap2, tid, vidx_id)?
        .expect("spfresh_dir");
    assert!(dir2.global_version > dir1.global_version);
    let mut live_ids_after = BTreeSet::new();
    for entry in &dir2.entries {
        let list = crate::engine::store_io::load_posting_list(&snap2, tid, vidx_id, entry.list_id)?;
        for &id in &list.record_ids {
            assert!(
                live_ids_after.insert(id),
                "duplicate live VectorRecordId {id} after merge"
            );
        }
    }
    assert_eq!(live_ids_after.len(), 22);

    // Query after TTL reap + delete + merge returns only surviving live items (sk in 135..140, 165..180, or 1000..1002).
    let after_q = engine.vector_query(&VectorQueryReq {
        table_id: tid,
        index_name: "vec-idx".into(),
        partition_key: None,
        vector: {
            let mut q = vec![0.0; dim];
            q[0] = 1.0;
            q
        },
        top_k: 22,
        nprobe: Some(4),
        oversample: Some(2),
        filter: None,
        consistent_read: false,
        include_vector: false,
        include_item: false,
    })?;
    assert_eq!(after_q.hits.len(), 22);
    for hit in &after_q.hits {
        let sk: i64 = match &hit.key.sk {
            Some(KeyScalar::Number(s)) => s.parse::<f64>().unwrap().round() as i64,
            _ => panic!("expected numeric sk"),
        };
        assert!(
            (135..140).contains(&sk) || (165..180).contains(&sk) || (1000..1002).contains(&sk),
            "unexpected deleted/reaped sk {sk} in query hits"
        );
    }

    // 4. Oversized (> 64 KiB) PostingList chunked spill & delete cleanup in store_io.
    let big_dim = 1024usize;
    let big_cfg = vector::spfresh::SpfreshConfig::new(
        big_dim,
        vector::DistanceMetric::Cosine,
        vector::QuantizerKind::Float32,
    );
    let mut big_list = vector::spfresh::PostingList::new(&big_cfg, 77, 1, vec![0.0; big_dim]);
    for r in 0..24u64 {
        big_list.append_vector(r + 1, 1, r, &unit_vec(r + 500, big_dim))?;
    }
    assert!(big_list.encode()?.len() > volume::tree::MAX_VALUE_BYTES);
    let ctx = WriteContext {
        table_id: tid,
        kind: crate::engine::WriteOpKind::VectorCompact,
    };
    engine.execute_write_tx(tid, &ctx, |tx| {
        crate::engine::store_io::write_posting_list(tx, tid, 99, &big_list)?;
        Ok(())
    })?;
    let snap3 = store.snapshot()?;
    let reloaded = crate::engine::store_io::load_posting_list(&snap3, tid, 99, 77)?;
    assert_eq!(reloaded.len(), 24);
    drop(snap3);
    engine.execute_write_tx(tid, &ctx, |tx| {
        let removed_bytes = crate::engine::store_io::delete_posting_list(tx, tid, 99, 77)?;
        assert!(removed_bytes > volume::tree::MAX_VALUE_BYTES as u64);
        Ok(())
    })?;
    let snap4 = store.snapshot()?;
    assert!(matches!(
        crate::engine::store_io::load_posting_list(&snap4, tid, 99, 77),
        Err(Error::NotFound)
    ));
    Ok(())
}

type MockColdShardMap = std::collections::HashMap<
    contracts::replication::SegmentId,
    (contracts::replication::StripeManifest, Vec<Vec<u8>>),
>;

struct MockLrcColdTier {
    scheme: contracts::replication::ErasureScheme,
    shards: parking_lot::Mutex<MockColdShardMap>,
}

impl MockLrcColdTier {
    fn new() -> Self {
        Self {
            scheme: contracts::replication::ErasureScheme::LRC_12_2_2,
            shards: parking_lot::Mutex::new(std::collections::HashMap::new()),
        }
    }
}

impl crate::engine::vector_tiering::ColdVectorTierPort for MockLrcColdTier {
    fn scheme(&self) -> contracts::replication::ErasureScheme {
        self.scheme
    }

    fn seal_segment(
        &self,
        segment_id: contracts::replication::SegmentId,
        bytes: &[u8],
    ) -> Result<contracts::replication::StripeManifest> {
        use contracts::replication::{
            ReplicaGroupId, ReplicaId, ShardDigest, ShardPlacement, StripeManifest, StripeState,
        };
        let shard_bytes = self.scheme.shard_bytes_for(bytes.len() as u64)?;
        let k = self.scheme.data_shards();
        let total = self.scheme.total_shards();
        let mut all_shards = vec![vec![0u8; shard_bytes as usize]; total];
        for (idx, shard) in all_shards.iter_mut().take(k).enumerate() {
            let start = idx * shard_bytes as usize;
            if start < bytes.len() {
                let end = (start + shard_bytes as usize).min(bytes.len());
                shard[..end - start].copy_from_slice(&bytes[start..end]);
            }
        }
        // Compute local XOR parities for the two 6-shard LRC groups.
        let group_size = k / 2;
        for (g, parity_idx) in [k, k + 1].into_iter().enumerate() {
            let mut acc = vec![0u8; shard_bytes as usize];
            for src in &all_shards[g * group_size..(g + 1) * group_size] {
                for (a, &b) in acc.iter_mut().zip(src) {
                    *a ^= b;
                }
            }
            all_shards[parity_idx] = acc;
        }
        // Compute simple deterministic parity bytes for global parity slots.
        for (p_off, parity_idx) in [k + 2, k + 3].into_iter().enumerate() {
            let mut acc = vec![0u8; shard_bytes as usize];
            for (d_idx, src) in all_shards[..k].iter().enumerate() {
                let factor = (d_idx as u8).wrapping_add((p_off as u8) + 1);
                for (a, &b) in acc.iter_mut().zip(src) {
                    *a ^= b.wrapping_mul(factor);
                }
            }
            all_shards[parity_idx] = acc;
        }

        let placements: Vec<ShardPlacement> = all_shards
            .iter()
            .enumerate()
            .map(|(i, s)| ShardPlacement {
                shard_index: i as u8,
                replica: ReplicaId([(i + 1) as u8; 16]),
                node: format!("node-{i:02}"),
                digest: ShardDigest::from_bytes(s),
            })
            .collect();
        let manifest = StripeManifest {
            version: StripeManifest::VERSION,
            segment: segment_id,
            group: ReplicaGroupId([9u8; 16]),
            manifest_epoch: 1,
            scheme: self.scheme,
            segment_bytes: bytes.len() as u64,
            shard_bytes,
            segment_digest: ShardDigest::from_bytes(bytes),
            shards: placements,
            state: StripeState::Sealed,
            hot_local_released: true,
        };
        manifest.validate()?;
        self.shards
            .lock()
            .insert(segment_id, (manifest.clone(), all_shards));
        Ok(manifest)
    }

    fn read_range_direct(
        &self,
        manifest: &contracts::replication::StripeManifest,
        offset: u64,
        length: u64,
        expected_digest: Option<[u8; 32]>,
        output: &mut dyn std::io::Write,
    ) -> Result<u64> {
        let guard = self.shards.lock();
        let (_, shards) = guard.get(&manifest.segment).ok_or(Error::NotFound)?;
        let end = offset
            .checked_add(length)
            .filter(|&e| e <= manifest.segment_bytes)
            .ok_or(Error::InvalidArgument("range exceeds segment_bytes"))?;
        if length == 0 {
            return Ok(0);
        }
        let shard_bytes = manifest.shard_bytes;
        let first_shard = (offset / shard_bytes) as usize;
        let last_shard = ((end - 1) / shard_bytes) as usize;
        let mut buf = Vec::with_capacity(length as usize);
        for (s_idx, shard) in shards
            .iter()
            .enumerate()
            .take(last_shard + 1)
            .skip(first_shard)
        {
            let shard_start = (s_idx as u64) * shard_bytes;
            let local_start = offset.saturating_sub(shard_start) as usize;
            let local_end = (end - shard_start).min(shard_bytes) as usize;
            buf.extend_from_slice(&shard[local_start..local_end]);
        }
        if let Some(expected) = expected_digest
            && *blake3::hash(&buf).as_bytes() != expected
        {
            return Err(Error::Corruption(
                "MockLrcColdTier BLAKE3 verification failed".into(),
            ));
        }
        output.write_all(&buf)?;
        Ok(length)
    }
}

#[test]
fn one_hop_extent_rerank_zero_vec_list_keys_and_cold_lrc_range_tiering() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = Arc::new(open_test_store(&dir.path().join("cold-lrc.img")));
    let cold_tier = Arc::new(MockLrcColdTier::new());
    // Tight 20 KiB S3-FIFO cold cache budget to exercise hits, misses, and eviction.
    let engine = TableEngine::new(store.clone())
        .with_cold_tier(cold_tier.clone())
        .with_cold_cache_bytes(20 * 1024);

    let tid = TableId(901);
    let dim = 64usize;
    let total_vecs = 260usize;
    let schema = make_schema(
        tid,
        "cold-lrc-idx",
        QuantizationKind::RaBitQ4,
        dim as u16,
        4,
    );
    engine.create_table(&schema)?;

    let mut dataset = Vec::with_capacity(total_vecs);
    for i in 0..total_vecs {
        let center = unit_vec((i % 6) as u64 + 10, dim);
        let noise = unit_vec(i as u64 + 20_000, dim);
        let mut mixed: Vec<f32> = center
            .iter()
            .zip(&noise)
            .map(|(&c, &n)| c * 0.82 + n * 0.18)
            .collect();
        let norm = mixed.iter().map(|x| x * x).sum::<f32>().sqrt();
        for x in &mut mixed {
            *x /= norm;
        }
        dataset.push(mixed.clone());
        engine.put_item(&PutItemReq {
            table_id: tid,
            item: make_item("pk-0", i as i64, i as i64, "t", "v", None, Some(mixed)),
            condition: None,
            return_values: ReturnValues::None,
        })?;
    }

    SpfreshMaintainer::new(&engine).maintain_once(tid, "vec-idx")?;
    let vidx_id = keys::deterministic_index_id("vec-idx");
    let perf_after_hot = engine.vector_perf_metrics();
    assert!(perf_after_hot.hot_extent_bytes > 0);
    assert!(perf_after_hot.spfresh_splits_total >= 1);

    // 1. Assert ZERO `\x82tbl/.../vec_list/` keys exist and `\x82ext/vec/` + `\x82ext/vraw/` exist.
    let snap = store.snapshot()?;
    let mut vec_ext_count = 0usize;
    let mut raw_ext_count = 0usize;
    crate::engine::store_io::scan_snapshot_prefix(
        &snap,
        &keys::table_prefix(tid)?,
        None,
        true,
        |k, _v| {
            assert!(
                !k.windows(b"/vec_list/".len()).any(|w| w == b"/vec_list/"),
                "legacy vec_list B+Tree key must not exist"
            );
            Ok(true)
        },
    )?;
    crate::engine::store_io::scan_snapshot_prefix(
        &snap,
        &keys::vec_list_extent_index_prefix(tid, vidx_id)?,
        None,
        true,
        |_k, v| {
            volume::extent::ExtentRef::decode(v)?;
            vec_ext_count += 1;
            Ok(true)
        },
    )?;
    crate::engine::store_io::scan_snapshot_prefix(
        &snap,
        &keys::vec_raw_extent_index_prefix(tid, vidx_id)?,
        None,
        true,
        |_k, v| {
            volume::extent::ExtentRef::decode(v)?;
            raw_ext_count += 1;
            Ok(true)
        },
    )?;
    let dir_hot = crate::engine::store_io::load_centroid_directory(&snap, tid, vidx_id)?
        .expect("spfresh_dir");
    assert_eq!(vec_ext_count, dir_hot.entries.len());
    assert_eq!(raw_ext_count, dir_hot.entries.len());
    drop(snap);

    // 2. Hot query uses batched read_bytes_batch rerank and strips raw_vecs from CachedSpfreshIndex.
    let q_hot = engine.vector_query(&VectorQueryReq {
        table_id: tid,
        index_name: "vec-idx".into(),
        partition_key: None,
        vector: dataset[0].clone(),
        top_k: 10,
        nprobe: Some(2),
        oversample: Some(4),
        filter: None,
        consistent_read: false,
        include_vector: false,
        include_item: false,
    })?;
    assert_eq!(q_hot.hits.len(), 10);
    assert_eq!(
        engine.vector_perf_metrics().rabitq4_fastscan_queries_total,
        1
    );
    {
        let cache = engine.spfresh_indexes.read();
        let cached = cache.get(&(tid, vidx_id)).expect("cached spfresh index");
        assert_eq!(cached.cached_raw_vecs_bytes(), 0);
    }

    // 3. Seal all lists to Cold Tier 2 LRC(12,2,2) and verify hot `\x82ext/` keys are deleted.
    let seal_report = engine.seal_cold_vector_lists(tid, "vec-idx", None, cold_tier.as_ref())?;
    assert_eq!(seal_report.sealed_lists, dir_hot.entries.len());
    assert!(seal_report.segment_bytes > 0);
    assert!(seal_report.deleted_hot_bytes > 0);
    assert_eq!(engine.vector_perf_metrics().hot_extent_bytes, 0);
    assert_eq!(
        engine.vector_perf_metrics().cold_lrc_segment_bytes,
        seal_report.segment_bytes
    );

    let snap_after_seal = store.snapshot()?;
    let mut remaining_hot = 0usize;
    crate::engine::store_io::scan_snapshot_prefix(
        &snap_after_seal,
        &keys::vec_list_extent_index_prefix(tid, vidx_id)?,
        None,
        true,
        |_, _| {
            remaining_hot += 1;
            Ok(true)
        },
    )?;
    crate::engine::store_io::scan_snapshot_prefix(
        &snap_after_seal,
        &keys::vec_raw_extent_index_prefix(tid, vidx_id)?,
        None,
        true,
        |_, _| {
            remaining_hot += 1;
            Ok(true)
        },
    )?;
    assert_eq!(remaining_hot, 0);
    assert!(
        crate::engine::vector_tiering::load_cold_manifest_snap(&snap_after_seal, tid, vidx_id)?
            .is_some()
    );
    drop(snap_after_seal);

    // 4. Cold Tier 2 query fetches only touched lists + candidate raw vectors (<< full segment) and
    //    achieves >= 0.90 Recall@10, with cache hits on repeat query.
    let mut total_hits = 0usize;
    let n_queries = 6usize;
    for q_idx in 0..n_queries {
        let mut query = dataset[q_idx * 19].clone();
        let noise = unit_vec(q_idx as u64 + 77_000, dim);
        for (x, n) in query.iter_mut().zip(&noise) {
            *x += *n * 0.05;
        }
        let norm = query.iter().map(|x| x * x).sum::<f32>().sqrt();
        for x in &mut query {
            *x /= norm;
        }
        let mut dists: Vec<(f32, String)> = dataset
            .iter()
            .enumerate()
            .map(|(i, v)| {
                (
                    vector::DistanceMetric::Cosine.distance(&query, v),
                    format!("{i}"),
                )
            })
            .collect();
        dists.sort_by(|a, b| a.0.total_cmp(&b.0));
        let truth: BTreeSet<String> = dists.into_iter().take(10).map(|(_, s)| s).collect();

        let res = engine.vector_query(&VectorQueryReq {
            table_id: tid,
            index_name: "vec-idx".into(),
            partition_key: None,
            vector: query,
            top_k: 10,
            nprobe: Some(2),
            oversample: Some(6),
            filter: None,
            consistent_read: false,
            include_vector: false,
            include_item: false,
        })?;
        assert_eq!(res.hits.len(), 10);
        for hit in &res.hits {
            if let Some(KeyScalar::Number(sk)) = &hit.key.sk
                && truth.contains(sk)
            {
                total_hits += 1;
            }
        }
    }
    let cold_recall = total_hits as f64 / (n_queries * 10) as f64;
    assert!(
        cold_recall >= 0.90,
        "Cold Tier 2 Recall@10 was {cold_recall:.3}, expected >= 0.90"
    );

    let before_repeat = engine.vector_perf_metrics();
    assert!(before_repeat.cold_cache_misses_total >= 1);
    assert!(before_repeat.cold_lrc_range_bytes_total > 0);
    assert!(
        before_repeat.cold_lrc_range_bytes_total < before_repeat.cold_lrc_segment_bytes * 2,
        "expected range bytes ({}) to remain far below reading full segment per query",
        before_repeat.cold_lrc_range_bytes_total
    );

    // Immediate repeat of query 0 exercises ColdPostingCache hits (not re-reading list bytes).
    let _repeat = engine.vector_query(&VectorQueryReq {
        table_id: tid,
        index_name: "vec-idx".into(),
        partition_key: None,
        vector: dataset[0].clone(),
        top_k: 10,
        nprobe: Some(1),
        oversample: Some(2),
        filter: None,
        consistent_read: false,
        include_vector: false,
        include_item: false,
    })?;
    let after_repeat = engine.vector_perf_metrics();
    assert!(after_repeat.cold_cache_hits_total > before_repeat.cold_cache_hits_total);

    // 5. Incremental upsert touching a Cold list migrates that list cleanly back to hot extents,
    //    and delete_table removes all remaining hot `\x82ext/` keys.
    engine.put_item(&PutItemReq {
        table_id: tid,
        item: make_item(
            "pk-0",
            9999,
            9999,
            "t",
            "warmed",
            None,
            Some(dataset[0].clone()),
        ),
        condition: None,
        return_values: ReturnValues::None,
    })?;
    let c_reheat = SpfreshMaintainer::new(&engine).maintain_once(tid, "vec-idx")?;
    assert_eq!(c_reheat.compacted_vectors, (total_vecs + 1) as u64);
    assert!(engine.vector_perf_metrics().hot_extent_bytes > 0);

    engine.delete_table(tid)?;
    assert_eq!(engine.vector_perf_metrics().hot_extent_bytes, 0);
    Ok(())
}
