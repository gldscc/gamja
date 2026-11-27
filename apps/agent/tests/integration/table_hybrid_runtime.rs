//! Integration tests for Phase 16 Wave 2 `:7000` `TableClient` Hybrid RRF,
//! Cost-Based Payload Pre/Post-Filter, Multi-Vector `MaxSim`, and Cold Tier 2 `LRC(12,2,2)`
//! range-read verification for Sparse posting buckets.

use super::table_vector_runtime::{CountingShardStore, free_agent_config};
use contracts::{
    replication::{ErasureScheme, ReplicaGroupId, ReplicaId, ShardKey, ShardStore},
    table::{
        AttributeType, AttributeValue, BatchWriteOp, BatchWriteReq, BatchWriteTableOps,
        DistanceMetric, ExecutionPath, FusionStrategy, HybridQueryReq, Item, KeyAttribute,
        KeyScalar, KeySchema, MultiVectorIndexSpec, MultiVectorQueryReq, PayloadFieldType,
        PayloadIndexSpec, PayloadPredicate, PayloadValue, ProvisionedThroughput, PutItemReq,
        QuantizationKind, ReturnValues, SparseIndexSpec, SparseMetric, SparseTokenizerMode,
        TableId, TablePort, TableSchema, VectorIndexSpec, VectorSearchPort,
    },
};
use gamja_agent::{AgentNode, table_runtime::PoolColdVectorTier};
use model::Result;
use placement::replication::{MediaClass, ReplicaTarget, TierRole};
use pool::replication::LocalShardStore;
use std::{
    collections::BTreeMap,
    fs::OpenOptions,
    io::{Read, Seek, SeekFrom, Write},
    sync::Arc,
};
use table::engine::{
    TableEngine, hybrid_codec::ColdSparseManifest, vector_tiering::ColdVectorTierPort,
};
use transport::{ClientConfig, TableClient};
use volume::Limits;

fn gid(byte: u8) -> ReplicaGroupId {
    let mut b = [0u8; 16];
    b[15] = byte;
    ReplicaGroupId(b)
}

fn rid(byte: u8) -> ReplicaId {
    let mut b = [0u8; 16];
    b[15] = byte;
    ReplicaId(b)
}

fn hybrid_agent_schema(id: TableId, name: &str) -> TableSchema {
    TableSchema {
        id,
        name: name.into(),
        key_schema: KeySchema {
            partition_key: KeyAttribute {
                name: "pk".into(),
                kind: AttributeType::String,
            },
            sort_key: Some(KeyAttribute {
                name: "sk".into(),
                kind: AttributeType::Number,
            }),
        },
        lsis: Vec::new(),
        gsis: Vec::new(),
        vector_indexes: vec![VectorIndexSpec {
            name: "dense_idx".into(),
            vector_attr: "emb".into(),
            dimension: 4,
            metric: DistanceMetric::Cosine,
            quantization: QuantizationKind::RaBitQ4,
            nlist: 4,
        }],
        sparse_indexes: vec![
            SparseIndexSpec {
                name: "bm25_idx".into(),
                attribute: "body".into(),
                metric: SparseMetric::Bm25 {
                    k1_millis: 1200,
                    b_millis: 750,
                },
                tokenizer: SparseTokenizerMode::UnicodeWordCjk2Gram,
            },
            SparseIndexSpec {
                name: "splade_idx".into(),
                attribute: "sv".into(),
                metric: SparseMetric::DotProduct,
                tokenizer: SparseTokenizerMode::PreTokenizedSparse,
            },
        ],
        payload_indexes: vec![
            PayloadIndexSpec {
                name: "p_cat".into(),
                attribute: "category".into(),
                field_type: PayloadFieldType::Keyword,
            },
            PayloadIndexSpec {
                name: "p_tags".into(),
                attribute: "tags".into(),
                field_type: PayloadFieldType::TagSet,
            },
        ],
        multi_vector_indexes: vec![MultiVectorIndexSpec {
            name: "mv_idx".into(),
            attribute: "mv".into(),
            dimensions: 4,
            metric: DistanceMetric::Dot,
            compression: QuantizationKind::RaBitQ4,
        }],
        ttl: None,
        throughput: ProvisionedThroughput::default(),
        created_at_ms: 1_700_000_000_000,
    }
}

fn make_doc(
    pk: &str,
    sk: i64,
    emb: [f32; 4],
    body: &str,
    sv: Vec<(u32, f32)>,
    category: &str,
    tags: &[&str],
) -> Item {
    let mut item = BTreeMap::new();
    item.insert("pk".into(), AttributeValue::S(pk.into()));
    item.insert("sk".into(), AttributeValue::N(sk.to_string()));
    item.insert("emb".into(), AttributeValue::V(emb.to_vec()));
    item.insert("body".into(), AttributeValue::S(body.into()));
    item.insert("sv".into(), AttributeValue::SparseVector(sv));
    item.insert("category".into(), AttributeValue::S(category.into()));
    item.insert(
        "tags".into(),
        AttributeValue::Ss(tags.iter().map(|t| (*t).to_owned()).collect()),
    );
    item.insert(
        "mv".into(),
        AttributeValue::MultiVector(vec![emb.to_vec(), vec![0.0, 0.0, 1.0, 0.0]]),
    );
    item
}

#[test]
fn agent_rpc_hybrid_rrf_prefilter_vs_postfilter_and_multivec_maxsim() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let image = dir.path().join("agent-hybrid.img");
    drop(pool::Pool::create_image(
        &image,
        64 << 20,
        Limits::default(),
    )?);

    let tid = TableId(960);
    let schema = hybrid_agent_schema(tid, "agent-hybrid-tbl");
    let node = AgentNode::start(free_agent_config(&image, false))?;
    let rt = node.table_runtime().expect("table runtime");
    rt.create_table(&schema)?;

    let client = TableClient::with_config(ClientConfig::new(
        node.rpc_addr(),
        "gamja-agent-table-vector-runtime-32b",
    ))?;

    // Seed 350 docs: 2 rare "vip" (<1% = 0.57%), 348 "common" (99.4%).
    client.put_item(&PutItemReq {
        table_id: tid,
        item: make_doc(
            "d",
            1,
            [1.0, 0.0, 0.0, 0.0],
            "東京タワー rust nvme engine",
            vec![(7, 3.5), (19, 1.2)],
            "vip",
            &["rust", "tokyo"],
        ),
        condition: None,
        return_values: ReturnValues::None,
    })?;
    client.put_item(&PutItemReq {
        table_id: tid,
        item: make_doc(
            "d",
            2,
            [0.8, 0.6, 0.0, 0.0],
            "서울역 storage kernel",
            vec![(7, 1.0)],
            "vip",
            &["seoul"],
        ),
        condition: None,
        return_values: ReturnValues::None,
    })?;

    for batch_start in (3..351usize).step_by(20) {
        let end = (batch_start + 20).min(351);
        let ops = (batch_start..end)
            .map(|i| {
                let t = (i as f32) * 0.02;
                BatchWriteOp::Put(make_doc(
                    "d",
                    i as i64,
                    [t.cos(), t.sin(), 0.1, 0.0],
                    "common distributed log storage",
                    vec![(99, 0.5)],
                    "common",
                    &["bulk"],
                ))
            })
            .collect();
        client.batch_write(&BatchWriteReq {
            tables: vec![BatchWriteTableOps { table_id: tid, ops }],
        })?;
    }

    // Compact dense SPFresh lists through `:7000` RPC.
    client.compact_vectors(&contracts::table::CompactVectorsReq {
        table_id: tid,
        partition_id: None,
        index_name: "dense_idx".into(),
    })?;

    // 1. Hybrid RRF with CJK text ("東京タワー") + dense vector over `:7000` RPC.
    let cjk = client.hybrid_query(&HybridQueryReq {
        table_id: tid,
        dense_index: Some("dense_idx".into()),
        dense_vector: Some(vec![1.0, 0.0, 0.0, 0.0]),
        sparse_index: Some("bm25_idx".into()),
        sparse_vector: None,
        text_query: Some("東京タワー rust".into()),
        fusion: FusionStrategy::Rrf { k: 60 },
        payload_filter: None,
        top_k: 3,
        nprobe: Some(4),
        ef_search: None,
        consistent_read: true,
        include_item: true,
        explain: true,
    })?;
    assert_eq!(cjk.items[0].key.sk, Some(KeyScalar::Number("1".into())));
    assert_eq!(
        cjk.plan.expect("plan").execution_path,
        ExecutionPath::HybridRrf
    );

    // 2. Explicit SV sparse_vector + <1% PreFilterExact vs >99% PostFilterIvfBitmap over `:7000` RPC.
    let pre = client.hybrid_query(&HybridQueryReq {
        table_id: tid,
        dense_index: Some("dense_idx".into()),
        dense_vector: Some(vec![1.0, 0.0, 0.0, 0.0]),
        sparse_index: Some("splade_idx".into()),
        sparse_vector: Some(vec![(7, 2.0)]),
        text_query: None,
        fusion: FusionStrategy::Rrf { k: 60 },
        payload_filter: Some(PayloadPredicate::Eq {
            attribute: "category".into(),
            value: PayloadValue::Keyword("vip".into()),
        }),
        top_k: 5,
        nprobe: Some(4),
        ef_search: None,
        consistent_read: false,
        include_item: true,
        explain: true,
    })?;
    let pre_plan = pre.plan.expect("pre plan");
    assert_eq!(
        pre_plan.execution_path,
        ExecutionPath::PayloadPreFilterExact
    );
    assert_eq!(pre_plan.estimated_candidates, 2);
    assert_eq!(pre.items.len(), 2);
    assert_eq!(pre.items[0].key.sk, Some(KeyScalar::Number("1".into())));

    let post = client.hybrid_query(&HybridQueryReq {
        table_id: tid,
        dense_index: Some("dense_idx".into()),
        dense_vector: Some(vec![1.0, 0.0, 0.0, 0.0]),
        sparse_index: Some("bm25_idx".into()),
        sparse_vector: None,
        text_query: Some("distributed storage".into()),
        fusion: FusionStrategy::Rrf { k: 60 },
        payload_filter: Some(PayloadPredicate::Eq {
            attribute: "category".into(),
            value: PayloadValue::Keyword("common".into()),
        }),
        top_k: 5,
        nprobe: Some(4),
        ef_search: None,
        consistent_read: false,
        include_item: true,
        explain: true,
    })?;
    let post_plan = post.plan.expect("post plan");
    assert_eq!(post_plan.execution_path, ExecutionPath::PostFilterIvfBitmap);
    assert_eq!(post_plan.estimated_candidates, 348);
    assert_eq!(post.items.len(), 5);

    // 3. Multi-Vector MaxSim over `:7000` RPC.
    let mvq = client.multi_vector_query(&MultiVectorQueryReq {
        table_id: tid,
        index_name: "mv_idx".into(),
        query_vectors: vec![vec![1.0, 0.0, 0.0, 0.0], vec![0.0, 0.0, 1.0, 0.0]],
        payload_filter: Some(PayloadPredicate::TagContainsAny {
            attribute: "tags".into(),
            tags: vec!["tokyo".into()],
        }),
        top_k: 5,
        consistent_read: false,
        include_item: true,
        explain: true,
    })?;
    assert_eq!(mvq.items.len(), 1);
    assert_eq!(mvq.items[0].key.sk, Some(KeyScalar::Number("1".into())));
    assert_eq!(
        mvq.plan.expect("mv plan").execution_path,
        ExecutionPath::MultiVectorMaxSim
    );

    node.shutdown()?;
    Ok(())
}

#[test]
fn cold_tier_lrc_12_2_2_range_reads_and_local_repair_for_sparse_postings() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("cold-sparse.img");
    let pool = pool::Pool::create_image(&img, 64 << 20, Limits::default())?;
    let store = pool.raw_store();

    let mut targets = Vec::with_capacity(16);
    let mut local_stores = Vec::with_capacity(16);
    let mut counting_stores = Vec::with_capacity(16);
    let mut shard_stores: BTreeMap<ReplicaId, Arc<dyn ShardStore>> = BTreeMap::new();
    for idx in 1..=16u8 {
        let rep = rid(idx);
        let local = Arc::new(LocalShardStore::open(
            rep,
            dir.path().join(format!("shards-{idx:02}")),
            store.clone(),
        )?);
        let counting = CountingShardStore::new(local.clone());
        targets.push(ReplicaTarget {
            replica: rep,
            pool: format!("{idx:032x}"),
            node: format!("node-{idx:02}"),
            zone: None,
            rack: Some(format!("rack-{}", (idx - 1) % 4)),
            backing_devices: vec![format!("nvme-{idx:02}")],
            capacity_bytes: 64 << 30,
            unavailable_bytes: 0,
            weight: 1,
            media_class: MediaClass::default(),
            tier_role: TierRole::default(),
            labels: BTreeMap::new(),
            primary_affinity: 100,
            draining: false,
            unhealthy: false,
        });
        local_stores.push(local);
        counting_stores.push(counting.clone());
        shard_stores.insert(rep, counting);
    }

    let cold_tier = Arc::new(PoolColdVectorTier::new(
        store.clone(),
        dir.path().join("sealer-scratch"),
        gid(77),
        None,
        targets,
        shard_stores,
        None,
    )?);
    assert_eq!(cold_tier.scheme(), ErasureScheme::LRC_12_2_2);

    let engine = TableEngine::new(store.clone()).with_cold_tier(cold_tier.clone());
    let tid = TableId(961);
    let schema = hybrid_agent_schema(tid, "cold-sparse-lrc");
    engine.create_table(&schema)?;

    for i in 0..80usize {
        let body = if i == 17 {
            "quantum nvme 서울역 specialtoken"
        } else {
            "regular bulk text entry"
        };
        engine.put_item(&PutItemReq {
            table_id: tid,
            item: make_doc(
                "p",
                i as i64,
                [1.0, 0.0, 0.0, 0.0],
                body,
                vec![((i % 32) as u32 + 1, 1.5)],
                "bulk",
                &["cold"],
            ),
            condition: None,
            return_values: ReturnValues::None,
        })?;
    }

    let seal = engine.seal_cold_sparse_lists(tid, "bm25_idx", None, cold_tier.as_ref())?;
    assert!(seal.sealed_lists > 0);
    assert!(seal.deleted_hot_bytes > 0);

    // Hot `\x82ext/svec/` extents for `bm25_idx` must be deleted!
    let sidx_id = table::keys::deterministic_index_id("bm25_idx");
    let snap = store.snapshot()?;
    let mut hot_left = 0usize;
    table::engine::store_io::scan_snapshot_prefix(
        &snap,
        &table::keys::sparse_extent_index_prefix(tid, sidx_id)?,
        None,
        true,
        |_, _| {
            hot_left += 1;
            Ok(true)
        },
    )?;
    assert_eq!(hot_left, 0);

    let raw_manifest = snap
        .get(&ColdSparseManifest::meta_key(tid, sidx_id)?)?
        .expect("cold sparse manifest");
    let cold_manifest = ColdSparseManifest::decode(&raw_manifest)?;
    drop(snap);

    // Cold Tier 2 range-read query for `specialtoken` fetches ONLY the target bucket via LRC!
    for c in &counting_stores {
        c.reset();
    }
    let q1 = engine.hybrid_query(&HybridQueryReq {
        table_id: tid,
        dense_index: None,
        dense_vector: None,
        sparse_index: Some("bm25_idx".into()),
        sparse_vector: None,
        text_query: Some("specialtoken".into()),
        fusion: FusionStrategy::Rrf { k: 60 },
        payload_filter: None,
        top_k: 5,
        nprobe: None,
        ef_search: None,
        consistent_read: false,
        include_item: true,
        explain: true,
    })?;
    assert_eq!(q1.items.len(), 1);
    assert_eq!(q1.items[0].key.sk, Some(KeyScalar::Number("17".into())));
    assert_eq!(
        q1.plan.expect("plan").execution_path,
        ExecutionPath::SparseWand
    );
    let after_q1 = engine.vector_perf_metrics();
    assert!(after_q1.cold_lrc_range_bytes_total > 0);
    assert_eq!(after_q1.cold_cache_misses_total, 1);

    // Repeat query hits S3-FIFO ColdSparseCache without another range read!
    let q2 = engine.hybrid_query(&HybridQueryReq {
        table_id: tid,
        dense_index: None,
        dense_vector: None,
        sparse_index: Some("bm25_idx".into()),
        sparse_vector: None,
        text_query: Some("specialtoken".into()),
        fusion: FusionStrategy::Rrf { k: 60 },
        payload_filter: None,
        top_k: 5,
        nprobe: None,
        ef_search: None,
        consistent_read: false,
        include_item: false,
        explain: false,
    })?;
    assert_eq!(q2.items.len(), 1);
    let after_q2 = engine.vector_perf_metrics();
    assert_eq!(
        after_q2.cold_lrc_range_bytes_total,
        after_q1.cold_lrc_range_bytes_total
    );
    assert!(after_q2.cold_cache_hits_total >= 1);

    // Corrupt shard 0 in the cold segment and verify fresh TableEngine repairs via local XOR!
    let shard0_rep = cold_manifest.stripe_manifest.shards[0].replica;
    let shard0_idx = (shard0_rep.0[15] - 1) as usize;
    let shard0_path = local_stores[shard0_idx].shard_path(ShardKey {
        segment: cold_manifest.segment_id,
        shard_index: 0,
    });
    let mut f = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&shard0_path)?;
    f.seek(SeekFrom::Start(4096))?;
    let mut byte = [0u8; 1];
    f.read_exact(&mut byte)?;
    byte[0] ^= 0xFF;
    f.seek(SeekFrom::Start(4096))?;
    f.write_all(&byte)?;
    f.sync_all()?;
    drop(f);

    let first_bucket = cold_manifest.buckets.values().next().expect("bucket");
    for c in &counting_stores {
        c.reset();
    }
    let mut recovered = Vec::new();
    let report = cold_tier.reader().read_range_direct(
        &cold_manifest.stripe_manifest,
        first_bucket.offset,
        u64::from(first_bucket.byte_len),
        Some(first_bucket.digest),
        &mut recovered,
    )?;
    assert!(report.degraded);
    assert!(report.local_lrc_repair);
    assert_eq!(report.shards_read, vec![1, 2, 3, 4, 5, 12]);

    let fresh_engine = TableEngine::new(store).with_cold_tier(cold_tier);
    let q3 = fresh_engine.hybrid_query(&HybridQueryReq {
        table_id: tid,
        dense_index: None,
        dense_vector: None,
        sparse_index: Some("bm25_idx".into()),
        sparse_vector: None,
        text_query: Some("quantum 서울역".into()),
        fusion: FusionStrategy::Rrf { k: 60 },
        payload_filter: None,
        top_k: 5,
        nprobe: None,
        ef_search: None,
        consistent_read: false,
        include_item: false,
        explain: false,
    })?;
    assert_eq!(q3.items[0].key.sk, Some(KeyScalar::Number("17".into())));

    Ok(())
}
