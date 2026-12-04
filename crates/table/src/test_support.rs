use crate::engine::TableEngine;
use branch::{
    codec::encode_ref,
    keys::{branch_meta_key, branch_pin_key},
};
use contracts::{
    branch::{BranchId, BranchRef, BranchScope, BranchStatus},
    replication::{
        ErasureScheme, ReplicaGroupId, ReplicaId, SegmentId, ShardDigest, ShardPlacement,
        StripeManifest, StripeState,
    },
    table::{
        AttributeType, AttributeValue, DeleteItemReq, DistanceMetric, FusionStrategy, GetItemReq,
        HybridQueryReq, Item, KeyAttribute, KeyScalar, KeySchema, LocalSecondaryIndex,
        MultiVectorIndexSpec, PayloadFieldType, PayloadIndexSpec, Projection,
        ProvisionedThroughput, PutItemReq, QuantizationKind, ReturnValues, ScanReq,
        SparseIndexSpec, SparseMetric, SparseTokenizerMode, TableBranchContext, TableId, TableKey,
        TablePort, TableSchema, TtlSpec, VectorIndexSpec, VectorQueryReq,
    },
};
use model::Result;
use std::{collections::BTreeMap, path::Path, sync::Arc, time::Duration};
use volume::{Limits, Store, device::Group};

pub fn open_store(path: &Path) -> Arc<Store> {
    let group = if path.exists() {
        Group::open(&[path.to_path_buf()]).expect("reopen image")
    } else {
        Group::create_image(path, 32 << 20).expect("create image")
    };
    Arc::new(Store::new(group, Limits::default()).expect("open store"))
}

pub fn temp_store(name: &str, size_bytes: u64) -> Result<(tempfile::TempDir, Arc<Store>)> {
    let dir = tempfile::tempdir()?;
    let group = Group::create_image(dir.path().join(name), size_bytes)?;
    Ok((dir, Arc::new(Store::new(group, Limits::default())?)))
}

pub fn temp_engine(name: &str) -> Result<(tempfile::TempDir, Arc<Store>, TableEngine)> {
    let (dir, store) = temp_store(name, 32 << 20)?;
    let engine = TableEngine::new(Arc::clone(&store));
    Ok((dir, store, engine))
}

pub fn simple_schema(id: TableId, name: &str, pk_name: &str, with_sk: bool) -> TableSchema {
    TableSchema {
        id,
        name: name.to_owned(),
        key_schema: KeySchema {
            partition_key: KeyAttribute {
                name: pk_name.to_owned(),
                kind: AttributeType::String,
            },
            sort_key: with_sk.then(|| KeyAttribute {
                name: "sk".to_owned(),
                kind: AttributeType::Number,
            }),
        },
        lsis: Vec::new(),
        gsis: Vec::new(),
        vector_indexes: Vec::new(),
        sparse_indexes: Vec::new(),
        payload_indexes: Vec::new(),
        multi_vector_indexes: Vec::new(),
        ttl: None,
        throughput: ProvisionedThroughput::default(),
        created_at_ms: 1_700_000_000_000,
    }
}

pub fn full_schema(
    id: TableId,
    name: &str,
    quant: QuantizationKind,
    dim: u16,
    nlist: u16,
) -> TableSchema {
    let mut s = simple_schema(id, name, "pk", true);
    s.lsis = vec![
        LocalSecondaryIndex {
            name: "by-ts".into(),
            sort_key: KeyAttribute {
                name: "ts".into(),
                kind: AttributeType::Number,
            },
            projection: Projection::All,
        },
        LocalSecondaryIndex {
            name: "by-tag".into(),
            sort_key: KeyAttribute {
                name: "tag".into(),
                kind: AttributeType::String,
            },
            projection: Projection::Include(vec!["title".into()]),
        },
    ];
    s.vector_indexes = vec![VectorIndexSpec {
        name: "vec-idx".into(),
        vector_attr: "emb".into(),
        dimension: dim,
        metric: DistanceMetric::Cosine,
        quantization: quant,
        nlist,
    }];
    s.ttl = Some(TtlSpec {
        attr_name: "expires_at".into(),
        enabled: true,
    });
    s
}

pub fn hybrid_schema(id: TableId, name: &str) -> TableSchema {
    let mut s = simple_schema(id, name, "pk", true);
    s.vector_indexes = vec![VectorIndexSpec {
        name: "dense_idx".into(),
        vector_attr: "emb".into(),
        dimension: 4,
        metric: DistanceMetric::Cosine,
        quantization: QuantizationKind::RaBitQ4,
        nlist: 4,
    }];
    s.sparse_indexes = vec![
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
    ];
    s.payload_indexes = vec![
        PayloadIndexSpec {
            name: "p_cat".into(),
            attribute: "category".into(),
            field_type: PayloadFieldType::Keyword,
        },
        PayloadIndexSpec {
            name: "p_price".into(),
            attribute: "price".into(),
            field_type: PayloadFieldType::Numeric,
        },
        PayloadIndexSpec {
            name: "p_active".into(),
            attribute: "active".into(),
            field_type: PayloadFieldType::Bool,
        },
        PayloadIndexSpec {
            name: "p_tags".into(),
            attribute: "tags".into(),
            field_type: PayloadFieldType::TagSet,
        },
    ];
    s.multi_vector_indexes = vec![
        MultiVectorIndexSpec {
            name: "mv_f32".into(),
            attribute: "mv_exact".into(),
            dimensions: 4,
            metric: DistanceMetric::Dot,
            compression: QuantizationKind::Float32,
        },
        MultiVectorIndexSpec {
            name: "mv_rq4".into(),
            attribute: "mv_quant".into(),
            dimensions: 8,
            metric: DistanceMetric::Dot,
            compression: QuantizationKind::RaBitQ4,
        },
    ];
    s
}

pub fn tkey(pk: &str, sk: Option<i64>) -> TableKey {
    TableKey {
        pk: KeyScalar::String(pk.to_owned()),
        sk: sk.map(|n| KeyScalar::Number(n.to_string())),
    }
}

pub fn make_item(
    pk: &str,
    sk: i64,
    ts: i64,
    tag: &str,
    title: &str,
    expires_at: Option<u64>,
    vec: Option<Vec<f32>>,
) -> Item {
    let mut item = BTreeMap::from([
        ("pk".into(), AttributeValue::S(pk.into())),
        ("sk".into(), AttributeValue::N(sk.to_string())),
        ("ts".into(), AttributeValue::N(ts.to_string())),
        ("tag".into(), AttributeValue::S(tag.into())),
        ("title".into(), AttributeValue::S(title.into())),
    ]);
    if let Some(ttl) = expires_at {
        item.insert("expires_at".into(), AttributeValue::N(ttl.to_string()));
    }
    if let Some(v) = vec {
        item.insert("emb".into(), AttributeValue::V(v));
    }
    item
}

#[allow(clippy::too_many_arguments)]
pub fn make_hybrid_item(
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
    BTreeMap::from([
        ("pk".into(), AttributeValue::S(pk.into())),
        ("sk".into(), AttributeValue::N(sk.to_string())),
        ("emb".into(), AttributeValue::V(emb.to_vec())),
        ("body".into(), AttributeValue::S(body.into())),
        ("sv".into(), AttributeValue::SparseVector(sv)),
        ("category".into(), AttributeValue::S(category.into())),
        ("price".into(), AttributeValue::N(price.to_string())),
        ("active".into(), AttributeValue::Bool(active)),
        (
            "tags".into(),
            AttributeValue::Ss(tags.iter().map(|s| (*s).to_owned()).collect()),
        ),
        (
            "mv_exact".into(),
            AttributeValue::MultiVector(vec![emb.to_vec(), vec![0.0, 1.0, 0.0, 0.0]]),
        ),
        (
            "mv_quant".into(),
            AttributeValue::MultiVector(vec![
                vec![emb[0], emb[1], emb[2], emb[3], 0.0, 0.0, 0.0, 0.0],
                vec![0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0],
            ]),
        ),
    ])
}

pub fn unit_vec(seed: u64, dim: usize) -> Vec<f32> {
    let mut s = seed ^ 0x9e37_79b9_7f4a_7c15;
    let mut v: Vec<f32> = (0..dim)
        .map(|_| {
            s = s
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (((s >> 32) as u32) as f32 / u32::MAX as f32) * 2.0 - 1.0
        })
        .collect();
    let inv = 1.0 / v.iter().map(|x| x * x).sum::<f32>().sqrt().max(1e-6);
    v.iter_mut().for_each(|x| *x *= inv);
    v
}

pub fn mixed_unit_vec(a: &[f32], b: &[f32], wa: f32, wb: f32) -> Vec<f32> {
    let mut v: Vec<f32> = a.iter().zip(b).map(|(&x, &y)| x * wa + y * wb).collect();
    let inv = 1.0 / v.iter().map(|x| x * x).sum::<f32>().sqrt().max(1e-6);
    v.iter_mut().for_each(|x| *x *= inv);
    v
}

pub fn put(engine: &TableEngine, table_id: TableId, item: Item) -> Result<()> {
    engine.put_item(&PutItemReq {
        table_id,
        item,
        condition: None,
        return_values: ReturnValues::None,
    })?;
    Ok(())
}

pub fn get(
    engine: &TableEngine,
    table_id: TableId,
    key: TableKey,
    consistent_read: bool,
) -> Result<Option<Item>> {
    Ok(engine
        .get_item(&GetItemReq {
            table_id,
            key,
            consistent_read,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        })?
        .item)
}

pub fn del(engine: &TableEngine, table_id: TableId, key: TableKey) -> Result<()> {
    engine.delete_item(&DeleteItemReq {
        table_id,
        key,
        condition: None,
        return_values: ReturnValues::None,
    })?;
    Ok(())
}

pub fn scan_req(table_id: TableId, limit: usize) -> ScanReq {
    ScanReq {
        table_id,
        index_name: None,
        filter: None,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
        consistent_read: false,
        segment: 0,
        total_segments: 1,
        limit,
        exclusive_start_key: None,
    }
}

pub fn vec_req(
    table_id: TableId,
    index_name: &str,
    vector: Vec<f32>,
    top_k: usize,
) -> VectorQueryReq {
    VectorQueryReq {
        table_id,
        index_name: index_name.into(),
        partition_key: None,
        vector,
        top_k,
        nprobe: None,
        oversample: None,
        filter: None,
        consistent_read: false,
        include_vector: false,
        include_item: true,
    }
}

pub fn hybrid_req(table_id: TableId, top_k: usize) -> HybridQueryReq {
    HybridQueryReq {
        table_id,
        dense_index: None,
        dense_vector: None,
        sparse_index: None,
        sparse_vector: None,
        text_query: None,
        fusion: FusionStrategy::Rrf { k: 60 },
        payload_filter: None,
        top_k,
        nprobe: None,
        ef_search: None,
        consistent_read: false,
        include_item: true,
        explain: true,
    }
}

pub fn branch_ctx(branch: &str, as_of_ms: Option<u64>) -> TableBranchContext {
    TableBranchContext {
        branch_name: Some(branch.to_owned()),
        as_of_ms,
    }
}

pub fn create_branch_meta(
    store: &Store,
    name: &str,
    parent: Option<&str>,
    table_name: &str,
    base_gen: Option<u64>,
    now_ms: u64,
) -> BranchId {
    let bid = BranchId::parse(name).expect("valid branch id");
    let parent_branch = parent.map(|p| BranchId::parse(p).expect("valid parent id"));
    store
        .transaction_wait(Duration::from_secs(5), |tx| {
            let base_generation = base_gen.unwrap_or_else(|| tx.generation());
            let meta = BranchRef {
                branch_id: bid.clone(),
                parent_branch: parent_branch.clone(),
                scope: BranchScope::Table(table_name.to_owned()),
                base_generation,
                base_timestamp_ms: now_ms,
                created_at_ms: now_ms,
                overlay_key_count: 0,
                status: BranchStatus::Active,
            };
            tx.put(&branch_meta_key(&bid), &encode_ref(&meta)?)?;
            tx.put(
                &branch_pin_key(base_generation, &bid),
                &base_generation.to_be_bytes(),
            )?;
            Ok(())
        })
        .expect("create branch meta");
    bid
}

pub fn dummy_stripe_manifest(
    segment: SegmentId,
    segment_bytes: u64,
    shard_bytes: u64,
    seg_data: &[u8],
) -> StripeManifest {
    let shards = (0..3u8)
        .map(|i| ShardPlacement {
            shard_index: i,
            replica: ReplicaId([i + 1; 16]),
            node: format!("node-{i:02}"),
            digest: ShardDigest::from_bytes(&[i + 1]),
        })
        .collect();
    StripeManifest {
        version: StripeManifest::VERSION,
        segment,
        group: ReplicaGroupId([7u8; 16]),
        manifest_epoch: 1,
        scheme: ErasureScheme::RS_2_1,
        segment_bytes,
        shard_bytes,
        segment_digest: ShardDigest::from_bytes(seg_data),
        shards,
        state: StripeState::Sealed,
        hot_local_released: true,
    }
}
