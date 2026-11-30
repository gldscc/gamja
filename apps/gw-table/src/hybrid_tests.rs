//! Tests for `"SV"` / `"MV"` JSON 1.0 codec, Sparse/Payload/MultiVector DDL,
//! multi-partition scatter-gather global RRF / MaxSim merge, QueryPlanInfo aggregation,
//! and HybridSearch / MultiVectorSearch HTTP targets + RBAC.

use crate::{
    admission::TableAdmissionController,
    auth_sigv4::{SigV4Credentials, SigV4Verifier, sign_v4},
    config::StaticTableCredential,
    coordinator_2pc::PartitionExecutor,
    dynamo_json::{
        decode_attr_value, decode_create_table, decode_item, encode_item, encode_table_description,
    },
    error::DynamoError,
    gateway::{GatewayApp, serve_http},
    mapper::TableControlPlane,
    vector_http::{
        VectorGatewayBackend,
        vector_hybrid::{merge_hybrid_responses, merge_multivec_responses},
    },
};
use contracts::{
    replication::ReplicaGroupId,
    table::{
        AbortTransactReq, AttributeType, AttributeValue, BatchGetReq, BatchGetResp, BatchWriteReq,
        BatchWriteResp, CommitTransactReq, CompactVectorsReq, CompactVectorsResp, DeleteItemReq,
        DeleteItemResp, DistanceMetric, ExecutionPath, FusionStrategy, GetItemReq, GetItemResp,
        HybridQueryReq, HybridQueryResp, HybridScoredItem, KeyAttribute, KeyScalar, KeySchema,
        MultiVectorQueryReq, MultiVectorQueryResp, PartitionDirectorySnapshot, PartitionId,
        PartitionRange, PayloadFieldType, PrepareTransactReq, PrepareTransactResp,
        ProvisionedThroughput, PutItemReq, PutItemResp, QuantizationKind, QueryPlanInfo, QueryReq,
        QueryResp, ScanReq, ScanResp, ScoredTableItem, SparseMetric, SparseTokenizerMode, TableId,
        TableKey, TableMetricsSnapshot, TablePort, TableSchema, TransactWriteReq,
        TransactWriteResp, UpdateItemReq, UpdateItemResp, VectorQueryReq, VectorQueryResp,
        VectorSearchPort,
    },
};
use model::Result;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::watch,
};
use transport::{
    CreateTableReply, CreateTableRequest, DeleteTableReply, DescribeTableReply, ListTablesReply,
    ListTablesRequest,
};

const TEST_AK: &str = "AKIAIOSFODNN7EXAMPLE";
const TEST_SK: &str = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";

fn hybrid_schema(name: &str, id: u64) -> TableSchema {
    TableSchema {
        id: TableId(id),
        name: name.to_owned(),
        key_schema: KeySchema {
            partition_key: KeyAttribute {
                name: "pk".into(),
                kind: AttributeType::String,
            },
            sort_key: None,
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

struct MockHybridPort {
    vec_resp: Mutex<VectorQueryResp>,
    hybrid_resp: Mutex<HybridQueryResp>,
    mv_resp: Mutex<MultiVectorQueryResp>,
    items: Mutex<BTreeMap<String, contracts::table::Item>>,
    vec_no_item_calls: AtomicUsize,
    hybrid_calls: AtomicUsize,
    hybrid_no_item_calls: AtomicUsize,
    mv_calls: AtomicUsize,
    mv_no_item_calls: AtomicUsize,
    batch_get_keys: AtomicUsize,
}

impl MockHybridPort {
    fn new(hybrid_resp: HybridQueryResp, mv_resp: MultiVectorQueryResp) -> Self {
        let mut items = BTreeMap::new();
        for hit in &hybrid_resp.items {
            if let Some(it) = &hit.item
                && let KeyScalar::String(pk) = &hit.key.pk
            {
                items.insert(pk.clone(), it.clone());
            }
        }
        Self {
            vec_resp: Mutex::new(VectorQueryResp {
                hits: Vec::new(),
                probed_lists: 0,
            }),
            hybrid_resp: Mutex::new(hybrid_resp),
            mv_resp: Mutex::new(mv_resp),
            items: Mutex::new(items),
            vec_no_item_calls: AtomicUsize::new(0),
            hybrid_calls: AtomicUsize::new(0),
            hybrid_no_item_calls: AtomicUsize::new(0),
            mv_calls: AtomicUsize::new(0),
            mv_no_item_calls: AtomicUsize::new(0),
            batch_get_keys: AtomicUsize::new(0),
        }
    }
}

impl TablePort for MockHybridPort {
    fn put_item(&self, _: &PutItemReq) -> Result<PutItemResp> {
        unreachable!()
    }
    fn get_item(&self, _: &GetItemReq) -> Result<GetItemResp> {
        unreachable!()
    }
    fn update_item(&self, _: &UpdateItemReq) -> Result<UpdateItemResp> {
        unreachable!()
    }
    fn delete_item(&self, _: &DeleteItemReq) -> Result<DeleteItemResp> {
        unreachable!()
    }
    fn query(&self, _: &QueryReq) -> Result<QueryResp> {
        unreachable!()
    }
    fn scan(&self, _: &ScanReq) -> Result<ScanResp> {
        unreachable!()
    }
    fn batch_get(&self, req: &BatchGetReq) -> Result<BatchGetResp> {
        let items_map = self.items.lock().unwrap();
        let mut tables = Vec::with_capacity(req.tables.len());
        for entry in &req.tables {
            self.batch_get_keys
                .fetch_add(entry.keys.len(), Ordering::Relaxed);
            let mut items = Vec::new();
            for key in &entry.keys {
                if let KeyScalar::String(pk) = &key.pk
                    && let Some(item) = items_map.get(pk)
                {
                    items.push(item.clone());
                }
            }
            tables.push(contracts::table::BatchGetTableItems {
                table_id: entry.table_id,
                items,
                unprocessed_keys: Vec::new(),
            });
        }
        Ok(BatchGetResp { tables })
    }
    fn batch_write(&self, _: &BatchWriteReq) -> Result<BatchWriteResp> {
        unreachable!()
    }
    fn transact_write(&self, _: &TransactWriteReq) -> Result<TransactWriteResp> {
        unreachable!()
    }
    fn prepare_transact_item(&self, _: &PrepareTransactReq) -> Result<PrepareTransactResp> {
        unreachable!()
    }
    fn commit_transact(&self, _: &CommitTransactReq) -> Result<()> {
        unreachable!()
    }
    fn abort_transact(&self, _: &AbortTransactReq) -> Result<()> {
        unreachable!()
    }
    fn table_metrics(&self, tid: TableId) -> Result<TableMetricsSnapshot> {
        Ok(TableMetricsSnapshot {
            table_id: tid,
            ..Default::default()
        })
    }
}

impl VectorSearchPort for MockHybridPort {
    fn vector_query(&self, req: &VectorQueryReq) -> Result<VectorQueryResp> {
        if !req.include_item {
            self.vec_no_item_calls.fetch_add(1, Ordering::Relaxed);
        }
        let mut resp = self.vec_resp.lock().unwrap().clone();
        if !req.include_item {
            for hit in &mut resp.hits {
                hit.item = None;
            }
        }
        Ok(resp)
    }
    fn compact_vectors(&self, _: &CompactVectorsReq) -> Result<CompactVectorsResp> {
        Ok(CompactVectorsResp {
            compacted_vectors: 0,
            segment_bytes: 0,
        })
    }
    fn hybrid_query(&self, req: &HybridQueryReq) -> Result<HybridQueryResp> {
        req.validate()?;
        self.hybrid_calls.fetch_add(1, Ordering::Relaxed);
        if !req.include_item {
            self.hybrid_no_item_calls.fetch_add(1, Ordering::Relaxed);
        }
        let mut resp = self.hybrid_resp.lock().unwrap().clone();
        if !req.include_item {
            for hit in &mut resp.items {
                hit.item = None;
            }
        }
        Ok(resp)
    }
    fn multi_vector_query(&self, req: &MultiVectorQueryReq) -> Result<MultiVectorQueryResp> {
        req.validate()?;
        self.mv_calls.fetch_add(1, Ordering::Relaxed);
        if !req.include_item {
            self.mv_no_item_calls.fetch_add(1, Ordering::Relaxed);
        }
        let mut resp = self.mv_resp.lock().unwrap().clone();
        if !req.include_item {
            for hit in &mut resp.items {
                hit.item = None;
            }
        }
        Ok(resp)
    }
}

struct MockHybridCluster {
    schemas: Mutex<BTreeMap<String, TableSchema>>,
    dirs: Mutex<BTreeMap<TableId, PartitionDirectorySnapshot>>,
    ports: BTreeMap<PartitionId, Arc<MockHybridPort>>,
}

impl MockHybridCluster {
    fn two_partition(
        schema: TableSchema,
        p1: Arc<MockHybridPort>,
        p2: Arc<MockHybridPort>,
    ) -> Arc<Self> {
        let split_key = KeyScalar::String("m".into()).encode_order_key().unwrap();
        let dir = PartitionDirectorySnapshot {
            table_id: schema.id,
            epoch: 1,
            partitions: vec![
                PartitionRange {
                    id: PartitionId(1),
                    table_id: schema.id,
                    start_key: Vec::new(),
                    end_key: Some(split_key.clone()),
                    group_id: ReplicaGroupId([1; 16]),
                    epoch: 1,
                },
                PartitionRange {
                    id: PartitionId(2),
                    table_id: schema.id,
                    start_key: split_key,
                    end_key: None,
                    group_id: ReplicaGroupId([2; 16]),
                    epoch: 1,
                },
            ],
        };
        let mut schemas = BTreeMap::new();
        schemas.insert(schema.name.clone(), schema.clone());
        let mut dirs = BTreeMap::new();
        dirs.insert(schema.id, dir);
        let mut ports = BTreeMap::new();
        ports.insert(PartitionId(1), p1);
        ports.insert(PartitionId(2), p2);
        Arc::new(Self {
            schemas: Mutex::new(schemas),
            dirs: Mutex::new(dirs),
            ports,
        })
    }
}

impl TableControlPlane for MockHybridCluster {
    fn create_table(
        &self,
        req: &CreateTableRequest,
    ) -> std::result::Result<CreateTableReply, DynamoError> {
        let mut s = self.schemas.lock().unwrap();
        s.insert(req.schema.name.clone(), req.schema.clone());
        let dir = PartitionDirectorySnapshot {
            table_id: req.schema.id,
            epoch: 1,
            partitions: vec![PartitionRange {
                id: PartitionId(1),
                table_id: req.schema.id,
                start_key: Vec::new(),
                end_key: None,
                group_id: ReplicaGroupId([1; 16]),
                epoch: 1,
            }],
        };
        self.dirs.lock().unwrap().insert(req.schema.id, dir.clone());
        Ok(CreateTableReply {
            schema: req.schema.clone(),
            directory: dir,
        })
    }
    fn describe_table(
        &self,
        table_name: &str,
    ) -> std::result::Result<DescribeTableReply, DynamoError> {
        let schema = self
            .schemas
            .lock()
            .unwrap()
            .get(table_name)
            .cloned()
            .ok_or_else(|| DynamoError::not_found("missing"))?;
        let dir = self.dirs.lock().unwrap().get(&schema.id).cloned().unwrap();
        Ok(DescribeTableReply {
            schema,
            directory: dir,
        })
    }
    fn list_tables(
        &self,
        _: &ListTablesRequest,
    ) -> std::result::Result<ListTablesReply, DynamoError> {
        Ok(ListTablesReply {
            tables: self.schemas.lock().unwrap().values().cloned().collect(),
            last_evaluated_table_name: None,
        })
    }
    fn delete_table(&self, _: &str) -> std::result::Result<DeleteTableReply, DynamoError> {
        unreachable!()
    }
}

impl PartitionExecutor for MockHybridCluster {
    fn resolve_schema(&self, name: &str) -> std::result::Result<Arc<TableSchema>, DynamoError> {
        self.schemas
            .lock()
            .unwrap()
            .get(name)
            .cloned()
            .map(Arc::new)
            .ok_or_else(|| DynamoError::not_found("table not found"))
    }
    fn resolve_schema_by_id(
        &self,
        id: TableId,
    ) -> std::result::Result<Arc<TableSchema>, DynamoError> {
        self.schemas
            .lock()
            .unwrap()
            .values()
            .find(|s| s.id == id)
            .cloned()
            .map(Arc::new)
            .ok_or_else(|| DynamoError::not_found("table not found"))
    }
    fn directory(
        &self,
        id: TableId,
    ) -> std::result::Result<Arc<PartitionDirectorySnapshot>, DynamoError> {
        self.dirs
            .lock()
            .unwrap()
            .get(&id)
            .cloned()
            .map(Arc::new)
            .ok_or_else(|| DynamoError::not_found("dir not found"))
    }
    fn refresh_directory(
        &self,
        id: TableId,
    ) -> std::result::Result<Arc<PartitionDirectorySnapshot>, DynamoError> {
        self.directory(id)
    }
    fn route_key(
        &self,
        id: TableId,
        pk_bytes: &[u8],
    ) -> std::result::Result<PartitionRange, DynamoError> {
        self.directory(id)?
            .locate(pk_bytes)
            .cloned()
            .map_err(|_| DynamoError::not_found("route not found"))
    }
    fn port_for_partition(
        &self,
        _: TableId,
        pid: PartitionId,
    ) -> std::result::Result<Arc<dyn TablePort>, DynamoError> {
        Ok(self.ports.get(&pid).unwrap().clone())
    }
    fn primary_port(&self) -> std::result::Result<Arc<dyn TablePort>, DynamoError> {
        Ok(self.ports.get(&PartitionId(1)).unwrap().clone())
    }
}

impl VectorGatewayBackend for MockHybridCluster {
    fn vector_port_for_partition(
        &self,
        _: TableId,
        pid: PartitionId,
    ) -> std::result::Result<Arc<dyn VectorSearchPort>, DynamoError> {
        Ok(self.ports.get(&pid).unwrap().clone())
    }
    fn primary_vector_port(&self) -> std::result::Result<Arc<dyn VectorSearchPort>, DynamoError> {
        Ok(self.ports.get(&PartitionId(1)).unwrap().clone())
    }
    fn compact_vectors_cluster(
        &self,
        _: &CompactVectorsReq,
    ) -> std::result::Result<CompactVectorsResp, DynamoError> {
        unreachable!()
    }
}

fn make_hybrid_hit(
    pk: &str,
    score: f32,
    dense_rank: Option<u32>,
    sparse_rank: Option<u32>,
) -> HybridScoredItem {
    let mut item = BTreeMap::new();
    item.insert("pk".into(), AttributeValue::S(pk.into()));
    HybridScoredItem {
        key: TableKey {
            pk: KeyScalar::String(pk.into()),
            sk: None,
        },
        item: Some(item),
        score,
        dense_rank,
        sparse_rank,
    }
}

fn make_mv_hit(pk: &str, score: f32) -> ScoredTableItem {
    ScoredTableItem {
        key: TableKey {
            pk: KeyScalar::String(pk.into()),
            sk: None,
        },
        item: None,
        score,
    }
}

#[test]
fn sv_and_mv_dynamo_json_roundtrips() {
    let raw = json!({
        "pk": {"S": "doc-1"},
        "sparse_pairs": {"SV": [[10, 0.5], [42, 1.25]]},
        "sparse_obj": {"SV": {"42": 1.25, "10": 0.5}},
        "colbert": {"MV": [[1.0, 0.0], [0.0, 1.0]]}
    });
    let item = decode_item(&raw).unwrap();
    assert_eq!(
        item.get("sparse_pairs"),
        Some(&AttributeValue::SparseVector(vec![(10, 0.5), (42, 1.25)]))
    );
    assert_eq!(item.get("sparse_obj"), item.get("sparse_pairs"));
    assert_eq!(
        item.get("colbert"),
        Some(&AttributeValue::MultiVector(vec![
            vec![1.0, 0.0],
            vec![0.0, 1.0]
        ]))
    );

    let encoded = Value::Object(encode_item(&item));
    assert_eq!(
        encoded["sparse_pairs"]["SV"],
        json!([[10, 0.5], [42, 1.25]])
    );
    assert_eq!(encoded["colbert"]["MV"], json!([[1.0, 0.0], [0.0, 1.0]]));
    assert_eq!(decode_item(&encoded).unwrap(), item);

    // Invalid SV (unsorted / negative weight) and MV (mismatched token dims) rejected
    assert!(decode_attr_value(&json!({"SV": [[42, 1.0], [10, 0.5]]})).is_err());
    assert!(decode_attr_value(&json!({"SV": [[10, -1.0]]})).is_err());
    assert!(decode_attr_value(&json!({"MV": [[1.0, 0.0], [1.0]]})).is_err());
}

#[test]
fn ddl_create_and_describe_sparse_payload_multivec_indexes() {
    let create_req = json!({
        "TableName": "rag_docs",
        "AttributeDefinitions": [
            {"AttributeName": "pk", "AttributeType": "S"}
        ],
        "KeySchema": [
            {"AttributeName": "pk", "KeyType": "HASH"}
        ],
        "VectorIndexes": [{
            "IndexName": "dense_idx",
            "VectorAttribute": "emb",
            "Dimension": 4,
            "DistanceMetric": "COSINE",
            "Quantization": "RABITQ4",
            "Nlist": 8
        }],
        "SparseIndexes": [
            {
                "IndexName": "bm25_idx",
                "Attribute": "body",
                "Metric": "BM25",
                "K1Millis": 1500,
                "BMillis": 800,
                "Tokenizer": "UNICODE_WORD_CJK_2GRAM"
            },
            {
                "IndexName": "splade_idx",
                "Attribute": "sv",
                "Metric": "DOT_PRODUCT",
                "Tokenizer": "PRE_TOKENIZED_SPARSE"
            }
        ],
        "PayloadIndexes": [
            {"IndexName": "cat_idx", "Attribute": "category", "FieldType": "KEYWORD"},
            {"IndexName": "price_idx", "Attribute": "price", "FieldType": "NUMERIC"},
            {"IndexName": "active_idx", "Attribute": "active", "FieldType": "BOOL"},
            {"IndexName": "tags_idx", "Attribute": "tags", "FieldType": "TAG_SET"}
        ],
        "MultiVectorIndexes": [{
            "IndexName": "colbert_idx",
            "Attribute": "tokens",
            "Dimensions": 128,
            "DistanceMetric": "DOT",
            "Compression": "FLOAT16"
        }]
    });
    let (schema, _) = decode_create_table(&create_req, 1_700_000_000_000).unwrap();
    assert_eq!(schema.sparse_indexes.len(), 2);
    assert_eq!(
        schema.sparse_indexes[0].metric,
        SparseMetric::Bm25 {
            k1_millis: 1500,
            b_millis: 800
        }
    );
    assert_eq!(schema.sparse_indexes[1].metric, SparseMetric::DotProduct);
    assert_eq!(
        schema.sparse_indexes[1].tokenizer,
        SparseTokenizerMode::PreTokenizedSparse
    );
    assert_eq!(schema.payload_indexes.len(), 4);
    assert_eq!(
        schema.payload_indexes[3].field_type,
        PayloadFieldType::TagSet
    );
    assert_eq!(schema.multi_vector_indexes.len(), 1);
    assert_eq!(schema.multi_vector_indexes[0].dimensions, 128);
    assert_eq!(schema.multi_vector_indexes[0].metric, DistanceMetric::Dot);
    assert_eq!(
        schema.multi_vector_indexes[0].compression,
        QuantizationKind::Float16
    );

    let desc = encode_table_description(&schema, 2, "ACTIVE");
    assert_eq!(desc["SparseIndexes"].as_array().unwrap().len(), 2);
    assert_eq!(desc["SparseIndexes"][0]["Metric"], "BM25");
    assert_eq!(desc["SparseIndexes"][0]["K1Millis"], 1500);
    assert_eq!(desc["SparseIndexes"][1]["Metric"], "DOT_PRODUCT");
    assert_eq!(desc["PayloadIndexes"].as_array().unwrap().len(), 4);
    assert_eq!(desc["PayloadIndexes"][3]["FieldType"], "TAG_SET");
    assert_eq!(desc["MultiVectorIndexes"][0]["Dimensions"], 128);
    assert_eq!(desc["MultiVectorIndexes"][0]["DistanceMetric"], "DOT");
}

#[test]
fn scatter_gather_global_rrf_linear_and_multivec_merge() {
    // Partition 1: alpha (rank 1 dense, rank 2 sparse, local score 0.5), beta (rank 2 dense, None)
    // Partition 2: zeta (rank 1 dense, rank 1 sparse, local score 0.9), alpha duplicate (rank 3 dense, rank 1 sparse, local score 0.4)
    let p1 = HybridQueryResp {
        items: vec![
            make_hybrid_hit("alpha", 0.5, Some(1), Some(2)),
            make_hybrid_hit("beta", 0.2, Some(2), None),
        ],
        plan: Some(QueryPlanInfo {
            execution_path: ExecutionPath::HybridRrf,
            estimated_candidates: 900,
            selectivity_bps: 100,
        }),
    };
    let p2 = HybridQueryResp {
        items: vec![
            make_hybrid_hit("zeta", 0.9, Some(1), Some(1)),
            make_hybrid_hit("alpha", 0.4, Some(3), Some(1)),
        ],
        plan: Some(QueryPlanInfo {
            execution_path: ExecutionPath::HybridRrf,
            estimated_candidates: 100,
            selectivity_bps: 1100,
        }),
    };

    let merged = merge_hybrid_responses(
        vec![p1.clone(), p2.clone()],
        FusionStrategy::Rrf { k: 60 },
        2,
    );
    assert_eq!(merged.items.len(), 2);
    // alpha got min dense_rank=1 (tie with zeta, zeta wins tiebreak on higher local score 0.9 > 0.5)
    // and min sparse_rank=1 (tie with zeta, zeta wins tiebreak) -> zeta global (1,1), alpha global (2,2)
    assert_eq!(merged.items[0].key.pk, KeyScalar::String("zeta".into()));
    assert_eq!(merged.items[1].key.pk, KeyScalar::String("alpha".into()));
    assert_eq!(merged.items[0].dense_rank, Some(1));
    assert_eq!(merged.items[0].sparse_rank, Some(1));
    assert_eq!(merged.items[1].dense_rank, Some(2));
    assert_eq!(merged.items[1].sparse_rank, Some(2));
    assert!(merged.items[0].score > merged.items[1].score);

    let plan = merged.plan.unwrap();
    assert_eq!(plan.execution_path, ExecutionPath::HybridRrf);
    assert_eq!(plan.estimated_candidates, 1000);
    // Weighted average: (900*100 + 100*1100) / 1000 = 200 bps
    assert_eq!(plan.selectivity_bps, 200);

    // WeightedLinear preserves max score on dedup and sorts descending
    let lin = merge_hybrid_responses(
        vec![p1, p2],
        FusionStrategy::WeightedLinear {
            dense_weight: 0.7,
            sparse_weight: 0.3,
        },
        3,
    );
    assert_eq!(lin.items.len(), 3);
    assert_eq!(lin.items[0].key.pk, KeyScalar::String("zeta".into()));
    assert_eq!(lin.items[1].key.pk, KeyScalar::String("alpha".into()));
    assert!((lin.items[1].score - 0.5).abs() < 1e-6);
    assert_eq!(lin.items[2].key.pk, KeyScalar::String("beta".into()));

    // MultiVector MaxSim scatter-gather deduplicates & orders descending by MaxSim score
    let mv1 = MultiVectorQueryResp {
        items: vec![make_mv_hit("alpha", 1.8), make_mv_hit("beta", 0.9)],
        plan: Some(QueryPlanInfo {
            execution_path: ExecutionPath::MultiVectorMaxSim,
            estimated_candidates: 40,
            selectivity_bps: 500,
        }),
    };
    let mv2 = MultiVectorQueryResp {
        items: vec![make_mv_hit("zeta", 2.4), make_mv_hit("alpha", 2.1)],
        plan: Some(QueryPlanInfo {
            execution_path: ExecutionPath::PayloadPreFilterExact,
            estimated_candidates: 60,
            selectivity_bps: 100,
        }),
    };
    let mv_merged = merge_multivec_responses(vec![mv1, mv2], 2);
    assert_eq!(mv_merged.items.len(), 2);
    assert_eq!(mv_merged.items[0].key.pk, KeyScalar::String("zeta".into()));
    assert_eq!(mv_merged.items[1].key.pk, KeyScalar::String("alpha".into()));
    assert!((mv_merged.items[1].score - 2.1).abs() < 1e-6);
    let mv_plan = mv_merged.plan.unwrap();
    assert_eq!(mv_plan.execution_path, ExecutionPath::PayloadPreFilterExact);
    assert_eq!(mv_plan.estimated_candidates, 100);
}

#[tokio::test]
async fn http_hybrid_and_multivec_targets_rest_and_rbac() {
    let schema = hybrid_schema("rag_tbl", 55);
    let p1 = Arc::new(MockHybridPort::new(
        HybridQueryResp {
            items: vec![make_hybrid_hit("alpha", 0.5, Some(1), Some(2))],
            plan: Some(QueryPlanInfo {
                execution_path: ExecutionPath::HybridRrf,
                estimated_candidates: 50,
                selectivity_bps: 400,
            }),
        },
        MultiVectorQueryResp {
            items: vec![make_mv_hit("alpha", 1.5)],
            plan: Some(QueryPlanInfo {
                execution_path: ExecutionPath::MultiVectorMaxSim,
                estimated_candidates: 20,
                selectivity_bps: 500,
            }),
        },
    ));
    let p2 = Arc::new(MockHybridPort::new(
        HybridQueryResp {
            items: vec![make_hybrid_hit("zeta", 0.9, Some(1), Some(1))],
            plan: Some(QueryPlanInfo {
                execution_path: ExecutionPath::HybridRrf,
                estimated_candidates: 150,
                selectivity_bps: 200,
            }),
        },
        MultiVectorQueryResp {
            items: vec![make_mv_hit("zeta", 2.7)],
            plan: Some(QueryPlanInfo {
                execution_path: ExecutionPath::MultiVectorMaxSim,
                estimated_candidates: 30,
                selectivity_bps: 500,
            }),
        },
    ));
    let cluster = MockHybridCluster::two_partition(schema, p1.clone(), p2.clone());
    let adm = Arc::new(TableAdmissionController::new(16, 4 * 1024 * 1024, 0, 0, 5).unwrap());
    let policy = r#"{
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["dynamodb:*", "gamjavector:*"], "Resource": "*"},
            {"Effect": "Deny", "Action": "gamjavector:MultiVectorSearch", "Resource": "arn:aws:dynamodb:*:*:table/denied_*"}
        ]
    }"#;
    let verifier = Arc::new(
        SigV4Verifier::new(
            "us-east-1",
            true,
            300,
            &[StaticTableCredential {
                access_key: TEST_AK.into(),
                secret_key: TEST_SK.into(),
                tables: vec!["*".into()],
                read: true,
                write: true,
                policy_json: Some(policy.into()),
            }],
            &BTreeMap::new(),
            None,
        )
        .unwrap(),
    );
    let app = GatewayApp::new(
        cluster.clone(),
        cluster.clone(),
        cluster.clone(),
        adm,
        verifier,
        4 * 1024 * 1024,
        Duration::from_secs(10),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop_tx, stop_rx) = watch::channel(false);
    let server = tokio::spawn(async move {
        serve_http(listener, app, 16, Duration::from_secs(5), stop_rx)
            .await
            .unwrap();
    });

    // 1. X-Amz-Target: GamjaVector_20260101.HybridSearch (scatter-gather across 2 partitions)
    let hybrid_req = json!({
        "TableName": "rag_tbl",
        "DenseIndex": "dense_idx",
        "DenseVector": [1.0, 0.0],
        "SparseIndex": "bm25_idx",
        "SparseVector": [[1, 0.8], [5, 0.4]],
        "TextQuery": "distributed storage",
        "Fusion": {"Rrf": {"k": 60}},
        "PayloadFilter": {"And": [
            {"Eq": {"attribute": "category", "value": "docs"}},
            {"Range": {"attribute": "price", "min": 1.0, "max": 99.0}}
        ]},
        "TopK": 2,
        "Explain": true
    });
    let (status, resp) = signed_post(
        addr,
        "/",
        Some("GamjaVector_20260101.HybridSearch"),
        "gamjavector",
        &hybrid_req,
    )
    .await;
    assert_eq!(status, 200, "hybrid target failed: {resp}");
    assert_eq!(resp["Items"][0]["Key"]["pk"]["S"], "zeta");
    assert_eq!(resp["Items"][1]["Key"]["pk"]["S"], "alpha");
    assert_eq!(resp["Plan"]["EstimatedCandidates"], 200);
    assert_eq!(resp["Plan"]["SelectivityBps"], 250);
    assert_eq!(p1.hybrid_calls.load(Ordering::Relaxed), 1);
    assert_eq!(p2.hybrid_calls.load(Ordering::Relaxed), 1);

    // 2. GamjaVector_20250101.HybridSearch alias + PartitionKey single-partition routing (routes to p2 only)
    let routed_req = json!({
        "TableName": "rag_tbl",
        "DenseIndex": "dense_idx",
        "DenseVector": [1.0, 0.0],
        "PartitionKey": "zeta",
        "TopK": 1
    });
    let (status, resp) = signed_post(
        addr,
        "/",
        Some("GamjaVector_20250101.HybridSearch"),
        "gamjavector",
        &routed_req,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(resp["Items"][0]["Key"]["pk"]["S"], "zeta");
    assert_eq!(p1.hybrid_calls.load(Ordering::Relaxed), 1);
    assert_eq!(p2.hybrid_calls.load(Ordering::Relaxed), 2);

    // 3. REST POST /v1/vector/hybrid
    let (status, resp) =
        signed_post(addr, "/v1/vector/hybrid", None, "gamjavector", &hybrid_req).await;
    assert_eq!(status, 200);
    assert_eq!(resp["items"][0]["key"]["pk"]["S"], "zeta");
    assert_eq!(resp["plan"]["estimated_candidates"], 200);

    // 4. X-Amz-Target: GamjaVector_20260101.MultiVectorSearch + REST /v1/vector/multivec
    let mv_req = json!({
        "TableName": "rag_tbl",
        "IndexName": "colbert_idx",
        "QueryVectors": [[1.0, 0.0], [0.0, 1.0]],
        "TopK": 2,
        "Explain": true
    });
    let (status, resp) = signed_post(
        addr,
        "/",
        Some("GamjaVector_20260101.MultiVectorSearch"),
        "gamjavector",
        &mv_req,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(resp["Items"][0]["Key"]["pk"]["S"], "zeta");
    assert_eq!(resp["Items"][1]["Key"]["pk"]["S"], "alpha");
    assert_eq!(resp["Plan"]["EstimatedCandidates"], 50);

    let (status, resp) =
        signed_post(addr, "/v1/vector/multivec", None, "gamjavector", &mv_req).await;
    assert_eq!(status, 200);
    assert_eq!(resp["items"][0]["key"]["pk"]["S"], "zeta");

    // 5. IAM RBAC explicit Deny on gamjavector:MultiVectorSearch for denied_* tables
    let denied_req = json!({
        "TableName": "denied_tbl",
        "IndexName": "colbert_idx",
        "QueryVectors": [[1.0, 0.0]],
        "TopK": 1
    });
    let (status, err_resp) = signed_post(
        addr,
        "/v1/vector/multivec",
        None,
        "gamjavector",
        &denied_req,
    )
    .await;
    assert_eq!(status, 400);
    assert!(
        err_resp["__type"]
            .as_str()
            .unwrap()
            .ends_with("AccessDeniedException")
    );

    let _ = stop_tx.send(true);
    server.await.unwrap();
}

#[test]
fn multi_partition_pushdown_transfers_non_hydrated_and_hydrates_only_top_k() {
    let schema = hybrid_schema("pushdown_tbl", 88);
    // Each partition returns top_k=2 hydrated items if un-pushed, but with pushdown
    // gw-table sends include_item=false during fan-out, merges O(K) non-hydrated hits,
    // and hydrates at most global top_k=2 winners via BatchGet!
    let p1 = Arc::new(MockHybridPort::new(
        HybridQueryResp {
            items: vec![
                make_hybrid_hit("alpha", 0.5, Some(1), Some(2)),
                make_hybrid_hit("beta", 0.2, Some(2), None),
            ],
            plan: Some(QueryPlanInfo {
                execution_path: ExecutionPath::HybridRrf,
                estimated_candidates: 50,
                selectivity_bps: 400,
            }),
        },
        MultiVectorQueryResp {
            items: vec![make_mv_hit("alpha", 1.5)],
            plan: None,
        },
    ));
    let p2 = Arc::new(MockHybridPort::new(
        HybridQueryResp {
            items: vec![
                make_hybrid_hit("zeta", 0.9, Some(1), Some(1)),
                make_hybrid_hit("omega", 0.8, Some(2), Some(2)),
            ],
            plan: Some(QueryPlanInfo {
                execution_path: ExecutionPath::HybridRrf,
                estimated_candidates: 150,
                selectivity_bps: 200,
            }),
        },
        MultiVectorQueryResp {
            items: vec![make_mv_hit("zeta", 2.7)],
            plan: None,
        },
    ));
    let cluster = MockHybridCluster::two_partition(schema.clone(), p1.clone(), p2.clone());
    let req = HybridQueryReq {
        table_id: schema.id,
        dense_index: Some("dense_idx".into()),
        dense_vector: Some(vec![1.0, 0.0]),
        sparse_index: None,
        sparse_vector: None,
        text_query: None,
        fusion: FusionStrategy::WeightedLinear {
            dense_weight: 0.7,
            sparse_weight: 0.3,
        },
        payload_filter: None,
        top_k: 2,
        nprobe: None,
        ef_search: None,
        consistent_read: false,
        include_item: true,
        explain: true,
    };

    let (resp, stats) = crate::vector_http::vector_hybrid::execute_hybrid_query_with_stats(
        &req,
        None,
        &schema,
        cluster.as_ref(),
        cluster.as_ref(),
    )
    .unwrap();
    assert_eq!(stats.pushdown_partitions, 2);
    assert_eq!(stats.local_topk_merged, 4);
    assert_eq!(stats.hydrated_items, 2);
    assert_eq!(p1.hybrid_no_item_calls.load(Ordering::Relaxed), 1);
    assert_eq!(p2.hybrid_no_item_calls.load(Ordering::Relaxed), 1);
    // Only p2 owns winners ("zeta" and "omega"); p1 receives 0 BatchGet hydrations!
    assert_eq!(p1.batch_get_keys.load(Ordering::Relaxed), 0);
    assert_eq!(p2.batch_get_keys.load(Ordering::Relaxed), 2);
    assert_eq!(resp.items.len(), 2);
    assert_eq!(resp.items[0].key.pk, KeyScalar::String("zeta".into()));
    assert_eq!(resp.items[1].key.pk, KeyScalar::String("omega".into()));
    assert!(resp.items.iter().all(|h| h.item.is_some()));

    // Verify 0-hop fast path when pk_hint is provided: sends include_item=true directly, 0 BatchGet calls!
    let (fast_resp, fast_stats) =
        crate::vector_http::vector_hybrid::execute_hybrid_query_with_stats(
            &req,
            Some(&AttributeValue::S("alpha".into())),
            &schema,
            cluster.as_ref(),
            cluster.as_ref(),
        )
        .unwrap();
    assert_eq!(fast_stats.pushdown_partitions, 1);
    assert_eq!(p1.batch_get_keys.load(Ordering::Relaxed), 0);
    assert_eq!(p1.hybrid_calls.load(Ordering::Relaxed), 2);
    assert_eq!(p1.hybrid_no_item_calls.load(Ordering::Relaxed), 1);
    assert!(fast_resp.items.iter().all(|h| h.item.is_some()));

    // Verify dense vector_query multi-partition pushdown (include_item=false fan-out -> top_k BatchGet hydrate).
    let (alpha_item, beta_item) = {
        let m = p1.items.lock().unwrap();
        (m["alpha"].clone(), m["beta"].clone())
    };
    let (zeta_item, omega_item) = {
        let m = p2.items.lock().unwrap();
        (m["zeta"].clone(), m["omega"].clone())
    };
    *p1.vec_resp.lock().unwrap() = VectorQueryResp {
        hits: vec![
            contracts::table::VectorSearchHit {
                key: TableKey {
                    pk: KeyScalar::String("alpha".into()),
                    sk: None,
                },
                item: Some(alpha_item),
                score: 0.05,
            },
            contracts::table::VectorSearchHit {
                key: TableKey {
                    pk: KeyScalar::String("beta".into()),
                    sk: None,
                },
                item: Some(beta_item),
                score: 0.90,
            },
        ],
        probed_lists: 2,
    };
    *p2.vec_resp.lock().unwrap() = VectorQueryResp {
        hits: vec![
            contracts::table::VectorSearchHit {
                key: TableKey {
                    pk: KeyScalar::String("zeta".into()),
                    sk: None,
                },
                item: Some(zeta_item),
                score: 0.10,
            },
            contracts::table::VectorSearchHit {
                key: TableKey {
                    pk: KeyScalar::String("omega".into()),
                    sk: None,
                },
                item: Some(omega_item),
                score: 0.80,
            },
        ],
        probed_lists: 2,
    };
    let vec_req = VectorQueryReq {
        table_id: schema.id,
        index_name: "dense_idx".into(),
        partition_key: None,
        vector: vec![1.0, 0.0],
        top_k: 2,
        nprobe: None,
        oversample: None,
        filter: None,
        consistent_read: false,
        include_vector: false,
        include_item: true,
    };
    let (vresp, vstats) = crate::vector_http::execute_vector_query_with_stats(
        &vec_req,
        &schema,
        cluster.as_ref(),
        cluster.as_ref(),
    )
    .unwrap();
    assert_eq!(vstats.pushdown_partitions, 2);
    assert_eq!(vstats.local_topk_merged, 4);
    assert_eq!(vstats.hydrated_items, 2);
    assert_eq!(p1.vec_no_item_calls.load(Ordering::Relaxed), 1);
    assert_eq!(p2.vec_no_item_calls.load(Ordering::Relaxed), 1);
    assert_eq!(p1.batch_get_keys.load(Ordering::Relaxed), 1);
    assert_eq!(p2.batch_get_keys.load(Ordering::Relaxed), 3);
    assert_eq!(vresp.hits[0].key.pk, KeyScalar::String("alpha".into()));
    assert_eq!(vresp.hits[1].key.pk, KeyScalar::String("zeta".into()));
    assert!(vresp.hits.iter().all(|h| h.item.is_some()));
}

async fn signed_post(
    addr: SocketAddr,
    path: &str,
    target: Option<&str>,
    service: &str,
    json_body: &Value,
) -> (u16, Value) {
    let body = serde_json::to_vec(json_body).unwrap();
    let host = addr.to_string();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let amz_date = format_amz_date(now);
    let auth = sign_v4(
        SigV4Credentials {
            access_key: TEST_AK,
            secret_key: TEST_SK,
            region: "us-east-1",
            service,
        },
        "POST",
        path,
        &host,
        &amz_date,
        target,
        &body,
    );
    let payload_hash = crate::auth_sigv4::sha256_hex(&body);
    let mut req_txt = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\nX-Amz-Date: {amz_date}\r\nX-Amz-Content-Sha256: {payload_hash}\r\nAuthorization: {auth}\r\n",
        body.len()
    );
    if let Some(t) = target {
        req_txt.push_str(&format!("X-Amz-Target: {t}\r\n"));
    }
    req_txt.push_str("\r\n");

    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(req_txt.as_bytes()).await.unwrap();
    stream.write_all(&body).await.unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8_lossy(&raw);
    let (head, body_part) = text.split_once("\r\n\r\n").unwrap();
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let parsed: Value = serde_json::from_str(body_part).unwrap_or(Value::Null);
    (status, parsed)
}

fn format_amz_date(secs: u64) -> String {
    let sec = secs % 60;
    let rem = secs / 60;
    let min = rem % 60;
    let rem = rem / 60;
    let hour = rem % 24;
    let days = (rem / 24) as i64;
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = y + i64::from(m <= 2);
    format!("{year:04}{m:02}{d:02}T{hour:02}{min:02}{sec:02}Z")
}
