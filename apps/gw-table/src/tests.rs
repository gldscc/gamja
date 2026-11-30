//! Unit tests for DynamoDB JSON 1.0 codec, error mapper, SigV4 + IAM Deny-wins, RCU/WCU admission, 2PC, and HTTP gateway.

use crate::{
    admission::{TableAdmissionController, read_cost_rcu, transact_cost_wcu, write_cost_wcu},
    auth_sigv4::{IamPolicy, SigV4Credentials, SigV4Request, SigV4Verifier, sign_v4},
    config::{StaticTableCredential, TableGatewayConfig},
    coordinator_2pc::{PartitionExecutor, TransactCoordinator},
    dynamo_json::{
        decode_attr_value, decode_create_table, decode_item, decode_key, encode_item, encode_key,
        encode_table_description,
    },
    error::{DYNAMO_JSON_CONTENT_TYPE, DynamoError, DynamoErrorCode, DynamoErrorMapper},
    gateway::{GatewayApp, serve_http},
    mapper::TableControlPlane,
    vector_http::VectorGatewayBackend,
};
use contracts::table::{
    AbortTransactReq, AttributeType, AttributeValue, BatchGetReq, BatchGetResp, BatchGetTableItems,
    BatchWriteOp, BatchWriteReq, BatchWriteResp, CommitTransactReq, CompactVectorsReq,
    CompactVectorsResp, ConditionExpr, DeleteItemReq, DeleteItemResp, GetItemReq, GetItemResp,
    Item, KeyAttribute, KeyScalar, KeySchema, PartitionDirectorySnapshot, PartitionId,
    PartitionRange, PrepareTransactReq, PrepareTransactResp, ProvisionedThroughput, PutItemReq,
    PutItemResp, QueryReq, QueryResp, ScanReq, ScanResp, TableId, TableKey, TableMetricsSnapshot,
    TablePort, TableSchema, TransactId, TransactWriteAction, TransactWriteReq, TransactWriteResp,
    UpdateItemReq, UpdateItemResp, VectorQueryReq, VectorQueryResp, VectorSearchHit,
    VectorSearchPort,
};
use model::{Error, Result};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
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

fn sample_schema(name: &str, id: u64, rcu: u64, wcu: u64) -> TableSchema {
    TableSchema {
        id: TableId(id),
        name: name.to_owned(),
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
        vector_indexes: Vec::new(),
        sparse_indexes: Vec::new(),
        payload_indexes: Vec::new(),
        multi_vector_indexes: Vec::new(),
        ttl: None,
        throughput: ProvisionedThroughput {
            read_capacity_units: rcu,
            write_capacity_units: wcu,
        },
        created_at_ms: 1_700_000_000_000,
    }
}

#[derive(Default)]
struct PartitionState {
    rows: BTreeMap<(TableId, Vec<u8>), Item>,
    prepared: BTreeMap<(TransactId, PartitionId), TransactWriteAction>,
    committed: Vec<(TransactId, PartitionId)>,
    aborted: Vec<(TransactId, PartitionId)>,
    fail_prepare_on_pk: Option<String>,
    fail_moved_once: bool,
}

#[derive(Clone, Default)]
struct MockPartitionPort {
    state: Arc<Mutex<PartitionState>>,
}

impl MockPartitionPort {
    fn new(_id: PartitionId) -> Self {
        Self {
            state: Arc::new(Mutex::new(PartitionState::default())),
        }
    }
}

impl TablePort for MockPartitionPort {
    fn put_item(&self, req: &PutItemReq) -> Result<PutItemResp> {
        let mut g = self.state.lock().unwrap();
        if g.fail_moved_once {
            g.fail_moved_once = false;
            return Err(Error::Conflict("partition moved".into()));
        }
        let pk_val = req
            .item
            .get("pk")
            .unwrap()
            .as_key_scalar(AttributeType::String)?;
        let sk_val = req
            .item
            .get("sk")
            .map(|v| v.as_key_scalar(AttributeType::Number))
            .transpose()?;
        let key = TableKey {
            pk: pk_val,
            sk: sk_val,
        };
        let kbytes = key.encode_composite_key()?;
        let old = g.rows.insert((req.table_id, kbytes), req.item.clone());
        Ok(PutItemResp { attributes: old })
    }

    fn get_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
        let g = self.state.lock().unwrap();
        let kbytes = req.key.encode_composite_key()?;
        Ok(GetItemResp {
            item: g.rows.get(&(req.table_id, kbytes)).cloned(),
        })
    }

    fn update_item(&self, req: &UpdateItemReq) -> Result<UpdateItemResp> {
        let mut g = self.state.lock().unwrap();
        let kbytes = req.key.encode_composite_key()?;
        let mut item = g
            .rows
            .get(&(req.table_id, kbytes.clone()))
            .cloned()
            .unwrap_or_default();
        item.insert("pk".into(), req.key.pk.to_attribute_value());
        if let Some(sk) = &req.key.sk {
            item.insert("sk".into(), sk.to_attribute_value());
        }
        item.insert("updated".into(), AttributeValue::Bool(true));
        g.rows.insert((req.table_id, kbytes), item.clone());
        Ok(UpdateItemResp {
            attributes: Some(item),
        })
    }

    fn delete_item(&self, req: &DeleteItemReq) -> Result<DeleteItemResp> {
        let mut g = self.state.lock().unwrap();
        let kbytes = req.key.encode_composite_key()?;
        let old = g.rows.remove(&(req.table_id, kbytes));
        Ok(DeleteItemResp { attributes: old })
    }

    fn query(&self, req: &QueryReq) -> Result<QueryResp> {
        let g = self.state.lock().unwrap();
        let items: Vec<Item> = g
            .rows
            .iter()
            .filter(|((tid, _), _)| *tid == req.table_id)
            .map(|(_, v)| v.clone())
            .take(req.limit)
            .collect();
        let scanned_count = items.len();
        Ok(QueryResp {
            items,
            last_evaluated_key: None,
            scanned_count,
        })
    }

    fn scan(&self, req: &ScanReq) -> Result<ScanResp> {
        let g = self.state.lock().unwrap();
        let items: Vec<Item> = g
            .rows
            .iter()
            .filter(|((tid, _), _)| *tid == req.table_id)
            .map(|(_, v)| v.clone())
            .take(req.limit)
            .collect();
        let scanned_count = items.len();
        Ok(ScanResp {
            items,
            last_evaluated_key: None,
            scanned_count,
        })
    }

    fn batch_get(&self, req: &BatchGetReq) -> Result<BatchGetResp> {
        let g = self.state.lock().unwrap();
        let mut tables = Vec::new();
        for entry in &req.tables {
            let mut items = Vec::new();
            for k in &entry.keys {
                let kbytes = k.encode_composite_key()?;
                if let Some(it) = g.rows.get(&(entry.table_id, kbytes)) {
                    items.push(it.clone());
                }
            }
            tables.push(BatchGetTableItems {
                table_id: entry.table_id,
                items,
                unprocessed_keys: Vec::new(),
            });
        }
        Ok(BatchGetResp { tables })
    }

    fn batch_write(&self, req: &BatchWriteReq) -> Result<BatchWriteResp> {
        let mut g = self.state.lock().unwrap();
        for entry in &req.tables {
            for op in &entry.ops {
                match op {
                    BatchWriteOp::Put(item) => {
                        let pk = item
                            .get("pk")
                            .unwrap()
                            .as_key_scalar(AttributeType::String)?;
                        let sk = item
                            .get("sk")
                            .map(|v| v.as_key_scalar(AttributeType::Number))
                            .transpose()?;
                        let kbytes = TableKey { pk, sk }.encode_composite_key()?;
                        g.rows.insert((entry.table_id, kbytes), item.clone());
                    }
                    BatchWriteOp::Delete(k) => {
                        let kbytes = k.encode_composite_key()?;
                        g.rows.remove(&(entry.table_id, kbytes));
                    }
                }
            }
        }
        Ok(BatchWriteResp {
            unprocessed: Vec::new(),
        })
    }

    fn transact_write(&self, req: &TransactWriteReq) -> Result<TransactWriteResp> {
        for action in &req.items {
            match action {
                TransactWriteAction::Put { table_id, item, .. } => {
                    self.put_item(&PutItemReq {
                        table_id: *table_id,
                        item: item.clone(),
                        condition: None,
                        return_values: contracts::table::ReturnValues::None,
                    })?;
                }
                TransactWriteAction::Delete { table_id, key, .. } => {
                    self.delete_item(&DeleteItemReq {
                        table_id: *table_id,
                        key: key.clone(),
                        condition: None,
                        return_values: contracts::table::ReturnValues::None,
                    })?;
                }
                _ => {}
            }
        }
        Ok(TransactWriteResp {
            committed_at_ms: 123,
        })
    }

    fn prepare_transact_item(&self, req: &PrepareTransactReq) -> Result<PrepareTransactResp> {
        let mut g = self.state.lock().unwrap();
        if let Some(fail_pk) = &g.fail_prepare_on_pk {
            let pk_str = match &req.action {
                TransactWriteAction::Put { item, .. } => match item.get("pk") {
                    Some(AttributeValue::S(s)) => s.as_str(),
                    _ => "",
                },
                TransactWriteAction::ConditionCheck { key, .. }
                | TransactWriteAction::Update { key, .. }
                | TransactWriteAction::Delete { key, .. } => match &key.pk {
                    KeyScalar::String(s) => s.as_str(),
                    _ => "",
                },
            };
            if pk_str == fail_pk {
                return Err(Error::Conflict("transaction ConditionCheck failed".into()));
            }
        }
        g.prepared
            .insert((req.tx_id, req.partition_id), req.action.clone());
        Ok(PrepareTransactResp { prepared: true })
    }

    fn commit_transact(&self, req: &CommitTransactReq) -> Result<()> {
        let mut g = self.state.lock().unwrap();
        let action = g
            .prepared
            .remove(&(req.tx_id, req.partition_id))
            .ok_or(Error::NotFound)?;
        g.committed.push((req.tx_id, req.partition_id));
        if let TransactWriteAction::Put { table_id, item, .. } = action {
            let pk = item
                .get("pk")
                .unwrap()
                .as_key_scalar(AttributeType::String)?;
            let sk = item
                .get("sk")
                .map(|v| v.as_key_scalar(AttributeType::Number))
                .transpose()?;
            let kbytes = TableKey { pk, sk }.encode_composite_key()?;
            g.rows.insert((table_id, kbytes), item);
        }
        Ok(())
    }

    fn abort_transact(&self, req: &AbortTransactReq) -> Result<()> {
        let mut g = self.state.lock().unwrap();
        g.prepared.remove(&(req.tx_id, req.partition_id));
        g.aborted.push((req.tx_id, req.partition_id));
        Ok(())
    }

    fn table_metrics(&self, table_id: TableId) -> Result<TableMetricsSnapshot> {
        Ok(TableMetricsSnapshot {
            table_id,
            ..Default::default()
        })
    }
}

impl VectorSearchPort for MockPartitionPort {
    fn vector_query(&self, req: &VectorQueryReq) -> Result<VectorQueryResp> {
        let g = self.state.lock().unwrap();
        let mut hits = Vec::new();
        for ((tid, _), item) in &g.rows {
            if *tid != req.table_id {
                continue;
            }
            let pk = item
                .get("pk")
                .unwrap()
                .as_key_scalar(AttributeType::String)?;
            let sk = item
                .get("sk")
                .map(|v| v.as_key_scalar(AttributeType::Number))
                .transpose()?;
            hits.push(VectorSearchHit {
                key: TableKey { pk, sk },
                item: Some(item.clone()),
                score: 0.05,
            });
            if hits.len() >= req.top_k {
                break;
            }
        }
        Ok(VectorQueryResp {
            hits,
            probed_lists: req.nprobe.unwrap_or(1),
        })
    }

    fn compact_vectors(&self, _req: &CompactVectorsReq) -> Result<CompactVectorsResp> {
        Ok(CompactVectorsResp {
            compacted_vectors: 42,
            segment_bytes: 2048,
        })
    }
}

struct MockCluster {
    schemas: Mutex<BTreeMap<String, TableSchema>>,
    dirs: Mutex<BTreeMap<TableId, PartitionDirectorySnapshot>>,
    ports: Mutex<BTreeMap<PartitionId, Arc<MockPartitionPort>>>,
}

impl MockCluster {
    fn new_two_partition_table(schema: TableSchema) -> Arc<Self> {
        let split_key = KeyScalar::String("m".into()).encode_order_key().unwrap();
        let p1 = PartitionId(1);
        let p2 = PartitionId(2);
        let dir = PartitionDirectorySnapshot {
            table_id: schema.id,
            epoch: 1,
            partitions: vec![
                PartitionRange {
                    id: p1,
                    table_id: schema.id,
                    start_key: Vec::new(),
                    end_key: Some(split_key.clone()),
                    group_id: contracts::replication::ReplicaGroupId([1; 16]),
                    epoch: 1,
                },
                PartitionRange {
                    id: p2,
                    table_id: schema.id,
                    start_key: split_key,
                    end_key: None,
                    group_id: contracts::replication::ReplicaGroupId([2; 16]),
                    epoch: 1,
                },
            ],
        };
        let mut schemas = BTreeMap::new();
        schemas.insert(schema.name.clone(), schema.clone());
        let mut dirs = BTreeMap::new();
        dirs.insert(schema.id, dir);
        let mut ports = BTreeMap::new();
        ports.insert(p1, Arc::new(MockPartitionPort::new(p1)));
        ports.insert(p2, Arc::new(MockPartitionPort::new(p2)));
        Arc::new(Self {
            schemas: Mutex::new(schemas),
            dirs: Mutex::new(dirs),
            ports: Mutex::new(ports),
        })
    }

    fn port(&self, pid: PartitionId) -> Arc<MockPartitionPort> {
        self.ports.lock().unwrap().get(&pid).unwrap().clone()
    }
}

impl TableControlPlane for MockCluster {
    fn create_table(
        &self,
        req: &CreateTableRequest,
    ) -> std::result::Result<CreateTableReply, DynamoError> {
        let mut s = self.schemas.lock().unwrap();
        if s.contains_key(&req.schema.name) {
            return Err(DynamoError::new(
                DynamoErrorCode::ResourceInUseException,
                "table exists",
            ));
        }
        s.insert(req.schema.name.clone(), req.schema.clone());
        let p1 = PartitionId(1);
        let dir = PartitionDirectorySnapshot {
            table_id: req.schema.id,
            epoch: 1,
            partitions: vec![PartitionRange {
                id: p1,
                table_id: req.schema.id,
                start_key: Vec::new(),
                end_key: None,
                group_id: contracts::replication::ReplicaGroupId([1; 16]),
                epoch: 1,
            }],
        };
        self.dirs.lock().unwrap().insert(req.schema.id, dir.clone());
        self.ports
            .lock()
            .unwrap()
            .entry(p1)
            .or_insert_with(|| Arc::new(MockPartitionPort::new(p1)));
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
            .ok_or_else(|| DynamoError::not_found("table not found"))?;
        let dir = self.dirs.lock().unwrap().get(&schema.id).cloned().unwrap();
        Ok(DescribeTableReply {
            schema,
            directory: dir,
        })
    }

    fn list_tables(
        &self,
        _req: &ListTablesRequest,
    ) -> std::result::Result<ListTablesReply, DynamoError> {
        let tables: Vec<TableSchema> = self.schemas.lock().unwrap().values().cloned().collect();
        Ok(ListTablesReply {
            tables,
            last_evaluated_table_name: None,
        })
    }

    fn delete_table(&self, table_name: &str) -> std::result::Result<DeleteTableReply, DynamoError> {
        let schema = self
            .schemas
            .lock()
            .unwrap()
            .remove(table_name)
            .ok_or_else(|| DynamoError::not_found("table not found"))?;
        self.dirs.lock().unwrap().remove(&schema.id);
        Ok(DeleteTableReply {
            deleted: true,
            table_id: schema.id,
            table_name: schema.name,
        })
    }
}

impl PartitionExecutor for MockCluster {
    fn resolve_schema(
        &self,
        table_name: &str,
    ) -> std::result::Result<Arc<TableSchema>, DynamoError> {
        self.schemas
            .lock()
            .unwrap()
            .get(table_name)
            .cloned()
            .map(Arc::new)
            .ok_or_else(|| DynamoError::not_found("table not found"))
    }

    fn resolve_schema_by_id(
        &self,
        table_id: TableId,
    ) -> std::result::Result<Arc<TableSchema>, DynamoError> {
        self.schemas
            .lock()
            .unwrap()
            .values()
            .find(|s| s.id == table_id)
            .cloned()
            .map(Arc::new)
            .ok_or_else(|| DynamoError::not_found("table not found"))
    }

    fn directory(
        &self,
        table_id: TableId,
    ) -> std::result::Result<Arc<PartitionDirectorySnapshot>, DynamoError> {
        self.dirs
            .lock()
            .unwrap()
            .get(&table_id)
            .cloned()
            .map(Arc::new)
            .ok_or_else(|| DynamoError::not_found("directory not found"))
    }

    fn refresh_directory(
        &self,
        table_id: TableId,
    ) -> std::result::Result<Arc<PartitionDirectorySnapshot>, DynamoError> {
        self.directory(table_id)
    }

    fn route_key(
        &self,
        table_id: TableId,
        pk_bytes: &[u8],
    ) -> std::result::Result<PartitionRange, DynamoError> {
        let dir = self.directory(table_id)?;
        dir.locate(pk_bytes)
            .cloned()
            .map_err(|_| DynamoError::not_found("partition route not found"))
    }

    fn port_for_partition(
        &self,
        _table_id: TableId,
        partition_id: PartitionId,
    ) -> std::result::Result<Arc<dyn TablePort>, DynamoError> {
        let p = self
            .ports
            .lock()
            .unwrap()
            .get(&partition_id)
            .cloned()
            .ok_or_else(|| DynamoError::not_found("partition port missing"))?;
        Ok(p)
    }

    fn primary_port(&self) -> std::result::Result<Arc<dyn TablePort>, DynamoError> {
        self.port_for_partition(TableId(1), PartitionId(1))
    }
}

impl VectorGatewayBackend for MockCluster {
    fn vector_port_for_partition(
        &self,
        _table_id: TableId,
        partition_id: PartitionId,
    ) -> std::result::Result<Arc<dyn VectorSearchPort>, DynamoError> {
        let p = self
            .ports
            .lock()
            .unwrap()
            .get(&partition_id)
            .cloned()
            .ok_or_else(|| DynamoError::not_found("partition port missing"))?;
        Ok(p)
    }

    fn primary_vector_port(&self) -> std::result::Result<Arc<dyn VectorSearchPort>, DynamoError> {
        self.vector_port_for_partition(TableId(1), PartitionId(1))
    }

    fn compact_vectors_cluster(
        &self,
        req: &CompactVectorsReq,
    ) -> std::result::Result<CompactVectorsResp, DynamoError> {
        self.primary_vector_port()?
            .compact_vectors(req)
            .map_err(DynamoErrorMapper::from_model_error)
    }
}

#[test]
fn dynamo_json_codec_and_schema_roundtrip() {
    let raw_item = json!({
        "pk": {"S": "user-1"},
        "sk": {"N": "42.5"},
        "raw": {"B": "AQID"},
        "flag": {"BOOL": true},
        "empty": {"NULL": true},
        "tags": {"SS": ["alpha", "beta"]},
        "nums": {"NS": ["1", "2"]},
        "bins": {"BS": ["AQ=="]},
        "nested": {"M": {"arr": {"L": [{"S": "x"}, {"N": "9"}]}}},
        "emb": {"V": [0.25, -0.5, 0.75]}
    });
    let item = decode_item(&raw_item).unwrap();
    assert_eq!(item.get("pk"), Some(&AttributeValue::S("user-1".into())));
    assert_eq!(
        item.get("emb"),
        Some(&AttributeValue::V(vec![0.25, -0.5, 0.75]))
    );
    let encoded = Value::Object(encode_item(&item));
    assert_eq!(decode_item(&encoded).unwrap(), item);

    assert!(decode_attr_value(&json!({"S": "a", "N": "1"})).is_err());
    assert!(decode_attr_value(&json!({"NULL": false})).is_err());

    let create_req = json!({
        "TableName": "docs",
        "AttributeDefinitions": [
            {"AttributeName": "pk", "AttributeType": "S"},
            {"AttributeName": "sk", "AttributeType": "N"},
            {"AttributeName": "score", "AttributeType": "N"}
        ],
        "KeySchema": [
            {"AttributeName": "pk", "KeyType": "HASH"},
            {"AttributeName": "sk", "KeyType": "RANGE"}
        ],
        "LocalSecondaryIndexes": [{
            "IndexName": "by_score",
            "KeySchema": [
                {"AttributeName": "pk", "KeyType": "HASH"},
                {"AttributeName": "score", "KeyType": "RANGE"}
            ],
            "Projection": {"ProjectionType": "ALL"}
        }],
        "VectorIndexes": [{
            "IndexName": "vec_idx",
            "VectorAttribute": "emb",
            "Dimension": 3,
            "DistanceMetric": "COSINE",
            "Quantization": "INT8",
            "Nlist": 8
        }],
        "TimeToLiveSpecification": {"AttributeName": "ttl", "Enabled": true},
        "ProvisionedThroughput": {"ReadCapacityUnits": 50, "WriteCapacityUnits": 25}
    });
    let (schema, partitions) = decode_create_table(&create_req, 1_700_000_000_000).unwrap();
    assert_eq!(partitions, 1);
    assert_eq!(schema.vector_indexes.len(), 1);
    let key = decode_key(
        &json!({"pk": {"S": "u1"}, "sk": {"N": "7"}}),
        &schema.key_schema,
    )
    .unwrap();
    let key_rt = encode_key(&key, &schema.key_schema);
    assert_eq!(key_rt["pk"]["S"], "u1");
    let desc = encode_table_description(&schema, 1, "ACTIVE");
    assert_eq!(desc["TableName"], "docs");
    assert_eq!(desc["TableStatus"], "ACTIVE");
}

#[test]
fn dynamo_error_mapper_returns_x_amz_json_1_0_types() {
    let cases = [
        (
            Error::Conflict("conditional put check failed".into()),
            "ConditionalCheckFailedException",
            400,
        ),
        (Error::NotFound, "ResourceNotFoundException", 400),
        (
            Error::InvalidArgument("bad expression"),
            "ValidationException",
            400,
        ),
        (
            Error::ResourceExhausted("rate limit".into()),
            "ProvisionedThroughputExceededException",
            400,
        ),
    ];
    for (err, expected_code, status) in cases {
        let mapped = DynamoErrorMapper::from_model_error(err);
        let resp = DynamoErrorMapper::to_http_response(&mapped, "req-1");
        assert_eq!(resp.status().as_u16(), status);
        assert_eq!(
            resp.headers().get("content-type").unwrap(),
            DYNAMO_JSON_CONTENT_TYPE
        );
        let body: Value =
            serde_json::from_slice(&DynamoErrorMapper::to_json_bytes(&mapped)).unwrap();
        assert!(body["__type"].as_str().unwrap().ends_with(expected_code));
    }

    let tx_err = DynamoError::transaction_canceled(
        "canceled",
        vec![crate::error::CancellationReason {
            code: "ConditionalCheckFailed".into(),
            message: Some("cond failed".into()),
        }],
    );
    let tx_json: Value =
        serde_json::from_slice(&DynamoErrorMapper::to_json_bytes(&tx_err)).unwrap();
    assert!(
        tx_json["__type"]
            .as_str()
            .unwrap()
            .ends_with("TransactionCanceledException")
    );
    assert_eq!(
        tx_json["CancellationReasons"][0]["Code"],
        "ConditionalCheckFailed"
    );
}

#[tokio::test]
async fn sigv4_and_iam_deny_wins_verification() {
    let policy = r#"{
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "dynamodb:*", "Resource": "*"},
            {"Effect": "Deny", "Action": "dynamodb:DeleteItem", "Resource": "arn:aws:dynamodb:*:*:table/protected*"}
        ]
    }"#;
    let parsed_policy = IamPolicy::from_json(policy).unwrap();
    assert!(parsed_policy.allows(
        "dynamodb:PutItem",
        "arn:aws:dynamodb:us-east-1:0:table/protected_1"
    ));
    assert!(!parsed_policy.allows(
        "dynamodb:DeleteItem",
        "arn:aws:dynamodb:us-east-1:0:table/protected_1"
    ));

    let verifier = SigV4Verifier::new(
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
    .unwrap();

    let body = br#"{"TableName":"protected_1"}"#;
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
            service: "dynamodb",
        },
        "POST",
        "/",
        "127.0.0.1:8000",
        &amz_date,
        Some("DynamoDB_20120810.PutItem"),
        body,
    );
    let mut headers = http::HeaderMap::new();
    headers.insert("host", "127.0.0.1:8000".parse().unwrap());
    headers.insert("x-amz-date", amz_date.parse().unwrap());
    headers.insert(
        "x-amz-content-sha256",
        crate::auth_sigv4::sha256_hex(body).parse().unwrap(),
    );
    headers.insert("x-amz-target", "DynamoDB_20120810.PutItem".parse().unwrap());
    headers.insert("authorization", auth.parse().unwrap());

    // Valid signature + Allow succeeds
    let id = verifier
        .verify_and_authorize_at(
            SigV4Request {
                method: "POST",
                path: "/",
                query: "",
                headers: &headers,
                body,
            },
            "dynamodb:PutItem",
            Some("protected_1"),
            true,
            now,
        )
        .await
        .unwrap();
    assert_eq!(id.access_key, TEST_AK);

    // Explicit Deny overrides Allow
    let denied = verifier
        .verify_and_authorize_at(
            SigV4Request {
                method: "POST",
                path: "/",
                query: "",
                headers: &headers,
                body,
            },
            "dynamodb:DeleteItem",
            Some("protected_1"),
            true,
            now,
        )
        .await
        .unwrap_err();
    assert_eq!(denied.code, DynamoErrorCode::AccessDeniedException);

    // Tampered body fails SigV4 check
    let bad_sig = verifier
        .verify_and_authorize_at(
            SigV4Request {
                method: "POST",
                path: "/",
                query: "",
                headers: &headers,
                body: br#"{"TableName":"tampered"}"#,
            },
            "dynamodb:PutItem",
            Some("protected_1"),
            true,
            now,
        )
        .await
        .unwrap_err();
    assert_eq!(bad_sig.code, DynamoErrorCode::InvalidSignatureException);
}

#[test]
fn admission_rcu_wcu_token_bucket_throttling() {
    let adm = TableAdmissionController::new(16, 1024 * 1024, 0, 0, 1).unwrap();
    let tid = TableId(7);
    let tp = ProvisionedThroughput {
        read_capacity_units: 2,
        write_capacity_units: 2,
    };
    let t0 = Instant::now();
    // 2 RCU capacity (1s burst): 4 eventual reads @ 0.5 RCU succeed, 5th throttled.
    for _ in 0..4 {
        adm.admit_read_at(tid, tp, read_cost_rcu(false, 100), t0)
            .unwrap();
    }
    let throttled = adm
        .admit_read_at(tid, tp, read_cost_rcu(false, 100), t0)
        .unwrap_err();
    assert_eq!(
        throttled.code,
        DynamoErrorCode::ProvisionedThroughputExceededException
    );

    // After 1 second refill, reads succeed again.
    adm.admit_read_at(
        tid,
        tp,
        read_cost_rcu(true, 100),
        t0 + Duration::from_secs(1),
    )
    .unwrap();

    // Transactional write costs 2x WCU: 1 item = 2 WCU -> drains 2 WCU, next fails.
    adm.admit_write_at(tid, tp, transact_cost_wcu(1, 512), t0)
        .unwrap();
    let w_err = adm
        .admit_write_at(tid, tp, write_cost_wcu(512), t0)
        .unwrap_err();
    assert_eq!(
        w_err.code,
        DynamoErrorCode::ProvisionedThroughputExceededException
    );
}

#[test]
fn multi_partition_2pc_transact_commit_and_rollback() {
    let schema = sample_schema("orders", 10, 0, 0);
    let cluster = MockCluster::new_two_partition_table(schema.clone());
    let coord = TransactCoordinator::new(cluster.clone());

    let mut item_a = Item::new();
    item_a.insert("pk".into(), AttributeValue::S("alpha".into()));
    item_a.insert("sk".into(), AttributeValue::N("1".into()));

    let mut item_z = Item::new();
    item_z.insert("pk".into(), AttributeValue::S("zeta".into()));
    item_z.insert("sk".into(), AttributeValue::N("2".into()));

    let tx_req = TransactWriteReq {
        client_request_token: Some("tok-1".into()),
        items: vec![
            TransactWriteAction::Put {
                table_id: schema.id,
                item: item_a.clone(),
                condition: None,
            },
            TransactWriteAction::Put {
                table_id: schema.id,
                item: item_z.clone(),
                condition: None,
            },
        ],
    };
    coord.execute(&tx_req).unwrap();
    assert_eq!(
        cluster
            .port(PartitionId(1))
            .state
            .lock()
            .unwrap()
            .committed
            .len(),
        1
    );
    assert_eq!(
        cluster
            .port(PartitionId(2))
            .state
            .lock()
            .unwrap()
            .committed
            .len(),
        1
    );
    assert_eq!(
        cluster
            .port(PartitionId(1))
            .state
            .lock()
            .unwrap()
            .rows
            .len(),
        1
    );
    assert_eq!(
        cluster
            .port(PartitionId(2))
            .state
            .lock()
            .unwrap()
            .rows
            .len(),
        1
    );

    // Idempotent retry with same token succeeds; mismatched payload rejected.
    coord.execute(&tx_req).unwrap();
    let mismatch = TransactWriteReq {
        client_request_token: Some("tok-1".into()),
        items: vec![tx_req.items[0].clone()],
    };
    let mismatch_err = coord.execute(&mismatch).unwrap_err();
    assert_eq!(
        mismatch_err.code,
        DynamoErrorCode::IdempotentParameterMismatchException
    );

    // Force failure on Partition 2 ("zeta") -> Partition 1 MUST be rolled back via abort_transact!
    cluster
        .port(PartitionId(2))
        .state
        .lock()
        .unwrap()
        .fail_prepare_on_pk = Some("zeta".into());
    let mut item_b = Item::new();
    item_b.insert("pk".into(), AttributeValue::S("beta".into()));
    item_b.insert("sk".into(), AttributeValue::N("3".into()));
    let abort_req = TransactWriteReq {
        client_request_token: None,
        items: vec![
            TransactWriteAction::Put {
                table_id: schema.id,
                item: item_b,
                condition: None,
            },
            TransactWriteAction::ConditionCheck {
                table_id: schema.id,
                key: TableKey {
                    pk: KeyScalar::String("zeta".into()),
                    sk: Some(KeyScalar::Number("2".into())),
                },
                condition: ConditionExpr {
                    expression: "attribute_exists(pk)".into(),
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: BTreeMap::new(),
                },
            },
        ],
    };
    let cancel_err = coord.execute(&abort_req).unwrap_err();
    assert_eq!(
        cancel_err.code,
        DynamoErrorCode::TransactionCanceledException
    );
    assert_eq!(cancel_err.cancellation_reasons[0].code, "None");
    assert_eq!(
        cancel_err.cancellation_reasons[1].code,
        "ConditionalCheckFailed"
    );
    assert_eq!(
        cluster
            .port(PartitionId(1))
            .state
            .lock()
            .unwrap()
            .aborted
            .len(),
        1
    );
    assert_eq!(
        cluster
            .port(PartitionId(1))
            .state
            .lock()
            .unwrap()
            .rows
            .len(),
        1
    );
}

#[tokio::test]
async fn http_gateway_roundtrip_dynamo_and_vector_rest() {
    let mut schema = sample_schema("items", 20, 0, 0);
    schema
        .vector_indexes
        .push(contracts::table::VectorIndexSpec {
            name: "emb_idx".into(),
            vector_attr: "emb".into(),
            dimension: 2,
            metric: contracts::table::DistanceMetric::Cosine,
            quantization: contracts::table::QuantizationKind::Float32,
            nlist: 4,
        });
    let cluster = MockCluster::new_two_partition_table(schema);
    let adm = Arc::new(TableAdmissionController::new(16, 4 * 1024 * 1024, 0, 0, 5).unwrap());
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
                policy_json: None,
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

    // PutItem
    let put_body = json!({
        "TableName": "items",
        "Item": {
            "pk": {"S": "alpha"},
            "sk": {"N": "1"},
            "emb": {"V": [1.0, 0.0]}
        }
    });
    let (status, _) = signed_post(
        addr,
        "/",
        Some("DynamoDB_20120810.PutItem"),
        "dynamodb",
        &put_body,
    )
    .await;
    assert_eq!(status, 200);

    // GetItem
    let get_body = json!({
        "TableName": "items",
        "Key": {"pk": {"S": "alpha"}, "sk": {"N": "1"}}
    });
    let (status, resp) = signed_post(
        addr,
        "/",
        Some("DynamoDB_20120810.GetItem"),
        "dynamodb",
        &get_body,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(resp["Item"]["pk"]["S"], "alpha");

    // REST Vector Query
    let vec_body = json!({
        "index_name": "emb_idx",
        "vector": [1.0, 0.0],
        "top_k": 5
    });
    let (status, vresp) = signed_post(
        addr,
        "/v1/tables/items/vectors/query",
        None,
        "gamjavector",
        &vec_body,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(vresp["hits"].as_array().unwrap().len(), 1);

    // Config validation check
    let mut cfg = TableGatewayConfig::default();
    assert!(cfg.validate().is_ok());
    cfg.use_identity_authority = false;
    assert!(cfg.validate().is_err());

    let _ = stop_tx.send(true);
    server.await.unwrap();
}

async fn signed_post(
    addr: std::net::SocketAddr,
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
