//! Unit tests for `BranchName`/`AsOfMs` parsing, validation, and Dynamo/Vector branch routing.

use crate::{
    admission::TableAdmissionController,
    auth_sigv4::SigV4Verifier,
    branch::{TableBranchPort, parse_table_branch_context},
    config::StaticTableCredential,
    coordinator_2pc::PartitionExecutor,
    error::{DynamoError, DynamoErrorCode},
    gateway::GatewayApp,
    mapper::{TableControlPlane, dispatch_target},
    vector_http::{VectorGatewayBackend, handle_rest_vector_query, vector_hybrid},
};
use contracts::table::{
    AttributeType, AttributeValue, CompactVectorsReq, CompactVectorsResp, DeleteItemReq,
    DeleteItemResp, DistanceMetric, GetItemReq, GetItemResp, HybridQueryReq, HybridQueryResp,
    HybridScoredItem, Item, KeyAttribute, KeySchema, MultiVectorQueryReq, MultiVectorQueryResp,
    PartitionDirectorySnapshot, PartitionId, PartitionRange, ProvisionedThroughput, PutItemReq,
    PutItemResp, QuantizationKind, QueryReq, QueryResp, ScanReq, ScanResp, SparseIndexSpec,
    SparseMetric, SparseTokenizerMode, TableBranchContext, TableId, TableKey, TablePort,
    TableSchema, UpdateItemReq, UpdateItemResp, VectorIndexSpec, VectorQueryReq, VectorQueryResp,
    VectorSearchHit, VectorSearchPort,
};
use serde_json::json;
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::Duration,
};
use transport::{
    CreateTableReply, CreateTableRequest, DeleteTableReply, DescribeTableReply, ListTablesReply,
    ListTablesRequest,
};

fn branch_test_schema() -> TableSchema {
    TableSchema {
        id: TableId(42),
        name: "items".to_owned(),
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
            dimension: 2,
            metric: DistanceMetric::Cosine,
            quantization: QuantizationKind::Float32,
            nlist: 2,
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
        payload_indexes: Vec::new(),
        multi_vector_indexes: Vec::new(),
        ttl: None,
        throughput: ProvisionedThroughput::default(),
        created_at_ms: 1_700_000_000_000,
    }
}

#[derive(Default)]
struct BranchAwareMockBackend {
    main_rows: Mutex<BTreeMap<String, Item>>,
    branch_rows: Mutex<BTreeMap<(String, String), Option<Item>>>,
    history_rows: Mutex<Vec<(u64, String, Item)>>,
}

impl BranchAwareMockBackend {
    fn lookup_branch(&self, key_str: &str, ctx: &TableBranchContext) -> Option<Item> {
        if let Some(ts) = ctx.as_of_ms
            && ctx.branch_name.is_none()
        {
            return self
                .history_rows
                .lock()
                .unwrap()
                .iter()
                .rev()
                .find(|(t, k, _)| *t <= ts && k == key_str)
                .map(|(_, _, it)| it.clone());
        }
        if let Some(br) = &ctx.branch_name
            && let Some(entry) = self
                .branch_rows
                .lock()
                .unwrap()
                .get(&(br.clone(), key_str.to_owned()))
        {
            return entry.clone();
        }
        self.main_rows.lock().unwrap().get(key_str).cloned()
    }
}

fn row_key_id(key: &TableKey) -> String {
    format!("{:?}:{:?}", key.pk, key.sk)
}

impl TableControlPlane for BranchAwareMockBackend {
    fn create_table(&self, _req: &CreateTableRequest) -> Result<CreateTableReply, DynamoError> {
        Err(DynamoError::new(
            DynamoErrorCode::InternalServerError,
            "unused",
        ))
    }
    fn describe_table(&self, _table_name: &str) -> Result<DescribeTableReply, DynamoError> {
        Err(DynamoError::new(
            DynamoErrorCode::InternalServerError,
            "unused",
        ))
    }
    fn list_tables(&self, _req: &ListTablesRequest) -> Result<ListTablesReply, DynamoError> {
        Err(DynamoError::new(
            DynamoErrorCode::InternalServerError,
            "unused",
        ))
    }
    fn delete_table(&self, _table_name: &str) -> Result<DeleteTableReply, DynamoError> {
        Err(DynamoError::new(
            DynamoErrorCode::InternalServerError,
            "unused",
        ))
    }
}

impl TablePort for BranchAwareMockBackend {
    fn put_item(&self, req: &PutItemReq) -> model::Result<PutItemResp> {
        let schema = branch_test_schema();
        let key = TableKey::from_item(&req.item, &schema.key_schema)?;
        self.main_rows
            .lock()
            .unwrap()
            .insert(row_key_id(&key), req.item.clone());
        Ok(PutItemResp { attributes: None })
    }
    fn get_item(&self, req: &GetItemReq) -> model::Result<GetItemResp> {
        Ok(GetItemResp {
            item: self
                .main_rows
                .lock()
                .unwrap()
                .get(&row_key_id(&req.key))
                .cloned(),
        })
    }
    fn update_item(&self, _req: &UpdateItemReq) -> model::Result<UpdateItemResp> {
        Ok(UpdateItemResp { attributes: None })
    }
    fn delete_item(&self, req: &DeleteItemReq) -> model::Result<DeleteItemResp> {
        self.main_rows.lock().unwrap().remove(&row_key_id(&req.key));
        Ok(DeleteItemResp { attributes: None })
    }
    fn query(&self, _req: &QueryReq) -> model::Result<QueryResp> {
        Ok(QueryResp {
            items: self.main_rows.lock().unwrap().values().cloned().collect(),
            last_evaluated_key: None,
            scanned_count: self.main_rows.lock().unwrap().len(),
        })
    }
    fn scan(&self, _req: &ScanReq) -> model::Result<ScanResp> {
        Ok(ScanResp {
            items: self.main_rows.lock().unwrap().values().cloned().collect(),
            last_evaluated_key: None,
            scanned_count: self.main_rows.lock().unwrap().len(),
        })
    }
    fn batch_get(
        &self,
        _req: &contracts::table::BatchGetReq,
    ) -> model::Result<contracts::table::BatchGetResp> {
        Err(model::Error::InvalidArgument("unused"))
    }
    fn batch_write(
        &self,
        _req: &contracts::table::BatchWriteReq,
    ) -> model::Result<contracts::table::BatchWriteResp> {
        Err(model::Error::InvalidArgument("unused"))
    }
    fn transact_write(
        &self,
        _req: &contracts::table::TransactWriteReq,
    ) -> model::Result<contracts::table::TransactWriteResp> {
        Err(model::Error::InvalidArgument("unused"))
    }
    fn prepare_transact_item(
        &self,
        _req: &contracts::table::PrepareTransactReq,
    ) -> model::Result<contracts::table::PrepareTransactResp> {
        Err(model::Error::InvalidArgument("unused"))
    }
    fn commit_transact(&self, _req: &contracts::table::CommitTransactReq) -> model::Result<()> {
        Ok(())
    }
    fn abort_transact(&self, _req: &contracts::table::AbortTransactReq) -> model::Result<()> {
        Ok(())
    }
    fn table_metrics(
        &self,
        table_id: TableId,
    ) -> model::Result<contracts::table::TableMetricsSnapshot> {
        Ok(contracts::table::TableMetricsSnapshot {
            table_id,
            ..Default::default()
        })
    }
}

impl VectorSearchPort for BranchAwareMockBackend {
    fn vector_query(&self, _req: &VectorQueryReq) -> model::Result<VectorQueryResp> {
        Ok(VectorQueryResp {
            hits: Vec::new(),
            probed_lists: 0,
        })
    }
    fn compact_vectors(&self, _req: &CompactVectorsReq) -> model::Result<CompactVectorsResp> {
        Ok(CompactVectorsResp {
            compacted_vectors: 0,
            segment_bytes: 0,
        })
    }
}

impl TableBranchPort for BranchAwareMockBackend {
    fn put_item_branch(
        &self,
        req: &PutItemReq,
        ctx: &TableBranchContext,
    ) -> Result<PutItemResp, DynamoError> {
        let br = ctx
            .branch_name
            .clone()
            .ok_or_else(|| DynamoError::validation("cannot write branch overlay on main"))?;
        let schema = branch_test_schema();
        let key = TableKey::from_item(&req.item, &schema.key_schema)
            .map_err(|e| DynamoError::validation(e.to_string()))?;
        self.branch_rows
            .lock()
            .unwrap()
            .insert((br, row_key_id(&key)), Some(req.item.clone()));
        Ok(PutItemResp { attributes: None })
    }

    fn get_item_branch(
        &self,
        req: &GetItemReq,
        ctx: &TableBranchContext,
    ) -> Result<GetItemResp, DynamoError> {
        Ok(GetItemResp {
            item: self.lookup_branch(&row_key_id(&req.key), ctx),
        })
    }

    fn update_item_branch(
        &self,
        _req: &UpdateItemReq,
        _ctx: &TableBranchContext,
    ) -> Result<UpdateItemResp, DynamoError> {
        Ok(UpdateItemResp { attributes: None })
    }

    fn delete_item_branch(
        &self,
        req: &DeleteItemReq,
        ctx: &TableBranchContext,
    ) -> Result<DeleteItemResp, DynamoError> {
        let br = ctx
            .branch_name
            .clone()
            .ok_or_else(|| DynamoError::validation("cannot write branch overlay on main"))?;
        self.branch_rows
            .lock()
            .unwrap()
            .insert((br, row_key_id(&req.key)), None);
        Ok(DeleteItemResp { attributes: None })
    }

    fn query_branch(
        &self,
        _req: &QueryReq,
        ctx: &TableBranchContext,
    ) -> Result<QueryResp, DynamoError> {
        let keys: Vec<String> = self.main_rows.lock().unwrap().keys().cloned().collect();
        let mut items = Vec::new();
        for k in keys {
            if let Some(it) = self.lookup_branch(&k, ctx) {
                items.push(it);
            }
        }
        if let Some(br) = &ctx.branch_name {
            for ((b, k), v) in self.branch_rows.lock().unwrap().iter() {
                if b == br
                    && !self.main_rows.lock().unwrap().contains_key(k)
                    && let Some(it) = v
                {
                    items.push(it.clone());
                }
            }
        }
        let scanned_count = items.len();
        Ok(QueryResp {
            items,
            last_evaluated_key: None,
            scanned_count,
        })
    }

    fn scan_branch(
        &self,
        req: &ScanReq,
        ctx: &TableBranchContext,
    ) -> Result<ScanResp, DynamoError> {
        let q = self.query_branch(
            &QueryReq {
                table_id: req.table_id,
                index_name: None,
                key_condition: contracts::table::KeyCondition {
                    expression: "pk = :pk".to_owned(),
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: BTreeMap::from([(
                        ":pk".to_owned(),
                        AttributeValue::S("p".to_owned()),
                    )]),
                },
                filter: None,
                projection_expr: None,
                consistent_read: false,
                scan_index_forward: true,
                limit: req.limit,
                exclusive_start_key: None,
            },
            ctx,
        )?;
        Ok(ScanResp {
            items: q.items,
            last_evaluated_key: q.last_evaluated_key,
            scanned_count: q.scanned_count,
        })
    }

    fn vector_query_branch(
        &self,
        _req: &VectorQueryReq,
        ctx: &TableBranchContext,
    ) -> Result<VectorQueryResp, DynamoError> {
        let items = self.scan_branch(
            &ScanReq {
                table_id: TableId(42),
                index_name: None,
                filter: None,
                projection_expr: None,
                consistent_read: false,
                segment: 0,
                total_segments: 1,
                limit: 32,
                exclusive_start_key: None,
            },
            ctx,
        )?;
        let schema = branch_test_schema();
        let hits = items
            .items
            .into_iter()
            .filter_map(|it| {
                let key = TableKey::from_item(&it, &schema.key_schema).ok()?;
                Some(VectorSearchHit {
                    key,
                    item: Some(it),
                    score: 0.1,
                })
            })
            .collect();
        Ok(VectorQueryResp {
            hits,
            probed_lists: 0,
        })
    }

    fn hybrid_query_branch(
        &self,
        req: &HybridQueryReq,
        ctx: &TableBranchContext,
    ) -> Result<HybridQueryResp, DynamoError> {
        let v = self.vector_query_branch(
            &VectorQueryReq {
                table_id: req.table_id,
                index_name: "vec-idx".to_owned(),
                partition_key: None,
                vector: vec![1.0, 0.0],
                top_k: req.top_k,
                nprobe: None,
                oversample: None,
                filter: None,
                consistent_read: false,
                include_vector: false,
                include_item: true,
            },
            ctx,
        )?;
        Ok(HybridQueryResp {
            items: v
                .hits
                .into_iter()
                .enumerate()
                .map(|(i, h)| HybridScoredItem {
                    key: h.key,
                    item: h.item,
                    score: 1.0 - (i as f32 * 0.1),
                    dense_rank: Some((i + 1) as u32),
                    sparse_rank: Some(1),
                })
                .collect(),
            plan: None,
        })
    }

    fn multi_vector_query_branch(
        &self,
        _req: &MultiVectorQueryReq,
        _ctx: &TableBranchContext,
    ) -> Result<MultiVectorQueryResp, DynamoError> {
        Ok(MultiVectorQueryResp {
            items: Vec::new(),
            plan: None,
        })
    }
}

impl PartitionExecutor for BranchAwareMockBackend {
    fn resolve_schema(&self, table_name: &str) -> Result<Arc<TableSchema>, DynamoError> {
        if table_name == "items" {
            Ok(Arc::new(branch_test_schema()))
        } else {
            Err(DynamoError::not_found("table not found"))
        }
    }
    fn resolve_schema_by_id(&self, _id: TableId) -> Result<Arc<TableSchema>, DynamoError> {
        Ok(Arc::new(branch_test_schema()))
    }
    fn directory(&self, id: TableId) -> Result<Arc<PartitionDirectorySnapshot>, DynamoError> {
        Ok(Arc::new(PartitionDirectorySnapshot {
            table_id: id,
            epoch: 1,
            partitions: vec![PartitionRange {
                id: PartitionId(1),
                table_id: id,
                start_key: Vec::new(),
                end_key: None,
                group_id: contracts::replication::ReplicaGroupId([1; 16]),
                epoch: 1,
            }],
        }))
    }
    fn refresh_directory(
        &self,
        id: TableId,
    ) -> Result<Arc<PartitionDirectorySnapshot>, DynamoError> {
        self.directory(id)
    }
    fn route_key(&self, id: TableId, _pk: &[u8]) -> Result<PartitionRange, DynamoError> {
        Ok(PartitionRange {
            id: PartitionId(1),
            table_id: id,
            start_key: Vec::new(),
            end_key: None,
            group_id: contracts::replication::ReplicaGroupId([1; 16]),
            epoch: 1,
        })
    }
    fn port_for_partition(
        &self,
        _id: TableId,
        _pid: PartitionId,
    ) -> Result<Arc<dyn TablePort>, DynamoError> {
        Ok(Arc::new(Self::default()))
    }
    fn primary_port(&self) -> Result<Arc<dyn TablePort>, DynamoError> {
        Err(DynamoError::new(
            DynamoErrorCode::InternalServerError,
            "unused",
        ))
    }
    fn branch_port(&self) -> Option<&dyn TableBranchPort> {
        Some(self)
    }
}

impl VectorGatewayBackend for BranchAwareMockBackend {
    fn vector_port_for_partition(
        &self,
        _id: TableId,
        _pid: PartitionId,
    ) -> Result<Arc<dyn VectorSearchPort>, DynamoError> {
        Ok(Arc::new(Self::default()))
    }
    fn primary_vector_port(&self) -> Result<Arc<dyn VectorSearchPort>, DynamoError> {
        Ok(Arc::new(Self::default()))
    }
    fn compact_vectors_cluster(
        &self,
        _req: &CompactVectorsReq,
    ) -> Result<CompactVectorsResp, DynamoError> {
        Ok(CompactVectorsResp {
            compacted_vectors: 0,
            segment_bytes: 0,
        })
    }
    fn branch_vector_port(&self) -> Option<&dyn TableBranchPort> {
        Some(self)
    }
}

#[test]
fn parse_branch_name_and_as_of_validation() {
    assert!(
        parse_table_branch_context(&json!({}), false)
            .unwrap()
            .is_none()
    );
    assert!(
        parse_table_branch_context(&json!({"BranchName": "main", "AsOfMs": "latest"}), false)
            .unwrap()
            .is_none()
    );
    let ctx = parse_table_branch_context(
        &json!({"branch_name": "feat-1", "as_of_ms": 1700000123000u64}),
        false,
    )
    .unwrap()
    .expect("context");
    assert_eq!(ctx.branch_name.as_deref(), Some("feat-1"));
    assert_eq!(ctx.as_of_ms, Some(1_700_000_123_000));

    assert!(parse_table_branch_context(&json!({"BranchName": "bad name"}), false).is_err());
    assert!(parse_table_branch_context(&json!({"AsOfMs": "abc"}), false).is_err());
    assert!(parse_table_branch_context(&json!({"AsOfMs": -5}), false).is_err());
    assert!(
        parse_table_branch_context(&json!({"BranchName": "feat-1", "AsOfMs": 100}), true).is_err()
    );
}

#[test]
fn gw_table_mapper_and_vector_branch_isolation() {
    let backend = Arc::new(BranchAwareMockBackend::default());
    backend.history_rows.lock().unwrap().push((
        1000,
        "String(\"p1\"):Some(Number(\"1\"))".to_owned(),
        BTreeMap::from([
            ("pk".to_owned(), AttributeValue::S("p1".to_owned())),
            ("sk".to_owned(), AttributeValue::N("1".to_owned())),
            ("val".to_owned(), AttributeValue::S("main-t1".to_owned())),
        ]),
    ));
    backend.main_rows.lock().unwrap().insert(
        "String(\"p1\"):Some(Number(\"1\"))".to_owned(),
        BTreeMap::from([
            ("pk".to_owned(), AttributeValue::S("p1".to_owned())),
            ("sk".to_owned(), AttributeValue::N("1".to_owned())),
            ("val".to_owned(), AttributeValue::S("main-live".to_owned())),
            ("emb".to_owned(), AttributeValue::V(vec![1.0, 0.0])),
            ("body".to_owned(), AttributeValue::S("main body".to_owned())),
        ]),
    );

    let admission =
        Arc::new(TableAdmissionController::new(64, 1024 * 1024, 1000, 1000, 10).unwrap());
    let coord = Arc::new(crate::coordinator_2pc::TransactCoordinator::new(
        Arc::clone(&backend) as _,
    ));

    // PutItem on feature branch stays isolated from main.
    dispatch_target(
        "DynamoDB_20120810.PutItem",
        &json!({
            "TableName": "items",
            "BranchName": "feat-x",
            "Item": {
                "pk": {"S": "p1"},
                "sk": {"N": "2"},
                "val": {"S": "branch-row"},
                "emb": {"V": [0.0, 1.0]},
                "body": {"S": "branch text"}
            }
        }),
        backend.as_ref(),
        backend.as_ref(),
        backend.as_ref(),
        &coord,
        &admission,
    )
    .expect("branch put");
    assert_eq!(backend.main_rows.lock().unwrap().len(), 1);

    // DeleteItem pk=1 on branch masks main row on branch GetItem / Scan / VectorSearch / HybridSearch.
    dispatch_target(
        "DynamoDB_20120810.DeleteItem",
        &json!({
            "TableName": "items",
            "BranchName": "feat-x",
            "Key": {"pk": {"S": "p1"}, "sk": {"N": "1"}}
        }),
        backend.as_ref(),
        backend.as_ref(),
        backend.as_ref(),
        &coord,
        &admission,
    )
    .expect("branch delete");

    let br_get = dispatch_target(
        "DynamoDB_20120810.GetItem",
        &json!({
            "TableName": "items",
            "BranchName": "feat-x",
            "Key": {"pk": {"S": "p1"}, "sk": {"N": "1"}}
        }),
        backend.as_ref(),
        backend.as_ref(),
        backend.as_ref(),
        &coord,
        &admission,
    )
    .expect("branch get deleted");
    assert!(br_get.get("Item").is_none());

    let br_scan = dispatch_target(
        "DynamoDB_20120810.Scan",
        &json!({ "TableName": "items", "branch_name": "feat-x" }),
        backend.as_ref(),
        backend.as_ref(),
        backend.as_ref(),
        &coord,
        &admission,
    )
    .expect("branch scan");
    assert_eq!(br_scan["Count"], 1);

    // Time-travel GetItem via AsOfMs returns historical v1.
    let hist_get = dispatch_target(
        "DynamoDB_20120810.GetItem",
        &json!({
            "TableName": "items",
            "AsOfMs": 1000,
            "Key": {"pk": {"S": "p1"}, "sk": {"N": "1"}}
        }),
        backend.as_ref(),
        backend.as_ref(),
        backend.as_ref(),
        &coord,
        &admission,
    )
    .expect("as_of get");
    assert_eq!(hist_get["Item"]["val"]["S"], "main-t1");

    // REST VectorSearch + HybridSearch route cleanly with branch_name.
    let vec_resp = handle_rest_vector_query(
        "items",
        &json!({
            "branch_name": "feat-x",
            "index_name": "vec-idx",
            "vector": [0.0, 1.0],
            "top_k": 5
        }),
        backend.as_ref(),
        backend.as_ref(),
        &admission,
    )
    .expect("branch rest vector query");
    assert_eq!(vec_resp["hits"].as_array().unwrap().len(), 1);

    let hyb_resp = vector_hybrid::handle_rest_hybrid_search(
        Some("items"),
        &json!({
            "branch_name": "feat-x",
            "dense_index": "vec-idx",
            "dense_vector": [0.0, 1.0],
            "sparse_index": "bm25-idx",
            "text_query": "branch",
            "fusion": {"Rrf": {"k": 60}},
            "top_k": 5
        }),
        backend.as_ref(),
        backend.as_ref(),
        &admission,
    )
    .expect("branch rest hybrid search");
    assert_eq!(hyb_resp["items"].as_array().unwrap().len(), 1);

    // Suppress unused warning on GatewayApp / StaticTableCredential if not instantiated directly here.
    let policies = BTreeMap::new();
    let _verifier = SigV4Verifier::new(
        "us-east-1".to_owned(),
        false,
        300,
        &[StaticTableCredential {
            access_key: "AK".into(),
            secret_key: "SK".into(),
            tables: vec!["items".into()],
            read: true,
            write: true,
            policy_json: None,
        }],
        &policies,
        None,
    )
    .unwrap();
    let _app = GatewayApp::new(
        Arc::clone(&backend) as _,
        Arc::clone(&backend) as _,
        Arc::clone(&backend) as _,
        admission,
        Arc::new(_verifier),
        1024 * 1024,
        Duration::from_secs(5),
    );
}
