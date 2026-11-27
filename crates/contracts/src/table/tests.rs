use super::*;
use crate::replication::ReplicaGroupId;
use std::{cmp::Ordering, collections::BTreeMap};

fn group(n: u8) -> ReplicaGroupId {
    ReplicaGroupId([n; 16])
}

fn sample_schema() -> TableSchema {
    TableSchema {
        id: TableId(42),
        name: "docs-embeddings.v1".to_owned(),
        key_schema: KeySchema {
            partition_key: KeyAttribute {
                name: "tenant_id".to_owned(),
                kind: AttributeType::String,
            },
            sort_key: Some(KeyAttribute {
                name: "doc_id".to_owned(),
                kind: AttributeType::Number,
            }),
        },
        lsis: vec![LocalSecondaryIndex {
            name: "by-created-at".to_owned(),
            sort_key: KeyAttribute {
                name: "created_at".to_owned(),
                kind: AttributeType::Number,
            },
            projection: Projection::KeysOnly,
        }],
        gsis: vec![GlobalSecondaryIndex {
            name: "by-category".to_owned(),
            key_schema: KeySchema {
                partition_key: KeyAttribute {
                    name: "category".to_owned(),
                    kind: AttributeType::String,
                },
                sort_key: None,
            },
            projection: Projection::Include(vec!["title".to_owned(), "score".to_owned()]),
        }],
        vector_indexes: vec![VectorIndexSpec {
            name: "embedding-cosine".to_owned(),
            vector_attr: "embedding".to_owned(),
            dimension: 4,
            metric: DistanceMetric::Cosine,
            quantization: QuantizationKind::RaBitQ4,
            nlist: 64,
        }],
        sparse_indexes: vec![SparseIndexSpec {
            name: "body-bm25".to_owned(),
            attribute: "body_sparse".to_owned(),
            metric: SparseMetric::Bm25 {
                k1_millis: 1200,
                b_millis: 750,
            },
            tokenizer: SparseTokenizerMode::UnicodeWordCjk2Gram,
        }],
        payload_indexes: vec![
            PayloadIndexSpec {
                name: "cat-kw".to_owned(),
                attribute: "category".to_owned(),
                field_type: PayloadFieldType::Keyword,
            },
            PayloadIndexSpec {
                name: "tag-set".to_owned(),
                attribute: "labels".to_owned(),
                field_type: PayloadFieldType::TagSet,
            },
        ],
        multi_vector_indexes: vec![MultiVectorIndexSpec {
            name: "colbert-mv".to_owned(),
            attribute: "token_vecs".to_owned(),
            dimensions: 4,
            metric: DistanceMetric::Dot,
            compression: VectorCompression::RaBitQ4,
        }],
        ttl: Some(TtlSpec {
            attr_name: "expires_at".to_owned(),
            enabled: true,
        }),
        throughput: ProvisionedThroughput {
            read_capacity_units: 100,
            write_capacity_units: 50,
        },
        created_at_ms: 1_700_000_000_000,
    }
}

fn sample_directory() -> PartitionDirectorySnapshot {
    PartitionDirectorySnapshot {
        table_id: TableId(42),
        epoch: 7,
        partitions: vec![
            PartitionRange {
                id: PartitionId(1),
                table_id: TableId(42),
                start_key: Vec::new(),
                end_key: Some(b"m".to_vec()),
                group_id: group(1),
                epoch: 7,
            },
            PartitionRange {
                id: PartitionId(2),
                table_id: TableId(42),
                start_key: b"m".to_vec(),
                end_key: Some(b"t".to_vec()),
                group_id: group(2),
                epoch: 7,
            },
            PartitionRange {
                id: PartitionId(3),
                table_id: TableId(42),
                start_key: b"t".to_vec(),
                end_key: None,
                group_id: group(3),
                epoch: 7,
            },
        ],
    }
}

fn sample_item() -> Item {
    BTreeMap::from([
        ("tenant_id".to_owned(), AttributeValue::S("acme".to_owned())),
        ("doc_id".to_owned(), AttributeValue::N("100.5".to_owned())),
        ("blob".to_owned(), AttributeValue::B(vec![1, 2, 3, 4])),
        ("active".to_owned(), AttributeValue::Bool(true)),
        ("empty".to_owned(), AttributeValue::Null),
        (
            "tags".to_owned(),
            AttributeValue::Ss(vec!["rust".to_owned(), "storage".to_owned()]),
        ),
        (
            "nums".to_owned(),
            AttributeValue::Ns(vec!["-1".to_owned(), "42.5".to_owned()]),
        ),
        (
            "bins".to_owned(),
            AttributeValue::Bs(vec![vec![0xaa], vec![0xbb]]),
        ),
        (
            "meta".to_owned(),
            AttributeValue::M(BTreeMap::from([(
                "nested".to_owned(),
                AttributeValue::L(vec![
                    AttributeValue::S("x".to_owned()),
                    AttributeValue::N("7".to_owned()),
                ]),
            )])),
        ),
        (
            "embedding".to_owned(),
            AttributeValue::V(vec![0.1, -0.25, 0.5, 0.75]),
        ),
        (
            "body_sparse".to_owned(),
            AttributeValue::SparseVector(vec![(1, 0.75), (42, 1.5)]),
        ),
        (
            "token_vecs".to_owned(),
            AttributeValue::MultiVector(vec![vec![0.1, 0.2, 0.3, 0.4], vec![0.5, 0.6, 0.7, 0.8]]),
        ),
    ])
}

#[test]
fn table_name_and_schema_validation_enforce_dynamodb_and_vector_rules() {
    assert!(TableName::parse("abc").is_ok());
    assert!(TableName::parse("a_b-c.123").is_ok());
    assert!(TableName::parse("ab").is_err());
    assert!(TableName::parse(&"a".repeat(256)).is_err());
    assert!(TableName::parse("bad/name").is_err());

    let schema = sample_schema();
    schema.validate().unwrap();

    let mut bad = schema.clone();
    bad.id = TableId(0);
    assert!(bad.validate().is_err());

    let mut bad = schema.clone();
    bad.key_schema.sort_key = None;
    assert!(bad.validate().is_err()); // LSI requires base sort key

    let mut bad = schema.clone();
    bad.lsis[0].sort_key.name = "tenant_id".to_owned();
    assert!(bad.validate().is_err()); // LSI sort key cannot reuse PK

    let mut bad = schema.clone();
    bad.gsis[0].name = "by-created-at".to_owned();
    assert!(bad.validate().is_err()); // duplicate index name across LSI/GSI

    let mut bad = schema.clone();
    bad.vector_indexes[0].vector_attr = "doc_id".to_owned();
    assert!(bad.validate().is_err()); // vector_attr collides with SK

    let mut bad = schema;
    bad.vector_indexes[0].dimension = 0;
    assert!(bad.validate().is_err());
}

#[test]
fn partition_directory_validation_and_binary_search_routing() {
    let dir = sample_directory();
    dir.validate().unwrap();

    assert_eq!(dir.locate(b"").unwrap().id, PartitionId(1));
    assert_eq!(dir.locate(b"alpha").unwrap().id, PartitionId(1));
    assert_eq!(dir.locate(b"l\xff").unwrap().id, PartitionId(1));
    assert_eq!(dir.locate(b"m").unwrap().id, PartitionId(2));
    assert_eq!(dir.locate(b"s").unwrap().id, PartitionId(2));
    assert_eq!(dir.locate(b"t").unwrap().id, PartitionId(3));
    assert_eq!(dir.locate(b"zzz").unwrap().id, PartitionId(3));

    // Gap rejection.
    let mut gapped = dir.clone();
    gapped.partitions[1].start_key = b"n".to_vec();
    assert!(gapped.validate().is_err());

    // Bounded tail rejection.
    let mut bounded = dir.clone();
    bounded.partitions[2].end_key = Some(b"z".to_vec());
    assert!(bounded.validate().is_err());

    // Non-empty head rejection.
    let mut non_empty_head = dir;
    non_empty_head.partitions[0].start_key = b"a".to_vec();
    assert!(non_empty_head.validate().is_err());
}

#[test]
fn attribute_value_depth_size_sets_and_vectors_are_bounded() {
    // Depth 32 (levels 0..=31) succeeds, 33 fails.
    let mut ok_nested = AttributeValue::Null;
    for _ in 0..31 {
        ok_nested = AttributeValue::L(vec![ok_nested]);
    }
    ok_nested.validate().unwrap();
    let too_deep = AttributeValue::L(vec![ok_nested]);
    assert!(too_deep.validate().is_err());

    // 400 KiB bound.
    let ok_bytes = AttributeValue::B(vec![0u8; MAX_ITEM_BYTES]);
    ok_bytes.validate().unwrap();
    let too_big = AttributeValue::B(vec![0u8; MAX_ITEM_BYTES + 1]);
    assert!(too_big.validate().is_err());

    // Non-finite vector elements rejected.
    assert!(AttributeValue::V(vec![1.0, f32::NAN]).validate().is_err());
    assert!(AttributeValue::V(vec![f32::INFINITY]).validate().is_err());

    // Duplicate number representations in Ns rejected.
    assert!(
        AttributeValue::Ns(vec!["10".to_owned(), "10.0".to_owned()])
            .validate()
            .is_err()
    );
    assert!(AttributeValue::Ss(vec![]).validate().is_err());
}

#[test]
fn canonical_number_and_composite_key_order_is_exact() {
    let ordered = [
        "-1000", "-100.5", "-10", "-9.9", "-1.23", "-1.2", "-0.001", "0", "0.001", "1.2", "1.23",
        "9.9", "10", "100.5", "1e5",
    ];
    let mut encoded = Vec::with_capacity(ordered.len());
    for raw in ordered {
        let mut buf = Vec::new();
        encode_canonical_number(raw, &mut buf).unwrap();
        encoded.push((raw, buf));
    }
    for win in encoded.windows(2) {
        let (a, a_bytes) = &win[0];
        let (b, b_bytes) = &win[1];
        assert_eq!(cmp_number_str(a, b).unwrap(), Ordering::Less, "{a} < {b}");
        assert!(a_bytes < b_bytes, "bytes order {a} < {b}");
    }

    assert_eq!(cmp_number_str("-0.0", "0").unwrap(), Ordering::Equal);
    assert_eq!(cmp_number_str("10.00", "1e1").unwrap(), Ordering::Equal);

    // Embedded null bytes preserve lexicographical order in composite keys.
    let k1 = TableKey {
        pk: KeyScalar::Binary(vec![0x01]),
        sk: Some(KeyScalar::Number("-2.5".to_owned())),
    };
    let k2 = TableKey {
        pk: KeyScalar::Binary(vec![0x01, 0x00]),
        sk: Some(KeyScalar::Number("-10".to_owned())),
    };
    assert!(k1.encode_composite_key().unwrap() < k2.encode_composite_key().unwrap());
}

#[test]
fn binary_wire_codecs_roundtrip_and_reject_corruption() {
    let schema = sample_schema();
    let dir = sample_directory();
    let item = sample_item();
    let attr = AttributeValue::M(item.clone());

    let attr_bytes = encode_attribute_value(&attr).unwrap();
    assert_eq!(decode_attribute_value(&attr_bytes).unwrap(), attr);

    let schema_bytes = encode_table_schema(&schema).unwrap();
    assert_eq!(decode_table_schema(&schema_bytes).unwrap(), schema);

    let range_bytes = encode_partition_range(&dir.partitions[1]).unwrap();
    assert_eq!(
        decode_partition_range(&range_bytes).unwrap(),
        dir.partitions[1]
    );

    let dir_bytes = encode_partition_directory(&dir).unwrap();
    assert_eq!(decode_partition_directory(&dir_bytes).unwrap(), dir);

    // Truncation at every prefix fails.
    for cut in 0..schema_bytes.len() {
        assert!(decode_table_schema(&schema_bytes[..cut]).is_err());
    }
    // Corrupt magic fails.
    let mut bad_magic = schema_bytes.clone();
    bad_magic[0] ^= 0xff;
    assert!(decode_table_schema(&bad_magic).is_err());
    // Wrong kind fails.
    assert!(decode_partition_directory(&schema_bytes).is_err());
    // Trailing byte fails.
    let mut trailing = schema_bytes.clone();
    trailing.push(0);
    assert!(decode_table_schema(&trailing).is_err());
}

#[test]
fn rpc_request_and_response_codecs_roundtrip_all_variants() {
    let item = sample_item();
    let key = TableKey {
        pk: KeyScalar::String("acme".to_owned()),
        sk: Some(KeyScalar::Number("100.5".to_owned())),
    };
    let expr = KeyCondition {
        expression: "#pk = :pk".to_owned(),
        expr_attr_names: BTreeMap::from([("#pk".to_owned(), "tenant_id".to_owned())]),
        expr_attr_values: BTreeMap::from([(
            ":pk".to_owned(),
            AttributeValue::S("acme".to_owned()),
        )]),
    };
    let cond = ConditionExpr {
        expression: "attribute_not_exists(doc_id)".to_owned(),
        expr_attr_names: BTreeMap::new(),
        expr_attr_values: BTreeMap::new(),
    };
    let filter = FilterExpr {
        expression: "#a = :t".to_owned(),
        expr_attr_names: BTreeMap::from([("#a".to_owned(), "active".to_owned())]),
        expr_attr_values: BTreeMap::from([(":t".to_owned(), AttributeValue::Bool(true))]),
    };
    let update = UpdateExpr {
        expression: "SET #a = :f".to_owned(),
        expr_attr_names: BTreeMap::from([("#a".to_owned(), "active".to_owned())]),
        expr_attr_values: BTreeMap::from([(":f".to_owned(), AttributeValue::Bool(false))]),
    };
    let tx_id = TransactId([0x5a; 16]);

    let requests = vec![
        TableRpcRequest::PutItem(PutItemReq {
            table_id: TableId(42),
            item: item.clone(),
            condition: Some(cond.clone()),
            return_values: ReturnValues::AllOld,
        }),
        TableRpcRequest::GetItem(GetItemReq {
            table_id: TableId(42),
            key: key.clone(),
            consistent_read: true,
            projection_expr: Some("tenant_id, doc_id".to_owned()),
            expr_attr_names: BTreeMap::new(),
        }),
        TableRpcRequest::UpdateItem(UpdateItemReq {
            table_id: TableId(42),
            key: key.clone(),
            update: update.clone(),
            condition: Some(cond.clone()),
            return_values: ReturnValues::UpdatedNew,
        }),
        TableRpcRequest::DeleteItem(DeleteItemReq {
            table_id: TableId(42),
            key: key.clone(),
            condition: None,
            return_values: ReturnValues::None,
        }),
        TableRpcRequest::Query(QueryReq {
            table_id: TableId(42),
            index_name: Some("by-created-at".to_owned()),
            key_condition: expr,
            filter: Some(filter.clone()),
            projection_expr: None,
            consistent_read: true,
            scan_index_forward: false,
            limit: 50,
            exclusive_start_key: Some(key.clone()),
        }),
        TableRpcRequest::Scan(ScanReq {
            table_id: TableId(42),
            index_name: None,
            filter: Some(filter.clone()),
            projection_expr: None,
            consistent_read: false,
            segment: 1,
            total_segments: 4,
            limit: 100,
            exclusive_start_key: None,
        }),
        TableRpcRequest::BatchGet(BatchGetReq {
            tables: vec![BatchGetTableKeys {
                table_id: TableId(42),
                keys: vec![key.clone()],
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            }],
        }),
        TableRpcRequest::BatchWrite(BatchWriteReq {
            tables: vec![BatchWriteTableOps {
                table_id: TableId(42),
                ops: vec![
                    BatchWriteOp::Put(item.clone()),
                    BatchWriteOp::Delete(key.clone()),
                ],
            }],
        }),
        TableRpcRequest::TransactWrite(TransactWriteReq {
            client_request_token: Some("tok-123".to_owned()),
            items: vec![
                TransactWriteAction::ConditionCheck {
                    table_id: TableId(42),
                    key: key.clone(),
                    condition: cond.clone(),
                },
                TransactWriteAction::Put {
                    table_id: TableId(42),
                    item: item.clone(),
                    condition: None,
                },
                TransactWriteAction::Update {
                    table_id: TableId(42),
                    key: key.clone(),
                    update,
                    condition: None,
                },
                TransactWriteAction::Delete {
                    table_id: TableId(42),
                    key: key.clone(),
                    condition: Some(cond.clone()),
                },
            ],
        }),
        TableRpcRequest::PrepareTransact(PrepareTransactReq {
            tx_id,
            partition_id: PartitionId(1),
            action: TransactWriteAction::Delete {
                table_id: TableId(42),
                key: key.clone(),
                condition: Some(cond),
            },
        }),
        TableRpcRequest::CommitTransact(CommitTransactReq {
            tx_id,
            partition_id: PartitionId(1),
        }),
        TableRpcRequest::AbortTransact(AbortTransactReq {
            tx_id,
            partition_id: PartitionId(1),
        }),
        TableRpcRequest::VectorQuery(VectorQueryReq {
            table_id: TableId(42),
            index_name: "embedding-cosine".to_owned(),
            partition_key: Some(AttributeValue::S("acme".to_owned())),
            vector: vec![0.1, 0.2, 0.3, 0.4],
            top_k: 10,
            nprobe: Some(8),
            oversample: Some(4),
            filter: Some(filter),
            consistent_read: true,
            include_vector: false,
            include_item: true,
        }),
        TableRpcRequest::CompactVectors(CompactVectorsReq {
            table_id: TableId(42),
            index_name: "embedding-cosine".to_owned(),
            partition_id: Some(PartitionId(2)),
        }),
        TableRpcRequest::GetTableSchema(TableId(42)),
        TableRpcRequest::GetTableSchemaByName(TableName::parse("docs-embeddings.v1").unwrap()),
        TableRpcRequest::GetDirectory(TableId(42)),
        TableRpcRequest::RouteKey {
            table_id: TableId(42),
            pk_bytes: b"acme".to_vec(),
        },
        TableRpcRequest::PollCdc(PollCdcReq {
            table_id: TableId(42),
            partition_id: PartitionId(1),
            after_sequence: 10,
            limit: 128,
        }),
        TableRpcRequest::AckCdc(AckCdcReq {
            table_id: TableId(42),
            partition_id: PartitionId(1),
            up_to_sequence: 138,
        }),
        TableRpcRequest::GetMetrics(TableId(42)),
        TableRpcRequest::HybridQuery(HybridQueryReq {
            table_id: TableId(42),
            dense_index: Some("embedding-cosine".to_owned()),
            dense_vector: Some(vec![0.1, 0.2, 0.3, 0.4]),
            sparse_index: Some("body-bm25".to_owned()),
            sparse_vector: Some(vec![(3, 0.5), (10, 1.25)]),
            text_query: None,
            fusion: FusionStrategy::Rrf { k: 60 },
            payload_filter: Some(PayloadPredicate::And(vec![
                PayloadPredicate::Eq {
                    attribute: "category".to_owned(),
                    value: PayloadValue::Keyword("storage".to_owned()),
                },
                PayloadPredicate::Range {
                    attribute: "price".to_owned(),
                    min: Some(10.0),
                    max: Some(99.5),
                },
                PayloadPredicate::TagContainsAny {
                    attribute: "labels".to_owned(),
                    tags: vec!["rust".to_owned(), "nvme".to_owned()],
                },
            ])),
            top_k: 10,
            nprobe: Some(8),
            ef_search: Some(64),
            consistent_read: false,
            include_item: true,
            explain: true,
        }),
        TableRpcRequest::MultiVectorQuery(MultiVectorQueryReq {
            table_id: TableId(42),
            index_name: "colbert-mv".to_owned(),
            query_vectors: vec![vec![0.1, 0.2, 0.3, 0.4], vec![0.4, 0.3, 0.2, 0.1]],
            payload_filter: Some(PayloadPredicate::BoolEq {
                attribute: "active".to_owned(),
                value: true,
            }),
            top_k: 5,
            consistent_read: true,
            include_item: true,
            explain: true,
        }),
    ];

    for req in requests {
        let encoded = encode_rpc_request(&req).unwrap();
        assert_eq!(&encoded[..6], TABLE_WIRE_MAGIC);
        assert_eq!(decode_rpc_request(&encoded).unwrap(), req);
    }

    let responses = vec![
        TableRpcResponse::PutItem(PutItemResp {
            attributes: Some(item.clone()),
        }),
        TableRpcResponse::GetItem(GetItemResp {
            item: Some(item.clone()),
        }),
        TableRpcResponse::UpdateItem(UpdateItemResp { attributes: None }),
        TableRpcResponse::DeleteItem(DeleteItemResp { attributes: None }),
        TableRpcResponse::Query(QueryResp {
            items: vec![item.clone()],
            last_evaluated_key: Some(key.clone()),
            scanned_count: 3,
        }),
        TableRpcResponse::Scan(ScanResp {
            items: vec![item.clone()],
            last_evaluated_key: None,
            scanned_count: 1,
        }),
        TableRpcResponse::BatchGet(BatchGetResp {
            tables: vec![BatchGetTableItems {
                table_id: TableId(42),
                items: vec![item.clone()],
                unprocessed_keys: vec![key.clone()],
            }],
        }),
        TableRpcResponse::BatchWrite(BatchWriteResp {
            unprocessed: vec![],
        }),
        TableRpcResponse::TransactWrite(TransactWriteResp {
            committed_at_ms: 9_999,
        }),
        TableRpcResponse::PrepareTransact(PrepareTransactResp { prepared: true }),
        TableRpcResponse::Ack,
        TableRpcResponse::VectorQuery(VectorQueryResp {
            hits: vec![VectorSearchHit {
                key: key.clone(),
                item: Some(item.clone()),
                score: 0.987,
            }],
            probed_lists: 8,
        }),
        TableRpcResponse::CompactVectors(CompactVectorsResp {
            compacted_vectors: 1024,
            segment_bytes: 65_536,
        }),
        TableRpcResponse::TableSchema(sample_schema()),
        TableRpcResponse::DirectorySnapshot(sample_directory()),
        TableRpcResponse::PartitionRange(sample_directory().partitions[0].clone()),
        TableRpcResponse::PollCdc(PollCdcResp {
            records: vec![TableStreamRecord {
                table_id: TableId(42),
                partition_id: PartitionId(1),
                sequence: 11,
                timestamp_ms: 1_700_000_000_123,
                kind: CdcEventKind::Insert,
                key,
                old_image: None,
                new_image: Some(item),
            }],
            high_watermark: 11,
        }),
        TableRpcResponse::Metrics(TableMetricsSnapshot {
            table_id: TableId(42),
            item_count: 100,
            total_bytes: 8192,
            read_ops_total: 500,
            write_ops_total: 120,
            vector_queries_total: 42,
            cdc_events_pending: 3,
            captured_at_ms: 1_700_000_001_000,
        }),
        TableRpcResponse::HybridQuery(HybridQueryResp {
            items: vec![HybridScoredItem {
                key: TableKey {
                    pk: KeyScalar::String("acme".to_owned()),
                    sk: Some(KeyScalar::Number("100.5".to_owned())),
                },
                item: Some(sample_item()),
                score: 0.912,
                dense_rank: Some(1),
                sparse_rank: Some(3),
            }],
            plan: Some(QueryPlanInfo {
                execution_path: ExecutionPath::HybridRrf,
                estimated_candidates: 120,
                selectivity_bps: 420,
            }),
        }),
        TableRpcResponse::MultiVectorQuery(MultiVectorQueryResp {
            items: vec![ScoredTableItem {
                key: TableKey {
                    pk: KeyScalar::String("acme".to_owned()),
                    sk: Some(KeyScalar::Number("100.5".to_owned())),
                },
                item: Some(sample_item()),
                score: 1.85,
            }],
            plan: Some(QueryPlanInfo {
                execution_path: ExecutionPath::MultiVectorMaxSim,
                estimated_candidates: 64,
                selectivity_bps: 10_000,
            }),
        }),
    ];

    for resp in responses {
        let encoded = encode_rpc_response(&resp).unwrap();
        assert_eq!(&encoded[..6], TABLE_WIRE_MAGIC);
        assert_eq!(decode_rpc_response(&encoded).unwrap(), resp);
    }
}

#[test]
fn request_bounds_and_port_object_safety_hold() {
    let bad_scan = ScanReq {
        table_id: TableId(1),
        index_name: None,
        filter: None,
        projection_expr: None,
        consistent_read: false,
        segment: 4,
        total_segments: 4,
        limit: 10,
        exclusive_start_key: None,
    };
    assert!(bad_scan.validate().is_err());

    let bad_vec = VectorQueryReq {
        table_id: TableId(1),
        index_name: "vec-idx".to_owned(),
        partition_key: None,
        vector: vec![0.1, f32::NAN],
        top_k: 10,
        nprobe: None,
        oversample: None,
        filter: None,
        consistent_read: false,
        include_vector: false,
        include_item: true,
    };
    assert!(bad_vec.validate().is_err());

    let mut direct_item_buf = Vec::new();
    super::encode_item_into(&sample_item(), &mut direct_item_buf).unwrap();
    let wrapped_item_buf = encode_attribute_value(&AttributeValue::M(sample_item())).unwrap();
    assert_eq!(direct_item_buf, wrapped_item_buf);

    let act = TransactWriteAction::Put {
        table_id: TableId(42),
        item: sample_item(),
        condition: None,
    };
    let mut act_buf = Vec::new();
    super::encode_transact_action_into(&act, &mut act_buf).unwrap();
    assert_eq!(super::decode_transact_action(&act_buf).unwrap(), act);

    fn _assert_object_safe(
        _: &dyn TablePort,
        _: &dyn VectorSearchPort,
        _: &dyn PartitionDirectoryPort,
        _: &dyn StreamConsumerPort,
    ) {
    }
}

#[test]
fn sparse_and_multi_vector_json_and_validation_bounds_hold() {
    // SparseVector JSON wire tag "SV"
    let sv = AttributeValue::SparseVector(vec![(2, 0.5), (9, 1.25)]);
    let sv_json = serde_json::to_string(&sv).unwrap();
    assert_eq!(sv_json, r#"{"SV":[[2,0.5],[9,1.25]]}"#);
    assert_eq!(
        serde_json::from_str::<AttributeValue>(&sv_json).unwrap(),
        sv
    );
    sv.validate().unwrap();

    // Unsorted / duplicate term IDs and non-positive or non-finite weights fail.
    assert!(
        AttributeValue::SparseVector(vec![(5, 1.0), (5, 2.0)])
            .validate()
            .is_err()
    );
    assert!(
        AttributeValue::SparseVector(vec![(5, 1.0), (3, 2.0)])
            .validate()
            .is_err()
    );
    assert!(
        AttributeValue::SparseVector(vec![(1, 0.0)])
            .validate()
            .is_err()
    );
    assert!(
        AttributeValue::SparseVector(vec![(1, -0.1)])
            .validate()
            .is_err()
    );
    assert!(
        AttributeValue::SparseVector(vec![(1, f32::NAN)])
            .validate()
            .is_err()
    );

    // MultiVector JSON wire tag "MV"
    let mv = AttributeValue::MultiVector(vec![vec![0.25, -0.5], vec![1.0, 0.0]]);
    let mv_json = serde_json::to_string(&mv).unwrap();
    assert_eq!(mv_json, r#"{"MV":[[0.25,-0.5],[1.0,0.0]]}"#);
    assert_eq!(
        serde_json::from_str::<AttributeValue>(&mv_json).unwrap(),
        mv
    );
    mv.validate().unwrap();

    // Empty, mismatched dims, zero dim, or non-finite values fail.
    assert!(AttributeValue::MultiVector(vec![]).validate().is_err());
    assert!(
        AttributeValue::MultiVector(vec![vec![]])
            .validate()
            .is_err()
    );
    assert!(
        AttributeValue::MultiVector(vec![vec![1.0, 2.0], vec![1.0]])
            .validate()
            .is_err()
    );
    assert!(
        AttributeValue::MultiVector(vec![vec![1.0, f32::INFINITY]])
            .validate()
            .is_err()
    );

    // Schema index validation: duplicate names & dimension bounds & primary key collision.
    let mut bad_dup = sample_schema();
    bad_dup.sparse_indexes[0].name = "embedding-cosine".to_owned();
    assert!(bad_dup.validate().is_err());

    let mut bad_mv_dim = sample_schema();
    bad_mv_dim.multi_vector_indexes[0].dimensions = 4097;
    assert!(bad_mv_dim.validate().is_err());

    let mut bad_bm25 = sample_schema();
    bad_bm25.sparse_indexes[0].metric = SparseMetric::Bm25 {
        k1_millis: 1200,
        b_millis: 1001,
    };
    assert!(bad_bm25.validate().is_err());

    let mut bad_pk_collision = sample_schema();
    bad_pk_collision.multi_vector_indexes[0].attribute = "tenant_id".to_owned();
    assert!(bad_pk_collision.validate().is_err());

    // Hybrid & MultiVector request validation.
    let bad_hybrid = HybridQueryReq {
        table_id: TableId(1),
        dense_index: None,
        dense_vector: None,
        sparse_index: None,
        sparse_vector: None,
        text_query: None,
        fusion: FusionStrategy::WeightedLinear {
            dense_weight: 0.0,
            sparse_weight: 0.0,
        },
        payload_filter: Some(PayloadPredicate::Range {
            attribute: "score".to_owned(),
            min: Some(10.0),
            max: Some(5.0),
        }),
        top_k: 10,
        nprobe: None,
        ef_search: None,
        consistent_read: false,
        include_item: true,
        explain: false,
    };
    assert!(bad_hybrid.validate().is_err());
}
