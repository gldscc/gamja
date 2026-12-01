use super::*;
use crate::replication::ReplicaGroupId;
use serde::de::DeserializeOwned;
use std::{cmp::Ordering, collections::BTreeMap};

fn s(v: &str) -> String {
    v.to_owned()
}
fn j<T: DeserializeOwned>(raw: &str) -> T {
    serde_json::from_str(raw).unwrap()
}

fn sample_schema() -> TableSchema {
    j(r#"{
        "id":42,"name":"docs-embeddings.v1",
        "key_schema":{"partition_key":{"name":"tenant_id","kind":"String"},"sort_key":{"name":"doc_id","kind":"Number"}},
        "lsis":[{"name":"by-created-at","sort_key":{"name":"created_at","kind":"Number"},"projection":"KeysOnly"}],
        "gsis":[{"name":"by-category","key_schema":{"partition_key":{"name":"category","kind":"String"},"sort_key":null},"projection":{"Include":["title","score"]}}],
        "vector_indexes":[{"name":"embedding-cosine","vector_attr":"embedding","dimension":4,"metric":"Cosine","quantization":"RaBitQ4","nlist":64}],
        "sparse_indexes":[{"name":"body-bm25","attribute":"body_sparse","metric":{"Bm25":{"k1_millis":1200,"b_millis":750}},"tokenizer":"UnicodeWordCjk2Gram"}],
        "payload_indexes":[{"name":"cat-kw","attribute":"category","field_type":"Keyword"},{"name":"tag-set","attribute":"labels","field_type":"TagSet"}],
        "multi_vector_indexes":[{"name":"colbert-mv","attribute":"token_vecs","dimensions":4,"metric":"Dot","compression":"RaBitQ4"}],
        "ttl":{"attr_name":"expires_at","enabled":true},
        "throughput":{"read_capacity_units":100,"write_capacity_units":50},"created_at_ms":1700000000000
    }"#)
}

fn sample_directory() -> PartitionDirectorySnapshot {
    let pr = |id, start: &[u8], end: Option<&[u8]>| PartitionRange {
        id: PartitionId(id),
        table_id: TableId(42),
        start_key: start.to_vec(),
        end_key: end.map(<[u8]>::to_vec),
        group_id: ReplicaGroupId([id as u8; 16]),
        epoch: 7,
    };
    PartitionDirectorySnapshot {
        table_id: TableId(42),
        epoch: 7,
        partitions: vec![
            pr(1, b"", Some(b"m")),
            pr(2, b"m", Some(b"t")),
            pr(3, b"t", None),
        ],
    }
}

fn sample_item() -> Item {
    use AttributeValue::*;
    BTreeMap::from([
        (s("tenant_id"), S(s("acme"))),
        (s("doc_id"), N(s("100.5"))),
        (s("blob"), B(vec![1, 2, 3, 4])),
        (s("active"), Bool(true)),
        (s("empty"), Null),
        (s("tags"), Ss(vec![s("rust"), s("storage")])),
        (s("nums"), Ns(vec![s("-1"), s("42.5")])),
        (s("bins"), Bs(vec![vec![0xaa], vec![0xbb]])),
        (
            s("meta"),
            M(BTreeMap::from([(
                s("nested"),
                L(vec![S(s("x")), N(s("7"))]),
            )])),
        ),
        (s("embedding"), V(vec![0.1, -0.25, 0.5, 0.75])),
        (s("body_sparse"), SparseVector(vec![(1, 0.75), (42, 1.5)])),
        (
            s("token_vecs"),
            MultiVector(vec![vec![0.1, 0.2, 0.3, 0.4], vec![0.5, 0.6, 0.7, 0.8]]),
        ),
    ])
}

#[test]
fn table_name_schema_directory_and_attribute_validation() {
    assert!(
        ["abc", "a_b-c.123"]
            .into_iter()
            .all(|n| TableName::parse(n).is_ok())
    );
    let long = "a".repeat(256);
    assert!(
        ["ab", long.as_str(), "bad/name"]
            .into_iter()
            .all(|n| TableName::parse(n).is_err())
    );

    let schema = sample_schema();
    schema.validate().unwrap();
    let bad_schema: [fn(&mut TableSchema); 10] = [
        |t| t.id = TableId(0),
        |t| t.key_schema.sort_key = None,
        |t| t.lsis[0].sort_key.name = s("tenant_id"),
        |t| t.gsis[0].name = s("by-created-at"),
        |t| t.vector_indexes[0].vector_attr = s("doc_id"),
        |t| t.vector_indexes[0].dimension = 0,
        |t| t.sparse_indexes[0].name = s("embedding-cosine"),
        |t| t.multi_vector_indexes[0].dimensions = 4097,
        |t| {
            t.sparse_indexes[0].metric = SparseMetric::Bm25 {
                k1_millis: 1200,
                b_millis: 1001,
            }
        },
        |t| t.multi_vector_indexes[0].attribute = s("tenant_id"),
    ];
    for m in bad_schema {
        let mut bad = schema.clone();
        m(&mut bad);
        assert!(bad.validate().is_err());
    }

    let dir = sample_directory();
    dir.validate().unwrap();
    for (k, pid) in [
        (&b""[..], 1),
        (b"alpha", 1),
        (b"l\xff", 1),
        (b"m", 2),
        (b"s", 2),
        (b"t", 3),
        (b"zzz", 3),
    ] {
        assert_eq!(dir.locate(k).unwrap().id, PartitionId(pid));
    }
    let bad_dir: [fn(&mut PartitionDirectorySnapshot); 3] = [
        |d| d.partitions[1].start_key = b"n".to_vec(),
        |d| d.partitions[2].end_key = Some(b"z".to_vec()),
        |d| d.partitions[0].start_key = b"a".to_vec(),
    ];
    for m in bad_dir {
        let mut bad = dir.clone();
        m(&mut bad);
        assert!(bad.validate().is_err());
    }

    use AttributeValue::*;
    let mut nested = Null;
    for _ in 0..31 {
        nested = L(vec![nested]);
    }
    nested.validate().unwrap();
    assert!(L(vec![nested]).validate().is_err());
    B(vec![0u8; MAX_ITEM_BYTES]).validate().unwrap();
    assert!(B(vec![0u8; MAX_ITEM_BYTES + 1]).validate().is_err());

    let sv = SparseVector(vec![(2, 0.5), (9, 1.25)]);
    let mv = MultiVector(vec![vec![0.25, -0.5], vec![1.0, 0.0]]);
    for (val, exp) in [
        (&sv, r#"{"SV":[[2,0.5],[9,1.25]]}"#),
        (&mv, r#"{"MV":[[0.25,-0.5],[1.0,0.0]]}"#),
    ] {
        let enc = serde_json::to_string(val).unwrap();
        assert_eq!(enc, exp);
        assert_eq!(&j::<AttributeValue>(&enc), val);
        val.validate().unwrap();
    }
    for inv in [
        V(vec![1.0, f32::NAN]),
        V(vec![f32::INFINITY]),
        Ns(vec![s("10"), s("10.0")]),
        Ss(vec![]),
        SparseVector(vec![(5, 1.0), (5, 2.0)]),
        SparseVector(vec![(5, 1.0), (3, 2.0)]),
        SparseVector(vec![(1, 0.0)]),
        SparseVector(vec![(1, -0.1)]),
        SparseVector(vec![(1, f32::NAN)]),
        MultiVector(vec![]),
        MultiVector(vec![vec![]]),
        MultiVector(vec![vec![1.0, 2.0], vec![1.0]]),
        MultiVector(vec![vec![1.0, f32::INFINITY]]),
    ] {
        assert!(inv.validate().is_err());
    }

    let ordered = [
        "-1000", "-100.5", "-10", "-9.9", "-1.23", "-1.2", "-0.001", "0", "0.001", "1.2", "1.23",
        "9.9", "10", "100.5", "1e5",
    ];
    let encoded: Vec<_> = ordered
        .iter()
        .map(|&r| {
            let mut b = Vec::new();
            encode_canonical_number(r, &mut b).unwrap();
            (r, b)
        })
        .collect();
    for w in encoded.windows(2) {
        assert!(cmp_number_str(w[0].0, w[1].0).unwrap() == Ordering::Less && w[0].1 < w[1].1);
    }
    assert_eq!(cmp_number_str("-0.0", "0").unwrap(), Ordering::Equal);
    assert_eq!(cmp_number_str("10.00", "1e1").unwrap(), Ordering::Equal);
    let k1 = TableKey {
        pk: KeyScalar::Binary(vec![1]),
        sk: Some(KeyScalar::Number(s("-2.5"))),
    };
    let k2 = TableKey {
        pk: KeyScalar::Binary(vec![1, 0]),
        sk: Some(KeyScalar::Number(s("-10"))),
    };
    assert!(k1.encode_composite_key().unwrap() < k2.encode_composite_key().unwrap());
}

#[test]
fn binary_wire_and_rpc_codecs_roundtrip_all_variants() {
    let (schema, dir, item) = (sample_schema(), sample_directory(), sample_item());
    let attr = AttributeValue::M(item.clone());
    assert_eq!(
        decode_attribute_value(&encode_attribute_value(&attr).unwrap()).unwrap(),
        attr
    );
    let sb = encode_table_schema(&schema).unwrap();
    assert_eq!(decode_table_schema(&sb).unwrap(), schema);
    assert_eq!(
        decode_partition_range(&encode_partition_range(&dir.partitions[1]).unwrap()).unwrap(),
        dir.partitions[1]
    );
    assert_eq!(
        decode_partition_directory(&encode_partition_directory(&dir).unwrap()).unwrap(),
        dir
    );
    for cut in 0..sb.len() {
        assert!(decode_table_schema(&sb[..cut]).is_err());
    }
    let (mut bad_m, mut trail) = (sb.clone(), sb.clone());
    bad_m[0] ^= 0xff;
    trail.push(0);
    assert!(
        decode_table_schema(&bad_m).is_err()
            && decode_partition_directory(&sb).is_err()
            && decode_table_schema(&trail).is_err()
    );

    let mut buf = Vec::new();
    super::encode_item_into(&item, &mut buf).unwrap();
    assert_eq!(buf, encode_attribute_value(&attr).unwrap());
    let act = TransactWriteAction::Put {
        table_id: TableId(42),
        item: item.clone(),
        condition: None,
    };
    buf.clear();
    super::encode_transact_action_into(&act, &mut buf).unwrap();
    assert_eq!(super::decode_transact_action(&buf).unwrap(), act);

    let (tid, tx_id, pid) = (TableId(42), TransactId([0x5a; 16]), PartitionId(1));
    let key = TableKey {
        pk: KeyScalar::String(s("acme")),
        sk: Some(KeyScalar::Number(s("100.5"))),
    };
    let cond = ConditionExpr {
        expression: s("attribute_not_exists(doc_id)"),
        expr_attr_names: BTreeMap::new(),
        expr_attr_values: BTreeMap::new(),
    };
    let filter = FilterExpr {
        expression: s("#a = :t"),
        expr_attr_names: BTreeMap::from([(s("#a"), s("active"))]),
        expr_attr_values: BTreeMap::from([(s(":t"), AttributeValue::Bool(true))]),
    };
    let update = UpdateExpr {
        expression: s("SET #a = :f"),
        expr_attr_names: BTreeMap::from([(s("#a"), s("active"))]),
        expr_attr_values: BTreeMap::from([(s(":f"), AttributeValue::Bool(false))]),
    };

    let requests = vec![
        TableRpcRequest::PutItem(PutItemReq {
            table_id: tid,
            item: item.clone(),
            condition: Some(cond.clone()),
            return_values: ReturnValues::AllOld,
        }),
        TableRpcRequest::GetItem(GetItemReq {
            table_id: tid,
            key: key.clone(),
            consistent_read: true,
            projection_expr: Some(s("tenant_id, doc_id")),
            expr_attr_names: BTreeMap::new(),
        }),
        TableRpcRequest::UpdateItem(UpdateItemReq {
            table_id: tid,
            key: key.clone(),
            update: update.clone(),
            condition: Some(cond.clone()),
            return_values: ReturnValues::UpdatedNew,
        }),
        TableRpcRequest::DeleteItem(DeleteItemReq {
            table_id: tid,
            key: key.clone(),
            condition: None,
            return_values: ReturnValues::None,
        }),
        TableRpcRequest::Query(j(
            r##"{"table_id":42,"index_name":"by-created-at","key_condition":{"expression":"#pk = :pk","expr_attr_names":{"#pk":"tenant_id"},"expr_attr_values":{":pk":{"S":"acme"}}},"filter":{"expression":"#a = :t","expr_attr_names":{"#a":"active"},"expr_attr_values":{":t":{"Bool":true}}},"projection_expr":null,"consistent_read":true,"scan_index_forward":false,"limit":50,"exclusive_start_key":{"pk":{"String":"acme"},"sk":{"Number":"100.5"}}}"##,
        )),
        TableRpcRequest::Scan(j(
            r##"{"table_id":42,"index_name":null,"filter":{"expression":"#a = :t","expr_attr_names":{"#a":"active"},"expr_attr_values":{":t":{"Bool":true}}},"projection_expr":null,"consistent_read":false,"segment":1,"total_segments":4,"limit":100,"exclusive_start_key":null}"##,
        )),
        TableRpcRequest::BatchGet(BatchGetReq {
            tables: vec![BatchGetTableKeys {
                table_id: tid,
                keys: vec![key.clone()],
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            }],
        }),
        TableRpcRequest::BatchWrite(BatchWriteReq {
            tables: vec![BatchWriteTableOps {
                table_id: tid,
                ops: vec![
                    BatchWriteOp::Put(item.clone()),
                    BatchWriteOp::Delete(key.clone()),
                ],
            }],
        }),
        TableRpcRequest::TransactWrite(TransactWriteReq {
            client_request_token: Some(s("tok-123")),
            items: vec![
                TransactWriteAction::ConditionCheck {
                    table_id: tid,
                    key: key.clone(),
                    condition: cond.clone(),
                },
                TransactWriteAction::Put {
                    table_id: tid,
                    item: item.clone(),
                    condition: None,
                },
                TransactWriteAction::Update {
                    table_id: tid,
                    key: key.clone(),
                    update,
                    condition: None,
                },
                TransactWriteAction::Delete {
                    table_id: tid,
                    key: key.clone(),
                    condition: Some(cond.clone()),
                },
            ],
        }),
        TableRpcRequest::PrepareTransact(PrepareTransactReq {
            tx_id,
            partition_id: pid,
            action: TransactWriteAction::Delete {
                table_id: tid,
                key: key.clone(),
                condition: Some(cond),
            },
        }),
        TableRpcRequest::CommitTransact(CommitTransactReq {
            tx_id,
            partition_id: pid,
        }),
        TableRpcRequest::AbortTransact(AbortTransactReq {
            tx_id,
            partition_id: pid,
        }),
        TableRpcRequest::VectorQuery(VectorQueryReq {
            table_id: tid,
            index_name: s("embedding-cosine"),
            partition_key: Some(AttributeValue::S(s("acme"))),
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
            table_id: tid,
            index_name: s("embedding-cosine"),
            partition_id: Some(PartitionId(2)),
        }),
        TableRpcRequest::GetTableSchema(tid),
        TableRpcRequest::GetTableSchemaByName(TableName::parse("docs-embeddings.v1").unwrap()),
        TableRpcRequest::GetDirectory(tid),
        TableRpcRequest::RouteKey {
            table_id: tid,
            pk_bytes: b"acme".to_vec(),
        },
        TableRpcRequest::PollCdc(PollCdcReq {
            table_id: tid,
            partition_id: pid,
            after_sequence: 10,
            limit: 128,
        }),
        TableRpcRequest::AckCdc(AckCdcReq {
            table_id: tid,
            partition_id: pid,
            up_to_sequence: 138,
        }),
        TableRpcRequest::GetMetrics(tid),
        TableRpcRequest::HybridQuery(j(
            r#"{"table_id":42,"dense_index":"embedding-cosine","dense_vector":[0.1,0.2,0.3,0.4],"sparse_index":"body-bm25","sparse_vector":[[3,0.5],[10,1.25]],"text_query":null,"fusion":{"Rrf":{"k":60}},"payload_filter":{"And":[{"Eq":{"attribute":"category","value":{"Keyword":"storage"}}},{"Range":{"attribute":"price","min":10.0,"max":99.5}},{"TagContainsAny":{"attribute":"labels","tags":["rust","nvme"]}}]},"top_k":10,"nprobe":8,"ef_search":64,"consistent_read":false,"include_item":true,"explain":true}"#,
        )),
        TableRpcRequest::MultiVectorQuery(j(
            r#"{"table_id":42,"index_name":"colbert-mv","query_vectors":[[0.1,0.2,0.3,0.4],[0.4,0.3,0.2,0.1]],"payload_filter":{"BoolEq":{"attribute":"active","value":true}},"top_k":5,"consistent_read":true,"include_item":true,"explain":true}"#,
        )),
    ];
    for req in requests {
        let enc = encode_rpc_request(&req).unwrap();
        assert_eq!(&enc[..6], TABLE_WIRE_MAGIC);
        assert_eq!(decode_rpc_request(&enc).unwrap(), req);
    }

    let plan = |p, est, sel| {
        Some(QueryPlanInfo {
            execution_path: p,
            estimated_candidates: est,
            selectivity_bps: sel,
        })
    };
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
                table_id: tid,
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
        TableRpcResponse::TableSchema(schema),
        TableRpcResponse::DirectorySnapshot(dir.clone()),
        TableRpcResponse::PartitionRange(dir.partitions[0].clone()),
        TableRpcResponse::PollCdc(PollCdcResp {
            records: vec![TableStreamRecord {
                table_id: tid,
                partition_id: pid,
                sequence: 11,
                timestamp_ms: 1_700_000_000_123,
                kind: CdcEventKind::Insert,
                key: key.clone(),
                old_image: None,
                new_image: Some(item.clone()),
            }],
            high_watermark: 11,
        }),
        TableRpcResponse::Metrics(TableMetricsSnapshot {
            table_id: tid,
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
                key: key.clone(),
                item: Some(item.clone()),
                score: 0.912,
                dense_rank: Some(1),
                sparse_rank: Some(3),
            }],
            plan: plan(ExecutionPath::HybridRrf, 120, 420),
        }),
        TableRpcResponse::MultiVectorQuery(MultiVectorQueryResp {
            items: vec![ScoredTableItem {
                key,
                item: Some(item),
                score: 1.85,
            }],
            plan: plan(ExecutionPath::MultiVectorMaxSim, 64, 10_000),
        }),
    ];
    for resp in responses {
        let enc = encode_rpc_response(&resp).unwrap();
        assert_eq!(&enc[..6], TABLE_WIRE_MAGIC);
        assert_eq!(decode_rpc_response(&enc).unwrap(), resp);
    }

    assert!(j::<ScanReq>(r#"{"table_id":1,"index_name":null,"filter":null,"projection_expr":null,"consistent_read":false,"segment":4,"total_segments":4,"limit":10,"exclusive_start_key":null}"#).validate().is_err());
    assert!(
        VectorQueryReq {
            table_id: TableId(1),
            index_name: s("vec-idx"),
            partition_key: None,
            vector: vec![0.1, f32::NAN],
            top_k: 10,
            nprobe: None,
            oversample: None,
            filter: None,
            consistent_read: false,
            include_vector: false,
            include_item: true
        }
        .validate()
        .is_err()
    );
    assert!(j::<HybridQueryReq>(r#"{"table_id":1,"dense_index":null,"dense_vector":null,"sparse_index":null,"sparse_vector":null,"text_query":null,"fusion":{"WeightedLinear":{"dense_weight":0.0,"sparse_weight":0.0}},"payload_filter":{"Range":{"attribute":"score","min":10.0,"max":5.0}},"top_k":10,"nprobe":null,"ef_search":null,"consistent_read":false,"include_item":true,"explain":false}"#).validate().is_err());

    fn _assert_object_safe(
        _: &dyn TablePort,
        _: &dyn VectorSearchPort,
        _: &dyn PartitionDirectoryPort,
        _: &dyn StreamConsumerPort,
    ) {
    }
}
