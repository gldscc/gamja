use contracts::{
    admission::Credits,
    controller::{AgentRecord, DiscoverReply, DiscoverRequest, ReplicaGroupRecord},
    replication::{AuthorityTerm, ReplicaGroupId, ReplicaId, ReplicaRole},
    table::{
        AbortTransactReq, AckCdcReq, AttributeType, AttributeValue, BatchGetReq, BatchGetResp,
        BatchGetTableItems, BatchGetTableKeys, BatchWriteOp, BatchWriteReq, BatchWriteResp,
        BatchWriteTableOps, CdcEventKind, CommitTransactReq, CompactVectorsReq, CompactVectorsResp,
        DeleteItemReq, DeleteItemResp, DistanceMetric, ExecutionPath, FusionStrategy, GetItemReq,
        GetItemResp, HybridQueryReq, HybridQueryResp, HybridScoredItem, Item, KeyAttribute,
        KeyCondition, KeyScalar, KeySchema, MultiVectorIndexSpec, MultiVectorQueryReq,
        MultiVectorQueryResp, PartitionDirectoryPort, PartitionDirectorySnapshot, PartitionId,
        PartitionRange, PayloadFieldType, PayloadIndexSpec, PayloadPredicate, PayloadValue,
        PollCdcReq, PollCdcResp, PrepareTransactReq, PrepareTransactResp, ProvisionedThroughput,
        PutItemReq, PutItemResp, QuantizationKind, QueryPlanInfo, QueryReq, QueryResp,
        ReturnValues, ScanReq, ScanResp, ScoredTableItem, SparseIndexSpec, SparseMetric,
        SparseTokenizerMode, StreamConsumerPort, TableId, TableKey, TableMetricsSnapshot,
        TableName, TablePort, TableSchema, TableStreamRecord, TransactId, TransactWriteAction,
        TransactWriteReq, TransactWriteResp, UpdateExpr, UpdateItemReq, UpdateItemResp,
        VectorCompression, VectorIndexSpec, VectorQueryReq, VectorQueryResp, VectorSearchHit,
        VectorSearchPort,
    },
};
use model::{Error, Result, io::Class};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};
use transport::{
    AgentEndpoint, AgentPool, AgentPoolConfig, ClientConfig, ControllerClient, ControllerHandler,
    ControllerHttpResponse, CreateTableReply, CreateTableRequest, DeleteTableReply,
    DeleteTableRequest, DescribeTableReply, DescribeTableRequest, ListTablesReply,
    ListTablesRequest, MetricsSnapshot, MultiplexServices, PeerRole, ServerConfig,
    SplitPartitionReply, SplitPartitionRequest, TableClient, TableDirectoryRequest, TableServices,
    TableSplitPort,
    pki::{CaAuthority, LeafCertSpec, generate_keypair_and_pop, unix_now_secs},
    start_controller_tls, start_metrics_server, start_multiplex_tls,
};

struct TestCerts {
    ca_pem: Vec<u8>,
    ca: CaAuthority,
    serial: AtomicU64,
}

impl TestCerts {
    fn new() -> Result<Self> {
        let (ca_mat, ca) = CaAuthority::generate("table-rpc-test", unix_now_secs())?;
        Ok(Self {
            ca_pem: ca_mat.cert_pem.into_bytes(),
            ca,
            serial: AtomicU64::new(10),
        })
    }

    fn issue(&self, role: PeerRole, node_id: &str) -> Result<(Vec<u8>, Vec<u8>)> {
        let kp = generate_keypair_and_pop(|_| b"test-pop".to_vec())?;
        let serial = self.serial.fetch_add(1, Ordering::Relaxed);
        let dns = ["localhost".to_owned()];
        let ips = [IpAddr::V4(Ipv4Addr::LOCALHOST)];
        let signed = self.ca.sign_leaf(&LeafCertSpec {
            serial,
            role,
            node_id,
            dns_names: &dns,
            ip_addrs: &ips,
            pubkey_sec1: &kp.pubkey_sec1,
            now_unix_secs: unix_now_secs(),
            ttl_secs: 3600,
        })?;
        Ok((signed.cert_pem.into_bytes(), kp.key_pem.as_bytes().to_vec()))
    }
}

fn sample_schema(table_id: TableId, name: &str) -> TableSchema {
    TableSchema {
        id: table_id,
        name: name.to_owned(),
        key_schema: KeySchema {
            partition_key: KeyAttribute {
                name: "pk".into(),
                kind: AttributeType::String,
            },
            sort_key: Some(KeyAttribute {
                name: "sk".into(),
                kind: AttributeType::String,
            }),
        },
        lsis: Vec::new(),
        gsis: Vec::new(),
        vector_indexes: vec![VectorIndexSpec {
            name: "emb_idx".into(),
            vector_attr: "emb".into(),
            dimension: 4,
            metric: DistanceMetric::Cosine,
            quantization: QuantizationKind::Int8Scalar,
            nlist: 4,
        }],
        sparse_indexes: vec![SparseIndexSpec {
            name: "bm25_idx".into(),
            attribute: "body".into(),
            metric: SparseMetric::Bm25 {
                k1_millis: 1200,
                b_millis: 750,
            },
            tokenizer: SparseTokenizerMode::UnicodeWordCjk2Gram,
        }],
        payload_indexes: vec![PayloadIndexSpec {
            name: "tag_idx".into(),
            attribute: "tags".into(),
            field_type: PayloadFieldType::TagSet,
        }],
        multi_vector_indexes: vec![MultiVectorIndexSpec {
            name: "mv_idx".into(),
            attribute: "tokens".into(),
            dimensions: 4,
            metric: DistanceMetric::Dot,
            compression: VectorCompression::RaBitQ4,
        }],
        ttl: None,
        throughput: ProvisionedThroughput::default(),
        created_at_ms: 1_700_000_000_000,
    }
}

fn sample_item(pk: &str, sk: &str, val: &str) -> Item {
    BTreeMap::from([
        ("pk".into(), AttributeValue::S(pk.into())),
        ("sk".into(), AttributeValue::S(sk.into())),
        ("val".into(), AttributeValue::S(val.into())),
    ])
}

fn sample_key(pk: &str, sk: &str) -> TableKey {
    TableKey {
        pk: KeyScalar::String(pk.into()),
        sk: Some(KeyScalar::String(sk.into())),
    }
}

struct MockTableBackend {
    schema: TableSchema,
    items: Mutex<BTreeMap<(String, String), Item>>,
    directory: Mutex<PartitionDirectorySnapshot>,
    moved_threshold: Mutex<Option<Vec<u8>>>,
    calls: AtomicUsize,
    compact_calls: AtomicUsize,
    split_calls: AtomicUsize,
}

impl MockTableBackend {
    fn new(table_id: TableId, group_id: ReplicaGroupId, partition_id: PartitionId) -> Self {
        let schema = sample_schema(table_id, "orders");
        let directory = PartitionDirectorySnapshot {
            table_id,
            epoch: 1,
            partitions: vec![PartitionRange {
                id: partition_id,
                table_id,
                start_key: Vec::new(),
                end_key: None,
                group_id,
                epoch: 1,
            }],
        };
        Self {
            schema,
            items: Mutex::new(BTreeMap::new()),
            directory: Mutex::new(directory),
            moved_threshold: Mutex::new(None),
            calls: AtomicUsize::new(0),
            compact_calls: AtomicUsize::new(0),
            split_calls: AtomicUsize::new(0),
        }
    }

    fn check_moved(&self, pk: &KeyScalar) -> Result<()> {
        let guard = self.moved_threshold.lock().unwrap();
        if let Some(threshold) = guard.as_ref() {
            let pk_ord = pk.encode_order_key()?;
            if pk_ord.as_slice() >= threshold.as_slice() {
                return Err(Error::Conflict(format!(
                    "partition key out of active split range for table {} at epoch 2",
                    self.schema.id
                )));
            }
        }
        Ok(())
    }
}

impl TablePort for MockTableBackend {
    fn put_item(&self, req: &PutItemReq) -> Result<PutItemResp> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        let key = TableKey::from_item(&req.item, &self.schema.key_schema)?;
        self.check_moved(&key.pk)?;
        let (KeyScalar::String(pk), Some(KeyScalar::String(sk))) = (&key.pk, &key.sk) else {
            return Err(Error::InvalidArgument("expected string pk/sk"));
        };
        let old = self
            .items
            .lock()
            .unwrap()
            .insert((pk.clone(), sk.clone()), req.item.clone());
        Ok(PutItemResp {
            attributes: match req.return_values {
                ReturnValues::AllOld => old,
                ReturnValues::AllNew => Some(req.item.clone()),
                _ => None,
            },
        })
    }

    fn get_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        self.check_moved(&req.key.pk)?;
        let (KeyScalar::String(pk), Some(KeyScalar::String(sk))) = (&req.key.pk, &req.key.sk)
        else {
            return Err(Error::InvalidArgument("expected string pk/sk"));
        };
        let item = self
            .items
            .lock()
            .unwrap()
            .get(&(pk.clone(), sk.clone()))
            .cloned();
        Ok(GetItemResp { item })
    }

    fn update_item(&self, req: &UpdateItemReq) -> Result<UpdateItemResp> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        self.check_moved(&req.key.pk)?;
        let (KeyScalar::String(pk), Some(KeyScalar::String(sk))) = (&req.key.pk, &req.key.sk)
        else {
            return Err(Error::InvalidArgument("expected string pk/sk"));
        };
        let mut items = self.items.lock().unwrap();
        let entry = items
            .entry((pk.clone(), sk.clone()))
            .or_insert_with(|| sample_item(pk, sk, "updated"));
        entry.insert("val".into(), AttributeValue::S("updated".into()));
        Ok(UpdateItemResp {
            attributes: Some(entry.clone()),
        })
    }

    fn delete_item(&self, req: &DeleteItemReq) -> Result<DeleteItemResp> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        self.check_moved(&req.key.pk)?;
        let (KeyScalar::String(pk), Some(KeyScalar::String(sk))) = (&req.key.pk, &req.key.sk)
        else {
            return Err(Error::InvalidArgument("expected string pk/sk"));
        };
        let old = self.items.lock().unwrap().remove(&(pk.clone(), sk.clone()));
        Ok(DeleteItemResp { attributes: old })
    }

    fn query(&self, req: &QueryReq) -> Result<QueryResp> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        let items: Vec<Item> = self
            .items
            .lock()
            .unwrap()
            .values()
            .take(req.limit)
            .cloned()
            .collect();
        let count = items.len();
        Ok(QueryResp {
            items,
            last_evaluated_key: None,
            scanned_count: count,
        })
    }

    fn scan(&self, req: &ScanReq) -> Result<ScanResp> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        let items: Vec<Item> = self
            .items
            .lock()
            .unwrap()
            .values()
            .take(req.limit)
            .cloned()
            .collect();
        let count = items.len();
        Ok(ScanResp {
            items,
            last_evaluated_key: None,
            scanned_count: count,
        })
    }

    fn batch_get(&self, req: &BatchGetReq) -> Result<BatchGetResp> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        let mut tables = Vec::with_capacity(req.tables.len());
        let map = self.items.lock().unwrap();
        for t in &req.tables {
            let mut found = Vec::new();
            for k in &t.keys {
                if let (KeyScalar::String(pk), Some(KeyScalar::String(sk))) = (&k.pk, &k.sk)
                    && let Some(item) = map.get(&(pk.clone(), sk.clone()))
                {
                    found.push(item.clone());
                }
            }
            tables.push(BatchGetTableItems {
                table_id: t.table_id,
                items: found,
                unprocessed_keys: Vec::new(),
            });
        }
        Ok(BatchGetResp { tables })
    }

    fn batch_write(&self, _req: &BatchWriteReq) -> Result<BatchWriteResp> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        Ok(BatchWriteResp {
            unprocessed: Vec::new(),
        })
    }

    fn transact_write(&self, _req: &TransactWriteReq) -> Result<TransactWriteResp> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        Ok(TransactWriteResp {
            committed_at_ms: 12345,
        })
    }

    fn prepare_transact_item(&self, _req: &PrepareTransactReq) -> Result<PrepareTransactResp> {
        Ok(PrepareTransactResp { prepared: true })
    }

    fn commit_transact(&self, _req: &CommitTransactReq) -> Result<()> {
        Ok(())
    }

    fn abort_transact(&self, _req: &AbortTransactReq) -> Result<()> {
        Ok(())
    }

    fn table_metrics(&self, table_id: TableId) -> Result<TableMetricsSnapshot> {
        Ok(TableMetricsSnapshot {
            table_id,
            item_count: self.items.lock().unwrap().len() as u64,
            total_bytes: 256,
            read_ops_total: 10,
            write_ops_total: 5,
            vector_queries_total: 2,
            cdc_events_pending: 1,
            captured_at_ms: 999,
        })
    }
}

impl VectorSearchPort for MockTableBackend {
    fn vector_query(&self, req: &VectorQueryReq) -> Result<VectorQueryResp> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        Ok(VectorQueryResp {
            hits: vec![VectorSearchHit {
                key: sample_key("pk-1", "sk-1"),
                item: Some(sample_item("pk-1", "sk-1", "hit")),
                score: 0.99,
            }],
            probed_lists: req.nprobe.unwrap_or(2),
        })
    }

    fn compact_vectors(&self, _req: &CompactVectorsReq) -> Result<CompactVectorsResp> {
        self.compact_calls.fetch_add(1, Ordering::Relaxed);
        Ok(CompactVectorsResp {
            compacted_vectors: 42,
            segment_bytes: 8192,
        })
    }

    fn hybrid_query(&self, req: &HybridQueryReq) -> Result<HybridQueryResp> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        Ok(HybridQueryResp {
            items: vec![HybridScoredItem {
                key: sample_key("pk-1", "sk-1"),
                item: Some(sample_item("pk-1", "sk-1", "hybrid")),
                score: 0.88,
                dense_rank: Some(1),
                sparse_rank: Some(2),
            }],
            plan: req.explain.then_some(QueryPlanInfo {
                execution_path: ExecutionPath::HybridRrf,
                estimated_candidates: 32,
                selectivity_bps: 450,
            }),
        })
    }

    fn multi_vector_query(&self, req: &MultiVectorQueryReq) -> Result<MultiVectorQueryResp> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        Ok(MultiVectorQueryResp {
            items: vec![ScoredTableItem {
                key: sample_key("pk-1", "sk-1"),
                item: Some(sample_item("pk-1", "sk-1", "multivec")),
                score: 1.75,
            }],
            plan: req.explain.then_some(QueryPlanInfo {
                execution_path: ExecutionPath::MultiVectorMaxSim,
                estimated_candidates: 16,
                selectivity_bps: 10_000,
            }),
        })
    }
}

impl StreamConsumerPort for MockTableBackend {
    fn poll_cdc(&self, req: &PollCdcReq) -> Result<PollCdcResp> {
        Ok(PollCdcResp {
            records: vec![TableStreamRecord {
                table_id: req.table_id,
                partition_id: req.partition_id,
                sequence: req.after_sequence + 1,
                timestamp_ms: 1000,
                kind: CdcEventKind::Insert,
                key: sample_key("pk-1", "sk-1"),
                old_image: None,
                new_image: Some(sample_item("pk-1", "sk-1", "v1")),
            }],
            high_watermark: req.after_sequence + 1,
        })
    }

    fn ack_cdc(&self, _req: &AckCdcReq) -> Result<()> {
        Ok(())
    }
}

impl PartitionDirectoryPort for MockTableBackend {
    fn get_table_schema(&self, table_id: TableId) -> Result<TableSchema> {
        if table_id == self.schema.id {
            Ok(self.schema.clone())
        } else {
            Err(Error::NotFound)
        }
    }

    fn get_table_schema_by_name(&self, name: &TableName) -> Result<TableSchema> {
        if name.as_str() == self.schema.name {
            Ok(self.schema.clone())
        } else {
            Err(Error::NotFound)
        }
    }

    fn get_directory(&self, table_id: TableId) -> Result<PartitionDirectorySnapshot> {
        let dir = self.directory.lock().unwrap();
        if dir.table_id == table_id {
            Ok(dir.clone())
        } else {
            Err(Error::NotFound)
        }
    }

    fn route_key(&self, table_id: TableId, pk_bytes: &[u8]) -> Result<PartitionRange> {
        let dir = self.directory.lock().unwrap();
        if dir.table_id != table_id {
            return Err(Error::NotFound);
        }
        dir.locate(pk_bytes).cloned()
    }
}

impl TableSplitPort for MockTableBackend {
    fn find_median_split_key(
        &self,
        _table_id: TableId,
        _start_pk: &[u8],
        _end_pk: Option<&[u8]>,
    ) -> Result<Option<Vec<u8>>> {
        self.split_calls.fetch_add(1, Ordering::Relaxed);
        Ok(Some(KeyScalar::String("pk-m".into()).encode_order_key()?))
    }

    fn export_range_snapshot(
        &self,
        _table_id: TableId,
        _start_pk: &[u8],
        _end_pk: Option<&[u8]>,
    ) -> Result<Vec<u8>> {
        self.split_calls.fetch_add(1, Ordering::Relaxed);
        Ok(b"GJSPL1-mock-snapshot".to_vec())
    }

    fn import_range_snapshot(&self, bytes: &[u8]) -> Result<usize> {
        self.split_calls.fetch_add(1, Ordering::Relaxed);
        assert_eq!(bytes, b"GJSPL1-mock-snapshot");
        Ok(7)
    }

    fn seal_split_range(
        &self,
        _table_id: TableId,
        _start_pk: &[u8],
        _end_pk: Option<&[u8]>,
    ) -> Result<u64> {
        self.split_calls.fetch_add(1, Ordering::Relaxed);
        Ok(2)
    }

    fn sync_table_schema(&self, schema: &TableSchema) -> Result<()> {
        assert_eq!(schema.id, self.schema.id);
        self.split_calls.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn drop_table_schema(&self, table_id: TableId) -> Result<()> {
        assert_eq!(table_id, self.schema.id);
        self.split_calls.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

fn http_get(addr: SocketAddr, path: &str) -> Result<(u16, String)> {
    let mut stream = TcpStream::connect(addr)?;
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
    )?;
    let mut raw = String::new();
    stream.read_to_string(&mut raw)?;
    let (head, body) = raw
        .split_once("\r\n\r\n")
        .ok_or_else(|| Error::Corruption("invalid HTTP response".into()))?;
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_ascii_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .ok_or_else(|| Error::Corruption("invalid HTTP status".into()))?;
    Ok((status, body.to_owned()))
}

#[test]
fn table_binary_rpc_rbac_memory_reserve_and_metrics_roundtrip() -> Result<()> {
    let certs = TestCerts::new()?;
    let (srv_cert, srv_key) = certs.issue(PeerRole::Agent, "agent-1")?;
    let (gw_cert, gw_key) = certs.issue(PeerRole::GatewayS3, "gw-s3-1")?;
    let (ctrl_cert, ctrl_key) = certs.issue(PeerRole::Controller, "ctrl-1")?;
    let (console_cert, console_key) = certs.issue(PeerRole::Console, "console-1")?;
    let (csi_cert, csi_key) = certs.issue(PeerRole::CsiNode, "csi-1")?;

    let backend = Arc::new(MockTableBackend::new(
        TableId(1),
        ReplicaGroupId([1; 16]),
        PartitionId(1),
    ));
    let reserve_hits = Arc::new(AtomicUsize::new(0));
    let deny_reserve = Arc::new(AtomicBool::new(false));
    let credits = Credits::new(4, 16 << 20, 8 << 20, [false, true, false])?;

    let mut cfg = ServerConfig::mtls(SocketAddr::from((IpAddr::V4(Ipv4Addr::LOCALHOST), 0)));
    cfg.node_credits = Some(credits.clone());
    let hits_c = reserve_hits.clone();
    let deny_c = deny_reserve.clone();
    cfg.memory_reserve = Some(Arc::new(move |bytes| {
        hits_c.fetch_add(1, Ordering::Relaxed);
        if deny_c.load(Ordering::Acquire) {
            return Err(Error::ResourceExhausted("mock reserve full".into()));
        }
        Ok(Box::new(bytes))
    }));

    let services = MultiplexServices::default().with_table(
        TableServices::from_ports(backend.clone(), backend.clone(), backend.clone())
            .with_directory(backend.clone())
            .with_split(backend.clone()),
    );
    let server = start_multiplex_tls(cfg, services, &srv_cert, &srv_key, &certs.ca_pem)?;
    let rpc_metrics = server.rpc_metrics();

    let gw = TableClient::with_tls(
        ClientConfig::mtls(server.address()),
        &certs.ca_pem,
        &gw_cert,
        &gw_key,
    )?;
    let ctrl = TableClient::with_tls(
        ClientConfig::mtls(server.address()),
        &certs.ca_pem,
        &ctrl_cert,
        &ctrl_key,
    )?;
    let console = TableClient::with_tls(
        ClientConfig::mtls(server.address()),
        &certs.ca_pem,
        &console_cert,
        &console_key,
    )?;
    let csi = TableClient::with_tls(
        ClientConfig::mtls(server.address()),
        &certs.ca_pem,
        &csi_cert,
        &csi_key,
    )?;

    // Data plane CRUD + Query + Scan + Batch + 2PC + Vector + CDC + Directory via GatewayS3
    let item = sample_item("pk-1", "sk-1", "hello");
    let put_resp = gw.put_item(&PutItemReq {
        table_id: TableId(1),
        item: item.clone(),
        condition: None,
        return_values: ReturnValues::AllNew,
    })?;
    assert_eq!(put_resp.attributes, Some(item.clone()));

    let got = gw.get_item(&GetItemReq {
        table_id: TableId(1),
        key: sample_key("pk-1", "sk-1"),
        consistent_read: true,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
    })?;
    assert_eq!(got.item, Some(item));

    let upd = gw.update_item(&UpdateItemReq {
        table_id: TableId(1),
        key: sample_key("pk-1", "sk-1"),
        update: UpdateExpr {
            expression: "SET val = :v".into(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::from([(":v".into(), AttributeValue::S("updated".into()))]),
        },
        condition: None,
        return_values: ReturnValues::AllNew,
    })?;
    assert_eq!(
        upd.attributes.unwrap().get("val"),
        Some(&AttributeValue::S("updated".into()))
    );

    let qr = gw.query(&QueryReq {
        table_id: TableId(1),
        index_name: None,
        key_condition: KeyCondition {
            expression: "pk = :pk".into(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::from([(":pk".into(), AttributeValue::S("pk-1".into()))]),
        },
        filter: None,
        projection_expr: None,
        consistent_read: false,
        scan_index_forward: true,
        limit: 10,
        exclusive_start_key: None,
    })?;
    assert_eq!(qr.scanned_count, 1);

    let sr = gw.scan(&ScanReq {
        table_id: TableId(1),
        index_name: None,
        filter: None,
        projection_expr: None,
        consistent_read: false,
        segment: 0,
        total_segments: 1,
        limit: 10,
        exclusive_start_key: None,
    })?;
    assert_eq!(sr.scanned_count, 1);

    let bget = gw.batch_get(&BatchGetReq {
        tables: vec![BatchGetTableKeys {
            table_id: TableId(1),
            keys: vec![sample_key("pk-1", "sk-1")],
            consistent_read: false,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        }],
    })?;
    assert_eq!(bget.tables[0].items.len(), 1);

    let bwrite = gw.batch_write(&BatchWriteReq {
        tables: vec![BatchWriteTableOps {
            table_id: TableId(1),
            ops: vec![BatchWriteOp::Delete(sample_key("pk-1", "sk-1"))],
        }],
    })?;
    assert!(bwrite.unprocessed.is_empty());

    let tx_resp = gw.transact_write(&TransactWriteReq {
        client_request_token: Some("tok-1".into()),
        items: vec![TransactWriteAction::Delete {
            table_id: TableId(1),
            key: sample_key("pk-1", "sk-1"),
            condition: None,
        }],
    })?;
    assert_eq!(tx_resp.committed_at_ms, 12345);

    let prep = gw.prepare_transact_item(&PrepareTransactReq {
        tx_id: TransactId([3; 16]),
        partition_id: PartitionId(1),
        action: TransactWriteAction::Delete {
            table_id: TableId(1),
            key: sample_key("pk-1", "sk-1"),
            condition: None,
        },
    })?;
    assert!(prep.prepared);
    gw.commit_transact(&CommitTransactReq {
        tx_id: TransactId([3; 16]),
        partition_id: PartitionId(1),
    })?;
    gw.abort_transact(&AbortTransactReq {
        tx_id: TransactId([4; 16]),
        partition_id: PartitionId(1),
    })?;

    let vq = gw.vector_query(&VectorQueryReq {
        table_id: TableId(1),
        index_name: "emb_idx".into(),
        partition_key: None,
        vector: vec![1.0, 0.0, 0.0, 0.0],
        top_k: 5,
        nprobe: Some(3),
        oversample: Some(4),
        filter: None,
        consistent_read: false,
        include_vector: false,
        include_item: true,
    })?;
    assert_eq!(vq.hits.len(), 1);
    assert_eq!(vq.probed_lists, 3);

    let hq = gw.hybrid_query(&HybridQueryReq {
        table_id: TableId(1),
        dense_index: Some("emb_idx".into()),
        dense_vector: Some(vec![1.0, 0.0, 0.0, 0.0]),
        sparse_index: Some("bm25_idx".into()),
        sparse_vector: None,
        text_query: Some("rust nvme".into()),
        fusion: FusionStrategy::Rrf { k: 60 },
        payload_filter: Some(PayloadPredicate::TagContainsAny {
            attribute: "tags".into(),
            tags: vec!["rust".into()],
        }),
        top_k: 5,
        nprobe: Some(3),
        ef_search: None,
        consistent_read: false,
        include_item: true,
        explain: true,
    })?;
    assert_eq!(hq.items.len(), 1);
    assert_eq!(hq.plan.unwrap().execution_path, ExecutionPath::HybridRrf);

    let mvq = gw.multi_vector_query(&MultiVectorQueryReq {
        table_id: TableId(1),
        index_name: "mv_idx".into(),
        query_vectors: vec![vec![1.0, 0.0, 0.0, 0.0], vec![0.0, 1.0, 0.0, 0.0]],
        payload_filter: Some(PayloadPredicate::Eq {
            attribute: "tags".into(),
            value: PayloadValue::Keyword("rust".into()),
        }),
        top_k: 5,
        consistent_read: false,
        include_item: true,
        explain: true,
    })?;
    assert_eq!(mvq.items.len(), 1);
    assert_eq!(
        mvq.plan.unwrap().execution_path,
        ExecutionPath::MultiVectorMaxSim
    );

    let cdc = gw.poll_cdc(&PollCdcReq {
        table_id: TableId(1),
        partition_id: PartitionId(1),
        after_sequence: 0,
        limit: 10,
    })?;
    assert_eq!(cdc.records.len(), 1);
    gw.ack_cdc(&AckCdcReq {
        table_id: TableId(1),
        partition_id: PartitionId(1),
        up_to_sequence: 1,
    })?;
    assert_eq!(gw.get_table_schema(TableId(1))?.name, "orders");
    assert_eq!(
        gw.get_table_schema_by_name(&TableName::parse("orders")?)?
            .id,
        TableId(1)
    );
    assert_eq!(gw.get_directory(TableId(1))?.epoch, 1);
    assert_eq!(gw.route_key(TableId(1), b"a")?.id, PartitionId(1));

    let del = gw.delete_item(&DeleteItemReq {
        table_id: TableId(1),
        key: sample_key("pk-1", "sk-1"),
        condition: None,
        return_values: ReturnValues::AllOld,
    })?;
    assert!(del.attributes.is_some());

    // RBAC checks
    assert!(matches!(
        gw.compact_vectors(&CompactVectorsReq {
            table_id: TableId(1),
            index_name: "emb_idx".into(),
            partition_id: None,
        }),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        gw.find_median_split_key(TableId(1), &[], None),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        gw.sync_table_schema(&sample_schema(TableId(1), "orders")),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        gw.drop_table_schema(TableId(1)),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        console.seal_split_range(TableId(1), &[], None),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        console.sync_table_schema(&sample_schema(TableId(1), "orders")),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        csi.get_item(&GetItemReq {
            table_id: TableId(1),
            key: sample_key("pk-1", "sk-1"),
            consistent_read: false,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        }),
        Err(Error::Unauthorized)
    ));

    // Console + Controller privileged admin/split ops
    let compacted = console.compact_vectors(&CompactVectorsReq {
        table_id: TableId(1),
        index_name: "emb_idx".into(),
        partition_id: Some(PartitionId(1)),
    })?;
    assert_eq!(compacted.compacted_vectors, 42);
    assert_eq!(compacted.segment_bytes, 8192);

    ctrl.sync_table_schema(&sample_schema(TableId(1), "orders"))?;
    let med = ctrl
        .find_median_split_key(TableId(1), &[], None)?
        .expect("median key");
    let snap = ctrl.export_range_snapshot(TableId(1), &med, None)?;
    assert_eq!(ctrl.import_range_snapshot(&snap)?, 7);
    assert_eq!(ctrl.seal_split_range(TableId(1), &[], Some(&med))?, 2);
    ctrl.drop_table_schema(TableId(1))?;

    // MemoryReserve denial blocks handler execution
    assert!(reserve_hits.load(Ordering::Relaxed) > 0);
    deny_reserve.store(true, Ordering::Release);
    assert!(matches!(
        gw.get_item(&GetItemReq {
            table_id: TableId(1),
            key: sample_key("pk-1", "sk-1"),
            consistent_read: false,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        }),
        Err(Error::ResourceExhausted(_))
    ));
    deny_reserve.store(false, Ordering::Release);

    let cstats = credits.stats();
    assert!(cstats.classes[Class::S3 as usize].accepted >= 10);
    assert!(cstats.classes[Class::Background as usize].accepted >= 5);

    // Prometheus :9090 metrics verification
    let m_srv = start_metrics_server(
        SocketAddr::from((IpAddr::V4(Ipv4Addr::LOCALHOST), 0)),
        Arc::new(move || {
            let mut tbl = rpc_metrics.table_snapshot();
            tbl.items_total = 15;
            tbl.total_bytes = 2048;
            tbl.vector_recall_ratio = 0.95;
            tbl.vector_segments = 2;
            tbl.vector_hot_extent_bytes = 12_288;
            tbl.vector_cold_lrc_range_bytes_total = 4_096;
            tbl.vector_cold_lrc_segment_bytes = 65_536;
            tbl.vector_cold_cache_hits_total = 11;
            tbl.vector_cold_cache_misses_total = 3;
            tbl.vector_spfresh_splits_total = 5;
            tbl.vector_spfresh_merges_total = 2;
            tbl.vector_rabitq4_fastscan_queries_total = 9;
            MetricsSnapshot {
                ready: true,
                rpc: Some(rpc_metrics.snapshot()),
                table: Some(tbl),
                ..MetricsSnapshot::default()
            }
        }),
    )?;
    let (status, body) = http_get(m_srv.address(), "/metrics")?;
    assert_eq!(status, 200);
    assert!(body.contains("gamja_rpc_requests_total{route=\"table\",status=\"ok\"}"));
    assert!(body.contains("gamja_rpc_requests_total{route=\"table_admin\",status=\"ok\"}"));
    assert!(body.contains("gamja_table_ops_total{op=\"read\"}"));
    assert!(body.contains("gamja_table_ops_total{op=\"write\"}"));
    assert!(body.contains("gamja_table_op_latency_seconds_count"));
    assert!(body.contains("gamja_table_items 15"));
    assert!(body.contains("gamja_table_partition_splits_total 1"));
    assert!(body.contains("gamja_vector_queries_total 3"));
    assert!(body.contains("gamja_vector_recall_ratio 0.950000"));
    assert!(body.contains("gamja_vector_oversample_factor 4"));
    assert!(body.contains("gamja_vector_nprobe 3"));
    assert!(body.contains("gamja_vector_segments 2"));
    assert!(body.contains("gamja_vector_segment_bytes 8192"));
    assert!(body.contains("gamja_vector_compacted_delta_vectors_total 42"));
    assert!(body.contains("gamja_vector_hot_extent_bytes 12288"));
    assert!(body.contains("gamja_vector_cold_lrc_range_bytes_total 4096"));
    assert!(body.contains("gamja_vector_cold_lrc_segment_bytes 65536"));
    assert!(body.contains("gamja_vector_cold_cache_hits_total 11"));
    assert!(body.contains("gamja_vector_cold_cache_misses_total 3"));
    assert!(body.contains("gamja_vector_spfresh_splits_total 5"));
    assert!(body.contains("gamja_vector_spfresh_merges_total 2"));
    assert!(body.contains("gamja_vector_rabitq4_fastscan_queries_total 9"));
    assert!(!body.contains("GJVEC001"));
    assert!(!body.contains("BinaryRaBitQ"));
    assert!(!body.contains("IVF"));

    drop(m_srv);
    server.shutdown()?;
    Ok(())
}

#[test]
fn pooled_table_client_partition_moved_1_hop_retry_and_controller_table_rpcs() -> Result<()> {
    let certs = TestCerts::new()?;
    let (a1_cert, a1_key) = certs.issue(PeerRole::Agent, "agent-1")?;
    let (a2_cert, a2_key) = certs.issue(PeerRole::Agent, "agent-2")?;
    let (ctrl_cert, ctrl_key) = certs.issue(PeerRole::Controller, "ctrl-1")?;
    let (gw_cert, gw_key) = certs.issue(PeerRole::GatewayS3, "gw-1")?;

    let group1 = ReplicaGroupId([1; 16]);
    let group2 = ReplicaGroupId([2; 16]);
    let rep1 = ReplicaId([11; 16]);
    let rep2 = ReplicaId([22; 16]);
    let table_id = TableId(7);

    let b1 = Arc::new(MockTableBackend::new(table_id, group1, PartitionId(1)));
    let b2 = Arc::new(MockTableBackend::new(table_id, group2, PartitionId(2)));

    let srv1 = start_multiplex_tls(
        ServerConfig::mtls(SocketAddr::from((IpAddr::V4(Ipv4Addr::LOCALHOST), 0))),
        MultiplexServices::default().with_table(
            TableServices::from_ports(b1.clone(), b1.clone(), b1.clone())
                .with_directory(b1.clone()),
        ),
        &a1_cert,
        &a1_key,
        &certs.ca_pem,
    )?;
    let srv2 = start_multiplex_tls(
        ServerConfig::mtls(SocketAddr::from((IpAddr::V4(Ipv4Addr::LOCALHOST), 0))),
        MultiplexServices::default().with_table(
            TableServices::from_ports(b2.clone(), b2.clone(), b2.clone())
                .with_directory(b2.clone()),
        ),
        &a2_cert,
        &a2_key,
        &certs.ca_pem,
    )?;

    let split_key = KeyScalar::String("pk-m".into()).encode_order_key()?;
    // Simulate agent-1 having already split at epoch 2 for keys >= "pk-m".
    *b1.moved_threshold.lock().unwrap() = Some(split_key.clone());

    let dir_v1 = PartitionDirectorySnapshot {
        table_id,
        epoch: 1,
        partitions: vec![PartitionRange {
            id: PartitionId(1),
            table_id,
            start_key: Vec::new(),
            end_key: None,
            group_id: group1,
            epoch: 1,
        }],
    };
    let dir_v2 = PartitionDirectorySnapshot {
        table_id,
        epoch: 2,
        partitions: vec![
            PartitionRange {
                id: PartitionId(1),
                table_id,
                start_key: Vec::new(),
                end_key: Some(split_key.clone()),
                group_id: group1,
                epoch: 2,
            },
            PartitionRange {
                id: PartitionId(2),
                table_id,
                start_key: split_key.clone(),
                end_key: None,
                group_id: group2,
                epoch: 2,
            },
        ],
    };

    let agents = vec![
        AgentRecord {
            replica_id: rep1,
            pool_id: "pool-a".into(),
            node_id: "agent-1".into(),
            rack: "rack-1".into(),
            rpc_addr: srv1.address().to_string(),
            metrics_addr: None,
            role: ReplicaRole::Primary,
            node_state: contracts::agent::NodeState::Active,
            last_heartbeat_ms: 1,
            last_status: None,
            zone: None,
            media_class: None,
            tier_role: None,
            labels: Default::default(),
            primary_affinity: None,
        },
        AgentRecord {
            replica_id: rep2,
            pool_id: "pool-a".into(),
            node_id: "agent-2".into(),
            rack: "rack-2".into(),
            rpc_addr: srv2.address().to_string(),
            metrics_addr: None,
            role: ReplicaRole::Primary,
            node_state: contracts::agent::NodeState::Active,
            last_heartbeat_ms: 1,
            last_status: None,
            zone: None,
            media_class: None,
            tier_role: None,
            labels: Default::default(),
            primary_affinity: None,
        },
    ];
    let groups_v2 = vec![
        ReplicaGroupRecord {
            group_id: group1,
            leader_replica: rep1,
            term: AuthorityTerm(1),
            members: vec![rep1],
            erasure: None,
            last_promotion_ms: 1,
            sub_quorum_fail_closed: false,
        },
        ReplicaGroupRecord {
            group_id: group2,
            leader_replica: rep2,
            term: AuthorityTerm(1),
            members: vec![rep2],
            erasure: None,
            last_promotion_ms: 1,
            sub_quorum_fail_closed: false,
        },
    ];

    let ctrl_dir_calls = Arc::new(AtomicUsize::new(0));
    let ctrl_dir_calls_c = ctrl_dir_calls.clone();
    let schema = sample_schema(table_id, "orders");
    let schema_c = schema.clone();
    let dir_v2_c = dir_v2.clone();
    let dir_v1_c = dir_v1.clone();
    let split_key_c = split_key.clone();
    let agents_c = agents.clone();
    let groups_c = groups_v2.clone();

    let handler: Arc<ControllerHandler> = Arc::new(move |req| {
        let schema = schema_c.clone();
        let dir_v2 = dir_v2_c.clone();
        let dir_v1 = dir_v1_c.clone();
        let split_key = split_key_c.clone();
        let agents = agents_c.clone();
        let groups = groups_c.clone();
        let ctrl_dir_calls = ctrl_dir_calls_c.clone();
        Box::pin(async move {
            match req.path.as_str() {
                "/v1/ctrl/discover" => {
                    let _parsed: DiscoverRequest = serde_json::from_slice(&req.body).unwrap();
                    ControllerHttpResponse::json(
                        200,
                        serde_json::to_vec(&DiscoverReply {
                            revision: 2,
                            leader_id: rep1,
                            leader_addr: "https://127.0.0.1:7443".into(),
                            controller_seeds: vec![],
                            agents,
                            replica_groups: groups,
                        })
                        .unwrap(),
                    )
                }
                "/v1/ctrl/tables/create" => {
                    let parsed: CreateTableRequest = serde_json::from_slice(&req.body).unwrap();
                    parsed.validate().unwrap();
                    ControllerHttpResponse::json(
                        200,
                        serde_json::to_vec(&CreateTableReply {
                            schema: parsed.schema,
                            directory: dir_v1,
                        })
                        .unwrap(),
                    )
                }
                "/v1/ctrl/tables/describe" => {
                    let parsed: DescribeTableRequest = serde_json::from_slice(&req.body).unwrap();
                    parsed.validate().unwrap();
                    ControllerHttpResponse::json(
                        200,
                        serde_json::to_vec(&DescribeTableReply {
                            schema,
                            directory: dir_v2,
                        })
                        .unwrap(),
                    )
                }
                "/v1/ctrl/tables/list" => {
                    let parsed: ListTablesRequest = serde_json::from_slice(&req.body).unwrap();
                    parsed.validate().unwrap();
                    ControllerHttpResponse::json(
                        200,
                        serde_json::to_vec(&ListTablesReply {
                            tables: vec![schema],
                            last_evaluated_table_name: None,
                        })
                        .unwrap(),
                    )
                }
                "/v1/ctrl/tables/delete" => {
                    let parsed: DeleteTableRequest = serde_json::from_slice(&req.body).unwrap();
                    parsed.validate().unwrap();
                    ControllerHttpResponse::json(
                        200,
                        serde_json::to_vec(&DeleteTableReply {
                            deleted: true,
                            table_id,
                            table_name: "orders".into(),
                        })
                        .unwrap(),
                    )
                }
                "/v1/ctrl/tables/directory" => {
                    ctrl_dir_calls.fetch_add(1, Ordering::Relaxed);
                    let parsed: TableDirectoryRequest = serde_json::from_slice(&req.body).unwrap();
                    parsed.validate().unwrap();
                    ControllerHttpResponse::json(200, serde_json::to_vec(&dir_v2).unwrap())
                }
                "/v1/ctrl/tables/split" => {
                    let parsed: SplitPartitionRequest = serde_json::from_slice(&req.body).unwrap();
                    parsed.validate().unwrap();
                    ControllerHttpResponse::json(
                        200,
                        serde_json::to_vec(&SplitPartitionReply {
                            table_id,
                            epoch: 2,
                            split_key,
                            lower_partition: dir_v2.partitions[0].clone(),
                            upper_partition: dir_v2.partitions[1].clone(),
                            directory: dir_v2,
                        })
                        .unwrap(),
                    )
                }
                "/v1/ctrl/tables/compact" => {
                    let parsed: CompactVectorsReq = serde_json::from_slice(&req.body).unwrap();
                    parsed.validate().unwrap();
                    ControllerHttpResponse::json(
                        200,
                        serde_json::to_vec(&CompactVectorsResp {
                            compacted_vectors: 19,
                            segment_bytes: 4096,
                        })
                        .unwrap(),
                    )
                }
                other => ControllerHttpResponse::json(
                    404,
                    format!("{{\"error\":\"{other}\"}}").into_bytes(),
                ),
            }
        })
    });

    let ctrl_srv = start_controller_tls(
        ServerConfig::mtls(SocketAddr::from((IpAddr::V4(Ipv4Addr::LOCALHOST), 0))),
        MultiplexServices::default().with_controller_api(handler),
        &ctrl_cert,
        &ctrl_key,
        &certs.ca_pem,
    )?;

    let ctrl_client = ControllerClient::connect_mtls(
        vec![format!("https://{}", ctrl_srv.address())],
        &certs.ca_pem,
        &gw_cert,
        &gw_key,
    )?;

    // Exercise all 7 ControllerClient table endpoints
    let created = ctrl_client.create_table(&CreateTableRequest {
        schema: schema.clone(),
        initial_partitions: 1,
    })?;
    assert_eq!(created.directory.epoch, 1);
    let described = ctrl_client.describe_table(&DescribeTableRequest::by_name("orders"))?;
    assert_eq!(described.schema.id, table_id);
    let listed = ctrl_client.list_tables(&ListTablesRequest::default())?;
    assert_eq!(listed.tables.len(), 1);
    let split_reply = ctrl_client.split_partition(&SplitPartitionRequest {
        table_id,
        partition_id: PartitionId(1),
        split_key: Some(split_key.clone()),
        expected_epoch: Some(1),
    })?;
    assert_eq!(split_reply.epoch, 2);
    let compact_reply = ctrl_client.compact_table_vectors(&CompactVectorsReq {
        table_id,
        index_name: "emb_idx".into(),
        partition_id: Some(PartitionId(1)),
    })?;
    assert_eq!(compact_reply.compacted_vectors, 19);
    let deleted = ctrl_client.delete_table(&DeleteTableRequest::by_id(table_id))?;
    assert!(deleted.deleted);

    // Seed AgentPool with only group1 -> agent-1 initially and stale epoch-1 directory cached.
    let pool_cfg = AgentPoolConfig::mtls(&certs.ca_pem, &gw_cert, &gw_key)?;
    let pool = AgentPool::new(
        vec![AgentEndpoint {
            node_id: "agent-1".into(),
            replica_id: Some(rep1),
            address: srv1.address(),
            is_primary: true,
            ready: true,
        }],
        pool_cfg,
    )?;
    pool.replace_group_leaders(1, &groups_v2[..1])?;

    let pooled = pool.pooled_table_with_controller(ctrl_client);
    pooled.put_cached_directory(dir_v1)?;
    assert_eq!(pooled.cached_directory(table_id).unwrap().epoch, 1);

    // Put upper-half key "pk-z":
    // 1. Stale cache routes to agent-1 -> returns PartitionMoved conflict.
    // 2. PooledTableClient refreshes directory & topology from controller -> gets epoch 2 + agent-2.
    // 3. Transparently retries once on agent-2 and succeeds!
    pooled.put_item(&PutItemReq {
        table_id,
        item: sample_item("pk-z", "sk-1", "upper"),
        condition: None,
        return_values: ReturnValues::None,
    })?;
    assert_eq!(ctrl_dir_calls.load(Ordering::Relaxed), 1);
    assert_eq!(pooled.cached_directory(table_id).unwrap().epoch, 2);
    assert_eq!(b2.calls.load(Ordering::Relaxed), 1);

    // Subsequent get_item for "pk-z" routes straight to agent-2 from cache (no controller call!).
    let got = pooled.get_item(&GetItemReq {
        table_id,
        key: sample_key("pk-z", "sk-1"),
        consistent_read: true,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
    })?;
    assert_eq!(
        got.item.unwrap().get("val"),
        Some(&AttributeValue::S("upper".into()))
    );
    assert_eq!(ctrl_dir_calls.load(Ordering::Relaxed), 1);
    assert_eq!(b2.calls.load(Ordering::Relaxed), 2);

    // Lower-half key "pk-a" routes straight to agent-1 from cache.
    pooled.put_item(&PutItemReq {
        table_id,
        item: sample_item("pk-a", "sk-1", "lower"),
        condition: None,
        return_values: ReturnValues::None,
    })?;
    assert_eq!(ctrl_dir_calls.load(Ordering::Relaxed), 1);
    assert_eq!(
        pooled
            .get_item(&GetItemReq {
                table_id,
                key: sample_key("pk-a", "sk-1"),
                consistent_read: false,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            })?
            .item
            .unwrap()
            .get("val"),
        Some(&AttributeValue::S("lower".into()))
    );

    ctrl_srv.shutdown()?;
    srv1.shutdown()?;
    srv2.shutdown()?;
    Ok(())
}
