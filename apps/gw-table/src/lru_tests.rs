use crate::{
    admission::TableAdmissionController,
    auth_sigv4::SigV4Verifier,
    config::{StaticTableCredential, TableGatewayConfig},
    coordinator_2pc::PartitionExecutor,
    gateway::{GatewayApp, LiveTableBackend, serve_http},
};
use contracts::{
    replication::{ReplicaGroupId, ReplicaId},
    table::{
        AbortTransactReq, AckCdcReq, AttributeType, BatchGetReq, BatchGetResp, BatchWriteReq,
        BatchWriteResp, CommitTransactReq, CompactVectorsReq, CompactVectorsResp, DeleteItemReq,
        DeleteItemResp, GetItemReq, GetItemResp, Item, KeyAttribute, KeyScalar, KeySchema,
        PartitionDirectoryPort, PartitionDirectorySnapshot, PartitionId, PartitionRange,
        PollCdcReq, PollCdcResp, PrepareTransactReq, PrepareTransactResp, ProvisionedThroughput,
        PutItemReq, PutItemResp, QueryReq, QueryResp, ScanReq, ScanResp, StreamConsumerPort,
        TableId, TableMetricsSnapshot, TableName, TablePort, TableSchema, TransactWriteReq,
        TransactWriteResp, UpdateItemReq, UpdateItemResp, VectorQueryReq, VectorQueryResp,
        VectorSearchPort,
    },
};
use model::{Error, Result};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::watch,
};
use transport::{
    AgentEndpoint, AgentPool, AgentPoolConfig, MultiplexServices, ServerConfig, TableServices,
    start_multiplex,
};

const TEST_TOKEN: &str = "gw-table-lru-test-token-32bytes!!";
const TEST_AK: &str = "AKIAIOSFODNN7EXAMPLE";
const TEST_SK: &str = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";

fn test_schema(id: u64, name: &str) -> TableSchema {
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
        throughput: ProvisionedThroughput {
            read_capacity_units: 100,
            write_capacity_units: 100,
        },
        created_at_ms: 1_700_000_000_000,
    }
}

fn dir_single(table_id: u64, epoch: u64, group: u8) -> PartitionDirectorySnapshot {
    PartitionDirectorySnapshot {
        table_id: TableId(table_id),
        epoch,
        partitions: vec![PartitionRange {
            id: PartitionId(1),
            table_id: TableId(table_id),
            start_key: Vec::new(),
            end_key: None,
            group_id: ReplicaGroupId([group; 16]),
            epoch,
        }],
    }
}

fn dir_split(table_id: u64, epoch: u64, split_pk: &[u8]) -> PartitionDirectorySnapshot {
    PartitionDirectorySnapshot {
        table_id: TableId(table_id),
        epoch,
        partitions: vec![
            PartitionRange {
                id: PartitionId(1),
                table_id: TableId(table_id),
                start_key: Vec::new(),
                end_key: Some(split_pk.to_vec()),
                group_id: ReplicaGroupId([1; 16]),
                epoch,
            },
            PartitionRange {
                id: PartitionId(2),
                table_id: TableId(table_id),
                start_key: split_pk.to_vec(),
                end_key: None,
                group_id: ReplicaGroupId([2; 16]),
                epoch,
            },
        ],
    }
}

struct MockSplitAgentPort {
    group: u8,
    epoch: Arc<AtomicU64>,
    split_key: Vec<u8>,
    rows: Mutex<BTreeMap<(TableId, Vec<u8>), Item>>,
    calls: AtomicUsize,
}

impl MockSplitAgentPort {
    fn new(group: u8, epoch: Arc<AtomicU64>, split_key: Vec<u8>) -> Self {
        Self {
            group,
            epoch,
            split_key,
            rows: Mutex::new(BTreeMap::new()),
            calls: AtomicUsize::new(0),
        }
    }
}

impl TablePort for MockSplitAgentPort {
    fn put_item(&self, req: &PutItemReq) -> Result<PutItemResp> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        let pk_val = req
            .item
            .get("pk")
            .unwrap()
            .as_key_scalar(AttributeType::String)?;
        let pk_bytes = pk_val.encode_order_key()?;
        if self.epoch.load(Ordering::Acquire) >= 2 && self.group == 1 && pk_bytes >= self.split_key
        {
            return Err(Error::Conflict(format!(
                "PartitionEpochMismatch for table {} at epoch 2",
                req.table_id
            )));
        }
        let mut g = self.rows.lock().unwrap();
        let old = g.insert((req.table_id, pk_bytes), req.item.clone());
        Ok(PutItemResp { attributes: old })
    }

    fn get_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        let pk_bytes = req.key.encode_partition_key()?;
        if self.epoch.load(Ordering::Acquire) >= 2 && self.group == 1 && pk_bytes >= self.split_key
        {
            return Err(Error::Conflict("PartitionEpochMismatch".into()));
        }
        let g = self.rows.lock().unwrap();
        Ok(GetItemResp {
            item: g.get(&(req.table_id, pk_bytes)).cloned(),
        })
    }

    fn update_item(&self, _: &UpdateItemReq) -> Result<UpdateItemResp> {
        Err(Error::NotFound)
    }
    fn delete_item(&self, _: &DeleteItemReq) -> Result<DeleteItemResp> {
        Err(Error::NotFound)
    }
    fn query(&self, _: &QueryReq) -> Result<QueryResp> {
        Err(Error::NotFound)
    }
    fn scan(&self, _: &ScanReq) -> Result<ScanResp> {
        Err(Error::NotFound)
    }
    fn batch_get(&self, _: &BatchGetReq) -> Result<BatchGetResp> {
        Err(Error::NotFound)
    }
    fn batch_write(&self, _: &BatchWriteReq) -> Result<BatchWriteResp> {
        Err(Error::NotFound)
    }
    fn transact_write(&self, _: &TransactWriteReq) -> Result<TransactWriteResp> {
        Err(Error::NotFound)
    }
    fn prepare_transact_item(&self, _: &PrepareTransactReq) -> Result<PrepareTransactResp> {
        Err(Error::NotFound)
    }
    fn commit_transact(&self, _: &CommitTransactReq) -> Result<()> {
        Ok(())
    }
    fn abort_transact(&self, _: &AbortTransactReq) -> Result<()> {
        Ok(())
    }
    fn table_metrics(&self, _: TableId) -> Result<TableMetricsSnapshot> {
        Err(Error::NotFound)
    }
}

impl VectorSearchPort for MockSplitAgentPort {
    fn vector_query(&self, _: &VectorQueryReq) -> Result<VectorQueryResp> {
        Err(Error::NotFound)
    }
    fn compact_vectors(&self, _: &CompactVectorsReq) -> Result<CompactVectorsResp> {
        Err(Error::NotFound)
    }
}

impl StreamConsumerPort for MockSplitAgentPort {
    fn poll_cdc(&self, _: &PollCdcReq) -> Result<PollCdcResp> {
        Err(Error::NotFound)
    }
    fn ack_cdc(&self, _: &AckCdcReq) -> Result<()> {
        Ok(())
    }
}

impl PartitionDirectoryPort for MockSplitAgentPort {
    fn get_table_schema(&self, table_id: TableId) -> Result<TableSchema> {
        Ok(test_schema(table_id.0, &format!("tbl_{}", table_id.0)))
    }
    fn get_table_schema_by_name(&self, name: &TableName) -> Result<TableSchema> {
        Ok(test_schema(1, name.as_str()))
    }
    fn get_directory(&self, table_id: TableId) -> Result<PartitionDirectorySnapshot> {
        let ep = self.epoch.load(Ordering::Acquire);
        if ep >= 2 && table_id == TableId(1) {
            Ok(dir_split(1, 2, &self.split_key))
        } else {
            Ok(dir_single(table_id.0, 1, 1))
        }
    }
    fn route_key(&self, table_id: TableId, pk_bytes: &[u8]) -> Result<PartitionRange> {
        self.get_directory(table_id)?.locate(pk_bytes).cloned()
    }
}

async fn post_dynamo_unsigned(addr: SocketAddr, target: &str, body: &Value) -> (u16, Value) {
    let bytes = serde_json::to_vec(body).unwrap();
    let req = format!(
        "POST / HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\nX-Amz-Target: {target}\r\n\r\n",
        bytes.len()
    );
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(req.as_bytes()).await.unwrap();
    stream.write_all(&bytes).await.unwrap();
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

#[tokio::test]
async fn live_backend_lru_bounded_eviction_steady_state_hits_and_split_retry() -> Result<()> {
    let split_pk = KeyScalar::String("m".into()).encode_order_key()?;
    let epoch = Arc::new(AtomicU64::new(1));
    let p1 = Arc::new(MockSplitAgentPort::new(1, epoch.clone(), split_pk.clone()));
    let p2 = Arc::new(MockSplitAgentPort::new(2, epoch.clone(), split_pk.clone()));

    let srv1 = start_multiplex(
        ServerConfig::loopback(0, TEST_TOKEN),
        MultiplexServices::default().with_table(
            TableServices::from_ports(p1.clone(), p1.clone(), p1.clone())
                .with_directory(p1.clone()),
        ),
    )?;
    let srv2 = start_multiplex(
        ServerConfig::loopback(0, TEST_TOKEN),
        MultiplexServices::default().with_table(
            TableServices::from_ports(p2.clone(), p2.clone(), p2.clone())
                .with_directory(p2.clone()),
        ),
    )?;

    let rep1 = ReplicaId([1; 16]);
    let rep2 = ReplicaId([2; 16]);
    let pool = AgentPool::new(
        vec![
            AgentEndpoint {
                node_id: "agent-1".into(),
                replica_id: Some(rep1),
                address: srv1.address(),
                is_primary: true,
                ready: true,
            },
            AgentEndpoint {
                node_id: "agent-2".into(),
                replica_id: Some(rep2),
                address: srv2.address(),
                is_primary: false,
                ready: true,
            },
        ],
        AgentPoolConfig::loopback(TEST_TOKEN),
    )?;
    pool.replace_group_leaders(
        1,
        &[
            contracts::controller::ReplicaGroupRecord {
                group_id: ReplicaGroupId([1; 16]),
                leader_replica: rep1,
                term: contracts::replication::AuthorityTerm(1),
                members: vec![rep1],
                erasure: None,
                last_promotion_ms: 0,
                sub_quorum_fail_closed: false,
            },
            contracts::controller::ReplicaGroupRecord {
                group_id: ReplicaGroupId([2; 16]),
                leader_replica: rep2,
                term: contracts::replication::AuthorityTerm(1),
                members: vec![rep2],
                erasure: None,
                last_promotion_ms: 0,
                sub_quorum_fail_closed: false,
            },
        ],
    )?;

    let fetch_calls = Arc::new(AtomicUsize::new(0));
    let fetch_calls_cb = fetch_calls.clone();
    let epoch_cb = epoch.clone();
    let split_cb = split_pk.clone();

    let backend = Arc::new(
        LiveTableBackend::with_cache_capacity(pool, None, 2).with_directory_fetcher(Arc::new(
            move |tid| {
                fetch_calls_cb.fetch_add(1, Ordering::Relaxed);
                let ep = epoch_cb.load(Ordering::Acquire);
                if ep >= 2 && tid == TableId(1) {
                    Ok(dir_split(1, 2, &split_cb))
                } else {
                    Ok(dir_single(tid.0, 1, 1))
                }
            },
        )),
    );
    assert_eq!(backend.cache_capacity(), 2);

    // 1. Seed schemas + verify bounded eviction (`len <= cap = 2`) and steady-state LRU hits.
    backend.put_cached_schema(test_schema(1, "tbl_1"));
    backend.put_cached_schema(test_schema(2, "tbl_2"));
    assert_eq!(backend.schema_cache_len(), 2);
    // Touch tbl_1 so tbl_2 becomes cold LRU victim.
    assert_eq!(backend.resolve_schema("tbl_1").unwrap().id, TableId(1));
    backend.put_cached_schema(test_schema(3, "tbl_3"));
    assert_eq!(backend.schema_cache_len(), 2);

    let pk_a = KeyScalar::String("a".into()).encode_order_key()?;
    assert_eq!(backend.route_key(TableId(1), &pk_a).unwrap().epoch, 1);
    assert_eq!(fetch_calls.load(Ordering::Relaxed), 1);

    // Steady-state lookups hit LRU with 0 fetcher RPCs.
    for _ in 0..10 {
        assert_eq!(backend.route_key(TableId(1), &pk_a).unwrap().epoch, 1);
    }
    assert_eq!(fetch_calls.load(Ordering::Relaxed), 1);

    // Populate TableId(2) and TableId(3) while keeping TableId(1) hot -> TableId(2) evicted.
    backend.route_key(TableId(2), &pk_a).unwrap();
    backend.route_key(TableId(1), &pk_a).unwrap();
    backend.route_key(TableId(3), &pk_a).unwrap();
    assert_eq!(backend.directory_cache_len(), 2);
    assert!(backend.cached_directory(TableId(2)).is_none());
    assert!(backend.cached_directory(TableId(1)).is_some());
    assert!(backend.cached_directory(TableId(3)).is_some());
    assert_eq!(fetch_calls.load(Ordering::Relaxed), 3);

    // 2. Mount HTTP gateway and simulate SplitPartition -> PartitionEpochMismatch 1-hop retry!
    let adm = Arc::new(TableAdmissionController::new(16, 1024 * 1024, 0, 0, 5)?);
    let verifier = Arc::new(SigV4Verifier::new(
        "us-east-1",
        false,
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
    )?);
    let app = GatewayApp::new(
        backend.clone(),
        backend.clone(),
        backend.clone(),
        adm,
        verifier,
        1024 * 1024,
        Duration::from_secs(5),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let http_addr = listener.local_addr()?;
    let (stop_tx, stop_rx) = watch::channel(false);
    let server = tokio::spawn(async move {
        serve_http(listener, app, 16, Duration::from_secs(5), stop_rx)
            .await
            .unwrap();
    });

    // Advance split epoch to 2 on backend & fetcher while gateway LRU still caches epoch 1 for tbl_1.
    epoch.store(2, Ordering::Release);
    let (status, _) = post_dynamo_unsigned(
        http_addr,
        "DynamoDB_20120810.PutItem",
        &json!({
            "TableName": "tbl_1",
            "Item": { "pk": {"S": "zeta"} }
        }),
    )
    .await;
    assert_eq!(status, 200);
    // Exactly 1 refresh RPC triggered for tbl_1; tbl_3 stayed untouched in LRU!
    assert_eq!(fetch_calls.load(Ordering::Relaxed), 4);
    assert_eq!(backend.cached_directory(TableId(1)).unwrap().epoch, 2);
    assert_eq!(backend.cached_directory(TableId(3)).unwrap().epoch, 1);
    assert_eq!(p2.calls.load(Ordering::Relaxed), 1);

    // Subsequent GetItem hits refreshed epoch-2 LRU -> routes directly to agent-2 with 0 refreshes!
    let (status, got) = post_dynamo_unsigned(
        http_addr,
        "DynamoDB_20120810.GetItem",
        &json!({
            "TableName": "tbl_1",
            "Key": { "pk": {"S": "zeta"} }
        }),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(got["Item"]["pk"]["S"], "zeta");
    assert_eq!(fetch_calls.load(Ordering::Relaxed), 4);
    assert_eq!(p2.calls.load(Ordering::Relaxed), 2);

    // Config validation bounds for directory_cache_capacity.
    let mut cfg = TableGatewayConfig::default();
    assert_eq!(cfg.directory_cache_capacity, 4096);
    cfg.directory_cache_capacity = 0;
    assert!(cfg.validate().is_err());

    let _ = stop_tx.send(true);
    server.await.unwrap();
    srv1.shutdown()?;
    srv2.shutdown()?;
    Ok(())
}
