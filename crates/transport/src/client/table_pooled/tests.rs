use super::*;
use crate::{
    AgentEndpoint, AgentPoolConfig, MultiplexServices, ServerConfig, TableServices, start_multiplex,
};
use contracts::{
    replication::ReplicaGroupId,
    table::{
        AttributeType, AttributeValue, HybridQueryReq, HybridQueryResp, KeyAttribute, KeyScalar,
        KeySchema, MultiVectorQueryReq, MultiVectorQueryResp, ProvisionedThroughput, ReturnValues,
        TableKey,
    },
};
use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::atomic::{AtomicU64, AtomicUsize, Ordering},
};

const TEST_TOKEN: &str = "table-pooled-lru-test-token-32bytes!";

fn sample_dir(table_id: u64, epoch: u64, group_id: u8) -> PartitionDirectorySnapshot {
    PartitionDirectorySnapshot {
        table_id: TableId(table_id),
        epoch,
        partitions: vec![PartitionRange {
            id: PartitionId(1),
            table_id: TableId(table_id),
            start_key: Vec::new(),
            end_key: None,
            group_id: ReplicaGroupId([group_id; 16]),
            epoch,
        }],
    }
}

fn sample_schema(table_id: u64) -> TableSchema {
    TableSchema {
        id: TableId(table_id),
        name: format!("tbl_{table_id}"),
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
            read_capacity_units: 10,
            write_capacity_units: 10,
        },
        created_at_ms: 1_700_000_000_000,
    }
}

struct MockPartitionPort {
    epoch: AtomicU64,
    calls: AtomicUsize,
    schema_calls: AtomicUsize,
}

impl MockPartitionPort {
    fn new(epoch: u64) -> Self {
        Self {
            epoch: AtomicU64::new(epoch),
            calls: AtomicUsize::new(0),
            schema_calls: AtomicUsize::new(0),
        }
    }
}

impl TablePort for MockPartitionPort {
    fn put_item(&self, req: &PutItemReq) -> Result<PutItemResp> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        if self.epoch.load(Ordering::Acquire) == 1 {
            return Err(Error::Conflict(format!(
                "PartitionEpochMismatch for table {}",
                req.table_id
            )));
        }
        Ok(PutItemResp { attributes: None })
    }

    fn get_item(&self, _req: &GetItemReq) -> Result<GetItemResp> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        Ok(GetItemResp {
            item: Some(BTreeMap::from([(
                "pk".to_owned(),
                AttributeValue::S("k1".into()),
            )])),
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

impl VectorSearchPort for MockPartitionPort {
    fn vector_query(&self, _: &VectorQueryReq) -> Result<VectorQueryResp> {
        Err(Error::NotFound)
    }
    fn compact_vectors(&self, _: &CompactVectorsReq) -> Result<CompactVectorsResp> {
        Err(Error::NotFound)
    }
    fn hybrid_query(&self, _: &HybridQueryReq) -> Result<HybridQueryResp> {
        Err(Error::NotFound)
    }
    fn multi_vector_query(&self, _: &MultiVectorQueryReq) -> Result<MultiVectorQueryResp> {
        Err(Error::NotFound)
    }
}

impl StreamConsumerPort for MockPartitionPort {
    fn poll_cdc(&self, _: &PollCdcReq) -> Result<PollCdcResp> {
        Err(Error::NotFound)
    }
    fn ack_cdc(&self, _: &AckCdcReq) -> Result<()> {
        Ok(())
    }
}

impl PartitionDirectoryPort for MockPartitionPort {
    fn get_table_schema(&self, table_id: TableId) -> Result<TableSchema> {
        self.schema_calls.fetch_add(1, Ordering::Relaxed);
        Ok(sample_schema(table_id.0))
    }

    fn get_table_schema_by_name(&self, name: &TableName) -> Result<TableSchema> {
        let mut s = sample_schema(1);
        s.name = name.as_str().to_owned();
        Ok(s)
    }

    fn get_directory(&self, table_id: TableId) -> Result<PartitionDirectorySnapshot> {
        Ok(sample_dir(
            table_id.0,
            self.epoch.load(Ordering::Acquire),
            1,
        ))
    }

    fn route_key(&self, table_id: TableId, pk_bytes: &[u8]) -> Result<PartitionRange> {
        self.get_directory(table_id)?.locate(pk_bytes).cloned()
    }
}

#[test]
fn bounded_lru_evicts_cold_entries_and_preserves_hot_in_o1() {
    let mut lru = BoundedLru::new(3);
    lru.insert(TableId(1), 10);
    lru.insert(TableId(2), 20);
    lru.insert(TableId(3), 30);
    assert_eq!(lru.len(), 3);

    // Touch TableId(1) so TableId(2) becomes the cold LRU victim.
    assert_eq!(lru.get(&TableId(1)), Some(&10));
    lru.insert(TableId(4), 40);

    assert_eq!(lru.len(), 3);
    assert!(lru.get(&TableId(2)).is_none());
    assert_eq!(lru.get(&TableId(1)), Some(&10));
    assert_eq!(lru.get(&TableId(3)), Some(&30));
    assert_eq!(lru.get(&TableId(4)), Some(&40));

    // Removing only TableId(3) leaves the rest intact.
    assert_eq!(lru.remove(&TableId(3)), Some(30));
    assert_eq!(lru.len(), 2);
    assert!(lru.get(&TableId(3)).is_none());
}

#[test]
fn pooled_table_lru_steady_state_hits_bounded_eviction_and_epoch_mismatch_retry() -> Result<()> {
    let port = Arc::new(MockPartitionPort::new(1));
    let services = MultiplexServices::default().with_table(
        TableServices::from_ports(port.clone(), port.clone(), port.clone())
            .with_directory(port.clone()),
    );
    let srv = start_multiplex(ServerConfig::loopback(0, TEST_TOKEN), services)?;

    let ep = AgentEndpoint::direct(SocketAddr::from((
        Ipv4Addr::LOCALHOST,
        srv.address().port(),
    )));
    let pool = AgentPool::direct(ep, AgentPoolConfig::loopback(TEST_TOKEN))?;

    let fetch_calls = Arc::new(AtomicUsize::new(0));
    let epoch_state = Arc::new(AtomicU64::new(1));
    let fetch_calls_cb = fetch_calls.clone();
    let epoch_cb = epoch_state.clone();
    let port_for_cb = port.clone();

    let client = pool
        .pooled_table()
        .with_cache_capacity(2)
        .with_directory_fetcher(Arc::new(move |table_id| {
            fetch_calls_cb.fetch_add(1, Ordering::Relaxed);
            let cur_epoch = epoch_cb.load(Ordering::Acquire);
            port_for_cb.epoch.store(cur_epoch, Ordering::Release);
            Ok(sample_dir(table_id.0, cur_epoch, 1))
        }));
    assert_eq!(client.cache_capacity(), 2);

    // 1. Steady-state on-demand lookups hit LRU with 0 additional fetcher RPCs.
    let pk = KeyScalar::String("k1".into()).encode_order_key()?;
    let r1 = client.route_key(TableId(10), &pk)?;
    assert_eq!(r1.epoch, 1);
    assert_eq!(fetch_calls.load(Ordering::Relaxed), 1);

    for _ in 0..8 {
        let hit = client.route_key(TableId(10), &pk)?;
        assert_eq!(hit.epoch, 1);
        let _ = client.get_item(&GetItemReq {
            table_id: TableId(10),
            key: TableKey {
                pk: KeyScalar::String("k1".into()),
                sk: None,
            },
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        })?;
    }
    assert_eq!(fetch_calls.load(Ordering::Relaxed), 1);
    assert_eq!(client.directory_cache_len(), 1);

    // 2. Bounded eviction (`len <= cap = 2`): TableId(10) kept hot, TableId(20) evicted on TableId(30).
    client.route_key(TableId(20), &pk)?;
    assert_eq!(client.directory_cache_len(), 2);
    // Refresh recency of TableId(10) so TableId(20) is coldest.
    client.route_key(TableId(10), &pk)?;
    client.route_key(TableId(30), &pk)?;
    assert_eq!(client.directory_cache_len(), 2);
    assert!(client.cached_directory(TableId(20)).is_none());
    assert!(client.cached_directory(TableId(10)).is_some());
    assert!(client.cached_directory(TableId(30)).is_some());
    assert_eq!(fetch_calls.load(Ordering::Relaxed), 3);

    // 3. SplitPartition -> PartitionEpochMismatch invalidates ONLY TableId(10), refreshes once,
    //    and retries transparently!
    epoch_state.store(2, Ordering::Release);
    port.epoch.store(1, Ordering::Release);
    client.put_item(&PutItemReq {
        table_id: TableId(10),
        item: BTreeMap::from([("pk".to_owned(), AttributeValue::S("k1".into()))]),
        condition: None,
        return_values: ReturnValues::None,
    })?;
    // Exactly 1 refresh RPC triggered for TableId(10), TableId(30) untouched in cache.
    assert_eq!(fetch_calls.load(Ordering::Relaxed), 4);
    assert_eq!(client.cached_directory(TableId(10)).unwrap().epoch, 2);
    assert_eq!(client.cached_directory(TableId(30)).unwrap().epoch, 1);
    assert_eq!(client.schema_cache_len(), 1);
    assert_eq!(port.schema_calls.load(Ordering::Relaxed), 1);

    srv.shutdown()?;
    Ok(())
}
