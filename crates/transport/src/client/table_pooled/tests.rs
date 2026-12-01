use super::{lru::BoundedLru, *};
use crate::{
    AgentEndpoint, AgentPoolConfig, MultiplexServices, ServerConfig, TableServices, start_multiplex,
};
use contracts::{
    replication::ReplicaGroupId,
    table::{
        AbortTransactReq, AckCdcReq, AttributeType, AttributeValue, BatchGetReq, BatchGetResp,
        BatchWriteReq, BatchWriteResp, CommitTransactReq, CompactVectorsReq, CompactVectorsResp,
        DeleteItemReq, DeleteItemResp, GetItemReq, GetItemResp, HybridQueryReq, HybridQueryResp,
        KeyAttribute, KeyScalar, KeySchema, MultiVectorQueryReq, MultiVectorQueryResp,
        PartitionRange, PollCdcReq, PollCdcResp, PrepareTransactReq, PrepareTransactResp,
        ProvisionedThroughput, PutItemReq, PutItemResp, QueryReq, QueryResp, ReturnValues, ScanReq,
        ScanResp, StreamConsumerPort, TableKey, TableMetricsSnapshot, TableName, TablePort,
        TransactWriteReq, TransactWriteResp, UpdateItemReq, UpdateItemResp, VectorQueryReq,
        VectorQueryResp, VectorSearchPort,
    },
};
use std::{
    collections::BTreeMap,
    net::{Ipv4Addr, SocketAddr},
    sync::atomic::{AtomicU64, AtomicUsize, Ordering},
};

const TEST_TOKEN: &str = "table-pooled-lru-test-token-32bytes!";

fn sample_dir(tid: u64, epoch: u64) -> PartitionDirectorySnapshot {
    PartitionDirectorySnapshot {
        table_id: TableId(tid),
        epoch,
        partitions: vec![PartitionRange {
            id: PartitionId(1),
            table_id: TableId(tid),
            start_key: vec![],
            end_key: None,
            group_id: ReplicaGroupId([1; 16]),
            epoch,
        }],
    }
}

fn sample_schema(tid: u64) -> TableSchema {
    TableSchema {
        id: TableId(tid),
        name: format!("tbl_{tid}"),
        key_schema: KeySchema {
            partition_key: KeyAttribute {
                name: "pk".into(),
                kind: AttributeType::String,
            },
            sort_key: None,
        },
        lsis: vec![],
        gsis: vec![],
        vector_indexes: vec![],
        sparse_indexes: vec![],
        payload_indexes: vec![],
        multi_vector_indexes: vec![],
        ttl: None,
        throughput: ProvisionedThroughput {
            read_capacity_units: 10,
            write_capacity_units: 10,
        },
        created_at_ms: 1_700_000_000_000,
    }
}

struct MockPort {
    epoch: AtomicU64,
    schema_calls: AtomicUsize,
}
impl TablePort for MockPort {
    fn put_item(&self, req: &PutItemReq) -> Result<PutItemResp> {
        if self.epoch.load(Ordering::Acquire) == 1 {
            return Err(Error::Conflict(format!(
                "PartitionEpochMismatch for table {}",
                req.table_id
            )));
        }
        Ok(PutItemResp { attributes: None })
    }
    fn get_item(&self, _: &GetItemReq) -> Result<GetItemResp> {
        Ok(GetItemResp {
            item: Some(BTreeMap::from([(
                "pk".into(),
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
impl VectorSearchPort for MockPort {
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
impl StreamConsumerPort for MockPort {
    fn poll_cdc(&self, _: &PollCdcReq) -> Result<PollCdcResp> {
        Err(Error::NotFound)
    }
    fn ack_cdc(&self, _: &AckCdcReq) -> Result<()> {
        Ok(())
    }
}
impl PartitionDirectoryPort for MockPort {
    fn get_table_schema(&self, tid: TableId) -> Result<TableSchema> {
        self.schema_calls.fetch_add(1, Ordering::Relaxed);
        Ok(sample_schema(tid.0))
    }
    fn get_table_schema_by_name(&self, name: &TableName) -> Result<TableSchema> {
        let mut s = sample_schema(1);
        s.name = name.as_str().into();
        Ok(s)
    }
    fn get_directory(&self, tid: TableId) -> Result<PartitionDirectorySnapshot> {
        Ok(sample_dir(tid.0, self.epoch.load(Ordering::Acquire)))
    }
    fn route_key(&self, tid: TableId, pk: &[u8]) -> Result<PartitionRange> {
        self.get_directory(tid)?.locate(pk).cloned()
    }
}

#[test]
fn bounded_lru_and_pooled_table_cache_eviction_and_epoch_mismatch_retry() -> Result<()> {
    let mut lru = BoundedLru::new(3);
    for (id, v) in [(1, 10), (2, 20), (3, 30)] {
        lru.insert(TableId(id), v);
    }
    assert_eq!(lru.get(&TableId(1)), Some(&10));
    lru.insert(TableId(4), 40);
    assert!(lru.get(&TableId(2)).is_none());
    assert_eq!(
        (
            lru.get(&TableId(1)).copied(),
            lru.get(&TableId(3)).copied(),
            lru.get(&TableId(4)).copied(),
        ),
        (Some(10), Some(30), Some(40))
    );
    assert_eq!(lru.remove(&TableId(3)), Some(30));
    assert_eq!(lru.len(), 2);

    let port = Arc::new(MockPort {
        epoch: AtomicU64::new(1),
        schema_calls: AtomicUsize::new(0),
    });
    let srv = start_multiplex(
        ServerConfig::loopback(0, TEST_TOKEN),
        MultiplexServices::default().with_table(
            TableServices::from_ports(port.clone(), port.clone(), port.clone())
                .with_directory(port.clone()),
        ),
    )?;
    let pool = AgentPool::direct(
        AgentEndpoint::direct(SocketAddr::from((
            Ipv4Addr::LOCALHOST,
            srv.address().port(),
        ))),
        AgentPoolConfig::loopback(TEST_TOKEN),
    )?;
    let (fetches, epoch) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicU64::new(1)));
    let (fc, ec, pc) = (fetches.clone(), epoch.clone(), port.clone());
    let cli = pool
        .pooled_table()
        .with_cache_capacity(2)
        .with_directory_fetcher(Arc::new(move |tid| {
            fc.fetch_add(1, Ordering::Relaxed);
            let e = ec.load(Ordering::Acquire);
            pc.epoch.store(e, Ordering::Release);
            Ok(sample_dir(tid.0, e))
        }));
    assert_eq!(cli.cache_capacity(), 2);

    let pk = KeyScalar::String("k1".into()).encode_order_key()?;
    assert_eq!(cli.route_key(TableId(10), &pk)?.epoch, 1);
    for _ in 0..8 {
        assert_eq!(cli.route_key(TableId(10), &pk)?.epoch, 1);
        cli.get_item(&GetItemReq {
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
    assert_eq!(
        (fetches.load(Ordering::Relaxed), cli.directory_cache_len()),
        (1, 1)
    );

    cli.route_key(TableId(20), &pk)?;
    cli.route_key(TableId(10), &pk)?;
    cli.route_key(TableId(30), &pk)?;
    assert_eq!(
        (cli.directory_cache_len(), fetches.load(Ordering::Relaxed)),
        (2, 3)
    );
    assert!(
        cli.cached_directory(TableId(20)).is_none()
            && cli.cached_directory(TableId(10)).is_some()
            && cli.cached_directory(TableId(30)).is_some()
    );

    epoch.store(2, Ordering::Release);
    port.epoch.store(1, Ordering::Release);
    cli.put_item(&PutItemReq {
        table_id: TableId(10),
        item: BTreeMap::from([("pk".into(), AttributeValue::S("k1".into()))]),
        condition: None,
        return_values: ReturnValues::None,
    })?;
    assert_eq!(
        (
            fetches.load(Ordering::Relaxed),
            cli.cached_directory(TableId(10)).unwrap().epoch,
            cli.cached_directory(TableId(30)).unwrap().epoch
        ),
        (4, 2, 1)
    );
    assert_eq!(
        (
            cli.schema_cache_len(),
            port.schema_calls.load(Ordering::Relaxed)
        ),
        (1, 1)
    );
    srv.shutdown()
}
