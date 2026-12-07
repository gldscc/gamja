use super::{
    query::{QueryExecOpts, run_scan_items},
    resolve_table_branch_context,
};
use crate::user_table_codec::decode_cursor;
use contracts::table::{Item, KeyScalar, TableKey, TablePort, TableSchema};
use model::{Error, Result};
use std::collections::BTreeMap;
use transport::AgentPool;

#[test]
fn resolve_table_branch_context_rejects_as_of_writes_and_normalizes_main() -> Result<()> {
    assert_eq!(resolve_table_branch_context(None, None, true)?, None);
    assert_eq!(
        resolve_table_branch_context(Some("main"), None, true)?,
        None
    );
    let write_ctx = resolve_table_branch_context(Some("exp/1"), None, true)?.unwrap();
    assert_eq!(write_ctx.branch_name.as_deref(), Some("exp/1"));
    assert_eq!(write_ctx.as_of_ms, None);

    let err =
        resolve_table_branch_context(Some("exp/1"), Some(1_700_000_000_000), true).unwrap_err();
    assert!(matches!(
        err,
        Error::InvalidArgument(ref msg)
            if msg.as_ref() == "cannot mutate a read-only historical as_of_ms snapshot"
    ));

    let read_ctx =
        resolve_table_branch_context(Some("main"), Some(1_700_000_000_000), false)?.unwrap();
    assert_eq!(read_ctx.branch_name, None);
    assert_eq!(read_ctx.as_of_ms, Some(1_700_000_000_000));
    Ok(())
}

#[test]
fn run_scan_items_traverses_and_paginates_across_split_partitions() -> Result<()> {
    use contracts::{
        controller::ReplicaGroupRecord,
        replication::{AuthorityTerm, ReplicaGroupId, ReplicaId},
        table::{
            AbortTransactReq, AckCdcReq, AttributeType, AttributeValue, BatchGetReq, BatchGetResp,
            BatchWriteReq, BatchWriteResp, CommitTransactReq, CompactVectorsReq,
            CompactVectorsResp, DeleteItemReq, DeleteItemResp, GetItemReq, GetItemResp,
            HybridQueryReq, HybridQueryResp, KeyAttribute, KeySchema, MultiVectorQueryReq,
            MultiVectorQueryResp, PartitionDirectoryPort, PartitionDirectorySnapshot, PartitionId,
            PartitionRange, PollCdcReq, PollCdcResp, PrepareTransactReq, PrepareTransactResp,
            ProvisionedThroughput, PutItemReq, PutItemResp, QueryReq, QueryResp, ScanReq, ScanResp,
            StreamConsumerPort, TableId, TableMetricsSnapshot, TableName, TransactWriteReq,
            TransactWriteResp, UpdateItemReq, UpdateItemResp, VectorQueryReq, VectorQueryResp,
            VectorSearchPort,
        },
    };
    use std::{
        net::{Ipv4Addr, SocketAddr},
        sync::Arc,
    };
    use transport::{
        AgentEndpoint, AgentPoolConfig, MultiplexServices, ServerConfig, TableServices,
        start_multiplex,
    };

    const TOKEN: &str = "console-multipart-scan-test-token-32b";

    struct SplitScanPort {
        rows: BTreeMap<String, Item>,
    }
    impl SplitScanPort {
        fn new(pks: &[&str]) -> Self {
            let mut rows = BTreeMap::new();
            for &pk in pks {
                rows.insert(
                    pk.to_owned(),
                    BTreeMap::from([("pk".into(), AttributeValue::S(pk.into()))]),
                );
            }
            Self { rows }
        }
    }
    impl TablePort for SplitScanPort {
        fn put_item(&self, _: &PutItemReq) -> Result<PutItemResp> {
            Err(Error::NotFound)
        }
        fn get_item(&self, _: &GetItemReq) -> Result<GetItemResp> {
            Err(Error::NotFound)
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
        fn scan(&self, req: &ScanReq) -> Result<ScanResp> {
            let start = req.exclusive_start_key.as_ref().and_then(|k| match &k.pk {
                KeyScalar::String(s) => Some(s.as_str()),
                _ => None,
            });
            let matched: Vec<(&String, &Item)> = self
                .rows
                .iter()
                .filter(|(pk, _)| start.is_none_or(|s| pk.as_str() > s))
                .collect();
            let take = matched.len().min(req.limit);
            let last_evaluated_key = (take < matched.len() && take > 0).then(|| TableKey {
                pk: KeyScalar::String(matched[take - 1].0.clone()),
                sk: None,
            });
            Ok(ScanResp {
                items: matched[..take]
                    .iter()
                    .map(|(_, it)| (*it).clone())
                    .collect(),
                last_evaluated_key,
                scanned_count: take,
            })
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
    impl VectorSearchPort for SplitScanPort {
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
    impl StreamConsumerPort for SplitScanPort {
        fn poll_cdc(&self, _: &PollCdcReq) -> Result<PollCdcResp> {
            Err(Error::NotFound)
        }
        fn ack_cdc(&self, _: &AckCdcReq) -> Result<()> {
            Ok(())
        }
    }
    impl PartitionDirectoryPort for SplitScanPort {
        fn get_table_schema(&self, _: TableId) -> Result<TableSchema> {
            Err(Error::NotFound)
        }
        fn get_table_schema_by_name(&self, _: &TableName) -> Result<TableSchema> {
            Err(Error::NotFound)
        }
        fn get_directory(&self, _: TableId) -> Result<PartitionDirectorySnapshot> {
            Err(Error::NotFound)
        }
        fn route_key(&self, _: TableId, _: &[u8]) -> Result<PartitionRange> {
            Err(Error::NotFound)
        }
    }

    let p0 = Arc::new(SplitScanPort::new(&["alpha", "beta"]));
    let p1 = Arc::new(SplitScanPort::new(&["mango", "zeta"]));
    let srv0 = start_multiplex(
        ServerConfig::loopback(0, TOKEN),
        MultiplexServices::default().with_table(TableServices::from_ports(
            p0.clone(),
            p0.clone(),
            p0,
        )),
    )?;
    let srv1 = start_multiplex(
        ServerConfig::loopback(0, TOKEN),
        MultiplexServices::default().with_table(TableServices::from_ports(
            p1.clone(),
            p1.clone(),
            p1,
        )),
    )?;

    let g0 = ReplicaGroupId([1; 16]);
    let g1 = ReplicaGroupId([2; 16]);
    let r0 = ReplicaId([1; 16]);
    let r1 = ReplicaId([2; 16]);
    let ep0 = AgentEndpoint {
        node_id: "node-0".into(),
        replica_id: Some(r0),
        address: SocketAddr::from((Ipv4Addr::LOCALHOST, srv0.address().port())),
        is_primary: true,
        ready: true,
    };
    let ep1 = AgentEndpoint {
        node_id: "node-1".into(),
        replica_id: Some(r1),
        address: SocketAddr::from((Ipv4Addr::LOCALHOST, srv1.address().port())),
        is_primary: false,
        ready: true,
    };
    let groups = vec![
        ReplicaGroupRecord {
            group_id: g0,
            leader_replica: r0,
            term: AuthorityTerm(1),
            members: vec![r0],
            erasure: None,
            last_promotion_ms: 1,
            sub_quorum_fail_closed: false,
        },
        ReplicaGroupRecord {
            group_id: g1,
            leader_replica: r1,
            term: AuthorityTerm(1),
            members: vec![r1],
            erasure: None,
            last_promotion_ms: 1,
            sub_quorum_fail_closed: false,
        },
    ];
    let pool = AgentPool::new(
        vec![ep0.clone(), ep1.clone()],
        AgentPoolConfig::loopback(TOKEN),
    )?;
    pool.replace_topology(1, vec![ep0, ep1], &groups)?;

    let tid = TableId(55);
    let schema = TableSchema {
        id: tid,
        name: "split_console_tbl".into(),
        ownership: contracts::table::TableOwnership::default(),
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
    };
    let split_key = KeyScalar::String("m".into()).encode_order_key()?;
    let dir = PartitionDirectorySnapshot {
        table_id: tid,
        epoch: 1,
        partitions: vec![
            PartitionRange {
                id: PartitionId(1),
                table_id: tid,
                start_key: vec![],
                end_key: Some(split_key.clone()),
                group_id: g0,
                epoch: 1,
            },
            PartitionRange {
                id: PartitionId(2),
                table_id: tid,
                start_key: split_key,
                end_key: None,
                group_id: g1,
                epoch: 1,
            },
        ],
    };

    let all = run_scan_items(
        &pool,
        None,
        Some(&dir),
        &schema,
        QueryExecOpts {
            limit: 10,
            exclusive_start_key: None,
            branch_ctx: None,
        },
    )?;
    let all_pks: Vec<&str> = all
        .items
        .iter()
        .map(|v| v["pk"].as_str().unwrap())
        .collect();
    assert_eq!(all_pks, vec!["alpha", "beta", "mango", "zeta"]);
    assert_eq!(all.count, 4);
    assert!(all.next_cursor.is_none());

    let page1 = run_scan_items(
        &pool,
        None,
        Some(&dir),
        &schema,
        QueryExecOpts {
            limit: 2,
            exclusive_start_key: None,
            branch_ctx: None,
        },
    )?;
    assert_eq!(
        page1
            .items
            .iter()
            .map(|v| v["pk"].as_str().unwrap())
            .collect::<Vec<_>>(),
        vec!["alpha", "beta"]
    );
    let cursor = page1.next_cursor.as_deref().expect("boundary cursor");
    let page2 = run_scan_items(
        &pool,
        None,
        Some(&dir),
        &schema,
        QueryExecOpts {
            limit: 10,
            exclusive_start_key: Some(decode_cursor(cursor)?),
            branch_ctx: None,
        },
    )?;
    assert_eq!(
        page2
            .items
            .iter()
            .map(|v| v["pk"].as_str().unwrap())
            .collect::<Vec<_>>(),
        vec!["mango", "zeta"]
    );
    assert!(page2.next_cursor.is_none());

    srv0.shutdown()?;
    srv1.shutdown()
}
