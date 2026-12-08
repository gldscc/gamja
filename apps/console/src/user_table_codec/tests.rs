use super::{MAX_ENCODED_CURSOR_LEN, client_for_key, decode_cursor, encode_cursor};
use contracts::controller::ReplicaGroupRecord;
use contracts::replication::{AuthorityTerm, ReplicaGroupId, ReplicaId};
use contracts::table::{
    AbortTransactReq, AckCdcReq, AttributeValue, BatchGetReq, BatchGetResp, BatchWriteReq,
    BatchWriteResp, CommitTransactReq, CompactVectorsReq, CompactVectorsResp, DeleteItemReq,
    DeleteItemResp, GetItemReq, GetItemResp, HybridQueryReq, HybridQueryResp, KeyScalar,
    MAX_PARTITION_KEY_BYTES, MAX_PARTITIONS_PER_TABLE, MAX_SORT_KEY_BYTES, MultiVectorQueryReq,
    MultiVectorQueryResp, PartitionDirectoryPort, PartitionDirectorySnapshot, PartitionId,
    PartitionRange, PollCdcReq, PollCdcResp, PrepareTransactReq, PrepareTransactResp, PutItemReq,
    PutItemResp, QueryReq, QueryResp, StreamConsumerPort, TableId, TableKey, TableMetricsSnapshot,
    TableName, TablePort, TableSchema, TransactWriteReq, TransactWriteResp, UpdateItemReq,
    UpdateItemResp, VectorQueryReq, VectorQueryResp, VectorSearchPort,
};
use model::{Error, Result};
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use transport::{
    AgentEndpoint, AgentPool, MultiplexServices, ServerHandle, TableClient, TableServices,
};

struct RoutingStubPort {
    group_label: String,
    routed_range: Option<PartitionRange>,
}

impl RoutingStubPort {
    fn new(group_label: &str) -> Self {
        Self {
            group_label: group_label.to_owned(),
            routed_range: None,
        }
    }

    fn with_route(mut self, range: PartitionRange) -> Self {
        self.routed_range = Some(range);
        self
    }
}

impl TablePort for RoutingStubPort {
    fn put_item(&self, _: &PutItemReq) -> Result<PutItemResp> {
        Err(Error::NotFound)
    }
    fn get_item(&self, _: &GetItemReq) -> Result<GetItemResp> {
        Ok(GetItemResp {
            item: Some(BTreeMap::from([(
                "group".into(),
                AttributeValue::S(self.group_label.clone()),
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

impl VectorSearchPort for RoutingStubPort {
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

impl StreamConsumerPort for RoutingStubPort {
    fn poll_cdc(&self, _: &PollCdcReq) -> Result<PollCdcResp> {
        Err(Error::NotFound)
    }
    fn ack_cdc(&self, _: &AckCdcReq) -> Result<()> {
        Ok(())
    }
}

impl PartitionDirectoryPort for RoutingStubPort {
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
        self.routed_range.clone().ok_or(Error::NotFound)
    }
}

fn str_key(pk: &str) -> TableKey {
    TableKey {
        pk: KeyScalar::String(pk.to_owned()),
        sk: None,
    }
}

fn encode_str_pk(pk: &str) -> Vec<u8> {
    str_key(pk)
        .encode_partition_key()
        .expect("encode string partition key")
}

fn routed_group(client: &TableClient, table_id: TableId, key: &TableKey) -> String {
    let resp = client
        .get_item(&GetItemReq {
            table_id,
            key: key.clone(),
            consistent_read: false,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        })
        .expect("stub get_item succeeds");
    match resp.item.and_then(|mut it| it.remove("group")) {
        Some(AttributeValue::S(label)) => label,
        other => panic!("unexpected stub response: {other:?}"),
    }
}

fn build_pool(
    ports: Vec<Arc<RoutingStubPort>>,
) -> Result<(AgentPool, Vec<ReplicaGroupId>, Vec<ServerHandle>)> {
    let mtls = crate::test_mtls::get();
    let mut handles = Vec::with_capacity(ports.len());
    let mut endpoints = Vec::with_capacity(ports.len());
    let mut group_ids = Vec::with_capacity(ports.len());
    let mut groups = Vec::with_capacity(ports.len());

    for (idx, port) in ports.into_iter().enumerate() {
        let srv = mtls.serve(
            MultiplexServices::default().with_table(
                TableServices::from_ports(port.clone(), port.clone(), port.clone())
                    .with_directory(port),
            ),
        )?;
        let tag = u8::try_from(idx + 1).expect("test group index fits u8");
        let gid = ReplicaGroupId([tag; 16]);
        let rid = ReplicaId([tag; 16]);
        endpoints.push(AgentEndpoint {
            node_id: format!("node-{idx}"),
            replica_id: Some(rid),
            address: SocketAddr::from((Ipv4Addr::LOCALHOST, srv.address().port())),
            is_primary: idx == 0,
            ready: true,
        });
        groups.push(ReplicaGroupRecord {
            group_id: gid,
            leader_replica: rid,
            term: AuthorityTerm(1),
            members: vec![rid],
            erasure: None,
            last_promotion_ms: 1,
            sub_quorum_fail_closed: false,
        });
        group_ids.push(gid);
        handles.push(srv);
    }

    let pool = AgentPool::new(endpoints.clone(), mtls.pool_cfg())?;
    pool.replace_topology(1, endpoints, &groups)?;
    Ok((pool, group_ids, handles))
}

#[test]
fn client_for_key_routes_first_interior_and_final_partitions() -> Result<()> {
    let (pool, groups, _handles) = build_pool(vec![
        Arc::new(RoutingStubPort::new("g0")),
        Arc::new(RoutingStubPort::new("g1")),
        Arc::new(RoutingStubPort::new("g2")),
        Arc::new(RoutingStubPort::new("g3")),
    ])?;
    let tid = TableId(660);
    let split1 = encode_str_pk("d");
    let split2 = encode_str_pk("m");
    let split3 = encode_str_pk("t");
    let dir = PartitionDirectorySnapshot {
        table_id: tid,
        epoch: 1,
        partitions: vec![
            PartitionRange {
                id: PartitionId(1),
                table_id: tid,
                start_key: vec![],
                end_key: Some(split1.clone()),
                group_id: groups[0],
                epoch: 1,
            },
            PartitionRange {
                id: PartitionId(2),
                table_id: tid,
                start_key: split1,
                end_key: Some(split2.clone()),
                group_id: groups[1],
                epoch: 1,
            },
            PartitionRange {
                id: PartitionId(3),
                table_id: tid,
                start_key: split2,
                end_key: Some(split3.clone()),
                group_id: groups[2],
                epoch: 1,
            },
            PartitionRange {
                id: PartitionId(4),
                table_id: tid,
                start_key: split3,
                end_key: None,
                group_id: groups[3],
                epoch: 1,
            },
        ],
    };
    dir.validate()?;

    for (pk, expected) in [
        ("a", "g0"),
        ("c", "g0"),
        ("d", "g1"),
        ("k", "g1"),
        ("m", "g2"),
        ("s", "g2"),
        ("t", "g3"),
        ("z", "g3"),
    ] {
        let key = str_key(pk);
        let client = client_for_key(&pool, Some(&dir), tid, &key)?;
        assert_eq!(routed_group(&client, tid, &key), expected, "key={pk}");
    }
    Ok(())
}

#[test]
fn client_for_key_falls_back_when_group_client_unavailable() -> Result<()> {
    let tid = TableId(661);
    let g1_hint = ReplicaGroupId([2; 16]);
    let routed_range = PartitionRange {
        id: PartitionId(2),
        table_id: tid,
        start_key: encode_str_pk("m"),
        end_key: None,
        group_id: g1_hint,
        epoch: 1,
    };
    let (pool, groups, _handles) = build_pool(vec![
        Arc::new(RoutingStubPort::new("g0").with_route(routed_range)),
        Arc::new(RoutingStubPort::new("g1")),
    ])?;
    let missing_group = ReplicaGroupId([99; 16]);
    let split1 = encode_str_pk("g");
    let split2 = encode_str_pk("r");

    // Partition 1 points to an unavailable group -> falls back to primary_table_client (g0).
    let dir = PartitionDirectorySnapshot {
        table_id: tid,
        epoch: 1,
        partitions: vec![
            PartitionRange {
                id: PartitionId(1),
                table_id: tid,
                start_key: vec![],
                end_key: Some(split1.clone()),
                group_id: groups[0],
                epoch: 1,
            },
            PartitionRange {
                id: PartitionId(2),
                table_id: tid,
                start_key: split1.clone(),
                end_key: Some(split2.clone()),
                group_id: missing_group,
                epoch: 1,
            },
            PartitionRange {
                id: PartitionId(3),
                table_id: tid,
                start_key: split2.clone(),
                end_key: None,
                group_id: groups[1],
                epoch: 1,
            },
        ],
    };
    dir.validate()?;

    let key_missing = str_key("m");
    let fallback_client = client_for_key(&pool, Some(&dir), tid, &key_missing)?;
    assert_eq!(routed_group(&fallback_client, tid, &key_missing), "g0");

    // When both the target group and partition 0's group are unavailable, fall back to pool default.
    let dir_all_missing = PartitionDirectorySnapshot {
        table_id: tid,
        epoch: 1,
        partitions: vec![
            PartitionRange {
                id: PartitionId(1),
                table_id: tid,
                start_key: vec![],
                end_key: Some(split1.clone()),
                group_id: missing_group,
                epoch: 1,
            },
            PartitionRange {
                id: PartitionId(2),
                table_id: tid,
                start_key: split1,
                end_key: None,
                group_id: missing_group,
                epoch: 1,
            },
        ],
    };
    dir_all_missing.validate()?;
    let default_client = client_for_key(&pool, Some(&dir_all_missing), tid, &key_missing)?;
    assert_eq!(routed_group(&default_client, tid, &key_missing), "g0");

    // When dir is None, route_key RPC on primary client routes to g1.
    let remote_routed = client_for_key(&pool, None, tid, &key_missing)?;
    assert_eq!(routed_group(&remote_routed, tid, &key_missing), "g1");
    Ok(())
}

#[test]
fn client_for_key_routes_4096_partitions_via_binary_search() -> Result<()> {
    let (pool, groups, _handles) = build_pool(vec![
        Arc::new(RoutingStubPort::new("g0")),
        Arc::new(RoutingStubPort::new("g1")),
        Arc::new(RoutingStubPort::new("g2")),
        Arc::new(RoutingStubPort::new("g3")),
    ])?;
    let tid = TableId(662);
    let mut partitions = Vec::with_capacity(MAX_PARTITIONS_PER_TABLE);
    for idx in 0..MAX_PARTITIONS_PER_TABLE {
        let start_key = if idx == 0 {
            vec![]
        } else {
            encode_str_pk(&format!("k{idx:04}"))
        };
        let end_key = if idx + 1 == MAX_PARTITIONS_PER_TABLE {
            None
        } else {
            Some(encode_str_pk(&format!("k{:04}", idx + 1)))
        };
        partitions.push(PartitionRange {
            id: PartitionId((idx + 1) as u64),
            table_id: tid,
            start_key,
            end_key,
            group_id: groups[idx % groups.len()],
            epoch: 1,
        });
    }
    let dir = PartitionDirectorySnapshot {
        table_id: tid,
        epoch: 1,
        partitions,
    };
    dir.validate()?;

    // Verify canonical locate() across all 4,096 partitions and bounded O(log P) comparisons.
    let max_binary_probes = (MAX_PARTITIONS_PER_TABLE + 1).ilog2() as usize + 1;
    for idx in 0..MAX_PARTITIONS_PER_TABLE {
        let pk_str = format!("k{idx:04}");
        let pk_bytes = encode_str_pk(&pk_str);
        let located = dir.locate(&pk_bytes)?;
        assert_eq!(located.id, PartitionId((idx + 1) as u64));
        assert_eq!(located.group_id, groups[idx % groups.len()]);

        let probes = AtomicUsize::new(0);
        let pos = dir.partitions.partition_point(|part| {
            probes.fetch_add(1, Ordering::Relaxed);
            part.start_key.as_slice() <= pk_bytes.as_slice()
        });
        assert_eq!(pos, idx + 1);
        assert!(
            probes.load(Ordering::Relaxed) <= max_binary_probes,
            "idx={idx} exceeded O(log P) probe bound ({max_binary_probes})"
        );
    }

    // Verify end-to-end client_for_key routing across first, interior, and final partitions.
    for idx in [0, 1, 2, 511, 1024, 2047, 2048, 3072, 4094, 4095] {
        let key = str_key(&format!("k{idx:04}"));
        let client = client_for_key(&pool, Some(&dir), tid, &key)?;
        let expected = format!("g{}", idx % groups.len());
        assert_eq!(routed_group(&client, tid, &key), expected, "idx={idx}");
    }

    // Deterministic proof that client_for_key delegates to PartitionDirectorySnapshot::locate
    // (binary search) rather than linear scanning: for an unsorted snapshot
    // [("", "m", g0), ("z", None, g1), ("m", "z", g2)], linear scan would match index 2 (g2),
    // while binary search probes index 1 ("z" > "n"), lands on index 0 ("", "m"), returns
    // Err(NotFound), and falls back to primary_table_client (g0).
    let unsorted_dir = PartitionDirectorySnapshot {
        table_id: tid,
        epoch: 1,
        partitions: vec![
            PartitionRange {
                id: PartitionId(1),
                table_id: tid,
                start_key: vec![],
                end_key: Some(encode_str_pk("m")),
                group_id: groups[0],
                epoch: 1,
            },
            PartitionRange {
                id: PartitionId(2),
                table_id: tid,
                start_key: encode_str_pk("z"),
                end_key: None,
                group_id: groups[1],
                epoch: 1,
            },
            PartitionRange {
                id: PartitionId(3),
                table_id: tid,
                start_key: encode_str_pk("m"),
                end_key: Some(encode_str_pk("z")),
                group_id: groups[2],
                epoch: 1,
            },
        ],
    };
    let probe_key = str_key("n");
    assert!(
        unsorted_dir
            .locate(&probe_key.encode_partition_key()?)
            .is_err()
    );
    let routed = client_for_key(&pool, Some(&unsorted_dir), tid, &probe_key)?;
    assert_eq!(routed_group(&routed, tid, &probe_key), "g0");
    Ok(())
}

#[test]
fn cursor_round_trips_maximum_json_escaped_keys() -> Result<()> {
    let pk = KeyScalar::String("\0".repeat(MAX_PARTITION_KEY_BYTES));
    let sk = KeyScalar::String("\0".repeat(MAX_SORT_KEY_BYTES));
    for sk in [None, Some(sk)] {
        let key = TableKey { pk: pk.clone(), sk };
        key.validate()?;
        let cursor = encode_cursor(&key)?;
        if key.sk.is_some() {
            assert_eq!(cursor.len(), MAX_ENCODED_CURSOR_LEN);
        }
        assert_eq!(decode_cursor(&cursor)?, key);
    }
    Ok(())
}

#[test]
fn cursor_round_trips_maximum_binary_keys() -> Result<()> {
    let key = TableKey {
        pk: KeyScalar::Binary(vec![u8::MAX; MAX_PARTITION_KEY_BYTES]),
        sk: Some(KeyScalar::Binary(vec![u8::MAX; MAX_SORT_KEY_BYTES])),
    };
    key.validate()?;
    assert_eq!(decode_cursor(&encode_cursor(&key)?)?, key);
    Ok(())
}

#[test]
fn cursor_preserves_existing_wire_format() -> Result<()> {
    let cursor = "eyJwayI6eyJTdHJpbmciOiJsZWdhY3kifSwic2siOnsiTnVtYmVyIjoiNDIifX0";
    let key = TableKey {
        pk: KeyScalar::String("legacy".into()),
        sk: Some(KeyScalar::Number("42".into())),
    };
    assert_eq!(decode_cursor(cursor)?, key);
    assert_eq!(encode_cursor(&key)?, cursor);
    Ok(())
}

#[test]
fn cursor_rejects_oversized_encodings() {
    let oversized_key = TableKey {
        pk: KeyScalar::String("\0".repeat(MAX_PARTITION_KEY_BYTES + 1)),
        sk: Some(KeyScalar::String("\0".repeat(MAX_SORT_KEY_BYTES))),
    };
    assert!(encode_cursor(&oversized_key).is_err());
    assert!(matches!(
        decode_cursor(&"A".repeat(MAX_ENCODED_CURSOR_LEN + 1)),
        Err(Error::InvalidArgument(msg)) if msg.as_ref() == "cursor exceeds max length"
    ));
}
