use super::common::{
    build_single_node_cluster, build_three_node_cluster, free_port, group_id, replica_id,
    sample_agent_status, sample_heartbeat, wait_for_leader,
};
use contracts::{
    agent::NodeState,
    controller::{DiscoverRequest, JoinTokenSpec, PeerRole},
    replication::{ReplicaId, ReplicaRole},
    table::{
        AbortTransactReq, AttributeType, BatchGetReq, BatchGetResp, BatchWriteReq, BatchWriteResp,
        CommitTransactReq, CompactVectorsReq, CompactVectorsResp, DeleteItemReq, DeleteItemResp,
        DistanceMetric, GetItemReq, GetItemResp, KeyAttribute, KeySchema, PrepareTransactReq,
        PrepareTransactResp, ProvisionedThroughput, PutItemReq, PutItemResp, QuantizationKind,
        QueryReq, QueryResp, ScanReq, ScanResp, TableId, TableMetricsSnapshot, TablePort,
        TableSchema, TransactWriteReq, TransactWriteResp, UpdateItemReq, UpdateItemResp,
        VectorIndexSpec, VectorQueryReq, VectorQueryResp, VectorSearchPort,
    },
};
use gamja_controller::ControllerNode;
use model::{Error, Result};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{Ipv4Addr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::Duration,
};
use transport::{
    ControllerClient, CreateTableRequest, DeleteTableRequest, DescribeTableRequest,
    ListTablesRequest, MultiplexServices, ServerConfig, ServerHandle, SplitPartitionRequest,
    TableDirectoryRequest, TableServices, TableSplitPort, pki::JoinToken, start_multiplex_tls,
};

type SealedRange = (TableId, Vec<u8>, Option<Vec<u8>>);

struct MockTableAgent {
    pks: Mutex<Vec<Vec<u8>>>,
    synced_schemas: Mutex<Vec<TableSchema>>,
    dropped_tables: Mutex<Vec<TableId>>,
    imported_snapshots: Mutex<Vec<Vec<u8>>>,
    sealed_ranges: Mutex<Vec<SealedRange>>,
    compactions: Mutex<Vec<CompactVectorsReq>>,
    fail_on_seal: AtomicBool,
    epoch: AtomicU64,
}

impl MockTableAgent {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            pks: Mutex::new(Vec::new()),
            synced_schemas: Mutex::new(Vec::new()),
            dropped_tables: Mutex::new(Vec::new()),
            imported_snapshots: Mutex::new(Vec::new()),
            sealed_ranges: Mutex::new(Vec::new()),
            compactions: Mutex::new(Vec::new()),
            fail_on_seal: AtomicBool::new(false),
            epoch: AtomicU64::new(1),
        })
    }

    fn set_keys(&self, keys: &[&[u8]]) {
        *self.pks.lock().unwrap() = keys.iter().map(|k| k.to_vec()).collect();
    }

    fn synced_schema_ids(&self) -> Vec<TableId> {
        self.synced_schemas
            .lock()
            .unwrap()
            .iter()
            .map(|s| s.id)
            .collect()
    }

    fn dropped_tables(&self) -> Vec<TableId> {
        self.dropped_tables.lock().unwrap().clone()
    }

    fn imported_count(&self) -> usize {
        self.imported_snapshots.lock().unwrap().len()
    }

    fn sealed_ranges(&self) -> Vec<SealedRange> {
        self.sealed_ranges.lock().unwrap().clone()
    }

    fn compactions(&self) -> Vec<CompactVectorsReq> {
        self.compactions.lock().unwrap().clone()
    }
}

impl TablePort for MockTableAgent {
    fn put_item(&self, _req: &PutItemReq) -> Result<PutItemResp> {
        Ok(PutItemResp { attributes: None })
    }
    fn get_item(&self, _req: &GetItemReq) -> Result<GetItemResp> {
        Ok(GetItemResp { item: None })
    }
    fn update_item(&self, _req: &UpdateItemReq) -> Result<UpdateItemResp> {
        Ok(UpdateItemResp { attributes: None })
    }
    fn delete_item(&self, _req: &DeleteItemReq) -> Result<DeleteItemResp> {
        Ok(DeleteItemResp { attributes: None })
    }
    fn query(&self, _req: &QueryReq) -> Result<QueryResp> {
        Ok(QueryResp {
            items: Vec::new(),
            last_evaluated_key: None,
            scanned_count: 0,
        })
    }
    fn scan(&self, _req: &ScanReq) -> Result<ScanResp> {
        Ok(ScanResp {
            items: Vec::new(),
            last_evaluated_key: None,
            scanned_count: 0,
        })
    }
    fn batch_get(&self, _req: &BatchGetReq) -> Result<BatchGetResp> {
        Ok(BatchGetResp { tables: Vec::new() })
    }
    fn batch_write(&self, _req: &BatchWriteReq) -> Result<BatchWriteResp> {
        Ok(BatchWriteResp {
            unprocessed: Vec::new(),
        })
    }
    fn transact_write(&self, _req: &TransactWriteReq) -> Result<TransactWriteResp> {
        Ok(TransactWriteResp { committed_at_ms: 1 })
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
            ..TableMetricsSnapshot::default()
        })
    }
}

impl VectorSearchPort for MockTableAgent {
    fn vector_query(&self, _req: &VectorQueryReq) -> Result<VectorQueryResp> {
        Ok(VectorQueryResp {
            hits: Vec::new(),
            probed_lists: 0,
        })
    }

    fn compact_vectors(&self, req: &CompactVectorsReq) -> Result<CompactVectorsResp> {
        self.compactions.lock().unwrap().push(req.clone());
        Ok(CompactVectorsResp {
            compacted_vectors: 12,
            segment_bytes: 4096,
        })
    }
}

impl TableSplitPort for MockTableAgent {
    fn find_median_split_key(
        &self,
        _table_id: TableId,
        start_pk: &[u8],
        end_pk: Option<&[u8]>,
    ) -> Result<Option<Vec<u8>>> {
        let mut distinct: BTreeSet<Vec<u8>> = BTreeSet::new();
        for k in self.pks.lock().unwrap().iter() {
            if k.as_slice() >= start_pk && end_pk.is_none_or(|end| k.as_slice() < end) {
                distinct.insert(k.clone());
            }
        }
        if distinct.len() < 2 {
            return Ok(None);
        }
        let sorted: Vec<Vec<u8>> = distinct.into_iter().collect();
        Ok(Some(sorted[sorted.len() / 2].clone()))
    }

    fn export_range_snapshot(
        &self,
        table_id: TableId,
        start_pk: &[u8],
        end_pk: Option<&[u8]>,
    ) -> Result<Vec<u8>> {
        let mut out = Vec::from(b"MOCKSNAP".as_slice());
        out.extend_from_slice(&table_id.get().to_be_bytes());
        out.extend_from_slice(&(start_pk.len() as u16).to_be_bytes());
        out.extend_from_slice(start_pk);
        if let Some(end) = end_pk {
            out.push(1);
            out.extend_from_slice(&(end.len() as u16).to_be_bytes());
            out.extend_from_slice(end);
        } else {
            out.push(0);
        }
        Ok(out)
    }

    fn import_range_snapshot(&self, bytes: &[u8]) -> Result<usize> {
        self.imported_snapshots.lock().unwrap().push(bytes.to_vec());
        Ok(2)
    }

    fn seal_split_range(
        &self,
        table_id: TableId,
        start_pk: &[u8],
        end_pk: Option<&[u8]>,
    ) -> Result<u64> {
        if self.fail_on_seal.load(Ordering::SeqCst) {
            return Err(Error::Conflict("simulated target seal failure".into()));
        }
        self.sealed_ranges.lock().unwrap().push((
            table_id,
            start_pk.to_vec(),
            end_pk.map(<[u8]>::to_vec),
        ));
        Ok(self.epoch.fetch_add(1, Ordering::SeqCst) + 1)
    }

    fn sync_table_schema(&self, schema: &TableSchema) -> Result<()> {
        self.synced_schemas.lock().unwrap().push(schema.clone());
        Ok(())
    }

    fn drop_table_schema(&self, table_id: TableId) -> Result<()> {
        self.dropped_tables.lock().unwrap().push(table_id);
        Ok(())
    }
}

fn sample_schema(id: u64, name: &str) -> TableSchema {
    TableSchema {
        id: TableId(id),
        name: name.into(),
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
        vector_indexes: vec![VectorIndexSpec {
            name: "emb_idx".into(),
            vector_attr: "embedding".into(),
            dimension: 4,
            metric: DistanceMetric::Cosine,
            quantization: QuantizationKind::Float32,
            nlist: 4,
        }],
        sparse_indexes: Vec::new(),
        payload_indexes: Vec::new(),
        multi_vector_indexes: Vec::new(),
        ttl: None,
        throughput: ProvisionedThroughput::default(),
        created_at_ms: 1_000,
    }
}

fn enroll_and_register_agent(
    admin: &ControllerClient,
    seeds: &[String],
    node_id: &str,
    rep: ReplicaId,
    addr: SocketAddr,
    role: ReplicaRole,
) -> Result<(String, String, String)> {
    let issued = admin.issue_join_token(&JoinTokenSpec {
        role: PeerRole::Agent,
        node_hint: Some(node_id.into()),
        ttl_secs: 3600,
        max_uses: 1,
    })?;
    let tok = JoinToken::parse(&issued.token)?;
    let (enroll, kp) = ControllerClient::enroll_with_token(
        seeds,
        &tok,
        node_id,
        vec!["localhost".into()],
        vec!["127.0.0.1".into()],
    )?;
    let agent_ctrl = ControllerClient::connect_mtls(
        seeds.to_vec(),
        enroll.ca_cert_pem.as_bytes(),
        enroll.cert_pem.as_bytes(),
        kp.key_pem.as_bytes(),
    )?;
    let mut status = sample_agent_status(rep, node_id, addr, role, NodeState::Active);
    status.group_id = None;
    agent_ctrl.heartbeat(&sample_heartbeat(status))?;
    Ok((enroll.ca_cert_pem, enroll.cert_pem, kp.key_pem.to_string()))
}

fn start_mock_agent_server(
    addr: SocketAddr,
    ca_pem: &str,
    cert_pem: &str,
    key_pem: &str,
    mock: Arc<MockTableAgent>,
) -> Result<ServerHandle> {
    let mut cfg = ServerConfig::mtls(addr);
    cfg.max_connections = 64;
    cfg.max_workers = 4;
    let table_services = TableServices::new(mock.clone())
        .with_vector(mock.clone())
        .with_split(mock);
    let services = MultiplexServices::default().with_table(table_services);
    start_multiplex_tls(
        cfg,
        services,
        cert_pem.as_bytes(),
        key_pem.as_bytes(),
        ca_pem.as_bytes(),
    )
}

#[test]
fn three_node_quorum_table_crud_directory_and_leader_failover() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (configs, init) = build_three_node_cluster(dir.path(), "table-ha-cluster")?;
    let all_seeds: Vec<String> = configs.iter().map(|c| c.advertise_addr.clone()).collect();

    let mut nodes: Vec<Option<ControllerNode>> = configs
        .iter()
        .cloned()
        .map(|cfg| Ok(Some(ControllerNode::start(cfg)?)))
        .collect::<Result<Vec<_>>>()?;

    let leader_idx = wait_for_leader(&nodes, Duration::from_secs(5))
        .expect("3-node cluster must elect initial leader");
    let follower_idx = (leader_idx + 1) % 3;
    let follower_first = vec![
        all_seeds[follower_idx].clone(),
        all_seeds[(follower_idx + 1) % 3].clone(),
        all_seeds[(follower_idx + 2) % 3].clone(),
    ];
    let admin = ControllerClient::connect_mtls(
        follower_first.clone(),
        init.ca_cert_pem.as_bytes(),
        init.admin_cert_pem.as_bytes(),
        init.admin_key_pem.as_bytes(),
    )?;

    // Register 2 healthy agents with live mTLS :7000 mock servers for schema propagation.
    let mut agent_srvs = Vec::new();
    let mut agent_mocks = Vec::new();
    for (idx, name) in [(1u8, "agent-tbl-1"), (2u8, "agent-tbl-2")] {
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, free_port()));
        let (ca, cert, key) = enroll_and_register_agent(
            &admin,
            &follower_first,
            name,
            replica_id(idx),
            addr,
            ReplicaRole::Standalone,
        )?;
        let mock = MockTableAgent::new();
        let srv = start_mock_agent_server(addr, &ca, &cert, &key, mock.clone())?;
        agent_srvs.push(srv);
        agent_mocks.push(mock);
    }

    // Create two tables through follower redirect.
    let s1 = sample_schema(1, "alpha_tbl");
    let s2 = sample_schema(2, "beta_tbl");
    let c1 = admin.create_table(&CreateTableRequest {
        schema: s1.clone(),
        initial_partitions: 1,
    })?;
    assert_eq!(c1.schema, s1);
    assert_eq!(c1.directory.epoch, 1);
    assert_eq!(c1.directory.partitions.len(), 1);

    let c2 = admin.create_table(&CreateTableRequest {
        schema: s2.clone(),
        initial_partitions: 2,
    })?;
    assert_eq!(c2.directory.partitions.len(), 2);
    c2.directory.validate()?;

    // Duplicate table creation returns Conflict.
    let dup = admin
        .create_table(&CreateTableRequest {
            schema: s1.clone(),
            initial_partitions: 1,
        })
        .expect_err("duplicate table create must return Conflict");
    assert!(matches!(dup, Error::Conflict(_)), "got {dup:?}");

    // Describe, List (with pagination), and Directory queries.
    let desc = admin.describe_table(&DescribeTableRequest::by_name("alpha_tbl"))?;
    assert_eq!(desc.schema, s1);
    assert_eq!(desc.directory, c1.directory);

    let page1 = admin.list_tables(&ListTablesRequest {
        exclusive_start_table_name: None,
        limit: 1,
    })?;
    assert_eq!(page1.tables.len(), 1);
    assert_eq!(page1.tables[0].name, "alpha_tbl");
    assert_eq!(
        page1.last_evaluated_table_name.as_deref(),
        Some("alpha_tbl")
    );

    let page2 = admin.list_tables(&ListTablesRequest {
        exclusive_start_table_name: page1.last_evaluated_table_name,
        limit: 10,
    })?;
    assert_eq!(page2.tables.len(), 1);
    assert_eq!(page2.tables[0].name, "beta_tbl");
    assert!(page2.last_evaluated_table_name.is_none());

    let dir_reply = admin.table_directory(&TableDirectoryRequest::by_id(TableId(2)))?;
    assert_eq!(dir_reply, c2.directory);

    // Wait-free PartitionDirectory snapshot reads on the active node.
    let wait_free_dir = nodes[leader_idx]
        .as_ref()
        .unwrap()
        .store()
        .partition_directory();
    assert_eq!(wait_free_dir.partitions.len(), 2);

    // Kill leader and verify table catalog + directory survive failover cleanly!
    drop(nodes[leader_idx].take().unwrap());
    let new_leader = wait_for_leader(&nodes, Duration::from_secs(3))
        .expect("remaining 2-of-3 controllers must elect new leader");
    assert_ne!(new_leader, leader_idx);

    let desc_after = admin.describe_table(&DescribeTableRequest::by_id(TableId(1)))?;
    assert_eq!(desc_after.schema, s1);
    let del = admin.delete_table(&DeleteTableRequest::by_name("alpha_tbl"))?;
    assert!(del.deleted);
    assert_eq!(del.table_id, TableId(1));

    let not_found = admin
        .describe_table(&DescribeTableRequest::by_name("alpha_tbl"))
        .expect_err("deleted table must return NotFound");
    assert!(matches!(not_found, Error::NotFound), "got {not_found:?}");

    assert!(
        agent_mocks
            .iter()
            .any(|m| m.synced_schema_ids().contains(&TableId(1)))
    );
    assert!(
        agent_mocks
            .iter()
            .any(|m| m.dropped_tables().contains(&TableId(1)))
    );

    for srv in agent_srvs {
        let _ = srv.shutdown();
    }
    for node in nodes.into_iter().flatten() {
        node.shutdown()?;
    }
    Ok(())
}

#[test]
fn online_partition_split_median_discovery_watcher_and_rollback_on_error() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (cfg, init) = build_single_node_cluster(dir.path(), "split-test-cluster")?;
    let seed = cfg.advertise_addr.clone();
    let seeds = vec![seed.clone()];
    let node = ControllerNode::start(cfg)?;

    let admin = ControllerClient::connect_mtls(
        seeds.clone(),
        init.ca_cert_pem.as_bytes(),
        init.admin_cert_pem.as_bytes(),
        init.admin_key_pem.as_bytes(),
    )?;

    // Start two real mTLS :7000 mock agents with TableServices + TableSplitPort.
    let rep1 = replica_id(1);
    let rep2 = replica_id(2);
    let addr1 = SocketAddr::from((Ipv4Addr::LOCALHOST, free_port()));
    let addr2 = SocketAddr::from((Ipv4Addr::LOCALHOST, free_port()));
    let mock1 = MockTableAgent::new();
    let mock2 = MockTableAgent::new();

    let (ca1, cert1, key1) = enroll_and_register_agent(
        &admin,
        &seeds,
        "split-agent-1",
        rep1,
        addr1,
        ReplicaRole::Standalone,
    )?;
    let (ca2, cert2, key2) = enroll_and_register_agent(
        &admin,
        &seeds,
        "split-agent-2",
        rep2,
        addr2,
        ReplicaRole::Standalone,
    )?;

    let srv1 = start_mock_agent_server(addr1, &ca1, &cert1, &key1, mock1.clone())?;
    let srv2 = start_mock_agent_server(addr2, &ca2, &cert2, &key2, mock2.clone())?;

    let agents_map: BTreeMap<ReplicaId, Arc<MockTableAgent>> =
        BTreeMap::from([(rep1, mock1.clone()), (rep2, mock2.clone())]);

    // Create table `orders` (TableId(10)).
    let created = admin.create_table(&CreateTableRequest {
        schema: sample_schema(10, "orders"),
        initial_partitions: 1,
    })?;
    let part = &created.directory.partitions[0];
    let source_group = node
        .store()
        .find_replica_group(part.group_id)?
        .expect("source group");
    let source_rep = source_group.leader_replica;
    let target_rep = if source_rep == rep1 { rep2 } else { rep1 };
    let source_mock = agents_map[&source_rep].clone();
    let target_mock = agents_map[&target_rep].clone();

    // Populate source primary with 5 keys; median is `b"m"`.
    source_mock.set_keys(&[b"a", b"b", b"m", b"x", b"z"]);

    // 1. Test rollback on error: target seal fails -> source primary fence is rolled back!
    target_mock.fail_on_seal.store(true, Ordering::SeqCst);
    let err = admin
        .split_partition(&SplitPartitionRequest {
            table_id: TableId(10),
            partition_id: part.id,
            split_key: None,
            expected_epoch: Some(1),
        })
        .expect_err("split must fail when target seal fails");
    assert!(matches!(err, Error::Conflict(_)), "got {err:?}");

    // Directory epoch stays at 1, and source primary had its original [b"", None) range restored!
    let dir_after_fail = admin.table_directory(&TableDirectoryRequest::by_id(TableId(10)))?;
    assert_eq!(dir_after_fail.epoch, 1);
    assert_eq!(dir_after_fail.partitions.len(), 1);
    let source_seals = source_mock.sealed_ranges();
    assert_eq!(source_seals.len(), 2);
    assert_eq!(
        source_seals[0],
        (TableId(10), Vec::new(), Some(b"m".to_vec()))
    );
    assert_eq!(source_seals[1], (TableId(10), Vec::new(), None));

    // 2. Test successful online split with watcher discover propagation!
    target_mock.fail_on_seal.store(false, Ordering::SeqCst);
    let rev_before = node.store().raft_meta().revision;
    let watcher_client = ControllerClient::connect_mtls(
        seeds,
        init.ca_cert_pem.as_bytes(),
        init.admin_cert_pem.as_bytes(),
        init.admin_key_pem.as_bytes(),
    )?;
    let watcher = thread::spawn(move || {
        watcher_client.discover(&DiscoverRequest {
            since_revision: rev_before,
            wait_timeout_ms: 5_000,
        })
    });

    let split_reply = admin.split_partition(&SplitPartitionRequest {
        table_id: TableId(10),
        partition_id: part.id,
        split_key: None,
        expected_epoch: Some(1),
    })?;
    assert_eq!(split_reply.epoch, 2);
    assert_eq!(split_reply.split_key, b"m");
    assert_eq!(split_reply.lower_partition.start_key, Vec::<u8>::new());
    assert_eq!(
        split_reply.lower_partition.end_key.as_deref(),
        Some(b"m".as_slice())
    );
    assert_eq!(split_reply.upper_partition.start_key, b"m");
    assert_eq!(split_reply.upper_partition.end_key, None);
    assert_ne!(
        split_reply.lower_partition.group_id,
        split_reply.upper_partition.group_id
    );
    split_reply.directory.validate()?;

    // Watcher received the revision bump!
    let discover_reply = watcher.join().expect("watcher join")?;
    assert!(discover_reply.revision > rev_before);

    // Target received initial + delta snapshots (2 from failed run before target seal failed, + 2 from successful run).
    assert_eq!(target_mock.imported_count(), 4);
    assert_eq!(
        target_mock.sealed_ranges(),
        vec![(TableId(10), b"m".to_vec(), None)]
    );

    // Wait-free snapshot reflects epoch 2 and routes keys deterministically.
    let snap_dir = node
        .store()
        .get_partition_directory(TableId(10))?
        .expect("dir");
    assert_eq!(snap_dir.epoch, 2);
    assert_eq!(snap_dir.locate(b"a")?.id, split_reply.lower_partition.id);
    assert_eq!(snap_dir.locate(b"m")?.id, split_reply.upper_partition.id);

    // Stale expected_epoch=1 split is rejected with Conflict.
    let stale_err = admin
        .split_partition(&SplitPartitionRequest {
            table_id: TableId(10),
            partition_id: part.id,
            split_key: Some(b"c".to_vec()),
            expected_epoch: Some(1),
        })
        .expect_err("stale epoch split must fail");
    assert!(matches!(stale_err, Error::Conflict(_)));

    // 3. Test /v1/ctrl/tables/compact forwarding across both partitions.
    let compact = admin.compact_table_vectors(&CompactVectorsReq {
        table_id: TableId(10),
        index_name: "emb_idx".into(),
        partition_id: None,
    })?;
    assert_eq!(compact.compacted_vectors, 24);
    assert_eq!(compact.segment_bytes, 8192);
    assert_eq!(source_mock.compactions().len(), 1);
    assert_eq!(target_mock.compactions().len(), 1);

    let _ = srv1.shutdown();
    let _ = srv2.shutdown();
    node.shutdown()?;
    let _ = group_id(1);
    Ok(())
}
