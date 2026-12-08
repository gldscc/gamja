use super::common::{
    build_single_node_cluster, de, enroll_peer, free_port, mk_admin, replica_id,
    sample_agent_status, sample_heartbeat,
};
use contracts::{
    agent::NodeState,
    controller::{DiscoverRequest, PeerRole},
    replication::{ReplicaId, ReplicaRole},
    table::*,
};
use gamja_controller::ControllerNode;
use model::{Error, Result};
use parking_lot::Mutex;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    thread,
};
use transport::{
    ControllerClient, CreateTableRequest, DeleteTableRequest, DescribeTableRequest,
    ListTablesRequest, MultiplexServices, ServerConfig, ServerHandle, SplitPartitionRequest,
    TableDirectoryRequest, TableServices, TableSplitPort, start_multiplex_tls,
};

type SealedRange = (TableId, Vec<u8>, Option<Vec<u8>>);

macro_rules! ok_stub {
    {$(fn $f:ident(&$a:ty) -> $r:ty = $val:expr;)*} => { $(fn $f(&self, _: &$a) -> Result<$r> { Ok($val) })* };
}

#[derive(Default)]
struct TblState {
    pks: Vec<Vec<u8>>,
    synced: Vec<TableId>,
    dropped: Vec<TableId>,
    find_median_calls: usize,
    export_calls: usize,
    imported: usize,
    sealed: Vec<SealedRange>,
    purged: Vec<SealedRange>,
    compactions: Vec<CompactVectorsReq>,
    fail_on_seal: bool,
    epoch: u64,
}
#[derive(Default)]
struct MockTableAgent(Mutex<TblState>);

impl TablePort for MockTableAgent {
    ok_stub! {
        fn put_item(&PutItemReq) -> PutItemResp = PutItemResp { attributes: None };
        fn get_item(&GetItemReq) -> GetItemResp = GetItemResp { item: None };
        fn update_item(&UpdateItemReq) -> UpdateItemResp = UpdateItemResp { attributes: None };
        fn delete_item(&DeleteItemReq) -> DeleteItemResp = DeleteItemResp { attributes: None };
        fn query(&QueryReq) -> QueryResp = QueryResp { items: vec![], last_evaluated_key: None, scanned_count: 0 };
        fn batch_get(&BatchGetReq) -> BatchGetResp = BatchGetResp { tables: vec![] };
        fn batch_write(&BatchWriteReq) -> BatchWriteResp = BatchWriteResp { unprocessed: vec![] };
        fn transact_write(&TransactWriteReq) -> TransactWriteResp = TransactWriteResp { committed_at_ms: 1 };
        fn prepare_transact_item(&PrepareTransactReq) -> PrepareTransactResp = PrepareTransactResp { prepared: true };
        fn commit_transact(&CommitTransactReq) -> () = ();
        fn abort_transact(&AbortTransactReq) -> () = ();
    }
    fn table_metrics(&self, table_id: TableId) -> Result<TableMetricsSnapshot> {
        Ok(TableMetricsSnapshot {
            table_id,
            ..Default::default()
        })
    }
}
impl VectorSearchPort for MockTableAgent {
    ok_stub! { fn vector_query(&VectorQueryReq) -> VectorQueryResp = VectorQueryResp { hits: vec![], probed_lists: 0 }; }
    fn compact_vectors(&self, req: &CompactVectorsReq) -> Result<CompactVectorsResp> {
        self.0.lock().compactions.push(req.clone());
        Ok(CompactVectorsResp {
            compacted_vectors: 12,
            segment_bytes: 4096,
        })
    }
}
impl TableSplitPort for MockTableAgent {
    fn find_median_split_key(
        &self,
        _: TableId,
        start: &[u8],
        end: Option<&[u8]>,
    ) -> Result<Option<Vec<u8>>> {
        let mut g = self.0.lock();
        g.find_median_calls += 1;
        let sorted: Vec<_> = g
            .pks
            .iter()
            .filter(|k| k.as_slice() >= start && end.is_none_or(|e| k.as_slice() < e))
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        Ok((sorted.len() >= 2).then(|| sorted[sorted.len() / 2].clone()))
    }
    fn export_range_snapshot(&self, _: TableId, _: &[u8], _: Option<&[u8]>) -> Result<Vec<u8>> {
        self.0.lock().export_calls += 1;
        Ok(b"MOCKSNAP".to_vec())
    }
    fn export_range_snapshot_page(
        &self,
        _: TableId,
        _: &[u8],
        _: Option<&[u8]>,
        after: Option<&[u8]>,
        _: usize,
    ) -> Result<(Vec<u8>, Option<Vec<u8>>)> {
        self.0.lock().export_calls += 1;
        if after.is_none() {
            Ok((b"MOCKSNAP-1".to_vec(), Some(b"cursor-1".to_vec())))
        } else {
            Ok((b"MOCKSNAP-2".to_vec(), None))
        }
    }
    fn import_range_snapshot(&self, _: &[u8]) -> Result<usize> {
        self.0.lock().imported += 1;
        Ok(2)
    }
    fn seal_split_range(&self, tid: TableId, start: &[u8], end: Option<&[u8]>) -> Result<u64> {
        let mut g = self.0.lock();
        if g.fail_on_seal {
            return Err(Error::Conflict("simulated seal failure".into()));
        }
        g.sealed
            .push((tid, start.to_vec(), end.map(<[u8]>::to_vec)));
        g.epoch += 1;
        Ok(g.epoch + 1)
    }
    fn purge_fenced_out_split_range(
        &self,
        tid: TableId,
        keep_start_pk: &[u8],
        keep_end_pk: Option<&[u8]>,
    ) -> Result<u64> {
        self.0
            .lock()
            .purged
            .push((tid, keep_start_pk.to_vec(), keep_end_pk.map(<[u8]>::to_vec)));
        Ok(1)
    }
    fn sync_table_schema(&self, s: &TableSchema) -> Result<()> {
        self.0.lock().synced.push(s.id);
        Ok(())
    }
    fn drop_table_schema(&self, id: TableId) -> Result<()> {
        self.0.lock().dropped.push(id);
        Ok(())
    }
}

fn sample_schema(id: u64, name: &str) -> TableSchema {
    de(&format!(
        r#"{{"id":{id},"name":"{name}","key_schema":{{"partition_key":{{"name":"pk","kind":"String"}},"sort_key":{{"name":"sk","kind":"Number"}}}},"lsis":[],"gsis":[],"vector_indexes":[{{"name":"emb_idx","vector_attr":"embedding","dimension":4,"metric":"Cosine","quantization":"Float32","nlist":4}}],"sparse_indexes":[],"payload_indexes":[],"multi_vector_indexes":[],"ttl":null,"throughput":{{"read_capacity_units":0,"write_capacity_units":0}},"created_at_ms":1000}}"#
    ))
}

fn spawn_table_agent(
    admin: &ControllerClient,
    seeds: &[String],
    name: &str,
    rep: ReplicaId,
) -> Result<(Arc<MockTableAgent>, ServerHandle)> {
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, free_port()));
    let (cert, kp, cli) = enroll_peer(admin, seeds, PeerRole::Agent, name)?;
    let mut st = sample_agent_status(rep, name, addr, ReplicaRole::Standalone, NodeState::Active);
    st.group_id = None;
    cli.heartbeat(&sample_heartbeat(st))?;
    let mock = Arc::new(MockTableAgent::default());
    let mut scfg = ServerConfig::mtls(addr);
    (scfg.max_connections, scfg.max_workers) = (64, 4);
    let svcs = MultiplexServices::default().with_table(
        TableServices::new(mock.clone())
            .with_vector(mock.clone())
            .with_split(mock.clone()),
    );
    Ok((
        mock,
        start_multiplex_tls(
            scfg,
            svcs,
            cert.cert_pem.as_bytes(),
            kp.key_pem.as_bytes(),
            cert.ca_cert_pem.as_bytes(),
        )?,
    ))
}

#[test]
fn table_crud_online_partition_split_rollback_compaction_and_delete() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (cfg, init) = build_single_node_cluster(dir.path(), "split-test-cluster")?;
    let seeds = vec![cfg.advertise_addr.clone()];
    let node = ControllerNode::start(cfg)?;
    let (admin, r1, r2) = (
        mk_admin(seeds.clone(), &init)?,
        replica_id(1),
        replica_id(2),
    );
    let ((m1, srv1), (m2, srv2)) = (
        spawn_table_agent(&admin, &seeds, "split-agent-1", r1)?,
        spawn_table_agent(&admin, &seeds, "split-agent-2", r2)?,
    );
    let mocks = BTreeMap::from([(r1, m1.clone()), (r2, m2.clone())]);

    let (s1, s2) = (
        sample_schema(10, "alpha_orders"),
        sample_schema(11, "beta_tbl"),
    );
    let created = admin.create_table(&CreateTableRequest {
        schema: s1.clone(),
        initial_partitions: 1,
    })?;
    let c2 = admin.create_table(&CreateTableRequest {
        schema: s2,
        initial_partitions: 2,
    })?;
    c2.directory.validate()?;
    let p1 = admin.list_tables(&ListTablesRequest {
        exclusive_start_table_name: None,
        limit: 1,
        scope: Default::default(),
    })?;
    let p2 = admin.list_tables(&ListTablesRequest {
        exclusive_start_table_name: p1.last_evaluated_table_name.clone(),
        limit: 10,
        scope: Default::default(),
    })?;
    assert!(
        created.schema == s1
            && c2.directory.partitions.len() == 2
            && matches!(
                admin.create_table(&CreateTableRequest {
                    schema: s1,
                    initial_partitions: 1
                }),
                Err(Error::Conflict(_))
            )
            && admin
                .describe_table(&DescribeTableRequest::by_name("alpha_orders"))?
                .directory
                == created.directory
            && p1.tables[0].name == "alpha_orders"
            && p1.last_evaluated_table_name.as_deref() == Some("alpha_orders")
            && p2.tables[0].name == "beta_tbl"
            && p2.last_evaluated_table_name.is_none()
    );

    let part = &created.directory.partitions[0];
    let src_rep = node
        .store()
        .find_replica_group(part.group_id)?
        .unwrap()
        .leader_replica;
    let (src_m, dst_m) = (
        &mocks[&src_rep],
        &mocks[&if src_rep == r1 { r2 } else { r1 }],
    );
    src_m.0.lock().pks = [b"a", b"b", b"m", b"x", b"z"]
        .iter()
        .map(|k| k.to_vec())
        .collect();

    let sreq = |split_key| SplitPartitionRequest {
        table_id: TableId(10),
        partition_id: part.id,
        split_key,
        expected_epoch: Some(1),
    };
    dst_m.0.lock().fail_on_seal = true;
    assert!(matches!(
        admin.split_partition(&sreq(None)),
        Err(Error::Conflict(_))
    ));
    assert!(
        admin
            .table_directory(&TableDirectoryRequest::by_id(TableId(10)))?
            .epoch
            == 1
            && src_m.0.lock().purged.is_empty()
            && src_m.0.lock().sealed
                == [
                    (TableId(10), vec![], Some(b"m".to_vec())),
                    (TableId(10), vec![], None)
                ]
    );

    dst_m.0.lock().fail_on_seal = false;
    let (rev0, wcli) = (node.store().raft_meta().revision, mk_admin(seeds, &init)?);
    let watcher = thread::spawn(move || {
        wcli.discover(&DiscoverRequest {
            since_revision: rev0,
            wait_timeout_ms: 5_000,
        })
    });
    let split = admin.split_partition(&sreq(None))?;
    split.directory.validate()?;
    let sdir = node.store().get_partition_directory(TableId(10))?.unwrap();
    assert!(
        split.epoch == 2
            && split.split_key == b"m"
            && split.lower_partition.end_key.as_deref() == Some(b"m".as_slice())
            && split.upper_partition.start_key == b"m"
            && split.lower_partition.group_id != split.upper_partition.group_id
            && watcher.join().unwrap()?.revision > rev0
            && dst_m.0.lock().imported == 8
            && dst_m.0.lock().sealed == [(TableId(10), b"m".to_vec(), None)]
            && src_m.0.lock().purged == [(TableId(10), vec![], Some(b"m".to_vec()))]
            && sdir.epoch == 2
            && sdir.locate(b"a")?.id == split.lower_partition.id
            && sdir.locate(b"m")?.id == split.upper_partition.id
            && matches!(
                admin.split_partition(&sreq(Some(b"c".to_vec()))),
                Err(Error::Conflict(_))
            )
    );

    let cmp = admin.compact_table_vectors(&CompactVectorsReq {
        table_id: TableId(10),
        index_name: "emb_idx".into(),
        partition_id: None,
    })?;
    let del = admin.delete_table(&DeleteTableRequest::by_name("alpha_orders"))?;
    assert!(
        cmp.compacted_vectors == 24
            && cmp.segment_bytes == 8192
            && src_m.0.lock().compactions.len() == 1
            && dst_m.0.lock().compactions.len() == 1
            && del.deleted
            && del.table_id == TableId(10)
            && matches!(
                admin.describe_table(&DescribeTableRequest::by_name("alpha_orders")),
                Err(Error::NotFound)
            )
            && [&m1, &m2]
                .iter()
                .any(|m| m.0.lock().synced.contains(&TableId(10)))
            && [&m1, &m2]
                .iter()
                .any(|m| m.0.lock().dropped.contains(&TableId(10)))
    );
    let _ = (srv1.shutdown(), srv2.shutdown());
    node.shutdown()
}

fn platform_spec(name: &str, service: PlatformService) -> EnsurePlatformTableSpec {
    EnsurePlatformTableSpec {
        name: name.into(),
        service,
        key_schema: KeySchema {
            partition_key: KeyAttribute {
                name: "pk".into(),
                kind: AttributeType::String,
            },
            sort_key: None,
        },
        lsis: Vec::new(),
        gsis: Vec::new(),
        ttl: None,
    }
}

#[test]
fn platform_table_split_enforces_service_ownership_before_agent_rpcs() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (cfg, init) = build_single_node_cluster(dir.path(), "split-platform-authz")?;
    let seeds = vec![cfg.advertise_addr.clone()];
    let node = ControllerNode::start(cfg)?;
    let admin = mk_admin(seeds.clone(), &init)?;
    let ((m1, srv1), (m2, srv2)) = (
        spawn_table_agent(&admin, &seeds, "plat-split-agent-1", replica_id(1))?,
        spawn_table_agent(&admin, &seeds, "plat-split-agent-2", replica_id(2))?,
    );

    let (_, _, id_vault) = enroll_peer(&admin, &seeds, PeerRole::IdVault, "id-vault-1")?;
    let (_, _, gw_table) = enroll_peer(&admin, &seeds, PeerRole::GatewayTable, "gw-table-1")?;
    let (_, _, gw_s3) = enroll_peer(&admin, &seeds, PeerRole::GatewayS3, "gw-s3-1")?;
    let (_, _, console) = enroll_peer(&admin, &seeds, PeerRole::Console, "console-1")?;

    let idp_tid = id_vault
        .ensure_platform_tables(&EnsurePlatformTablesRequest {
            tables: vec![platform_spec("_gamja.idp.users", PlatformService::Idp)],
        })?
        .tables[0]
        .table_id;
    let s3_tid = gw_s3
        .ensure_platform_tables(&EnsurePlatformTablesRequest {
            tables: vec![platform_spec("_gamja.s3.objects_meta", PlatformService::S3)],
        })?
        .tables[0]
        .table_id;
    let user_created = gw_table.create_table(&CreateTableRequest {
        schema: sample_schema(77, "tenant_items"),
        initial_partitions: 1,
    })?;

    let idp_part = id_vault
        .table_directory(&TableDirectoryRequest::by_id(idp_tid))?
        .partitions[0]
        .id;
    let s3_part = gw_s3
        .table_directory(&TableDirectoryRequest::by_id(s3_tid))?
        .partitions[0]
        .id;
    let user_part = user_created.directory.partitions[0].id;

    let synced_baseline = (m1.0.lock().synced.len(), m2.0.lock().synced.len());

    // GatewayTable, GatewayS3 (cross-service), and CliAdmin must all be rejected before any agent RPC.
    for split_key in [None, Some(b"m".to_vec())] {
        assert!(matches!(
            gw_table.split_partition(&SplitPartitionRequest {
                table_id: idp_tid,
                partition_id: idp_part,
                split_key,
                expected_epoch: Some(1),
            }),
            Err(Error::Unauthorized)
        ));
    }
    assert!(matches!(
        gw_table.split_partition(&SplitPartitionRequest {
            table_id: s3_tid,
            partition_id: s3_part,
            split_key: Some(b"m".to_vec()),
            expected_epoch: Some(1),
        }),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        gw_s3.split_partition(&SplitPartitionRequest {
            table_id: idp_tid,
            partition_id: idp_part,
            split_key: Some(b"m".to_vec()),
            expected_epoch: Some(1),
        }),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        admin.split_partition(&SplitPartitionRequest {
            table_id: idp_tid,
            partition_id: idp_part,
            split_key: Some(b"m".to_vec()),
            expected_epoch: Some(1),
        }),
        Err(Error::Unauthorized)
    ));

    // Prove zero agent RPCs and zero directory mutations occurred during rejected requests.
    for (mock, base_synced) in [(&m1, synced_baseline.0), (&m2, synced_baseline.1)] {
        let g = mock.0.lock();
        assert_eq!(g.find_median_calls, 0);
        assert_eq!(g.export_calls, 0);
        assert_eq!(g.imported, 0);
        assert!(g.sealed.is_empty());
        assert!(g.purged.is_empty());
        assert_eq!(g.synced.len(), base_synced);
    }
    assert_eq!(
        id_vault
            .table_directory(&TableDirectoryRequest::by_id(idp_tid))?
            .epoch,
        1
    );
    assert_eq!(
        gw_s3
            .table_directory(&TableDirectoryRequest::by_id(s3_tid))?
            .epoch,
        1
    );

    // Authorized user-table split by GatewayTable continues to work.
    let user_split = gw_table.split_partition(&SplitPartitionRequest {
        table_id: user_created.schema.id,
        partition_id: user_part,
        split_key: Some(b"m".to_vec()),
        expected_epoch: Some(1),
    })?;
    user_split.directory.validate()?;
    assert_eq!(user_split.epoch, 2);
    assert_eq!(user_split.directory.partitions.len(), 2);

    // Permitted platform-owner splits continue to work (GatewayS3 -> S3 table, Console -> Idp table).
    let s3_split = gw_s3.split_partition(&SplitPartitionRequest {
        table_id: s3_tid,
        partition_id: s3_part,
        split_key: Some(b"m".to_vec()),
        expected_epoch: Some(1),
    })?;
    s3_split.directory.validate()?;
    assert_eq!(s3_split.epoch, 2);
    assert_eq!(s3_split.directory.partitions.len(), 2);
    assert_ne!(
        s3_split.lower_partition.group_id,
        s3_split.upper_partition.group_id
    );

    let idp_split = console.split_partition(&SplitPartitionRequest {
        table_id: idp_tid,
        partition_id: idp_part,
        split_key: Some(b"m".to_vec()),
        expected_epoch: Some(1),
    })?;
    idp_split.directory.validate()?;
    assert_eq!(idp_split.epoch, 2);
    assert_eq!(idp_split.directory.partitions.len(), 2);

    let _ = (srv1.shutdown(), srv2.shutdown());
    node.shutdown()
}
