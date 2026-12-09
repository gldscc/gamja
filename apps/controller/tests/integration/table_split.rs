use super::common::{
    build_single_node_cluster, de, enroll_peer, free_port, mk_admin, replica_id,
    sample_agent_status, sample_heartbeat,
};
use contracts::{
    agent::NodeState,
    controller::{PeerRole, WatchTopologyDeltaRequest},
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
type KeyRange = (Vec<u8>, Option<Vec<u8>>);
type TableFence = (u64, u64, Option<KeyRange>);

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
    seal_reqs: Vec<SplitSealReq>,
    purged: Vec<SealedRange>,
    purge_pages_remaining: usize,
    compactions: Vec<CompactVectorsReq>,
    fail_on_seal: bool,
    epoch: u64,
    owner_token: u64,
    retired_op_watermark: u64,
    current_range: Option<KeyRange>,
    table_fences: std::collections::BTreeMap<TableId, TableFence>,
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
    fn import_range_snapshot(&self, _: &[u8], op_id: u64) -> Result<usize> {
        let mut g = self.0.lock();
        if op_id > 0 {
            let tid = g.synced.last().copied();
            let (owner_token, retired_op_watermark, current_range) = tid
                .and_then(|id| g.table_fences.get(&id).cloned())
                .unwrap_or((
                    g.owner_token,
                    g.retired_op_watermark,
                    g.current_range.clone(),
                ));
            if op_id <= retired_op_watermark {
                return Err(split_fence_token_mismatch_error(
                    op_id,
                    retired_op_watermark,
                ));
            }
            if owner_token > op_id {
                return Err(split_fence_token_mismatch_error(op_id, owner_token));
            }
            let next_retired = if owner_token != 0 && owner_token < op_id {
                retired_op_watermark.max(owner_token)
            } else {
                retired_op_watermark
            };
            g.owner_token = op_id;
            g.retired_op_watermark = next_retired;
            if let Some(id) = tid {
                g.table_fences
                    .insert(id, (op_id, next_retired, current_range));
            }
        }
        g.imported += 1;
        Ok(2)
    }
    fn seal_split_range(&self, req: &SplitSealReq) -> Result<u64> {
        let mut g = self.0.lock();
        if g.fail_on_seal {
            return Err(Error::Conflict("simulated seal failure".into()));
        }
        let (owner_token, retired_op_watermark, current_range) = g
            .table_fences
            .get(&req.table_id)
            .cloned()
            .unwrap_or((0, 0, None));
        let new_fence = if req.op_id == 0 {
            if let Some(expected) = req.expected_owner_token {
                let same_state = owner_token == req.owner_token
                    && current_range
                        .as_ref()
                        .is_some_and(|(s, e)| s == &req.start_pk && e == &req.end_pk);
                if !same_state && owner_token != expected {
                    return Err(split_fence_token_mismatch_error(expected, owner_token));
                }
            }
            (
                req.owner_token,
                retired_op_watermark,
                Some((req.start_pk.clone(), req.end_pk.clone())),
            )
        } else if req.owner_token == 0 {
            let same_retired = owner_token == 0
                && retired_op_watermark == req.op_id
                && current_range
                    .as_ref()
                    .is_some_and(|(s, e)| s == &req.start_pk && e == &req.end_pk);
            if same_retired {
                return Ok(g.epoch + 1);
            }
            if req.op_id <= retired_op_watermark {
                return Err(split_fence_token_mismatch_error(
                    req.op_id,
                    retired_op_watermark,
                ));
            }
            let expected = req.expected_owner_token.unwrap_or(0);
            let unsealed_same_range = owner_token == 0
                && current_range
                    .as_ref()
                    .map_or(req.start_pk.is_empty() && req.end_pk.is_none(), |(s, e)| {
                        s == &req.start_pk && e == &req.end_pk
                    });
            if owner_token != expected && !unsealed_same_range {
                return Err(split_fence_token_mismatch_error(expected, owner_token));
            }
            (
                0,
                retired_op_watermark.max(req.op_id),
                Some((req.start_pk.clone(), req.end_pk.clone())),
            )
        } else {
            if req.op_id <= retired_op_watermark {
                return Err(split_fence_token_mismatch_error(
                    req.op_id,
                    retired_op_watermark,
                ));
            }
            let same_state = owner_token == req.owner_token
                && current_range
                    .as_ref()
                    .is_some_and(|(s, e)| s == &req.start_pk && e == &req.end_pk);
            if same_state {
                return Ok(g.epoch + 1);
            }
            if let Some(expected) = req.expected_owner_token
                && owner_token != expected
            {
                return Err(split_fence_token_mismatch_error(expected, owner_token));
            }
            (
                req.owner_token,
                retired_op_watermark,
                Some((req.start_pk.clone(), req.end_pk.clone())),
            )
        };
        g.owner_token = new_fence.0;
        g.retired_op_watermark = new_fence.1;
        g.current_range = new_fence.2.clone();
        g.table_fences.insert(req.table_id, new_fence);
        g.sealed
            .push((req.table_id, req.start_pk.clone(), req.end_pk.clone()));
        g.seal_reqs.push(req.clone());
        g.epoch += 1;
        Ok(g.epoch + 1)
    }
    fn purge_fenced_out_split_range(&self, req: &SplitPurgeReq) -> Result<SplitPurgePage> {
        let mut g = self.0.lock();
        if req.op_id > 0 {
            let (owner_token, retired_op_watermark, current_range) = g
                .table_fences
                .get(&req.table_id)
                .cloned()
                .unwrap_or((0, 0, None));
            let active = owner_token == req.op_id && req.op_id > retired_op_watermark;
            let already_retired = owner_token == 0
                && retired_op_watermark == req.op_id
                && current_range
                    .as_ref()
                    .is_some_and(|(s, e)| s == &req.keep_start_pk && e == &req.keep_end_pk);
            if already_retired {
                return Ok(SplitPurgePage {
                    purged: 0,
                    next_cursor: None,
                    complete: true,
                });
            }
            if !active {
                let actual = if owner_token != 0 {
                    owner_token
                } else {
                    retired_op_watermark
                };
                return Err(split_fence_token_mismatch_error(req.op_id, actual));
            }
        }
        g.purged.push((
            req.table_id,
            req.keep_start_pk.clone(),
            req.keep_end_pk.clone(),
        ));
        if g.purge_pages_remaining > 0 {
            g.purge_pages_remaining -= 1;
            let cursor = format!("purge-cursor-{}", g.purge_pages_remaining).into_bytes();
            return Ok(SplitPurgePage {
                purged: 1,
                next_cursor: Some(cursor),
                complete: false,
            });
        }
        Ok(SplitPurgePage {
            purged: 1,
            next_cursor: None,
            complete: true,
        })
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
    let expected_schema = TableSchema {
        incarnation: created.schema.incarnation,
        ..s1.clone()
    };
    assert!(
        created.schema.incarnation != 0
            && created.schema == expected_schema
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
        wcli.watch_topology_delta(&WatchTopologyDeltaRequest {
            since_revision: rev0,
            wait_timeout_ms: 5_000,
            max_delta_entries: None,
            snapshot_cursor: None,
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

#[test]
fn source_only_split_rejected_fail_closed_without_flip_or_purge() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (cfg, init) = build_single_node_cluster(dir.path(), "source-only-reject")?;
    let seeds = vec![cfg.advertise_addr.clone()];
    let node = ControllerNode::start(cfg)?;
    let admin = mk_admin(seeds.clone(), &init)?;
    let (src_m, srv1) = spawn_table_agent(&admin, &seeds, "solo-agent", replica_id(1))?;

    let created = admin.create_table(&CreateTableRequest {
        schema: sample_schema(612, "solo_tbl"),
        initial_partitions: 1,
    })?;
    let part_id = created.directory.partitions[0].id;

    // Single-node split MUST fail closed before flipping directory or purging the sole copy (B6).
    let err = admin
        .split_partition(&SplitPartitionRequest {
            table_id: TableId(612),
            partition_id: part_id,
            split_key: Some(b"m".to_vec()),
            expected_epoch: Some(1),
        })
        .unwrap_err();
    assert!(
        matches!(err, Error::Conflict(_)),
        "expected Conflict, got {err:?}"
    );

    let dir_after = admin.table_directory(&TableDirectoryRequest {
        table_id: Some(TableId(612)),
        table_name: None,
    })?;
    assert_eq!(dir_after.epoch, 1);
    assert_eq!(dir_after.partitions.len(), 1);
    assert!(
        src_m.0.lock().sealed.is_empty(),
        "source must never be fenced"
    );
    assert!(
        src_m.0.lock().purged.is_empty(),
        "source must never be purged"
    );
    assert!(node.store().get_table_split_op(TableId(612)).is_none());

    let _ = srv1.shutdown();
    node.shutdown()
}

#[test]
fn split_outcome_unknown_reconcile_prevents_split_brain_and_permanent_fence() -> Result<()> {
    use gamja_controller::store::{ControllerCommand, TableSplitOp, TableSplitPhase};

    let dir = tempfile::tempdir()?;
    let (cfg, init) = build_single_node_cluster(dir.path(), "b5-reconcile-cluster")?;
    let seeds = vec![cfg.advertise_addr.clone()];
    let node = ControllerNode::start(cfg)?;
    let admin = mk_admin(seeds.clone(), &init)?;
    let (r1, r2) = (replica_id(1), replica_id(2));
    let (m1, srv1) = spawn_table_agent(&admin, &seeds, "agent-1", r1)?;
    let (m2, srv2) = spawn_table_agent(&admin, &seeds, "agent-2", r2)?;

    // Table A: simulate OutcomeUnknown where FlipPartitionDirectory DID commit (Purging phase),
    // with multi-page purge continuation remaining (P2).
    let t_a = admin.create_table(&CreateTableRequest {
        schema: sample_schema(613, "reconcile_committed"),
        initial_partitions: 1,
    })?;
    let part_a = t_a.directory.partitions[0].clone();
    let src_grp_a = node
        .store()
        .find_replica_group(part_a.group_id)?
        .expect("source group");
    let (src_a, dst_a, dst_rep_a) = if src_grp_a.leader_replica == r1 {
        (&m1, &m2, r2)
    } else {
        (&m2, &m1, r1)
    };
    let target_grp_a = contracts::controller::ReplicaGroupRecord {
        group_id: node.store().allocate_replica_group_id()?,
        leader_replica: dst_rep_a,
        term: contracts::replication::AuthorityTerm(1),
        members: vec![dst_rep_a],
        erasure: None,
        last_promotion_ms: 1000,
        sub_quorum_fail_closed: false,
    };
    let op_a = TableSplitOp {
        op_id: 701,
        owner_token: 701,
        table_id: TableId(613),
        expected_epoch: 1,
        source_partition: part_a.clone(),
        source_group_id: part_a.group_id,
        source_leader_replica: src_grp_a.leader_replica,
        split_key: b"m".to_vec(),
        new_partition_id: node.store().allocate_partition_id(),
        target_group: target_grp_a.clone(),
        phase: TableSplitPhase::Preparing,
        started_at_ms: 1000,
    };
    // Persist Preparing -> fence source with owner_token 701 -> commit FlipPartitionDirectory (Purging).
    node.consensus()
        .propose(ControllerCommand::BeginTableSplit {
            op: Box::new(op_a.clone()),
        })
        .unwrap()
        .into_result()?;
    src_a.seal_split_range(
        &SplitSealReq::conditional(TableId(613), vec![], Some(b"m".to_vec()), 0, 701)
            .with_op_id(701),
    )?;
    dst_a.0.lock().synced.push(TableId(613));
    dst_a.import_range_snapshot(b"MOCKSNAP", 701)?;
    src_a.0.lock().purge_pages_remaining = 2; // 3 total purge pages required!

    let flipped_dir = PartitionDirectorySnapshot {
        table_id: TableId(613),
        epoch: 2,
        partitions: vec![
            PartitionRange {
                id: part_a.id,
                table_id: TableId(613),
                start_key: vec![],
                end_key: Some(b"m".to_vec()),
                group_id: part_a.group_id,
                epoch: 2,
            },
            PartitionRange {
                id: op_a.new_partition_id,
                table_id: TableId(613),
                start_key: b"m".to_vec(),
                end_key: None,
                group_id: target_grp_a.group_id,
                epoch: 2,
            },
        ],
    };
    node.consensus()
        .propose(ControllerCommand::FlipPartitionDirectory {
            table_id: TableId(613),
            expected_epoch: 1,
            op_id: std::num::NonZeroU64::new(701),
            directory: Box::new(flipped_dir),
            replica_groups: vec![target_grp_a].into_boxed_slice(),
            audit: None,
        })
        .unwrap()
        .into_result()?;
    assert_eq!(
        node.store().get_table_split_op(TableId(613)).unwrap().phase,
        TableSplitPhase::Purging
    );

    // Reconcile after OutcomeUnknown / failover: MUST resume forward, NEVER unfence source!
    assert_eq!(node.reconcile_table_splits().unwrap(), 1);
    assert!(node.store().get_table_split_op(TableId(613)).is_none());
    assert_eq!(src_a.0.lock().owner_token, 0);
    assert_eq!(
        src_a.0.lock().current_range,
        Some((vec![], Some(b"m".to_vec()))),
        "committed split MUST keep source fenced to lower half (no split-brain)"
    );
    assert_eq!(
        src_a.0.lock().purged.len(),
        3,
        "controller must drain all 3 paginated purge batches until complete"
    );
    assert_eq!(
        dst_a.0.lock().current_range,
        Some((b"m".to_vec(), None)),
        "target must be sealed to upper half"
    );

    // Table B: simulate crash/OutcomeUnknown where FlipPartitionDirectory did NOT commit (Preparing).
    let t_b = admin.create_table(&CreateTableRequest {
        schema: sample_schema(614, "reconcile_aborted"),
        initial_partitions: 1,
    })?;
    let part_b = t_b.directory.partitions[0].clone();
    let src_grp_b = node
        .store()
        .find_replica_group(part_b.group_id)?
        .expect("source group");
    let (src_b, dst_rep_b) = if src_grp_b.leader_replica == r1 {
        (&m1, r2)
    } else {
        (&m2, r1)
    };
    let target_grp_b = contracts::controller::ReplicaGroupRecord {
        group_id: node.store().allocate_replica_group_id()?,
        leader_replica: dst_rep_b,
        term: contracts::replication::AuthorityTerm(1),
        members: vec![dst_rep_b],
        erasure: None,
        last_promotion_ms: 1000,
        sub_quorum_fail_closed: false,
    };
    let op_b = TableSplitOp {
        op_id: 702,
        owner_token: 702,
        table_id: TableId(614),
        expected_epoch: 1,
        source_partition: part_b.clone(),
        source_group_id: part_b.group_id,
        source_leader_replica: src_grp_b.leader_replica,
        split_key: b"m".to_vec(),
        new_partition_id: node.store().allocate_partition_id(),
        target_group: target_grp_b,
        phase: TableSplitPhase::Preparing,
        started_at_ms: 1000,
    };
    node.consensus()
        .propose(ControllerCommand::BeginTableSplit { op: Box::new(op_b) })
        .unwrap()
        .into_result()?;
    src_b.seal_split_range(&SplitSealReq::conditional(
        TableId(614),
        vec![],
        Some(b"m".to_vec()),
        0,
        702,
    ))?;

    // Reconcile uncommitted split: MUST abort in Raft and conditionally unfence source (no permanent fence).
    assert_eq!(node.reconcile_table_splits().unwrap(), 1);
    assert!(node.store().get_table_split_op(TableId(614)).is_none());
    assert_eq!(src_b.0.lock().owner_token, 0);
    assert_eq!(
        src_b.0.lock().current_range,
        Some((vec![], None)),
        "aborted split must conditionally restore full source range"
    );
    assert_eq!(
        node.store()
            .get_partition_directory(TableId(614))?
            .unwrap()
            .epoch,
        1
    );

    let _ = (srv1.shutdown(), srv2.shutdown());
    node.shutdown()
}

#[test]
fn delayed_first_source_seal_rejected_after_leader_abort_and_complete() -> Result<()> {
    use gamja_controller::store::{ControllerCommand, TableSplitOp, TableSplitPhase};

    let dir = tempfile::tempdir()?;
    let (cfg, init) = build_single_node_cluster(dir.path(), "delayed-first-seal")?;
    let seeds = vec![cfg.advertise_addr.clone()];
    let node = ControllerNode::start(cfg)?;
    let admin = mk_admin(seeds.clone(), &init)?;
    let (r1, r2) = (replica_id(1), replica_id(2));
    let (m1, srv1) = spawn_table_agent(&admin, &seeds, "agent-1", r1)?;
    let (m2, srv2) = spawn_table_agent(&admin, &seeds, "agent-2", r2)?;

    let created = admin.create_table(&CreateTableRequest {
        schema: sample_schema(615, "delayed_first_seal"),
        initial_partitions: 1,
    })?;
    let part = created.directory.partitions[0].clone();
    let src_grp = node
        .store()
        .find_replica_group(part.group_id)?
        .expect("source group");
    let (src_agent, dst_rep) = if src_grp.leader_replica == r1 {
        (&m1, r2)
    } else {
        (&m2, r1)
    };
    let target_grp = contracts::controller::ReplicaGroupRecord {
        group_id: node.store().allocate_replica_group_id()?,
        leader_replica: dst_rep,
        term: contracts::replication::AuthorityTerm(1),
        members: vec![dst_rep],
        erasure: None,
        last_promotion_ms: 1000,
        sub_quorum_fail_closed: false,
    };

    // Old leader persists Preparing op 710, then loses leadership BEFORE sending first source seal.
    let op = TableSplitOp {
        op_id: 710,
        owner_token: 710,
        table_id: TableId(615),
        expected_epoch: 1,
        source_partition: part.clone(),
        source_group_id: part.group_id,
        source_leader_replica: src_grp.leader_replica,
        split_key: b"m".to_vec(),
        new_partition_id: node.store().allocate_partition_id(),
        target_group: target_grp,
        phase: TableSplitPhase::Preparing,
        started_at_ms: 1000,
    };
    node.consensus()
        .propose(ControllerCommand::BeginTableSplit { op: Box::new(op) })
        .unwrap()
        .into_result()?;

    // Source is still unfenced (`owner_token == 0`). New leader reconciles, aborts, retires op 710
    // on source, and completes the Raft operation.
    assert_eq!(node.reconcile_table_splits().unwrap(), 1);
    assert!(node.store().get_table_split_op(TableId(615)).is_none());
    assert_eq!(src_agent.0.lock().owner_token, 0);
    assert_eq!(src_agent.0.lock().retired_op_watermark, 710);

    // Delayed first source seal from old leader arrives AFTER Raft op 710 is gone -> MUST FAIL CLOSED!
    let delayed_seal = SplitSealReq::conditional(
        TableId(615),
        part.start_key.clone(),
        Some(b"m".to_vec()),
        0,
        710,
    )
    .with_op_id(710);
    assert!(
        matches!(
            src_agent.seal_split_range(&delayed_seal),
            Err(Error::Conflict(_))
        ),
        "delayed first source seal for retired op 710 must be rejected fail-closed"
    );
    assert_eq!(src_agent.0.lock().owner_token, 0);
    assert_eq!(
        src_agent.0.lock().current_range,
        Some((vec![], None)),
        "source must remain on full directory range [vec![], None)"
    );

    let _ = (srv1.shutdown(), srv2.shutdown());
    node.shutdown()
}

#[test]
fn paused_old_reconciliation_cannot_clobber_subsequent_split_on_old_target() -> Result<()> {
    use gamja_controller::store::{ControllerCommand, TableSplitOp, TableSplitPhase};

    let dir = tempfile::tempdir()?;
    let (cfg, init) = build_single_node_cluster(dir.path(), "paused-reconcile")?;
    let seeds = vec![cfg.advertise_addr.clone()];
    let node = ControllerNode::start(cfg)?;
    let admin = mk_admin(seeds.clone(), &init)?;
    let (r1, r2) = (replica_id(1), replica_id(2));
    let (m1, srv1) = spawn_table_agent(&admin, &seeds, "agent-1", r1)?;
    let (m2, srv2) = spawn_table_agent(&admin, &seeds, "agent-2", r2)?;

    let created = admin.create_table(&CreateTableRequest {
        schema: sample_schema(616, "paused_reconcile_superseded"),
        initial_partitions: 1,
    })?;
    let part = created.directory.partitions[0].clone();
    let src_grp = node
        .store()
        .find_replica_group(part.group_id)?
        .expect("source group");
    let (src_agent, dst_agent, dst_rep) = if src_grp.leader_replica == r1 {
        (&m1, &m2, r2)
    } else {
        (&m2, &m1, r1)
    };
    let target_grp = contracts::controller::ReplicaGroupRecord {
        group_id: node.store().allocate_replica_group_id()?,
        leader_replica: dst_rep,
        term: contracts::replication::AuthorityTerm(1),
        members: vec![dst_rep],
        erasure: None,
        last_promotion_ms: 1000,
        sub_quorum_fail_closed: false,
    };

    // Split 1 (op 801) commits FlipPartitionDirectory -> Purging.
    let op1 = TableSplitOp {
        op_id: 801,
        owner_token: 801,
        table_id: TableId(616),
        expected_epoch: 1,
        source_partition: part.clone(),
        source_group_id: part.group_id,
        source_leader_replica: src_grp.leader_replica,
        split_key: b"m".to_vec(),
        new_partition_id: node.store().allocate_partition_id(),
        target_group: target_grp.clone(),
        phase: TableSplitPhase::Preparing,
        started_at_ms: 1000,
    };
    node.consensus()
        .propose(ControllerCommand::BeginTableSplit {
            op: Box::new(op1.clone()),
        })
        .unwrap()
        .into_result()?;
    src_agent.seal_split_range(
        &SplitSealReq::conditional(TableId(616), vec![], Some(b"m".to_vec()), 0, 801)
            .with_op_id(801),
    )?;
    dst_agent.0.lock().synced.push(TableId(616));
    dst_agent.import_range_snapshot(b"MOCKSNAP", 801)?;
    let dir2 = PartitionDirectorySnapshot {
        table_id: TableId(616),
        epoch: 2,
        partitions: vec![
            PartitionRange {
                id: part.id,
                table_id: TableId(616),
                start_key: vec![],
                end_key: Some(b"m".to_vec()),
                group_id: part.group_id,
                epoch: 2,
            },
            PartitionRange {
                id: op1.new_partition_id,
                table_id: TableId(616),
                start_key: b"m".to_vec(),
                end_key: None,
                group_id: target_grp.group_id,
                epoch: 2,
            },
        ],
    };
    node.consensus()
        .propose(ControllerCommand::FlipPartitionDirectory {
            table_id: TableId(616),
            expected_epoch: 1,
            op_id: std::num::NonZeroU64::new(801),
            directory: Box::new(dir2),
            replica_groups: vec![target_grp].into_boxed_slice(),
            audit: None,
        })
        .unwrap()
        .into_result()?;

    // Former leader pauses right before reconciling op 801. New leader reconciles & finishes op 801.
    assert_eq!(node.reconcile_table_splits().unwrap(), 1);
    assert!(node.store().get_table_split_op(TableId(616)).is_none());
    assert_eq!(dst_agent.0.lock().retired_op_watermark, 801);
    assert_eq!(
        dst_agent.0.lock().current_range,
        Some((b"m".to_vec(), None))
    );

    // New leader starts Split 2 (op 802) on the OLD TARGET (`dst_agent`) -> fences [b"m", b"s").
    dst_agent.seal_split_range(
        &SplitSealReq::conditional(TableId(616), b"m".to_vec(), Some(b"s".to_vec()), 0, 802)
            .with_op_id(802),
    )?;
    assert_eq!(dst_agent.0.lock().owner_token, 802);

    // Former leader resumes paused reconciliation for op 801:
    // 1. Delayed target seal on `dst_agent` MUST fail closed and NEVER overwrite op 802's fence.
    assert!(matches!(
        dst_agent.seal_split_range(&SplitSealReq::target_seal(
            TableId(616),
            b"m".to_vec(),
            None,
            801,
        )),
        Err(Error::Conflict(_))
    ));
    assert_eq!(dst_agent.0.lock().owner_token, 802);
    assert_eq!(
        dst_agent.0.lock().current_range,
        Some((b"m".to_vec(), Some(b"s".to_vec())))
    );
    // 2. Delayed snapshot import for op 801 on `dst_agent` MUST fail closed.
    assert!(matches!(
        dst_agent.import_range_snapshot(b"MOCKSNAP", 801),
        Err(Error::Conflict(_))
    ));
    // 3. Once `src_agent` starts a newer split op 803, delayed purge for op 801 MUST fail closed.
    src_agent.seal_split_range(
        &SplitSealReq::conditional(TableId(616), vec![], Some(b"f".to_vec()), 0, 803)
            .with_op_id(803),
    )?;
    assert!(matches!(
        src_agent.purge_fenced_out_split_range(&SplitPurgeReq {
            table_id: TableId(616),
            keep_start_pk: vec![],
            keep_end_pk: Some(b"m".to_vec()),
            after_row_key: None,
            op_id: 801,
        }),
        Err(Error::Conflict(_))
    ));

    let _ = (srv1.shutdown(), srv2.shutdown());
    node.shutdown()
}
