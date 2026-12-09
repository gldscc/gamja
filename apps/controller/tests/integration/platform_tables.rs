use super::common::{
    build_single_node_cluster, enroll_peer, free_port, mk_admin, replica_id, sample_agent_status,
    sample_heartbeat,
};
use contracts::{
    agent::NodeState,
    controller::PeerRole,
    replication::{ReplicaId, ReplicaRole},
    table::*,
};
use gamja_controller::ControllerNode;
use model::{Error, Result};
use parking_lot::Mutex;
use std::{
    collections::BTreeMap,
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
};
use transport::{
    ControllerClient, CreateTableRequest, DeleteTableRequest, DescribeTableRequest,
    ListTablesRequest, ListTablesScope, MultiplexServices, ServerConfig, ServerHandle,
    TableServices, TableSplitPort, start_multiplex_tls,
};

#[derive(Default)]
struct SyncTracker(Mutex<Vec<TableId>>);

impl TablePort for SyncTracker {
    fn put_item(&self, _: &PutItemReq) -> Result<PutItemResp> {
        Ok(PutItemResp { attributes: None })
    }
    fn get_item(&self, _: &GetItemReq) -> Result<GetItemResp> {
        Ok(GetItemResp { item: None })
    }
    fn update_item(&self, _: &UpdateItemReq) -> Result<UpdateItemResp> {
        Ok(UpdateItemResp { attributes: None })
    }
    fn delete_item(&self, _: &DeleteItemReq) -> Result<DeleteItemResp> {
        Ok(DeleteItemResp { attributes: None })
    }
    fn query(&self, _: &QueryReq) -> Result<QueryResp> {
        Ok(QueryResp {
            items: vec![],
            last_evaluated_key: None,
            scanned_count: 0,
        })
    }
    fn batch_get(&self, _: &BatchGetReq) -> Result<BatchGetResp> {
        Ok(BatchGetResp { tables: vec![] })
    }
    fn batch_write(&self, _: &BatchWriteReq) -> Result<BatchWriteResp> {
        Ok(BatchWriteResp {
            unprocessed: vec![],
        })
    }
    fn transact_write(&self, _: &TransactWriteReq) -> Result<TransactWriteResp> {
        Ok(TransactWriteResp { committed_at_ms: 1 })
    }
    fn prepare_transact_item(&self, _: &PrepareTransactReq) -> Result<PrepareTransactResp> {
        Ok(PrepareTransactResp { prepared: true })
    }
    fn commit_transact(&self, _: &CommitTransactReq) -> Result<()> {
        Ok(())
    }
    fn abort_transact(&self, _: &AbortTransactReq) -> Result<()> {
        Ok(())
    }
    fn table_metrics(&self, table_id: TableId) -> Result<TableMetricsSnapshot> {
        Ok(TableMetricsSnapshot {
            table_id,
            ..Default::default()
        })
    }
}

impl VectorSearchPort for SyncTracker {
    fn vector_query(&self, _: &VectorQueryReq) -> Result<VectorQueryResp> {
        Ok(VectorQueryResp {
            hits: vec![],
            probed_lists: 0,
        })
    }
    fn compact_vectors(&self, _: &CompactVectorsReq) -> Result<CompactVectorsResp> {
        Ok(CompactVectorsResp {
            compacted_vectors: 0,
            segment_bytes: 0,
        })
    }
}

impl TableSplitPort for SyncTracker {
    fn find_median_split_key(
        &self,
        _: TableId,
        _: &[u8],
        _: Option<&[u8]>,
    ) -> Result<Option<Vec<u8>>> {
        Ok(None)
    }
    fn export_range_snapshot(&self, _: TableId, _: &[u8], _: Option<&[u8]>) -> Result<Vec<u8>> {
        Ok(Vec::new())
    }
    fn export_range_snapshot_page(
        &self,
        _: TableId,
        _: &[u8],
        _: Option<&[u8]>,
        _: Option<&[u8]>,
        _: usize,
    ) -> Result<(Vec<u8>, Option<Vec<u8>>)> {
        Ok((Vec::new(), None))
    }
    fn import_range_snapshot(&self, _: &[u8], _: u64) -> Result<usize> {
        Ok(0)
    }
    fn seal_split_range(&self, _: &SplitSealReq) -> Result<u64> {
        Ok(1)
    }
    fn purge_fenced_out_split_range(&self, _: &SplitPurgeReq) -> Result<SplitPurgePage> {
        Ok(SplitPurgePage {
            purged: 0,
            next_cursor: None,
            complete: true,
        })
    }
    fn sync_table_schema(&self, schema: &TableSchema) -> Result<()> {
        self.0.lock().push(schema.id);
        Ok(())
    }
    fn drop_table_schema(&self, _: TableId) -> Result<()> {
        Ok(())
    }
}

fn spawn_agent(
    admin: &ControllerClient,
    seeds: &[String],
    name: &str,
    rep: ReplicaId,
) -> Result<(Arc<SyncTracker>, ServerHandle)> {
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, free_port()));
    let (cert, kp, cli) = enroll_peer(admin, seeds, PeerRole::Agent, name)?;
    let mut st = sample_agent_status(rep, name, addr, ReplicaRole::Standalone, NodeState::Active);
    st.group_id = None;
    cli.heartbeat(&sample_heartbeat(st))?;
    let tracker = Arc::new(SyncTracker::default());
    let mut scfg = ServerConfig::mtls(addr);
    (scfg.max_connections, scfg.max_workers) = (64, 4);
    let svcs = MultiplexServices::default().with_table(
        TableServices::new(tracker.clone())
            .with_vector(tracker.clone())
            .with_split(tracker.clone()),
    );
    Ok((
        tracker,
        start_multiplex_tls(
            scfg,
            svcs,
            cert.cert_pem.as_bytes(),
            kp.key_pem.as_bytes(),
            cert.ca_cert_pem.as_bytes(),
        )?,
    ))
}

fn idp_spec(name: &str, sort_key_name: Option<&str>) -> EnsurePlatformTableSpec {
    EnsurePlatformTableSpec {
        name: name.into(),
        service: PlatformService::Idp,
        key_schema: KeySchema {
            partition_key: KeyAttribute {
                name: "pk".into(),
                kind: AttributeType::String,
            },
            sort_key: sort_key_name.map(|sk| KeyAttribute {
                name: sk.into(),
                kind: AttributeType::String,
            }),
        },
        lsis: Vec::new(),
        gsis: Vec::new(),
        ttl: None,
    }
}

#[test]
fn controller_catalog_never_holds_platform_tables() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (cfg, init) = build_single_node_cluster(dir.path(), "plat-ensure-cluster")?;
    let seeds = vec![cfg.advertise_addr.clone()];
    let node = ControllerNode::start(cfg)?;
    let admin = mk_admin(seeds.clone(), &init)?;
    let (tracker, srv) = spawn_agent(&admin, &seeds, "plat-agent-1", replica_id(1))?;

    let (_, _, id_vault) = enroll_peer(&admin, &seeds, PeerRole::IdVault, "id-vault-1")?;
    let (_, _, gw_table) = enroll_peer(&admin, &seeds, PeerRole::GatewayTable, "gw-table-1")?;

    // Create a user table via controller CRUD.
    let user_schema = TableSchema {
        id: TableId(50),
        name: "tenant_orders".into(),
        ownership: TableOwnership::User,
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
        throughput: ProvisionedThroughput::default(),
        created_at_ms: 1_700_000_000_000,
        incarnation: 0,
    };
    admin.create_table(&CreateTableRequest {
        schema: user_schema,
        initial_partitions: 1,
    })?;

    // Platform-managed `_gamja.*` tables are allocated only by the agent
    // (`/v1/platform-table/ensure`); the controller catalog never creates or serves one, so its
    // `TableId` space cannot collide with agent-local platform tables.
    let spec = idp_spec("_gamja.idp.users", None);
    for peer in [&gw_table, &id_vault, &admin] {
        assert!(matches!(
            peer.create_table(&CreateTableRequest {
                schema: spec.to_table_schema(TableId(99), 1_700_000_000_000)?,
                initial_partitions: 1,
            }),
            Err(Error::Unauthorized)
        ));
    }
    assert!(matches!(
        admin.delete_table(&DeleteTableRequest::by_name("_gamja.idp.users")),
        Err(Error::NotFound | Error::Unauthorized)
    ));
    assert!(tracker.0.lock().iter().all(|tid| *tid != TableId(99)));

    let plat_list = admin.list_tables(&ListTablesRequest {
        exclusive_start_table_name: None,
        limit: 100,
        scope: ListTablesScope::PlatformOnly,
    })?;
    assert!(plat_list.tables.is_empty());
    let user_list = admin.list_tables(&ListTablesRequest::default())?;
    assert_eq!(
        user_list
            .tables
            .iter()
            .map(|t| t.name.as_str())
            .collect::<Vec<_>>(),
        vec!["tenant_orders"]
    );
    assert!(
        id_vault
            .describe_table(&DescribeTableRequest::by_name("_gamja.idp.users"))
            .is_err()
    );

    let _ = BTreeMap::<String, ()>::new();
    srv.shutdown()?;
    node.shutdown()
}
