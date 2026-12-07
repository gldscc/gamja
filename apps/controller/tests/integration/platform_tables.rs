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
    fn scan(&self, _: &ScanReq) -> Result<ScanResp> {
        Ok(ScanResp {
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
    fn import_range_snapshot(&self, _: &[u8]) -> Result<usize> {
        Ok(0)
    }
    fn seal_split_range(&self, _: TableId, _: &[u8], _: Option<&[u8]>) -> Result<u64> {
        Ok(1)
    }
    fn purge_fenced_out_split_range(&self, _: TableId, _: &[u8], _: Option<&[u8]>) -> Result<u64> {
        Ok(0)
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
fn cluster_ensure_platform_tables_idempotency_acl_and_list_scope() -> Result<()> {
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
    };
    admin.create_table(&CreateTableRequest {
        schema: user_schema,
        initial_partitions: 1,
    })?;

    // GatewayTable is denied from ensuring or creating/deleting `_gamja.*`.
    let req = EnsurePlatformTablesRequest {
        tables: vec![idp_spec("_gamja.idp.users", None)],
    };
    assert!(matches!(
        gw_table.ensure_platform_tables(&req),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        gw_table.create_table(&CreateTableRequest {
            schema: req.tables[0].to_table_schema(TableId(99), 1_700_000_000_000)?,
            initial_partitions: 1,
        }),
        Err(Error::Unauthorized)
    ));

    // IdVault first ensure creates the platform table & syncs primary agent; second call is idempotent.
    let first = id_vault.ensure_platform_tables(&req)?;
    assert_eq!(first.tables.len(), 1);
    assert!(first.tables[0].created);
    let plat_tid = first.tables[0].table_id;
    assert!(tracker.0.lock().contains(&plat_tid));

    let second = id_vault.ensure_platform_tables(&req)?;
    assert_eq!(second.tables.len(), 1);
    assert!(!second.tables[0].created);
    assert_eq!(second.tables[0].table_id, plat_tid);

    // Schema drift returns Error::Conflict.
    let mismatch = EnsurePlatformTablesRequest {
        tables: vec![idp_spec("_gamja.idp.users", Some("sk"))],
    };
    assert!(matches!(
        id_vault.ensure_platform_tables(&mismatch),
        Err(Error::Conflict(_))
    ));

    // Cannot delete `_gamja.*` via user/admin DeleteTable endpoint either.
    assert!(matches!(
        admin.delete_table(&DeleteTableRequest::by_name("_gamja.idp.users")),
        Err(Error::Unauthorized)
    ));

    // UserOnly list excludes `_gamja.*`; PlatformOnly returns `_gamja.idp.users`.
    let user_list = admin.list_tables(&ListTablesRequest::default())?;
    assert_eq!(
        user_list
            .tables
            .iter()
            .map(|t| t.name.as_str())
            .collect::<Vec<_>>(),
        vec!["tenant_orders"]
    );
    let plat_list = admin.list_tables(&ListTablesRequest {
        exclusive_start_table_name: None,
        limit: 100,
        scope: ListTablesScope::PlatformOnly,
    })?;
    assert_eq!(
        plat_list
            .tables
            .iter()
            .map(|t| t.name.as_str())
            .collect::<Vec<_>>(),
        vec!["_gamja.idp.users"]
    );

    // GatewayTable list_tables is forced to UserOnly even if PlatformOnly/All is requested, and describe is denied.
    let gw_list = gw_table.list_tables(&ListTablesRequest {
        exclusive_start_table_name: None,
        limit: 100,
        scope: ListTablesScope::All,
    })?;
    assert_eq!(
        gw_list
            .tables
            .iter()
            .map(|t| t.name.as_str())
            .collect::<Vec<_>>(),
        vec!["tenant_orders"]
    );
    assert!(matches!(
        gw_table.describe_table(&DescribeTableRequest::by_name("_gamja.idp.users")),
        Err(Error::Unauthorized)
    ));
    let desc_idp = id_vault.describe_table(&DescribeTableRequest::by_name("_gamja.idp.users"))?;
    assert_eq!(desc_idp.schema.id, plat_tid);

    let _ = BTreeMap::<String, ()>::new();
    srv.shutdown()?;
    node.shutdown()
}
