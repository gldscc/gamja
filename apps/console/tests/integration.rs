use contracts::{
    ObjectService, StateCondition, StateMutation, StatePage, StateStore, StateValue,
    agent::{
        AgentAdmin, AgentStatus, AgentTelemetry, CapacityAnalysisDto, DeviceOpOutcome,
        DeviceOpRequest, DeviceTelemetry, DiskGcStats, ElasticMemoryStats, IoTelemetryCounters,
        NodeState, NodeStateRequest, OnlineGcReport, OnlineGcRequest, PromoteTermReply,
        PromoteTermRequest, SealSegmentReport, SealSegmentRequest, StepDownReply, StepDownRequest,
        StoreActivity,
    },
    containers::{Container, Create, Directory, Kind as ContainerKind},
    controller::{AuditListReply, verify_audit_chain},
    replication::{
        AuthorityTerm, AutoSealStats, BrakeReason, OrphanShardGcStats, PeerStatus, ReconcileReport,
        ReplicaGroupId, ReplicaId, ReplicaRole, ReplicationStatus,
    },
    state::RecordVisit,
    table::{
        AbortTransactReq, AckCdcReq, AttributeType, AttributeValue, BatchGetReq, BatchGetResp,
        BatchWriteReq, BatchWriteResp, CommitTransactReq, CompactVectorsReq, CompactVectorsResp,
        DeleteItemReq, DeleteItemResp, DistanceMetric, ExecutionPath, GetItemReq, GetItemResp,
        HybridQueryReq, HybridQueryResp, HybridScoredItem, KeyAttribute, KeyScalar, KeySchema,
        MultiVectorIndexSpec, MultiVectorQueryReq, MultiVectorQueryResp, PartitionDirectoryPort,
        PartitionDirectorySnapshot, PartitionId, PartitionRange, PayloadFieldType,
        PayloadIndexSpec, PollCdcReq, PollCdcResp, PrepareTransactReq, PrepareTransactResp,
        ProvisionedThroughput, PutItemReq, PutItemResp, QuantizationKind, QueryPlanInfo, QueryReq,
        QueryResp, ScanReq, ScanResp, ScoredTableItem, SparseIndexSpec, SparseMetric,
        SparseTokenizerMode, StreamConsumerPort, TableId, TableKey, TableMetricsSnapshot,
        TableName, TablePort, TableSchema, TransactWriteReq, TransactWriteResp, TtlSpec,
        UpdateItemReq, UpdateItemResp, VectorIndexSpec, VectorQueryReq, VectorQueryResp,
        VectorSearchPort,
    },
};
use gamja_console::{
    ConsoleConfig, ConsoleNode,
    config::{AuthSettings, BootstrapSettings},
};
use model::{ChunkId, DatasetId, Error, ObjectCondition, ObjectInfo, ObjectPage, Result};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpStream},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use transport::{
    CatalogServices, MetricsSnapshot, MetricsSource, MultiplexServices, ObjectServices,
    ServerConfig, StateServices, TableServices, TableTelemetryMetrics, start_metrics_server,
    start_multiplex,
};

const AGENT_TOKEN: &str = "gamja-console-integration-token-32b";

type ObjectMap = BTreeMap<(u64, String), (ObjectInfo, Vec<u8>)>;

#[derive(Default)]
struct MemObjects {
    data: Mutex<ObjectMap>,
}

impl ObjectService for MemObjects {
    fn head_object(&self, dataset: DatasetId, key: &str) -> Result<ObjectInfo> {
        self.data
            .lock()
            .unwrap()
            .get(&(dataset.0, key.to_owned()))
            .map(|(i, _)| i.clone())
            .ok_or(Error::NotFound)
    }

    fn put_object(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &mut dyn Read,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        let mut buf = Vec::new();
        input.read_to_end(&mut buf)?;
        self.put_object_bytes(dataset, key, &buf, condition, metadata)
    }

    fn put_object_bytes(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &[u8],
        _condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        let hash = ChunkId::from_bytes(input);
        let mut map = self.data.lock().unwrap();
        let next_gen = map.len() as u64 + 1;
        let info = ObjectInfo::from_file(
            dataset,
            key.to_owned(),
            model::FileReference {
                export_id: [1; 16],
                inode: next_gen,
                generation: next_gen,
                change: next_gen,
            },
            input.len() as u64,
            Some(hash),
            metadata.to_vec(),
            Some(1_700_000_000),
        )?;
        map.insert((dataset.0, key.to_owned()), (info.clone(), input.to_vec()));
        Ok(info)
    }

    fn get_range(
        &self,
        object: &ObjectInfo,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<()> {
        let map = self.data.lock().unwrap();
        let (_, bytes) = map
            .get(&(object.dataset_id.0, object.key.clone()))
            .ok_or(Error::NotFound)?;
        let start = offset as usize;
        let end = start + length as usize;
        output.write_all(&bytes[start..end])?;
        Ok(())
    }

    fn delete_object(
        &self,
        dataset: DatasetId,
        key: &str,
        _condition: ObjectCondition,
    ) -> Result<()> {
        self.data
            .lock()
            .unwrap()
            .remove(&(dataset.0, key.to_owned()))
            .ok_or(Error::NotFound)?;
        Ok(())
    }

    fn list_objects(
        &self,
        dataset: DatasetId,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<ObjectPage> {
        let map = self.data.lock().unwrap();
        let mut items: Vec<ObjectInfo> = map
            .iter()
            .filter(|((ds, k), _)| {
                *ds == dataset.0 && k.starts_with(prefix) && after.is_none_or(|a| k.as_str() > a)
            })
            .map(|(_, (info, _))| info.clone())
            .take(limit + 1)
            .collect();
        let next_cursor = if items.len() > limit {
            items.pop();
            items.last().map(|i| i.key.clone())
        } else {
            None
        };
        Ok(ObjectPage {
            objects: items,
            next_cursor,
        })
    }

    fn rename_object(&self, dataset: DatasetId, source: &str, destination: &str) -> Result<()> {
        let mut map = self.data.lock().unwrap();
        let entry = map
            .remove(&(dataset.0, source.to_owned()))
            .ok_or(Error::NotFound)?;
        map.insert((dataset.0, destination.to_owned()), entry);
        Ok(())
    }
}

#[derive(Default)]
struct MemState {
    map: Mutex<BTreeMap<String, Vec<u8>>>,
}

impl StateStore for MemState {
    fn load(&self, key: &str) -> Result<Option<StateValue>> {
        Ok(self.map.lock().unwrap().get(key).cloned().map(Into::into))
    }

    fn save(&self, key: &str, bytes: &[u8]) -> Result<()> {
        self.map
            .lock()
            .unwrap()
            .insert(key.to_owned(), bytes.to_vec());
        Ok(())
    }

    fn remove(&self, key: &str) -> Result<()> {
        self.map.lock().unwrap().remove(key);
        Ok(())
    }

    fn list(&self, prefix: &str, after: Option<&str>, limit: usize) -> Result<StatePage> {
        let guard = self.map.lock().unwrap();
        let mut keys: Vec<String> = guard
            .keys()
            .filter(|k| k.starts_with(prefix) && after.is_none_or(|a| k.as_str() > a))
            .take(limit + 1)
            .cloned()
            .collect();
        let next_cursor = if keys.len() > limit {
            keys.pop();
            keys.last().cloned()
        } else {
            None
        };
        Ok(StatePage { keys, next_cursor })
    }

    fn apply(&self, changes: &[StateMutation]) -> Result<()> {
        let mut guard = self.map.lock().unwrap();
        for c in changes {
            let current = guard.get(&c.key);
            let ok = match c.condition {
                StateCondition::Any => true,
                StateCondition::Missing => current.is_none(),
                StateCondition::Revision(rev) => {
                    current.is_some_and(|v| ChunkId::from_bytes(v) == rev)
                }
            };
            if !ok {
                return Err(Error::Conflict("CAS conflict".into()));
            }
        }
        for c in changes {
            match &c.value {
                Some(v) => {
                    guard.insert(c.key.clone(), v.clone());
                }
                None => {
                    guard.remove(&c.key);
                }
            }
        }
        Ok(())
    }

    fn read_inline(&self, visit: &mut RecordVisit<'_>) -> Result<()> {
        let guard = self.map.lock().unwrap();
        let map = guard.clone();
        drop(guard);
        visit(&mut |k| Ok(map.get(k).cloned().map(Into::into)))
    }
}

struct MemCatalog {
    buckets: Mutex<Vec<Container>>,
}

impl Default for MemCatalog {
    fn default() -> Self {
        Self {
            buckets: Mutex::new(vec![Container {
                kind: ContainerKind::Bucket,
                id: "photos".into(),
                name: "photos".into(),
                dataset: 10,
                slot: 1,
                revision: 1,
                read_only: false,
            }]),
        }
    }
}

impl Directory for MemCatalog {
    fn containers(&self, kind: ContainerKind) -> Result<Vec<Container>> {
        Ok(self
            .buckets
            .lock()
            .unwrap()
            .iter()
            .filter(|c| c.kind == kind)
            .cloned()
            .collect())
    }

    fn create(&self, request: Create) -> Result<Container> {
        let mut guard = self.buckets.lock().unwrap();
        let next = 100 + guard.len() as u64;
        let c = Container {
            kind: request.kind,
            id: request.name.clone(),
            name: request.name,
            dataset: next,
            slot: guard.len() as u32 + 1,
            revision: 1,
            read_only: request.read_only,
        };
        guard.push(c.clone());
        Ok(c)
    }

    fn delete(&self, kind: ContainerKind, id: &str, _revision: u64) -> Result<()> {
        let mut guard = self.buckets.lock().unwrap();
        let before = guard.len();
        guard.retain(|c| !(c.kind == kind && (c.id == id || c.name == id)));
        if guard.len() == before {
            return Err(Error::NotFound);
        }
        Ok(())
    }

    fn enter(&self, _dataset: DatasetId) -> Result<Box<dyn Send + Sync>> {
        Ok(Box::new(()))
    }
}

struct MockAgent {
    rpc_addr: String,
    node_state: Mutex<NodeState>,
    gc_runs: AtomicU64,
}

impl MockAgent {
    fn new(rpc_addr: String) -> Self {
        Self {
            rpc_addr,
            node_state: Mutex::new(NodeState::Active),
            gc_runs: AtomicU64::new(0),
        }
    }
}

impl AgentAdmin for MockAgent {
    fn status(&self) -> Result<AgentStatus> {
        Ok(self.telemetry()?.status)
    }

    fn telemetry(&self) -> Result<AgentTelemetry> {
        let state = *self.node_state.lock().unwrap();
        let gc_runs = self.gc_runs.load(Ordering::Relaxed);
        Ok(AgentTelemetry {
            status: AgentStatus {
                replica_id: ReplicaId([1; 16]),
                pool_id: "01".repeat(16),
                node_id: "agent-mock-1".into(),
                rack: "rack-a".into(),
                node_state: state,
                role: ReplicaRole::Standalone,
                group_id: None,
                last_term: AuthorityTerm(1),
                last_order: 10,
                committed_order: 10,
                applied_order: 10,
                generation: 4,
                uptime_secs: 42,
                version: "0.1.0".into(),
                disk: DiskGcStats {
                    capacity_bytes: 64 << 20,
                    committed_bytes: 8 << 20,
                    reusable_bytes: 2 << 20,
                    unallocated_bytes: 56 << 20,
                    append_only: false,
                    oldest_pinned_snapshot_age_secs: 3,
                    pending_free_segments: 1,
                    gc_runs_total: gc_runs,
                    gc_reclaimed_bytes_total: gc_runs * (4 << 20),
                    gc_adaptive_threshold_percent: 50,
                },
                memory: ElasticMemoryStats {
                    budget_bytes: 32 << 20,
                    used_bytes: 4 << 20,
                    peak_bytes: 8 << 20,
                    cache_bytes: 2 << 20,
                    rss_bytes: Some(16 << 20),
                    s3_fifo_small_entries: 4,
                    s3_fifo_main_entries: 16,
                    s3_fifo_ghost_entries: 2,
                    s3_fifo_hits_total: 95,
                    s3_fifo_misses_total: 5,
                    s3_fifo_promotions_total: 3,
                    elastic_reclaims_total: 1,
                    elastic_reclaimed_bytes_total: 1 << 20,
                    memory_denials_total: 0,
                },
                replication: None,
                activity: StoreActivity::default(),
                rpc_addr: self.rpc_addr.clone(),
                metrics_addr: None,
                in_flight_maintenance: Vec::new(),
            },
            io: IoTelemetryCounters::default(),
            devices: vec![DeviceTelemetry {
                id: 0,
                uuid: "ab".repeat(16),
                path: Some("/var/lib/gamja/pool.img".into()),
                error: None,
                kind: "image".into(),
                state: "ready".into(),
                capacity_bytes: 64 << 20,
                observed_capacity_bytes: 64 << 20,
                committed_bytes: 8 << 20,
                pending_bytes: 0,
                logical_sector_bytes: 4096,
                physical_sector_bytes: 4096,
            }],
        })
    }

    fn replication_status(&self) -> Result<Option<ReplicationStatus>> {
        Ok(None)
    }

    fn trigger_online_gc(&self, request: OnlineGcRequest) -> Result<OnlineGcReport> {
        request.validate()?;
        let runs = self.gc_runs.fetch_add(1, Ordering::Relaxed) + 1;
        Ok(OnlineGcReport {
            ran: !request.dry_run,
            generation: 4 + runs,
            free_segments: 1,
            retained_segments: 0,
            reclaimed_bytes: 4 << 20,
            detail: "mock online GC completed".into(),
        })
    }

    fn trigger_reconcile(&self) -> Result<ReconcileReport> {
        Ok(ReconcileReport::default())
    }

    fn set_node_state(&self, request: NodeStateRequest) -> Result<NodeState> {
        request.validate()?;
        *self.node_state.lock().unwrap() = request.state;
        Ok(request.state)
    }

    fn planned_step_down(&self, _: StepDownRequest) -> Result<StepDownReply> {
        Err(Error::InvalidArgument("not replicated"))
    }

    fn promote_term(&self, _: PromoteTermRequest) -> Result<PromoteTermReply> {
        Err(Error::InvalidArgument("not replicated"))
    }

    fn seal_segment(&self, _: SealSegmentRequest) -> Result<SealSegmentReport> {
        Ok(SealSegmentReport::default())
    }

    fn analyze_capacity(&self) -> Result<CapacityAnalysisDto> {
        Ok(CapacityAnalysisDto {
            generation: 4,
            allocated_extent_bytes: 8 << 20,
            ..Default::default()
        })
    }

    fn device_op(&self, _: DeviceOpRequest) -> Result<DeviceOpOutcome> {
        Ok(DeviceOpOutcome {
            detail: "ok".into(),
            analysis: None,
            submitted: false,
        })
    }
}

fn http_get_raw(addr: SocketAddr, path: &str) -> Result<(u16, String)> {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2))?;
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes())?;
    let mut raw = String::new();
    stream.read_to_string(&mut raw)?;
    let status = raw
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    let body = raw
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_owned())
        .unwrap_or_default();
    Ok((status, body))
}

#[tokio::test]
async fn stateless_console_serves_cluster_ui_remote_storage_and_4layer_guarded_admin_ops()
-> Result<()> {
    let dir = tempfile::tempdir()?;
    let objects = Arc::new(MemObjects::default());
    let identity_state = Arc::new(MemState::default());
    let web_state = Arc::new(MemState::default());
    let catalog = Arc::new(MemCatalog::default());
    let agent = Arc::new(MockAgent::new("127.0.0.1:7000".into()));

    let mut srv_cfg = ServerConfig::loopback(0, AGENT_TOKEN);
    srv_cfg.allow_console_admin = true;
    let services = MultiplexServices::default()
        .with_objects(
            ObjectServices::scoped()
                .with_scope("user", objects.clone())
                .with_scope(
                    "tenant:web-multipart-parts",
                    Arc::new(MemObjects::default()),
                ),
        )
        .with_state(
            StateServices::new()
                .with_namespace("identity", identity_state)
                .with_namespace("web-multipart", web_state),
        )
        .with_catalog(CatalogServices::new(catalog))
        .with_agent_admin(agent.clone());
    let rpc_server = start_multiplex(srv_cfg, services)?;
    let rpc_addr = rpc_server.address();

    let reserve = std::net::TcpListener::bind("127.0.0.1:0")?;
    let bind = reserve.local_addr()?;
    drop(reserve);
    let origin = format!("http://{bind}");

    let cfg = ConsoleConfig {
        bind,
        metrics_bind: Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        public_origin: origin.clone(),
        allow_insecure_loopback: true,
        upload_work_directory: dir.path().join("uploads"),
        interval_seconds: 1,
        allow_direct_admin: true,
        auth: AuthSettings {
            bootstrap_admin_password: Some("console-test-admin-password-123".into()),
            ..Default::default()
        },
        bootstrap: Some(BootstrapSettings {
            controller_seeds: Vec::new(),
            join_token: None,
            pki_dir: None,
            node_id: Some("console-1".into()),
            agent_addr: Some(rpc_addr.to_string()),
            tls_dir: None,
            agent_token: Some(AGENT_TOKEN.into()),
            agent_token_file: None,
        }),
        ..Default::default()
    };

    let node = ConsoleNode::start(cfg).await?;
    let metrics_addr = node.metrics_addr().expect("metrics listener");
    assert_eq!(http_get_raw(metrics_addr, "/livez")?.0, 200);
    assert_eq!(http_get_raw(metrics_addr, "/readyz")?.0, 200);

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // Cluster JS view asset is embedded and served cleanly.
    let cluster_js = client
        .get(format!("{origin}/console/assets/app/views/cluster.mjs"))
        .send()
        .await
        .unwrap();
    assert_eq!(cluster_js.status(), 200);

    // Layer 1: unauthenticated access to cluster snapshot & admin ops fails closed (401).
    assert_eq!(
        client
            .get(format!("{origin}/console/api/cluster/snapshot"))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );

    // Authenticate local admin.
    let login = client
        .post(format!("{origin}/auth/local/login"))
        .header("Origin", &origin)
        .json(&serde_json::json!({
            "username": "admin",
            "password": "console-test-admin-password-123"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(login.status(), 200);
    let cookie = login.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let session: serde_json::Value = login.json().await.unwrap();
    let csrf = session["csrf_token"].as_str().unwrap().to_owned();

    // Snapshot & Cluster Snapshot both succeed with live remote agent telemetry.
    let snap: serde_json::Value = client
        .get(format!("{origin}/console/api/snapshot"))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(snap["source"], "agent");
    assert_eq!(snap["devices"].as_array().unwrap().len(), 1);

    let cluster_snap: serde_json::Value = client
        .get(format!("{origin}/console/api/cluster/snapshot"))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(cluster_snap["mode"], "direct");
    assert_eq!(cluster_snap["agents"][0]["node_id"], "agent-mock-1");

    // Layer 2: missing Origin or bad X-CSRF-Token fails closed (401).
    let gc_op = serde_json::json!({
        "action": "gc_trigger",
        "target_node_id": "agent-mock-1",
        "mark_timeout_ms": 5000,
        "dry_run": false
    });
    assert_eq!(
        client
            .post(format!("{origin}/console/api/admin/ops/preview"))
            .header("Cookie", &cookie)
            .header("X-CSRF-Token", &csrf)
            .json(&serde_json::json!({ "op": gc_op }))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    assert_eq!(
        client
            .post(format!("{origin}/console/api/admin/ops/preview"))
            .header("Origin", &origin)
            .header("Cookie", &cookie)
            .header("X-CSRF-Token", "wrong-csrf")
            .json(&serde_json::json!({ "op": gc_op }))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );

    // Layer 3 Step 1: Preview returns HMAC confirmation token (60s TTL) + impact summary.
    let preview: serde_json::Value = client
        .post(format!("{origin}/console/api/admin/ops/preview"))
        .header("Origin", &origin)
        .header("Cookie", &cookie)
        .header("X-CSRF-Token", &csrf)
        .json(&serde_json::json!({ "op": gc_op }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(preview["action"], "gc_trigger");
    assert_eq!(preview["expected_confirmation"], "agent-mock-1");
    assert_eq!(preview["ttl_seconds"], 60);
    let token = preview["confirmation_token"].as_str().unwrap().to_owned();

    // Layer 3 negative checks: wrong target (400) and forged token (401) rejected!
    assert_eq!(
        client
            .post(format!("{origin}/console/api/admin/ops"))
            .header("Origin", &origin)
            .header("Cookie", &cookie)
            .header("X-CSRF-Token", &csrf)
            .json(&serde_json::json!({
                "op": gc_op,
                "confirmation_token": token,
                "confirm_target": "wrong-node"
            }))
            .send()
            .await
            .unwrap()
            .status(),
        400
    );
    assert_eq!(
        client
            .post(format!("{origin}/console/api/admin/ops"))
            .header("Origin", &origin)
            .header("Cookie", &cookie)
            .header("X-CSRF-Token", &csrf)
            .json(&serde_json::json!({
                "op": gc_op,
                "confirmation_token": "v1.9999999999.bad.sig",
                "confirm_target": "agent-mock-1"
            }))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );

    // Layer 3+4 execute: succeeds, runs real AgentAdmin::trigger_online_gc, appends BLAKE3 audit!
    let exec_resp = client
        .post(format!("{origin}/console/api/admin/ops"))
        .header("Origin", &origin)
        .header("Cookie", &cookie)
        .header("X-CSRF-Token", &csrf)
        .json(&serde_json::json!({
            "op": gc_op,
            "confirmation_token": token,
            "confirm_target": "agent-mock-1"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(exec_resp.status(), 200);
    let exec_json: serde_json::Value = exec_resp.json().await.unwrap();
    assert_eq!(exec_json["ok"], true);
    assert_eq!(exec_json["audit_seq"], 1);
    assert_eq!(agent.gc_runs.load(Ordering::Relaxed), 1);

    // Verify immutable BLAKE3 hash-chained audit log endpoint.
    let audit: AuditListReply = client
        .get(format!(
            "{origin}/console/api/admin/audit?after_seq=0&limit=32"
        ))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(audit.head_seq, 1);
    assert_eq!(audit.entries.len(), 1);
    assert_eq!(audit.entries[0].action, "gc_trigger");
    verify_audit_chain(&audit.entries, Some([0; 32]))?;

    // Remote S3 bucket catalog lists buckets via :7000 CatalogClient.
    let catalog_json: serde_json::Value = client
        .get(format!("{origin}/console/api/user/catalog"))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(catalog_json["buckets"], serde_json::json!(["photos"]));

    node.shutdown().await?;
    rpc_server.shutdown()?;
    Ok(())
}

struct MockPhase6Agent {
    rpc_addr: String,
    node_state: Mutex<NodeState>,
    reconcile_calls: AtomicU64,
    step_down_calls: AtomicU64,
    promote_calls: AtomicU64,
}

impl MockPhase6Agent {
    fn new(rpc_addr: String) -> Self {
        Self {
            rpc_addr,
            node_state: Mutex::new(NodeState::Active),
            reconcile_calls: AtomicU64::new(0),
            step_down_calls: AtomicU64::new(0),
            promote_calls: AtomicU64::new(0),
        }
    }
}

impl AgentAdmin for MockPhase6Agent {
    fn status(&self) -> Result<AgentStatus> {
        Ok(self.telemetry()?.status)
    }

    fn telemetry(&self) -> Result<AgentTelemetry> {
        let state = *self.node_state.lock().unwrap();
        let group = ReplicaGroupId([0x44; 16]);
        let repl = ReplicationStatus {
            group,
            replica: ReplicaId([0x01; 16]),
            role: ReplicaRole::Primary,
            term: AuthorityTerm(4),
            committed_order: 120,
            applied_order: 118,
            fenced: false,
            peers: vec![
                PeerStatus {
                    replica: ReplicaId([0x02; 16]),
                    node: "agent-phase6-2".into(),
                    reachable: false,
                    durable_order: 110,
                },
                PeerStatus {
                    replica: ReplicaId([0x03; 16]),
                    node: "agent-phase6-3".into(),
                    reachable: false,
                    durable_order: 115,
                },
            ],
            local_shards: 6,
            local_shard_bytes: 2 << 20,
            stripe_manifests: 3,
            last_reconcile: Some(ReconcileReport {
                stripes_scanned: 3,
                stripes_healthy: 2,
                stripes_degraded: 1,
                stripes_unrecoverable: 0,
                stripes_repaired: 0,
                brake_triggered: Some(BrakeReason::ClusterUnhealthyRatioExceeded {
                    unhealthy_nodes: 2,
                    total_nodes: 3,
                    limit_bps: 3334,
                }),
                ..Default::default()
            }),
            auto_seal: AutoSealStats {
                sealed_segments_total: 5,
                sealed_bytes_total: 160 << 20,
                skipped_insufficient_domains_total: 1,
                errors_total: 0,
                last_seal_unix_ms: 1_700_000_500_000,
            },
            orphan_gc: OrphanShardGcStats {
                pending_deletes: 2,
                deleted_remote_shards_total: 4,
                deleted_local_orphans_total: 1,
                reclaimed_shard_bytes_total: 8 << 20,
                reverse_scrub_runs_total: 3,
            },
        };
        Ok(AgentTelemetry {
            status: AgentStatus {
                replica_id: ReplicaId([0x01; 16]),
                pool_id: "44".repeat(16),
                node_id: "agent-phase6-1".into(),
                rack: "rack-a".into(),
                node_state: state,
                role: ReplicaRole::Primary,
                group_id: Some(group),
                last_term: AuthorityTerm(4),
                last_order: 120,
                committed_order: 120,
                applied_order: 118,
                generation: 9,
                uptime_secs: 300,
                version: "0.1.0".into(),
                disk: DiskGcStats {
                    capacity_bytes: 100 << 20,
                    committed_bytes: 88 << 20,
                    reusable_bytes: 20 << 20,
                    unallocated_bytes: 12 << 20,
                    append_only: false,
                    oldest_pinned_snapshot_age_secs: 2_000,
                    pending_free_segments: 4,
                    gc_runs_total: 7,
                    gc_reclaimed_bytes_total: 32 << 20,
                    gc_adaptive_threshold_percent: 85,
                },
                memory: ElasticMemoryStats::default(),
                replication: Some(repl),
                activity: StoreActivity::default(),
                rpc_addr: self.rpc_addr.clone(),
                metrics_addr: None,
                in_flight_maintenance: Vec::new(),
            },
            io: IoTelemetryCounters::default(),
            devices: Vec::new(),
        })
    }

    fn replication_status(&self) -> Result<Option<ReplicationStatus>> {
        Ok(self.telemetry()?.status.replication)
    }

    fn trigger_online_gc(&self, _: OnlineGcRequest) -> Result<OnlineGcReport> {
        Ok(OnlineGcReport::default())
    }

    fn trigger_reconcile(&self) -> Result<ReconcileReport> {
        self.reconcile_calls.fetch_add(1, Ordering::Relaxed);
        Ok(ReconcileReport {
            stripes_scanned: 3,
            stripes_healthy: 3,
            ..Default::default()
        })
    }

    fn set_node_state(&self, request: NodeStateRequest) -> Result<NodeState> {
        request.validate()?;
        *self.node_state.lock().unwrap() = request.state;
        Ok(request.state)
    }

    fn planned_step_down(&self, request: StepDownRequest) -> Result<StepDownReply> {
        self.step_down_calls.fetch_add(1, Ordering::Relaxed);
        Ok(StepDownReply {
            fenced_term: request.expected_term,
            final_order: 120,
        })
    }

    fn promote_term(&self, request: PromoteTermRequest) -> Result<PromoteTermReply> {
        self.promote_calls.fetch_add(1, Ordering::Relaxed);
        Ok(PromoteTermReply {
            term: request.new_term,
            leader: ReplicaId([0x01; 16]),
            durable_order: request.min_required_order,
        })
    }

    fn seal_segment(&self, _: SealSegmentRequest) -> Result<SealSegmentReport> {
        Ok(SealSegmentReport::default())
    }

    fn analyze_capacity(&self) -> Result<CapacityAnalysisDto> {
        Ok(CapacityAnalysisDto::default())
    }

    fn device_op(&self, _: DeviceOpRequest) -> Result<DeviceOpOutcome> {
        Ok(DeviceOpOutcome {
            detail: "ok".into(),
            analysis: None,
            submitted: false,
        })
    }
}

#[tokio::test]
async fn stateless_console_exposes_phase6_gc_ec_quorum_telemetry_and_guarded_ops() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let agent = Arc::new(MockPhase6Agent::new("127.0.0.1:7000".into()));
    let mut srv_cfg = ServerConfig::loopback(0, AGENT_TOKEN);
    srv_cfg.allow_console_admin = true;
    let services = MultiplexServices::default()
        .with_objects(ObjectServices::scoped().with_scope("user", Arc::new(MemObjects::default())))
        .with_state(
            StateServices::new()
                .with_namespace("identity", Arc::new(MemState::default()))
                .with_namespace("web-multipart", Arc::new(MemState::default())),
        )
        .with_catalog(CatalogServices::new(Arc::new(MemCatalog::default())))
        .with_agent_admin(agent.clone());
    let rpc_server = start_multiplex(srv_cfg, services)?;
    let rpc_addr = rpc_server.address();

    let reserve = std::net::TcpListener::bind("127.0.0.1:0")?;
    let bind = reserve.local_addr()?;
    drop(reserve);
    let origin = format!("http://{bind}");

    let cfg = ConsoleConfig {
        bind,
        metrics_bind: None,
        public_origin: origin.clone(),
        allow_insecure_loopback: true,
        upload_work_directory: dir.path().join("uploads"),
        interval_seconds: 1,
        allow_direct_admin: true,
        auth: AuthSettings {
            bootstrap_admin_password: Some("console-phase6-password-123".into()),
            ..Default::default()
        },
        bootstrap: Some(BootstrapSettings {
            controller_seeds: Vec::new(),
            join_token: None,
            pki_dir: None,
            node_id: Some("console-phase6".into()),
            agent_addr: Some(rpc_addr.to_string()),
            tls_dir: None,
            agent_token: Some(AGENT_TOKEN.into()),
            agent_token_file: None,
        }),
        ..Default::default()
    };
    let node = ConsoleNode::start(cfg).await?;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    let login = client
        .post(format!("{origin}/auth/local/login"))
        .header("Origin", &origin)
        .json(&serde_json::json!({
            "username": "admin",
            "password": "console-phase6-password-123"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(login.status(), 200);
    let cookie = login.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let session: serde_json::Value = login.json().await.unwrap();
    let csrf = session["csrf_token"].as_str().unwrap().to_owned();

    // Overview snapshot surfaces Snapshot Pin TTL exceeded alert notice.
    let overview: serde_json::Value = client
        .get(format!("{origin}/console/api/snapshot"))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        overview["notices"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n["title"] == "Snapshot pin TTL exceeded"),
        "missing Snapshot pin TTL exceeded notice: {:?}",
        overview["notices"]
    );

    // Cluster snapshot surfaces Online GC, Tier 2 Auto-Seal/Orphan GC/Brakes, & Tier 1 Sub-Quorum!
    let cluster: serde_json::Value = client
        .get(format!("{origin}/console/api/cluster/snapshot"))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let a = &cluster["agents"][0];
    assert_eq!(a["disk"]["gc_adaptive_threshold_percent"], 85);
    assert_eq!(a["disk"]["oldest_pinned_snapshot_age_secs"], 2000);
    assert_eq!(a["disk"]["pending_free_segments"], 4);
    assert_eq!(a["snapshot_pin_ttl_secs"], 1800);
    assert_eq!(a["replication"]["auto_seal"]["sealed_segments_total"], 5);
    assert_eq!(a["replication"]["orphan_gc"]["pending_deletes"], 2);
    assert_eq!(
        a["replication"]["last_reconcile"]["brake_triggered"]["reason"],
        "cluster_unhealthy_ratio_exceeded"
    );
    assert_eq!(cluster["replica_groups"].as_array().unwrap().len(), 1);
    assert_eq!(cluster["replica_groups"][0]["term"], 4);
    assert_eq!(cluster["replica_groups"][0]["sub_quorum_fail_closed"], true);

    // Execute 2-step guarded ops: repl_reconcile, node_cordon, node_uncordon, repl_step_down, repl_promote.
    let group_hex = "44".repeat(16);
    for op in [
        serde_json::json!({ "action": "repl_reconcile", "target_node_id": "agent-phase6-1" }),
        serde_json::json!({ "action": "node_cordon", "target_node_id": "agent-phase6-1", "reason": "maint" }),
        serde_json::json!({ "action": "node_uncordon", "target_node_id": "agent-phase6-1", "reason": "done" }),
        serde_json::json!({ "action": "repl_step_down", "target_node_id": "agent-phase6-1", "group": group_hex, "expected_term": 4 }),
        serde_json::json!({ "action": "repl_promote", "target_node_id": "agent-phase6-1", "group": group_hex, "new_term": 5, "min_required_order": 120 }),
    ] {
        let preview: serde_json::Value = client
            .post(format!("{origin}/console/api/admin/ops/preview"))
            .header("Origin", &origin)
            .header("Cookie", &cookie)
            .header("X-CSRF-Token", &csrf)
            .json(&serde_json::json!({ "op": op }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let tok = preview["confirmation_token"].as_str().unwrap();
        let target = preview["expected_confirmation"].as_str().unwrap();
        let exec = client
            .post(format!("{origin}/console/api/admin/ops"))
            .header("Origin", &origin)
            .header("Cookie", &cookie)
            .header("X-CSRF-Token", &csrf)
            .json(&serde_json::json!({
                "op": op,
                "confirmation_token": tok,
                "confirm_target": target
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(exec.status(), 200, "guarded op failed: {op}");
    }
    assert_eq!(agent.reconcile_calls.load(Ordering::Relaxed), 1);
    assert_eq!(agent.step_down_calls.load(Ordering::Relaxed), 1);
    assert_eq!(agent.promote_calls.load(Ordering::Relaxed), 1);

    let audit: AuditListReply = client
        .get(format!(
            "{origin}/console/api/admin/audit?after_seq=0&limit=32"
        ))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(audit.entries.len(), 5);
    verify_audit_chain(&audit.entries, Some([0; 32]))?;

    node.shutdown().await?;
    rpc_server.shutdown()?;
    Ok(())
}

struct MockTableService {
    schema: TableSchema,
    directory: PartitionDirectorySnapshot,
    compactions: Mutex<Vec<CompactVectorsReq>>,
}

impl MockTableService {
    fn new() -> Arc<Self> {
        let tid = TableId(7);
        let schema = TableSchema {
            id: tid,
            name: "docs-vec".into(),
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
                vector_attr: "emb".into(),
                dimension: 128,
                metric: DistanceMetric::Cosine,
                quantization: QuantizationKind::Int8Scalar,
                nlist: 8,
            }],
            sparse_indexes: vec![SparseIndexSpec {
                name: "bm25_body".into(),
                attribute: "body".into(),
                metric: SparseMetric::Bm25 {
                    k1_millis: 1200,
                    b_millis: 750,
                },
                tokenizer: SparseTokenizerMode::UnicodeWordCjk2Gram,
            }],
            payload_indexes: vec![
                PayloadIndexSpec {
                    name: "pl_tenant".into(),
                    attribute: "tenant".into(),
                    field_type: PayloadFieldType::Keyword,
                },
                PayloadIndexSpec {
                    name: "pl_tags".into(),
                    attribute: "tags".into(),
                    field_type: PayloadFieldType::TagSet,
                },
            ],
            multi_vector_indexes: vec![MultiVectorIndexSpec {
                name: "mv_colbert".into(),
                attribute: "tok_embs".into(),
                dimensions: 128,
                metric: DistanceMetric::Dot,
                compression: QuantizationKind::RaBitQ4,
            }],
            ttl: Some(TtlSpec {
                attr_name: "ttl".into(),
                enabled: true,
            }),
            throughput: ProvisionedThroughput::default(),
            created_at_ms: 1_700_000_000_000,
        };
        let directory = PartitionDirectorySnapshot {
            table_id: tid,
            epoch: 1,
            partitions: vec![PartitionRange {
                id: PartitionId(101),
                table_id: tid,
                start_key: Vec::new(),
                end_key: None,
                group_id: ReplicaGroupId([0x44; 16]),
                epoch: 1,
            }],
        };
        Arc::new(Self {
            schema,
            directory,
            compactions: Mutex::new(Vec::new()),
        })
    }
}

impl TablePort for MockTableService {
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
            items: Vec::new(),
            last_evaluated_key: None,
            scanned_count: 0,
        })
    }
    fn scan(&self, _: &ScanReq) -> Result<ScanResp> {
        Ok(ScanResp {
            items: Vec::new(),
            last_evaluated_key: None,
            scanned_count: 0,
        })
    }
    fn batch_get(&self, _: &BatchGetReq) -> Result<BatchGetResp> {
        Ok(BatchGetResp { tables: Vec::new() })
    }
    fn batch_write(&self, _: &BatchWriteReq) -> Result<BatchWriteResp> {
        Ok(BatchWriteResp {
            unprocessed: Vec::new(),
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
        if table_id != self.schema.id {
            return Err(Error::NotFound);
        }
        Ok(TableMetricsSnapshot {
            table_id,
            item_count: 250,
            total_bytes: 65_536,
            read_ops_total: 40,
            write_ops_total: 12,
            vector_queries_total: 18,
            cdc_events_pending: 3,
            captured_at_ms: 1_700_000_123_000,
        })
    }
}

impl VectorSearchPort for MockTableService {
    fn vector_query(&self, _: &VectorQueryReq) -> Result<VectorQueryResp> {
        Ok(VectorQueryResp {
            hits: Vec::new(),
            probed_lists: 0,
        })
    }
    fn compact_vectors(&self, req: &CompactVectorsReq) -> Result<CompactVectorsResp> {
        self.compactions.lock().unwrap().push(req.clone());
        Ok(CompactVectorsResp {
            compacted_vectors: 42,
            segment_bytes: 8192,
        })
    }
    fn hybrid_query(&self, req: &HybridQueryReq) -> Result<HybridQueryResp> {
        let mut item = BTreeMap::new();
        item.insert("pk".into(), AttributeValue::S("doc-1".into()));
        item.insert("tenant".into(), AttributeValue::S("acme".into()));
        Ok(HybridQueryResp {
            items: vec![HybridScoredItem {
                key: TableKey {
                    pk: KeyScalar::String("doc-1".into()),
                    sk: Some(KeyScalar::Number("1".into())),
                },
                item: req.include_item.then_some(item),
                score: 0.0328,
                dense_rank: Some(1),
                sparse_rank: Some(2),
            }],
            plan: req.explain.then_some(QueryPlanInfo {
                execution_path: if req.payload_filter.is_some() {
                    ExecutionPath::PayloadPreFilterExact
                } else {
                    ExecutionPath::HybridRrf
                },
                estimated_candidates: 24,
                selectivity_bps: 75,
            }),
        })
    }
    fn multi_vector_query(&self, req: &MultiVectorQueryReq) -> Result<MultiVectorQueryResp> {
        let mut item = BTreeMap::new();
        item.insert("pk".into(), AttributeValue::S("doc-mv".into()));
        Ok(MultiVectorQueryResp {
            items: vec![ScoredTableItem {
                key: TableKey {
                    pk: KeyScalar::String("doc-mv".into()),
                    sk: Some(KeyScalar::Number("2".into())),
                },
                item: req.include_item.then_some(item),
                score: 0.914,
            }],
            plan: req.explain.then_some(QueryPlanInfo {
                execution_path: ExecutionPath::MultiVectorMaxSim,
                estimated_candidates: 16,
                selectivity_bps: 1000,
            }),
        })
    }
}

impl PartitionDirectoryPort for MockTableService {
    fn get_table_schema(&self, table_id: TableId) -> Result<TableSchema> {
        if table_id == self.schema.id {
            Ok(self.schema.clone())
        } else {
            Err(Error::NotFound)
        }
    }
    fn get_table_schema_by_name(&self, name: &TableName) -> Result<TableSchema> {
        if name.as_str() == self.schema.name {
            Ok(self.schema.clone())
        } else {
            Err(Error::NotFound)
        }
    }
    fn get_directory(&self, table_id: TableId) -> Result<PartitionDirectorySnapshot> {
        if table_id == self.schema.id {
            Ok(self.directory.clone())
        } else {
            Err(Error::NotFound)
        }
    }
    fn route_key(&self, table_id: TableId, _pk_bytes: &[u8]) -> Result<PartitionRange> {
        if table_id == self.schema.id {
            Ok(self.directory.partitions[0].clone())
        } else {
            Err(Error::NotFound)
        }
    }
}

impl StreamConsumerPort for MockTableService {
    fn poll_cdc(&self, _: &PollCdcReq) -> Result<PollCdcResp> {
        Ok(PollCdcResp {
            records: Vec::new(),
            high_watermark: 0,
        })
    }
    fn ack_cdc(&self, _: &AckCdcReq) -> Result<()> {
        Ok(())
    }
}

struct MockTableMetricsSource {
    metrics: TableTelemetryMetrics,
}

impl MetricsSource for MockTableMetricsSource {
    fn snapshot(&self) -> MetricsSnapshot {
        MetricsSnapshot {
            ready: true,
            fenced: false,
            node_state: NodeState::Active,
            telemetry: None,
            rpc: None,
            table: Some(self.metrics.clone()),
        }
    }
}

struct MockTableAgent {
    inner: Arc<MockPhase6Agent>,
    metrics_addr: String,
}

impl AgentAdmin for MockTableAgent {
    fn status(&self) -> Result<AgentStatus> {
        let mut st = self.inner.status()?;
        st.metrics_addr = Some(self.metrics_addr.clone());
        Ok(st)
    }
    fn telemetry(&self) -> Result<AgentTelemetry> {
        let mut tel = self.inner.telemetry()?;
        tel.status.metrics_addr = Some(self.metrics_addr.clone());
        Ok(tel)
    }
    fn replication_status(&self) -> Result<Option<ReplicationStatus>> {
        self.inner.replication_status()
    }
    fn trigger_online_gc(&self, req: OnlineGcRequest) -> Result<OnlineGcReport> {
        self.inner.trigger_online_gc(req)
    }
    fn trigger_reconcile(&self) -> Result<ReconcileReport> {
        self.inner.trigger_reconcile()
    }
    fn set_node_state(&self, req: NodeStateRequest) -> Result<NodeState> {
        self.inner.set_node_state(req)
    }
    fn planned_step_down(&self, req: StepDownRequest) -> Result<StepDownReply> {
        self.inner.planned_step_down(req)
    }
    fn promote_term(&self, req: PromoteTermRequest) -> Result<PromoteTermReply> {
        self.inner.promote_term(req)
    }
    fn seal_segment(&self, req: SealSegmentRequest) -> Result<SealSegmentReport> {
        self.inner.seal_segment(req)
    }
    fn analyze_capacity(&self) -> Result<CapacityAnalysisDto> {
        self.inner.analyze_capacity()
    }
    fn device_op(&self, req: DeviceOpRequest) -> Result<DeviceOpOutcome> {
        self.inner.device_op(req)
    }
}

#[tokio::test]
async fn console_exposes_table_vector_observability_and_guarded_compaction() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let table_metrics = TableTelemetryMetrics {
        items_total: 250,
        total_bytes: 65_536,
        cdc_events_pending: 3,
        vector_queries_total: 18,
        vector_recall_ratio: 0.96,
        vector_nprobe: 8,
        vector_oversample: 4,
        vector_segments: 2,
        vector_segment_bytes: 16_384,
        vector_compacted_delta_total: 90,
        vector_hot_extent_bytes: 24_576,
        vector_cold_lrc_range_bytes_total: 4_096,
        vector_cold_lrc_segment_bytes: 131_072,
        vector_cold_cache_hits_total: 14,
        vector_cold_cache_misses_total: 3,
        vector_spfresh_splits_total: 6,
        vector_spfresh_merges_total: 2,
        vector_rabitq4_fastscan_queries_total: 15,
        tables: vec![TableMetricsSnapshot {
            table_id: TableId(7),
            item_count: 250,
            total_bytes: 65_536,
            read_ops_total: 40,
            write_ops_total: 12,
            vector_queries_total: 18,
            cdc_events_pending: 3,
            captured_at_ms: 1_700_000_123_000,
        }],
        ..Default::default()
    };
    let metrics_srv = start_metrics_server(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        Arc::new(MockTableMetricsSource {
            metrics: table_metrics,
        }),
    )?;
    let metrics_addr = metrics_srv.address().to_string();

    let base_agent = Arc::new(MockPhase6Agent::new("127.0.0.1:7000".into()));
    let agent = Arc::new(MockTableAgent {
        inner: base_agent,
        metrics_addr,
    });
    let table_svc = MockTableService::new();

    let mut srv_cfg = ServerConfig::loopback(0, AGENT_TOKEN);
    srv_cfg.allow_console_admin = true;
    let services = MultiplexServices::default()
        .with_objects(ObjectServices::scoped().with_scope("user", Arc::new(MemObjects::default())))
        .with_state(
            StateServices::new()
                .with_namespace("identity", Arc::new(MemState::default()))
                .with_namespace("web-multipart", Arc::new(MemState::default())),
        )
        .with_catalog(CatalogServices::new(Arc::new(MemCatalog::default())))
        .with_agent_admin(agent)
        .with_table(
            TableServices::new(table_svc.clone())
                .with_vector(table_svc.clone())
                .with_directory(table_svc.clone())
                .with_stream(table_svc.clone()),
        );
    let rpc_server = start_multiplex(srv_cfg, services)?;
    let rpc_addr = rpc_server.address();

    let reserve = std::net::TcpListener::bind("127.0.0.1:0")?;
    let bind = reserve.local_addr()?;
    drop(reserve);
    let origin = format!("http://{bind}");

    let cfg = ConsoleConfig {
        bind,
        metrics_bind: None,
        public_origin: origin.clone(),
        allow_insecure_loopback: true,
        upload_work_directory: dir.path().join("uploads"),
        interval_seconds: 1,
        allow_direct_admin: true,
        auth: AuthSettings {
            bootstrap_admin_password: Some("console-table-password-123".into()),
            ..Default::default()
        },
        bootstrap: Some(BootstrapSettings {
            controller_seeds: Vec::new(),
            join_token: None,
            pki_dir: None,
            node_id: Some("console-table".into()),
            agent_addr: Some(rpc_addr.to_string()),
            tls_dir: None,
            agent_token: Some(AGENT_TOKEN.into()),
            agent_token_file: None,
        }),
        ..Default::default()
    };
    let node = ConsoleNode::start(cfg).await?;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    let login = client
        .post(format!("{origin}/auth/local/login"))
        .header("Origin", &origin)
        .json(&serde_json::json!({
            "username": "admin",
            "password": "console-table-password-123"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(login.status(), 200);
    let cookie = login.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let session: serde_json::Value = login.json().await.unwrap();
    let csrf = session["csrf_token"].as_str().unwrap().to_owned();

    let cluster: serde_json::Value = client
        .get(format!("{origin}/console/api/cluster/snapshot"))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(cluster["tables"].as_array().unwrap().len(), 1);
    assert_eq!(cluster["tables"][0]["name"], "docs-vec");
    assert_eq!(
        cluster["tables"][0]["sparse_indexes"][0]["name"],
        "bm25_body"
    );
    assert_eq!(cluster["tables"][0]["sparse_indexes"][0]["metric"], "BM25");
    assert_eq!(
        cluster["tables"][0]["payload_indexes"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        cluster["tables"][0]["payload_indexes"][0]["field_type"],
        "Keyword"
    );
    assert_eq!(
        cluster["tables"][0]["multi_vector_indexes"][0]["name"],
        "mv_colbert"
    );
    assert_eq!(
        cluster["tables"][0]["multi_vector_indexes"][0]["compression"],
        "RaBitQ4"
    );
    assert_eq!(cluster["tables"][0]["metrics"]["item_count"], 250);
    assert_eq!(cluster["tables"][0]["metrics"]["cdc_events_pending"], 3);
    assert_eq!(cluster["table_telemetry"]["vector_segments"], 2);
    assert_eq!(cluster["table_telemetry"]["vector_segment_bytes"], 16_384);
    assert_eq!(
        cluster["table_telemetry"]["vector_compacted_delta_total"],
        90
    );
    assert_eq!(
        cluster["table_telemetry"]["vector_hot_extent_bytes"],
        24_576
    );
    assert_eq!(
        cluster["table_telemetry"]["vector_cold_lrc_range_bytes_total"],
        4_096
    );
    assert_eq!(
        cluster["table_telemetry"]["vector_cold_lrc_segment_bytes"],
        131_072
    );
    assert_eq!(
        cluster["table_telemetry"]["vector_cold_cache_hits_total"],
        14
    );
    assert_eq!(
        cluster["table_telemetry"]["vector_cold_cache_misses_total"],
        3
    );
    assert_eq!(cluster["table_telemetry"]["vector_spfresh_splits_total"], 6);
    assert_eq!(cluster["table_telemetry"]["vector_spfresh_merges_total"], 2);
    assert_eq!(
        cluster["table_telemetry"]["vector_rabitq4_fastscan_queries_total"],
        15
    );
    assert!(
        (cluster["table_telemetry"]["vector_recall_ratio"]
            .as_f64()
            .unwrap()
            - 0.96)
            .abs()
            < 1e-6
    );

    let op = serde_json::json!({
        "action": "table_compact_vectors",
        "table": "docs-vec",
        "index_name": "emb_idx"
    });
    let preview: serde_json::Value = client
        .post(format!("{origin}/console/api/admin/ops/preview"))
        .header("Origin", &origin)
        .header("Cookie", &cookie)
        .header("X-CSRF-Token", &csrf)
        .json(&serde_json::json!({ "op": op }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(preview["expected_confirmation"], "docs-vec:emb_idx");
    let exec = client
        .post(format!("{origin}/console/api/admin/ops"))
        .header("Origin", &origin)
        .header("Cookie", &cookie)
        .header("X-CSRF-Token", &csrf)
        .json(&serde_json::json!({
            "op": op,
            "confirmation_token": preview["confirmation_token"],
            "confirm_target": "docs-vec:emb_idx"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(exec.status(), 200);
    let exec_json: serde_json::Value = exec.json().await.unwrap();
    assert_eq!(exec_json["ok"], true);
    assert_eq!(table_svc.compactions.lock().unwrap().len(), 1);

    // Hybrid + Multi-Vector Console API routes enforce CSRF/session and return QueryPlanInfo + ranks.
    let no_csrf_hybrid = client
        .post(format!(
            "{origin}/console/api/tables/docs-vec/hybrid-search"
        ))
        .header("Origin", &origin)
        .header("Cookie", &cookie)
        .json(&serde_json::json!({
            "sparse_index": "bm25_body",
            "text_query": "nvme latency"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(no_csrf_hybrid.status(), 401);

    let hybrid_resp: serde_json::Value = client
        .post(format!(
            "{origin}/console/api/tables/docs-vec/hybrid-search"
        ))
        .header("Origin", &origin)
        .header("Cookie", &cookie)
        .header("X-CSRF-Token", &csrf)
        .json(&serde_json::json!({
            "dense_index": "emb_idx",
            "dense_vector": [0.1, 0.2, 0.3],
            "sparse_index": "bm25_body",
            "text_query": "nvme latency",
            "payload_filter": { "Eq": { "attribute": "tenant", "value": "acme" } },
            "top_k": 5,
            "explain": true
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(hybrid_resp["table"], "docs-vec");
    assert_eq!(hybrid_resp["items"][0]["dense_rank"], 1);
    assert_eq!(hybrid_resp["items"][0]["sparse_rank"], 2);
    assert_eq!(
        hybrid_resp["plan"]["execution_path"],
        "PayloadPreFilterExact"
    );
    assert_eq!(hybrid_resp["plan"]["selectivity_bps"], 75);

    let mv_resp: serde_json::Value = client
        .post(format!(
            "{origin}/console/api/tables/docs-vec/multivec-search"
        ))
        .header("Origin", &origin)
        .header("Cookie", &cookie)
        .header("X-CSRF-Token", &csrf)
        .json(&serde_json::json!({
            "index_name": "mv_colbert",
            "query_vectors": [[0.5, 0.5], [0.1, 0.9]],
            "top_k": 5,
            "explain": true
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(mv_resp["table"], "docs-vec");
    assert_eq!(mv_resp["plan"]["execution_path"], "MultiVectorMaxSim");
    assert_eq!(mv_resp["items"].as_array().unwrap().len(), 1);

    node.shutdown().await?;
    rpc_server.shutdown()?;
    metrics_srv.shutdown()?;
    Ok(())
}

type WebhookReceived = Arc<Mutex<Vec<(Option<String>, String)>>>;

async fn start_mock_webhook_server(
    received: WebhookReceived,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};
    use hyper::{Response, service::service_fn};
    use hyper_util::rt::TokioIo;
    use std::convert::Infallible;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let received = received.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                    let received = received.clone();
                    async move {
                        let sig = req
                            .headers()
                            .get("x-gamja-signature-256")
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_owned);
                        let body = req.into_body().collect().await.unwrap().to_bytes();
                        received
                            .lock()
                            .unwrap()
                            .push((sig, String::from_utf8_lossy(&body).to_string()));
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(200)
                                .body(Full::new(Bytes::from_static(b"ok")))
                                .unwrap(),
                        )
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .keep_alive(false)
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    (addr, handle)
}

type CapturedApRequests = Arc<Mutex<Vec<(String, String, Option<String>, String)>>>;

async fn start_mock_autopilot_server(
    expected_token: &'static str,
    captured: CapturedApRequests,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};
    use hyper::{Method, Response, service::service_fn};
    use hyper_util::rt::TokioIo;
    use std::convert::Infallible;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let captured = captured.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                    let captured = captured.clone();
                    async move {
                        let auth_ok = req
                            .headers()
                            .get(http::header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            == Some(&format!("Bearer {expected_token}"));
                        if !auth_ok {
                            return Ok::<_, Infallible>(
                                Response::builder()
                                    .status(401)
                                    .header("content-type", "text/plain; charset=utf-8")
                                    .body(Full::new(Bytes::from_static(b"unauthorized")))
                                    .unwrap(),
                            );
                        }
                        let method = req.method().clone();
                        let path = req.uri().path().to_owned();
                        let actor = req
                            .headers()
                            .get("x-gamja-actor")
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_owned);
                        let body_bytes = req.into_body().collect().await.unwrap().to_bytes();
                        let body_str = String::from_utf8_lossy(&body_bytes).to_string();
                        captured.lock().unwrap().push((
                            method.to_string(),
                            path.clone(),
                            actor.clone(),
                            body_str.clone(),
                        ));

                        let (status, payload) = match (method, path.as_str()) {
                            (Method::GET, "/v1/autopilot/status") => (
                                200,
                                serde_json::json!({
                                    "configured": true,
                                    "mode": "enabled",
                                    "provider": "openai_compat",
                                    "fast_model": "qwen2.5-7b",
                                    "deep_model": "qwen2.5-32b",
                                    "coalesce_window_secs": 60,
                                    "incidents": [{
                                        "incident_id": "inc-000001",
                                        "cluster": "prod-kr",
                                        "zone": "az-a",
                                        "subject": "node-01",
                                        "alert_count": 2,
                                        "suppressed_duplicates": 1,
                                        "max_severity": "critical",
                                        "latest_summary": "NVMe queue saturation"
                                    }],
                                    "cards": [],
                                    "pending_count": 0,
                                    "audit_entries": [],
                                    "audit_head_hash": "0123456789abcdef",
                                    "chain_valid": true
                                }),
                            ),
                            (Method::POST, "/v1/autopilot/tickets") => (
                                200,
                                serde_json::json!({
                                    "configured": true,
                                    "outcome": {
                                        "Completed": {
                                            "blocked_cards": [{ "card_id": "card-000001" }]
                                        }
                                    },
                                    "pending_count": 1,
                                    "chain_valid": true
                                }),
                            ),
                            (Method::POST, "/v1/autopilot/ask") => (
                                200,
                                serde_json::json!({
                                    "configured": true,
                                    "mode": "enabled",
                                    "model_used": "qwen2.5-7b",
                                    "escalated_to_deep": false,
                                    "steps_taken": 2,
                                    "step_cap_reached": false,
                                    "answer": "Standalone gamja-autopilot diagnosed NVMe queue depth.",
                                    "rejected_forbidden_tools": [],
                                    "blocked_cards": [],
                                    "scrub_report": { "total_redactions": 1 }
                                }),
                            ),
                            (Method::POST, "/v1/autopilot/approvals/card-000001/approve") => (
                                200,
                                serde_json::json!({
                                    "card": { "card_id": "card-000001", "status": "approved", "decided_by": actor },
                                    "execution_result": "approved",
                                    "chain_valid": true
                                }),
                            ),
                            (Method::POST, "/v1/autopilot/approvals/card-000002/reject") => (
                                200,
                                serde_json::json!({
                                    "card": { "card_id": "card-000002", "status": "rejected", "decided_by": actor },
                                    "chain_valid": true
                                }),
                            ),
                            _ => (404, serde_json::json!({ "error": "not_found" })),
                        };

                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(status)
                                .header("content-type", "application/json; charset=utf-8")
                                .body(Full::new(Bytes::from(payload.to_string())))
                                .unwrap(),
                        )
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .keep_alive(false)
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    (addr, handle)
}

#[tokio::test]
async fn console_autopilot_unconfigured_zero_overhead_and_proxies() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let agent = Arc::new(MockPhase6Agent::new("127.0.0.1:7000".into()));
    let mut srv_cfg = ServerConfig::loopback(0, AGENT_TOKEN);
    srv_cfg.allow_console_admin = true;
    let services = MultiplexServices::default()
        .with_objects(ObjectServices::scoped().with_scope("user", Arc::new(MemObjects::default())))
        .with_state(
            StateServices::new()
                .with_namespace("identity", Arc::new(MemState::default()))
                .with_namespace("web-multipart", Arc::new(MemState::default())),
        )
        .with_catalog(CatalogServices::new(Arc::new(MemCatalog::default())))
        .with_agent_admin(agent);
    let rpc_server = start_multiplex(srv_cfg, services)?;
    let rpc_addr = rpc_server.address();

    let reserve = std::net::TcpListener::bind("127.0.0.1:0")?;
    let bind = reserve.local_addr()?;
    drop(reserve);
    let origin = format!("http://{bind}");

    let cfg = ConsoleConfig {
        bind,
        metrics_bind: None,
        public_origin: origin.clone(),
        allow_insecure_loopback: true,
        upload_work_directory: dir.path().join("uploads"),
        interval_seconds: 1,
        allow_direct_admin: true,
        auth: AuthSettings {
            bootstrap_admin_password: Some("console-autopilot-pass-123".into()),
            ..Default::default()
        },
        bootstrap: Some(BootstrapSettings {
            controller_seeds: Vec::new(),
            join_token: None,
            pki_dir: None,
            node_id: Some("console-ap-0".into()),
            agent_addr: Some(rpc_addr.to_string()),
            tls_dir: None,
            agent_token: Some(AGENT_TOKEN.into()),
            agent_token_file: None,
        }),
        ..Default::default()
    };

    let node = ConsoleNode::start(cfg).await?;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // Unauthenticated requests fail closed (401).
    for path in [
        "/console/api/autopilot/status",
        "/console/api/hooks",
        "/console/api/ops/telemetry",
        "/console/api/ops/erasure",
    ] {
        assert_eq!(
            client
                .get(format!("{origin}{path}"))
                .send()
                .await
                .unwrap()
                .status(),
            401
        );
    }

    let login = client
        .post(format!("{origin}/auth/local/login"))
        .header("Origin", &origin)
        .json(&serde_json::json!({
            "username": "admin",
            "password": "console-autopilot-pass-123"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(login.status(), 200);
    let cookie = login.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let session: serde_json::Value = login.json().await.unwrap();
    let csrf = session["csrf_token"].as_str().unwrap().to_owned();

    // Missing Origin or bad CSRF fails closed (401).
    assert_eq!(
        client
            .post(format!("{origin}/console/api/autopilot/ask"))
            .header("Cookie", &cookie)
            .header("X-CSRF-Token", &csrf)
            .json(&serde_json::json!({ "question": "cluster health?" }))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    assert_eq!(
        client
            .post(format!("{origin}/console/api/autopilot/ask"))
            .header("Origin", &origin)
            .header("Cookie", &cookie)
            .header("X-CSRF-Token", "bad-csrf")
            .json(&serde_json::json!({ "question": "cluster health?" }))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );

    // Unconfigured mode (`autopilot_url = None`): 200 standalone-disabled on GET /status,
    // 503 Service Unavailable JSON on POST endpoints.
    let status_resp = client
        .get(format!("{origin}/console/api/autopilot/status"))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(status_resp.status(), 200);
    let status: serde_json::Value = status_resp.json().await.unwrap();
    assert_eq!(status["enabled"], false);
    assert_eq!(status["configured"], false);
    assert_eq!(status["standalone"], true);
    assert_eq!(status["mode"], "disabled");
    assert_eq!(status["chain_valid"], true);
    assert!(
        status["reason"]
            .as_str()
            .unwrap()
            .contains("GAMJA_AUTOPILOT_URL")
    );

    let ask_resp = client
        .post(format!("{origin}/console/api/autopilot/ask"))
        .header("Origin", &origin)
        .header("Cookie", &cookie)
        .header("X-CSRF-Token", &csrf)
        .json(&serde_json::json!({ "question": "why is disk slow?" }))
        .send()
        .await
        .unwrap();
    assert_eq!(ask_resp.status(), 503);
    let ask_disabled: serde_json::Value = ask_resp.json().await.unwrap();
    assert_eq!(ask_disabled["enabled"], false);
    assert_eq!(ask_disabled["standalone"], true);

    let ticket_resp = client
        .post(format!("{origin}/console/api/autopilot/tickets"))
        .header("Origin", &origin)
        .header("Cookie", &cookie)
        .header("X-CSRF-Token", &csrf)
        .json(&serde_json::json!({
            "cluster": "prod",
            "zone": "az-a",
            "subject": "agent-mock-1",
            "event_type": "io.gamja.disk.io_slow",
            "severity": "warning",
            "summary": "nvme0 p99 spike"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ticket_resp.status(), 503);
    let ticket_disabled: serde_json::Value = ticket_resp.json().await.unwrap();
    assert_eq!(ticket_disabled["enabled"], false);
    assert_eq!(ticket_disabled["standalone"], true);

    assert_eq!(
        client
            .post(format!(
                "{origin}/console/api/autopilot/approvals/card-1/approve"
            ))
            .header("Origin", &origin)
            .header("Cookie", &cookie)
            .header("X-CSRF-Token", &csrf)
            .json(&serde_json::json!({}))
            .send()
            .await
            .unwrap()
            .status(),
        503
    );
    assert_eq!(
        client
            .post(format!(
                "{origin}/console/api/autopilot/approvals/card-1/reject"
            ))
            .header("Origin", &origin)
            .header("Cookie", &cookie)
            .header("X-CSRF-Token", &csrf)
            .json(&serde_json::json!({ "reason": "nope" }))
            .send()
            .await
            .unwrap()
            .status(),
        503
    );

    // Ops proxies: Erasure, Telemetry, Doctor, Preflight, Hooks + signed test webhook, Events SSE.
    let erasure: serde_json::Value = client
        .get(format!("{origin}/console/api/ops/erasure"))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(erasure["policy"], "auto");
    assert!(erasure["resolution"]["next_upgrade_hint"].is_string());

    let tel: serde_json::Value = client
        .get(format!("{origin}/console/api/ops/telemetry?window=5m"))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(tel["window"], "five_min");
    assert_eq!(tel["total_nodes"], 1);

    let hook_received = Arc::new(Mutex::new(Vec::new()));
    let (hook_addr, hook_srv) = start_mock_webhook_server(hook_received.clone()).await;

    let upsert: serde_json::Value = client
        .post(format!("{origin}/console/api/hooks"))
        .header("Origin", &origin)
        .header("Cookie", &cookie)
        .header("X-CSRF-Token", &csrf)
        .json(&serde_json::json!({
            "id": "slack-test",
            "name": "Slack Ops",
            "preset": "slack",
            "url": format!("http://{hook_addr}/hook"),
            "secret": "whsec_super_secret_4321",
            "enabled": true,
            "dedup_window_secs": 0,
            "filter": { "event_types": [], "min_severity": "info", "subjects": [] }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(upsert["secret_masked"], "****4321");

    let test_res: serde_json::Value = client
        .post(format!("{origin}/console/api/hooks/test"))
        .header("Origin", &origin)
        .header("Cookie", &cookie)
        .header("X-CSRF-Token", &csrf)
        .json(&serde_json::json!({ "hook_id": "slack-test" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(test_res["ok"], true);
    {
        let deliveries = hook_received.lock().unwrap();
        assert_eq!(deliveries.len(), 1);
        assert!(
            deliveries[0]
                .0
                .as_deref()
                .is_some_and(|s| s.starts_with("sha256="))
        );
    }

    let sse = client
        .get(format!("{origin}/console/api/events/stream?once=1"))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(sse.status(), 200);
    let sse_text = sse.text().await.unwrap();
    assert!(sse_text.contains("cloudevent") || sse_text.contains(": connected"));

    let del: serde_json::Value = client
        .post(format!("{origin}/console/api/hooks/slack-test/delete"))
        .header("Origin", &origin)
        .header("Cookie", &cookie)
        .header("X-CSRF-Token", &csrf)
        .json(&serde_json::json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(del["deleted"], true);

    hook_srv.abort();
    node.shutdown().await?;
    rpc_server.shutdown()?;
    Ok(())
}

#[tokio::test]
async fn console_autopilot_proxy_forwards_to_standalone_service() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let agent = Arc::new(MockPhase6Agent::new("127.0.0.1:7000".into()));
    let mut srv_cfg = ServerConfig::loopback(0, AGENT_TOKEN);
    srv_cfg.allow_console_admin = true;
    let services = MultiplexServices::default()
        .with_objects(ObjectServices::scoped().with_scope("user", Arc::new(MemObjects::default())))
        .with_state(
            StateServices::new()
                .with_namespace("identity", Arc::new(MemState::default()))
                .with_namespace("web-multipart", Arc::new(MemState::default())),
        )
        .with_catalog(CatalogServices::new(Arc::new(MemCatalog::default())))
        .with_agent_admin(agent);
    let rpc_server = start_multiplex(srv_cfg, services)?;
    let rpc_addr = rpc_server.address();

    let captured_ap_reqs = Arc::new(Mutex::new(Vec::new()));
    let (ap_addr, ap_srv) =
        start_mock_autopilot_server("ap-proxy-secret-token", captured_ap_reqs.clone()).await;

    let reserve = std::net::TcpListener::bind("127.0.0.1:0")?;
    let bind = reserve.local_addr()?;
    drop(reserve);
    let origin = format!("http://{bind}");

    let cfg = ConsoleConfig {
        bind,
        metrics_bind: None,
        public_origin: origin.clone(),
        allow_insecure_loopback: true,
        upload_work_directory: dir.path().join("uploads"),
        interval_seconds: 1,
        allow_direct_admin: true,
        autopilot_url: Some(format!("http://{ap_addr}")),
        autopilot_api_token: Some("ap-proxy-secret-token".into()),
        auth: AuthSettings {
            bootstrap_admin_password: Some("console-ap-live-pass-123".into()),
            ..Default::default()
        },
        bootstrap: Some(BootstrapSettings {
            controller_seeds: Vec::new(),
            join_token: None,
            pki_dir: None,
            node_id: Some("console-ap-live".into()),
            agent_addr: Some(rpc_addr.to_string()),
            tls_dir: None,
            agent_token: Some(AGENT_TOKEN.into()),
            agent_token_file: None,
        }),
        ..Default::default()
    };

    let node = ConsoleNode::start(cfg).await?;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    let login = client
        .post(format!("{origin}/auth/local/login"))
        .header("Origin", &origin)
        .json(&serde_json::json!({
            "username": "admin",
            "password": "console-ap-live-pass-123"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(login.status(), 200);
    let cookie = login.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let session: serde_json::Value = login.json().await.unwrap();
    let csrf = session["csrf_token"].as_str().unwrap().to_owned();

    let status: serde_json::Value = client
        .get(format!("{origin}/console/api/autopilot/status"))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(status["configured"], true);
    assert_eq!(status["fast_model"], "qwen2.5-7b");
    assert_eq!(status["incidents"].as_array().unwrap().len(), 1);

    let ticket: serde_json::Value = client
        .post(format!("{origin}/console/api/autopilot/tickets"))
        .header("Origin", &origin)
        .header("Cookie", &cookie)
        .header("X-CSRF-Token", &csrf)
        .json(&serde_json::json!({
            "cluster": "prod-kr",
            "zone": "az-a",
            "subject": "node-01",
            "event_type": "io.gamja.disk.io_slow",
            "severity": "critical",
            "summary": "nvme0 p99 > 250ms"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ticket["configured"], true);
    assert_eq!(ticket["pending_count"], 1);

    let ask_res: serde_json::Value = client
        .post(format!("{origin}/console/api/autopilot/ask"))
        .header("Origin", &origin)
        .header("Cookie", &cookie)
        .header("X-CSRF-Token", &csrf)
        .json(&serde_json::json!({ "question": "Why is node-01 slow?" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ask_res["configured"], true);
    assert!(
        ask_res["answer"]
            .as_str()
            .unwrap()
            .contains("Standalone gamja-autopilot")
    );

    let approved: serde_json::Value = client
        .post(format!(
            "{origin}/console/api/autopilot/approvals/card-000001/approve"
        ))
        .header("Origin", &origin)
        .header("Cookie", &cookie)
        .header("X-CSRF-Token", &csrf)
        .json(&serde_json::json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(approved["card"]["status"], "approved");
    assert_eq!(approved["card"]["decided_by"], "admin");

    let rejected: serde_json::Value = client
        .post(format!(
            "{origin}/console/api/autopilot/approvals/card-000002/reject"
        ))
        .header("Origin", &origin)
        .header("Cookie", &cookie)
        .header("X-CSRF-Token", &csrf)
        .json(&serde_json::json!({ "reason": "false alarm" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rejected["card"]["status"], "rejected");
    assert_eq!(rejected["card"]["decided_by"], "admin");

    // Verify all 5 routes hit standalone mock server with x-gamja-actor.
    {
        let recorded = captured_ap_reqs.lock().unwrap();
        let paths: Vec<&str> = recorded.iter().map(|(_, p, _, _)| p.as_str()).collect();
        assert_eq!(
            paths,
            vec![
                "/v1/autopilot/status",
                "/v1/autopilot/tickets",
                "/v1/autopilot/ask",
                "/v1/autopilot/approvals/card-000001/approve",
                "/v1/autopilot/approvals/card-000002/reject",
            ]
        );
        assert!(
            recorded
                .iter()
                .all(|(_, _, a, _)| a.as_deref() == Some("admin"))
        );
    }

    // Invalid approval ID fails cleanly with 400 before proxying.
    assert_eq!(
        client
            .post(format!(
                "{origin}/console/api/autopilot/approvals/bad$id/approve"
            ))
            .header("Origin", &origin)
            .header("Cookie", &cookie)
            .header("X-CSRF-Token", &csrf)
            .json(&serde_json::json!({}))
            .send()
            .await
            .unwrap()
            .status(),
        400
    );

    // Stopping standalone server causes console proxy to fail cleanly with 503.
    ap_srv.abort();
    let _ = ap_srv.await;
    let down_resp = client
        .get(format!("{origin}/console/api/autopilot/status"))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(down_resp.status(), 503);

    node.shutdown().await?;
    rpc_server.shutdown()?;
    Ok(())
}
