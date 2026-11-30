#![allow(
    clippy::unwrap_used,
    clippy::disallowed_methods,
    clippy::disallowed_types
)]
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

    let node = ConsoleNode::start(cfg).await.expect("ConsoleNode::start");
    let metrics_addr = node.metrics_addr().expect("metrics listener");
    assert_eq!(http_get_raw(metrics_addr, "/livez")?.0, 200);
    assert_eq!(http_get_raw(metrics_addr, "/readyz")?.0, 200);

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // Compiled console JS & CSS bundle assets are embedded and served cleanly.
    let console_js = client
        .get(format!("{origin}/console/assets/console.js"))
        .send()
        .await
        .unwrap();
    assert_eq!(console_js.status(), 200);
    let console_css = client
        .get(format!("{origin}/console/assets/console.css"))
        .send()
        .await
        .unwrap();
    assert_eq!(console_css.status(), 200);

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
    let node = ConsoleNode::start(cfg).await.expect("ConsoleNode::start");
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
    let node = ConsoleNode::start(cfg).await.expect("ConsoleNode::start");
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
                                    "enabled": true,
                                    "native_decision_enabled": true,
                                    "llm_enabled": true,
                                    "mode": "assisted",
                                    "tier2_approval_mode": "auto_approve",
                                    "circuit_breaker": {
                                        "count": 0,
                                        "limit": 12,
                                        "remaining": 12,
                                        "tripped": false
                                    },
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
                                    "prescriptions": [{
                                        "prescription_id": "rx-000001",
                                        "incident_id": "inc-000001",
                                        "rule_id": "builtin-disk-io-slow-scrub-throttle",
                                        "title": "Throttle background scrub IOPS during NVMe tail-latency spike",
                                        "root_cause": "Disk I/O contention",
                                        "confidence_pct": 85,
                                        "tier": "tier1",
                                        "recommended_action": "adjust_scrub_iops",
                                        "rollback_hint": "Restore scrub IOPS",
                                        "status": "executed",
                                        "audit_seq": 1,
                                        "created_at_ms": 1700000000000u64
                                    }],
                                    "prescriptions_count": 1,
                                    "pending_count": 0,
                                    "audit_entries": [],
                                    "audit_head_hash": "0123456789abcdef",
                                    "chain_valid": true
                                }),
                            ),
                            (Method::GET, "/v1/autopilot/prescriptions") => (
                                200,
                                serde_json::json!({
                                    "prescriptions": [{
                                        "prescription_id": "rx-000001",
                                        "incident_id": "inc-000001",
                                        "rule_id": "builtin-disk-io-slow-scrub-throttle",
                                        "title": "Throttle background scrub IOPS during NVMe tail-latency spike",
                                        "root_cause": "Disk I/O contention",
                                        "confidence_pct": 85,
                                        "tier": "tier1",
                                        "recommended_action": "adjust_scrub_iops",
                                        "rollback_hint": "Restore scrub IOPS",
                                        "status": "executed",
                                        "audit_seq": 1,
                                        "created_at_ms": 1700000000000u64
                                    }],
                                    "total": 1
                                }),
                            ),
                            (Method::POST, "/v1/autopilot/decide") => (
                                200,
                                serde_json::json!({
                                    "prescription": {
                                        "prescription_id": "rx-000002",
                                        "incident_id": "decide-1",
                                        "rule_id": "builtin-sub-quorum-failover",
                                        "title": "Sub-quorum Raft group requires operator failover approval",
                                        "root_cause": "Replica group fell below quorum",
                                        "confidence_pct": 94,
                                        "tier": "tier2",
                                        "recommended_action": "force_failover",
                                        "rollback_hint": "Step down forced leader",
                                        "status": "pending_approval",
                                        "approval_card_id": "card-000001",
                                        "audit_seq": 2,
                                        "created_at_ms": 1700000001000u64
                                    },
                                    "executed_tier1": [],
                                    "blocked_cards": [{ "card_id": "card-000001" }],
                                    "suppressed_by_maintenance": false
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
                            (Method::POST, "/v1/autopilot/mode") => {
                                let req: serde_json::Value =
                                    serde_json::from_str(&body_str).unwrap_or_default();
                                let mode = req["mode"].as_str().unwrap_or("auto_approve");
                                match mode {
                                    "auto_approve" | "advisory" | "manual_only" => (
                                        200,
                                        serde_json::json!({
                                            "tier2_approval_mode": mode,
                                            "circuit_breaker": {
                                                "count": 1,
                                                "limit": 12,
                                                "remaining": 11,
                                                "tripped": false
                                            }
                                        }),
                                    ),
                                    _ => (
                                        400,
                                        serde_json::json!({ "error": "invalid tier2_approval_mode" }),
                                    ),
                                }
                            }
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

    let node = ConsoleNode::start(cfg).await.expect("ConsoleNode::start");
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
    assert_eq!(status["native_decision_enabled"], false);
    assert_eq!(status["prescriptions"], serde_json::json!([]));
    assert_eq!(status["standalone"], true);
    assert_eq!(status["mode"], "disabled");
    assert_eq!(status["tier2_approval_mode"], "manual_only");
    assert_eq!(status["chain_valid"], true);
    assert!(
        status["reason"]
            .as_str()
            .unwrap()
            .contains("GAMJA_AUTOPILOT_URL")
    );

    let rx_unconf: serde_json::Value = client
        .get(format!("{origin}/console/api/autopilot/prescriptions"))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rx_unconf["configured"], false);
    assert_eq!(rx_unconf["native_decision_enabled"], false);
    assert_eq!(rx_unconf["prescriptions"], serde_json::json!([]));

    let decide_unconf = client
        .post(format!("{origin}/console/api/autopilot/decide"))
        .header("Origin", &origin)
        .header("Cookie", &cookie)
        .header("X-CSRF-Token", &csrf)
        .json(&serde_json::json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(decide_unconf.status(), 503);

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

    let mode_unconf = client
        .post(format!("{origin}/console/api/autopilot/mode"))
        .header("Origin", &origin)
        .header("Cookie", &cookie)
        .header("X-CSRF-Token", &csrf)
        .json(&serde_json::json!({ "mode": "auto_approve" }))
        .send()
        .await
        .unwrap();
    assert_eq!(mode_unconf.status(), 503);
    let mode_disabled: serde_json::Value = mode_unconf.json().await.unwrap();
    assert_eq!(mode_disabled["enabled"], false);
    assert_eq!(mode_disabled["tier2_approval_mode"], "manual_only");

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

    let node = ConsoleNode::start(cfg).await.expect("ConsoleNode::start");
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
    assert_eq!(status["native_decision_enabled"], true);
    assert_eq!(status["fast_model"], "qwen2.5-7b");
    assert_eq!(status["incidents"].as_array().unwrap().len(), 1);

    let rx_feed: serde_json::Value = client
        .get(format!("{origin}/console/api/autopilot/prescriptions"))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rx_feed["total"], 1);
    assert_eq!(rx_feed["prescriptions"][0]["prescription_id"], "rx-000001");

    let decide_res: serde_json::Value = client
        .post(format!("{origin}/console/api/autopilot/decide"))
        .header("Origin", &origin)
        .header("Cookie", &cookie)
        .header("X-CSRF-Token", &csrf)
        .json(&serde_json::json!({ "subject": "rg-1", "kind": "quorum" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(decide_res["prescription"]["prescription_id"], "rx-000002");
    assert_eq!(
        decide_res["prescription"]["approval_card_id"],
        "card-000001"
    );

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

    let mode_res: serde_json::Value = client
        .post(format!("{origin}/console/api/autopilot/mode"))
        .header("Origin", &origin)
        .header("Cookie", &cookie)
        .header("X-CSRF-Token", &csrf)
        .json(&serde_json::json!({ "mode": "advisory" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(mode_res["tier2_approval_mode"], "advisory");
    assert_eq!(mode_res["circuit_breaker"]["limit"], 12);

    // Verify all 8 routes hit standalone mock server with x-gamja-actor.
    {
        let recorded = captured_ap_reqs.lock().unwrap();
        let paths: Vec<&str> = recorded.iter().map(|(_, p, _, _)| p.as_str()).collect();
        assert_eq!(
            paths,
            vec![
                "/v1/autopilot/status",
                "/v1/autopilot/prescriptions",
                "/v1/autopilot/decide",
                "/v1/autopilot/tickets",
                "/v1/autopilot/ask",
                "/v1/autopilot/approvals/card-000001/approve",
                "/v1/autopilot/approvals/card-000002/reject",
                "/v1/autopilot/mode",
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

mod rs256_test_helper {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use sha2::{Digest, Sha256};
    use std::cmp::Ordering;

    pub const N_B64: &str = "0gfAvmldUuMyvPgbEDPy3LWyy25cXUdBvkJubekItQDjXO0uEjPvxlyyNmF_NadprBCFMWYpJBiTW2zzgX6VzRNG6JfJNJC2vzGlIqU1YUSCuulAku7T9LeXFmRsBVQRwl309hE14PzfOwZgbDun0FD8g0UUTRFQWYxhwD7gVniMr0uwpSY3XtFp1IUvWGErlwf7Mgj0sxcWYsotQxVH05k3AGkJMLdRsrujsBjPXd61TX8GSX4IYIOoQA-5G3AiyLo5msJ_iBH1qa3MstpVQ9PM3-9Hf1sP2cXMUf5fsDwitH2QVMlEr_MQOrRLXUMUp5595gW7MrCsEKVYH8nWWQ";
    pub const E_B64: &str = "AQAB";
    const N_HEX: &str = "d207c0be695d52e332bcf81b1033f2dcb5b2cb6e5c5d4741be426e6de908b500e35ced2e1233efc65cb236617f35a769ac10853166292418935b6cf3817e95cd1346e897c93490b6bf31a522a535614482bae94092eed3f4b79716646c055411c25df4f61135e0fcdf3b06606c3ba7d050fc8345144d1150598c61c03ee056788caf4bb0a526375ed169d4852f58612b9707fb3208f4b3171662ca2d431547d3993700690930b751b2bba3b018cf5ddeb54d7f06497e086083a8400fb91b7022c8ba399ac27f8811f5a9adccb2da5543d3ccdfef477f5b0fd9c5cc51fe5fb03c22b47d9054c944aff3103ab44b5d4314a79e7de605bb32b0ac10a5581fc9d659";
    const D_HEX: &str = "3fe165c94448c336212f8292d0a9cc3b3ef463956c785e7ceb7e4f1214e7b60dd0196a7631c9242b83f41c40292dcb7e837bfed6d888b8d6d4b2e0ff6b2a722b8eaa6982090b78dc6c68901e6a7b42db509bc2e80608a7e4ed960194879a53489782764805520add3e94384b498017796fb86dc0abfd08c0148c730ac2d4fed75c099d8dcbb549abe4e2b9f0c1262c0de3b00dcbad70ad0a9a21e615eb4db84932582b52b63e186bd41141635e4e11197433d9c9b9753c29e1ff9f41563c833241de8b099ca1bdf473e2e999db4ba0b427b62b6000234e344abd394d59e83b4106fc8fa5f9d4983fe1029c254fc3290fdbf06ec295b121bb0d3d4a115c92acd5";
    pub const SAML_CERT_B64: &str = "MIIC5jCCAc6gAwIBAgIUCntG2JQrVu62BmHaufSz13RgYtIwDQYJKoZIhvcNAQELBQAwEzERMA8GA1UEAwwIbW9jay1pZHAwHhcNMjYxMTI3MTcxOTAzWhcNMjcxMTI3MTcxOTAzWjATMREwDwYDVQQDDAhtb2NrLWlkcDCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBANIHwL5pXVLjMrz4GxAz8ty1sstuXF1HQb5Cbm3pCLUA41ztLhIz78ZcsjZhfzWnaawQhTFmKSQYk1ts84F+lc0TRuiXyTSQtr8xpSKlNWFEgrrpQJLu0/S3lxZkbAVUEcJd9PYRNeD83zsGYGw7p9BQ/INFFE0RUFmMYcA+4FZ4jK9LsKUmN17RadSFL1hhK5cH+zII9LMXFmLKLUMVR9OZNwBpCTC3UbK7o7AYz13etU1/Bkl+CGCDqEAPuRtwIsi6OZrCf4gR9amtzLLaVUPTzN/vR39bD9nFzFH+X7A8IrR9kFTJRK/zEDq0S11DFKeefeYFuzKwrBClWB/J1lkCAwEAAaMyMDAwHQYDVR0OBBYEFDEfON5PLk+a9Md8J/Ayey9/lqMSMA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQELBQADggEBAIF7cc5R+x9kqnH8XrDK9exg7ZVE/MHIHPX/jPJYOQPQipMwC1vHakqk2pjMBTJRwBOt4rpBuSB4vETDjNL1p55HYBXQfCcF88hj+EwfLIn7V6HlB2jBYw3OuxsLfOpKC2oErG4z8YaNp5rbm/+PAfEV/b7HNn+3EFN9SfLDOByqUJ67lHHby6VuLzug7JxIEbzSUloKdOlUvaPTl67KfvycvcdJHKrY25KMfJPIxmWC/PlZUM+wMqQ+uxukrEquNQmfFuQtuvp6TqNWPgbw0qbr8PX3G29w3zCZ6o7WnQ+eQQPCoOeg9P1rJfKn/eylfAJ0kuaMrVeLXLdu1nafS5M=";

    fn from_hex_2048(hex: &str) -> [u64; 32] {
        let mut bytes = [0u8; 256];
        for i in 0..256 {
            bytes[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap();
        }
        from_be_2048(&bytes)
    }

    fn from_be_2048(bytes: &[u8; 256]) -> [u64; 32] {
        let mut limbs = [0u64; 32];
        for (i, limb) in limbs.iter_mut().enumerate() {
            let start = 256 - (i + 1) * 8;
            let chunk: [u8; 8] = bytes[start..start + 8].try_into().unwrap();
            *limb = u64::from_be_bytes(chunk);
        }
        limbs
    }

    fn to_be_2048(limbs: &[u64; 32]) -> [u8; 256] {
        let mut bytes = [0u8; 256];
        for (i, limb) in limbs.iter().enumerate() {
            let start = 256 - (i + 1) * 8;
            bytes[start..start + 8].copy_from_slice(&limb.to_be_bytes());
        }
        bytes
    }

    fn cmp_mod(rem: &[u64; 33], m: &[u64; 32]) -> Ordering {
        if rem[32] != 0 {
            return Ordering::Greater;
        }
        for i in (0..32).rev() {
            match rem[i].cmp(&m[i]) {
                Ordering::Equal => continue,
                ord => return ord,
            }
        }
        Ordering::Equal
    }

    fn sub_mod_in_place(rem: &mut [u64; 33], m: &[u64; 32]) {
        let mut borrow = 0u128;
        for i in 0..32 {
            let diff = u128::from(rem[i]).wrapping_sub(u128::from(m[i]) + borrow);
            rem[i] = diff as u64;
            borrow = (diff >> 127) & 1;
        }
        rem[32] = rem[32].wrapping_sub(borrow as u64);
    }

    fn mont_mul(a: &[u64; 32], b: &[u64; 32], m: &[u64; 32], n0_inv: u64) -> [u64; 32] {
        let mut t = [0u64; 34];
        for &ai in a {
            let mut c = 0u128;
            for j in 0..32 {
                let sum = u128::from(t[j]) + u128::from(ai) * u128::from(b[j]) + c;
                t[j] = sum as u64;
                c = sum >> 64;
            }
            let sum = u128::from(t[32]) + c;
            t[32] = sum as u64;
            t[33] = (sum >> 64) as u64;

            let k = t[0].wrapping_mul(n0_inv);
            let mut c = (u128::from(t[0]) + u128::from(k) * u128::from(m[0])) >> 64;
            for j in 1..32 {
                let sum = u128::from(t[j]) + u128::from(k) * u128::from(m[j]) + c;
                t[j - 1] = sum as u64;
                c = sum >> 64;
            }
            let sum = u128::from(t[32]) + c;
            t[31] = sum as u64;
            t[32] = t[33] + (sum >> 64) as u64;
            t[33] = 0;
        }
        let mut rem: [u64; 33] = t[..33].try_into().unwrap();
        if cmp_mod(&rem, m) != Ordering::Less {
            sub_mod_in_place(&mut rem, m);
        }
        rem[..32].try_into().unwrap()
    }

    struct RsaParams {
        n: [u64; 32],
        d: [u64; 32],
        r_mod_n: [u64; 32],
        r2_mod_n: [u64; 32],
        n0_inv: u64,
    }

    fn rsa_params() -> &'static RsaParams {
        static PARAMS: std::sync::OnceLock<RsaParams> = std::sync::OnceLock::new();
        PARAMS.get_or_init(|| {
            let n = from_hex_2048(N_HEX);
            let d = from_hex_2048(D_HEX);
            let mut inv = 1u64;
            for _ in 0..6 {
                inv = inv.wrapping_mul(2u64.wrapping_sub(n[0].wrapping_mul(inv)));
            }
            let n0_inv = inv.wrapping_neg();

            let mut rem = [0u64; 33];
            rem[0] = 1;
            let mut r_mod_n = [0u64; 32];
            for step in 0..4096 {
                let mut carry = 0u64;
                for r in &mut rem {
                    let next = (*r >> 63) & 1;
                    *r = (*r << 1) | carry;
                    carry = next;
                }
                if cmp_mod(&rem, &n) != Ordering::Less {
                    sub_mod_in_place(&mut rem, &n);
                }
                if step == 2047 {
                    r_mod_n.copy_from_slice(&rem[..32]);
                }
            }
            let r2_mod_n: [u64; 32] = rem[..32].try_into().unwrap();
            RsaParams {
                n,
                d,
                r_mod_n,
                r2_mod_n,
                n0_inv,
            }
        })
    }

    fn pow_mod_rsa(base: &[u64; 32]) -> [u64; 32] {
        let p = rsa_params();
        let mut acc = p.r_mod_n;
        let mut cur = mont_mul(base, &p.r2_mod_n, &p.n, p.n0_inv);
        for limb in &p.d {
            for bit in 0..64 {
                if (limb >> bit) & 1 == 1 {
                    acc = mont_mul(&acc, &cur, &p.n, p.n0_inv);
                }
                cur = mont_mul(&cur, &cur, &p.n, p.n0_inv);
            }
        }
        let mut one = [0u64; 32];
        one[0] = 1;
        mont_mul(&acc, &one, &p.n, p.n0_inv)
    }

    pub fn sign_rs256_jwt(claims: &serde_json::Value, kid: &str) -> String {
        let header = serde_json::json!({ "alg": "RS256", "typ": "JWT", "kid": kid });
        let signing_input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string().as_bytes()),
            URL_SAFE_NO_PAD.encode(claims.to_string().as_bytes()),
        );
        let digest = Sha256::digest(signing_input.as_bytes());
        const DIGEST_INFO_PREFIX: [u8; 19] = [
            0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x01, 0x05, 0x00, 0x04, 0x20,
        ];
        let mut em = [0xffu8; 256];
        em[0] = 0x00;
        em[1] = 0x01;
        let t_start = 256 - (DIGEST_INFO_PREFIX.len() + digest.len());
        em[t_start - 1] = 0x00;
        em[t_start..t_start + DIGEST_INFO_PREFIX.len()].copy_from_slice(&DIGEST_INFO_PREFIX);
        em[t_start + DIGEST_INFO_PREFIX.len()..].copy_from_slice(&digest);

        let sig_limbs = pow_mod_rsa(&from_be_2048(&em));
        let sig = to_be_2048(&sig_limbs);
        format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig))
    }
}

struct MockOidcMode {
    sub: String,
    gamja_role: String,
    nonce: Option<String>,
}

async fn start_mock_oidc_idp(
    mode: Arc<Mutex<MockOidcMode>>,
) -> (String, tokio::task::JoinHandle<()>) {
    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};
    use hyper::{Response, service::service_fn};
    use hyper_util::rt::TokioIo;
    use std::convert::Infallible;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!("http://{}", listener.local_addr().unwrap());
    let server_issuer = issuer.clone();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let issuer = server_issuer.clone();
            let mode = mode.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                    let issuer = issuer.clone();
                    let mode = mode.clone();
                    async move {
                        let path = req.uri().path().to_owned();
                        let query = req.uri().query().unwrap_or("").to_owned();
                        if path == "/.well-known/openid-configuration" {
                            let body = serde_json::json!({
                                "issuer": issuer,
                                "authorization_endpoint": format!("{issuer}/authorize"),
                                "token_endpoint": format!("{issuer}/token"),
                                "jwks_uri": format!("{issuer}/jwks"),
                                "code_challenge_methods_supported": ["S256"]
                            });
                            return Ok::<_, Infallible>(
                                Response::builder()
                                    .status(200)
                                    .header("content-type", "application/json")
                                    .body(Full::new(Bytes::from(body.to_string())))
                                    .unwrap(),
                            );
                        }
                        if path == "/jwks" {
                            let body = serde_json::json!({
                                "keys": [{
                                    "kty": "RSA",
                                    "kid": "rsa-test-1",
                                    "alg": "RS256",
                                    "use": "sig",
                                    "n": rs256_test_helper::N_B64,
                                    "e": rs256_test_helper::E_B64
                                }]
                            });
                            return Ok(Response::builder()
                                .status(200)
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from(body.to_string())))
                                .unwrap());
                        }
                        if path == "/authorize" {
                            let params: BTreeMap<String, String> =
                                url::form_urlencoded::parse(query.as_bytes())
                                    .into_owned()
                                    .collect();
                            let redirect = params.get("redirect_uri").cloned().unwrap_or_default();
                            let state = params.get("state").cloned().unwrap_or_default();
                            mode.lock().unwrap().nonce = params.get("nonce").cloned();
                            let location = format!(
                                "{redirect}?code=mock-auth-code&state={}",
                                url::form_urlencoded::byte_serialize(state.as_bytes())
                                    .collect::<String>()
                            );
                            return Ok(Response::builder()
                                .status(302)
                                .header("location", location)
                                .body(Full::new(Bytes::new()))
                                .unwrap());
                        }
                        if path == "/token" {
                            let _ = req.into_body().collect().await;
                            let now = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .unwrap()
                                .as_secs();
                            let snap = mode.lock().unwrap();
                            let claims = serde_json::json!({
                                "iss": issuer,
                                "sub": snap.sub,
                                "aud": "console-client",
                                "iat": now.saturating_sub(1),
                                "exp": now + 600,
                                "nonce": snap.nonce.clone().unwrap_or_default(),
                                "gamja_role": snap.gamja_role,
                                "email": format!("{}@example.com", snap.sub)
                            });
                            drop(snap);
                            let id_token = rs256_test_helper::sign_rs256_jwt(&claims, "rsa-test-1");
                            let body = serde_json::json!({ "id_token": id_token });
                            return Ok(Response::builder()
                                .status(200)
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from(body.to_string())))
                                .unwrap());
                        }
                        Ok(Response::builder()
                            .status(404)
                            .body(Full::new(Bytes::new()))
                            .unwrap())
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    (issuer, handle)
}

async fn login_via_oidc_flow(origin: &str) -> (reqwest::Client, String, serde_json::Value) {
    let oidc_client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let start_resp = oidc_client
        .get(format!("{origin}/auth/oidc/start"))
        .send()
        .await
        .unwrap();
    assert_eq!(start_resp.status(), 302);
    let pending_cookie = start_resp
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .map(|s| s.split(';').next().unwrap().to_owned())
        .collect::<Vec<_>>()
        .join("; ");
    let auth_loc = start_resp.headers()["location"]
        .to_str()
        .unwrap()
        .to_owned();

    let idp_resp = oidc_client.get(auth_loc).send().await.unwrap();
    assert_eq!(idp_resp.status(), 302);
    let cb_loc = idp_resp.headers()["location"].to_str().unwrap().to_owned();

    let cb_resp = oidc_client
        .get(cb_loc)
        .header("Cookie", &pending_cookie)
        .send()
        .await
        .unwrap();
    let cb_status = cb_resp.status();
    if cb_status != 200 {
        let cb_body = cb_resp.text().await.unwrap_or_default();
        panic!("oidc callback failed: {cb_status} {cb_body}");
    }
    let session_cookie = cb_resp
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|s| s.starts_with("gamja_session="))
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();

    let sess_json: serde_json::Value = oidc_client
        .get(format!("{origin}/auth/session"))
        .header("Cookie", &session_cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    (oidc_client, session_cookie, sess_json)
}

#[tokio::test]
async fn console_live_external_auth_admin_rbac_autopilot_and_telemetry_bands() -> Result<()> {
    let dir = tempfile::tempdir().unwrap();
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
    let bound_rpc = rpc_server.address();

    let captured_ap = Arc::new(Mutex::new(Vec::new()));
    let (ap_addr, ap_handle) = start_mock_autopilot_server("ap-token-live", captured_ap).await;

    let idp_mode = Arc::new(Mutex::new(MockOidcMode {
        sub: "viewer-user".into(),
        gamja_role: "viewer".into(),
        nonce: None,
    }));
    let (issuer, idp_handle) = start_mock_oidc_idp(idp_mode.clone()).await;

    let bind: SocketAddr = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap()
    };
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
        autopilot_api_token: Some("ap-token-live".into()),
        auth: AuthSettings {
            bootstrap_admin_password: Some("console-wave1-pass-123".into()),
            ..Default::default()
        },
        bootstrap: Some(BootstrapSettings {
            controller_seeds: Vec::new(),
            join_token: None,
            pki_dir: None,
            node_id: Some("console-wave1".into()),
            agent_addr: Some(bound_rpc.to_string()),
            tls_dir: None,
            agent_token: Some(AGENT_TOKEN.into()),
            agent_token_file: None,
        }),
        ..Default::default()
    };
    let node = ConsoleNode::start(cfg).await.expect("ConsoleNode::start");
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // Admin login
    let login = client
        .post(format!("{origin}/auth/local/login"))
        .header("Origin", &origin)
        .json(&serde_json::json!({
            "username": "admin",
            "password": "console-wave1-pass-123"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(login.status(), 200);
    let admin_cookie = login.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let admin_sess: serde_json::Value = login.json().await.unwrap();
    let admin_csrf = admin_sess["csrf_token"].as_str().unwrap().to_owned();

    // 1. Live External Auth GET /config returns safe defaults + computed endpoints.
    let get0 = client
        .get(format!("{origin}/console/api/admin/auth/config"))
        .header("Cookie", &admin_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(get0.status(), 200);
    let get0_json: serde_json::Value = get0.json().await.unwrap();
    assert_eq!(get0_json["oidc"]["enabled"], false);
    assert_eq!(
        get0_json["saml"]["acs_url"],
        format!("{origin}/auth/saml/acs")
    );
    assert_eq!(
        get0_json["scim"]["scim_endpoint"],
        format!("{origin}/scim/v2")
    );

    // 2. OIDC Discovery test handles both invalid input & reachable mock IdP cleanly.
    let bad_disc = client
        .post(format!("{origin}/console/api/admin/auth/oidc/test"))
        .header("Cookie", &admin_cookie)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &admin_csrf)
        .json(&serde_json::json!({ "issuer_url": "ftp://bad" }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_disc.status(), 400);

    let ok_disc = client
        .post(format!("{origin}/console/api/admin/auth/oidc/test"))
        .header("Cookie", &admin_cookie)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &admin_csrf)
        .json(&serde_json::json!({ "issuer_url": issuer }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_disc.status(), 200);
    let ok_disc_json: serde_json::Value = ok_disc.json().await.unwrap();
    assert_eq!(ok_disc_json["ok"], true);
    assert_eq!(ok_disc_json["issuer"], issuer);
    assert_eq!(ok_disc_json["jwks_uri"], format!("{issuer}/jwks"));

    // 3. PUT /config enforces Origin + CSRF and reloads live OIDC + SAML + SCIM config without restart.
    let saml_xml = format!(
        r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.example.com/saml">
  <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <KeyDescriptor use="signing"><KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><X509Data><X509Certificate>{}</X509Certificate></X509Data></KeyInfo></KeyDescriptor>
    <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="http://127.0.0.1:9443/sso"/>
  </IDPSSODescriptor>
</EntityDescriptor>"#,
        rs256_test_helper::SAML_CERT_B64
    );
    let put_no_csrf = client
        .put(format!("{origin}/console/api/admin/auth/config"))
        .header("Cookie", &admin_cookie)
        .header("Origin", &origin)
        .json(&serde_json::json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(put_no_csrf.status(), 401);

    let put1 = client
        .put(format!("{origin}/console/api/admin/auth/config"))
        .header("Cookie", &admin_cookie)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &admin_csrf)
        .json(&serde_json::json!({
            "oidc": {
                "enabled": true,
                "preset": "okta",
                "issuer_url": issuer,
                "client_id": "console-client",
                "client_secret": "oidc-live-secret-9876",
                "admin_claim": "gamja_role",
                "admin_value": "cluster-admin"
            },
            "saml": {
                "enabled": true,
                "idp_metadata_xml": saml_xml,
                "sp_entity_id": "urn:gamja:console"
            },
            "scim": { "enabled": true }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(put1.status(), 200);
    let put1_json: serde_json::Value = put1.json().await.unwrap();
    assert_eq!(put1_json["oidc"]["enabled"], true);
    assert_eq!(put1_json["oidc"]["preset"], "okta");
    assert_eq!(put1_json["oidc"]["client_secret_masked"], "****9876");
    assert_eq!(put1_json["saml"]["enabled"], true);
    assert_eq!(
        put1_json["saml"]["acs_url"],
        format!("{origin}/auth/saml/acs")
    );
    assert_eq!(put1_json["scim"]["enabled"], true);

    // Updating without client_secret (None) leaves existing secret masked intact.
    let put2 = client
        .put(format!("{origin}/console/api/admin/auth/config"))
        .header("Cookie", &admin_cookie)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &admin_csrf)
        .json(&serde_json::json!({
            "oidc": {
                "enabled": true,
                "preset": "okta",
                "issuer_url": issuer,
                "client_id": "console-client",
                "client_secret": null,
                "admin_claim": "gamja_role",
                "admin_value": "cluster-admin"
            },
            "saml": {
                "enabled": true,
                "idp_metadata_xml": saml_xml,
                "sp_entity_id": "urn:gamja:console-v2"
            },
            "scim": { "enabled": true }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(put2.status(), 200);
    let put2_json: serde_json::Value = put2.json().await.unwrap();
    assert_eq!(put2_json["oidc"]["client_secret_masked"], "****9876");
    assert_eq!(put2_json["saml"]["sp_entity_id"], "urn:gamja:console-v2");

    // 4. POST /scim/rotate returns bearer token and activates live /scim/v2/Users auth on Authority.
    let rot = client
        .post(format!("{origin}/console/api/admin/auth/scim/rotate"))
        .header("Cookie", &admin_cookie)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &admin_csrf)
        .send()
        .await
        .unwrap();
    assert_eq!(rot.status(), 200);
    let rot_json: serde_json::Value = rot.json().await.unwrap();
    let scim_token = rot_json["token"].as_str().unwrap().to_owned();
    assert!(scim_token.starts_with("scim_"));
    assert!(rot_json["token_masked"].is_string());

    let scim_bad = client
        .get(format!("{origin}/scim/v2/Users"))
        .header("Authorization", "Bearer wrong-scim-token")
        .send()
        .await
        .unwrap();
    assert_eq!(scim_bad.status(), 401);

    let scim_ok = client
        .get(format!("{origin}/scim/v2/Users"))
        .header("Authorization", format!("Bearer {scim_token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(scim_ok.status(), 200);

    // 5. Register non-admin OIDC mapping for "viewer-user" (console_admin: false).
    let map_resp = client
        .post(format!("{origin}/auth/mapping"))
        .header("Cookie", &admin_cookie)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &admin_csrf)
        .json(&serde_json::json!({
            "role_arn": "arn:aws:iam::123456789012:role/viewer",
            "issuer": issuer,
            "subjects_any": ["viewer-user"],
            "groups_any": [],
            "roles_any": [],
            "allow_any_authenticated": false,
            "console_admin": false,
            "enabled": true,
            "policy_json": "{\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"s3:ListBucket\",\"Resource\":\"arn:aws:s3:::*\"}]}"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(map_resp.status(), 204);

    // Live OIDC non-admin user (gamja_role: "viewer") gets 200 on /auth/session (is_admin: false)
    // and strict 401 on ALL 5 /console/api/autopilot/* & ALL /console/api/admin/auth/* routes!
    let (viewer_client, viewer_cookie, viewer_sess) = login_via_oidc_flow(&origin).await;
    assert_eq!(viewer_sess["is_admin"], false);
    let viewer_csrf = viewer_sess["csrf_token"].as_str().unwrap().to_owned();

    let denied_routes: Vec<(reqwest::Method, &str, Option<serde_json::Value>)> = vec![
        (reqwest::Method::GET, "/console/api/autopilot/status", None),
        (
            reqwest::Method::GET,
            "/console/api/autopilot/prescriptions",
            None,
        ),
        (
            reqwest::Method::POST,
            "/console/api/autopilot/decide",
            Some(serde_json::json!({})),
        ),
        (
            reqwest::Method::POST,
            "/console/api/autopilot/tickets",
            Some(serde_json::json!({"subject":"n1","event_type":"t","summary":"s"})),
        ),
        (
            reqwest::Method::POST,
            "/console/api/autopilot/ask",
            Some(serde_json::json!({"question":"status"})),
        ),
        (
            reqwest::Method::POST,
            "/console/api/autopilot/approvals/c1/approve",
            Some(serde_json::json!({})),
        ),
        (
            reqwest::Method::POST,
            "/console/api/autopilot/approvals/c1/reject",
            Some(serde_json::json!({"reason":"no"})),
        ),
        (
            reqwest::Method::POST,
            "/console/api/autopilot/mode",
            Some(serde_json::json!({"mode":"manual_only"})),
        ),
        (reqwest::Method::GET, "/console/api/admin/auth/config", None),
        (
            reqwest::Method::PUT,
            "/console/api/admin/auth/config",
            Some(serde_json::json!({})),
        ),
        (
            reqwest::Method::POST,
            "/console/api/admin/auth/oidc/test",
            Some(serde_json::json!({"issuer_url": issuer})),
        ),
        (
            reqwest::Method::POST,
            "/console/api/admin/auth/scim/rotate",
            None,
        ),
    ];
    for (method, path, body) in denied_routes {
        let mut req = viewer_client
            .request(method, format!("{origin}{path}"))
            .header("Cookie", &viewer_cookie)
            .header("Origin", &origin)
            .header("X-CSRF-Token", &viewer_csrf);
        if let Some(b) = body {
            req = req.json(&b);
        }
        let resp = req.send().await.unwrap();
        assert!(
            matches!(resp.status().as_u16(), 401 | 403),
            "non-admin must be denied on {path}, got {}",
            resp.status()
        );
    }

    // 6. Live OIDC user matching configured admin_claim/admin_value becomes admin without restart!
    {
        let mut m = idp_mode.lock().unwrap();
        m.sub = "oidc-sre-admin".into();
        m.gamja_role = "cluster-admin".into();
    }
    let (oidc_admin_client, oidc_admin_cookie, oidc_admin_sess) =
        login_via_oidc_flow(&origin).await;
    assert_eq!(oidc_admin_sess["is_admin"], true);
    let ap_status_ok = oidc_admin_client
        .get(format!("{origin}/console/api/autopilot/status"))
        .header("Cookie", &oidc_admin_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(ap_status_ok.status(), 200);

    let ap_rx_ok = oidc_admin_client
        .get(format!("{origin}/console/api/autopilot/prescriptions"))
        .header("Cookie", &oidc_admin_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(ap_rx_ok.status(), 200);

    let ap_decide_ok = oidc_admin_client
        .post(format!("{origin}/console/api/autopilot/decide"))
        .header("Origin", &origin)
        .header("Cookie", &oidc_admin_cookie)
        .header(
            "X-CSRF-Token",
            oidc_admin_sess["csrf_token"].as_str().unwrap(),
        )
        .json(&serde_json::json!({ "subject": "rg-1", "kind": "quorum" }))
        .send()
        .await
        .unwrap();
    assert_eq!(ap_decide_ok.status(), 200);

    let ap_mode_ok = oidc_admin_client
        .post(format!("{origin}/console/api/autopilot/mode"))
        .header("Origin", &origin)
        .header("Cookie", &oidc_admin_cookie)
        .header(
            "X-CSRF-Token",
            oidc_admin_sess["csrf_token"].as_str().unwrap(),
        )
        .json(&serde_json::json!({ "mode": "advisory" }))
        .send()
        .await
        .unwrap();
    assert_eq!(ap_mode_ok.status(), 200);
    let ap_mode_body: serde_json::Value = ap_mode_ok.json().await.unwrap();
    assert_eq!(ap_mode_body["tier2_approval_mode"], "advisory");

    // 7. Overview 3-band telemetry fields on BOTH /console/api/cluster/snapshot and /console/api/ops/telemetry.
    for path in [
        "/console/api/cluster/snapshot",
        "/console/api/ops/telemetry",
    ] {
        let resp = client
            .get(format!("{origin}{path}"))
            .header("Cookie", &admin_cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let body: serde_json::Value = resp.json().await.unwrap();
        assert!(body["read_write_series"]["15m"].is_array(), "{path}");
        assert!(body["read_write_series"]["1h"].is_array(), "{path}");
        assert!(body["read_write_series"]["6h"].is_array(), "{path}");
        assert_eq!(
            body["latency_histogram"].as_array().unwrap().len(),
            64,
            "{path}"
        );
        assert!(body["p50_ms"].is_number(), "{path}");
        assert!(body["p99_ms"].is_number(), "{path}");
        assert!(body["qos_pipe"]["credit_stalls"].is_number(), "{path}");
        assert!(body["qos_pipe"]["quic_pct"].is_number(), "{path}");
        assert!(body["micro_stores"].is_array(), "{path}");
        assert!(
            body["micro_stores"].as_array().unwrap().len() <= 64,
            "{path}"
        );
        assert!(body["capacity_waterfall"]["logical"].is_number(), "{path}");
        assert!(body["capacity_waterfall"]["fastcdc"].is_number(), "{path}");
        assert!(body["capacity_waterfall"]["zstd"].is_number(), "{path}");
        assert!(body["capacity_waterfall"]["physical"].is_number(), "{path}");
        assert!(body["elastic_memory"]["used"].is_number(), "{path}");
        assert!(body["elastic_memory"]["budget"].is_number(), "{path}");
        assert!(body["delta_overlay_pressure_pct"].is_number(), "{path}");
        assert!(body["scrub_pct"].is_number(), "{path}");
        assert!(body["workload_mix"]["s3"].is_number(), "{path}");
        assert!(body["workload_mix"]["table"].is_number(), "{path}");
        assert!(body["workload_mix"]["csi"].is_number(), "{path}");
        assert!(body["workload_mix"]["oci_nfs"].is_number(), "{path}");
    }

    idp_handle.abort();
    ap_handle.abort();
    node.shutdown().await?;
    rpc_server.shutdown()?;
    Ok(())
}

#[tokio::test]
async fn console_wave25_user_space_routes_and_tenant_isolation() -> Result<()> {
    use contracts::{
        controller::{
            AgentRecord, ClusterSnapshot, DiscoverReply, DiscoverRequest, PeerRole,
            ReplicaGroupRecord,
        },
        events::{
            CloudEvent, EventSeverity, HookConfig, HookDeliveryRecord, HookDeliveryStatus,
            HookDlqEntry, HookTargetPreset, HookUpsertRequest,
        },
        files::{
            DirPage, EntryCondition, FileAttributes, FileKind, FileSetAttributes, FileTime,
            FilesError, FilesExportInfo, FilesIoPort, FilesMetaPort, FilesPropertyPort,
            FilesResult, FilesTreePort, PropertyChange, TreeEditRequest, WriteGroupError, WriteOp,
        },
        ops::{IlmAction, IlmPolicy, IlmRule, TenantQuota},
        replication::{AuthorityTerm, ReplicaGroupId, ReplicaId, ReplicaRole},
        table::{
            AbortTransactReq, AckCdcReq, AttributeValue, BatchGetReq, BatchGetResp, BatchWriteReq,
            BatchWriteResp, CommitTransactReq, CompactVectorsReq, CompactVectorsResp,
            DeleteItemReq, DeleteItemResp, ExecutionPath, GetItemReq, GetItemResp, HybridQueryReq,
            HybridQueryResp, HybridScoredItem, Item, KeyScalar, MultiVectorQueryReq,
            MultiVectorQueryResp, PartitionDirectoryPort, PartitionDirectorySnapshot, PartitionId,
            PartitionRange, PollCdcReq, PollCdcResp, PrepareTransactReq, PrepareTransactResp,
            PutItemReq, PutItemResp, QueryPlanInfo, QueryReq, QueryResp, ReturnValues, ScanReq,
            ScanResp, ScoredTableItem, StreamConsumerPort, TableId, TableMetricsSnapshot,
            TableName, TablePort, TableSchema, TransactWriteReq, TransactWriteResp, UpdateItemReq,
            UpdateItemResp, VectorQueryReq, VectorQueryResp, VectorSearchHit, VectorSearchPort,
        },
    };
    use sha2::{Digest, Sha256};
    use std::net::IpAddr;
    use std::sync::atomic::AtomicBool;
    use transport::{
        ControllerHandler, ControllerHttpResponse, CreateTableReply, CreateTableRequest,
        DeleteTableReply, DeleteTableRequest, DescribeTableReply, DescribeTableRequest,
        FilesServices, ListTablesReply, ListTablesRequest, TableDirectoryRequest, TableServices,
        pki::{CaAuthority, LeafCertSpec, generate_keypair_and_pop, unix_now_secs},
        start_controller_tls, start_multiplex_tls,
    };

    #[derive(Default)]
    struct Wave25TableState {
        next_table_id: u64,
        tables_by_name: BTreeMap<String, TableSchema>,
        tables_by_id: BTreeMap<u64, TableSchema>,
        items: BTreeMap<u64, BTreeMap<String, Item>>,
    }

    fn item_row_key(schema: &TableSchema, item: &Item) -> String {
        let pk = item
            .get(&schema.key_schema.partition_key.name)
            .map(|v| format!("{v:?}"))
            .unwrap_or_default();
        let sk = schema
            .key_schema
            .sort_key
            .as_ref()
            .and_then(|k| item.get(&k.name))
            .map(|v| format!("{v:?}"))
            .unwrap_or_default();
        format!("{pk}|{sk}")
    }

    fn key_scalar_to_attr(s: &KeyScalar) -> AttributeValue {
        match s {
            KeyScalar::String(v) => AttributeValue::S(v.clone()),
            KeyScalar::Number(v) => AttributeValue::N(v.clone()),
            KeyScalar::Binary(v) => AttributeValue::B(v.clone()),
        }
    }

    fn table_key_row_key(key: &contracts::table::TableKey) -> String {
        let pk = format!("{:?}", key_scalar_to_attr(&key.pk));
        let sk = key
            .sk
            .as_ref()
            .map(|s| format!("{:?}", key_scalar_to_attr(s)))
            .unwrap_or_default();
        format!("{pk}|{sk}")
    }

    struct Wave25TableService {
        state: Arc<Mutex<Wave25TableState>>,
        group_id: ReplicaGroupId,
    }

    impl TablePort for Wave25TableService {
        fn put_item(&self, req: &PutItemReq) -> Result<PutItemResp> {
            let mut g = self.state.lock().unwrap();
            let schema = g
                .tables_by_id
                .get(&req.table_id.0)
                .cloned()
                .ok_or(Error::NotFound)?;
            let rk = item_row_key(&schema, &req.item);
            let prev = g
                .items
                .entry(req.table_id.0)
                .or_default()
                .insert(rk, req.item.clone());
            Ok(PutItemResp { attributes: prev })
        }

        fn get_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
            let g = self.state.lock().unwrap();
            let rk = table_key_row_key(&req.key);
            let item = g
                .items
                .get(&req.table_id.0)
                .and_then(|m| m.get(&rk))
                .cloned();
            Ok(GetItemResp { item })
        }

        fn update_item(&self, req: &UpdateItemReq) -> Result<UpdateItemResp> {
            let mut g = self.state.lock().unwrap();
            let rk = table_key_row_key(&req.key);
            let entry = g
                .items
                .get_mut(&req.table_id.0)
                .and_then(|m| m.get_mut(&rk))
                .ok_or(Error::NotFound)?;
            for (idx, attr_name) in req.update.expr_attr_names.values().enumerate() {
                let val = req
                    .update
                    .expr_attr_values
                    .get(&format!(":u{idx}"))
                    .or_else(|| req.update.expr_attr_values.get(&format!(":v{idx}")));
                if let Some(val) = val {
                    entry.insert(attr_name.clone(), val.clone());
                }
            }
            let out = if matches!(req.return_values, ReturnValues::None) {
                None
            } else {
                Some(entry.clone())
            };
            Ok(UpdateItemResp { attributes: out })
        }

        fn delete_item(&self, req: &DeleteItemReq) -> Result<DeleteItemResp> {
            let mut g = self.state.lock().unwrap();
            let rk = table_key_row_key(&req.key);
            let removed = g.items.get_mut(&req.table_id.0).and_then(|m| m.remove(&rk));
            Ok(DeleteItemResp {
                attributes: removed,
            })
        }

        fn query(&self, req: &QueryReq) -> Result<QueryResp> {
            let g = self.state.lock().unwrap();
            let target_pk = req
                .key_condition
                .expr_attr_values
                .values()
                .next()
                .map(|v| format!("{v:?}"))
                .unwrap_or_default();
            let items: Vec<Item> = g
                .items
                .get(&req.table_id.0)
                .map(|m| {
                    m.iter()
                        .filter(|(k, _)| k.starts_with(&format!("{target_pk}|")))
                        .map(|(_, v)| v.clone())
                        .take(req.limit)
                        .collect()
                })
                .unwrap_or_default();
            let count = items.len();
            Ok(QueryResp {
                items,
                last_evaluated_key: None,
                scanned_count: count,
            })
        }

        fn scan(&self, req: &ScanReq) -> Result<ScanResp> {
            let g = self.state.lock().unwrap();
            let items: Vec<Item> = g
                .items
                .get(&req.table_id.0)
                .map(|m| m.values().take(req.limit).cloned().collect())
                .unwrap_or_default();
            let count = items.len();
            Ok(ScanResp {
                items,
                last_evaluated_key: None,
                scanned_count: count,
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
            Ok(TransactWriteResp {
                committed_at_ms: 1_700_000_000_000,
            })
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
            let g = self.state.lock().unwrap();
            let item_count = g.items.get(&table_id.0).map_or(0, |m| m.len() as u64);
            Ok(TableMetricsSnapshot {
                table_id,
                item_count,
                total_bytes: item_count * 128,
                read_ops_total: 10,
                write_ops_total: 5,
                vector_queries_total: 2,
                cdc_events_pending: 0,
                captured_at_ms: 1_700_000_000_000,
            })
        }
    }

    impl VectorSearchPort for Wave25TableService {
        fn vector_query(&self, _req: &VectorQueryReq) -> Result<VectorQueryResp> {
            Ok(VectorQueryResp {
                hits: Vec::<VectorSearchHit>::new(),
                probed_lists: 1,
            })
        }

        fn compact_vectors(&self, req: &CompactVectorsReq) -> Result<CompactVectorsResp> {
            Ok(CompactVectorsResp {
                compacted_vectors: if req.index_name.is_empty() { 0 } else { 1 },
                segment_bytes: 512,
            })
        }

        fn hybrid_query(&self, req: &HybridQueryReq) -> Result<HybridQueryResp> {
            let g = self.state.lock().unwrap();
            let first = g
                .items
                .get(&req.table_id.0)
                .and_then(|m| m.values().next().cloned());
            let items = first
                .into_iter()
                .map(|item| HybridScoredItem {
                    key: contracts::table::TableKey {
                        pk: KeyScalar::String("doc-1".into()),
                        sk: Some(KeyScalar::String("v1".into())),
                    },
                    score: 0.99,
                    dense_rank: Some(1),
                    sparse_rank: Some(1),
                    item: Some(item),
                })
                .collect();
            Ok(HybridQueryResp {
                items,
                plan: Some(QueryPlanInfo {
                    execution_path: ExecutionPath::HybridRrf,
                    estimated_candidates: 1,
                    selectivity_bps: 10_000,
                }),
            })
        }

        fn multi_vector_query(&self, req: &MultiVectorQueryReq) -> Result<MultiVectorQueryResp> {
            let g = self.state.lock().unwrap();
            let first = g
                .items
                .get(&req.table_id.0)
                .and_then(|m| m.values().next().cloned());
            let items = first
                .into_iter()
                .map(|item| ScoredTableItem {
                    key: contracts::table::TableKey {
                        pk: KeyScalar::String("doc-1".into()),
                        sk: Some(KeyScalar::String("v1".into())),
                    },
                    score: 1.5,
                    item: Some(item),
                })
                .collect();
            Ok(MultiVectorQueryResp {
                items,
                plan: Some(QueryPlanInfo {
                    execution_path: ExecutionPath::MultiVectorMaxSim,
                    estimated_candidates: 1,
                    selectivity_bps: 10_000,
                }),
            })
        }
    }

    impl PartitionDirectoryPort for Wave25TableService {
        fn get_table_schema(&self, table_id: TableId) -> Result<TableSchema> {
            self.state
                .lock()
                .unwrap()
                .tables_by_id
                .get(&table_id.0)
                .cloned()
                .ok_or(Error::NotFound)
        }

        fn get_table_schema_by_name(&self, name: &TableName) -> Result<TableSchema> {
            self.state
                .lock()
                .unwrap()
                .tables_by_name
                .get(name.as_str())
                .cloned()
                .ok_or(Error::NotFound)
        }

        fn get_directory(&self, table_id: TableId) -> Result<PartitionDirectorySnapshot> {
            Ok(PartitionDirectorySnapshot {
                table_id,
                epoch: 1,
                partitions: vec![PartitionRange {
                    id: PartitionId(1),
                    table_id,
                    start_key: Vec::new(),
                    end_key: None,
                    group_id: self.group_id,
                    epoch: 1,
                }],
            })
        }

        fn route_key(&self, table_id: TableId, _pk_bytes: &[u8]) -> Result<PartitionRange> {
            Ok(PartitionRange {
                id: PartitionId(1),
                table_id,
                start_key: Vec::new(),
                end_key: None,
                group_id: self.group_id,
                epoch: 1,
            })
        }
    }

    impl StreamConsumerPort for Wave25TableService {
        fn poll_cdc(&self, _req: &PollCdcReq) -> Result<PollCdcResp> {
            Ok(PollCdcResp {
                records: Vec::new(),
                high_watermark: 0,
            })
        }

        fn ack_cdc(&self, _req: &AckCdcReq) -> Result<()> {
            Ok(())
        }
    }

    fn principal_hook_tag(principal: &str) -> String {
        let digest = Sha256::digest(principal.as_bytes());
        digest[..8].iter().map(|b| format!("{b:02x}")).collect()
    }

    let dir = tempfile::tempdir().unwrap();
    let (ca_mat, ca) = CaAuthority::generate("wave25-ca", unix_now_secs())?;
    let ca_pem = ca_mat.cert_pem.into_bytes();
    let mut serial = 100u64;
    let mut sign_leaf = |role: PeerRole, node_id: &str| -> Result<(Vec<u8>, Vec<u8>)> {
        let kp = generate_keypair_and_pop(|_| b"wave25-pop".to_vec())?;
        serial += 1;
        let dns = ["localhost".to_owned()];
        let ips = [IpAddr::V4(Ipv4Addr::LOCALHOST)];
        let signed = ca.sign_leaf(&LeafCertSpec {
            serial,
            role,
            node_id,
            dns_names: &dns,
            ip_addrs: &ips,
            pubkey_sec1: &kp.pubkey_sec1,
            now_unix_secs: unix_now_secs(),
            ttl_secs: 3600,
        })?;
        Ok((signed.cert_pem.into_bytes(), kp.key_pem.as_bytes().to_vec()))
    };

    let (ctrl_cert, ctrl_key) = sign_leaf(PeerRole::Controller, "ctrl-1")?;
    let (agent_cert, agent_key) = sign_leaf(PeerRole::Agent, "agent-1")?;
    let (console_cert, console_key) = sign_leaf(PeerRole::Console, "console-wave25")?;
    let pki_dir = dir.path().join("pki");
    std::fs::create_dir_all(&pki_dir)?;
    std::fs::write(pki_dir.join("ca.crt"), &ca_pem)?;
    std::fs::write(pki_dir.join("tls.crt"), &console_cert)?;
    std::fs::write(pki_dir.join("tls.key"), &console_key)?;

    let objects = Arc::new(MemObjects::default());
    let reg_objects = Arc::new(MemObjects::default());
    let web_state = Arc::new(MemState::default());
    let registry_state = Arc::new(MemState::default());
    registry_state.save("control", br#"{"version":1,"uploads":0,"bytes":0}"#)?;
    let catalog = Arc::new(MemCatalog {
        buckets: Mutex::new(vec![
            Container {
                kind: ContainerKind::Bucket,
                id: "bucket-a".into(),
                name: "bucket-a".into(),
                dataset: 11,
                slot: 1,
                revision: 1,
                read_only: false,
            },
            Container {
                kind: ContainerKind::Bucket,
                id: "bucket-b".into(),
                name: "bucket-b".into(),
                dataset: 12,
                slot: 2,
                revision: 1,
                read_only: false,
            },
            Container {
                kind: ContainerKind::Share,
                id: "share-a".into(),
                name: "share-a".into(),
                dataset: 21,
                slot: 3,
                revision: 1,
                read_only: false,
            },
            Container {
                kind: ContainerKind::Share,
                id: "share-b".into(),
                name: "share-b".into(),
                dataset: 22,
                slot: 4,
                revision: 1,
                read_only: false,
            },
        ]),
    });
    objects.put_object_bytes(
        DatasetId(11),
        "hello.txt",
        b"wave25-s3-object",
        ObjectCondition::Any,
        b"",
    )?;
    objects.put_object_bytes(
        DatasetId(21),
        "notes/v1.txt",
        b"wave25-file-body",
        ObjectCondition::Any,
        b"",
    )?;

    struct Wave25FilesService {
        dataset: u64,
        attrs: BTreeMap<u64, FileAttributes>,
        dirs: Mutex<BTreeMap<(u64, String), u64>>,
    }

    impl Wave25FilesService {
        fn new(dataset: u64) -> Self {
            let mk = |inode: u64, kind: FileKind, size: u64| FileAttributes {
                inode,
                generation: 1,
                kind,
                size,
                mode: 0o644,
                uid: 0,
                gid: 0,
                nlink: 1,
                change: 1,
                atime: FileTime::default(),
                mtime: FileTime {
                    seconds: 1_700_000_000,
                    nanos: 0,
                },
                ctime: FileTime::default(),
                exclusive_verifier: None,
            };
            let mut attrs = BTreeMap::new();
            attrs.insert(1, mk(1, FileKind::Directory, 0));
            attrs.insert(2, mk(2, FileKind::Directory, 0));
            attrs.insert(3, mk(3, FileKind::File, 16));
            let mut dirs = BTreeMap::new();
            dirs.insert((1, "notes".into()), 2);
            dirs.insert((2, "v1.txt".into()), 3);
            Self {
                dataset,
                attrs,
                dirs: Mutex::new(dirs),
            }
        }
    }

    impl FilesMetaPort for Wave25FilesService {
        fn export_info(&self) -> FilesResult<FilesExportInfo> {
            Ok(FilesExportInfo {
                export_id: [2; 16],
                root: 1,
                dataset: self.dataset,
                write_batch_limit: None,
            })
        }
        fn getattr(&self, inode: u64) -> FilesResult<FileAttributes> {
            self.attrs.get(&inode).cloned().ok_or(FilesError::NotFound)
        }
        fn lookup(&self, directory: u64, name: &str) -> FilesResult<u64> {
            self.dirs
                .lock()
                .unwrap()
                .get(&(directory, name.to_owned()))
                .copied()
                .ok_or(FilesError::NotFound)
        }
        fn parent(&self, _inode: u64) -> FilesResult<u64> {
            Err(FilesError::NotFound)
        }
        fn readdir(&self, _dir: u64, _after: u64, _limit: usize) -> FilesResult<DirPage> {
            Ok(DirPage {
                entries: Vec::new(),
                eof: true,
            })
        }
        fn readdir_names(
            &self,
            _dir: u64,
            _after: Option<&str>,
            _limit: usize,
        ) -> FilesResult<DirPage> {
            Ok(DirPage {
                entries: Vec::new(),
                eof: true,
            })
        }
        fn create(
            &self,
            _: u64,
            _: &str,
            _: FileKind,
            _: &FileSetAttributes,
            _: Option<[u8; 8]>,
        ) -> FilesResult<u64> {
            Err(FilesError::ReadOnly)
        }
        fn remove(&self, _: u64, _: &str) -> FilesResult<()> {
            Err(FilesError::ReadOnly)
        }
        fn remove_checked(&self, _: u64, _: &str, _: EntryCondition) -> FilesResult<()> {
            Err(FilesError::ReadOnly)
        }
        fn rename(&self, _: u64, _: &str, _: u64, _: &str) -> FilesResult<()> {
            Err(FilesError::ReadOnly)
        }
        fn rename_checked(
            &self,
            from_dir: u64,
            from_name: &str,
            to_dir: u64,
            to_name: &str,
            _from_cond: EntryCondition,
            _to_cond: EntryCondition,
        ) -> FilesResult<()> {
            let mut g = self.dirs.lock().unwrap();
            let inode = g
                .remove(&(from_dir, from_name.to_owned()))
                .ok_or(FilesError::NotFound)?;
            g.insert((to_dir, to_name.to_owned()), inode);
            Ok(())
        }
        fn setattr(&self, _: u64, _: &FileSetAttributes) -> FilesResult<()> {
            Err(FilesError::ReadOnly)
        }
        fn readlink(&self, _: u64) -> FilesResult<String> {
            Err(FilesError::NotFound)
        }
        fn link(&self, _: u64, _: u64, _: &str) -> FilesResult<()> {
            Err(FilesError::ReadOnly)
        }
        fn open(&self, _: u64) -> FilesResult<()> {
            Ok(())
        }
        fn close(&self, _: u64) -> FilesResult<()> {
            Ok(())
        }
    }

    impl FilesIoPort for Wave25FilesService {
        fn commit(&self, _: u64, _: u64, _: u32) -> FilesResult<()> {
            Err(FilesError::ReadOnly)
        }
        fn read(&self, _: u64, _: u64, _: &mut [u8]) -> FilesResult<usize> {
            Err(FilesError::NotFound)
        }
        fn read_version(&self, _: u64, _: u64, _: u64, _: u64, _: &mut [u8]) -> FilesResult<usize> {
            Err(FilesError::NotFound)
        }
        fn write(&self, _: u64, _: u64, _: &[u8]) -> FilesResult<usize> {
            Err(FilesError::ReadOnly)
        }
        fn write_checked(&self, _: u64, _: u64, _: u64, _: u64, _: &[u8]) -> FilesResult<usize> {
            Err(FilesError::ReadOnly)
        }
        fn replace_file(
            &self,
            _: u64,
            _: &str,
            _: EntryCondition,
            _: &[u8],
            _: Option<&[contracts::FileProperty]>,
            _: &mut dyn Read,
        ) -> FilesResult<FileAttributes> {
            Err(FilesError::ReadOnly)
        }
        fn write_group(&self, _: &[WriteOp]) -> std::result::Result<Vec<usize>, WriteGroupError> {
            Err(WriteGroupError::Failed {
                error: FilesError::ReadOnly,
            })
        }
    }

    impl FilesPropertyPort for Wave25FilesService {
        fn properties_get(&self, _: u64) -> FilesResult<Vec<contracts::FileProperty>> {
            Ok(Vec::new())
        }
        fn properties_patch(
            &self,
            _: u64,
            _: &str,
            _: EntryCondition,
            _: &[PropertyChange],
        ) -> FilesResult<FileAttributes> {
            Err(FilesError::ReadOnly)
        }
        fn metadata_for_version(
            &self,
            _: u64,
            _: u64,
            _: u64,
        ) -> FilesResult<(Option<[u8; 32]>, Vec<u8>)> {
            Err(FilesError::NotFound)
        }
    }

    impl FilesTreePort for Wave25FilesService {
        fn tree_epoch(&self) -> FilesResult<u64> {
            Ok(1)
        }
        fn tree_edit(&self, _: &TreeEditRequest, _: &AtomicBool) -> FilesResult<FileAttributes> {
            Err(FilesError::ReadOnly)
        }
    }

    let files_svc = Arc::new(Wave25FilesService::new(21));

    let group1 = ReplicaGroupId([1; 16]);
    let rep1 = ReplicaId([1; 16]);
    let table_state = Arc::new(Mutex::new(Wave25TableState {
        next_table_id: 1,
        ..Default::default()
    }));
    let table_svc = Arc::new(Wave25TableService {
        state: table_state.clone(),
        group_id: group1,
    });
    let agent = Arc::new(MockPhase6Agent::new("127.0.0.1:7000".into()));

    let mut agent_cfg = ServerConfig::mtls(SocketAddr::from((IpAddr::V4(Ipv4Addr::LOCALHOST), 0)));
    agent_cfg.allow_console_admin = true;
    let agent_services = MultiplexServices::default()
        .with_objects(
            ObjectServices::scoped()
                .with_scope("user", objects.clone())
                .with_scope(
                    "tenant:web-multipart-parts",
                    Arc::new(MemObjects::default()),
                )
                .with_scope("protocol:registry", reg_objects.clone()),
        )
        .with_state(
            StateServices::new()
                .with_namespace("identity", Arc::new(MemState::default()))
                .with_namespace("web-multipart", web_state.clone())
                .with_namespace("registry", registry_state)
                .with_namespace("branches", Arc::new(MemState::default()))
                .with_namespace("projections", Arc::new(MemState::default()))
                .with_namespace("autorag", Arc::new(MemState::default())),
        )
        .with_catalog(CatalogServices::new(catalog))
        .with_files(FilesServices::single(files_svc.clone()))
        .with_agent_admin(agent)
        .with_table(
            TableServices::new(table_svc.clone())
                .with_vector(table_svc.clone())
                .with_directory(table_svc.clone())
                .with_stream(table_svc),
        );
    let agent_srv =
        start_multiplex_tls(agent_cfg, agent_services, &agent_cert, &agent_key, &ca_pem)?;
    let agent_addr = agent_srv.address();

    let webhook_hits = Arc::new(Mutex::new(Vec::new()));
    let (webhook_addr, _webhook_handle) = start_mock_webhook_server(webhook_hits).await;
    let hook_target_url = format!("http://{webhook_addr}/hook");

    let hooks_store = Arc::new(Mutex::new(vec![HookConfig {
        id: "admin-global-hook".into(),
        name: "Admin Global Hook".into(),
        preset: HookTargetPreset::Webhook,
        url: hook_target_url.clone(),
        secret_masked: None,
        enabled: true,
        dedup_window_secs: 0,
        filter: Default::default(),
    }]));
    let dlq_store = Arc::new(Mutex::new(vec![HookDlqEntry {
        entry_id: "dlq-admin".into(),
        hook_id: "admin-global-hook".into(),
        event: CloudEvent::new(
            "evt-admin",
            "gamja/ctrl",
            "cluster.degraded",
            1_700_000_000_000,
            "cluster:main",
            EventSeverity::Warning,
            serde_json::json!({}),
        ),
        attempts: 3,
        last_error: "500".into(),
        last_http_status: Some(500),
        failed_at_ms: 1_700_000_000_100,
    }]));

    let agents_list = vec![AgentRecord {
        replica_id: rep1,
        pool_id: "pool-a".into(),
        node_id: "agent-1".into(),
        rack: "rack-1".into(),
        rpc_addr: agent_addr.to_string(),
        metrics_addr: None,
        role: ReplicaRole::Primary,
        node_state: contracts::agent::NodeState::Active,
        last_heartbeat_ms: 1,
        last_status: None,
        zone: None,
        media_class: None,
        tier_role: None,
        labels: Default::default(),
        primary_affinity: None,
    }];
    let groups_list = vec![ReplicaGroupRecord {
        group_id: group1,
        leader_replica: rep1,
        term: AuthorityTerm(1),
        members: vec![rep1],
        erasure: None,
        last_promotion_ms: 1,
        sub_quorum_fail_closed: false,
    }];

    let auth_cfg_store = Arc::new(Mutex::new(contracts::ops::ExternalAuthConfig::default()));
    let ts_ctrl = table_state.clone();
    let hooks_c = hooks_store.clone();
    let dlq_c = dlq_store.clone();
    let auth_c = auth_cfg_store.clone();
    let shield_store = Arc::new(Mutex::new(contracts::security_shield::ShieldStatusReply {
        policy: contracts::security_shield::ShieldPolicy::default(),
        active_worm_locks: Vec::new(),
        quarantined_principals: Vec::new(),
        suspected_alerts_total: 0,
    }));
    let shield_c = shield_store.clone();
    let ctrl_handler: Arc<ControllerHandler> = Arc::new(move |req| {
        let agents = agents_list.clone();
        let groups = groups_list.clone();
        let ts = ts_ctrl.clone();
        let hooks = hooks_c.clone();
        let dlq = dlq_c.clone();
        let auth_cfg = auth_c.clone();
        let shield = shield_c.clone();
        Box::pin(async move {
            match req.path.as_str() {
                "/v1/ctrl/discover" => {
                    let _parsed: DiscoverRequest = serde_json::from_slice(&req.body).unwrap();
                    ControllerHttpResponse::json(
                        200,
                        serde_json::to_vec(&DiscoverReply {
                            revision: 1,
                            leader_id: rep1,
                            leader_addr: "https://127.0.0.1:7443".into(),
                            controller_seeds: vec![],
                            agents,
                            replica_groups: groups,
                        })
                        .unwrap(),
                    )
                }
                "/v1/ctrl/cluster/snapshot" => ControllerHttpResponse::json(
                    200,
                    serde_json::to_vec(&ClusterSnapshot {
                        cluster_id: "wave25-cluster".into(),
                        revision: 1,
                        term: AuthorityTerm(1),
                        committed_order: 1,
                        applied_order: 1,
                        leader_id: rep1,
                        leader_addr: "https://127.0.0.1:7443".into(),
                        quorum_size: 1,
                        controllers: Vec::new(),
                        agents,
                        replica_groups: groups,
                        ca_sha256_pin: [0u8; 32],
                        active_join_tokens: 0,
                        issued_certs_count: 3,
                        audit_head_seq: 1,
                        audit_head_hash: [0u8; 32],
                        captured_at_ms: 1_700_000_000_000,
                    })
                    .unwrap(),
                ),
                "/v1/ctrl/tables/create" => {
                    let mut parsed: CreateTableRequest = serde_json::from_slice(&req.body).unwrap();
                    let mut g = ts.lock().unwrap();
                    let tid = TableId(g.next_table_id);
                    g.next_table_id += 1;
                    parsed.schema.id = tid;
                    g.tables_by_name
                        .insert(parsed.schema.name.clone(), parsed.schema.clone());
                    g.tables_by_id.insert(tid.0, parsed.schema.clone());
                    let directory = PartitionDirectorySnapshot {
                        table_id: tid,
                        epoch: 1,
                        partitions: vec![PartitionRange {
                            id: PartitionId(1),
                            table_id: tid,
                            start_key: Vec::new(),
                            end_key: None,
                            group_id: group1,
                            epoch: 1,
                        }],
                    };
                    ControllerHttpResponse::json(
                        200,
                        serde_json::to_vec(&CreateTableReply {
                            schema: parsed.schema,
                            directory,
                        })
                        .unwrap(),
                    )
                }
                "/v1/ctrl/tables/describe" => {
                    let parsed: DescribeTableRequest = serde_json::from_slice(&req.body).unwrap();
                    let g = ts.lock().unwrap();
                    let found = parsed
                        .table_id
                        .and_then(|id| g.tables_by_id.get(&id.0).cloned())
                        .or_else(|| {
                            parsed
                                .table_name
                                .as_deref()
                                .and_then(|n| g.tables_by_name.get(n).cloned())
                        });
                    match found {
                        Some(schema) => ControllerHttpResponse::json(
                            200,
                            serde_json::to_vec(&DescribeTableReply {
                                directory: PartitionDirectorySnapshot {
                                    table_id: schema.id,
                                    epoch: 1,
                                    partitions: vec![PartitionRange {
                                        id: PartitionId(1),
                                        table_id: schema.id,
                                        start_key: Vec::new(),
                                        end_key: None,
                                        group_id: group1,
                                        epoch: 1,
                                    }],
                                },
                                schema,
                            })
                            .unwrap(),
                        ),
                        None => {
                            ControllerHttpResponse::json(404, b"{\"error\":\"not found\"}".to_vec())
                        }
                    }
                }
                "/v1/ctrl/tables/list" => {
                    let _parsed: ListTablesRequest = serde_json::from_slice(&req.body).unwrap();
                    let g = ts.lock().unwrap();
                    ControllerHttpResponse::json(
                        200,
                        serde_json::to_vec(&ListTablesReply {
                            tables: g.tables_by_name.values().cloned().collect(),
                            last_evaluated_table_name: None,
                        })
                        .unwrap(),
                    )
                }
                "/v1/ctrl/tables/delete" => {
                    let parsed: DeleteTableRequest = serde_json::from_slice(&req.body).unwrap();
                    let mut g = ts.lock().unwrap();
                    let removed = parsed
                        .table_name
                        .as_deref()
                        .and_then(|n| g.tables_by_name.remove(n))
                        .or_else(|| parsed.table_id.and_then(|id| g.tables_by_id.remove(&id.0)));
                    match removed {
                        Some(schema) => {
                            g.tables_by_id.remove(&schema.id.0);
                            g.tables_by_name.remove(&schema.name);
                            g.items.remove(&schema.id.0);
                            ControllerHttpResponse::json(
                                200,
                                serde_json::to_vec(&DeleteTableReply {
                                    deleted: true,
                                    table_id: schema.id,
                                    table_name: schema.name,
                                })
                                .unwrap(),
                            )
                        }
                        None => {
                            ControllerHttpResponse::json(404, b"{\"error\":\"not found\"}".to_vec())
                        }
                    }
                }
                "/v1/ctrl/tables/directory" => {
                    let parsed: TableDirectoryRequest = serde_json::from_slice(&req.body).unwrap();
                    let tid = parsed.table_id.unwrap_or(TableId(1));
                    ControllerHttpResponse::json(
                        200,
                        serde_json::to_vec(&PartitionDirectorySnapshot {
                            table_id: tid,
                            epoch: 1,
                            partitions: vec![PartitionRange {
                                id: PartitionId(1),
                                table_id: tid,
                                start_key: Vec::new(),
                                end_key: None,
                                group_id: group1,
                                epoch: 1,
                            }],
                        })
                        .unwrap(),
                    )
                }
                "/v1/ctrl/hooks/list" => ControllerHttpResponse::json(
                    200,
                    serde_json::to_vec(&*hooks.lock().unwrap()).unwrap(),
                ),
                "/v1/ctrl/hooks/upsert" => {
                    let up: HookUpsertRequest = serde_json::from_slice(&req.body).unwrap();
                    let cfg = HookConfig {
                        id: up.id.clone(),
                        name: up.name,
                        preset: up.preset,
                        url: up.url,
                        secret_masked: up.secret.as_ref().map(|_| "****".to_owned()),
                        enabled: up.enabled,
                        dedup_window_secs: up.dedup_window_secs,
                        filter: up.filter,
                    };
                    let mut g = hooks.lock().unwrap();
                    if let Some(pos) = g.iter().position(|h| h.id == cfg.id) {
                        g[pos] = cfg.clone();
                    } else {
                        g.push(cfg.clone());
                    }
                    ControllerHttpResponse::json(200, serde_json::to_vec(&cfg).unwrap())
                }
                "/v1/ctrl/hooks/delete" => {
                    let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                    let hook_id = v["hook_id"].as_str().unwrap_or("");
                    hooks.lock().unwrap().retain(|h| h.id != hook_id);
                    ControllerHttpResponse::json(200, b"{\"deleted\":true}".to_vec())
                }
                "/v1/ctrl/hooks/dlq/list" => ControllerHttpResponse::json(
                    200,
                    serde_json::to_vec(&*dlq.lock().unwrap()).unwrap(),
                ),
                "/v1/ctrl/hooks/dlq/replay" => {
                    let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                    let entry_id = v["entry_id"].as_str().unwrap_or("");
                    let mut g = dlq.lock().unwrap();
                    let pos = g.iter().position(|e| e.entry_id == entry_id);
                    match pos {
                        Some(idx) => {
                            let entry = g.remove(idx);
                            let rec = HookDeliveryRecord {
                                delivery_id: format!("deliv-{}", entry.entry_id),
                                hook_id: entry.hook_id,
                                event_id: entry.event.id,
                                event_type: entry.event.event_type,
                                status: HookDeliveryStatus::Delivered,
                                attempt: entry.attempts + 1,
                                http_status: Some(200),
                                error: None,
                                updated_at_ms: 1_700_000_005_000,
                            };
                            ControllerHttpResponse::json(200, serde_json::to_vec(&rec).unwrap())
                        }
                        None => {
                            ControllerHttpResponse::json(404, b"{\"error\":\"not found\"}".to_vec())
                        }
                    }
                }
                "/v1/ctrl/ops/quotas/list" => ControllerHttpResponse::json(
                    200,
                    serde_json::to_vec(&vec![TenantQuota {
                        tenant_id: "bucket-a".into(),
                        soft_bytes: 1_000_000,
                        hard_bytes: 2_000_000,
                        max_iops: 1000,
                        max_bandwidth_bps: 10_000_000,
                        warn_at_pct: 80,
                    }])
                    .unwrap(),
                ),
                "/v1/ctrl/ops/ilm/list" => ControllerHttpResponse::json(
                    200,
                    serde_json::to_vec(&vec![IlmPolicy {
                        policy_id: "ilm-a".into(),
                        dataset: "bucket-a".into(),
                        rules: vec![IlmRule {
                            id: "expire-logs".into(),
                            prefix: "logs/".into(),
                            action: IlmAction::Expire { after_days: 30 },
                            enabled: true,
                        }],
                        updated_at_ms: 1_700_000_000_000,
                    }])
                    .unwrap(),
                ),
                "/v1/ctrl/ops/auth/get" => ControllerHttpResponse::json(
                    200,
                    serde_json::to_vec(&*auth_cfg.lock().unwrap()).unwrap(),
                ),
                "/v1/ctrl/ops/auth/upsert" => {
                    let up: contracts::ops::ExternalAuthUpsertReq =
                        serde_json::from_slice(&req.body).unwrap();
                    let cfg = contracts::ops::ExternalAuthConfig {
                        oidc: contracts::ops::OidcExternalAuthConfig {
                            enabled: up.oidc.enabled,
                            preset: up.oidc.preset,
                            issuer_url: up.oidc.issuer_url.clone(),
                            client_id: up.oidc.client_id.clone(),
                            client_secret_masked: up
                                .oidc
                                .client_secret
                                .as_ref()
                                .map(|_| "****".to_owned()),
                            admin_claim: up.oidc.admin_claim.clone(),
                            admin_value: up.oidc.admin_value.clone(),
                        },
                        workload_oidc_issuers: up
                            .workload_oidc_issuers
                            .iter()
                            .map(contracts::ops::WorkloadOidcIssuerConfig::normalized)
                            .collect(),
                        updated_at_ms: 1_700_000_000_000,
                        ..Default::default()
                    };
                    *auth_cfg.lock().unwrap() = cfg.clone();
                    ControllerHttpResponse::json(200, serde_json::to_vec(&cfg).unwrap())
                }
                "/v1/ctrl/ops/shield/status" => ControllerHttpResponse::json(
                    200,
                    serde_json::to_vec(&*shield.lock().unwrap()).unwrap(),
                ),
                "/v1/ctrl/ops/shield/policy" => {
                    let pol: contracts::security_shield::ShieldPolicy =
                        serde_json::from_slice(&req.body).unwrap();
                    shield.lock().unwrap().policy = pol.clone();
                    ControllerHttpResponse::json(200, serde_json::to_vec(&pol).unwrap())
                }
                "/v1/ctrl/ops/shield/worm/seal" => {
                    let seal: transport::SealWormRequest =
                        serde_json::from_slice(&req.body).unwrap();
                    let now_ms = 1_700_000_100_000u64;
                    let lock = contracts::security_shield::WormLockRecord {
                        lock_id: seal.lock_id.unwrap_or_else(|| {
                            format!("worm-{}-{}", seal.base_generation, seal.snapshot_id)
                        }),
                        scope: seal.scope,
                        snapshot_id: seal.snapshot_id,
                        branch_id: seal.branch_id,
                        base_generation: seal.base_generation,
                        retain_until_ms: seal
                            .retain_until_ms
                            .unwrap_or_else(|| now_ms + seal.retain_secs * 1_000),
                        sealed_at_ms: seal.sealed_at_ms.unwrap_or(now_ms),
                        reason: seal.reason,
                        principal_id: seal.principal_id,
                        sealed_by: seal.sealed_by.unwrap_or_else(|| "console".into()),
                    };
                    shield.lock().unwrap().active_worm_locks.push(lock.clone());
                    ControllerHttpResponse::json(200, serde_json::to_vec(&lock).unwrap())
                }
                "/v1/ctrl/ops/shield/worm/restore" => {
                    let rst: transport::RestoreWormRequest =
                        serde_json::from_slice(&req.body).unwrap();
                    let g = shield.lock().unwrap();
                    let lock = g
                        .active_worm_locks
                        .iter()
                        .find(|l| l.lock_id == rst.lock_id)
                        .cloned();
                    match lock {
                        Some(lock) => {
                            let reply = transport::RestoreWormReply {
                                restored: true,
                                target_scope: rst
                                    .target_scope
                                    .unwrap_or_else(|| lock.scope.clone()),
                                target_generation: rst
                                    .target_generation
                                    .unwrap_or(lock.base_generation),
                                lock,
                                restored_at_ms: 1_700_000_200_000,
                            };
                            ControllerHttpResponse::json(200, serde_json::to_vec(&reply).unwrap())
                        }
                        None => {
                            ControllerHttpResponse::json(404, b"{\"error\":\"not found\"}".to_vec())
                        }
                    }
                }
                "/v1/ctrl/ops/shield/quarantine" => {
                    let q: transport::QuarantineRequest =
                        serde_json::from_slice(&req.body).unwrap();
                    let rec = contracts::security_shield::QuarantinedPrincipal {
                        principal_id: q.principal_id,
                        reason: q.reason,
                        incident_id: q.incident_id.unwrap_or_else(|| "inc-console-1".into()),
                        worm_lock_id: q.worm_lock_id,
                        quarantined_at_ms: 1_700_000_150_000,
                        quarantined_by: q.quarantined_by.unwrap_or_else(|| "console".into()),
                    };
                    let mut g = shield.lock().unwrap();
                    g.quarantined_principals
                        .retain(|p| p.principal_id != rec.principal_id);
                    g.quarantined_principals.push(rec.clone());
                    ControllerHttpResponse::json(200, serde_json::to_vec(&rec).unwrap())
                }
                "/v1/ctrl/ops/shield/unquarantine" => {
                    let u: transport::UnquarantineRequest =
                        serde_json::from_slice(&req.body).unwrap();
                    let mut g = shield.lock().unwrap();
                    if let Some(pos) = g
                        .quarantined_principals
                        .iter()
                        .position(|p| p.principal_id == u.principal_id)
                    {
                        let principal = g.quarantined_principals.remove(pos);
                        let reply = transport::UnquarantineReply {
                            unquarantined: true,
                            principal,
                        };
                        ControllerHttpResponse::json(200, serde_json::to_vec(&reply).unwrap())
                    } else {
                        ControllerHttpResponse::json(404, b"{\"error\":\"not found\"}".to_vec())
                    }
                }
                other => ControllerHttpResponse::json(
                    404,
                    format!("{{\"error\":\"{other}\"}}").into_bytes(),
                ),
            }
        })
    });

    let ctrl_srv = start_controller_tls(
        ServerConfig::mtls(SocketAddr::from((IpAddr::V4(Ipv4Addr::LOCALHOST), 0))),
        MultiplexServices::default().with_controller_api(ctrl_handler),
        &ctrl_cert,
        &ctrl_key,
        &ca_pem,
    )?;

    let idp_mode = Arc::new(Mutex::new(MockOidcMode {
        sub: "tenant-a".into(),
        gamja_role: "team-a".into(),
        nonce: None,
    }));
    let (issuer, idp_handle) = start_mock_oidc_idp(idp_mode.clone()).await;

    let bind: SocketAddr = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap()
    };
    let origin = format!("http://{bind}");
    let policy_csv = "\
g, gamja_role:team-a, role:team-a
p, role:team-a, buckets, get, bucket-a, allow
p, role:team-a, objects, *, bucket-a/*, allow
p, role:team-a, shares, get, share-a, allow
p, role:team-a, files, *, share-a/*, allow
p, role:team-a, registry, push, team-a/*, allow
p, role:team-a, tables, *, team_a_*, allow
g, gamja_role:team-b, role:team-b
p, role:team-b, buckets, get, bucket-b, allow
p, role:team-b, objects, *, bucket-b/*, allow
p, role:team-b, shares, get, share-b, allow
p, role:team-b, files, *, share-b/*, allow
p, role:team-b, registry, push, team-b/*, allow
p, role:team-b, tables, *, team_b_*, allow
"
    .to_owned();

    let cfg = ConsoleConfig {
        bind,
        metrics_bind: None,
        public_origin: origin.clone(),
        allow_insecure_loopback: true,
        upload_work_directory: dir.path().join("uploads"),
        interval_seconds: 1,
        allow_direct_admin: true,
        s3_endpoint: Some("https://s3.wave25.test".into()),
        table_endpoint: Some("https://table.wave25.test".into()),
        registry_endpoint: Some("https://registry.wave25.test".into()),
        registry_roles: vec![gamja_console::config::RegistryRole {
            name: "wave25-users".into(),
            enabled: true,
            allow_any_authenticated: true,
            subjects_any: Vec::new(),
            groups_any: Vec::new(),
            roles_any: Vec::new(),
            catalog: true,
            repositories: vec![gamja_console::config::RepositoryGrant {
                repository: "*".into(),
                pull: true,
                push: true,
                delete: false,
            }],
        }],
        webdav_endpoint: Some("https://webdav.wave25.test".into()),
        nfs_public_port: 2049,
        auth: AuthSettings {
            bootstrap_admin_password: Some("wave25-admin-password-123".into()),
            rbac: Some(auth::rbac::Settings {
                scopes: vec!["gamja_role".into()],
                default_role: None,
                policy_csv,
            }),
            ..Default::default()
        },
        bootstrap: Some(BootstrapSettings {
            controller_seeds: vec![format!("https://{}", ctrl_srv.address())],
            join_token: None,
            pki_dir: Some(pki_dir),
            node_id: Some("console-wave25".into()),
            agent_addr: None,
            tls_dir: None,
            agent_token: None,
            agent_token_file: None,
        }),
        ..Default::default()
    };

    let node = ConsoleNode::start(cfg).await.expect("ConsoleNode::start");
    let admin_client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // Admin enables live OIDC against mock IdP.
    let admin_login = admin_client
        .post(format!("{origin}/auth/local/login"))
        .header("Origin", &origin)
        .json(&serde_json::json!({
            "username": "admin",
            "password": "wave25-admin-password-123"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(admin_login.status(), 200);
    let admin_cookie = admin_login.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let admin_sess: serde_json::Value = admin_login.json().await.unwrap();
    let admin_csrf = admin_sess["csrf_token"].as_str().unwrap().to_owned();

    let put_oidc = admin_client
        .put(format!("{origin}/console/api/admin/auth/config"))
        .header("Cookie", &admin_cookie)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &admin_csrf)
        .json(&serde_json::json!({
            "oidc": {
                "enabled": true,
                "preset": "custom",
                "issuer_url": issuer,
                "client_id": "console-client",
                "client_secret": "oidc-wave25-secret",
                "admin_claim": "gamja_role",
                "admin_value": "cluster-admin"
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(put_oidc.status(), 200);

    // Log in Tenant A and Tenant B (both non-admin).
    let (client_a, cookie_a, sess_a) = login_via_oidc_flow(&origin).await;
    assert_eq!(sess_a["is_admin"], false);
    let csrf_a = sess_a["csrf_token"].as_str().unwrap().to_owned();
    let principal_a = sess_a["principal"].as_str().unwrap().to_owned();

    {
        let mut m = idp_mode.lock().unwrap();
        m.sub = "tenant-b".into();
        m.gamja_role = "team-b".into();
    }
    let (client_b, cookie_b, sess_b) = login_via_oidc_flow(&origin).await;
    assert_eq!(sess_b["is_admin"], false);
    let csrf_b = sess_b["csrf_token"].as_str().unwrap().to_owned();
    let principal_b = sess_b["principal"].as_str().unwrap().to_owned();

    // Seed tenant-scoped block volumes in MemState("web-multipart") and tenant DLQ entries.
    web_state.save(
        "cu/volumes/vol-a",
        serde_json::to_vec(&serde_json::json!({
            "id": "vol-a",
            "namespace": principal_a,
            "capacity_bytes": 10_737_418_240u64,
            "used_bytes": 1_073_741_824u64,
            "tier": "nvme",
            "storage_class": "gamja-nvme",
            "mount_state": "Attached",
            "attached_node": "worker-1",
            "owner": principal_a,
            "generation": 1
        }))
        .unwrap()
        .as_slice(),
    )?;
    web_state.save(
        "cu/volumes/vol-b",
        serde_json::to_vec(&serde_json::json!({
            "id": "vol-b",
            "namespace": principal_b,
            "capacity_bytes": 21_474_836_480u64,
            "used_bytes": 0u64,
            "tier": "hdd",
            "storage_class": "gamja-hdd",
            "mount_state": "Detached",
            "owner": principal_b,
            "generation": 1
        }))
        .unwrap()
        .as_slice(),
    )?;
    {
        let mut dlq = dlq_store.lock().unwrap();
        dlq.push(HookDlqEntry {
            entry_id: "dlq-a".into(),
            hook_id: format!("u.{}.hook-a", principal_hook_tag(&principal_a)),
            event: CloudEvent::new(
                "evt-a",
                "gamja/s3",
                "object.created",
                1_700_000_001_000,
                "bucket-a/hello.txt",
                EventSeverity::Info,
                serde_json::json!({}),
            ),
            attempts: 2,
            last_error: "502".into(),
            last_http_status: Some(502),
            failed_at_ms: 1_700_000_001_500,
        });
        dlq.push(HookDlqEntry {
            entry_id: "dlq-b".into(),
            hook_id: format!("u.{}.hook-b", principal_hook_tag(&principal_b)),
            event: CloudEvent::new(
                "evt-b",
                "gamja/s3",
                "object.created",
                1_700_000_002_000,
                "bucket-b/secret.txt",
                EventSeverity::Info,
                serde_json::json!({}),
            ),
            attempts: 2,
            last_error: "502".into(),
            last_http_status: Some(502),
            failed_at_ms: 1_700_000_002_500,
        });
    }

    // 1. Unauthenticated requests must return 401.
    for path in [
        "/console/api/user/endpoints",
        "/console/api/user/tables",
        "/console/api/user/volumes",
        "/console/api/user/webhooks",
        "/console/api/user/webhooks/dlq",
    ] {
        let r = client_a
            .get(format!("{origin}{path}"))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 401, "GET {path} without cookie must 401");
    }
    let unauth_post = client_a
        .post(format!("{origin}/console/api/user/sts/credentials"))
        .json(&serde_json::json!({ "duration_secs": 3600, "scope": "all" }))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_post.status(), 401);

    // 2. Missing CSRF / Origin on POST must return 401 or 403.
    let no_csrf = client_a
        .post(format!("{origin}/console/api/user/sts/credentials"))
        .header("Cookie", &cookie_a)
        .header("Origin", &origin)
        .json(&serde_json::json!({ "duration_secs": 3600, "scope": "all" }))
        .send()
        .await
        .unwrap();
    assert!(matches!(no_csrf.status().as_u16(), 401 | 403));

    let bad_origin = client_a
        .post(format!("{origin}/console/api/user/webhooks"))
        .header("Cookie", &cookie_a)
        .header("Origin", "https://evil.example.com")
        .header("X-CSRF-Token", &csrf_a)
        .json(&serde_json::json!({}))
        .send()
        .await
        .unwrap();
    assert!(matches!(bad_origin.status().as_u16(), 401 | 403));

    // 3. Tenant A vs Tenant B isolation on Webhooks + DLQ + Buckets + Volumes.
    // 3a. Non-admin rejecting admin-only filter (`cluster.*`) and forged `u.` ID prefix.
    let admin_filter_reject = client_a
        .post(format!("{origin}/console/api/user/webhooks"))
        .header("Cookie", &cookie_a)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &csrf_a)
        .json(&serde_json::json!({
            "id": "bad-hook",
            "name": "Bad Hook",
            "url": hook_target_url,
            "enabled": true,
            "filter": { "event_types": ["cluster.degraded"] }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(admin_filter_reject.status(), 403);

    let forged_prefix = client_a
        .post(format!("{origin}/console/api/user/webhooks"))
        .header("Cookie", &cookie_a)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &csrf_a)
        .json(&serde_json::json!({
            "id": "u.deadbeef.forged",
            "name": "Forged",
            "url": hook_target_url,
            "enabled": true,
            "filter": { "event_types": ["object.created"] }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(forged_prefix.status(), 403);

    // Tenant A creates hook-a, Tenant B creates hook-b; each lists only its own.
    let create_hook_a = client_a
        .post(format!("{origin}/console/api/user/webhooks"))
        .header("Cookie", &cookie_a)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &csrf_a)
        .json(&serde_json::json!({
            "id": "hook-a",
            "name": "Tenant A Hook",
            "url": hook_target_url,
            "enabled": true,
            "filter": { "event_types": ["object.*"] }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_hook_a.status(), 200);
    assert_eq!(
        create_hook_a.json::<serde_json::Value>().await.unwrap()["id"],
        "hook-a"
    );

    let create_hook_b = client_b
        .post(format!("{origin}/console/api/user/webhooks"))
        .header("Cookie", &cookie_b)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &csrf_b)
        .json(&serde_json::json!({
            "id": "hook-b",
            "name": "Tenant B Hook",
            "url": hook_target_url,
            "enabled": true,
            "filter": { "event_types": ["object.*"] }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_hook_b.status(), 200);

    let hooks_resp: serde_json::Value = client_a
        .get(format!("{origin}/console/api/user/webhooks"))
        .header("Cookie", &cookie_a)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let hooks_a = hooks_resp["hooks"].as_array().unwrap();
    assert_eq!(hooks_a.len(), 1);
    assert_eq!(hooks_a[0]["id"], "hook-a");

    // Tenant A test own hook works, deleting Tenant B's hook fails 403/404.
    let test_hook_a = client_a
        .post(format!("{origin}/console/api/user/webhooks/test"))
        .header("Cookie", &cookie_a)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &csrf_a)
        .json(&serde_json::json!({ "hook_id": "hook-a" }))
        .send()
        .await
        .unwrap();
    assert_eq!(test_hook_a.status(), 200);

    let cross_del = client_a
        .post(format!("{origin}/console/api/user/webhooks/hook-b/delete"))
        .header("Cookie", &cookie_a)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &csrf_a)
        .send()
        .await
        .unwrap();
    assert!(matches!(cross_del.status().as_u16(), 403 | 404));

    // DLQ strict isolation: Tenant A sees only dlq-a, cannot replay dlq-b or dlq-admin.
    let dlq_resp: serde_json::Value = client_a
        .get(format!("{origin}/console/api/user/webhooks/dlq"))
        .header("Cookie", &cookie_a)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let dlq_a = dlq_resp["entries"].as_array().unwrap();
    assert_eq!(dlq_a.len(), 1);
    assert_eq!(dlq_a[0]["entry_id"], "dlq-a");
    assert_eq!(dlq_a[0]["hook_id"], "hook-a");

    let cross_replay = client_a
        .post(format!(
            "{origin}/console/api/user/webhooks/dlq/dlq-b/replay"
        ))
        .header("Cookie", &cookie_a)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &csrf_a)
        .send()
        .await
        .unwrap();
    assert_eq!(cross_replay.status(), 403);

    let own_replay = client_a
        .post(format!(
            "{origin}/console/api/user/webhooks/dlq/dlq-a/replay"
        ))
        .header("Cookie", &cookie_a)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &csrf_a)
        .send()
        .await
        .unwrap();
    assert_eq!(own_replay.status(), 200);
    assert_eq!(
        own_replay.json::<serde_json::Value>().await.unwrap()["hook_id"],
        "hook-a"
    );

    let del_hook_a = client_a
        .post(format!("{origin}/console/api/user/webhooks/hook-a/delete"))
        .header("Cookie", &cookie_a)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &csrf_a)
        .send()
        .await
        .unwrap();
    assert_eq!(del_hook_a.status(), 200);

    // 4. STS credentials bounds & Endpoints discovery.
    let sts_too_short = client_a
        .post(format!("{origin}/console/api/user/sts/credentials"))
        .header("Cookie", &cookie_a)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &csrf_a)
        .json(&serde_json::json!({ "duration_secs": 60, "scope": "all" }))
        .send()
        .await
        .unwrap();
    assert_eq!(sts_too_short.status(), 400);

    let sts_ok = client_a
        .post(format!("{origin}/console/api/user/sts/credentials"))
        .header("Cookie", &cookie_a)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &csrf_a)
        .json(&serde_json::json!({
            "duration_secs": 3600,
            "scope": "s3",
            "role_session_name": "ci-runner"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(sts_ok.status(), 200);
    let sts_json: serde_json::Value = sts_ok.json().await.unwrap();
    assert!(
        sts_json["access_key_id"]
            .as_str()
            .unwrap()
            .starts_with("GJAS")
    );
    assert_eq!(sts_json["scope"], "s3");

    let ep_resp: serde_json::Value = client_a
        .get(format!("{origin}/console/api/user/endpoints"))
        .header("Cookie", &cookie_a)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ep_resp["s3"], "https://s3.wave25.test");
    assert_eq!(ep_resp["table"], "https://table.wave25.test");
    assert_eq!(ep_resp["webdav"], "https://webdav.wave25.test");

    // 5a. Objects presign/summary/copy + cross-tenant bucket isolation.
    let presign_bad_exp = client_a
        .post(format!("{origin}/console/api/user/objects/presign"))
        .header("Cookie", &cookie_a)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &csrf_a)
        .json(&serde_json::json!({
            "bucket": "bucket-a",
            "key": "hello.txt",
            "method": "GET",
            "expires_secs": 10
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(presign_bad_exp.status(), 400);

    let presign_ok = client_a
        .post(format!("{origin}/console/api/user/objects/presign"))
        .header("Cookie", &cookie_a)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &csrf_a)
        .json(&serde_json::json!({
            "bucket": "bucket-a",
            "key": "hello.txt",
            "method": "GET",
            "expires_secs": 300
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(presign_ok.status(), 200);
    let presign_json: serde_json::Value = presign_ok.json().await.unwrap();
    assert!(
        presign_json["url"]
            .as_str()
            .unwrap()
            .contains("X-Amz-Signature=")
    );

    let summary_a = client_a
        .get(format!(
            "{origin}/console/api/user/objects/summary?bucket=bucket-a"
        ))
        .header("Cookie", &cookie_a)
        .send()
        .await
        .unwrap();
    assert_eq!(summary_a.status(), 200);
    let summary_json: serde_json::Value = summary_a.json().await.unwrap();
    assert_eq!(summary_json["soft_bytes"], 1_000_000);
    assert_eq!(summary_json["hard_bytes"], 2_000_000);
    assert_eq!(summary_json["ilm_rules"].as_array().unwrap().len(), 1);

    let summary_b_by_a = client_a
        .get(format!(
            "{origin}/console/api/user/objects/summary?bucket=bucket-b"
        ))
        .header("Cookie", &cookie_a)
        .send()
        .await
        .unwrap();
    assert_eq!(summary_b_by_a.status(), 403);

    let copy_ok = client_a
        .post(format!("{origin}/console/api/user/objects/copy"))
        .header("Cookie", &cookie_a)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &csrf_a)
        .json(&serde_json::json!({
            "source_bucket": "bucket-a",
            "source_key": "hello.txt",
            "dest_bucket": "bucket-a",
            "dest_key": "hello-copy.txt"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(copy_ok.status(), 200);
    assert!(objects.head_object(DatasetId(11), "hello-copy.txt").is_ok());

    // 5b. Files rename + traversal guard, and Registry repository creation + RBAC guard.
    let bad_rename = client_a
        .post(format!("{origin}/console/api/user/files/rename"))
        .header("Cookie", &cookie_a)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &csrf_a)
        .json(&serde_json::json!({
            "share": "share-a",
            "path": "notes/v1.txt",
            "target": "../escape.txt"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_rename.status(), 400);

    let rename_ok = client_a
        .post(format!("{origin}/console/api/user/files/rename"))
        .header("Cookie", &cookie_a)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &csrf_a)
        .json(&serde_json::json!({
            "share": "share-a",
            "path": "notes/v1.txt",
            "target": "notes/v2.txt"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(rename_ok.status(), 200);
    assert!(files_svc.lookup(2, "v2.txt").is_ok());

    let repo_ok = client_a
        .post(format!("{origin}/console/api/user/registry/repositories"))
        .header("Cookie", &cookie_a)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &csrf_a)
        .json(&serde_json::json!({ "repository": "team-a/app" }))
        .send()
        .await
        .unwrap();
    // In Cluster mTLS mode, PeerRole::Console has read-only access to the `registry` state
    // namespace on agents, so after Console RBAC allows `team-a/app`, delegation reaches
    // Authority/agent without bypassing transport RBAC (200 in DirectAgent mode, 503 in mTLS).
    assert!(
        matches!(repo_ok.status().as_u16(), 200 | 503),
        "unexpected registry create status: {}",
        repo_ok.status()
    );

    let repo_denied = client_a
        .post(format!("{origin}/console/api/user/registry/repositories"))
        .header("Cookie", &cookie_a)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &csrf_a)
        .json(&serde_json::json!({ "repository": "team-b/app" }))
        .send()
        .await
        .unwrap();
    assert_eq!(repo_denied.status(), 403);

    // 5c. User Tables CRUD + items + hybrid/multivec search + cross-tenant isolation.
    let create_tbl = client_a
        .post(format!("{origin}/console/api/user/tables"))
        .header("Cookie", &cookie_a)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &csrf_a)
        .json(&serde_json::json!({
            "name": "team_a_docs",
            "partition_key": { "name": "pk", "kind": "S" },
            "sort_key": { "name": "sk", "kind": "S" },
            "vector_indexes": [{
                "name": "emb_idx",
                "vector_attr": "emb",
                "dimension": 4,
                "metric": "cosine",
                "quantization": "f32"
            }],
            "multi_vector_indexes": [{
                "name": "mv_idx",
                "attribute": "mv",
                "dimensions": 4,
                "metric": "cosine"
            }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_tbl.status(), 200);

    let list_a: serde_json::Value = client_a
        .get(format!("{origin}/console/api/user/tables"))
        .header("Cookie", &cookie_a)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list_a["tables"].as_array().unwrap().len(), 1);
    assert_eq!(list_a["tables"][0]["name"], "team_a_docs");

    let list_b: serde_json::Value = client_b
        .get(format!("{origin}/console/api/user/tables"))
        .header("Cookie", &cookie_b)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list_b["tables"].as_array().unwrap().len(), 0);

    let put_item = client_a
        .post(format!(
            "{origin}/console/api/user/tables/team_a_docs/items/put"
        ))
        .header("Cookie", &cookie_a)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &csrf_a)
        .json(&serde_json::json!({
            "item": {
                "pk": "doc-1",
                "sk": "v1",
                "title": "hello",
                "emb": [0.1, 0.2, 0.3, 0.4]
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(put_item.status(), 200);

    let cross_query = client_b
        .post(format!(
            "{origin}/console/api/user/tables/team_a_docs/items/query"
        ))
        .header("Cookie", &cookie_b)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &csrf_b)
        .json(&serde_json::json!({ "mode": "scan", "limit": 10 }))
        .send()
        .await
        .unwrap();
    assert_eq!(cross_query.status(), 403);

    let query_ok: serde_json::Value = client_a
        .post(format!(
            "{origin}/console/api/user/tables/team_a_docs/items/query"
        ))
        .header("Cookie", &cookie_a)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &csrf_a)
        .json(&serde_json::json!({ "mode": "get", "pk": "doc-1", "sk": "v1" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(query_ok["count"], 1);
    assert_eq!(query_ok["items"][0]["title"], "hello");

    let update_ok = client_a
        .post(format!(
            "{origin}/console/api/user/tables/team_a_docs/items/update"
        ))
        .header("Cookie", &cookie_a)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &csrf_a)
        .json(&serde_json::json!({
            "key": { "pk": "doc-1", "sk": "v1" },
            "updates": { "title": "updated-hello" }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(update_ok.status(), 200);

    let hybrid_ok = client_a
        .post(format!(
            "{origin}/console/api/user/tables/team_a_docs/hybrid-search"
        ))
        .header("Cookie", &cookie_a)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &csrf_a)
        .json(&serde_json::json!({
            "dense_index": "emb_idx",
            "dense_vector": [0.1, 0.2, 0.3, 0.4],
            "top_k": 5
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(hybrid_ok.status(), 200);
    assert_eq!(
        hybrid_ok.json::<serde_json::Value>().await.unwrap()["items"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    let multivec_ok = client_a
        .post(format!(
            "{origin}/console/api/user/tables/team_a_docs/multivec-search"
        ))
        .header("Cookie", &cookie_a)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &csrf_a)
        .json(&serde_json::json!({
            "index_name": "mv_idx",
            "query_vectors": [[0.1, 0.2, 0.3, 0.4]],
            "top_k": 5
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(multivec_ok.status(), 200);
    assert_eq!(
        multivec_ok.json::<serde_json::Value>().await.unwrap()["items"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    let del_item_ok = client_a
        .post(format!(
            "{origin}/console/api/user/tables/team_a_docs/items/delete"
        ))
        .header("Cookie", &cookie_a)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &csrf_a)
        .json(&serde_json::json!({ "key": { "pk": "doc-1", "sk": "v1" } }))
        .send()
        .await
        .unwrap();
    assert_eq!(del_item_ok.status(), 200);

    let del_tbl_ok = client_a
        .post(format!(
            "{origin}/console/api/user/tables/team_a_docs/delete"
        ))
        .header("Cookie", &cookie_a)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &csrf_a)
        .send()
        .await
        .unwrap();
    assert_eq!(del_tbl_ok.status(), 200);

    // 5d. Block Volumes & COW Snapshots + cross-tenant volume isolation.
    let vols_a: serde_json::Value = client_a
        .get(format!("{origin}/console/api/user/volumes"))
        .header("Cookie", &cookie_a)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(vols_a["volumes"].as_array().unwrap().len(), 1);
    assert_eq!(vols_a["volumes"][0]["id"], "vol-a");

    let cross_snap = client_a
        .get(format!("{origin}/console/api/user/volumes/vol-b/snapshots"))
        .header("Cookie", &cookie_a)
        .send()
        .await
        .unwrap();
    assert_eq!(cross_snap.status(), 403);

    let snap_create: serde_json::Value = client_a
        .post(format!("{origin}/console/api/user/volumes/vol-a/snapshots"))
        .header("Cookie", &cookie_a)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &csrf_a)
        .json(&serde_json::json!({ "name": "snap-1" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let snap_id = snap_create["snap_id"].as_str().unwrap().to_owned();
    assert_eq!(snap_create["name"], "snap-1");

    let snap_list: serde_json::Value = client_a
        .get(format!("{origin}/console/api/user/volumes/vol-a/snapshots"))
        .header("Cookie", &cookie_a)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(snap_list["snapshots"].as_array().unwrap().len(), 1);

    let snap_restore = client_a
        .post(format!(
            "{origin}/console/api/user/volumes/vol-a/snapshots/{snap_id}/restore"
        ))
        .header("Cookie", &cookie_a)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &csrf_a)
        .send()
        .await
        .unwrap();
    assert_eq!(snap_restore.status(), 200);
    let restored_json: serde_json::Value = snap_restore.json().await.unwrap();
    assert_eq!(restored_json["ok"], true);
    assert_eq!(restored_json["snap_id"], snap_id);

    // 5e. Wave 2 Branch APIs: Admin RBAC, CSRF/Origin enforcement, and cross-tenant isolation.
    // Unauthenticated & non-admin blocked from /console/api/admin/branches.
    let unauth_admin_br = admin_client
        .get(format!("{origin}/console/api/admin/branches"))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_admin_br.status(), 401);

    let tenant_to_admin_br = client_a
        .get(format!("{origin}/console/api/admin/branches"))
        .header("Cookie", &cookie_a)
        .send()
        .await
        .unwrap();
    assert_eq!(tenant_to_admin_br.status(), 401);

    // Missing Origin or bad CSRF rejected on POST /console/api/user/branches.
    let bad_csrf_br = client_a
        .post(format!("{origin}/console/api/user/branches"))
        .header("Cookie", &cookie_a)
        .header("Origin", &origin)
        .header("X-CSRF-Token", "wrong-csrf")
        .json(&serde_json::json!({
            "branch_id": "exp/csrf-fail",
            "scope": { "kind": "bucket", "target": "bucket-a" }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_csrf_br.status(), 401);

    let bad_origin_br = client_a
        .post(format!("{origin}/console/api/user/branches"))
        .header("Cookie", &cookie_a)
        .header("Origin", "https://evil.example")
        .header("X-CSRF-Token", &csrf_a)
        .json(&serde_json::json!({
            "branch_id": "exp/origin-fail",
            "scope": { "kind": "bucket", "target": "bucket-a" }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_origin_br.status(), 401);

    // Tenant A cannot create a branch on Tenant B's bucket or table.
    let cross_scope_br = client_a
        .post(format!("{origin}/console/api/user/branches"))
        .header("Cookie", &cookie_a)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &csrf_a)
        .json(&serde_json::json!({
            "branch_id": "exp/cross-bucket",
            "scope": { "kind": "bucket", "target": "bucket-b" }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(cross_scope_br.status(), 403);

    // Tenant A creates a branch on bucket-a and a branch on table team_a_orders.
    let user_create_br = client_a
        .post(format!("{origin}/console/api/user/branches"))
        .header("Cookie", &cookie_a)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &csrf_a)
        .json(&serde_json::json!({
            "branch_id": "exp/a-bucket",
            "scope": { "kind": "bucket", "target": "bucket-a" }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(user_create_br.status(), 200);
    let user_br_json: serde_json::Value = user_create_br.json().await.unwrap();
    assert_eq!(user_br_json["branch_id"], "exp/a-bucket");
    assert_eq!(user_br_json["status"], "active");

    // Tenant B lists branches -> must NOT see Tenant A's branch.
    let list_b_br: serde_json::Value = client_b
        .get(format!("{origin}/console/api/user/branches"))
        .header("Cookie", &cookie_b)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list_b_br["branches"].as_array().unwrap().len(), 0);

    // Tenant B cannot diff, merge, delete, or use x-gamja-branch for Tenant A's branch.
    let cross_diff = client_b
        .post(format!("{origin}/console/api/user/branches/diff"))
        .header("Cookie", &cookie_b)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &csrf_b)
        .json(&serde_json::json!({
            "source_branch": "exp/a-bucket",
            "target_branch": "main"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(cross_diff.status(), 403);

    let cross_del = client_b
        .post(format!("{origin}/console/api/user/branches/delete"))
        .header("Cookie", &cookie_b)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &csrf_b)
        .json(&serde_json::json!({ "branch_id": "exp/a-bucket" }))
        .send()
        .await
        .unwrap();
    assert_eq!(cross_del.status(), 403);

    let cross_hdr = client_b
        .get(format!("{origin}/console/api/user/tables"))
        .header("Cookie", &cookie_b)
        .header("x-gamja-branch", "exp/a-bucket")
        .send()
        .await
        .unwrap();
    assert_eq!(cross_hdr.status(), 403);

    // Admin lists, creates, diffs, merges, and deletes via /console/api/admin/branches*.
    let admin_list_br: serde_json::Value = admin_client
        .get(format!("{origin}/console/api/admin/branches"))
        .header("Cookie", &admin_cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(admin_list_br["branches"].as_array().unwrap().len(), 1);

    let admin_create_br = admin_client
        .post(format!("{origin}/console/api/admin/branches"))
        .header("Cookie", &admin_cookie)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &admin_csrf)
        .json(&serde_json::json!({
            "branch_id": "admin/release-1",
            "scope": { "kind": "namespace", "target": "global" }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(admin_create_br.status(), 200);

    let admin_merge_br = admin_client
        .post(format!("{origin}/console/api/admin/branches/merge"))
        .header("Cookie", &admin_cookie)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &admin_csrf)
        .json(&serde_json::json!({
            "source_branch": "admin/release-1",
            "target_branch": "main",
            "strategy": "fast_forward"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(admin_merge_br.status(), 200);

    let admin_del_br = admin_client
        .post(format!("{origin}/console/api/admin/branches/delete"))
        .header("Cookie", &admin_cookie)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &admin_csrf)
        .json(&serde_json::json!({ "branch_id": "admin/release-1" }))
        .send()
        .await
        .unwrap();
    assert_eq!(admin_del_br.status(), 200);

    let user_del_br = client_a
        .post(format!("{origin}/console/api/user/branches/delete"))
        .header("Cookie", &cookie_a)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &csrf_a)
        .json(&serde_json::json!({ "branch_id": "exp/a-bucket" }))
        .send()
        .await
        .unwrap();
    assert_eq!(user_del_br.status(), 200);

    // 5f. Wave 2 Unified View Projection APIs: Admin RBAC, CSRF/Origin, and fail-closed source ACLs.
    let unauth_admin_proj = admin_client
        .get(format!("{origin}/console/api/admin/projections"))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_admin_proj.status(), 401);

    let tenant_to_admin_proj = client_a
        .get(format!("{origin}/console/api/admin/projections"))
        .header("Cookie", &cookie_a)
        .send()
        .await
        .unwrap();
    assert_eq!(tenant_to_admin_proj.status(), 401);

    let bad_csrf_proj = client_a
        .post(format!("{origin}/console/api/user/projections/create"))
        .header("Cookie", &cookie_a)
        .header("Origin", &origin)
        .header("X-CSRF-Token", "wrong-csrf")
        .json(&serde_json::json!({
            "projection_id": "proj-csrf-fail",
            "export_path": "/s3/a",
            "source": { "kind": "s3_bucket", "bucket": "bucket-a", "prefix": "" }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_csrf_proj.status(), 401);

    let bad_origin_proj = client_a
        .post(format!("{origin}/console/api/user/projections/create"))
        .header("Cookie", &cookie_a)
        .header("Origin", "https://evil.example")
        .header("X-CSRF-Token", &csrf_a)
        .json(&serde_json::json!({
            "projection_id": "proj-origin-fail",
            "export_path": "/s3/a",
            "source": { "kind": "s3_bucket", "bucket": "bucket-a", "prefix": "" }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_origin_proj.status(), 401);

    // Tenant A cannot mount Tenant B's S3 bucket or OCI repository (fail-closed 403).
    let cross_s3_proj = client_a
        .post(format!("{origin}/console/api/user/projections/create"))
        .header("Cookie", &cookie_a)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &csrf_a)
        .json(&serde_json::json!({
            "projection_id": "proj-cross-s3",
            "export_path": "/s3/bucket-b",
            "source": { "kind": "s3_bucket", "bucket": "bucket-b", "prefix": "" }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(cross_s3_proj.status(), 403);

    let cross_oci_proj = client_a
        .post(format!("{origin}/console/api/user/projections/create"))
        .header("Cookie", &cookie_a)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &csrf_a)
        .json(&serde_json::json!({
            "projection_id": "proj-cross-oci",
            "export_path": "/oci/team-b",
            "source": { "kind": "oci_repository_tag", "repository": "team-b/app", "reference": "latest" }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(cross_oci_proj.status(), 403);

    // Tenant A cannot spoof owner_principal to escalate.
    let spoof_owner_proj = client_a
        .post(format!("{origin}/console/api/user/projections/create"))
        .header("Cookie", &cookie_a)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &csrf_a)
        .json(&serde_json::json!({
            "projection_id": "proj-spoof",
            "export_path": "/s3/spoof",
            "source": { "kind": "s3_bucket", "bucket": "bucket-a", "prefix": "" },
            "rbac": {
                "owner_principal": "user-b",
                "allowed_principals": [],
                "allow_read_roles": [],
                "allow_write_roles": [],
                "read_only_for_non_owners": true
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(spoof_owner_proj.status(), 403);

    // Tenant A mounts its authorized S3 bucket (RO) and OCI repo (COW).
    let user_s3_proj = client_a
        .post(format!("{origin}/console/api/user/projections/create"))
        .header("Cookie", &cookie_a)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &csrf_a)
        .json(&serde_json::json!({
            "projection_id": "proj-a-s3",
            "export_path": "/s3/bucket-a",
            "source": { "kind": "s3_bucket", "bucket": "bucket-a", "prefix": "ml/" },
            "mode": { "kind": "read_only" }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(user_s3_proj.status(), 200);
    let user_s3_json: serde_json::Value = user_s3_proj.json().await.unwrap();
    assert_eq!(user_s3_json["projection_id"], "proj-a-s3");
    assert_eq!(user_s3_json["copied_bytes"], 0);

    let user_oci_proj = client_a
        .post(format!("{origin}/console/api/user/projections/create"))
        .header("Cookie", &cookie_a)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &csrf_a)
        .json(&serde_json::json!({
            "projection_id": "proj-a-oci",
            "export_path": "/oci/team-a-app",
            "source": { "kind": "oci_repository_tag", "repository": "team-a/app", "reference": "latest" },
            "mode": { "kind": "cow_branch_overlay", "branch_id": "exp/oci-a" }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(user_oci_proj.status(), 200);

    // Tenant A lists both; Tenant B lists 0 (cross-tenant isolation).
    let list_a_proj: serde_json::Value = client_a
        .get(format!("{origin}/console/api/user/projections"))
        .header("Cookie", &cookie_a)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list_a_proj["projections"].as_array().unwrap().len(), 2);

    let list_b_proj: serde_json::Value = client_b
        .get(format!("{origin}/console/api/user/projections"))
        .header("Cookie", &cookie_b)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list_b_proj["projections"].as_array().unwrap().len(), 0);

    // Tenant B cannot delete Tenant A's projection.
    let cross_del_proj = client_b
        .post(format!(
            "{origin}/console/api/user/projections/proj-a-s3/delete"
        ))
        .header("Cookie", &cookie_b)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &csrf_b)
        .json(&serde_json::json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(cross_del_proj.status(), 403);

    // Admin lists, creates, and deletes via /console/api/admin/projections*.
    let admin_list_proj: serde_json::Value = admin_client
        .get(format!("{origin}/console/api/admin/projections"))
        .header("Cookie", &admin_cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(admin_list_proj["projections"].as_array().unwrap().len(), 2);

    let admin_create_proj = admin_client
        .post(format!("{origin}/console/api/admin/projections/create"))
        .header("Cookie", &admin_cookie)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &admin_csrf)
        .json(&serde_json::json!({
            "projection_id": "proj-admin-global",
            "export_path": "/admin/shared",
            "source": { "kind": "s3_bucket", "bucket": "bucket-b", "prefix": "" }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(admin_create_proj.status(), 200);

    let admin_del_proj = admin_client
        .post(format!(
            "{origin}/console/api/admin/projections/proj-admin-global/delete"
        ))
        .header("Cookie", &admin_cookie)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &admin_csrf)
        .json(&serde_json::json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(admin_del_proj.status(), 200);

    for pid in ["proj-a-s3", "proj-a-oci"] {
        let user_del_proj = client_a
            .post(format!(
                "{origin}/console/api/user/projections/{pid}/delete"
            ))
            .header("Cookie", &cookie_a)
            .header("Origin", &origin)
            .header("X-CSRF-Token", &csrf_a)
            .json(&serde_json::json!({}))
            .send()
            .await
            .unwrap();
        assert_eq!(user_del_proj.status(), 200);
    }

    // 5g. Wave 2 Auto-RAG APIs: Admin RBAC, CSRF/Origin, dual bucket+table ACLs, and secret masking.
    let unauth_admin_rag = admin_client
        .get(format!("{origin}/console/api/admin/autorag"))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_admin_rag.status(), 401);

    let tenant_to_admin_rag = client_a
        .get(format!("{origin}/console/api/admin/autorag"))
        .header("Cookie", &cookie_a)
        .send()
        .await
        .unwrap();
    assert_eq!(tenant_to_admin_rag.status(), 401);

    let bad_csrf_rag = client_a
        .post(format!("{origin}/console/api/user/autorag/create"))
        .header("Cookie", &cookie_a)
        .header("Origin", &origin)
        .header("X-CSRF-Token", "wrong-csrf")
        .json(&serde_json::json!({
            "policy_id": "rag-csrf-fail",
            "source_bucket": "bucket-a",
            "target_table": "team_a_rag"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_csrf_rag.status(), 401);

    let bad_origin_rag = client_a
        .post(format!("{origin}/console/api/user/autorag/create"))
        .header("Cookie", &cookie_a)
        .header("Origin", "https://evil.example")
        .header("X-CSRF-Token", &csrf_a)
        .json(&serde_json::json!({
            "policy_id": "rag-origin-fail",
            "source_bucket": "bucket-a",
            "target_table": "team_a_rag"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_origin_rag.status(), 401);

    // Tenant A denied when source_bucket is Tenant B's bucket-b.
    let cross_bucket_rag = client_a
        .post(format!("{origin}/console/api/user/autorag/create"))
        .header("Cookie", &cookie_a)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &csrf_a)
        .json(&serde_json::json!({
            "policy_id": "rag-cross-bucket",
            "source_bucket": "bucket-b",
            "target_table": "team_a_rag"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(cross_bucket_rag.status(), 403);

    // Tenant A denied when target_table is Tenant B's team_b_rag.
    let cross_table_rag = client_a
        .post(format!("{origin}/console/api/user/autorag/create"))
        .header("Cookie", &cookie_a)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &csrf_a)
        .json(&serde_json::json!({
            "policy_id": "rag-cross-table",
            "source_bucket": "bucket-a",
            "target_table": "team_b_rag"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(cross_table_rag.status(), 403);

    // Tenant A creates a Hybrid Auto-RAG policy; secret api_key MUST be masked in all replies.
    let rag_secret = "sk-tenant-a-secret-5566";
    let user_create_rag = client_a
        .post(format!("{origin}/console/api/user/autorag/create"))
        .header("Cookie", &cookie_a)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &csrf_a)
        .json(&serde_json::json!({
            "policy_id": "rag-a-hybrid",
            "source_bucket": "bucket-a",
            "prefix_filter": "docs/",
            "target_table": "team_a_rag",
            "chunk_tokens": 512,
            "chunk_overlap": 64,
            "sparse_bm25": true,
            "dense_embed": {
                "endpoint_url": "https://api.example.com/v1/embeddings",
                "model": "text-embedding-3-small",
                "api_key": rag_secret,
                "dimensions": 1536
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(user_create_rag.status(), 200);
    let user_rag_txt = user_create_rag.text().await.unwrap();
    assert!(!user_rag_txt.contains(rag_secret));
    let user_rag_json: serde_json::Value = serde_json::from_str(&user_rag_txt).unwrap();
    assert_eq!(user_rag_json["policy"]["policy_id"], "rag-a-hybrid");
    assert_eq!(
        user_rag_json["policy"]["dense_embed"]["api_key"],
        "****5566"
    );

    // Tenant A lists its policy (masked); Tenant B lists 0 policies.
    let list_a_rag_txt = client_a
        .get(format!("{origin}/console/api/user/autorag"))
        .header("Cookie", &cookie_a)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(!list_a_rag_txt.contains(rag_secret));
    let list_a_rag: serde_json::Value = serde_json::from_str(&list_a_rag_txt).unwrap();
    assert_eq!(list_a_rag["policies"].as_array().unwrap().len(), 1);

    let list_b_rag: serde_json::Value = client_b
        .get(format!("{origin}/console/api/user/autorag"))
        .header("Cookie", &cookie_b)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list_b_rag["policies"].as_array().unwrap().len(), 0);

    // Tenant B cannot read, replay DLQ, or delete Tenant A's policy (403).
    let cross_get_rag = client_b
        .get(format!("{origin}/console/api/user/autorag/rag-a-hybrid"))
        .header("Cookie", &cookie_b)
        .send()
        .await
        .unwrap();
    assert_eq!(cross_get_rag.status(), 403);

    let cross_replay_rag = client_b
        .post(format!(
            "{origin}/console/api/user/autorag/rag-a-hybrid/dlq/replay"
        ))
        .header("Cookie", &cookie_b)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &csrf_b)
        .json(&serde_json::json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(cross_replay_rag.status(), 403);

    let cross_del_rag = client_b
        .post(format!(
            "{origin}/console/api/user/autorag/rag-a-hybrid/delete"
        ))
        .header("Cookie", &cookie_b)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &csrf_b)
        .json(&serde_json::json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(cross_del_rag.status(), 403);

    // Admin lists (masked), creates, replays DLQ, and deletes via /console/api/admin/autorag*.
    let admin_list_rag_txt = admin_client
        .get(format!("{origin}/console/api/admin/autorag"))
        .header("Cookie", &admin_cookie)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(!admin_list_rag_txt.contains(rag_secret));
    let admin_list_rag: serde_json::Value = serde_json::from_str(&admin_list_rag_txt).unwrap();
    assert_eq!(admin_list_rag["policies"].as_array().unwrap().len(), 1);

    let admin_create_rag = admin_client
        .post(format!("{origin}/console/api/admin/autorag"))
        .header("Cookie", &admin_cookie)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &admin_csrf)
        .json(&serde_json::json!({
            "policy_id": "rag-admin-global",
            "source_bucket": "bucket-b",
            "target_table": "team_b_rag"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(admin_create_rag.status(), 200);

    let admin_replay_rag = admin_client
        .post(format!(
            "{origin}/console/api/admin/autorag/rag-admin-global/dlq/replay"
        ))
        .header("Cookie", &admin_cookie)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &admin_csrf)
        .json(&serde_json::json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(admin_replay_rag.status(), 200);

    let admin_del_rag = admin_client
        .post(format!(
            "{origin}/console/api/admin/autorag/rag-admin-global/delete"
        ))
        .header("Cookie", &admin_cookie)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &admin_csrf)
        .json(&serde_json::json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(admin_del_rag.status(), 200);

    let user_del_rag = client_a
        .post(format!(
            "{origin}/console/api/user/autorag/rag-a-hybrid/delete"
        ))
        .header("Cookie", &cookie_a)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &csrf_a)
        .json(&serde_json::json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(user_del_rag.status(), 200);

    // 5g. Ransomware Shield Admin RBAC, WORM Seal/Restore & Live Authority Quarantine Enforcement.
    // Non-admin User A cannot access admin shield status or mutate policy/quarantine (401).
    let user_shield_get = client_a
        .get(format!("{origin}/console/api/admin/shield/status"))
        .header("Cookie", &cookie_a)
        .send()
        .await
        .unwrap();
    assert!(matches!(user_shield_get.status().as_u16(), 401 | 403));

    let user_shield_quar = client_a
        .post(format!("{origin}/console/api/admin/shield/quarantine"))
        .header("Cookie", &cookie_a)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &csrf_a)
        .json(&serde_json::json!({
            "principal_id": principal_b,
            "reason": "unauthorized"
        }))
        .send()
        .await
        .unwrap();
    assert!(matches!(user_shield_quar.status().as_u16(), 401 | 403));

    // Admin without CSRF is rejected on mutation (401).
    let no_csrf_policy = admin_client
        .post(format!("{origin}/console/api/admin/shield/policy"))
        .header("Cookie", &admin_cookie)
        .header("Origin", &origin)
        .json(&contracts::security_shield::ShieldPolicy::default())
        .send()
        .await
        .unwrap();
    assert_eq!(no_csrf_policy.status(), 401);

    // Admin reads status, updates policy, seals WORM lock, and restores WORM lock.
    let shield_status_1: contracts::security_shield::ShieldStatusReply = admin_client
        .get(format!("{origin}/console/api/admin/shield/status"))
        .header("Cookie", &admin_cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(shield_status_1.policy.enabled);

    let new_shield_policy = contracts::security_shield::ShieldPolicy {
        enabled: true,
        compression_ratio_floor: 0.95,
        min_burst_ops: 24,
        min_burst_bytes: 512 * 1024,
        window_secs: 20,
        auto_worm_freeze: true,
        auto_quarantine_principal: true,
        worm_retain_secs: 3600,
        exempt_principals: vec!["svc:backup".to_owned(), "user:etl".to_owned()],
        exempt_buckets: vec!["cold-archive".to_owned()],
    };
    let pol_save = admin_client
        .post(format!("{origin}/console/api/admin/shield/policy"))
        .header("Cookie", &admin_cookie)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &admin_csrf)
        .json(&new_shield_policy)
        .send()
        .await
        .unwrap();
    assert_eq!(pol_save.status(), 200);
    let saved_policy: contracts::security_shield::ShieldPolicy = pol_save.json().await.unwrap();
    assert_eq!(saved_policy, new_shield_policy);

    let shield_status_2: contracts::security_shield::ShieldStatusReply = admin_client
        .get(format!("{origin}/console/api/admin/shield/status"))
        .header("Cookie", &admin_cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(shield_status_2.policy, new_shield_policy);

    let worm_seal_resp = admin_client
        .post(format!("{origin}/console/api/admin/shield/worm/seal"))
        .header("Cookie", &admin_cookie)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &admin_csrf)
        .json(&serde_json::json!({
            "lock_id": "worm-console-42",
            "scope": "bucket:bucket-a",
            "snapshot_id": "snap-42",
            "base_generation": 42,
            "retain_secs": 3600,
            "principal_id": principal_a,
            "reason": "suspected ransomware burst"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(worm_seal_resp.status(), 200);

    let worm_restore_resp = admin_client
        .post(format!("{origin}/console/api/admin/shield/worm/restore"))
        .header("Cookie", &admin_cookie)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &admin_csrf)
        .json(&serde_json::json!({
            "lock_id": "worm-console-42",
            "target_scope": "bucket:bucket-a",
            "target_generation": 42,
            "reason": "verified clean restore"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(worm_restore_resp.status(), 200);

    // Admin quarantines Tenant A -> local Authority ArcSwap immediately rejects Tenant A mutations with 403!
    let quar_resp = admin_client
        .post(format!("{origin}/console/api/admin/shield/quarantine"))
        .header("Cookie", &admin_cookie)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &admin_csrf)
        .json(&serde_json::json!({
            "principal_id": principal_a,
            "reason": "high-entropy overwrite burst",
            "incident_id": "inc-console-1",
            "worm_lock_id": "worm-console-42"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(quar_resp.status(), 200);

    let blocked_sts = client_a
        .post(format!("{origin}/console/api/user/sts/credentials"))
        .header("Cookie", &cookie_a)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &csrf_a)
        .json(&serde_json::json!({
            "duration_secs": 900,
            "scope": "s3"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(blocked_sts.status(), 403);
    let blocked_msg = blocked_sts.text().await.unwrap();
    assert!(blocked_msg.contains(contracts::QUARANTINED_PRINCIPAL_MESSAGE));

    // Admin unquarantines Tenant A -> Authority allows Tenant A STS issuance again (200).
    let unquar_resp = admin_client
        .post(format!("{origin}/console/api/admin/shield/unquarantine"))
        .header("Cookie", &admin_cookie)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &admin_csrf)
        .json(&serde_json::json!({
            "principal_id": principal_a
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(unquar_resp.status(), 200);

    let unblocked_sts = client_a
        .post(format!("{origin}/console/api/user/sts/credentials"))
        .header("Cookie", &cookie_a)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &csrf_a)
        .json(&serde_json::json!({
            "duration_secs": 900,
            "scope": "s3"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(unblocked_sts.status(), 200);

    idp_handle.abort();
    node.shutdown().await?;
    agent_srv.shutdown()?;
    ctrl_srv.shutdown()?;
    Ok(())
}

#[tokio::test]
async fn console_workload_oidc_k8s_sa_irsa_and_managed_service_account_e2e() -> Result<()> {
    use bytes::Bytes;
    use contracts::controller::{
        AgentRecord, DiscoverReply, DiscoverRequest, PeerRole, ReplicaGroupRecord,
    };
    use contracts::replication::{AuthorityTerm, ReplicaGroupId, ReplicaId, ReplicaRole};
    use http_body_util::Full;
    use hyper::{Response, service::service_fn};
    use hyper_util::rt::TokioIo;
    use std::convert::Infallible;
    use std::net::IpAddr;
    use transport::{
        ControllerHandler, ControllerHttpResponse,
        pki::{CaAuthority, LeafCertSpec, generate_keypair_and_pop, unix_now_secs},
        start_controller_tls, start_multiplex_tls,
    };

    let dir = tempfile::tempdir().unwrap();
    let (ca_mat, ca) = CaAuthority::generate("irsa-ca", unix_now_secs())?;
    let ca_pem = ca_mat.cert_pem.into_bytes();
    let mut serial = 200u64;
    let mut sign_leaf = |role: PeerRole, node_id: &str| -> Result<(Vec<u8>, Vec<u8>)> {
        let kp = generate_keypair_and_pop(|_| b"irsa-pop".to_vec())?;
        serial += 1;
        let dns = ["localhost".to_owned()];
        let ips = [IpAddr::V4(Ipv4Addr::LOCALHOST)];
        let signed = ca.sign_leaf(&LeafCertSpec {
            serial,
            role,
            node_id,
            dns_names: &dns,
            ip_addrs: &ips,
            pubkey_sec1: &kp.pubkey_sec1,
            now_unix_secs: unix_now_secs(),
            ttl_secs: 3600,
        })?;
        Ok((signed.cert_pem.into_bytes(), kp.key_pem.as_bytes().to_vec()))
    };
    let (ctrl_cert, ctrl_key) = sign_leaf(PeerRole::Controller, "ctrl-irsa")?;
    let (agent_cert, agent_key) = sign_leaf(PeerRole::Agent, "agent-irsa")?;
    let (console_cert, console_key) = sign_leaf(PeerRole::Console, "console-irsa")?;
    let pki_dir = dir.path().join("pki");
    std::fs::create_dir_all(&pki_dir)?;
    std::fs::write(pki_dir.join("ca.crt"), &ca_pem)?;
    std::fs::write(pki_dir.join("tls.crt"), &console_cert)?;
    std::fs::write(pki_dir.join("tls.key"), &console_key)?;

    let mut agent_cfg = ServerConfig::mtls(SocketAddr::from((IpAddr::V4(Ipv4Addr::LOCALHOST), 0)));
    agent_cfg.allow_console_admin = true;
    let agent_services = MultiplexServices::default()
        .with_objects(ObjectServices::scoped().with_scope("user", Arc::new(MemObjects::default())))
        .with_state(
            StateServices::new()
                .with_namespace("identity", Arc::new(MemState::default()))
                .with_namespace("web-multipart", Arc::new(MemState::default())),
        )
        .with_catalog(CatalogServices::new(Arc::new(MemCatalog::default())))
        .with_agent_admin(Arc::new(MockAgent::new("127.0.0.1:7000".into())));
    let agent_srv =
        start_multiplex_tls(agent_cfg, agent_services, &agent_cert, &agent_key, &ca_pem)?;
    let agent_addr = agent_srv.address();

    let auth_cfg_store = Arc::new(Mutex::new(contracts::ops::ExternalAuthConfig::default()));
    let auth_c = auth_cfg_store.clone();
    let rep1 = ReplicaId([2; 16]);
    let group1 = ReplicaGroupId([2; 16]);
    let agents_list = vec![AgentRecord {
        replica_id: rep1,
        pool_id: "pool-irsa".into(),
        node_id: "agent-irsa".into(),
        rack: "rack-1".into(),
        rpc_addr: agent_addr.to_string(),
        metrics_addr: None,
        role: ReplicaRole::Primary,
        node_state: contracts::agent::NodeState::Active,
        last_heartbeat_ms: 1,
        last_status: None,
        zone: None,
        media_class: None,
        tier_role: None,
        labels: Default::default(),
        primary_affinity: None,
    }];
    let groups_list = vec![ReplicaGroupRecord {
        group_id: group1,
        leader_replica: rep1,
        term: AuthorityTerm(1),
        members: vec![rep1],
        erasure: None,
        last_promotion_ms: 1,
        sub_quorum_fail_closed: false,
    }];

    let ctrl_handler: Arc<ControllerHandler> = Arc::new(move |req| {
        let agents = agents_list.clone();
        let groups = groups_list.clone();
        let auth_cfg = auth_c.clone();
        Box::pin(async move {
            match req.path.as_str() {
                "/v1/ctrl/discover" => {
                    let _parsed: DiscoverRequest = serde_json::from_slice(&req.body).unwrap();
                    ControllerHttpResponse::json(
                        200,
                        serde_json::to_vec(&DiscoverReply {
                            revision: 1,
                            leader_id: rep1,
                            leader_addr: "https://127.0.0.1:7443".into(),
                            controller_seeds: vec![],
                            agents,
                            replica_groups: groups,
                        })
                        .unwrap(),
                    )
                }
                "/v1/ctrl/cluster/snapshot" => ControllerHttpResponse::json(
                    200,
                    serde_json::to_vec(&contracts::controller::ClusterSnapshot {
                        cluster_id: "irsa-cluster".into(),
                        revision: 1,
                        term: AuthorityTerm(1),
                        committed_order: 1,
                        applied_order: 1,
                        leader_id: rep1,
                        leader_addr: "https://127.0.0.1:7443".into(),
                        quorum_size: 1,
                        controllers: Vec::new(),
                        agents,
                        replica_groups: groups,
                        ca_sha256_pin: [0u8; 32],
                        active_join_tokens: 0,
                        issued_certs_count: 3,
                        audit_head_seq: 1,
                        audit_head_hash: [0u8; 32],
                        captured_at_ms: 1_700_000_000_000,
                    })
                    .unwrap(),
                ),
                "/v1/ctrl/ops/auth/get" => ControllerHttpResponse::json(
                    200,
                    serde_json::to_vec(&*auth_cfg.lock().unwrap()).unwrap(),
                ),
                "/v1/ctrl/ops/auth/upsert" => {
                    let up: contracts::ops::ExternalAuthUpsertReq =
                        serde_json::from_slice(&req.body).unwrap();
                    let cfg = contracts::ops::ExternalAuthConfig {
                        oidc: contracts::ops::OidcExternalAuthConfig {
                            enabled: up.oidc.enabled,
                            preset: up.oidc.preset,
                            issuer_url: up.oidc.issuer_url.clone(),
                            client_id: up.oidc.client_id.clone(),
                            client_secret_masked: up
                                .oidc
                                .client_secret
                                .as_ref()
                                .map(|_| "****".to_owned()),
                            admin_claim: up.oidc.admin_claim.clone(),
                            admin_value: up.oidc.admin_value.clone(),
                        },
                        workload_oidc_issuers: up
                            .workload_oidc_issuers
                            .iter()
                            .map(contracts::ops::WorkloadOidcIssuerConfig::normalized)
                            .collect(),
                        updated_at_ms: 1_700_000_000_123,
                        ..Default::default()
                    };
                    *auth_cfg.lock().unwrap() = cfg.clone();
                    ControllerHttpResponse::json(200, serde_json::to_vec(&cfg).unwrap())
                }
                "/v1/ctrl/ops/shield/status" => ControllerHttpResponse::json(
                    200,
                    serde_json::to_vec(&contracts::security_shield::ShieldStatusReply {
                        policy: contracts::security_shield::ShieldPolicy::default(),
                        active_worm_locks: Vec::new(),
                        quarantined_principals: Vec::new(),
                        suspected_alerts_total: 0,
                    })
                    .unwrap(),
                ),
                other => ControllerHttpResponse::json(
                    404,
                    format!("{{\"error\":\"{other}\"}}").into_bytes(),
                ),
            }
        })
    });
    let ctrl_srv = start_controller_tls(
        ServerConfig::mtls(SocketAddr::from((IpAddr::V4(Ipv4Addr::LOCALHOST), 0))),
        MultiplexServices::default().with_controller_api(ctrl_handler),
        &ctrl_cert,
        &ctrl_key,
        &ca_pem,
    )?;

    // Start mock Kubernetes OIDC discovery/JWKS endpoint (no authorization_endpoint/token_endpoint).
    let k8s_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let k8s_issuer = format!("http://{}", k8s_listener.local_addr().unwrap());
    let k8s_iss_clone = k8s_issuer.clone();
    let k8s_handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = k8s_listener.accept().await else {
                break;
            };
            let iss = k8s_iss_clone.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                    let iss = iss.clone();
                    async move {
                        let (status, body) = match req.uri().path() {
                            "/.well-known/openid-configuration" => (
                                200,
                                serde_json::json!({
                                    "issuer": iss,
                                    "jwks_uri": format!("{iss}/openid/v1/jwks"),
                                    "response_types_supported": ["id_token"],
                                    "subject_types_supported": ["public"],
                                    "id_token_signing_alg_values_supported": ["RS256"]
                                })
                                .to_string(),
                            ),
                            "/openid/v1/jwks" => (
                                200,
                                serde_json::json!({
                                    "keys": [{
                                        "kty": "RSA",
                                        "kid": "k8s-sa-key-1",
                                        "alg": "RS256",
                                        "use": "sig",
                                        "n": rs256_test_helper::N_B64,
                                        "e": rs256_test_helper::E_B64
                                    }]
                                })
                                .to_string(),
                            ),
                            _ => (404, "{}".to_owned()),
                        };
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(status)
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from(body)))
                                .unwrap(),
                        )
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let bind: SocketAddr = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap()
    };
    let origin = format!("http://{bind}");
    let policy_csv = "\
g, k8s_namespace:prod-apps, role:k8s-worker
p, role:k8s-worker, objects, *, *, allow
p, role:k8s-worker, tables, *, *, allow
p, role:k8s-worker, credentials, create, *, allow
"
    .to_owned();

    let cfg = ConsoleConfig {
        bind,
        metrics_bind: None,
        public_origin: origin.clone(),
        allow_insecure_loopback: true,
        upload_work_directory: dir.path().join("uploads"),
        interval_seconds: 1,
        allow_direct_admin: true,
        auth: AuthSettings {
            bootstrap_admin_password: Some("irsa-admin-password-123".into()),
            rbac: Some(auth::rbac::Settings {
                scopes: vec![
                    "groups".into(),
                    "k8s_namespace".into(),
                    "k8s_service_account".into(),
                ],
                default_role: None,
                policy_csv,
            }),
            ..Default::default()
        },
        bootstrap: Some(BootstrapSettings {
            controller_seeds: vec![format!("https://{}", ctrl_srv.address())],
            join_token: None,
            pki_dir: Some(pki_dir),
            node_id: Some("console-irsa".into()),
            agent_addr: None,
            tls_dir: None,
            agent_token: None,
            agent_token_file: None,
        }),
        ..Default::default()
    };

    let node = ConsoleNode::start(cfg).await.expect("ConsoleNode::start");
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    let login = client
        .post(format!("{origin}/auth/local/login"))
        .header("Origin", &origin)
        .json(&serde_json::json!({
            "username": "admin",
            "password": "irsa-admin-password-123"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(login.status(), 200);
    let admin_cookie = login.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let admin_sess: serde_json::Value = login.json().await.unwrap();
    let admin_csrf = admin_sess["csrf_token"].as_str().unwrap().to_owned();

    // 1. Hot-reload workload OIDC issuer via Console Admin API (with primary OIDC disabled).
    let put_cfg = client
        .put(format!("{origin}/console/api/admin/auth/config"))
        .header("Cookie", &admin_cookie)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &admin_csrf)
        .json(&serde_json::json!({
            "workload_oidc_issuers": [{
                "name": "k8s-prod",
                "issuer_url": k8s_issuer,
                "audiences": ["gamja-sts"],
                "allowed_algorithms": ["RS256"],
                "enabled": true
            }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(put_cfg.status(), 200);
    let put_json: serde_json::Value = put_cfg.json().await.unwrap();
    assert_eq!(put_json["workload_oidc_issuers"][0]["name"], "k8s-prod");
    assert_eq!(
        put_json["workload_oidc_issuers"][0]["audiences"],
        serde_json::json!(["gamja-sts"])
    );

    let get_cfg = client
        .get(format!("{origin}/console/api/admin/auth/config"))
        .header("Cookie", &admin_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(get_cfg.status(), 200);
    let get_json: serde_json::Value = get_cfg.json().await.unwrap();
    assert_eq!(
        get_json["workload_oidc_issuers"][0]["issuer_url"],
        k8s_issuer
    );

    // 2. Register IAM role mapping for the K8s workload issuer & call /sts AssumeRoleWithWebIdentity.
    let role_arn = "arn:aws:iam::123456789012:role/k8s-irsa-worker";
    let map_resp = client
        .post(format!("{origin}/auth/mapping"))
        .header("Cookie", &admin_cookie)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &admin_csrf)
        .json(&serde_json::json!({
            "role_arn": role_arn,
            "issuer": k8s_issuer,
            "subjects_any": ["system:serviceaccount:prod-apps:worker"],
            "groups_any": [],
            "roles_any": [],
            "allow_any_authenticated": false,
            "console_admin": false,
            "enabled": true,
            "policy_json": "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":[\"s3:*\",\"dynamodb:*\"],\"Resource\":\"*\"}]}"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(map_resp.status(), 204);

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let k8s_jwt = rs256_test_helper::sign_rs256_jwt(
        &serde_json::json!({
            "iss": k8s_issuer,
            "sub": "system:serviceaccount:prod-apps:worker",
            "aud": ["gamja-sts"],
            "iat": now.saturating_sub(5),
            "nbf": now.saturating_sub(5),
            "exp": now + 3600,
            "kubernetes.io": {
                "namespace": "prod-apps",
                "serviceaccount": { "name": "worker", "uid": "sa-uid-1" },
                "pod": { "name": "worker-0", "uid": "pod-uid-1" }
            }
        }),
        "k8s-sa-key-1",
    );
    let session_policy = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::prod-bucket/*"}]}"#;
    let sts_resp = client
        .post(format!("{origin}/sts"))
        .form(&[
            ("Action", "AssumeRoleWithWebIdentity"),
            ("Version", "2011-06-15"),
            ("RoleArn", role_arn),
            ("RoleSessionName", "k8s-pod-session"),
            ("DurationSeconds", "900"),
            ("WebIdentityToken", &k8s_jwt),
            ("Policy", session_policy),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(sts_resp.status(), 200);
    let sts_xml = sts_resp.text().await.unwrap();
    assert!(sts_xml.contains("<AccessKeyId>GJAS"));
    assert!(sts_xml.contains("<SessionToken>"));

    // 3. Managed Service Account (GJSA...) CRUD proxy check through ConsoleNode.
    let create_sa = client
        .post(format!("{origin}/auth/service-accounts"))
        .header("Cookie", &admin_cookie)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &admin_csrf)
        .json(&serde_json::json!({
            "name": "ci-pipeline",
            "description": "CI workload key",
            "policy_json": "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"s3:GetObject\",\"Resource\":\"arn:aws:s3:::prod-bucket/*\"}]}"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_sa.status(), 201);
    let sa_json: serde_json::Value = create_sa.json().await.unwrap();
    let sa_key = sa_json["access_key"].as_str().unwrap().to_owned();
    assert!(sa_key.starts_with("GJSA"));

    let list_sa = client
        .get(format!("{origin}/auth/service-accounts"))
        .header("Cookie", &admin_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(list_sa.status(), 200);

    let patch_sa = client
        .patch(format!("{origin}/auth/service-accounts/{sa_key}"))
        .header("Cookie", &admin_cookie)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &admin_csrf)
        .json(&serde_json::json!({ "disabled": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(patch_sa.status(), 200);
    assert_eq!(
        patch_sa.json::<serde_json::Value>().await.unwrap()["disabled"],
        true
    );

    let del_sa = client
        .delete(format!("{origin}/auth/service-accounts/{sa_key}"))
        .header("Cookie", &admin_cookie)
        .header("Origin", &origin)
        .header("X-CSRF-Token", &admin_csrf)
        .send()
        .await
        .unwrap();
    assert_eq!(del_sa.status(), 204);

    k8s_handle.abort();
    node.shutdown().await?;
    agent_srv.shutdown()?;
    ctrl_srv.shutdown()?;
    Ok(())
}
