use bytes::Bytes;
use contracts::{
    ObjectService, StateCondition, StateMutation, StateStore,
    admission::Credits,
    agent::{
        AgentAdmin, AgentStatus, AgentTelemetry, CapacityAnalysisDto, DeviceOpOutcome,
        DeviceOpRequest, DeviceTelemetry, DiskGcStats, ElasticMemoryStats, IoTelemetryCounters,
        NodeState, NodeStateRequest, OnlineGcReport, OnlineGcRequest, PromotePeer,
        PromoteTermReply, PromoteTermRequest, SealSegmentReport, SealSegmentRequest, StepDownReply,
        StepDownRequest, StoreActivity,
    },
    block::{Access, Attachment, BlockAdmin, BlockOwner, SECTOR_BYTES, VolumeId},
    containers::{Container, Create, Directory, Kind as ContainerKind, UploadActivity},
    files::{
        EntryCondition, FileKind, FileProperty, FileSetAttributes, FilesError, FilesIoPort,
        FilesMetaPort, FilesPort, FilesPropertyPort, FilesTreePort, PropertyChange, TreeEditKind,
        TreeEditRequest, TreeEntrySpec, WriteGroupError, WriteOp, WritePrecondition,
    },
    replication::{
        AuthorityTerm, FetchLogReply, FetchLogRequest, PeerStatus, QuorumReplica, ReadFenceReply,
        ReadFenceRequest, ReconcileReport, ReplicaGroupId, ReplicaId, ReplicaRole, ReplicateReply,
        ReplicatedBatch, ReplicatedEntry, ReplicationStatus, SegmentId, ShardDigest, ShardKey,
        ShardMeta, ShardStore,
    },
    routing::{OwnerEpoch, ShardId},
};
use model::{ChunkId, DatasetId, Error, ObjectCondition, Result, io::Class};
use nfs::{
    Config as NfsConfig, Server as NfsServer, remote::RemoteMountRouter, rpc as nfs_rpc,
    wire::Encoder as NfsEncoder,
};
use nfs_v4::{
    ArgOp, CompoundArgs, CompoundRes, CreateMode4, OpenClaim4, OpenFlag4, OpenOwner4, ResOpData,
    Stateid4,
};
use onc_xdr::{Pack, Unpack};
use pool::Pool;
use std::{
    collections::BTreeMap,
    fs,
    io::{Cursor, Read, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream},
    num::NonZeroU64,
    path::Path,
    process::Command,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};
use transport::{
    AgentClient, AgentEndpoint, AgentPool, AgentPoolConfig, AuthMode, BlockAdminClient,
    BlockAdminPeer, BlockClient, BlockServices, CatalogClient, CatalogServices, ClientConfig,
    FilesClient, FilesServices, MetricsSnapshot, MultiplexServices, ObjectClient, ObjectServices,
    PeerRole, ReplicationClient, ServerConfig, StateClient, StateServices,
    extract_peer_principal_from_pem, peer_writer_identity, start_metrics_server, start_multiplex,
    start_multiplex_tls,
};

const BEARER: &str = "multiplex-5a-test-bearer-token-32bytes";

struct CertBundle {
    ca_pem: Vec<u8>,
    cert_pem: Vec<u8>,
    key_pem: Vec<u8>,
}

struct TestPki {
    dir: tempfile::TempDir,
    ca_pem: Vec<u8>,
}

impl TestPki {
    fn new(cn: &str) -> Result<Self> {
        let dir = tempfile::tempdir()?;
        openssl(
            dir.path(),
            &[
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
                "-nodes",
                "-keyout",
                "ca.key",
                "-out",
                "ca.crt",
                "-days",
                "1",
                "-subj",
                &format!("/CN={cn}"),
            ],
        )?;
        let ca_pem = fs::read(dir.path().join("ca.crt"))?;
        Ok(Self { dir, ca_pem })
    }

    fn issue_server(&self, name: &str) -> Result<CertBundle> {
        self.issue(
            name,
            "extendedKeyUsage=serverAuth,clientAuth\nsubjectAltName=IP:127.0.0.1,URI:spiffe://gamja.local/role/agent/id/agent-1\n",
        )
    }

    fn issue_role(&self, name: &str, role: PeerRole, node_id: &str) -> Result<CertBundle> {
        let uri = role.spiffe_uri(node_id)?;
        let ext = format!("extendedKeyUsage=clientAuth\nsubjectAltName=URI:{uri}\n");
        let bundle = self.issue(name, &ext)?;
        let principal = extract_peer_principal_from_pem(&bundle.cert_pem)?;
        assert_eq!(principal.role, role);
        assert_eq!(principal.node_id, node_id);
        Ok(bundle)
    }

    fn issue_without_spiffe(&self, name: &str) -> Result<CertBundle> {
        self.issue(name, "extendedKeyUsage=clientAuth\n")
    }

    fn issue(&self, name: &str, ext: &str) -> Result<CertBundle> {
        let ext_path = self.dir.path().join(format!("{name}.ext"));
        fs::write(&ext_path, ext)?;
        openssl(
            self.dir.path(),
            &[
                "req",
                "-new",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
                "-nodes",
                "-keyout",
                &format!("{name}.key"),
                "-out",
                &format!("{name}.csr"),
                "-subj",
                &format!("/CN={name}"),
            ],
        )?;
        openssl(
            self.dir.path(),
            &[
                "x509",
                "-req",
                "-in",
                &format!("{name}.csr"),
                "-CA",
                "ca.crt",
                "-CAkey",
                "ca.key",
                "-CAcreateserial",
                "-out",
                &format!("{name}.crt"),
                "-days",
                "1",
                "-extfile",
                &format!("{name}.ext"),
            ],
        )?;
        Ok(CertBundle {
            ca_pem: self.ca_pem.clone(),
            cert_pem: fs::read(self.dir.path().join(format!("{name}.crt")))?,
            key_pem: fs::read(self.dir.path().join(format!("{name}.key")))?,
        })
    }
}

fn openssl(dir: &Path, args: &[&str]) -> Result<()> {
    let out = Command::new("openssl")
        .current_dir(dir)
        .args(args)
        .output()?;
    if !out.status.success() {
        return Err(Error::Conflict(format!(
            "openssl failed: {}",
            String::from_utf8_lossy(&out.stderr)
        )));
    }
    Ok(())
}

fn id16(n: u8) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[15] = n;
    b
}

struct MockQuorum {
    id: ReplicaId,
    applied: AtomicU64,
}

impl QuorumReplica for MockQuorum {
    fn replica_id(&self) -> ReplicaId {
        self.id
    }
    fn replicate_batch(&self, batch: &ReplicatedBatch) -> Result<ReplicateReply> {
        batch.validate()?;
        self.applied.store(batch.last_order(), Ordering::SeqCst);
        Ok(ReplicateReply::Accepted {
            term: batch.term,
            durable_order: batch.last_order(),
        })
    }
    fn read_fence(&self, request: ReadFenceRequest) -> Result<ReadFenceReply> {
        request.validate()?;
        Ok(ReadFenceReply::Confirmed {
            term: request.term,
            durable_order: self.applied.load(Ordering::SeqCst),
        })
    }
    fn fetch_log(&self, request: FetchLogRequest) -> Result<FetchLogReply> {
        request.validate()?;
        Ok(FetchLogReply {
            term: request.min_term,
            leader_commit: self.applied.load(Ordering::SeqCst),
            earliest_retained_order: 0,
            batches: Vec::new(),
            has_more: false,
        })
    }
}

struct MockShards {
    id: ReplicaId,
    map: Mutex<BTreeMap<ShardKey, (ShardMeta, Vec<u8>)>>,
}

impl ShardStore for MockShards {
    fn replica_id(&self) -> ReplicaId {
        self.id
    }
    fn put_shard(&self, meta: ShardMeta, input: &mut dyn Read) -> Result<()> {
        meta.validate()?;
        let mut data = Vec::new();
        input.read_to_end(&mut data)?;
        self.map.lock().unwrap().insert(meta.key, (meta, data));
        Ok(())
    }
    fn get_shard(&self, key: ShardKey, output: &mut dyn Write) -> Result<ShardMeta> {
        let map = self.map.lock().unwrap();
        let (meta, data) = map.get(&key).ok_or(Error::NotFound)?;
        output.write_all(data)?;
        Ok(*meta)
    }
    fn get_shard_range(
        &self,
        key: ShardKey,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<ShardMeta> {
        let map = self.map.lock().unwrap();
        let (meta, data) = map.get(&key).ok_or(Error::NotFound)?;
        let end = (offset + length) as usize;
        output.write_all(&data[offset as usize..end])?;
        Ok(*meta)
    }
    fn head_shard(&self, key: ShardKey, _verify: bool) -> Result<ShardMeta> {
        self.map
            .lock()
            .unwrap()
            .get(&key)
            .map(|(m, _)| *m)
            .ok_or(Error::NotFound)
    }
    fn delete_shard(&self, key: ShardKey) -> Result<()> {
        self.map.lock().unwrap().remove(&key);
        Ok(())
    }
}

struct MockCatalog {
    containers: Mutex<Vec<Container>>,
    next_dataset: AtomicU64,
    next_slot: AtomicU64,
    active_leases: Arc<AtomicUsize>,
    pending_dataset: AtomicU64,
}

impl MockCatalog {
    fn new(initial: Vec<Container>) -> Self {
        Self {
            containers: Mutex::new(initial),
            next_dataset: AtomicU64::new(100),
            next_slot: AtomicU64::new(10),
            active_leases: Arc::new(AtomicUsize::new(0)),
            pending_dataset: AtomicU64::new(0),
        }
    }
}

struct LeaseCounter(Arc<AtomicUsize>);
impl Drop for LeaseCounter {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Directory for MockCatalog {
    fn containers(&self, kind: ContainerKind) -> Result<Vec<Container>> {
        Ok(self
            .containers
            .lock()
            .unwrap()
            .iter()
            .filter(|c| c.kind == kind)
            .cloned()
            .collect())
    }
    fn create(&self, request: Create) -> Result<Container> {
        let mut list = self.containers.lock().unwrap();
        if list
            .iter()
            .any(|c| c.kind == request.kind && c.name == request.name)
        {
            return Err(Error::Conflict("container exists".into()));
        }
        let ds = self.next_dataset.fetch_add(1, Ordering::SeqCst);
        let slot = if request.kind == ContainerKind::Share {
            self.next_slot.fetch_add(1, Ordering::SeqCst) as u32
        } else {
            0
        };
        let c = Container {
            kind: request.kind,
            name: request.name.clone(),
            id: request.name,
            dataset: ds,
            revision: 1,
            slot,
            read_only: request.read_only,
        };
        list.push(c.clone());
        Ok(c)
    }
    fn delete(&self, kind: ContainerKind, name: &str, revision: u64) -> Result<()> {
        let mut list = self.containers.lock().unwrap();
        let pos = list
            .iter()
            .position(|c| c.kind == kind && c.name == name)
            .ok_or(Error::NotFound)?;
        if list[pos].revision != revision {
            return Err(Error::Conflict("revision mismatch".into()));
        }
        list.remove(pos);
        Ok(())
    }
    fn enter(&self, dataset: DatasetId) -> Result<Box<dyn Send + Sync>> {
        let list = self.containers.lock().unwrap();
        if !list.iter().any(|c| c.dataset == dataset.0) {
            return Err(Error::NotFound);
        }
        self.active_leases.fetch_add(1, Ordering::SeqCst);
        Ok(Box::new(LeaseCounter(self.active_leases.clone())))
    }
}

impl UploadActivity for MockCatalog {
    fn has_pending(&self, dataset: DatasetId) -> Result<bool> {
        Ok(self.pending_dataset.load(Ordering::SeqCst) == dataset.0)
    }
}

struct MockAgentAdmin {
    node_state: Mutex<NodeState>,
    gc_runs: AtomicU64,
}

impl MockAgentAdmin {
    fn new() -> Self {
        Self {
            node_state: Mutex::new(NodeState::Active),
            gc_runs: AtomicU64::new(0),
        }
    }

    fn sample_telemetry(&self) -> AgentTelemetry {
        let state = *self.node_state.lock().unwrap();
        let gc_runs = self.gc_runs.load(Ordering::SeqCst);
        let status = AgentStatus {
            replica_id: ReplicaId(id16(1)),
            pool_id: "pool-test-01".into(),
            node_id: "agent-1".into(),
            rack: "rack-a".into(),
            node_state: state,
            role: ReplicaRole::Primary,
            group_id: Some(ReplicaGroupId(id16(9))),
            last_term: AuthorityTerm(4),
            last_order: 120,
            committed_order: 120,
            applied_order: 120,
            generation: 55,
            uptime_secs: 321,
            version: "0.1.0".into(),
            disk: DiskGcStats {
                capacity_bytes: 128 << 20,
                committed_bytes: 16 << 20,
                reusable_bytes: 4 << 20,
                unallocated_bytes: 108 << 20,
                append_only: false,
                oldest_pinned_snapshot_age_secs: 12,
                pending_free_segments: 3,
                gc_runs_total: gc_runs,
                gc_reclaimed_bytes_total: gc_runs * 4096,
                gc_adaptive_threshold_percent: 50,
            },
            memory: ElasticMemoryStats {
                budget_bytes: 64 << 20,
                used_bytes: 12 << 20,
                peak_bytes: 20 << 20,
                cache_bytes: 8 << 20,
                rss_bytes: Some(24 << 20),
                s3_fifo_small_entries: 16,
                s3_fifo_main_entries: 128,
                s3_fifo_ghost_entries: 32,
                s3_fifo_hits_total: 1000,
                s3_fifo_misses_total: 42,
                s3_fifo_promotions_total: 19,
                elastic_reclaims_total: 5,
                elastic_reclaimed_bytes_total: 2 << 20,
                memory_denials_total: 1,
            },
            replication: Some(ReplicationStatus {
                role: ReplicaRole::Primary,
                group: ReplicaGroupId(id16(9)),
                replica: ReplicaId(id16(1)),
                term: AuthorityTerm(4),
                committed_order: 120,
                applied_order: 120,
                fenced: state == NodeState::Fenced,
                peers: vec![PeerStatus {
                    replica: ReplicaId(id16(2)),
                    node: "agent-2".into(),
                    reachable: true,
                    durable_order: 119,
                }],
                local_shards: 14,
                local_shard_bytes: 64 << 20,
                stripe_manifests: 2,
                last_reconcile: Some(ReconcileReport {
                    stripes_scanned: 2,
                    stripes_healthy: 2,
                    stripes_degraded: 0,
                    stripes_unrecoverable: 0,
                    stripes_repaired: 1,
                    shards_repaired: 1,
                    corrupt_shards_healed: 0,
                    bytes_repaired: 65536,
                    brake_triggered: None,
                }),
                auto_seal: contracts::replication::AutoSealStats {
                    sealed_segments_total: 3,
                    sealed_bytes_total: 192 << 20,
                    skipped_insufficient_domains_total: 0,
                    errors_total: 0,
                    last_seal_unix_ms: 1_700_000_000_000,
                },
                orphan_gc: contracts::replication::OrphanShardGcStats {
                    pending_deletes: 2,
                    deleted_remote_shards_total: 4,
                    deleted_local_orphans_total: 1,
                    reclaimed_shard_bytes_total: 160 << 20,
                    reverse_scrub_runs_total: 7,
                },
            }),
            activity: StoreActivity {
                transactions: 1,
                journal_appends: 0,
                journal_waiters: 0,
                read_views: 2,
                write_waiters: 0,
                draining: state == NodeState::Draining,
            },
            rpc_addr: "127.0.0.1:7000".into(),
            metrics_addr: Some("127.0.0.1:9090".into()),
            in_flight_maintenance: Vec::new(),
        };
        let mut io = IoTelemetryCounters {
            reads: 500,
            writes: 250,
            read_bytes: 8 << 20,
            write_bytes: 4 << 20,
            errors: 2,
            latency: [0; 64],
        };
        io.latency[16] = 400;
        io.latency[20] = 350;
        AgentTelemetry {
            status,
            io,
            devices: vec![DeviceTelemetry {
                id: 0,
                uuid: "dev-0".into(),
                path: Some("/var/lib/gamja/pool.img".into()),
                error: None,
                kind: "file".into(),
                state: "online".into(),
                capacity_bytes: 128 << 20,
                observed_capacity_bytes: 128 << 20,
                committed_bytes: 16 << 20,
                pending_bytes: 0,
                logical_sector_bytes: 4096,
                physical_sector_bytes: 4096,
            }],
        }
    }
}

impl AgentAdmin for MockAgentAdmin {
    fn status(&self) -> Result<AgentStatus> {
        Ok(self.sample_telemetry().status)
    }
    fn telemetry(&self) -> Result<AgentTelemetry> {
        Ok(self.sample_telemetry())
    }
    fn replication_status(&self) -> Result<Option<ReplicationStatus>> {
        Ok(self.sample_telemetry().status.replication)
    }
    fn trigger_online_gc(&self, request: OnlineGcRequest) -> Result<OnlineGcReport> {
        request.validate()?;
        let runs = self.gc_runs.fetch_add(1, Ordering::SeqCst) + 1;
        Ok(OnlineGcReport {
            ran: !request.dry_run,
            generation: 55 + runs,
            free_segments: 2,
            retained_segments: 8,
            reclaimed_bytes: 4096,
            detail: "ok".into(),
        })
    }
    fn trigger_reconcile(&self) -> Result<ReconcileReport> {
        Ok(ReconcileReport {
            stripes_scanned: 2,
            stripes_healthy: 2,
            stripes_repaired: 1,
            shards_repaired: 1,
            bytes_repaired: 65536,
            ..Default::default()
        })
    }
    fn set_node_state(&self, request: NodeStateRequest) -> Result<NodeState> {
        request.validate()?;
        let mut state = self.node_state.lock().unwrap();
        *state = request.state;
        Ok(*state)
    }
    fn planned_step_down(&self, request: StepDownRequest) -> Result<StepDownReply> {
        request.validate()?;
        Ok(StepDownReply {
            fenced_term: request.expected_term,
            final_order: 120,
        })
    }
    fn promote_term(&self, request: PromoteTermRequest) -> Result<PromoteTermReply> {
        request.validate()?;
        Ok(PromoteTermReply {
            term: request.new_term,
            leader: ReplicaId(id16(1)),
            durable_order: request.min_required_order.max(120),
        })
    }
    fn seal_segment(&self, request: SealSegmentRequest) -> Result<SealSegmentReport> {
        request.validate()?;
        Ok(SealSegmentReport {
            segments_sealed: 1,
            bytes_sealed: 64 * 1024,
            detail: "sealed".into(),
        })
    }
    fn analyze_capacity(&self) -> Result<CapacityAnalysisDto> {
        Ok(CapacityAnalysisDto {
            allocated_extent_bytes: 16 << 20,
            reusable_extent_bytes: 4 << 20,
            unallocated_extent_bytes: 108 << 20,
            generation: 55,
            ..Default::default()
        })
    }
    fn device_op(&self, _request: DeviceOpRequest) -> Result<DeviceOpOutcome> {
        Ok(DeviceOpOutcome {
            detail: "accepted".into(),
            analysis: None,
            submitted: true,
        })
    }
}

#[test]
fn single_port_7000_mtls_multiplexes_all_owner_services_and_enforces_spiffe_rbac() -> Result<()> {
    let pki = TestPki::new("Gamja-5A-CA")?;
    let server_cert = pki.issue_server("agent-1")?;
    let csi_node = pki.issue_role("csi-node", PeerRole::CsiNode, "node-1")?;
    let csi_ctrl = pki.issue_role("csi-ctrl", PeerRole::CsiController, "ctrl-csi-1")?;
    let peer_agent = pki.issue_role("peer-agent", PeerRole::Agent, "agent-2")?;
    let gw_s3 = pki.issue_role("gw-s3", PeerRole::GatewayS3, "gw-s3-1")?;
    let gw_nfs = pki.issue_role("gw-nfs", PeerRole::GatewayNfs, "gw-nfs-1")?;
    let gw_reg = pki.issue_role("gw-reg", PeerRole::GatewayRegistry, "gw-reg-1")?;
    let gw_dav = pki.issue_role("gw-dav", PeerRole::GatewayWebdav, "gw-dav-1")?;
    let console = pki.issue_role("console", PeerRole::Console, "console-1")?;
    let controller = pki.issue_role("controller", PeerRole::Controller, "ctrl-1")?;
    let no_spiffe = pki.issue_without_spiffe("legacy-client")?;

    let work = tempfile::tempdir()?;
    let pool = Arc::new(Pool::create_image(
        work.path().join("agent.img"),
        128 << 20,
        volume::Limits::default(),
    )?);

    // Block shard + volume + writer attachment bound to csi_node's cert fingerprint.
    let shard_id = ShardId(7);
    let block_owner = Arc::new(pool.block_owner(shard_id));
    let volume_id = VolumeId(id16(5));
    let epoch = OwnerEpoch(3);
    let csi_writer = peer_writer_identity(&csi_node.cert_pem)?;
    let attachment = Attachment {
        generation: 1,
        writer: csi_writer,
    };
    block_owner.create(volume_id, epoch, (SECTOR_BYTES * 8) as u64)?;
    block_owner.grant(volume_id, epoch, attachment)?;

    let user_objects = pool.user_objects();
    let s3_parts = pool.tenant_protocol_objects("s3-parts")?;
    let registry_objects = pool.protocol_objects("registry")?;
    let web_parts = pool.tenant_protocol_objects("web-multipart-parts")?;

    let state_pool = pool.clone();
    let state_services =
        StateServices::new().with_resolver(Arc::new(move |ns| state_pool.protocol_records(ns)));

    let files_port = pool.files_port(DatasetId(10), true)?;
    let catalog = Arc::new(MockCatalog::new(vec![Container {
        kind: ContainerKind::Share,
        name: "shared".into(),
        id: "shared".into(),
        dataset: 10,
        revision: 1,
        slot: 1,
        read_only: false,
    }]));
    catalog.pending_dataset.store(10, Ordering::SeqCst);
    let quorum = Arc::new(MockQuorum {
        id: ReplicaId(id16(1)),
        applied: AtomicU64::new(0),
    });
    let shards = Arc::new(MockShards {
        id: ReplicaId(id16(1)),
        map: Mutex::new(BTreeMap::new()),
    });
    let admin = Arc::new(MockAgentAdmin::new());

    let services = MultiplexServices::default()
        .with_block(BlockServices {
            owner: block_owner.clone(),
            local_writer: None,
        })
        .with_block_admin(BlockAdminPeer::role_authorized(block_owner.clone(), false))
        .with_quorum(quorum.clone())
        .with_shards(shards.clone())
        .with_objects(
            ObjectServices::scoped()
                .with_scope("user", user_objects)
                .with_scope("tenant:s3-parts", s3_parts)
                .with_scope("protocol:registry", registry_objects)
                .with_scope("tenant:web-multipart-parts", web_parts),
        )
        .with_state(state_services)
        .with_files(FilesServices::new().with_dataset(DatasetId(10), files_port.clone()))
        .with_catalog(CatalogServices::new(catalog.clone()).with_upload_activity(catalog.clone()))
        .with_agent_admin(admin.clone());

    let mut cfg = ServerConfig::mtls(SocketAddr::from((IpAddr::V4(Ipv4Addr::LOCALHOST), 0)));
    cfg.max_workers = 8;
    let server = start_multiplex_tls(
        cfg,
        services,
        &server_cert.cert_pem,
        &server_cert.key_pem,
        &server_cert.ca_pem,
    )?;
    let addr = server.address();

    // 1. Legacy cert WITHOUT SPIFFE SAN fails closed (401 Unauthorized).
    let no_spiffe_agent = AgentClient::with_tls(
        ClientConfig::mtls(addr),
        &no_spiffe.ca_pem,
        &no_spiffe.cert_pem,
        &no_spiffe.key_pem,
    )?;
    assert!(matches!(no_spiffe_agent.status(), Err(Error::Unauthorized)));

    // 2. Block data path (CsiNode allowed; GatewayS3 denied) & BlockAdmin (CsiController allowed; CsiNode denied).
    let block_client = BlockClient::with_tls(
        ClientConfig::mtls(addr),
        &csi_node.ca_pem,
        &csi_node.cert_pem,
        &csi_node.key_pem,
    )?;
    let access = Access {
        volume: volume_id,
        shard: shard_id,
        owner_epoch: epoch,
        attachment,
    };
    let sector = vec![0x5Au8; SECTOR_BYTES];
    block_client.write_and_flush(access, 0, &sector)?;
    let mut read_sector = vec![0u8; SECTOR_BYTES];
    block_client.read(access, 0, &mut read_sector)?;
    assert_eq!(read_sector, sector);

    assert!(matches!(
        BlockClient::with_tls(
            ClientConfig::mtls(addr),
            &gw_s3.ca_pem,
            &gw_s3.cert_pem,
            &gw_s3.key_pem,
        ),
        Err(Error::Unauthorized)
    ));

    let vol2 = VolumeId(id16(6));
    let block_admin_ctrl = BlockAdminClient::with_tls(
        ClientConfig::mtls(addr),
        shard_id,
        block_owner.pool_id(),
        &csi_ctrl.ca_pem,
        &csi_ctrl.cert_pem,
        &csi_ctrl.key_pem,
    )?;
    block_admin_ctrl.create(vol2, epoch, (SECTOR_BYTES * 4) as u64)?;
    let block_admin_denied = BlockAdminClient::with_tls(
        ClientConfig::mtls(addr),
        shard_id,
        block_owner.pool_id(),
        &csi_node.ca_pem,
        &csi_node.cert_pem,
        &csi_node.key_pem,
    )?;
    assert!(matches!(
        block_admin_denied.delete(vol2, epoch),
        Err(Error::Unauthorized)
    ));

    // 3. Replication (Agent allowed; GatewayS3 denied).
    let repl_client = ReplicationClient::with_tls(
        ReplicaId(id16(1)),
        ClientConfig::mtls(addr),
        &peer_agent.ca_pem,
        &peer_agent.cert_pem,
        &peer_agent.key_pem,
    )?;
    let payload = b"replicated-entry".to_vec();
    let batch = ReplicatedBatch {
        group: ReplicaGroupId(id16(9)),
        term: AuthorityTerm(4),
        leader: ReplicaId(id16(2)),
        prev_order: 0,
        prev_term: AuthorityTerm::ZERO,
        leader_commit: 0,
        entries: vec![ReplicatedEntry {
            order: 1,
            epoch: 1,
            origin_incarnation: id16(3),
            origin_sequence: 1,
            mutation: b"M1".to_vec(),
            payload_hash: ChunkId::from_bytes(&payload),
            payload: Bytes::from(payload),
        }],
    };
    assert_eq!(
        repl_client.replicate_batch(&batch)?,
        ReplicateReply::Accepted {
            term: AuthorityTerm(4),
            durable_order: 1
        }
    );
    let shard_bytes = vec![0x33u8; 4096];
    let skey = ShardKey {
        segment: SegmentId(id16(8)),
        shard_index: 0,
    };
    let smeta = ShardMeta {
        key: skey,
        len: shard_bytes.len() as u64,
        digest: ShardDigest::from_bytes(&shard_bytes),
        manifest_epoch: 1,
    };
    repl_client.put_shard(smeta, &mut shard_bytes.as_slice())?;
    let mut got_shard = Vec::new();
    assert_eq!(repl_client.get_shard(skey, &mut got_shard)?, smeta);
    assert_eq!(got_shard, shard_bytes);

    let repl_denied = ReplicationClient::with_tls(
        ReplicaId(id16(1)),
        ClientConfig::mtls(addr),
        &gw_s3.ca_pem,
        &gw_s3.cert_pem,
        &gw_s3.key_pem,
    )?;
    assert!(matches!(
        repl_denied.head_shard(skey, false),
        Err(Error::Unauthorized)
    ));

    // 4. Objects + CMD 25 cloning + scope RBAC.
    let s3_user = ObjectClient::with_tls(
        ClientConfig::mtls(addr),
        1,
        &gw_s3.ca_pem,
        &gw_s3.cert_pem,
        &gw_s3.key_pem,
    )?
    .with_scope("user")?;
    let obj = s3_user.put_object_bytes(
        DatasetId(10),
        "src.bin",
        b"hello-clone-world",
        ObjectCondition::Missing,
        b"meta-v1",
    )?;
    let cloning = s3_user
        .cloning()
        .expect("pool UserObjects advertises ObjectCloning over CMD 25");
    assert_ne!(cloning.domain_id(), [0; 16]);
    assert!(cloning.max_bytes() > 0);
    let cloned = cloning.clone_object(
        cloning.domain_id(),
        &obj,
        "dst.bin",
        ObjectCondition::Missing,
        b"meta-v2",
    )?;
    assert_eq!(cloned.size, obj.size);
    let mut cloned_out = Vec::new();
    s3_user.get_range(&cloned, 0, cloned.size, &mut cloned_out)?;
    assert_eq!(cloned_out, b"hello-clone-world");

    // GatewayS3 allowed on tenant:s3-parts, DENIED on protocol:registry & tenant:web-multipart-parts.
    let s3_parts_client = s3_user.clone().with_scope("tenant:s3-parts")?;
    s3_parts_client.put_object_bytes(
        DatasetId(10),
        "part-1",
        b"part-bytes",
        ObjectCondition::Missing,
        &[],
    )?;
    let s3_reg_denied = s3_user.clone().with_scope("protocol:registry")?;
    assert!(matches!(
        s3_reg_denied.list_objects(DatasetId(10), "", None, 10),
        Err(Error::Unauthorized)
    ));
    let s3_web_denied = s3_user.with_scope("tenant:web-multipart-parts")?;
    assert!(matches!(
        s3_web_denied.list_objects(DatasetId(10), "", None, 10),
        Err(Error::Unauthorized)
    ));

    // GatewayRegistry allowed ONLY on protocol:registry (SYSTEM_DATASET), denied on user.
    let reg_ok = ObjectClient::with_tls(
        ClientConfig::mtls(addr),
        1,
        &gw_reg.ca_pem,
        &gw_reg.cert_pem,
        &gw_reg.key_pem,
    )?
    .with_scope("protocol:registry")?;
    reg_ok.put_object_bytes(
        pool::SYSTEM_DATASET,
        "blobs/sha256/abc",
        b"layer",
        ObjectCondition::Any,
        &[],
    )?;
    let reg_denied = reg_ok.with_scope("user")?;
    assert!(matches!(
        reg_denied.head_object(DatasetId(10), "src.bin"),
        Err(Error::Unauthorized)
    ));

    // Console allowed on user, protocol:registry, tenant:web-multipart-parts, DENIED on tenant:s3-parts.
    let console_obj = ObjectClient::with_tls(
        ClientConfig::mtls(addr),
        1,
        &console.ca_pem,
        &console.cert_pem,
        &console.key_pem,
    )?
    .with_scope("tenant:web-multipart-parts")?;
    console_obj.put_object_bytes(DatasetId(10), "upload-1", b"web", ObjectCondition::Any, &[])?;
    assert!(matches!(
        console_obj
            .with_scope("tenant:s3-parts")?
            .list_objects(DatasetId(10), "", None, 10),
        Err(Error::Unauthorized)
    ));

    // 5. State (/v1/state) + namespaces + Console registry(RO) + large >60KiB value + CAS + read_inline_batch.
    let s3_state = StateClient::with_tls(
        ClientConfig::mtls(addr),
        "s3-state",
        &gw_s3.ca_pem,
        &gw_s3.cert_pem,
        &gw_s3.key_pem,
    )?;
    s3_state.save("k1", b"v1")?;
    assert_eq!(s3_state.load("k1")?.as_deref(), Some(&b"v1"[..]));
    let big_state = vec![0xABu8; 96 * 1024]; // > 60 KiB inline limit -> exercises streaming save/load
    s3_state.save("big", &big_state)?;
    assert_eq!(s3_state.load("big")?.as_deref(), Some(big_state.as_slice()));
    s3_state.apply(&[
        StateMutation {
            key: "cas-a".into(),
            condition: StateCondition::Missing,
            value: Some(b"alpha".to_vec()),
        },
        StateMutation {
            key: "cas-b".into(),
            condition: StateCondition::Missing,
            value: Some(b"beta".to_vec()),
        },
    ])?;
    assert!(matches!(
        s3_state.apply(&[StateMutation {
            key: "cas-a".into(),
            condition: StateCondition::Missing,
            value: Some(b"dup".to_vec()),
        }]),
        Err(Error::Conflict(_))
    ));
    let batch_read = s3_state.read_inline_batch(&["cas-a", "missing", "cas-b"])?;
    assert_eq!(batch_read[0].as_deref(), Some(&b"alpha"[..]));
    assert_eq!(batch_read[1], None);
    assert_eq!(batch_read[2].as_deref(), Some(&b"beta"[..]));
    let page = s3_state.list("cas-", None, 10)?;
    assert_eq!(page.keys, vec!["cas-a", "cas-b"]);
    s3_state.remove("k1")?;
    assert_eq!(s3_state.load("k1")?, None);

    // GatewayS3 DENIED on registry & nfs-10.
    let s3_reg_state = StateClient::with_tls(
        ClientConfig::mtls(addr),
        "registry",
        &gw_s3.ca_pem,
        &gw_s3.cert_pem,
        &gw_s3.key_pem,
    )?;
    assert!(matches!(s3_reg_state.load("x"), Err(Error::Unauthorized)));

    // GatewayRegistry writes registry; Console can READ registry but CANNOT write/remove/apply!
    let reg_state = StateClient::with_tls(
        ClientConfig::mtls(addr),
        "registry",
        &gw_reg.ca_pem,
        &gw_reg.cert_pem,
        &gw_reg.key_pem,
    )?;
    reg_state.save("repo/tag", b"digest-1")?;
    let console_reg_ro = StateClient::with_tls(
        ClientConfig::mtls(addr),
        "registry",
        &console.ca_pem,
        &console.cert_pem,
        &console.key_pem,
    )?;
    assert_eq!(
        console_reg_ro.load("repo/tag")?.as_deref(),
        Some(&b"digest-1"[..])
    );
    assert!(matches!(
        console_reg_ro.save("repo/tag", b"mutated"),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        console_reg_ro.remove("repo/tag"),
        Err(Error::Unauthorized)
    ));

    // GatewayNfs allowed on nfs-10, denied on identity.
    let nfs_state = StateClient::with_tls(
        ClientConfig::mtls(addr),
        "nfs-10",
        &gw_nfs.ca_pem,
        &gw_nfs.cert_pem,
        &gw_nfs.key_pem,
    )?;
    nfs_state.save("client/1", b"confirmed")?;
    assert_eq!(
        nfs_state.load("client/1")?.as_deref(),
        Some(&b"confirmed"[..])
    );
    let nfs_id_denied = StateClient::with_tls(
        ClientConfig::mtls(addr),
        "identity",
        &gw_nfs.ca_pem,
        &gw_nfs.cert_pem,
        &gw_nfs.key_pem,
    )?;
    assert!(matches!(nfs_id_denied.load("u"), Err(Error::Unauthorized)));

    // 6. Files (/v1/files*) — GatewayNfs & GatewayWebdav allowed, GatewayS3 denied.
    let files_client = FilesClient::with_tls(
        ClientConfig::mtls(addr),
        Some(DatasetId(10)),
        &gw_dav.ca_pem,
        &gw_dav.cert_pem,
        &gw_dav.key_pem,
    )?;
    let info = files_client.export_info().unwrap();
    assert_eq!(info.dataset, 10);
    let f_inode = files_client
        .create(
            info.root,
            "doc.txt",
            FileKind::File,
            &FileSetAttributes {
                mode: Some(0o644),
                ..Default::default()
            },
            None,
        )
        .unwrap();
    assert_eq!(files_client.lookup(info.root, "doc.txt").unwrap(), f_inode);
    assert_eq!(
        files_client.lookup(info.root, "nope"),
        Err(FilesError::NotFound)
    );
    let attrs = files_client.getattr(f_inode).unwrap();
    assert_eq!(
        files_client
            .write_checked(f_inode, attrs.generation, attrs.change, 0, b"first-")
            .unwrap(),
        6
    );
    // write_group with stale generation rejects cleanly without publishing.
    let rej = files_client
        .write_group(&[WriteOp {
            inode: f_inode,
            offset: 6,
            data: b"bad".to_vec(),
            precondition: Some(WritePrecondition {
                expected_generation: Some(attrs.generation + 99),
                require_regular_file: true,
                caller_uid: None,
                caller_gids: Vec::new(),
            }),
        }])
        .unwrap_err();
    assert!(matches!(
        rej,
        WriteGroupError::Rejected {
            inode,
            error: FilesError::Stale
        } if inode == f_inode
    ));
    let counts = files_client
        .write_group(&[WriteOp {
            inode: f_inode,
            offset: 6,
            data: b"second".to_vec(),
            precondition: Some(WritePrecondition {
                expected_generation: Some(attrs.generation),
                require_regular_file: true,
                caller_uid: None,
                caller_gids: Vec::new(),
            }),
        }])
        .unwrap();
    assert_eq!(counts, vec![6]);
    let mut streamed = Vec::new();
    assert_eq!(
        files_client
            .read_stream(f_inode, None, 0, 100, &mut streamed)
            .unwrap(),
        12
    );
    assert_eq!(streamed, b"first-second");

    // Streaming replace_file + properties_patch + tree_edit.
    let big_body = vec![0x7Cu8; 160 * 1024];
    let prop = FileProperty {
        namespace: "DAV:".into(),
        name: "author".into(),
        value: b"gamja".to_vec(),
    };
    let replaced = files_client
        .replace_file(
            info.root,
            "streamed.bin",
            EntryCondition::Missing,
            b"app-meta",
            Some(std::slice::from_ref(&prop)),
            &mut Cursor::new(&big_body),
        )
        .unwrap();
    assert_eq!(replaced.size, big_body.len() as u64);
    assert_eq!(
        files_client.properties_get(replaced.inode).unwrap(),
        vec![prop]
    );
    let (_, meta_bytes) = files_client
        .metadata_for_version(replaced.inode, replaced.generation, replaced.change)
        .unwrap();
    assert_eq!(meta_bytes, b"app-meta");
    let patched = files_client
        .properties_patch(
            info.root,
            "streamed.bin",
            EntryCondition::Any,
            &[PropertyChange {
                set: true,
                property: FileProperty {
                    namespace: "custom:".into(),
                    name: "tag".into(),
                    value: b"v2".to_vec(),
                },
            }],
        )
        .unwrap();
    assert_eq!(files_client.properties_get(patched.inode).unwrap().len(), 2);
    let dir_src = files_client
        .create(
            info.root,
            "dir-src",
            FileKind::Directory,
            &FileSetAttributes {
                mode: Some(0o755),
                ..Default::default()
            },
            None,
        )
        .unwrap();
    let child_in = files_client
        .create(
            dir_src,
            "nested.txt",
            FileKind::File,
            &FileSetAttributes::default(),
            None,
        )
        .unwrap();
    assert_eq!(files_client.write(child_in, 0, b"nested").unwrap(), 6);
    let epoch_val = files_client.tree_epoch().unwrap();
    let copied = files_client
        .tree_edit(
            &TreeEditRequest {
                kind: TreeEditKind::CopyTree,
                source: TreeEntrySpec {
                    parent: info.root,
                    name: "dir-src".into(),
                    condition: EntryCondition::Any,
                },
                target: TreeEntrySpec {
                    parent: info.root,
                    name: "dir-copy".into(),
                    condition: EntryCondition::Missing,
                },
                epoch: epoch_val,
                recursive: true,
            },
            &AtomicBool::new(false),
        )
        .unwrap();
    assert_eq!(copied.kind, FileKind::Directory);
    let copied_child = files_client.lookup(copied.inode, "nested.txt").unwrap();
    let mut nested_out = [0u8; 16];
    let n = files_client.read(copied_child, 0, &mut nested_out).unwrap();
    assert_eq!(&nested_out[..n], b"nested");

    let files_denied_s3 = FilesClient::with_tls(
        ClientConfig::mtls(addr),
        Some(DatasetId(10)),
        &gw_s3.ca_pem,
        &gw_s3.cert_pem,
        &gw_s3.key_pem,
    )?;
    assert_eq!(files_denied_s3.export_info(), Err(FilesError::Permission));

    // 7. Catalog (/v1/catalog) — GatewayS3 can mutate Buckets ONLY, not Shares; GatewayNfs RO + lease!
    let cat_s3 = CatalogClient::with_tls(
        ClientConfig::mtls(addr),
        &gw_s3.ca_pem,
        &gw_s3.cert_pem,
        &gw_s3.key_pem,
    )?;
    let bucket = cat_s3.create(Create {
        kind: ContainerKind::Bucket,
        name: "my-bucket".into(),
        read_only: false,
        uid: None,
        gid: None,
        mode: None,
    })?;
    assert_eq!(cat_s3.bucket("my-bucket")?, DatasetId(bucket.dataset));
    assert!(matches!(
        cat_s3.create(Create {
            kind: ContainerKind::Share,
            name: "forbidden-share".into(),
            read_only: false,
            uid: None,
            gid: None,
            mode: None,
        }),
        Err(Error::Unauthorized)
    ));
    cat_s3.delete(ContainerKind::Bucket, "my-bucket", bucket.revision)?;

    let cat_nfs = CatalogClient::with_tls(
        ClientConfig::mtls(addr),
        &gw_nfs.ca_pem,
        &gw_nfs.cert_pem,
        &gw_nfs.key_pem,
    )?;
    assert_eq!(cat_nfs.containers(ContainerKind::Share)?.len(), 1);
    assert!(cat_nfs.has_pending(DatasetId(10))?);
    assert!(!cat_nfs.has_pending(DatasetId(99))?);
    {
        let _lease = cat_nfs.enter(DatasetId(10))?;
        assert_eq!(catalog.active_leases.load(Ordering::SeqCst), 1);
    }
    assert_eq!(catalog.active_leases.load(Ordering::SeqCst), 0);
    assert!(matches!(
        cat_nfs.create(Create {
            kind: ContainerKind::Bucket,
            name: "nfs-nope".into(),
            read_only: false,
            uid: None,
            gid: None,
            mode: None,
        }),
        Err(Error::Unauthorized)
    ));

    // 8. AgentAdmin (/v1/agent/*) — Console RO allowed, Console admin denied; Controller full admin allowed.
    let agent_console = AgentClient::with_tls(
        ClientConfig::mtls(addr),
        &console.ca_pem,
        &console.cert_pem,
        &console.key_pem,
    )?;
    assert_eq!(agent_console.status()?.node_id, "agent-1");
    assert_eq!(agent_console.telemetry()?.devices.len(), 1);
    assert!(agent_console.replication_status()?.is_some());
    assert!(matches!(
        agent_console.trigger_online_gc(OnlineGcRequest::default()),
        Err(Error::Unauthorized)
    ));

    let agent_ctrl = AgentClient::with_tls(
        ClientConfig::mtls(addr),
        &controller.ca_pem,
        &controller.cert_pem,
        &controller.key_pem,
    )?;
    assert!(
        agent_ctrl
            .trigger_online_gc(OnlineGcRequest::default())?
            .ran
    );
    assert_eq!(agent_ctrl.trigger_reconcile()?.stripes_repaired, 1);
    assert_eq!(
        agent_ctrl.set_node_state(NodeStateRequest {
            state: NodeState::Cordoned,
            reason: "maintenance prep".into(),
        })?,
        NodeState::Cordoned
    );
    assert_eq!(
        agent_ctrl
            .planned_step_down(StepDownRequest {
                group: ReplicaGroupId(id16(9)),
                expected_term: AuthorityTerm(4),
                drain_timeout_ms: 5_000,
            })?
            .final_order,
        120
    );
    assert_eq!(
        agent_ctrl
            .promote_term(PromoteTermRequest {
                group: ReplicaGroupId(id16(9)),
                new_term: AuthorityTerm(5),
                min_required_order: 120,
                peers: vec![PromotePeer {
                    replica: ReplicaId(id16(2)),
                    node: "agent-2".into(),
                    rpc_addr: "10.0.0.2:7000".into(),
                }],
                force_subquorum: false,
            })?
            .term,
        AuthorityTerm(5)
    );
    assert_eq!(
        agent_ctrl
            .seal_segment(SealSegmentRequest::default())?
            .segments_sealed,
        1
    );
    assert_eq!(agent_ctrl.analyze_capacity()?.generation, 55);
    assert!(
        agent_ctrl
            .device_op(DeviceOpRequest::Drain {
                timeout_ms: Some(1_000)
            })?
            .submitted
    );

    // 9. Verify AuthMode::MtlsAndBearer enforces BOTH SPIFFE cert AND bearer token.
    let mut both_cfg = ServerConfig::mtls(SocketAddr::from((IpAddr::V4(Ipv4Addr::LOCALHOST), 0)));
    both_cfg.auth_mode = AuthMode::MtlsAndBearer;
    both_cfg.token = BEARER.into();
    let both_srv = start_multiplex_tls(
        both_cfg,
        MultiplexServices::default().with_agent_admin(admin.clone()),
        &server_cert.cert_pem,
        &server_cert.key_pem,
        &server_cert.ca_pem,
    )?;
    let no_bearer = AgentClient::with_tls(
        ClientConfig::mtls(both_srv.address()),
        &controller.ca_pem,
        &controller.cert_pem,
        &controller.key_pem,
    )?;
    assert!(matches!(no_bearer.status(), Err(Error::Unauthorized)));
    let with_bearer = AgentClient::with_tls(
        ClientConfig::new(both_srv.address(), BEARER),
        &controller.ca_pem,
        &controller.cert_pem,
        &controller.key_pem,
    )?;
    assert_eq!(with_bearer.status()?.node_id, "agent-1");
    both_srv.shutdown()?;

    // 10. Verify ServerConfig::loopback cannot be used on TLS listeners, ServerConfig::mtls
    // cannot be used on plaintext listeners, and extract_peer_principal rejects certs without SPIFFE SAN.
    assert!(matches!(
        start_multiplex_tls(
            ServerConfig::loopback(0, BEARER),
            MultiplexServices::default().with_agent_admin(admin.clone()),
            &server_cert.cert_pem,
            &server_cert.key_pem,
            &server_cert.ca_pem,
        ),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        start_multiplex(
            ServerConfig::mtls(SocketAddr::from((IpAddr::V4(Ipv4Addr::LOCALHOST), 0))),
            MultiplexServices::default().with_agent_admin(admin.clone()),
        ),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        extract_peer_principal_from_pem(&no_spiffe.cert_pem),
        Err(Error::Unauthorized)
    ));

    server.shutdown()?;
    Ok(())
}

#[test]
fn live_reload_tls_rotates_certs_and_agent_pool_hot_swaps_without_restart() -> Result<()> {
    let pki1 = TestPki::new("Gamja-CA-v1")?;
    let srv1_cert = pki1.issue_server("agent-v1")?;
    let cli1 = pki1.issue_role("ctrl-v1", PeerRole::Controller, "ctrl-1")?;

    let pki2 = TestPki::new("Gamja-CA-v2")?;
    let srv2_cert = pki2.issue_server("agent-v2")?;
    let cli2 = pki2.issue_role("ctrl-v2", PeerRole::Controller, "ctrl-1")?;

    let admin = Arc::new(MockAgentAdmin::new());
    let server = start_multiplex_tls(
        ServerConfig::mtls(SocketAddr::from((IpAddr::V4(Ipv4Addr::LOCALHOST), 0))),
        MultiplexServices::default().with_agent_admin(admin.clone()),
        &srv1_cert.cert_pem,
        &srv1_cert.key_pem,
        &srv1_cert.ca_pem,
    )?;

    let pool = AgentPool::direct(
        AgentEndpoint::direct(server.address()),
        AgentPoolConfig::mtls(&cli1.ca_pem, &cli1.cert_pem, &cli1.key_pem)?,
    )?;
    assert_eq!(pool.agent_client()?.status()?.node_id, "agent-1");

    // Invalid PEM reload fails closed without affecting live server.
    assert!(
        server
            .reload_tls(b"not-a-cert", b"not-a-key", b"not-a-ca")
            .is_err()
    );
    assert_eq!(pool.agent_client()?.status()?.node_id, "agent-1");

    // Live cert & CA rotation succeeds without dropping listener.
    server.reload_tls(&srv2_cert.cert_pem, &srv2_cert.key_pem, &srv2_cert.ca_pem)?;

    // Old client cert signed by CA-v1 can no longer connect on a fresh client.
    let stale_client = AgentClient::with_tls(
        ClientConfig::mtls(server.address()),
        &cli1.ca_pem,
        &cli1.cert_pem,
        &cli1.key_pem,
    )?;
    assert!(stale_client.status().is_err());

    // Hot-reload AgentPool TLS and confirm seamless access on the same port.
    pool.reload_tls(&cli2.ca_pem, &cli2.cert_pem, &cli2.key_pem)?;
    assert_eq!(pool.agent_client()?.status()?.node_id, "agent-1");

    // Hot-swap AgentPool endpoints via controller discovery revision.
    let server_b = start_multiplex_tls(
        ServerConfig::mtls(SocketAddr::from((IpAddr::V4(Ipv4Addr::LOCALHOST), 0))),
        MultiplexServices::default().with_agent_admin(admin),
        &srv2_cert.cert_pem,
        &srv2_cert.key_pem,
        &srv2_cert.ca_pem,
    )?;
    pool.replace_endpoints(
        2,
        vec![AgentEndpoint {
            node_id: "agent-b".into(),
            replica_id: Some(ReplicaId(id16(2))),
            address: server_b.address(),
            is_primary: true,
            ready: true,
        }],
    )?;
    assert_eq!(pool.revision(), 2);
    assert_eq!(pool.primary_endpoint()?.address, server_b.address());
    assert_eq!(
        pool.agent_client_for("agent-b")?.status()?.node_id,
        "agent-1"
    );

    server_b.shutdown()?;
    server.shutdown()?;
    Ok(())
}

#[test]
fn multiplex_enforces_memory_reserve_backpressure_and_io_class_credits() -> Result<()> {
    let work = tempfile::tempdir()?;
    let pool = Arc::new(Pool::create_image(
        work.path().join("bp.img"),
        128 << 20,
        volume::Limits::default(),
    )?);
    let files_port = pool.files_port(DatasetId(12), true)?;
    let state_store = pool.protocol_records("s3-state")?;
    let user_objects = pool.user_objects();

    let denials = Arc::new(AtomicUsize::new(0));
    let denials_cb = denials.clone();
    let credits = Credits::new(16, 16 << 20, 1 << 20, [true, true, true])?;

    let mut cfg = ServerConfig::loopback(0, BEARER);
    cfg.node_credits = Some(credits.clone());
    cfg.memory_reserve = Some(Arc::new(move |bytes| {
        if bytes > 512 * 1024 {
            denials_cb.fetch_add(1, Ordering::SeqCst);
            return Err(Error::ResourceExhausted(
                "simulated Store::reserve_memory cap".into(),
            ));
        }
        Ok(Box::new(()))
    }));

    let server = start_multiplex(
        cfg,
        MultiplexServices::default()
            .with_objects(ObjectServices::single(
                user_objects,
                NonZeroU64::new(1).unwrap(),
            ))
            .with_state(StateServices::new().with_namespace("s3-state", state_store.clone()))
            .with_files(FilesServices::single(files_port.clone())),
    )?;
    let addr = server.address();

    let state_client = StateClient::with_config(ClientConfig::new(addr, BEARER), "s3-state")?;
    let files_client = FilesClient::with_config(ClientConfig::new(addr, BEARER), None)?;
    let obj_client = ObjectClient::with_config(ClientConfig::new(addr, BEARER), 1)?;

    // Oversized 600 KiB state save trips the 512 KiB MemoryReserve cap and never persists.
    let big = vec![0x11u8; 600 * 1024];
    assert!(matches!(
        state_client.save("over-budget", &big),
        Err(Error::ResourceExhausted(_) | Error::OutcomeUnknown(_))
    ));
    assert!(denials.load(Ordering::SeqCst) >= 1);
    assert_eq!(state_store.load("over-budget")?, None);

    // Oversized 600 KiB Files::write trips the 512 KiB MemoryReserve cap cleanly.
    let root = files_client.export_info().unwrap().root;
    let inode = files_client
        .create(
            root,
            "f.bin",
            FileKind::File,
            &FileSetAttributes::default(),
            None,
        )
        .unwrap();
    assert!(files_client.write(inode, 0, &big).is_err());
    assert_eq!(files_client.getattr(inode).unwrap().size, 0);

    // Streaming replace_file + read_stream of 768 KiB succeeds under the 512 KiB single-reserve cap
    // because only O(64 KiB) frames are in flight!
    let stream_data = vec![0x42u8; 768 * 1024];
    let replaced = files_client
        .replace_file(
            root,
            "stream768k.bin",
            EntryCondition::Missing,
            &[],
            None,
            &mut Cursor::new(&stream_data),
        )
        .unwrap();
    assert_eq!(replaced.size, stream_data.len() as u64);
    let mut streamed_out = Vec::with_capacity(stream_data.len());
    assert_eq!(
        files_client
            .read_stream(
                replaced.inode,
                None,
                0,
                stream_data.len() as u64,
                &mut streamed_out
            )
            .unwrap(),
        stream_data.len() as u64
    );
    assert_eq!(streamed_out, stream_data);

    state_client.save("ok", b"small")?;
    assert_eq!(state_client.load("ok")?.as_deref(), Some(&b"small"[..]));
    obj_client.put_object_bytes(
        DatasetId(12),
        "obj",
        b"hello",
        ObjectCondition::Missing,
        &[],
    )?;
    let stats = credits.stats();
    assert!(stats.classes[Class::Control as usize].accepted >= 2);
    assert!(stats.classes[Class::Nfs as usize].accepted >= 2);
    assert!(stats.classes[Class::S3 as usize].accepted >= 1);

    server.shutdown()?;
    Ok(())
}

#[test]
fn metrics_9090_exposes_openmetrics_series_and_probe_readiness() -> Result<()> {
    let admin = Arc::new(MockAgentAdmin::new());
    let rpc_srv = start_multiplex(
        ServerConfig::loopback(0, BEARER),
        MultiplexServices::default().with_agent_admin(admin.clone()),
    )?;
    let rpc_metrics = rpc_srv.rpc_metrics();

    // Generate real RPC traffic so gamja_rpc_requests_total has live non-zero counts.
    let client = AgentClient::with_config(ClientConfig::new(rpc_srv.address(), BEARER))?;
    assert_eq!(client.status()?.node_id, "agent-1");
    let bad = AgentClient::with_config(ClientConfig::new(
        rpc_srv.address(),
        "wrong-token-of-at-least-thirty-two-bytes",
    ))?;
    assert!(matches!(bad.status(), Err(Error::Unauthorized)));

    let ready = Arc::new(AtomicBool::new(true));
    let fenced = Arc::new(AtomicBool::new(false));
    let ready_c = ready.clone();
    let fenced_c = fenced.clone();
    let admin_c = admin.clone();
    let metrics_srv = start_metrics_server(
        SocketAddr::from((IpAddr::V4(Ipv4Addr::LOCALHOST), 0)),
        Arc::new(move || {
            let telem = admin_c.sample_telemetry();
            MetricsSnapshot {
                ready: ready_c.load(Ordering::Acquire),
                fenced: fenced_c.load(Ordering::Acquire),
                node_state: telem.status.node_state,
                telemetry: Some(telem),
                rpc: Some(rpc_metrics.snapshot()),
                table: None,
            }
        }),
    )?;

    let (status, _, body) = http_get(metrics_srv.address(), "GET", "/livez")?;
    assert_eq!(status, 200);
    assert_eq!(body, "alive\n");

    let (status, _, body) = http_get(metrics_srv.address(), "HEAD", "/livez")?;
    assert_eq!(status, 200);
    assert!(body.is_empty());

    let (status, _, _) = http_get(metrics_srv.address(), "GET", "/readyz")?;
    assert_eq!(status, 200);

    // Fenced -> 503
    fenced.store(true, Ordering::Release);
    assert_eq!(http_get(metrics_srv.address(), "GET", "/readyz")?.0, 503);
    fenced.store(false, Ordering::Release);
    assert_eq!(http_get(metrics_srv.address(), "GET", "/readyz")?.0, 200);

    // Maintenance -> 503
    admin.set_node_state(NodeStateRequest {
        state: NodeState::Maintenance,
        reason: "test".into(),
    })?;
    assert_eq!(http_get(metrics_srv.address(), "GET", "/readyz")?.0, 503);
    admin.set_node_state(NodeStateRequest {
        state: NodeState::Active,
        reason: "done".into(),
    })?;
    assert_eq!(http_get(metrics_srv.address(), "GET", "/readyz")?.0, 200);

    // Ready override -> 503
    metrics_srv.set_ready(false);
    assert_eq!(http_get(metrics_srv.address(), "GET", "/readyz")?.0, 503);
    metrics_srv.set_ready(true);
    assert_eq!(http_get(metrics_srv.address(), "GET", "/readyz")?.0, 200);

    // Method & unknown path checks
    assert_eq!(http_get(metrics_srv.address(), "POST", "/metrics")?.0, 405);
    assert_eq!(http_get(metrics_srv.address(), "GET", "/nope")?.0, 404);

    // Scrape /metrics and validate Prometheus exposition syntax & all required series.
    let (status, headers, body) = http_get(metrics_srv.address(), "GET", "/metrics")?;
    assert_eq!(status, 200);
    assert!(headers.contains("text/plain; version=0.0.4; charset=utf-8"));
    assert!(body.len() <= transport::MAX_METRICS_REPLY_BYTES);

    let mut sample_lines = 0usize;
    for line in body.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_ascii_whitespace();
        let name = parts.next().expect("metric name");
        let val = parts.next().expect("metric value");
        assert!(parts.next().is_none(), "unexpected trailing tokens: {line}");
        assert!(
            val.parse::<f64>().is_ok_and(|v| v.is_finite()),
            "invalid numeric metric value in {name}: {val}"
        );
        sample_lines += 1;
    }
    assert!(
        sample_lines >= 40,
        "expected rich OpenMetrics series, got {sample_lines}"
    );

    for required in [
        "gamja_agent_info{",
        "gamja_agent_node_state{",
        "gamja_agent_uptime_seconds ",
        "gamja_store_generation ",
        "gamja_store_read_views ",
        "gamja_store_write_waiters ",
        "gamja_store_ops_total{op=\"read\"}",
        "gamja_store_bytes_total{op=\"write\"}",
        "gamja_store_op_latency_seconds_bucket{le=\"+Inf\"}",
        "gamja_disk_bytes{kind=\"capacity\"}",
        "gamja_gc_oldest_pinned_snapshot_age_seconds ",
        "gamja_gc_pending_free_segments ",
        "gamja_gc_runs_total ",
        "gamja_gc_reclaimed_bytes_total ",
        "gamja_gc_adaptive_threshold_percent ",
        "gamja_memory_bytes{kind=\"budget\"}",
        "gamja_cache_s3fifo_entries{queue=\"small\"}",
        "gamja_cache_s3fifo_events_total{event=\"hit\"}",
        "gamja_memory_elastic_reclaims_total ",
        "gamja_memory_elastic_reclaimed_bytes_total ",
        "gamja_memory_denials_total ",
        "gamja_repl_term ",
        "gamja_repl_committed_order ",
        "gamja_repl_applied_order ",
        "gamja_repl_fenced ",
        "gamja_repl_peer_reachable{",
        "gamja_repl_peer_durable_order{",
        "gamja_ec_local_shards ",
        "gamja_ec_local_shard_bytes ",
        "gamja_ec_stripe_manifests ",
        "gamja_ec_reconcile_stripes{state=\"healthy\"}",
        "gamja_ec_reconcile_bytes_repaired_total ",
        "gamja_ec_reconcile_brake_active ",
        "gamja_ec_auto_sealed_segments_total 3",
        "gamja_ec_auto_sealed_bytes_total ",
        "gamja_ec_orphan_pending_deletes 2",
        "gamja_ec_orphan_deleted_total 5",
        "gamja_ec_orphan_reclaimed_bytes_total ",
        "gamja_rpc_requests_total{route=\"agent_read\",status=\"ok\"} 1",
        "gamja_rpc_requests_total{route=\"agent_read\",status=\"unauthorized\"} 1",
        "gamja_rpc_inflight{route=\"agent_read\"} 0",
    ] {
        assert!(
            body.contains(required),
            "missing OpenMetrics series `{required}` in:\n{body}"
        );
    }

    metrics_srv.shutdown()?;
    rpc_srv.shutdown()?;
    Ok(())
}

#[test]
fn nfs_remote_end_to_end_nfsv4_over_files_client_and_multiplex_7000_to_pool_files() -> Result<()> {
    let pki = TestPki::new("Gamja-NFS-CA")?;
    let server_cert = pki.issue_server("agent-nfs")?;
    let gw_nfs = pki.issue_role("gw-nfs", PeerRole::GatewayNfs, "gw-nfs-1")?;

    let work = tempfile::tempdir()?;
    let img_path = work.path().join("nfs-pool.img");
    let pool = Arc::new(Pool::create_image(
        &img_path,
        128 << 20,
        volume::Limits::default(),
    )?);
    let rw_port = pool.files_port(DatasetId(20), true)?;
    let ro_port = pool.files_port(DatasetId(21), true)?;
    let share_owner = FileSetAttributes {
        uid: Some(1000),
        gid: Some(1000),
        mode: Some(0o755),
        ..Default::default()
    };
    rw_port.setattr(1, &share_owner).unwrap();
    ro_port.setattr(1, &share_owner).unwrap();
    let catalog = Arc::new(MockCatalog::new(vec![
        Container {
            kind: ContainerKind::Share,
            name: "rwshare".into(),
            id: "rwshare".into(),
            dataset: 20,
            revision: 1,
            slot: 1,
            read_only: false,
        },
        Container {
            kind: ContainerKind::Share,
            name: "roshare".into(),
            id: "roshare".into(),
            dataset: 21,
            revision: 1,
            slot: 2,
            read_only: true,
        },
    ]));

    let agent_srv = start_multiplex_tls(
        ServerConfig::mtls(SocketAddr::from((IpAddr::V4(Ipv4Addr::LOCALHOST), 0))),
        MultiplexServices::default()
            .with_files(
                FilesServices::new()
                    .with_dataset(DatasetId(20), rw_port)
                    .with_dataset(DatasetId(21), ro_port),
            )
            .with_catalog(CatalogServices::new(catalog)),
        &server_cert.cert_pem,
        &server_cert.key_pem,
        &server_cert.ca_pem,
    )?;

    // Build remote NFSv4 gateway using ONLY FilesClient + CatalogClient + nfs::remote!
    let agent_pool = AgentPool::direct(
        AgentEndpoint::direct(agent_srv.address()),
        AgentPoolConfig::mtls(&gw_nfs.ca_pem, &gw_nfs.cert_pem, &gw_nfs.key_pem)?,
    )?;
    let remote_dir: Arc<dyn Directory> = Arc::new(agent_pool.catalog_client()?);
    let pool_for_factory = agent_pool.clone();
    let routed_fs = Arc::new(RemoteMountRouter::into_routed(
        id16(0x42),
        remote_dir,
        None,
        Arc::new(move |dataset| {
            Ok(Arc::new(pool_for_factory.files_client(Some(dataset))?) as Arc<dyn FilesPort>)
        }),
    )?);

    let nfs_srv = NfsServer::bind(
        "127.0.0.1:0",
        routed_fs,
        NfsConfig::new(work.path().join("nfs-state")),
    )?
    .start()?;

    let mut client = NfsTestClient::connect(nfs_srv.local_addr());
    let root = client.root();
    let client_id = client.identity(b"remote-nfs-client");

    // 1. READDIR root discovers both shares from remote CatalogClient.
    let rd = client.call(vec![
        ArgOp::Putfh(root.clone()),
        ArgOp::Readdir {
            cookie: 0,
            cookieverf: 0,
            dircount: 4096,
            maxcount: 8192,
            attr_request: nfs_v4::AttrRequest { words: vec![] },
        },
    ]);
    assert_eq!(rd.status, 0);
    let ResOpData::Readdir { entries, .. } = &rd.results[1].data else {
        panic!("expected readdir");
    };
    let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, vec!["rwshare", "roshare"]);

    // 2. Read-only share rejects file creation with NFS4ERR_ROFS (30).
    let ro_lookup = client.call(vec![
        ArgOp::Putfh(root.clone()),
        ArgOp::Lookup("roshare".into()),
        ArgOp::Getfh,
    ]);
    assert_eq!(ro_lookup.status, 0);
    let ResOpData::Fh(ro_fh) = &ro_lookup.results[2].data else {
        panic!();
    };
    let mut empty_attrs = NfsEncoder::default();
    empty_attrs.bitmap(0);
    empty_attrs.opaque(&[]);
    let ro_open = client.call(vec![
        ArgOp::Putfh(ro_fh.clone()),
        ArgOp::Open {
            seqid: 0,
            share_access: 3,
            share_deny: 0,
            owner: OpenOwner4 {
                clientid: client_id,
                owner: b"ro-owner".to_vec(),
            },
            openhow: OpenFlag4::Create {
                mode: CreateMode4::Guarded,
                attrs: empty_attrs.bytes.clone(),
            },
            claim: OpenClaim4::Null("blocked.txt".into()),
        },
    ]);
    assert_eq!(ro_open.status, nfs::wire::ROFS);

    // 3. Read-write share creates, confirms, writes 128 KiB, commits, reads back, and lists directory.
    let rw_lookup = client.call(vec![
        ArgOp::Putfh(root),
        ArgOp::Lookup("rwshare".into()),
        ArgOp::Getfh,
    ]);
    assert_eq!(rw_lookup.status, 0);
    let ResOpData::Fh(rw_fh) = &rw_lookup.results[2].data else {
        panic!();
    };
    let rw_fh = rw_fh.clone();
    let open = client.call(vec![
        ArgOp::Putfh(rw_fh.clone()),
        ArgOp::Open {
            seqid: 0,
            share_access: 3,
            share_deny: 0,
            owner: OpenOwner4 {
                clientid: client_id,
                owner: b"rw-owner".to_vec(),
            },
            openhow: OpenFlag4::Create {
                mode: CreateMode4::Guarded,
                attrs: empty_attrs.bytes,
            },
            claim: OpenClaim4::Null("report.bin".into()),
        },
        ArgOp::Getfh,
    ]);
    assert_eq!(open.status, 0, "{open:?}");
    let ResOpData::Open { stateid, .. } = open.results[1].data else {
        panic!();
    };
    let ResOpData::Fh(file_fh) = &open.results[2].data else {
        panic!();
    };
    let file_fh = file_fh.clone();
    let confirm = client.call(vec![
        ArgOp::Putfh(file_fh.clone()),
        ArgOp::OpenConfirm {
            stateid: pack_stateid(stateid),
            seqid: 1,
        },
    ]);
    assert_eq!(confirm.status, 0);
    let ResOpData::Stateid(confirmed_id) = confirm.results[1].data else {
        panic!();
    };

    let mut payload = vec![0u8; 128 * 1024];
    for (i, b) in payload.iter_mut().enumerate() {
        *b = ((i * 31) & 0xff) as u8;
    }
    let write1 = client.call(vec![
        ArgOp::Putfh(file_fh.clone()),
        ArgOp::Write {
            stateid: pack_stateid(confirmed_id),
            offset: 0,
            stable: 2,
            data: payload[..64 * 1024].to_vec(),
        },
    ]);
    assert_eq!(write1.status, 0);
    let write2 = client.call(vec![
        ArgOp::Putfh(file_fh.clone()),
        ArgOp::Write {
            stateid: pack_stateid(confirmed_id),
            offset: 64 * 1024,
            stable: 2,
            data: payload[64 * 1024..].to_vec(),
        },
        ArgOp::Commit {
            offset: 0,
            count: 0,
        },
    ]);
    assert_eq!(write2.status, 0);

    // Read back both halves via NFSv4 READ.
    let mut read_back = Vec::new();
    for offset in [0u64, 64 * 1024] {
        let r = client.call(vec![
            ArgOp::Putfh(file_fh.clone()),
            ArgOp::Read {
                stateid: pack_stateid(confirmed_id),
                offset,
                count: 64 * 1024,
            },
        ]);
        assert_eq!(r.status, 0);
        let ResOpData::Read { data, .. } = &r.results[1].data else {
            panic!();
        };
        read_back.extend_from_slice(data);
    }
    assert_eq!(read_back, payload);

    // READDIR inside rwshare sees report.bin.
    let share_rd = client.call(vec![
        ArgOp::Putfh(rw_fh),
        ArgOp::Readdir {
            cookie: 0,
            cookieverf: 0,
            dircount: 4096,
            maxcount: 8192,
            attr_request: nfs_v4::AttrRequest { words: vec![] },
        },
    ]);
    assert_eq!(share_rd.status, 0);
    let ResOpData::Readdir { entries, .. } = &share_rd.results[1].data else {
        panic!();
    };
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name, "report.bin");

    // CLOSE cleanly.
    let close = client.call(vec![
        ArgOp::Putfh(file_fh),
        ArgOp::Close {
            seqid: 2,
            stateid: pack_stateid(confirmed_id),
        },
    ]);
    assert_eq!(close.status, 0);

    drop(client);
    nfs_srv.shutdown()?;
    agent_srv.shutdown()?;
    drop(pool);

    // Reopen Pool from disk and verify report.bin persisted durably in DatasetId(20)!
    let reopened = Pool::open(&[img_path], volume::Limits::default())?;
    let local_files = reopened.files_port(DatasetId(20), false)?;
    let inode = local_files.lookup(1, "report.bin").unwrap();
    let mut durable = Vec::new();
    local_files
        .read_stream(inode, None, 0, payload.len() as u64, &mut durable)
        .unwrap();
    assert_eq!(durable, payload);
    Ok(())
}

fn http_get(addr: SocketAddr, method: &str, path: &str) -> Result<(u16, String, String)> {
    let mut stream = TcpStream::connect(addr)?;
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    write!(
        stream,
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    )?;
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw)?;
    let text = String::from_utf8(raw).map_err(|_| Error::Corruption("non-UTF8 metrics".into()))?;
    let (headers, body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| Error::Corruption("malformed HTTP response".into()))?;
    let status = headers
        .lines()
        .next()
        .and_then(|line| line.split_ascii_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| Error::Corruption("invalid HTTP status".into()))?;
    Ok((status, headers.to_owned(), body.to_owned()))
}

struct NfsTestClient {
    socket: TcpStream,
    xid: u32,
}

impl NfsTestClient {
    fn connect(addr: SocketAddr) -> Self {
        let socket = TcpStream::connect(addr).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        Self { socket, xid: 1 }
    }

    fn call(&mut self, ops: Vec<ArgOp>) -> CompoundRes {
        let args = CompoundArgs {
            tag: "remote-nfs-test".into(),
            minorversion: 0,
            ops,
        };
        let mut body = Vec::new();
        args.pack(&mut body).unwrap();
        let xid = self.xid;
        self.xid += 1;
        let mut auth = NfsEncoder::default();
        auth.u32(1);
        auth.string("test");
        auth.u32(1000);
        auth.u32(1000);
        auth.u32(0);
        let mut call = NfsEncoder::default();
        for value in [xid, 0, 2, 100003, 4, 1, 1] {
            call.u32(value);
        }
        call.opaque(&auth.bytes);
        call.u32(0);
        call.opaque(&[]);
        call.fixed(&body);
        self.socket
            .write_all(&((call.bytes.len() as u32) | 0x8000_0000).to_be_bytes())
            .unwrap();
        self.socket.write_all(&call.bytes).unwrap();
        let reply = nfs_rpc::read_record(&mut self.socket, 1024 * 1024)
            .unwrap()
            .unwrap();
        let mut input = &reply[24..];
        let (res, _) = CompoundRes::unpack(&mut input).unwrap();
        res
    }

    fn root(&mut self) -> Vec<u8> {
        let res = self.call(vec![ArgOp::Putrootfh, ArgOp::Getfh]);
        assert_eq!(res.status, 0);
        let ResOpData::Fh(fh) = &res.results[1].data else {
            panic!();
        };
        fh.clone()
    }

    fn identity(&mut self, name: &[u8]) -> u64 {
        let res = self.call(vec![ArgOp::Setclientid {
            client_verifier: [7; 8],
            client_id: name.to_vec(),
            cb_program: 0,
            cb_netid: "tcp".into(),
            cb_addr: "127.0.0.1.0.0".into(),
            callback_ident: 0,
        }]);
        assert_eq!(res.status, 0);
        let ResOpData::Setclientid {
            clientid,
            confirm_verifier,
        } = res.results[0].data
        else {
            panic!();
        };
        assert_eq!(
            self.call(vec![ArgOp::SetclientidConfirm {
                clientid,
                verifier: confirm_verifier
            }])
            .status,
            0
        );
        clientid
    }
}

fn pack_stateid(id: Stateid4) -> [u8; 16] {
    let mut bytes = Vec::new();
    id.pack(&mut bytes).unwrap();
    bytes.try_into().unwrap()
}
